//! Linux io_uring data plane (monoio, thread-per-core with SO_REUSEPORT).
//!
//! Handles plain HTTP/1.1 web service rules with a hand-written HTTP/1.1 codec so that the
//! hot request path runs entirely on io_uring (network read/write, accept, timers) instead of
//! Tokio/epoll. TLS/H2/H3, unusual web-service types and non-http upstreams stay on Tokio.

use crate::metrics::Counters;
use crate::proxy::{handler, CompiledRule, CompiledUpstream, ProxyCtx, SubRule};
use arc_swap::ArcSwap;
use base64::Engine;
use bytes::Bytes;
use monoio::io::{AsyncReadRent, AsyncWriteRent, AsyncWriteRentExt, Splitable};
use monoio::net::{TcpListener, TcpStream};
use smallvec::SmallVec;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tracing::{debug, info, warn};

static URING_AVAILABLE: OnceLock<bool> = OnceLock::new();
static URING_LOGGED: OnceLock<()> = OnceLock::new();

/// Returns true when io_uring is allowed and the data plane should use monoio.
/// LUCKY_IO_URING=0/off disables it; default is auto-detect.
pub fn uring_available() -> bool {
    *URING_AVAILABLE.get_or_init(|| {
        let mode = std::env::var("LUCKY_IO_URING").unwrap_or_default().trim().to_ascii_lowercase();
        if matches!(mode.as_str(), "0" | "off" | "false" | "no" | "disable" | "disabled") {
            return false;
        }
        let ok = monoio::utils::detect_uring();
        let _ = URING_LOGGED.set(());
        if ok {
            info!("io_uring data plane enabled (monoio, thread-per-core, SO_REUSEPORT)");
        } else if matches!(mode.as_str(), "1" | "on" | "true" | "force") {
            warn!("LUCKY_IO_URING requested but io_uring_setup() is unavailable (seccomp/sysctl/kernel); falling back to Tokio/epoll");
        } else {
            debug!("io_uring unavailable (seccomp/sysctl/kernel); data plane uses Tokio/epoll");
        }
        ok
    })
}

fn is_proxy_type(ws_type: &str) -> bool {
    matches!(ws_type, "reverseproxy" | "dynamicTargetPortProxy" | "LuckyPanel" | "LuckyPanelNode" | "LightPanel")
}

fn sub_eligible(s: &SubRule) -> bool {
    if s.advanced_tokio {
        return false;
    }
    match s.ws_type.as_str() {
        "textoutput" | "fileServer" | "redirect" => true,
        "reverseproxy" | "dynamicTargetPortProxy" | "LuckyPanel" | "LuckyPanelNode" | "LightPanel" => {
            // HTTPS upstreams need the TLS client and stay on Tokio.
            for u in &s.upstreams {
                if let Ok(u) = u {
                    if u.scheme() != "http" || !u.username().is_empty() || u.password().is_some() {
                        return false;
                    }
                }
            }
            true
        }
        _ => false,
    }
}

/// Whether a rule should be served by the io_uring fast path.
pub fn rule_eligible(c: &CompiledRule) -> bool {
    if !uring_available() || c.enable_tls || c.http3 || c.network.starts_with("udp") || c.rule_advanced_tokio {
        return false;
    }
    if let Some(def) = &c.default_proxy {
        if !sub_eligible(def) {
            return false;
        }
    }
    for s in &c.sub_rules {
        if !sub_eligible(s) {
            return false;
        }
    }
    true
}

pub fn worker_count() -> usize {
    if let Ok(v) = std::env::var("LUCKY_URING_WORKERS") {
        if let Ok(n) = v.trim().parse::<usize>() {
            if n > 0 {
                return n.min(16);
            }
        }
    }
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).clamp(1, 4)
}

/// Pre-bind one SO_REUSEPORT non-blocking listener per worker so bind errors are reported
/// synchronously during hot reload and all workers share the accept queue.
pub fn bind_worker_listeners(
    network: &str,
    listen_ip: &str,
    port: u16,
    count: usize,
) -> io::Result<Vec<std::net::TcpListener>> {
    use socket2::{Domain, Protocol, Socket, Type};
    let is_v6 = network.contains('6') || listen_ip.contains(':');
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let ip: IpAddr = if listen_ip.is_empty() {
        if is_v6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
    } else {
        listen_ip
            .parse()
            .unwrap_or(if is_v6 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            })
    };
    let addr = SocketAddr::new(ip, port);
    let mut out = Vec::with_capacity(count.max(1));
    for _ in 0..count.max(1) {
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        socket.set_reuse_port(true)?;
        socket.set_nonblocking(true)?;
        if is_v6 {
            let _ = socket.set_only_v6(true);
        }
        socket.bind(&addr.into())?;
        socket.listen(4096)?;
        out.push(socket.into());
    }
    Ok(out)
}

struct ConnFdGuard {
    id: u64,
    dup_fd: i32,
    registry: Arc<Mutex<HashMap<u64, i32>>>,
}

impl Drop for ConnFdGuard {
    fn drop(&mut self) {
        if let Ok(mut m) = self.registry.lock() {
            m.remove(&self.id);
        }
        // SAFETY: dup_fd is an owned dup of the connection socket.
        unsafe { libc::close(self.dup_fd); }
    }
}

pub struct UringGuard {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    wake: Option<SocketAddr>,
    conns: Arc<Mutex<HashMap<u64, i32>>>,
}

impl UringGuard {
    pub fn stop_and_join(self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake any keep-alive / in-flight connections so the old runtime's
        // handler tasks finish and release their sockets before the rule is
        // replaced or re-enabled.
        if let Ok(m) = self.conns.lock() {
            for fd in m.values() {
                // SAFETY: fd is a live dup owned by the connection guard.
                unsafe { libc::shutdown(*fd, libc::SHUT_RDWR); }
            }
        }
        if let Some(addr) = self.wake {
            let peer = if addr.ip().is_unspecified() {
                match addr {
                    SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port()),
                    SocketAddr::V6(v6) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port()),
                }
            } else {
                addr
            };
            for _ in 0..(64 + self.threads.len() * 16) {
                if self.threads.iter().all(|t| t.is_finished()) {
                    break;
                }
                let _ = std::net::TcpStream::connect_timeout(&peer, Duration::from_millis(20));
            }
        }
        for t in self.threads {
            let _ = t.join();
        }
        if let Ok(mut m) = self.conns.lock() {
            for (_, fd) in m.drain() {
                // SAFETY: any task left behind after join only holds this dup.
                unsafe { libc::close(fd); }
            }
        }
    }
}

pub fn spawn_workers(
    listeners: Vec<std::net::TcpListener>,
    handle: Arc<ArcSwap<CompiledRule>>,
    ctx: ProxyCtx,
    key: String,
) -> UringGuard {
    let stop = Arc::new(AtomicBool::new(false));
    let ctx = Arc::new(ctx);
    let wake = listeners.first().and_then(|l| l.local_addr().ok());
    let conns: Arc<Mutex<HashMap<u64, i32>>> = Arc::new(Mutex::new(HashMap::new()));
    let conn_seq = Arc::new(AtomicU64::new(1));
    let mut threads = Vec::with_capacity(listeners.len());
    for (idx, std_listener) in listeners.into_iter().enumerate() {
        let stop = stop.clone();
        let handle = handle.clone();
        let ctx = ctx.clone();
        let key = key.clone();
        let conns = conns.clone();
        let conn_seq = conn_seq.clone();
        let name = format!("lucky-uring-{}-{}", key, idx);
        let th = std::thread::Builder::new().name(name).spawn(move || {
            let rt = monoio::RuntimeBuilder::<monoio::FusionDriver>::new()
                .with_entries(4096)
                .enable_timer()
                .build();
            let mut rt = match rt {
                Ok(rt) => rt,
                Err(e) => {
                    warn!("io_uring runtime build failed: {e}");
                    return;
                }
            };
            rt.block_on(async move {
                let listener = match TcpListener::from_std(std_listener) {
                    Ok(l) => l,
                    Err(e) => {
                        warn!("io_uring listener setup failed: {e}");
                        return;
                    }
                };
                worker_loop(listener, handle, ctx, stop, conns, conn_seq, key, idx).await;
            });
        });
        match th {
            Ok(t) => threads.push(t),
            Err(e) => warn!("io_uring worker spawn failed: {e}"),
        }
    }
    UringGuard { stop, threads, wake, conns }
}

async fn worker_loop(
    listener: TcpListener,
    handle: Arc<ArcSwap<CompiledRule>>,
    ctx: Arc<ProxyCtx>,
    stop: Arc<AtomicBool>,
    conns: Arc<Mutex<HashMap<u64, i32>>>,
    conn_seq: Arc<AtomicU64>,
    key: String,
    _worker: usize,
) {
    let pool: UpstreamPool = Rc::new(RefCell::new(HashMap::new()));
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        match listener.accept().await {
            Ok((stream, peer)) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let _ = stream.set_nodelay(true);
                let id = conn_seq.fetch_add(1, Ordering::Relaxed);
                let dup_fd = unsafe { libc::dup(stream.as_raw_fd()) };
                let conn_guard = if dup_fd >= 0 {
                    if let Ok(mut m) = conns.lock() {
                        m.insert(id, dup_fd);
                    }
                    Some(ConnFdGuard { id, dup_fd, registry: conns.clone() })
                } else {
                    None
                };
                let handle = handle.clone();
                let ctx = ctx.clone();
                let pool = pool.clone();
                let key = key.clone();
                monoio::spawn(async move {
                    let _conn_guard = conn_guard;
                    handle_conn(stream, peer, handle, ctx, pool, key).await;
                });
            }
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                debug!("io_uring accept error: {e}");
                monoio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }
    // Give the runtime a tick to reap cancelled ops, then drop the listener
    // while the runtime is still active (queues IORING_OP_CLOSE).
    monoio::time::sleep(Duration::from_millis(5)).await;
    drop(listener);
    monoio::time::sleep(Duration::from_millis(5)).await;
    debug!("io_uring worker stopped: {key}");
}

// -------------------- buffered stream --------------------

struct ConnIo {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
    rbuf: Vec<u8>,
    /// Reusable response head/body staging buffer (ownership returns from monoio write_all).
    out: Vec<u8>,
    /// Reusable upstream request staging buffer.
    scratch: Vec<u8>,
    nonblocking: bool,
}

impl ConnIo {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(4096),
            pos: 0,
            rbuf: vec![0u8; 16384],
            out: Vec::with_capacity(1024),
            scratch: Vec::with_capacity(512),
            nonblocking: false,
        }
    }

    #[inline]
    fn avail(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    #[inline]
    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 65536 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    async fn read_more(&mut self) -> io::Result<usize> {
        let rbuf = std::mem::take(&mut self.rbuf);
        let (res, rbuf) = self.stream.read(rbuf).await;
        self.rbuf = rbuf;
        let n = res?;
        if n > 0 {
            self.buf.extend_from_slice(&self.rbuf[..n]);
        }
        Ok(n)
    }

    async fn write_vec(&mut self, data: Vec<u8>) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let (res, _) = self.stream.write_all(data).await;
        res.map(|_| ())
    }

    async fn write_vec_ret(&mut self, data: Vec<u8>) -> (io::Result<()>, Vec<u8>) {
        let (res, data) = self.stream.write_all(data).await;
        (res.map(|_| ()), data)
    }

    async fn flush_out(&mut self) -> io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.out);
        let (res, data) = self.stream.write_all(data).await;
        self.out = data;
        self.out.clear();
        res.map(|_| ())
    }

    async fn write_bytes(&mut self, data: Bytes) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let (res, _) = self.stream.write_all(data).await;
        res.map(|_| ())
    }

    fn take_remaining(&mut self) -> Vec<u8> {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            return Vec::new();
        }
        let v = self.buf[self.pos..].to_vec();
        self.buf.clear();
        self.pos = 0;
        v
    }

    fn is_clean(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn reset_for_pool(&mut self) {
        self.buf.clear();
        self.pos = 0;
    }

    fn ensure_nonblocking(&mut self) -> io::Result<()> {
        if self.nonblocking {
            return Ok(());
        }
        let fd = self.stream.as_raw_fd();
        // SAFETY: fcntl on the socket fd owned by this connection.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0 {
            // SAFETY: same owned fd, only setting O_NONBLOCK.
            if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        self.nonblocking = true;
        Ok(())
    }

    /// Send `self.out` (response head) followed by `len` bytes of `file` starting
    /// at `offset` with Linux sendfile(2), falling back to buffered reads when the
    /// filesystem rejects sendfile (e.g. some pseudo filesystems).
    async fn send_head_and_file(
        &mut self,
        file: &std::fs::File,
        mut offset: u64,
        mut len: u64,
    ) -> io::Result<()> {
        self.ensure_nonblocking()?;
        let sock = self.stream.as_raw_fd();
        let file_fd = file.as_raw_fd();
        let mut head = std::mem::take(&mut self.out);
        let mut head_sent = 0usize;
        let send_res: io::Result<()> = async {
            while head_sent < head.len() {
                let flags = libc::MSG_NOSIGNAL | if len > 0 { libc::MSG_MORE } else { 0 };
                // SAFETY: head_sent..head.len() is in-bounds for an open socket fd.
                let n = unsafe {
                    libc::send(
                        sock,
                        head[head_sent..].as_ptr().cast(),
                        head.len() - head_sent,
                        flags,
                    )
                };
                if n > 0 {
                    head_sent += n as usize;
                    continue;
                }
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "send returned 0"));
                }
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::WouldBlock => self.stream.writable(false).await?,
                    io::ErrorKind::Interrupted => {}
                    _ => return Err(err),
                }
            }
            let mut off = offset as libc::off_t;
            let end = off + len as libc::off_t;
            let mut sendfile_failed = false;
            while off < end {
                let chunk = ((end - off) as usize).min(2 * 1024 * 1024);
                // SAFETY: both fds are open; sendfile advances `off`.
                let n = unsafe { libc::sendfile(sock, file_fd, &mut off, chunk) };
                if n > 0 {
                    continue;
                }
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "file shorter than content-length"));
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => {}
                    Some(libc::EAGAIN) => self.stream.writable(false).await?,
                    Some(libc::EINVAL | libc::ENOSYS) if off == offset as libc::off_t => {
                        sendfile_failed = true;
                        break;
                    }
                    _ => return Err(err),
                }
            }
            if sendfile_failed {
                use std::os::unix::fs::FileExt;
                let mut buf = vec![0u8; 64 * 1024];
                while len > 0 {
                    let want = len.min(buf.len() as u64) as usize;
                    let n = file.read_at(&mut buf[..want], offset)?;
                    if n == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "file shorter than content-length"));
                    }
                    self.write_vec(buf[..n].to_vec()).await?;
                    offset += n as u64;
                    len -= n as u64;
                }
            }
            Ok(())
        }
        .await;
        head.clear();
        self.out = head;
        let _ = head_sent;
        send_res
    }
}

#[inline]
fn find_header_end(data: &[u8]) -> Option<usize> {
    memchr::memmem::find(data, b"\r\n\r\n")
}

#[inline]
fn find_crlf(data: &[u8]) -> Option<usize> {
    let mut pos = 0;
    while let Some(i) = memchr::memchr(b'\n', &data[pos..]) {
        let idx = pos + i;
        if idx > 0 && data[idx - 1] == b'\r' {
            return Some(idx - 1);
        }
        pos = idx + 1;
    }
    None
}

async fn read_exact_into(io: &mut ConnIo, mut dst: &mut [u8]) -> io::Result<()> {
    while !dst.is_empty() {
        if io.avail().is_empty() {
            let n = io.read_more().await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected eof"));
            }
        }
        let n = {
            let avail = io.avail();
            let n = avail.len().min(dst.len());
            dst[..n].copy_from_slice(&avail[..n]);
            n
        };
        io.consume(n);
        dst = &mut dst[n..];
    }
    Ok(())
}

async fn read_exact_vec(io: &mut ConnIo, n: usize) -> io::Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    read_exact_into(io, &mut v).await?;
    Ok(v)
}

async fn read_line(io: &mut ConnIo) -> io::Result<Vec<u8>> {
    loop {
        if let Some(p) = find_crlf(io.avail()) {
            let line = io.avail()[..p].to_vec();
            io.consume(p + 2);
            return Ok(line);
        }
        if io.avail().len() > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        let n = io.read_more().await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof in line"));
        }
    }
}

// -------------------- request parsing --------------------

#[derive(Clone, Copy, Debug)]
struct Span {
    start: u32,
    end: u32,
}

impl Span {
    #[inline]
    fn new(start: usize, end: usize) -> Self {
        Self { start: start as u32, end: end as u32 }
    }

    #[inline]
    fn bytes<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        &raw[self.start as usize..self.end as usize]
    }

    #[inline]
    fn str<'a>(&self, raw: &'a [u8]) -> &'a str {
        std::str::from_utf8(self.bytes(raw)).unwrap_or("")
    }
}

#[derive(Clone, Copy, Debug)]
struct HeaderSpan {
    name: Span,
    value: Span,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum MethodKind {
    Get,
    Head,
    Post,
    Options,
    Other,
}

const HEAD_INLINE: usize = 512;
const MAX_HEADERS: usize = 128;

struct ParsedReq {
    raw: SmallVec<[u8; HEAD_INLINE]>,
    method: Span,
    method_kind: MethodKind,
    path: Span,
    query: Span,
    host: Span,
    headers: SmallVec<[HeaderSpan; 12]>,
    body: Vec<u8>,
    keep_alive: bool,
    http11: bool,
}

impl ParsedReq {
    #[inline]
    fn method(&self) -> &str {
        self.method.str(&self.raw)
    }

    #[inline]
    fn method_kind(&self) -> MethodKind {
        self.method_kind
    }

    #[inline]
    fn path(&self) -> &str {
        let s = self.path.str(&self.raw);
        if s.is_empty() { "/" } else { s }
    }

    #[inline]
    fn query(&self) -> &str {
        self.query.str(&self.raw)
    }

    #[inline]
    fn host(&self) -> &str {
        self.host.str(&self.raw)
    }

    #[inline]
    fn header_bytes(&self, name: &[u8]) -> Option<&[u8]> {
        for h in &self.headers {
            if h.name.bytes(&self.raw).eq_ignore_ascii_case(name) {
                return Some(h.value.bytes(&self.raw));
            }
        }
        None
    }

    #[inline]
    fn header_str(&self, name: &str) -> Option<&str> {
        self.header_bytes(name.as_bytes()).and_then(|b| std::str::from_utf8(b).ok())
    }

    #[inline]
    fn has_header(&self, name: &str) -> bool {
        self.header_bytes(name.as_bytes()).is_some()
    }

    fn header_contains_ci(&self, name: &str, token: &str) -> bool {
        let token = token.as_bytes();
        for h in &self.headers {
            if !h.name.bytes(&self.raw).eq_ignore_ascii_case(name.as_bytes()) {
                continue;
            }
            for part in h.value.bytes(&self.raw).split(|&b| b == b',') {
                if part.trim_ascii().eq_ignore_ascii_case(token) {
                    return true;
                }
            }
        }
        false
    }

    fn headers_iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
        let raw = &self.raw;
        self.headers.iter().map(move |h| (h.name.bytes(raw), h.value.bytes(raw)))
    }
}

#[inline]
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

async fn read_request(io: &mut ConnIo) -> Result<Option<ParsedReq>, String> {
    loop {
        if find_header_end(io.avail()).is_some() {
            break;
        }
        if io.avail().len() > 64 * 1024 {
            return Err("request headers too large".into());
        }
        let n = io.read_more().await.map_err(|e| format!("read request: {e}"))?;
        if n == 0 {
            if io.avail().is_empty() {
                return Ok(None);
            }
            return Err("unexpected eof in headers".into());
        }
    }
    let head_end = find_header_end(io.avail()).unwrap();
    let mut raw: SmallVec<[u8; HEAD_INLINE]> = SmallVec::with_capacity(head_end);
    raw.extend_from_slice(&io.avail()[..head_end]);
    io.consume(head_end + 4);

    let first_crlf = find_crlf(&raw).ok_or_else(|| "malformed request line".to_string())?;
    let mut pos = 0usize;
    let skip_ws = |p: &mut usize| {
        while *p < first_crlf && (raw[*p] == b' ' || raw[*p] == b'\t') {
            *p += 1;
        }
    };
    skip_ws(&mut pos);
    let m_start = pos;
    while pos < first_crlf && raw[pos] != b' ' && raw[pos] != b'\t' {
        pos += 1;
    }
    let m_end = pos;
    if m_start == m_end {
        return Err("missing method".into());
    }
    skip_ws(&mut pos);
    let t_start = pos;
    while pos < first_crlf && raw[pos] != b' ' && raw[pos] != b'\t' {
        pos += 1;
    }
    let t_end = pos;
    if t_start == t_end {
        return Err("missing target".into());
    }
    skip_ws(&mut pos);
    let v_start = pos;
    while pos < first_crlf && raw[pos] != b' ' && raw[pos] != b'\t' {
        pos += 1;
    }
    let v_end = pos;
    let http11 = raw[v_start..v_end].eq_ignore_ascii_case(b"HTTP/1.1");

    // Normalize method to uppercase in place so the stored span is canonical.
    for b in &mut raw[m_start..m_end] {
        b.make_ascii_uppercase();
    }
    let method_bytes = &raw[m_start..m_end];
    let method_kind = match method_bytes {
        b"GET" => MethodKind::Get,
        b"HEAD" => MethodKind::Head,
        b"POST" => MethodKind::Post,
        b"OPTIONS" => MethodKind::Options,
        _ => MethodKind::Other,
    };

    // Request target: origin-form, or absolute-form (http://host/path?query).
    let target = &raw[t_start..t_end];
    let mut path_start = t_start;
    let mut path_end = t_end;
    let mut query_start = t_end;
    let mut query_end = t_end;
    let mut authority: Option<Span> = None;
    let abs_scheme_len = if target.starts_with(b"http://") {
        Some(7)
    } else if target.starts_with(b"https://") {
        Some(8)
    } else {
        None
    };
    if let Some(slen) = abs_scheme_len {
        let auth_start = t_start + slen;
        let mut auth_end = auth_start;
        while auth_end < t_end && raw[auth_end] != b'/' && raw[auth_end] != b'?' {
            auth_end += 1;
        }
        authority = Some(Span::new(auth_start, auth_end));
        path_start = auth_end;
        if auth_end < t_end && raw[auth_end] == b'/' {
            path_end = t_end;
            if let Some(q) = memchr::memchr(b'?', &raw[auth_end..t_end]) {
                let qpos = auth_end + q;
                path_end = qpos;
                query_start = qpos + 1;
                query_end = t_end;
            }
        } else if auth_end < t_end && raw[auth_end] == b'?' {
            path_start = auth_end;
            path_end = auth_end;
            query_start = auth_end + 1;
            query_end = t_end;
        } else {
            path_start = auth_end;
            path_end = auth_end;
        }
    } else if let Some(q) = memchr::memchr(b'?', target) {
        let qpos = t_start + q;
        path_end = qpos;
        query_start = qpos + 1;
        query_end = t_end;
    }

    let mut headers: SmallVec<[HeaderSpan; 12]> = SmallVec::new();
    let mut line_start = first_crlf + 2;
    while line_start < raw.len() {
        let line_end = find_crlf(&raw[line_start..]).map(|i| line_start + i).unwrap_or(raw.len());
        let line = &raw[line_start..line_end];
        if !line.is_empty() {
            let colon = memchr::memchr(b':', line).ok_or_else(|| "malformed header".to_string())?;
            let mut n_start = 0;
            let mut n_end = colon;
            while n_start < n_end && (line[n_start] == b' ' || line[n_start] == b'\t') {
                n_start += 1;
            }
            while n_end > n_start && (line[n_end - 1] == b' ' || line[n_end - 1] == b'\t') {
                n_end -= 1;
            }
            if n_start == n_end || !line[n_start..n_end].iter().all(|&b| is_token_byte(b)) {
                return Err("bad header name".into());
            }
            let mut v_start = colon + 1;
            let mut v_end = line.len();
            while v_start < v_end && (line[v_start] == b' ' || line[v_start] == b'\t') {
                v_start += 1;
            }
            while v_end > v_start && (line[v_end - 1] == b' ' || line[v_end - 1] == b'\t') {
                v_end -= 1;
            }
            if line[v_start..v_end].iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                return Err("bad header value".into());
            }
            if headers.len() >= MAX_HEADERS {
                return Err("too many headers".into());
            }
            headers.push(HeaderSpan {
                name: Span::new(line_start + n_start, line_start + n_end),
                value: Span::new(line_start + v_start, line_start + v_end),
            });
        }
        if line_end >= raw.len() {
            break;
        }
        line_start = line_end + 2;
    }
    if line_start == raw.len() && raw.len() >= 2 && raw[raw.len() - 2] != b'\r' {
        // Header section ended without a terminating CRLF pair (empty header section after request line is valid).
    }

    let mut host = authority.unwrap_or_else(|| Span::new(0, 0));
    for h in &headers {
        if h.name.bytes(&raw).eq_ignore_ascii_case(b"host") {
            host = h.value;
            break;
        }
    }
    let mut req = ParsedReq {
        raw,
        method: Span::new(m_start, m_end),
        method_kind,
        path: Span::new(path_start, path_end),
        query: Span::new(query_start, query_end),
        host,
        headers,
        body: Vec::new(),
        keep_alive: http11,
        http11,
    };

    let transfer_chunked = req.header_contains_ci("transfer-encoding", "chunked");
    let content_length = req
        .header_str("content-length")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let has_expect_100 = req
        .header_str("expect")
        .map(|v| v.to_ascii_lowercase().contains("100-continue"))
        .unwrap_or(false);
    if has_expect_100 && (transfer_chunked || content_length > 0) {
        io.write_vec(b"HTTP/1.1 100 Continue\r\n\r\n".to_vec())
            .await
            .map_err(|e| format!("write 100 continue: {e}"))?;
    }
    const MAX_BODY: u64 = 64 * 1024 * 1024;
    if transfer_chunked {
        loop {
            let line = read_line(io).await.map_err(|e| format!("chunk line: {e}"))?;
            let line_s = String::from_utf8_lossy(&line);
            let hex = line_s.split(';').next().unwrap_or("").trim();
            let size = u64::from_str_radix(hex, 16).map_err(|_| "bad chunk size".to_string())?;
            if size == 0 {
                loop {
                    let trailer = read_line(io).await.map_err(|e| format!("trailer: {e}"))?;
                    if trailer.is_empty() {
                        break;
                    }
                }
                break;
            }
            if req.body.len() as u64 + size > MAX_BODY {
                return Err("request body too large".into());
            }
            let old = req.body.len();
            req.body.resize(old + size as usize, 0);
            read_exact_into(io, &mut req.body[old..]).await.map_err(|e| format!("chunk body: {e}"))?;
            let crlf = read_exact_vec(io, 2).await.map_err(|e| format!("chunk crlf: {e}"))?;
            if crlf != b"\r\n" {
                return Err("bad chunk terminator".into());
            }
        }
    } else if content_length > 0 {
        if content_length > MAX_BODY {
            return Err("request body too large".into());
        }
        req.body.resize(content_length as usize, 0);
        read_exact_into(io, &mut req.body[..]).await.map_err(|e| format!("request body: {e}"))?;
    }
    req.keep_alive = if http11 {
        !req.header_contains_ci("connection", "close")
    } else {
        req.header_contains_ci("connection", "keep-alive")
    };
    Ok(Some(req))
}

// -------------------- response helpers --------------------

pub(crate) fn reason(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        425 => "Too Early",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "OK",
    }
}

fn build_response_head(status: u16, headers: &[(String, String)], keep_alive: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", status, reason(status)).as_bytes());
    for (k, v) in headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if keep_alive {
        out.extend_from_slice(b"Connection: keep-alive\r\n");
    } else {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn cors_extra(sub: &SubRule) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if sub.enable_cors {
        v.push(("Access-Control-Allow-Origin".into(), sub.cors_origin.clone()));
        v.push(("Access-Control-Allow-Methods".into(), sub.cors_methods.clone()));
        v.push(("Access-Control-Allow-Headers".into(), "*".into()));
    }
    v
}

async fn send_simple(
    io: &mut ConnIo,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra: &[(String, String)],
    head_only: bool,
    keep_alive: bool,
) -> io::Result<()> {
    let mut headers = Vec::with_capacity(2 + extra.len());
    headers.push(("Content-Type".into(), content_type.to_string()));
    headers.push(("Content-Length".into(), body.len().to_string()));
    headers.extend_from_slice(extra);
    let mut out = build_response_head(status, &headers, keep_alive);
    if !head_only {
        out.extend_from_slice(body);
    }
    io.write_vec(out).await
}

async fn send_with_headers(
    io: &mut ConnIo,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
    head_only: bool,
    keep_alive: bool,
) -> io::Result<()> {
    let mut out = build_response_head(status, headers, keep_alive);
    if !head_only {
        out.extend_from_slice(body);
    }
    io.write_vec(out).await
}

async fn send_error(
    io: &mut ConnIo,
    status: u16,
    msg: &str,
    keep_alive: bool,
) -> io::Result<()> {
    send_simple(
        io,
        status,
        "text/plain; charset=utf-8",
        msg.as_bytes(),
        &[],
        false,
        keep_alive,
    )
    .await
}

// -------------------- metrics / guards --------------------

struct RequestGuard<'a> {
    rule: &'a Counters,
    sub: &'a Counters,
}

impl<'a> RequestGuard<'a> {
    fn new(rule: &'a Counters, sub: &'a Counters) -> Self {
        rule.active_connections.fetch_add(1, Ordering::Relaxed);
        rule.connections.fetch_add(1, Ordering::Relaxed);
        sub.active_connections.fetch_add(1, Ordering::Relaxed);
        sub.connections.fetch_add(1, Ordering::Relaxed);
        Self { rule, sub }
    }
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        self.rule.active_connections.fetch_sub(1, Ordering::Relaxed);
        self.sub.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

fn record_status(rule: &CompiledRule, sub: Option<&SubRule>, status: u16) {
    crate::metrics::record_status(&rule.counters, status);
    if let Some(s) = sub {
        crate::metrics::record_status(&s.counters, status);
    }
}

fn add_traffic_in(ctx: &ProxyCtx, rule: &CompiledRule, sub: &SubRule, n: u64) {
    if n == 0 {
        return;
    }
    rule.counters.traffic_in.fetch_add(n, Ordering::Relaxed);
    sub.rule_counters.traffic_in.fetch_add(n, Ordering::Relaxed);
    sub.counters.traffic_in.fetch_add(n, Ordering::Relaxed);
    ctx.metrics.global.traffic_in.fetch_add(n, Ordering::Relaxed);
}

fn add_traffic_out(ctx: &ProxyCtx, rule: &CompiledRule, sub: &SubRule, n: u64) {
    if n == 0 {
        return;
    }
    rule.counters.traffic_out.fetch_add(n, Ordering::Relaxed);
    sub.rule_counters.traffic_out.fetch_add(n, Ordering::Relaxed);
    sub.counters.traffic_out.fetch_add(n, Ordering::Relaxed);
    ctx.metrics.global.traffic_out.fetch_add(n, Ordering::Relaxed);
}

fn client_ip_from_req(req: &ParsedReq, peer: SocketAddr) -> String {
    for h in ["cf-connecting-ip", "ali-real-client-ip", "eo-connecting-ip", "x-real-ip", "x-forwarded-for"] {
        if let Some(v) = req.header_str(h) {
            let first = v.split(',').next().unwrap_or("").trim();
            if !first.is_empty() {
                return first.to_string();
            }
        }
    }
    peer.ip().to_string()
}

// -------------------- auth --------------------

fn basic_auth_ok(req: &ParsedReq, sub: &SubRule, ctx: &ProxyCtx) -> bool {
    let users = handler::auth_lines(sub, ctx);
    let Some(header) = req.header_str("authorization") else {
        return false;
    };
    let b64 = match header.strip_prefix("Basic ").or_else(|| header.strip_prefix("basic ")) {
        Some(b) => b.trim(),
        None => return false,
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64) else {
        return false;
    };
    let text = String::from_utf8_lossy(&decoded);
    let Some((u, p)) = text.split_once(':') else {
        return false;
    };
    users.iter().any(|(au, ap)| au == u && ap == p)
}

struct WebAuthReject {
    status: u16,
    content_type: &'static str,
    body: String,
    extra: Vec<(String, String)>,
}

fn webauth_check(req: &ParsedReq, sub: &SubRule, ctx: &ProxyCtx) -> Option<WebAuthReject> {
    let cookie_name = "lucky_webauth";
    let prefix = {
        let p = sub.other_str("WebAuthPathPrefix");
        if p.is_empty() {
            "/__6c75636b79_webauth__".to_string()
        } else {
            p.to_string()
        }
    };
    if let Some(raw_cookie) = req.header_str("cookie") {
        for pair in raw_cookie.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k == cookie_name {
                    if let Some(s) = ctx.webauth_sessions.get(v) {
                        if s.sub_key == sub.key && s.expires > crate::util::now_unix() as i64 {
                            return None;
                        }
                    }
                }
            }
        }
    }
    let users = handler::auth_lines(sub, ctx);
    if req.path().starts_with(&prefix) {
        if req.method_kind() == MethodKind::Post {
            let text = String::from_utf8_lossy(&req.body);
            let mut user = String::new();
            let mut pass = String::new();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                user = v
                    .get("username")
                    .or_else(|| v.get("account"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                pass = v.get("password").and_then(|x| x.as_str()).unwrap_or("").to_string();
            } else {
                for pair in text.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let v = percent_encoding::percent_decode_str(v).decode_utf8_lossy().to_string();
                        if k == "username" || k == "account" {
                            user = v;
                        } else if k == "password" {
                            pass = v;
                        }
                    }
                }
            }
            let valid = users.iter().any(|(u, p)| u == &user && p == &pass);
            if valid {
                let token = crate::util::random_key(32);
                ctx.webauth_sessions.insert(
                    token.clone(),
                    handler::WebAuthSession {
                        sub_key: sub.key.clone(),
                        user,
                        expires: crate::util::now_unix() as i64 + 3600 * 12,
                        ..Default::default()
                    },
                );
                return Some(WebAuthReject {
                    status: 302,
                    content_type: "text/plain; charset=utf-8",
                    body: String::new(),
                    extra: vec![
                        ("Location".into(), "/".into()),
                        (
                            "Set-Cookie".into(),
                            format!("{cookie_name}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200"),
                        ),
                        ("Cache-Control".into(), "no-store".into()),
                    ],
                });
            }
            return Some(WebAuthReject {
                status: 401,
                content_type: "text/html; charset=utf-8",
                body: "<h3>Invalid credentials</h3>".into(),
                extra: Vec::new(),
            });
        }
        let html = format!(
            "<!doctype html><html><head><meta charset=utf-8><title>Lucky WebAuth</title></head><body><h3>Sign in</h3><form method=post action=\"{prefix}\"><input name=username placeholder=Username><input name=password type=password placeholder=Password><button type=submit>Login</button></form></body></html>"
        );
        return Some(WebAuthReject {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: html,
            extra: Vec::new(),
        });
    }
    Some(WebAuthReject {
        status: 401,
        content_type: "text/html; charset=utf-8",
        body: format!(
            "<!doctype html><html><body><h3>Authentication required</h3><a href=\"{prefix}\">Sign in</a></body></html>"
        ),
        extra: Vec::new(),
    })
}

// -------------------- connection loop --------------------

struct ConnAction {
    status: u16,
    keep_alive: bool,
}

async fn handle_conn(
    stream: TcpStream,
    peer: SocketAddr,
    handle: Arc<ArcSwap<CompiledRule>>,
    ctx: Arc<ProxyCtx>,
    pool: UpstreamPool,
    _key: String,
) {
    let mut io = ConnIo::new(stream);
    loop {
        let req = match read_request(&mut io).await {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(e) => {
                let _ = send_error(&mut io, 400, &format!("bad request: {e}"), false).await;
                break;
            }
        };
        let rule_guard = handle.load();
        let rule = rule_guard.as_ref();
        ctx.metrics.global.requests.fetch_add(1, Ordering::Relaxed);
        let keep_req = req.keep_alive;
        let sub = match rule.select(req.host(), req.path()) {
            Some(s) => s,
            None => {
                let body = serde_json::json!({"error": "no matching web service rule", "rule": rule.name}).to_string();
                let st = 404u16;
                if send_simple(
                    &mut io,
                    st,
                    "application/json; charset=utf-8",
                    body.as_bytes(),
                    &[],
                    false,
                    keep_req,
                )
                .await
                .is_err()
                {
                    break;
                }
                record_status(rule, None, st);
                if !keep_req {
                    break;
                }
                continue;
            }
        };
        let _guard = RequestGuard::new(&rule.counters, &sub.counters);
        let ctx_ref = ctx.as_ref();
        // Websocket / other protocol upgrade: take ownership of the client stream for the tunnel.
        if is_proxy_type(&sub.ws_type) && req.has_header("upgrade") {
            let status = ws_proxy_owned(io, req, sub, ctx_ref).await;
            record_status(rule, Some(sub), status);
            break;
        }
        match handle_request(&mut io, req, rule, sub, ctx_ref, &pool, peer).await {
            Ok(action) => {
                record_status(rule, Some(sub), action.status);
                if !action.keep_alive {
                    break;
                }
            }
            Err(e) => {
                debug!("io_uring connection error: {e}");
                break;
            }
        }
    }
}

async fn handle_request(
    io: &mut ConnIo,
    req: ParsedReq,
    rule: &CompiledRule,
    sub: &SubRule,
    ctx: &ProxyCtx,
    pool: &UpstreamPool,
    peer: SocketAddr,
) -> io::Result<ConnAction> {
    let head_only = req.method_kind() == MethodKind::Head;
    // 1. IP filter
    let mut ip_cache: Option<String> = None;
    if rule.ip_filter_active {
        let ip = client_ip_from_req(&req, peer);
        if let Some(blocked) = handler::check_ip_filter(ctx, rule, &ip) {
            let body = serde_json::json!({"error":"forbidden","reason":blocked,"ip":ip}).to_string();
            send_simple(
                io,
                403,
                "application/json; charset=utf-8",
                body.as_bytes(),
                &[],
                head_only,
                req.keep_alive,
            )
            .await?;
            return Ok(ConnAction { status: 403, keep_alive: req.keep_alive });
        }
        ip_cache = Some(ip);
    }
    // 2. UA filter
    if let Some(filter) = &sub.ua_filter {
        let ua = req.header_str("user-agent").unwrap_or("");
        if let Some(reason) = filter.block_reason(ua) {
            let body = serde_json::json!({"error":"forbidden","reason":reason}).to_string();
            send_simple(
                io,
                403,
                "application/json; charset=utf-8",
                body.as_bytes(),
                &[],
                head_only,
                req.keep_alive,
            )
            .await?;
            return Ok(ConnAction { status: 403, keep_alive: req.keep_alive });
        }
    }
    // 3. Basic auth
    if sub.basic_auth_enabled && !basic_auth_ok(&req, sub, ctx) {
        send_simple(
            io,
            401,
            "text/plain; charset=utf-8",
            b"Unauthorized",
            &[("WWW-Authenticate".into(), "Basic realm=\"Lucky\"".into())],
            head_only,
            req.keep_alive,
        )
        .await?;
        return Ok(ConnAction { status: 401, keep_alive: req.keep_alive });
    }
    // 4. WebAuth
    if sub.webauth_enabled {
        if let Some(rej) = webauth_check(&req, sub, ctx) {
            send_simple(
                io,
                rej.status,
                rej.content_type,
                rej.body.as_bytes(),
                &rej.extra,
                head_only,
                req.keep_alive,
            )
            .await?;
            return Ok(ConnAction { status: rej.status, keep_alive: req.keep_alive });
        }
    }
    // 5. Route by web service type
    match sub.ws_type.as_str() {
        "reverseproxy" | "dynamicTargetPortProxy" | "LuckyPanel" | "LuckyPanelNode" | "LightPanel" => {
            let ip = ip_cache.unwrap_or_else(|| client_ip_from_req(&req, peer));
            proxy_http(io, req, rule, sub, ctx, pool, &ip).await
        }
        "fileServer" => file_server(io, req, sub).await,
        "textoutput" => {
            let dynamic = sub.custom_output_text.contains("{ClientIP}")
                || sub.custom_output_text.contains("{RemoteIP}")
                || sub.custom_output_text.contains("{time}");
            let resp = if dynamic {
                let client_ip = ip_cache.clone().unwrap_or_else(|| client_ip_from_req(&req, peer));
                let body = handler::render_custom_text(&sub.custom_output_text, &client_ip, &peer.ip().to_string());
                let cors = if sub.enable_cors { Some((sub.cors_origin.as_str(), sub.cors_methods.as_str())) } else { None };
                super::build_cached_text_response(sub.text_status, &sub.text_content_type, cors, body.as_bytes(), head_only, req.keep_alive)
            } else if head_only {
                if req.keep_alive { sub.text_resp_head_keep.clone() } else { sub.text_resp_head_close.clone() }
            } else if req.keep_alive {
                sub.text_resp_get_keep.clone()
            } else {
                sub.text_resp_get_close.clone()
            };
            io.write_bytes(resp).await?;
            Ok(ConnAction { status: sub.text_status, keep_alive: req.keep_alive })
        }
        "redirect" => {
            let status = redirect_status(sub);
            let location = redirect_location(sub, req.host(), req.path(), req.query());
            let mut extra = vec![
                ("Location".into(), location),
                ("Cache-Control".into(), "no-store".into()),
            ];
            extra.extend(cors_extra(sub));
            send_simple(io, status, "text/plain; charset=utf-8", b"", &extra, head_only, req.keep_alive).await?;
            Ok(ConnAction { status, keep_alive: req.keep_alive })
        }
        other => {
            let msg = format!("unsupported web service type: {other}");
            send_simple(
                io,
                502,
                "text/plain; charset=utf-8",
                msg.as_bytes(),
                &[],
                head_only,
                req.keep_alive,
            )
            .await?;
            Ok(ConnAction { status: 502, keep_alive: req.keep_alive })
        }
    }
}

fn redirect_status(sub: &SubRule) -> u16 {
    sub.other()
        .and_then(|o| o.get("RedirectType"))
        .or_else(|| sub.raw.get("RedirectType"))
        .and_then(|v| {
            v.as_str()
                .and_then(|s| s.parse::<u16>().ok())
                .or_else(|| v.as_u64().map(|n| n as u16))
        })
        .unwrap_or(302)
}

fn redirect_location(sub: &SubRule, host: &str, path: &str, query: &str) -> String {
    let target = if !sub.custom_output_text.trim().is_empty() {
        sub.custom_output_text.clone()
    } else {
        sub.locations
            .first()
            .cloned()
            .or_else(|| sub.other().and_then(|o| o.get("RedirectURL")).and_then(|v| v.as_str()).map(|s| s.to_string()))
            .or_else(|| sub.raw.get("RedirectURL").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .unwrap_or_default()
    };
    let scheme = "http";
    let request_uri = if query.is_empty() { path.to_string() } else { format!("{path}?{query}") };
    let mut location = target
        .replace("$scheme", scheme)
        .replace("${scheme}", scheme)
        .replace("$host", host)
        .replace("${host}", host)
        .replace("$request_uri", &request_uri)
        .replace("${request_uri}", &request_uri)
        .replace("$uri", path)
        .replace("${uri}", path);
    if location.is_empty() {
        location = "/".to_string();
    }
    if !location.contains('$') && !location.contains("://") && !location.starts_with('/') {
        location = format!("{scheme}://{location}");
    }
    if !location.contains('$') && target.ends_with('/') && path != "/" {
        location = format!("{}{}", location.trim_end_matches('/'), path);
        if !query.is_empty() {
            location.push('?');
            location.push_str(query);
        }
    }
    location
}

// -------------------- file server --------------------

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_BENEATH: u64 = 0x10;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

enum BeneathOpen {
    File(std::fs::File),
    NotFound,
    Forbidden,
    Unsupported,
    Other(io::Error),
}

/// Open `rel` beneath the already-open root directory with openat2(2),
/// resolving symlinks only inside the root (RESOLVE_BENEATH) and never
/// following magic links. Falls back to the canonicalize path on kernels
/// without openat2 (ENOSYS/EINVAL).
fn open_beneath(root: &std::fs::File, rel: &str) -> BeneathOpen {
    let rel = rel.trim_start_matches('/');
    let rel = if rel.is_empty() { "." } else { rel };
    let Ok(rel_c) = std::ffi::CString::new(rel) else {
        return BeneathOpen::NotFound;
    };
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: openat2 reads the path and open_how struct we pass; size matches.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            rel_c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if rc >= 0 {
        // SAFETY: openat2 returned a fresh owned fd.
        return BeneathOpen::File(unsafe { std::fs::File::from_raw_fd(rc as i32) });
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOSYS | libc::EINVAL | libc::E2BIG) => BeneathOpen::Unsupported,
        Some(libc::ENOENT | libc::ENOTDIR) => BeneathOpen::NotFound,
        Some(libc::EXDEV | libc::ELOOP | libc::EACCES | libc::EPERM) => BeneathOpen::Forbidden,
        _ => BeneathOpen::Other(err),
    }
}

async fn file_server(io: &mut ConnIo, req: ParsedReq, sub: &SubRule) -> io::Result<ConnAction> {
    let head_only = req.method_kind() == MethodKind::Head;
    let Some(root) = &sub.file_root else {
        send_simple(
            io,
            404,
            "text/plain; charset=utf-8",
            b"file server root not configured",
            &[],
            head_only,
            req.keep_alive,
        )
        .await?;
        return Ok(ConnAction { status: 404, keep_alive: req.keep_alive });
    };
    let req_path = req.path();
    let needs_norm = req_path.contains('%') || req_path.contains("..") || req_path.contains("//") || req_path.contains("/./");
    let rel_owned;
    let rel: &str = if needs_norm {
        let decoded = percent_encoding::percent_decode_str(req_path).decode_utf8_lossy().to_string();
        rel_owned = crate::util::normalize_path(&decoded);
        &rel_owned
    } else {
        req_path
    };
    for line in &sub.file_forbidden {
        if rel.starts_with(line.as_str()) {
            send_simple(
                io,
                403,
                "text/plain; charset=utf-8",
                b"forbidden path",
                &[],
                head_only,
                req.keep_alive,
            )
            .await?;
            return Ok(ConnAction { status: 403, keep_alive: req.keep_alive });
        }
    }
    let joined = root.join(rel.trim_start_matches('/'));
    let root_canon_owned;
    let root_canon: &Path = match &sub.file_root_canon {
        Some(c) => c.as_path(),
        None => {
            root_canon_owned = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            root_canon_owned.as_path()
        }
    };
    // Fast path: openat2 beneath the pre-opened root directory, no canonicalize(2).
    if let Some(root_dir) = &sub.file_root_dir {
        match open_beneath(root_dir, rel) {
            BeneathOpen::File(file) => {
                let meta = match file.metadata() {
                    Ok(m) => m,
                    Err(_) => {
                        send_simple(io, 404, "text/plain; charset=utf-8", b"not found", &[], head_only, req.keep_alive).await?;
                        return Ok(ConnAction { status: 404, keep_alive: req.keep_alive });
                    }
                };
                if !meta.is_dir() {
                    let ct = file_content_type(Path::new(rel));
                    return serve_file(io, req, sub, ct, file, meta).await;
                }
                // Directory: fall through to path-based index/listing logic.
            }
            BeneathOpen::NotFound => {
                send_simple(io, 404, "text/plain; charset=utf-8", b"not found", &[], head_only, req.keep_alive).await?;
                return Ok(ConnAction { status: 404, keep_alive: req.keep_alive });
            }
            BeneathOpen::Forbidden => {
                send_simple(io, 403, "text/plain; charset=utf-8", b"forbidden", &[], head_only, req.keep_alive).await?;
                return Ok(ConnAction { status: 403, keep_alive: req.keep_alive });
            }
            BeneathOpen::Other(e) => {
                let msg = format!("open failed: {e}");
                send_simple(io, 500, "text/plain; charset=utf-8", msg.as_bytes(), &[], head_only, req.keep_alive).await?;
                return Ok(ConnAction { status: 500, keep_alive: req.keep_alive });
            }
            BeneathOpen::Unsupported => {}
        }
    }
    let canon = match std::fs::canonicalize(&joined) {
        Ok(p) => p,
        Err(_) => {
            send_simple(io, 404, "text/plain; charset=utf-8", b"not found", &[], head_only, req.keep_alive).await?;
            return Ok(ConnAction { status: 404, keep_alive: req.keep_alive });
        }
    };
    if !canon.starts_with(root_canon) {
        send_simple(io, 403, "text/plain; charset=utf-8", b"forbidden", &[], head_only, req.keep_alive).await?;
        return Ok(ConnAction { status: 403, keep_alive: req.keep_alive });
    }
    let file = match std::fs::File::open(&canon) {
        Ok(f) => f,
        Err(e) => {
            let msg = format!("open failed: {e}");
            send_simple(io, 500, "text/plain; charset=utf-8", msg.as_bytes(), &[], head_only, req.keep_alive).await?;
            return Ok(ConnAction { status: 500, keep_alive: req.keep_alive });
        }
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(_) => {
            send_simple(io, 404, "text/plain; charset=utf-8", b"not found", &[], head_only, req.keep_alive).await?;
            return Ok(ConnAction { status: 404, keep_alive: req.keep_alive });
        }
    };
    if meta.is_dir() {
        for idx in &sub.file_index_names {
            let candidate = canon.join(idx);
            if let Ok(m) = std::fs::metadata(&candidate) {
                if m.is_file() {
                    if let Ok(f) = std::fs::File::open(&candidate) {
                        let ct = file_content_type(&candidate);
                        return serve_file(io, req, sub, ct, f, m).await;
                    }
                }
            }
        }
        if !sub.file_show_dir {
            send_simple(
                io,
                403,
                "text/plain; charset=utf-8",
                b"directory listing disabled",
                &[],
                head_only,
                req.keep_alive,
            )
            .await?;
            return Ok(ConnAction { status: 403, keep_alive: req.keep_alive });
        }
        let mut html = String::from("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Index of ");
        html.push_str(&html_escape(req_path));
        html.push_str("</title></head><body><h1>Index of ");
        html.push_str(&html_escape(req_path));
        html.push_str("</h1><ul>");
        if req_path != "/" {
            html.push_str("<li><a href=\"../\">../</a></li>");
        }
        let rd = match std::fs::read_dir(&canon) {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("read dir: {e}");
                send_simple(io, 500, "text/plain; charset=utf-8", msg.as_bytes(), &[], head_only, req.keep_alive).await?;
                return Ok(ConnAction { status: 500, keep_alive: req.keep_alive });
            }
        };
        let mut entries = Vec::new();
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if sub.file_hide_patterns.iter().any(|p| name == *p || glob_match(p, &name)) {
                continue;
            }
            let is_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
            entries.push((name, is_dir));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, is_dir) in entries {
            let suffix = if is_dir { "/" } else { "" };
            let href = format!(
                "{}{}",
                percent_encoding::utf8_percent_encode(&name, percent_encoding::NON_ALPHANUMERIC),
                suffix
            );
            html.push_str(&format!(
                "<li><a href=\"{}\">{}{}</a></li>",
                href,
                html_escape(&name),
                suffix
            ));
        }
        html.push_str("</ul></body></html>");
        let mut extra = vec![("Cache-Control".into(), "no-cache".into())];
        extra.extend(cors_extra(sub));
        send_simple(
            io,
            200,
            "text/html; charset=utf-8",
            html.as_bytes(),
            &extra,
            head_only,
            req.keep_alive,
        )
        .await?;
        return Ok(ConnAction { status: 200, keep_alive: req.keep_alive });
    }
    let ct = file_content_type(&canon);
    serve_file(io, req, sub, ct, file, meta).await
}

fn glob_match(pattern: &str, name: &str) -> bool {
    if let Ok(g) = globset::Glob::new(pattern) {
        return g.compile_matcher().is_match(name);
    }
    false
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn file_content_type(path: &Path) -> &'static str {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if ext.eq_ignore_ascii_case("bin") || ext.is_empty() {
        "application/octet-stream"
    } else if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
        "text/html; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("css") {
        "text/css; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs") {
        "application/javascript; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("json") {
        "application/json; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("svg") {
        "image/svg+xml"
    } else if ext.eq_ignore_ascii_case("png") {
        "image/png"
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        "image/jpeg"
    } else if ext.eq_ignore_ascii_case("gif") {
        "image/gif"
    } else if ext.eq_ignore_ascii_case("webp") {
        "image/webp"
    } else if ext.eq_ignore_ascii_case("ico") {
        "image/x-icon"
    } else if ext.eq_ignore_ascii_case("txt") {
        "text/plain; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("xml") {
        "application/xml"
    } else if ext.eq_ignore_ascii_case("pdf") {
        "application/pdf"
    } else if ext.eq_ignore_ascii_case("wasm") {
        "application/wasm"
    } else if ext.eq_ignore_ascii_case("woff2") {
        "font/woff2"
    } else {
        "application/octet-stream"
    }
}

#[allow(clippy::too_many_arguments)]
fn write_file_response_head(
    out: &mut Vec<u8>,
    status: u16,
    content_type: &str,
    length: u64,
    etag: &str,
    partial: bool,
    start: u64,
    end: u64,
    total_len: u64,
    modified: Option<std::time::SystemTime>,
    sub: &SubRule,
    keep_alive: bool,
) {
    use std::io::Write;
    let _ = write!(
        out,
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nETag: {}\r\n",
        status,
        reason(status),
        content_type,
        length,
        etag
    );
    if partial {
        let _ = write!(out, "Content-Range: bytes {start}-{end}/{total_len}\r\n");
    }
    if let Some(m) = modified {
        if let Ok(dt) = m.duration_since(std::time::UNIX_EPOCH) {
            let st = std::time::UNIX_EPOCH + dt;
            let _ = write!(out, "Last-Modified: {}\r\n", httpdate::fmt_http_date(st));
        }
    }
    if sub.enable_cors {
        let _ = write!(
            out,
            "Access-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Methods: {}\r\nAccess-Control-Allow-Headers: *\r\n",
            sub.cors_origin, sub.cors_methods
        );
    }
    if keep_alive {
        out.extend_from_slice(b"Connection: keep-alive\r\n");
    } else {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

async fn serve_file(
    io: &mut ConnIo,
    req: ParsedReq,
    sub: &SubRule,
    content_type: &'static str,
    mut file: std::fs::File,
    meta: std::fs::Metadata,
) -> io::Result<ConnAction> {
    const SENDFILE_MIN_BODY: u64 = 4 * 1024;
    let head_only = req.method_kind() == MethodKind::Head;
    let len = meta.len();
    let modified = meta.modified().ok();
    let etag = format!(
        "\"{:x}-{:x}\"",
        modified
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0),
        len
    );
    if let Some(inm) = req.header_str("if-none-match") {
        if inm.trim() == etag {
            let headers = vec![
                ("ETag".into(), etag.clone()),
                ("Content-Length".into(), "0".into()),
            ];
            send_with_headers(io, 304, &headers, b"", true, req.keep_alive).await?;
            return Ok(ConnAction { status: 304, keep_alive: req.keep_alive });
        }
    }
    let range = req.header_str("range");
    let mut start = 0u64;
    let mut end = len.saturating_sub(1);
    let mut partial = false;
    if let Some(r) = range {
        if let Some(spec) = r.strip_prefix("bytes=") {
            let first = spec.split(',').next().unwrap_or("");
            if let Some((a, b)) = first.split_once('-') {
                if a.is_empty() {
                    if let Ok(suffix) = b.parse::<u64>() {
                        start = len.saturating_sub(suffix);
                    }
                } else if let Ok(s) = a.parse::<u64>() {
                    start = s;
                    if !b.is_empty() {
                        if let Ok(e) = b.parse::<u64>() {
                            end = e.min(len.saturating_sub(1));
                        }
                    }
                }
                if start >= len || start > end {
                    let extra = vec![("Content-Range".into(), format!("bytes */{len}"))];
                    send_simple(
                        io,
                        416,
                        "text/plain",
                        b"range not satisfiable",
                        &extra,
                        head_only,
                        req.keep_alive,
                    )
                    .await?;
                    return Ok(ConnAction { status: 416, keep_alive: req.keep_alive });
                }
                partial = true;
            }
        }
    }
    let length = if len == 0 { 0 } else { end - start + 1 };
    let status = if partial { 206u16 } else { 200u16 };
    io.out.clear();
    write_file_response_head(
        &mut io.out,
        status,
        content_type,
        length,
        &etag,
        partial,
        start,
        end,
        len,
        modified,
        sub,
        req.keep_alive,
    );
    if head_only || length == 0 {
        io.flush_out().await?;
        return Ok(ConnAction { status, keep_alive: req.keep_alive });
    }
    if length >= SENDFILE_MIN_BODY {
        io.send_head_and_file(&file, start, length).await?;
        return Ok(ConnAction { status, keep_alive: req.keep_alive });
    }
    if start > 0 {
        use std::io::{Seek, SeekFrom};
        if let Err(e) = file.seek(SeekFrom::Start(start)) {
            io.out.clear();
            let msg = format!("seek failed: {e}");
            send_simple(io, 500, "text/plain", msg.as_bytes(), &[], head_only, req.keep_alive).await?;
            return Ok(ConnAction { status: 500, keep_alive: req.keep_alive });
        }
    }
    {
        use std::io::Read;
        let base_len = io.out.len();
        let mut limited = (&mut file).take(length);
        if let Err(e) = limited.read_to_end(&mut io.out) {
            io.out.clear();
            let msg = format!("read failed: {e}");
            send_simple(io, 500, "text/plain", msg.as_bytes(), &[], head_only, req.keep_alive).await?;
            return Ok(ConnAction { status: 500, keep_alive: req.keep_alive });
        }
        if io.out.len() - base_len < length as usize {
            io.out.truncate(base_len);
            let _ = io.flush_out().await;
            return Ok(ConnAction { status, keep_alive: false });
        }
    }
    io.flush_out().await?;
    Ok(ConnAction { status, keep_alive: req.keep_alive })
}

// -------------------- reverse proxy --------------------

type UpstreamPool = Rc<RefCell<HashMap<String, Vec<ConnIo>>>>;

fn pick_upstream<'a>(sub: &'a SubRule, ctx: &ProxyCtx) -> Result<&'a CompiledUpstream, String> {
    if sub.proxy_targets.is_empty() {
        return Err("no upstream location configured".into());
    }
    let count = sub.proxy_targets.len();
    let start = if count <= 1 {
        0
    } else {
        let key = format!("{}::{}", sub.rule_key, sub.key);
        let mut entry = ctx.rr.entry(key).or_insert(0);
        let n = *entry;
        *entry = n.wrapping_add(1);
        n as usize
    };
    let mut last_err = String::new();
    for i in 0..count {
        let idx = (start + i) % count;
        match &sub.proxy_targets[idx] {
            Ok(u) => return Ok(u),
            Err(e) => {
                if last_err.is_empty() {
                    last_err = e.clone();
                }
            }
        }
    }
    Err(format!("invalid upstream: {last_err}"))
}

async fn connect_upstream(target: &CompiledUpstream) -> io::Result<ConnIo> {
    let connect_fut = async {
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            TcpStream::connect_addr(SocketAddr::new(ip, target.port)).await
        } else {
            TcpStream::connect((target.host.as_str(), target.port)).await
        }
    };
    let stream = match monoio::time::timeout(Duration::from_secs(10), connect_fut).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "upstream connect timeout")),
    };
    let _ = stream.set_nodelay(true);
    Ok(ConnIo::new(stream))
}

#[inline]
fn is_hop_by_hop_name(name: &[u8]) -> bool {
    const NAMES: [&[u8]; 9] = [
        b"connection",
        b"keep-alive",
        b"proxy-authenticate",
        b"proxy-authorization",
        b"te",
        b"trailer",
        b"transfer-encoding",
        b"upgrade",
        b"proxy-connection",
    ];
    NAMES.iter().any(|n| name.eq_ignore_ascii_case(n))
}

fn build_upstream_request(req: &ParsedReq, sub: &SubRule, target: &CompiledUpstream, client_ip: &str, buf: &mut Vec<u8>) {
    buf.clear();
    buf.extend_from_slice(req.method().as_bytes());
    buf.push(b' ');
    let req_path = req.path();
    if target.base_path.is_empty() || target.base_path == "/" {
        buf.extend_from_slice(req_path.as_bytes());
    } else if req_path == "/" {
        buf.extend_from_slice(target.base_path.as_bytes());
    } else {
        buf.extend_from_slice(target.base_path.as_bytes());
        buf.push(b'/');
        buf.extend_from_slice(req_path.trim_start_matches('/').as_bytes());
    }
    let query = req.query();
    if !query.is_empty() {
        buf.push(b'?');
        buf.extend_from_slice(query.as_bytes());
    }
    buf.extend_from_slice(b" HTTP/1.1\r\n");

    let add_remote = sub.proxy_add_remote_ip_header.as_deref();
    let add_proto = sub.proxy_add_proto_header.as_deref();
    for (name, value) in req.headers_iter() {
        if is_hop_by_hop_name(name)
            || name.eq_ignore_ascii_case(b"content-length")
            || name.eq_ignore_ascii_case(b"host")
            || name.eq_ignore_ascii_case(b"x-forwarded-for")
            || name.eq_ignore_ascii_case(b"x-forwarded-proto")
            || name.eq_ignore_ascii_case(b"x-real-ip")
        {
            continue;
        }
        if add_remote.is_some_and(|k| name.eq_ignore_ascii_case(k.as_bytes()))
            || add_proto.is_some_and(|k| name.eq_ignore_ascii_case(k.as_bytes()))
        {
            continue;
        }
        buf.extend_from_slice(name);
        buf.extend_from_slice(b": ");
        buf.extend_from_slice(value);
        buf.extend_from_slice(b"\r\n");
    }

    buf.extend_from_slice(b"Host: ");
    let host = if !sub.proxy_use_target_host && !req.host().is_empty() {
        req.host()
    } else {
        target.authority.as_str()
    };
    buf.extend_from_slice(host.as_bytes());
    buf.extend_from_slice(b"\r\nX-Forwarded-For: ");
    if let Some(v) = req.header_str("x-forwarded-for") {
        if !v.is_empty() {
            buf.extend_from_slice(v.as_bytes());
            buf.extend_from_slice(b", ");
        }
    }
    buf.extend_from_slice(client_ip.as_bytes());
    buf.extend_from_slice(b"\r\nX-Forwarded-Proto: http\r\nX-Real-IP: ");
    buf.extend_from_slice(client_ip.as_bytes());
    buf.extend_from_slice(b"\r\n");
    if let Some(k) = add_remote {
        buf.extend_from_slice(k.as_bytes());
        buf.extend_from_slice(b": ");
        buf.extend_from_slice(client_ip.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    if let Some(k) = add_proto {
        buf.extend_from_slice(k.as_bytes());
        buf.extend_from_slice(b": http\r\n");
    }
    let content_length = req
        .header_str("content-length")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let has_body = content_length > 0
        || req.has_header("transfer-encoding")
        || !matches!(req.method_kind(), MethodKind::Get | MethodKind::Head | MethodKind::Options);
    if has_body {
        buf.extend_from_slice(b"Content-Length: ");
        let _ = std::io::Write::write_fmt(&mut *buf, format_args!("{}", req.body.len()));
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
    if has_body {
        buf.extend_from_slice(&req.body);
    }
}

async fn read_upstream_head_end(up: &mut ConnIo) -> io::Result<usize> {
    loop {
        if let Some(p) = find_header_end(up.avail()) {
            return Ok(p);
        }
        if up.avail().len() > 128 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "upstream header too large"));
        }
        let n = up.read_more().await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "upstream closed"));
        }
    }
}

fn parse_upstream_status(head: &[u8]) -> Result<(u16, &[u8]), &'static str> {
    let line_end = find_crlf(head).unwrap_or(head.len());
    let line = &head[..line_end];
    let sp1 = memchr::memchr(b' ', line).ok_or("missing status")?;
    let rest = &line[sp1 + 1..];
    let (code_bytes, reason_bytes) = match memchr::memchr(b' ', rest) {
        Some(sp2) => (&rest[..sp2], rest[sp2 + 1..].trim_ascii()),
        None => (rest, &b""[..]),
    };
    let status = std::str::from_utf8(code_bytes)
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("bad status code")?;
    Ok((status, reason_bytes))
}

fn find_head_header<'a>(head: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut pos = memchr::memchr(b'\n', head)? + 1;
    while pos < head.len() {
        let end = find_crlf(&head[pos..]).map(|i| pos + i).unwrap_or(head.len());
        let line = &head[pos..end];
        if let Some(colon) = memchr::memchr(b':', line) {
            if line[..colon].trim_ascii().eq_ignore_ascii_case(name) {
                return Some(line[colon + 1..].trim_ascii());
            }
        }
        if end >= head.len() {
            break;
        }
        pos = end + 2;
    }
    None
}

fn head_header_tokens<'a>(head: &'a [u8], name: &[u8]) -> SmallVec<[&'a [u8]; 4]> {
    let mut tokens: SmallVec<[&'a [u8]; 4]> = SmallVec::new();
    let mut pos = match memchr::memchr(b'\n', head) {
        Some(i) => i + 1,
        None => return tokens,
    };
    while pos < head.len() {
        let end = find_crlf(&head[pos..]).map(|i| pos + i).unwrap_or(head.len());
        let line = &head[pos..end];
        if let Some(colon) = memchr::memchr(b':', line) {
            if line[..colon].trim_ascii().eq_ignore_ascii_case(name) {
                for part in line[colon + 1..].split(|&b| b == b',') {
                    let p = part.trim_ascii();
                    if !p.is_empty() {
                        tokens.push(p);
                    }
                }
            }
        }
        if end >= head.len() {
            break;
        }
        pos = end + 2;
    }
    tokens
}

fn head_has_token(head: &[u8], name: &[u8], token: &[u8]) -> bool {
    head_header_tokens(head, name).iter().any(|t| t.eq_ignore_ascii_case(token))
}

fn build_proxy_response_head(
    out: &mut Vec<u8>,
    sub: &SubRule,
    head: &[u8],
    status: u16,
    reason_bytes: &[u8],
    chunked: bool,
    client_keep: bool,
) {
    out.clear();
    out.extend_from_slice(b"HTTP/1.1 ");
    let _ = std::io::Write::write_fmt(&mut *out, format_args!("{}", status));
    out.push(b' ');
    if reason_bytes.is_empty() {
        out.extend_from_slice(reason(status).as_bytes());
    } else {
        out.extend_from_slice(reason_bytes);
    }
    out.extend_from_slice(b"\r\n");
    let conn_tokens = head_header_tokens(head, b"connection");
    let mut pos = match memchr::memchr(b'\n', head) {
        Some(i) => i + 1,
        None => head.len(),
    };
    while pos < head.len() {
        let end = find_crlf(&head[pos..]).map(|i| pos + i).unwrap_or(head.len());
        let line = &head[pos..end];
        if let Some(colon) = memchr::memchr(b':', line) {
            let name = line[..colon].trim_ascii();
            let drop = is_hop_by_hop_name(name)
                || (chunked && name.eq_ignore_ascii_case(b"content-length"))
                || conn_tokens.iter().any(|t| t.eq_ignore_ascii_case(name));
            if !drop {
                out.extend_from_slice(line);
                out.extend_from_slice(b"\r\n");
            }
        }
        if end >= head.len() {
            break;
        }
        pos = end + 2;
    }
    if chunked {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    if sub.enable_cors {
        out.extend_from_slice(b"Access-Control-Allow-Origin: ");
        out.extend_from_slice(sub.cors_origin.as_bytes());
        out.extend_from_slice(b"\r\nAccess-Control-Allow-Methods: ");
        out.extend_from_slice(sub.cors_methods.as_bytes());
        out.extend_from_slice(b"\r\nAccess-Control-Allow-Headers: *\r\n");
    }
    if client_keep {
        out.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
    } else {
        out.extend_from_slice(b"Connection: close\r\n\r\n");
    }
}

fn take_pooled(pool: &UpstreamPool, key: &str) -> Option<ConnIo> {
    let mut map = pool.borrow_mut();
    map.get_mut(key).and_then(|v| v.pop())
}

fn put_pooled(pool: &UpstreamPool, key: &str, mut up: ConnIo) {
    if !up.is_clean() {
        return;
    }
    up.reset_for_pool();
    let mut map = pool.borrow_mut();
    if let Some(v) = map.get_mut(key) {
        if v.len() < 128 {
            v.push(up);
        }
    } else {
        map.insert(key.to_string(), vec![up]);
    }
}

async fn proxy_http(
    io: &mut ConnIo,
    req: ParsedReq,
    rule: &CompiledRule,
    sub: &SubRule,
    ctx: &ProxyCtx,
    pool: &UpstreamPool,
    client_ip: &str,
) -> io::Result<ConnAction> {
    let target = match pick_upstream(sub, ctx) {
        Ok(t) => t,
        Err(e) => {
            send_simple(
                io,
                502,
                "text/plain; charset=utf-8",
                format!("invalid upstream: {e}").as_bytes(),
                &[],
                false,
                req.keep_alive,
            )
            .await?;
            return Ok(ConnAction { status: 502, keep_alive: req.keep_alive });
        }
    };
    let pool_key = target.pool_key.as_str();
    let mut req_buf = std::mem::take(&mut io.scratch);
    build_upstream_request(&req, sub, target, client_ip, &mut req_buf);
    if !req.body.is_empty() {
        add_traffic_in(ctx, rule, sub, req.body.len() as u64);
    }
    let idempotent = matches!(req.method_kind(), MethodKind::Get | MethodKind::Head | MethodKind::Options);
    let mut up_head: Option<(ConnIo, usize)> = None;
    for attempt in 0..2 {
        let mut up = match take_pooled(pool, pool_key) {
            Some(up) => up,
            None => match connect_upstream(target).await {
                Ok(u) => u,
                Err(e) => {
                    debug!("upstream connect failed: {e}");
                    let msg = "upstream request failed: connect failed";
                    send_simple(io, 502, "text/plain; charset=utf-8", msg.as_bytes(), &[], false, req.keep_alive).await?;
                    io.scratch = req_buf;
                    return Ok(ConnAction { status: 502, keep_alive: req.keep_alive });
                }
            },
        };
        let (wres, returned) = up.write_vec_ret(req_buf).await;
        req_buf = returned;
        if let Err(e) = wres {
            debug!("upstream write failed (attempt {attempt}): {e}");
            drop(up);
            if attempt == 0 && idempotent {
                continue;
            }
            let msg = format!("upstream request failed: {e}");
            send_simple(io, 502, "text/plain; charset=utf-8", msg.as_bytes(), &[], false, req.keep_alive).await?;
            io.scratch = req_buf;
            return Ok(ConnAction { status: 502, keep_alive: req.keep_alive });
        }
        match read_upstream_head_end(&mut up).await {
            Ok(end) => {
                up_head = Some((up, end));
                break;
            }
            Err(e) => {
                debug!("upstream read failed (attempt {attempt}): {e}");
                drop(up);
                if attempt == 0 && idempotent {
                    continue;
                }
                let msg = format!("upstream request failed: {e}");
                send_simple(io, 502, "text/plain; charset=utf-8", msg.as_bytes(), &[], false, req.keep_alive).await?;
                io.scratch = req_buf;
                return Ok(ConnAction { status: 502, keep_alive: req.keep_alive });
            }
        }
    }
    io.scratch = req_buf;
    let Some((mut up, head_end)) = up_head else {
        send_simple(io, 502, "text/plain; charset=utf-8", b"upstream failed", &[], false, req.keep_alive).await?;
        return Ok(ConnAction { status: 502, keep_alive: req.keep_alive });
    };
    let (status, reason_bytes) = match parse_upstream_status(&up.avail()[..head_end]) {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("upstream bad response: {e}");
            send_simple(io, 502, "text/plain; charset=utf-8", msg.as_bytes(), &[], false, req.keep_alive).await?;
            return Ok(ConnAction { status: 502, keep_alive: req.keep_alive });
        }
    };
    let reason_bytes = reason_bytes.to_vec();
    let no_body = req.method_kind() == MethodKind::Head || (100..200).contains(&status) || status == 204 || status == 304;
    let head_slice = &up.avail()[..head_end];
    let chunked = !no_body && head_has_token(head_slice, b"transfer-encoding", b"chunked");
    let content_len: Option<u64> = if !no_body && !chunked {
        find_head_header(head_slice, b"content-length").and_then(|v| {
            std::str::from_utf8(v).ok().and_then(|s| s.trim().parse::<u64>().ok())
        })
    } else {
        None
    };
    let close_delimited = !no_body && !chunked && content_len.is_none();
    let upstream_close = head_has_token(head_slice, b"connection", b"close") || close_delimited;
    let client_keep = req.keep_alive && !sub.proxy_disable_keepalives && !close_delimited;
    build_proxy_response_head(&mut io.out, sub, head_slice, status, &reason_bytes, chunked, client_keep);
    up.consume(head_end + 4);

    if no_body {
        io.flush_out().await?;
        if !upstream_close {
            put_pooled(pool, pool_key, up);
        }
        return Ok(ConnAction { status, keep_alive: client_keep });
    }
    if chunked {
        io.flush_out().await?;
        relay_chunked(&mut up, io, ctx, rule, sub).await?;
        if !upstream_close {
            put_pooled(pool, pool_key, up);
        }
        return Ok(ConnAction { status, keep_alive: client_keep });
    }
    if let Some(mut remaining) = content_len {
        // Common case: the whole upstream body is already buffered with the head.
        if up.avail().len() as u64 >= remaining {
            let take = remaining as usize;
            io.out.extend_from_slice(&up.avail()[..take]);
            up.consume(take);
            io.flush_out().await?;
            add_traffic_out(ctx, rule, sub, take as u64);
            if !upstream_close {
                put_pooled(pool, pool_key, up);
                return Ok(ConnAction { status, keep_alive: client_keep });
            }
            return Ok(ConnAction { status, keep_alive: false });
        }
        io.flush_out().await?;
        while remaining > 0 {
            if up.avail().is_empty() {
                let n = up.read_more().await?;
                if n == 0 {
                    break;
                }
            }
            let take = (up.avail().len() as u64).min(remaining) as usize;
            io.out.extend_from_slice(&up.avail()[..take]);
            up.consume(take);
            io.flush_out().await?;
            add_traffic_out(ctx, rule, sub, take as u64);
            remaining -= take as u64;
        }
        if remaining == 0 && !upstream_close {
            put_pooled(pool, pool_key, up);
            return Ok(ConnAction { status, keep_alive: client_keep });
        }
        return Ok(ConnAction { status, keep_alive: false });
    }
    io.flush_out().await?;
    // close-delimited response: relay until upstream EOF, then close client.
    loop {
        if !up.avail().is_empty() {
            let chunk = up.take_remaining();
            let n = chunk.len();
            io.write_vec(chunk).await?;
            add_traffic_out(ctx, rule, sub, n as u64);
        }
        match up.read_more().await {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Ok(ConnAction { status, keep_alive: false })
}

async fn relay_chunked(
    up: &mut ConnIo,
    io: &mut ConnIo,
    ctx: &ProxyCtx,
    rule: &CompiledRule,
    sub: &SubRule,
) -> io::Result<()> {
    loop {
        let line = read_line(up).await?;
        let line_s = String::from_utf8_lossy(&line);
        let hex = line_s.split(';').next().unwrap_or("").trim();
        let size = u64::from_str_radix(hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad upstream chunk size"))?;
        let mut out_line = line.clone();
        out_line.extend_from_slice(b"\r\n");
        io.write_vec(out_line).await?;
        if size == 0 {
            loop {
                let trailer = read_line(up).await?;
                let mut out_trailer = trailer.clone();
                out_trailer.extend_from_slice(b"\r\n");
                io.write_vec(out_trailer).await?;
                if trailer.is_empty() {
                    return Ok(());
                }
            }
        }
        let mut remaining = size;
        while remaining > 0 {
            if up.avail().is_empty() {
                let n = up.read_more().await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "upstream chunk eof"));
                }
            }
            let take = (up.avail().len() as u64).min(remaining) as usize;
            io.out.extend_from_slice(&up.avail()[..take]);
            up.consume(take);
            io.flush_out().await?;
            add_traffic_out(ctx, rule, sub, take as u64);
            remaining -= take as u64;
        }
        let _ = read_exact_vec(up, 2).await?;
        io.write_vec(b"\r\n".to_vec()).await?;
    }
}

// -------------------- websocket / upgrade tunnel --------------------

fn ws_request_head(req: &ParsedReq, sub: &SubRule, target: &CompiledUpstream, full_path: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(req.method().as_bytes());
    buf.push(b' ');
    buf.extend_from_slice(full_path.as_bytes());
    buf.extend_from_slice(b" HTTP/1.1\r\n");
    let mut has_host = false;
    for (name, value) in req.headers_iter() {
        if name.eq_ignore_ascii_case(b"proxy-connection") || name.eq_ignore_ascii_case(b"content-length") {
            continue;
        }
        if name.eq_ignore_ascii_case(b"host") {
            has_host = true;
            buf.extend_from_slice(b"Host: ");
            if sub.proxy_use_target_host {
                buf.extend_from_slice(target.authority.as_bytes());
            } else {
                buf.extend_from_slice(value);
            }
            buf.extend_from_slice(b"\r\n");
            continue;
        }
        buf.extend_from_slice(name);
        buf.extend_from_slice(b": ");
        buf.extend_from_slice(value);
        buf.extend_from_slice(b"\r\n");
    }
    if !has_host {
        buf.extend_from_slice(b"Host: ");
        buf.extend_from_slice(target.authority.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b"\r\n");
    buf
}

fn build_upstream_path(target: &CompiledUpstream, req_path: &str, query: &str) -> String {
    let base_path = target.base_path.as_str();
    let req_path = if req_path.is_empty() { "/" } else { req_path };
    let full = if base_path.is_empty() || base_path == "/" {
        req_path.to_string()
    } else if req_path == "/" {
        base_path.to_string()
    } else {
        format!("{}/{}", base_path, req_path.trim_start_matches('/'))
    };
    if query.is_empty() {
        full
    } else {
        format!("{full}?{query}")
    }
}

async fn ws_proxy_owned(mut io: ConnIo, req: ParsedReq, sub: &SubRule, ctx: &ProxyCtx) -> u16 {
    let Some(target) = sub.proxy_targets.first().and_then(|t| t.as_ref().ok()) else {
        let _ = send_simple(&mut io, 502, "text/plain; charset=utf-8", b"no upstream location", &[], false, false).await;
        return 502;
    };
    let full_path = build_upstream_path(target, req.path(), req.query());
    let mut up = match connect_upstream(target).await {
        Ok(u) => u,
        Err(e) => {
            let msg = format!("upstream connect failed: {e}");
            let _ = send_simple(&mut io, 502, "text/plain; charset=utf-8", msg.as_bytes(), &[], false, false).await;
            return 502;
        }
    };
    let mut req_buf = ws_request_head(&req, sub, &target, &full_path);
    let client_leftover = io.take_remaining();
    if !client_leftover.is_empty() {
        req_buf.extend_from_slice(&client_leftover);
    }
    if let Err(e) = up.write_vec(req_buf).await {
        let msg = format!("upstream write failed: {e}");
        let _ = send_simple(&mut io, 502, "text/plain; charset=utf-8", msg.as_bytes(), &[], false, false).await;
        return 502;
    }
    let head_end = match read_upstream_head_end(&mut up).await {
        Ok(h) => h,
        Err(e) => {
            let msg = format!("upstream handshake failed: {e}");
            let _ = send_simple(&mut io, 502, "text/plain; charset=utf-8", msg.as_bytes(), &[], false, false).await;
            return 502;
        }
    };
    let status = match parse_upstream_status(&up.avail()[..head_end]) {
        Ok((s, _)) => s,
        Err(_) => {
            let _ = send_simple(&mut io, 502, "text/plain; charset=utf-8", b"upstream bad response", &[], false, false).await;
            return 502;
        }
    };
    let mut raw_resp = up.avail()[..head_end].to_vec();
    raw_resp.extend_from_slice(b"\r\n\r\n");
    up.consume(head_end + 4);
    if status != 101 {
        let _ = io.write_vec(raw_resp).await;
        if let Ok(rest) = read_all_available(&mut up).await {
            let _ = io.write_vec(rest).await;
        }
        return status;
    }
    if io.write_vec(raw_resp).await.is_err() {
        return 101;
    }
    let up_leftover = up.take_remaining();
    if !up_leftover.is_empty() {
        if io.write_vec(up_leftover).await.is_err() {
            return 101;
        }
    }
    // Split both streams and relay bidirectionally until either side finishes.
    let ConnIo { stream: client_stream, .. } = io;
    let ConnIo { stream: upstream_stream, .. } = up;
    let (mut cr, mut cw) = client_stream.into_split();
    let (mut ur, mut uw) = upstream_stream.into_split();
    let c2u = async {
        let mut buf = vec![0u8; 16384];
        loop {
            let (res, b) = cr.read(buf).await;
            buf = b;
            match res {
                Ok(0) => break,
                Ok(n) => {
                    let (wres, _) = uw.write_all(buf[..n].to_vec()).await;
                    if wres.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = uw.shutdown().await;
    };
    let u2c = async {
        let mut buf = vec![0u8; 16384];
        loop {
            let (res, b) = ur.read(buf).await;
            buf = b;
            match res {
                Ok(0) => break,
                Ok(n) => {
                    let (wres, _) = cw.write_all(buf[..n].to_vec()).await;
                    if wres.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = cw.shutdown().await;
    };
    monoio::select! {
        _ = c2u => {}
        _ = u2c => {}
    }
    let _ = ctx;
    101
}

async fn read_all_available(up: &mut ConnIo) -> io::Result<Vec<u8>> {
    let mut out = up.take_remaining();
    loop {
        match up.read_more().await {
            Ok(0) => break,
            Ok(_) => out.extend_from_slice(&up.take_remaining()),
            Err(_) => break,
        }
    }
    Ok(out)
}
