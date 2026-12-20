package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/crypto/ssh"
)

// ---------------------------------------------------------------------------
// G21 WebTerminal module — behavioural reconstruction of Lucky 3.10.0
// ---------------------------------------------------------------------------

const wtPasswordMask = "******"

type wtSessionConfig struct {
	IdleTimeout       int `json:"idleTimeout"`
	BufferSize        int `json:"bufferSize"`
	HeartbeatInterval int `json:"heartbeatInterval"`
	MaxSessions       int `json:"maxSessions"`
	SessionKeepAlive  int `json:"sessionKeepAlive"`
}

type wtSecurityConfig struct {
	TwoFAEnable    bool   `json:"twoFAEnable"`
	TwoFAKey       string `json:"twoFAKey"`
	TwoFASecret    string `json:"twoFASecret"`
	ServerAuthInfo string `json:"serverAuthInfo"`
}

type wtProxyConfig struct {
	Enabled  bool   `json:"enabled"`
	Type     string `json:"type"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type wtShortcutStep struct {
	Command     string `json:"command"`
	AutoExecute bool   `json:"autoExecute"`
	Delay       int    `json:"delay"`
	Description string `json:"description"`
}

type wtShortcut struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Command     string           `json:"command"`
	Hotkey      string           `json:"hotkey"`
	AutoExecute bool             `json:"autoExecute"`
	Steps       []wtShortcutStep `json:"steps"`
}

type wtLocalConfig struct {
	Shell   string            `json:"shell"`
	WorkDir string            `json:"workDir"`
	Env     map[string]string `json:"env"`
}

type wtSSHConfig struct {
	Host               string         `json:"host"`
	Port               int            `json:"port"`
	Username           string         `json:"username"`
	AuthType           string         `json:"authType"`
	Password           string         `json:"password"`
	PrivateKey         string         `json:"privateKey"`
	KeyFile            string         `json:"keyFile"`
	Passphrase         string         `json:"passphrase"`
	WorkDir            string         `json:"workDir"`
	Timeout            int            `json:"timeout"`
	KeepAlive          int            `json:"keepAlive"`
	Proxy              *wtProxyConfig `json:"proxy,omitempty"`
	HostKey            string         `json:"hostKey,omitempty"`
	HostKeyFingerprint string         `json:"hostKeyFingerprint,omitempty"`
	HostKeyTrustedAt   string         `json:"hostKeyTrustedAt,omitempty"`
}

type wtTelnetConfig struct {
	Host     string         `json:"host"`
	Port     int            `json:"port"`
	Username string         `json:"username"`
	Password string         `json:"password"`
	Timeout  int            `json:"timeout"`
	Proxy    *wtProxyConfig `json:"proxy,omitempty"`
}

type wtConnection struct {
	Key             string          `json:"key"`
	Name            string          `json:"name"`
	Type            string          `json:"type"`
	Remark          string          `json:"remark"`
	LocalConfig     *wtLocalConfig  `json:"localConfig,omitempty"`
	SSHConfig       *wtSSHConfig    `json:"sshConfig,omitempty"`
	TelnetConfig    *wtTelnetConfig `json:"telnetConfig,omitempty"`
	Shortcuts       []wtShortcut    `json:"shortcuts,omitempty"`
	QuickAccessDirs []string        `json:"quickAccessDirs,omitempty"`
}

type wtSplitPane struct {
	PaneID        string `json:"paneId"`
	SessionID     string `json:"sessionId,omitempty"`
	ConnectionKey string `json:"connectionKey,omitempty"`
}

type wtSplitLayout struct {
	Direction    string        `json:"direction"`
	IsQuadLayout bool          `json:"isQuadLayout"`
	Panes        []wtSplitPane `json:"panes"`
	SavedAt      string        `json:"savedAt"`
}

type wtPersistData struct {
	ConfVer         int              `json:"confVer"`
	Connections     []*wtConnection  `json:"connections"`
	SessionConfig   wtSessionConfig  `json:"sessionConfig"`
	GlobalShortcuts []wtShortcut     `json:"globalShortcuts"`
	SecurityConfig  wtSecurityConfig `json:"securityConfig"`
	SplitLayout     *wtSplitLayout   `json:"splitLayout,omitempty"`
}

type wtLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
}

type wtConnSummary struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Remark string `json:"remark"`
	Target string `json:"target"`
}

type wtTermSize struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

type wtSessionDetail struct {
	ID             string     `json:"id"`
	ConnectionKey  string     `json:"connectionKey"`
	ConnectionName string     `json:"connectionName"`
	ConnectionType string     `json:"connectionType"`
	Target         string     `json:"target"`
	State          string     `json:"state"`
	TermSize       wtTermSize `json:"termSize"`
	CreatedAt      string     `json:"createdAt"`
	LastActiveAt   string     `json:"lastActiveAt"`
	ClientIP       string     `json:"clientIP"`
	Remark         string     `json:"remark"`
}

type wtSSHHostKeyInfo struct {
	Host                       string `json:"host"`
	Port                       int    `json:"port"`
	Hostname                   string `json:"hostname,omitempty"`
	HostKey                    string `json:"hostKey"`
	HostKeyFingerprint         string `json:"hostKeyFingerprint"`
	HostKeyTrustedAt           string `json:"hostKeyTrustedAt"`
	KeyType                    string `json:"keyType,omitempty"`
	PreviousHostKeyFingerprint string `json:"previousHostKeyFingerprint,omitempty"`
	Changed                    bool   `json:"changed,omitempty"`
}

type wtSSHHostKeyError struct {
	Info wtSSHHostKeyInfo
}

func (e *wtSSHHostKeyError) Error() string { return "SSHHostKeyUntrusted" }

// ---------------------------------------------------------------------------
// WebSocket helpers
// ---------------------------------------------------------------------------

type wtWSClient struct {
	conn   net.Conn
	rw     *bufio.ReadWriter
	mu     sync.Mutex
	closed bool
}

func newWTWSClient(conn net.Conn, rw *bufio.ReadWriter) *wtWSClient {
	return &wtWSClient{conn: conn, rw: rw}
}

func (c *wtWSClient) send(op byte, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("websocket closed")
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := wsWriteFrame(c.rw.Writer, op, payload)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

func (c *wtWSClient) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()
	_ = c.conn.Close()
}

func (c *wtWSClient) closeWithFrame() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	_ = wsWriteFrame(c.rw.Writer, 0x8, nil)
	c.mu.Unlock()
	_ = c.conn.Close()
}

func (c *wtWSClient) sendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.send(0x1, b)
}

func wtReadFrame(r *bufio.Reader) (byte, []byte, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, nil, err
	}
	op := hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	n := int(hdr[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		u := binary.BigEndian.Uint64(b[:])
		if u > 32<<20 {
			return 0, nil, fmt.Errorf("frame too large")
		}
		n = int(u)
	}
	if n > 32<<20 {
		return 0, nil, fmt.Errorf("frame too large")
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return op, payload, nil
}

func wtUpgrade(w http.ResponseWriter, r *http.Request) (net.Conn, *bufio.ReadWriter, bool) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		writeJSON(w, 200, map[string]any{"msg": "invalid websocket upgrade", "ret": 1})
		return nil, nil, false
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		writePlain(w, http.StatusInternalServerError, "hijack unsupported")
		return nil, nil, false
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, false
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAccept(key) + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, nil, false
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, nil, false
	}
	return conn, rw, true
}

// ---------------------------------------------------------------------------
// Driver interface and implementations
// ---------------------------------------------------------------------------

type wtDriver interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Resize(cols, rows int) error
	Close() error
}

// ---- local PTY driver ----

type wtLocalDriver struct {
	master    *os.File
	cmd       *exec.Cmd
	done      chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
}

type wtWinsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

const (
	wtTIOCSPTLCK = 0x40045431
	wtTIOCGPTN   = 0x80045430
)

func wtOpenPTY(cols, rows int) (*os.File, *os.File, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(wtTIOCSPTLCK), uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = master.Close()
		return nil, nil, errno
	}
	var ptn uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(wtTIOCGPTN), uintptr(unsafe.Pointer(&ptn))); errno != 0 {
		_ = master.Close()
		return nil, nil, errno
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptn), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	_ = wtSetWinsize(master.Fd(), cols, rows)
	_ = wtSetWinsize(slave.Fd(), cols, rows)
	return master, slave, nil
}

func wtSetWinsize(fd uintptr, cols, rows int) error {
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 30
	}
	ws := wtWinsize{Row: uint16(rows), Col: uint16(cols)}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCSWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 {
		return errno
	}
	return nil
}

func wtMergeEnv(extra map[string]string) []string {
	m := map[string]string{}
	order := []string{}
	add := func(k, v string) {
		if _, ok := m[k]; !ok {
			order = append(order, k)
		}
		m[k] = v
	}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			add(k, v)
		}
	}
	if _, ok := m["TERM"]; !ok {
		add("TERM", "xterm-256color")
	}
	for k, v := range extra {
		add(k, v)
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+m[k])
	}
	return out
}

func newWTLocalDriver(cfg *wtLocalConfig, cols, rows int) (*wtLocalDriver, error) {
	if cfg == nil {
		return nil, errors.New("local config is required for local connection")
	}
	if cfg.Shell == "" {
		return nil, errors.New("shell is required for local connection")
	}
	st, err := os.Stat(cfg.Shell)
	if err != nil || st.IsDir() || st.Mode()&0111 == 0 {
		return nil, fmt.Errorf("shell not found: %s", cfg.Shell)
	}
	master, slave, err := wtOpenPTY(cols, rows)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(cfg.Shell)
	if cfg.WorkDir != "" {
		cmd.Dir = cfg.WorkDir
	}
	cmd.Env = wtMergeEnv(cfg.Env)
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		_ = master.Close()
		return nil, err
	}
	_ = slave.Close()
	d := &wtLocalDriver{master: master, cmd: cmd, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(d.done)
	}()
	return d, nil
}

func (d *wtLocalDriver) Read(p []byte) (int, error) { return d.master.Read(p) }
func (d *wtLocalDriver) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, io.ErrClosedPipe
	}
	return d.master.Write(p)
}
func (d *wtLocalDriver) Resize(cols, rows int) error {
	return wtSetWinsize(d.master.Fd(), cols, rows)
}
func (d *wtLocalDriver) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		d.mu.Unlock()
		if d.cmd != nil && d.cmd.Process != nil {
			_ = syscall.Kill(-d.cmd.Process.Pid, syscall.SIGKILL)
			_ = d.cmd.Process.Kill()
		}
		_ = d.master.Close()
		select {
		case <-d.done:
		case <-time.After(400 * time.Millisecond):
		}
	})
	return nil
}

// ---- telnet driver ----

type wtTelnetDriver struct {
	conn      net.Conn
	pipeR     *os.File
	pipeW     *os.File
	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    chan struct{}
	cfg       *wtTelnetConfig
}

func wtTelnetEscape(p []byte) []byte {
	var b bytes.Buffer
	for _, c := range p {
		b.WriteByte(c)
		if c == 0xff {
			b.WriteByte(0xff)
		}
	}
	return b.Bytes()
}

func (d *wtTelnetDriver) writeTelnetRaw(p []byte) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	_ = d.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := d.conn.Write(p)
	_ = d.conn.SetWriteDeadline(time.Time{})
	return err
}

func (d *wtTelnetDriver) sendNAWS(cols, rows int) {
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 30
	}
	b := []byte{255, 250, 31, byte(cols >> 8), byte(cols), byte(rows >> 8), byte(rows), 255, 240}
	_ = d.writeTelnetRaw(b)
}

func newWTTelnetDriver(cfg *wtTelnetConfig, cols, rows int) (*wtTelnetDriver, error) {
	if cfg == nil {
		return nil, errors.New("telnet config is required for telnet connection")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10
	}
	conn, err := wtDialProxy(cfg.Proxy, cfg.Host, cfg.Port, time.Duration(timeout)*time.Second)
	if err != nil {
		return nil, err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	d := &wtTelnetDriver{conn: conn, pipeR: pr, pipeW: pw, closed: make(chan struct{}), cfg: cfg}
	// Initial telnet negotiation matching the official client.
	init := []byte{255, 251, 24, 255, 251, 31, 255, 253, 3, 255, 251, 1}
	_ = d.writeTelnetRaw(init)
	d.sendNAWS(cols, rows)
	go d.readLoop()
	if cfg.Username != "" || cfg.Password != "" {
		go func() {
			if cfg.Username != "" {
				select {
				case <-time.After(500 * time.Millisecond):
					_ = d.writeTelnetRaw(wtTelnetEscape([]byte(cfg.Username + "\r\n")))
				case <-d.closed:
					return
				}
			}
			if cfg.Password != "" {
				select {
				case <-time.After(300 * time.Millisecond):
					_ = d.writeTelnetRaw(wtTelnetEscape([]byte(cfg.Password + "\r\n")))
				case <-d.closed:
					return
				}
			}
		}()
	}
	return d, nil
}

func (d *wtTelnetDriver) readLoop() {
	defer d.pipeW.Close()
	buf := make([]byte, 8192)
	var out bytes.Buffer
	// Telnet parser state
	const (
		stData = iota
		stIAC
		stVerb
		stSB
		stSBIAC
	)
	state := stData
	verb := byte(0)
	flush := func() {
		if out.Len() > 0 {
			_, _ = d.pipeW.Write(out.Bytes())
			out.Reset()
		}
	}
	for {
		n, err := d.conn.Read(buf)
		if n > 0 {
			for _, b := range buf[:n] {
				switch state {
				case stData:
					if b == 255 {
						state = stIAC
					} else {
						out.WriteByte(b)
					}
				case stIAC:
					switch b {
					case 255:
						out.WriteByte(255)
						state = stData
					case 250: // SB
						state = stSB
					case 251, 252, 253, 254: // WILL WONT DO DONT
						verb = b
						state = stVerb
					default:
						state = stData
					}
				case stVerb:
					opt := b
					switch verb {
					case 253: // DO -> WILL
						_ = d.writeTelnetRaw([]byte{255, 251, opt})
					case 251: // WILL -> DO
						_ = d.writeTelnetRaw([]byte{255, 253, opt})
					}
					state = stData
				case stSB:
					if b == 255 {
						state = stSBIAC
					}
				case stSBIAC:
					if b == 240 {
						state = stData
					} else if b == 255 {
						state = stSB
					} else {
						state = stSB
					}
				}
			}
			flush()
		}
		if err != nil {
			return
		}
	}
}

func (d *wtTelnetDriver) Read(p []byte) (int, error) { return d.pipeR.Read(p) }
func (d *wtTelnetDriver) Write(p []byte) (int, error) {
	return len(p), d.writeTelnetRaw(wtTelnetEscape(p))
}
func (d *wtTelnetDriver) Resize(cols, rows int) error {
	d.sendNAWS(cols, rows)
	return nil
}
func (d *wtTelnetDriver) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		_ = d.conn.Close()
		_ = d.pipeR.Close()
		_ = d.pipeW.Close()
	})
	return nil
}

// ---- SSH driver ----

type wtSSHDriver struct {
	client    *ssh.Client
	session   *ssh.Session
	stdin     io.WriteCloser
	stdout    io.Reader
	closeOnce sync.Once
	closed    chan struct{}
	mu        sync.Mutex
}

func wtBuildSSHAuth(cfg *wtSSHConfig) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	switch cfg.AuthType {
	case "password":
		if cfg.Password != "" {
			methods = append(methods, ssh.Password(cfg.Password))
		}
	case "key":
		key := []byte(cfg.PrivateKey)
		var signer ssh.Signer
		var err error
		if cfg.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(key, []byte(cfg.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(key)
		}
		if err != nil {
			return nil, fmt.Errorf("parse private key error: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	case "keyfile":
		data, err := os.ReadFile(cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("read key file error: %w", err)
		}
		var signer ssh.Signer
		if cfg.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(cfg.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(data)
		}
		if err != nil {
			return nil, fmt.Errorf("parse private key error: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	default:
		if cfg.Password != "" {
			methods = append(methods, ssh.Password(cfg.Password))
		}
	}
	return methods, nil
}

func newWTSSHDriver(cfg *wtSSHConfig, cols, rows int, checkHostKey bool) (*wtSSHDriver, error) {
	if cfg == nil {
		return nil, errors.New("ssh config is required for ssh connection")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10
	}
	port := cfg.Port
	if port <= 0 {
		port = 22
	}
	auth, err := wtBuildSSHAuth(cfg)
	if err != nil {
		return nil, err
	}
	var hostKeyErr *wtSSHHostKeyError
	sshCfg := &ssh.ClientConfig{
		User:            cfg.Username,
		Auth:            auth,
		Timeout:         time.Duration(timeout) * time.Second,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	if checkHostKey {
		sshCfg.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			keyType := key.Type()
			hostKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
			nowStr := time.Now().UTC().Format(time.RFC3339)
			if cfg.HostKey != "" && cfg.HostKeyFingerprint != "" {
				if cfg.HostKeyFingerprint == fp || strings.TrimSpace(cfg.HostKey) == hostKey {
					return nil
				}
				hostKeyErr = &wtSSHHostKeyError{Info: wtSSHHostKeyInfo{
					Host:                       cfg.Host,
					Port:                       port,
					Hostname:                   fmt.Sprintf("%s:%d", cfg.Host, port),
					HostKey:                    hostKey,
					HostKeyFingerprint:         fp,
					HostKeyTrustedAt:           nowStr,
					KeyType:                    keyType,
					PreviousHostKeyFingerprint: cfg.HostKeyFingerprint,
					Changed:                    true,
				}}
				return errors.New("host key changed")
			}
			hostKeyErr = &wtSSHHostKeyError{Info: wtSSHHostKeyInfo{
				Host:               cfg.Host,
				Port:               port,
				Hostname:           fmt.Sprintf("%s:%d", cfg.Host, port),
				HostKey:            hostKey,
				HostKeyFingerprint: fp,
				HostKeyTrustedAt:   nowStr,
				KeyType:            keyType,
			}}
			return errors.New("host key untrusted")
		}
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	rawConn, err := wtDialProxy(cfg.Proxy, cfg.Host, port, time.Duration(timeout)*time.Second)
	if err != nil {
		return nil, errors.New("SSH connection failed")
	}
	_ = rawConn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
	cconn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	_ = rawConn.SetDeadline(time.Time{})
	if err != nil {
		_ = rawConn.Close()
		if hostKeyErr != nil {
			return nil, hostKeyErr
		}
		return nil, errors.New("SSH connection failed")
	}
	client := ssh.NewClient(cconn, chans, reqs)
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, errors.New("SSH connection failed")
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, errors.New("SSH connection failed")
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, errors.New("SSH connection failed")
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, errors.New("SSH connection failed")
	}
	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, errors.New("SSH connection failed")
	}
	d := &wtSSHDriver{client: client, session: sess, stdin: stdin, stdout: stdout, closed: make(chan struct{})}
	if cfg.WorkDir != "" {
		_, _ = d.Write([]byte("cd " + wtShellQuote(cfg.WorkDir) + "\r"))
	}
	if cfg.KeepAlive > 0 {
		go func() {
			t := time.NewTicker(time.Duration(cfg.KeepAlive) * time.Second)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					_, _, _ = d.client.SendRequest("keepalive@openssh.com", true, nil)
				case <-d.closed:
					return
				}
			}
		}()
	}
	return d, nil
}

func wtShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func (d *wtSSHDriver) Read(p []byte) (int, error) { return d.stdout.Read(p) }
func (d *wtSSHDriver) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stdin.Write(p)
}
func (d *wtSSHDriver) Resize(cols, rows int) error {
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 30
	}
	return d.session.WindowChange(rows, cols)
}
func (d *wtSSHDriver) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		_ = d.session.Close()
		_ = d.client.Close()
	})
	return nil
}

// ---- proxy dialing (SOCKS5 / HTTP CONNECT) ----

func wtDialProxy(proxy *wtProxyConfig, host string, port int, timeout time.Duration) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if proxy == nil || !proxy.Enabled || proxy.Host == "" {
		return net.DialTimeout("tcp", addr, timeout)
	}
	pport := proxy.Port
	if pport <= 0 {
		if strings.EqualFold(proxy.Type, "http") {
			pport = 8080
		} else {
			pport = 1080
		}
	}
	paddr := net.JoinHostPort(proxy.Host, strconv.Itoa(pport))
	conn, err := net.DialTimeout("tcp", paddr, timeout)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(proxy.Type, "http") {
		if err := wtHTTPConnect(conn, host, port, proxy); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	if err := wtSOCKS5Connect(conn, host, port, proxy); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func wtHTTPConnect(conn net.Conn, host string, port int, proxy *wtProxyConfig) error {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if proxy.Username != "" || proxy.Password != "" {
		auth := base64Encode(proxy.Username + ":" + proxy.Password)
		req += "Proxy-Authorization: Basic " + auth + "\r\n"
	}
	req += "\r\n"
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(line, " 200") {
		return fmt.Errorf("proxy connect failed: %s", strings.TrimSpace(line))
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if l == "\r\n" || l == "\n" {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

func base64Encode(s string) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := []byte(s)
	var out strings.Builder
	for i := 0; i < len(b); i += 3 {
		var n uint32
		rem := len(b) - i
		n = uint32(b[i]) << 16
		if rem > 1 {
			n |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(b[i+2])
		}
		out.WriteByte(chars[(n>>18)&63])
		out.WriteByte(chars[(n>>12)&63])
		if rem > 1 {
			out.WriteByte(chars[(n>>6)&63])
		} else {
			out.WriteByte('=')
		}
		if rem > 2 {
			out.WriteByte(chars[n&63])
		} else {
			out.WriteByte('=')
		}
	}
	return out.String()
}

func wtSOCKS5Connect(conn net.Conn, host string, port int, proxy *wtProxyConfig) error {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})
	methods := []byte{0x00}
	if proxy.Username != "" || proxy.Password != "" {
		methods = []byte{0x00, 0x02}
	}
	greet := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return err
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return err
	}
	if rep[0] != 5 {
		return errors.New("socks5 invalid version")
	}
	if rep[1] == 0x02 {
		u := []byte(proxy.Username)
		p := []byte(proxy.Password)
		buf := []byte{0x01, byte(len(u))}
		buf = append(buf, u...)
		buf = append(buf, byte(len(p)))
		buf = append(buf, p...)
		if _, err := conn.Write(buf); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, rep); err != nil {
			return err
		}
		if rep[1] != 0x00 {
			return errors.New("socks5 auth failed")
		}
	} else if rep[1] != 0x00 {
		return errors.New("socks5 no acceptable auth")
	}
	hb := []byte(host)
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(hb))}
	req = append(req, hb...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed: %d", hdr[1])
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return err
		}
		skip = int(l[0])
	case 0x04:
		skip = 16
	default:
		return errors.New("socks5 bad address type")
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip+2)); err != nil {
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

type wtSession struct {
	mu             sync.Mutex
	ID             string
	ConnectionKey  string
	ConnectionName string
	ConnectionType string
	Target         string
	State          string
	TermSize       wtTermSize
	CreatedAt      string
	LastActiveAt   string
	ClientIP       string
	Remark         string
	driver         wtDriver
	buffer         []byte
	maxBuffer      int
	attached       *wtWSClient
	closed         bool
}

func (s *wtSession) detailLocked() wtSessionDetail {
	return wtSessionDetail{
		ID:             s.ID,
		ConnectionKey:  s.ConnectionKey,
		ConnectionName: s.ConnectionName,
		ConnectionType: s.ConnectionType,
		Target:         s.Target,
		State:          s.State,
		TermSize:       s.TermSize,
		CreatedAt:      s.CreatedAt,
		LastActiveAt:   s.LastActiveAt,
		ClientIP:       s.ClientIP,
		Remark:         s.Remark,
	}
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

type webTerminalManager struct {
	mu           sync.Mutex
	dir          string
	path         string
	data         wtPersistData
	logs         []wtLogEntry
	sessions     map[string]*wtSession
	sessionOrder []string
}

func newWebTerminalManager(dataDir string) *webTerminalManager {
	m := &webTerminalManager{
		dir:  dataDir,
		path: filepath.Join(dataDir, "lucky_webterminal.lkcf"),
		data: wtPersistData{
			ConfVer: 1,
			SessionConfig: wtSessionConfig{
				IdleTimeout:       30,
				BufferSize:        1024,
				HeartbeatInterval: 30,
				MaxSessions:       20,
				SessionKeepAlive:  60,
			},
			SecurityConfig: wtSecurityConfig{},
		},
		sessions: map[string]*wtSession{},
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var loaded wtPersistData
			loaded = m.data
			if json.Unmarshal(plain, &loaded) == nil {
				m.data = loaded
			}
		}
	}
	if m.data.ConfVer == 0 {
		m.data.ConfVer = 1
	}
	m.addLogLocked(fmt.Sprintf("WebTerminal module started, %d connections loaded", len(m.data.Connections)))
	return m
}

func (m *webTerminalManager) addLogLocked(content string) {
	e := wtLogEntry{
		LogContent: content,
		LogTime:    time.Now().Format("2006/01/02 15:04:05"),
		ShowTime:   false,
		Level:      "info",
	}
	m.logs = append(m.logs, e)
	if len(m.logs) > 5000 {
		m.logs = m.logs[len(m.logs)-5000:]
	}
}

func (m *webTerminalManager) logf(format string, args ...any) {
	m.mu.Lock()
	m.addLogLocked(fmt.Sprintf(format, args...))
	m.mu.Unlock()
}

func (m *webTerminalManager) saveLocked() error {
	b, err := json.Marshal(m.data)
	if err != nil {
		return err
	}
	return writeLKCFFile(m.path, b)
}

func wtCloneConnection(c *wtConnection) *wtConnection {
	if c == nil {
		return nil
	}
	b, _ := json.Marshal(c)
	var out wtConnection
	_ = json.Unmarshal(b, &out)
	return &out
}

func wtMaskConnection(c *wtConnection) *wtConnection {
	out := wtCloneConnection(c)
	if out == nil {
		return nil
	}
	if out.SSHConfig != nil {
		if out.SSHConfig.Password != "" {
			out.SSHConfig.Password = wtPasswordMask
		}
		if out.SSHConfig.PrivateKey != "" {
			out.SSHConfig.PrivateKey = wtPasswordMask
		}
		if out.SSHConfig.Passphrase != "" {
			out.SSHConfig.Passphrase = wtPasswordMask
		}
		if out.SSHConfig.Proxy != nil && out.SSHConfig.Proxy.Password != "" {
			out.SSHConfig.Proxy.Password = wtPasswordMask
		}
	}
	if out.TelnetConfig != nil {
		if out.TelnetConfig.Password != "" {
			out.TelnetConfig.Password = wtPasswordMask
		}
		if out.TelnetConfig.Proxy != nil && out.TelnetConfig.Proxy.Password != "" {
			out.TelnetConfig.Proxy.Password = wtPasswordMask
		}
	}
	return out
}

func wtPreserveSecrets(newC, oldC *wtConnection) {
	if newC == nil || oldC == nil {
		return
	}
	if newC.SSHConfig != nil {
		if newC.SSHConfig.Password == "" && oldC.SSHConfig != nil {
			newC.SSHConfig.Password = oldC.SSHConfig.Password
		}
		if newC.SSHConfig.PrivateKey == "" && oldC.SSHConfig != nil {
			newC.SSHConfig.PrivateKey = oldC.SSHConfig.PrivateKey
		}
		if newC.SSHConfig.Passphrase == "" && oldC.SSHConfig != nil {
			newC.SSHConfig.Passphrase = oldC.SSHConfig.Passphrase
		}
		if newC.SSHConfig.Proxy != nil && newC.SSHConfig.Proxy.Password == "" && oldC.SSHConfig != nil && oldC.SSHConfig.Proxy != nil {
			newC.SSHConfig.Proxy.Password = oldC.SSHConfig.Proxy.Password
		}
	}
	if newC.TelnetConfig != nil {
		if newC.TelnetConfig.Password == "" && oldC.TelnetConfig != nil {
			newC.TelnetConfig.Password = oldC.TelnetConfig.Password
		}
		if newC.TelnetConfig.Proxy != nil && newC.TelnetConfig.Proxy.Password == "" && oldC.TelnetConfig != nil && oldC.TelnetConfig.Proxy != nil {
			newC.TelnetConfig.Proxy.Password = oldC.TelnetConfig.Proxy.Password
		}
	}
}

func wtNormalizeConnection(c *wtConnection) error {
	if c == nil {
		return errors.New("connection name is required")
	}
	if c.Name == "" {
		return errors.New("connection name is required")
	}
	switch c.Type {
	case "local":
		if c.LocalConfig == nil {
			return errors.New("local config is required for local connection")
		}
		if c.LocalConfig.Shell == "" {
			return errors.New("shell is required for local connection")
		}
	case "ssh":
		if c.SSHConfig == nil {
			return errors.New("ssh config is required for ssh connection")
		}
		if c.SSHConfig.Host == "" {
			return errors.New("host is required for ssh connection")
		}
		if c.SSHConfig.Username == "" {
			return errors.New("username is required for ssh connection")
		}
		if c.SSHConfig.Port <= 0 {
			c.SSHConfig.Port = 22
		}
		if c.SSHConfig.Timeout <= 0 {
			c.SSHConfig.Timeout = 10
		}
		if c.SSHConfig.KeepAlive <= 0 {
			c.SSHConfig.KeepAlive = 60
		}
	case "telnet":
		if c.TelnetConfig == nil {
			return errors.New("telnet config is required for telnet connection")
		}
		if c.TelnetConfig.Host == "" {
			return errors.New("host is required for telnet connection")
		}
		if c.TelnetConfig.Port <= 0 {
			c.TelnetConfig.Port = 23
		}
		if c.TelnetConfig.Timeout <= 0 {
			c.TelnetConfig.Timeout = 10
		}
	default:
		return fmt.Errorf("unsupported connection type: %s", c.Type)
	}
	return nil
}

func wtConnectionSummary(c *wtConnection) wtConnSummary {
	s := wtConnSummary{Key: c.Key, Name: c.Name, Type: c.Type, Remark: c.Remark}
	switch c.Type {
	case "local":
		if c.LocalConfig != nil {
			s.Target = c.LocalConfig.Shell
		}
	case "ssh":
		if c.SSHConfig != nil {
			s.Target = fmt.Sprintf("%s@%s:%d", c.SSHConfig.Username, c.SSHConfig.Host, c.SSHConfig.Port)
		}
	case "telnet":
		if c.TelnetConfig != nil {
			s.Target = fmt.Sprintf("%s:%d", c.TelnetConfig.Host, c.TelnetConfig.Port)
		}
	}
	return s
}

func (m *webTerminalManager) findConnectionLocked(key string) (int, *wtConnection) {
	for i, c := range m.data.Connections {
		if c != nil && c.Key == key {
			return i, c
		}
	}
	return -1, nil
}

func wtUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func wtShortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func wtClientIP(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	return host
}

func (m *webTerminalManager) createSession(c *wtConnection, clientIP string, cols, rows int) (*wtSession, error) {
	m.mu.Lock()
	maxSessions := m.data.SessionConfig.MaxSessions
	active := 0
	for _, s := range m.sessions {
		if s != nil {
			active++
		}
	}
	m.mu.Unlock()
	if maxSessions > 0 && active >= maxSessions {
		return nil, fmt.Errorf("max sessions reached: %d", maxSessions)
	}
	var driver wtDriver
	var err error
	switch c.Type {
	case "local":
		driver, err = newWTLocalDriver(c.LocalConfig, cols, rows)
	case "ssh":
		driver, err = newWTSSHDriver(c.SSHConfig, cols, rows, true)
	case "telnet":
		driver, err = newWTTelnetDriver(c.TelnetConfig, cols, rows)
	default:
		err = fmt.Errorf("unsupported connection type: %s", c.Type)
	}
	if err != nil {
		return nil, err
	}
	id := wtUUID()
	now := time.Now().Format(time.RFC3339Nano)
	bufSize := m.data.SessionConfig.BufferSize
	if bufSize <= 0 {
		bufSize = 1024
	}
	maxBuf := bufSize * 1024
	if maxBuf < 64*1024 {
		maxBuf = 64 * 1024
	}
	if maxBuf > 8*1024*1024 {
		maxBuf = 8 * 1024 * 1024
	}
	s := &wtSession{
		ID:             id,
		ConnectionKey:  c.Key,
		ConnectionName: c.Name,
		ConnectionType: c.Type,
		Target:         wtConnectionSummary(c).Target,
		State:          "active",
		TermSize:       wtTermSize{Cols: cols, Rows: rows},
		CreatedAt:      now,
		LastActiveAt:   now,
		ClientIP:       clientIP,
		driver:         driver,
		maxBuffer:      maxBuf,
	}
	m.mu.Lock()
	m.sessions[id] = s
	m.sessionOrder = append(m.sessionOrder, id)
	m.addLogLocked(fmt.Sprintf("SessionCreated [%s] connection:%s type:%s client:%s", wtShortID(id), c.Name, c.Type, clientIP))
	m.mu.Unlock()
	go m.sessionReadLoop(s)
	return s, nil
}

func (m *webTerminalManager) sessionReadLoop(s *wtSession) {
	buf := make([]byte, 32*1024)
	for {
		n, err := s.driver.Read(buf)
		if n > 0 {
			m.sessionOutput(s, buf[:n])
		}
		if err != nil {
			m.onSessionDriverExit(s)
			return
		}
	}
}

func (m *webTerminalManager) sessionOutput(s *wtSession, data []byte) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.buffer = append(s.buffer, data...)
	if len(s.buffer) > s.maxBuffer {
		s.buffer = s.buffer[len(s.buffer)-s.maxBuffer:]
	}
	s.LastActiveAt = time.Now().Format(time.RFC3339Nano)
	client := s.attached
	s.mu.Unlock()
	if client != nil {
		if err := client.send(0x2, data); err != nil {
			m.detachSession(s, client)
		}
	}
}

func (m *webTerminalManager) onSessionDriverExit(s *wtSession) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.State = "closed"
	client := s.attached
	s.attached = nil
	id := s.ID
	s.mu.Unlock()
	if client != nil {
		client.closeWithFrame()
	}
	m.mu.Lock()
	delete(m.sessions, id)
	for i, sid := range m.sessionOrder {
		if sid == id {
			m.sessionOrder = append(m.sessionOrder[:i], m.sessionOrder[i+1:]...)
			break
		}
	}
	m.addLogLocked(fmt.Sprintf("SessionClosed [%s]", wtShortID(id)))
	m.mu.Unlock()
}

func (m *webTerminalManager) detachSession(s *wtSession, client *wtWSClient) {
	s.mu.Lock()
	if s.attached == client {
		s.attached = nil
		if !s.closed && s.State == "active" {
			s.State = "detached"
			s.LastActiveAt = time.Now().Format(time.RFC3339Nano)
		}
	}
	s.mu.Unlock()
}

func (m *webTerminalManager) getSession(id string) *wtSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[id]
}

func (m *webTerminalManager) sessionInput(s *wtSession, data []byte) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	driver := s.driver
	s.LastActiveAt = time.Now().Format(time.RFC3339Nano)
	s.mu.Unlock()
	if driver != nil {
		_, _ = driver.Write(data)
	}
}

func (m *webTerminalManager) resizeSession(s *wtSession, cols, rows int) {
	if cols <= 0 || rows <= 0 {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.TermSize = wtTermSize{Cols: cols, Rows: rows}
	driver := s.driver
	s.mu.Unlock()
	if driver != nil {
		_ = driver.Resize(cols, rows)
	}
}

func (m *webTerminalManager) closeSessionByID(id string) bool {
	m.mu.Lock()
	s := m.sessions[id]
	if s == nil {
		m.mu.Unlock()
		return false
	}
	delete(m.sessions, id)
	for i, sid := range m.sessionOrder {
		if sid == id {
			m.sessionOrder = append(m.sessionOrder[:i], m.sessionOrder[i+1:]...)
			break
		}
	}
	m.addLogLocked(fmt.Sprintf("SessionClosed [%s]", wtShortID(id)))
	m.mu.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return true
	}
	s.closed = true
	s.State = "closed"
	client := s.attached
	s.attached = nil
	driver := s.driver
	s.mu.Unlock()
	if client != nil {
		client.closeWithFrame()
	}
	if driver != nil {
		_ = driver.Close()
	}
	return true
}

func (m *webTerminalManager) closeSessionsByConnectionKey(key string) {
	m.mu.Lock()
	ids := []string{}
	for _, id := range m.sessionOrder {
		if s := m.sessions[id]; s != nil && s.ConnectionKey == key {
			ids = append(ids, id)
		}
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.closeSessionByID(id)
	}
}

// ---------------------------------------------------------------------------
// Public (ticket-authenticated) routes
// ---------------------------------------------------------------------------

func (m *webTerminalManager) handlePublic(w http.ResponseWriter, r *http.Request, path string) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if strings.HasPrefix(path, "/api/webterminal/connect/") {
		key := strings.TrimPrefix(path, "/api/webterminal/connect/")
		if key == "" || strings.Contains(key, "/") {
			return false
		}
		ticket := r.URL.Query().Get("Lucky-Temp-Access-Ticket")
		if ticket == "" || !m.ticketValid(r, ticket, path) {
			writeJSON(w, 200, map[string]any{"msg": "login invalid", "ret": -1})
			return true
		}
		m.mu.Lock()
		_, c := m.findConnectionLocked(key)
		var clone *wtConnection
		if c != nil {
			clone = wtCloneConnection(c)
		}
		m.mu.Unlock()
		if clone == nil {
			writeJSON(w, 200, map[string]any{"msg": "connection not found: " + key, "ret": 1})
			return true
		}
		conn, rw, ok := wtUpgrade(w, r)
		if !ok {
			return true
		}
		m.handleConnectWS(clone, r, conn, rw)
		return true
	}
	if strings.HasPrefix(path, "/api/webterminal/attach/") {
		id := strings.TrimPrefix(path, "/api/webterminal/attach/")
		if id == "" || strings.Contains(id, "/") {
			return false
		}
		ticket := r.URL.Query().Get("Lucky-Temp-Access-Ticket")
		if ticket == "" || !m.ticketValid(r, ticket, path) {
			writeJSON(w, 200, map[string]any{"msg": "login invalid", "ret": -1})
			return true
		}
		s := m.getSession(id)
		if s == nil {
			writeJSON(w, 200, map[string]any{"msg": "session not found: " + id, "ret": 1})
			return true
		}
		conn, rw, ok := wtUpgrade(w, r)
		if !ok {
			return true
		}
		m.handleAttachWS(s, conn, rw)
		return true
	}
	if strings.HasPrefix(path, "/api/webterminal/sftp/") && strings.HasSuffix(path, "/search") {
		rest := strings.TrimPrefix(path, "/api/webterminal/sftp/")
		rest = strings.TrimSuffix(rest, "/search")
		if rest == "" || strings.Contains(rest, "/") {
			return false
		}
		ticket := r.URL.Query().Get("Lucky-Temp-Access-Ticket")
		if ticket == "" || !m.ticketValid(r, ticket, path) {
			writeJSON(w, 200, map[string]any{"msg": "login invalid", "ret": -1})
			return true
		}
		s := m.getSession(rest)
		if s == nil {
			writeJSON(w, 200, map[string]any{"msg": "session not found: " + rest, "ret": 1})
			return true
		}
		conn, rw, ok := wtUpgrade(w, r)
		if !ok {
			return true
		}
		m.handleSearchWS(s, r, conn, rw)
		return true
	}
	if strings.HasPrefix(path, "/api/webterminal/sftp/") && strings.HasSuffix(path, "/download.withoutcompression") {
		ticket := r.URL.Query().Get("Lucky-Temp-Access-Ticket")
		if ticket == "" {
			return false
		}
		if !m.ticketValid(r, ticket, path) {
			writeJSON(w, 200, map[string]any{"msg": "login invalid", "ret": -1})
			return true
		}
		rest := strings.TrimPrefix(path, "/api/webterminal/sftp/")
		rest = strings.TrimSuffix(rest, "/download.withoutcompression")
		if rest == "" || strings.Contains(rest, "/") {
			writeJSON(w, 200, map[string]any{"msg": "session not found: " + rest, "ret": 1})
			return true
		}
		s := m.getSession(rest)
		if s == nil {
			writeJSON(w, 200, map[string]any{"msg": "session not found: " + rest, "ret": 1})
			return true
		}
		m.handleSFTPDownload(w, r, s)
		return true
	}
	return false
}

func (m *webTerminalManager) ticketValid(r *http.Request, ticket, path string) bool {
	return m != nil && webterminalTickets != nil && webterminalTickets.consume(ticket, path, http.MethodGet)
}

// webterminalTickets is set by the Server wiring so ticket consumption uses the
// same store as POST /api/temp-access-tickets.
var webterminalTickets *ticketStore

// ---------------------------------------------------------------------------
// WebSocket terminal handlers
// ---------------------------------------------------------------------------

func (m *webTerminalManager) handleConnectWS(c *wtConnection, r *http.Request, conn net.Conn, rw *bufio.ReadWriter) {
	client := newWTWSClient(conn, rw)
	defer client.close()
	_ = client.sendJSON(map[string]any{
		"conn": wtConnectionSummary(c),
		"msg":  "Establishing connection...",
		"type": "connecting",
	})
	sess, err := m.createSession(c, wtClientIP(r.RemoteAddr), 120, 30)
	if err != nil {
		var hkErr *wtSSHHostKeyError
		if errors.As(err, &hkErr) {
			_ = client.sendJSON(map[string]any{
				"msg":        "SSHHostKeyUntrusted",
				"sshHostKey": hkErr.Info,
				"type":       "ssh_host_key_untrusted",
			})
		} else {
			_ = client.sendJSON(map[string]any{
				"error": "connection failed: " + err.Error(),
				"type":  "error",
			})
		}
		return
	}
	_ = client.sendJSON(map[string]any{
		"conn":      wtConnectionSummary(c),
		"msg":       "Terminal connected",
		"sessionId": sess.ID,
		"type":      "connected",
	})
	m.logf("TerminalConnected [%s] type:%s session:%s from:%s", c.Name, c.Type, wtShortID(sess.ID), wtClientIP(r.RemoteAddr))
	sess.mu.Lock()
	if !sess.closed {
		old := sess.attached
		sess.attached = client
		sess.State = "active"
		replay := append([]byte(nil), sess.buffer...)
		if old != nil && old != client {
			go old.closeWithFrame()
		}
		if len(replay) > 0 {
			_ = client.send(0x2, replay)
		}
	}
	sess.mu.Unlock()
	m.readWSLoop(sess, client, conn, rw)
}

func (m *webTerminalManager) handleAttachWS(sess *wtSession, conn net.Conn, rw *bufio.ReadWriter) {
	client := newWTWSClient(conn, rw)
	defer client.close()
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	old := sess.attached
	sess.attached = client
	sess.State = "active"
	sess.LastActiveAt = time.Now().Format(time.RFC3339Nano)
	replay := append([]byte(nil), sess.buffer...)
	detail := sess.detailLocked()
	if len(replay) > 0 {
		_ = client.send(0x2, replay)
	}
	_ = client.sendJSON(map[string]any{
		"msg":       "Session attached",
		"session":   detail,
		"sessionId": sess.ID,
		"type":      "attached",
	})
	sess.mu.Unlock()
	if old != nil && old != client {
		old.closeWithFrame()
	}
	m.logf("SessionAttached [%s] from:%s", wtShortID(sess.ID), wtClientIP(conn.RemoteAddr().String()))
	m.readWSLoop(sess, client, conn, rw)
}

func (m *webTerminalManager) readWSLoop(sess *wtSession, client *wtWSClient, conn net.Conn, rw *bufio.ReadWriter) {
	defer func() {
		client.close()
		m.detachSession(sess, client)
	}()
	for {
		op, payload, err := wtReadFrame(rw.Reader)
		if err != nil {
			return
		}
		switch op {
		case 0x1:
			if len(payload) > 0 && payload[0] == '{' {
				var msg struct {
					Type string `json:"type"`
					Cols int    `json:"cols"`
					Rows int    `json:"rows"`
				}
				if json.Unmarshal(payload, &msg) == nil && msg.Type == "resize" {
					m.resizeSession(sess, msg.Cols, msg.Rows)
				}
				continue
			}
			m.sessionInput(sess, payload)
		case 0x2:
			m.sessionInput(sess, payload)
		case 0x8:
			_ = client.send(0x8, payload)
			return
		case 0x9:
			_ = client.send(0xA, payload)
		}
	}
}

// ---------------------------------------------------------------------------
// HTTP API dispatch
// ---------------------------------------------------------------------------

func wtParseBody(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}

func wtParseError(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "RequestParseError", "ret": 1})
}

func (m *webTerminalManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	// Config
	if path == "/api/webterminal/config" {
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			cfg := m.data.SessionConfig
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"config": cfg, "ret": 0})
		case http.MethodPut:
			var cfg wtSessionConfig
			if err := wtParseBody(r, &cfg); err != nil {
				wtParseError(w)
				return
			}
			m.mu.Lock()
			m.data.SessionConfig = cfg
			_ = m.saveLocked()
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	// Shells
	if path == "/api/webterminal/shells" && r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{
			"platform": "linux",
			"shells": []map[string]any{
				{"name": "Bash", "path": "/bin/bash", "platform": "unix"},
				{"name": "Sh", "path": "/bin/sh", "platform": "unix"},
				{"name": "Zsh", "path": "/bin/zsh", "platform": "unix"},
				{"name": "Fish", "path": "/usr/bin/fish", "platform": "unix"},
			},
			"ret": 0,
		})
		return
	}
	// Logs
	if path == "/api/webterminal/logs" && r.Method == http.MethodGet {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		if page <= 0 {
			page = 1
		}
		if pageSize <= 0 {
			pageSize = 10
		}
		m.mu.Lock()
		total := len(m.logs)
		var logs []wtLogEntry
		start := (page - 1) * pageSize
		if start < total && start >= 0 {
			end := start + pageSize
			if end > total {
				end = total
			}
			// newest first
			for i := start; i < end; i++ {
				idx := total - 1 - i
				if idx >= 0 {
					logs = append(logs, m.logs[idx])
				}
			}
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"logs": logs, "page": page, "pageSize": pageSize, "ret": 0, "total": total})
		return
	}
	// Global shortcuts
	if path == "/api/webterminal/globalshortcuts" {
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			shortcuts := m.data.GlobalShortcuts
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0, "shortcuts": shortcuts})
		case http.MethodPut:
			var shortcuts []wtShortcut
			if err := wtParseBody(r, &shortcuts); err != nil {
				wtParseError(w)
				return
			}
			m.mu.Lock()
			m.data.GlobalShortcuts = shortcuts
			_ = m.saveLocked()
			m.addLogLocked(fmt.Sprintf("GlobalShortcutsUpdated count:%d", len(shortcuts)))
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	// Split layout
	if path == "/api/webterminal/splitlayout" {
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			layout := m.data.SplitLayout
			var out any
			exists := layout != nil
			if layout != nil {
				cp := *layout
				if cp.Panes == nil {
					cp.Panes = []wtSplitPane{}
				}
				out = cp
			}
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"exists": exists, "layout": out, "ret": 0})
		case http.MethodPut:
			var layout wtSplitLayout
			if err := wtParseBody(r, &layout); err != nil {
				wtParseError(w)
				return
			}
			layout.SavedAt = time.Now().Format(time.RFC3339Nano)
			if layout.Panes == nil {
				layout.Panes = []wtSplitPane{}
			}
			m.mu.Lock()
			cp := layout
			m.data.SplitLayout = &cp
			_ = m.saveLocked()
			m.addLogLocked(fmt.Sprintf("SplitLayout saved: %d panes", len(layout.Panes)))
			m.addLogLocked(fmt.Sprintf("SplitLayout saved: %d panes, direction: %s, quad: %v", len(layout.Panes), layout.Direction, layout.IsQuadLayout))
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
		case http.MethodDelete:
			m.mu.Lock()
			m.data.SplitLayout = nil
			_ = m.saveLocked()
			m.addLogLocked("SplitLayout cleared")
			m.addLogLocked("SplitLayout cleared")
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	// Connections
	if path == "/api/webterminal/connections" || path == "/api/webterminal/connections/" {
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			var list []wtConnSummary
			if len(m.data.Connections) > 0 {
				list = make([]wtConnSummary, 0, len(m.data.Connections))
				for _, c := range m.data.Connections {
					if c != nil {
						list = append(list, wtConnectionSummary(c))
					}
				}
			}
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"list": list, "ret": 0})
		case http.MethodPost:
			var c wtConnection
			if err := wtParseBody(r, &c); err != nil {
				wtParseError(w)
				return
			}
			if err := wtNormalizeConnection(&c); err != nil {
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 2})
				return
			}
			m.mu.Lock()
			if _, existing := m.findConnectionLocked(c.Key); existing != nil {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "connection already exists: " + c.Key, "ret": 3})
				return
			}
			cc := c
			m.data.Connections = append(m.data.Connections, &cc)
			_ = m.saveLocked()
			m.addLogLocked(fmt.Sprintf("ConnectionAddSuccess [%s] type:%s", c.Name, c.Type))
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
		case http.MethodPut:
			var c wtConnection
			if err := wtParseBody(r, &c); err != nil {
				wtParseError(w)
				return
			}
			m.mu.Lock()
			idx, old := m.findConnectionLocked(c.Key)
			if old == nil {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "connection not found: " + c.Key, "ret": 3})
				return
			}
			wtPreserveSecrets(&c, old)
			if err := wtNormalizeConnection(&c); err != nil {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 2})
				return
			}
			m.data.Connections[idx] = &c
			_ = m.saveLocked()
			m.addLogLocked(fmt.Sprintf("ConnectionUpdateSuccess [%s]", c.Name))
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	if path == "/api/webterminal/connectionorderadjustment" && r.Method == http.MethodPut {
		var keys []string
		if err := wtParseBody(r, &keys); err != nil {
			wtParseError(w)
			return
		}
		m.mu.Lock()
		byKey := map[string]*wtConnection{}
		for _, c := range m.data.Connections {
			if c != nil {
				byKey[c.Key] = c
			}
		}
		used := map[string]bool{}
		var newList []*wtConnection
		for _, k := range keys {
			if c, ok := byKey[k]; ok && !used[k] {
				newList = append(newList, c)
				used[k] = true
			}
		}
		for _, c := range m.data.Connections {
			if c != nil && !used[c.Key] {
				newList = append(newList, c)
				used[c.Key] = true
			}
		}
		m.data.Connections = newList
		_ = m.saveLocked()
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	}
	if strings.HasPrefix(path, "/api/webterminal/connections/") {
		rest := strings.TrimPrefix(path, "/api/webterminal/connections/")
		if rest == "test" && r.Method == http.MethodPost {
			m.handleTestConnection(w, r)
			return
		}
		parts := strings.Split(rest, "/")
		key, _ := url.PathUnescape(parts[0])
		if len(parts) == 1 && key != "" {
			switch r.Method {
			case http.MethodGet:
				m.mu.Lock()
				_, c := m.findConnectionLocked(key)
				var safe *wtConnection
				if c != nil {
					safe = wtMaskConnection(c)
				}
				m.mu.Unlock()
				if safe == nil {
					writeJSON(w, 200, map[string]any{"msg": "connection not found: " + key, "ret": 1})
					return
				}
				writeJSON(w, 200, map[string]any{"connection": safe, "ret": 0})
				return
			case http.MethodDelete:
				m.mu.Lock()
				idx, c := m.findConnectionLocked(key)
				if c == nil {
					m.mu.Unlock()
					writeJSON(w, 200, map[string]any{"msg": "connection not found: " + key, "ret": 1})
					return
				}
				m.data.Connections = append(m.data.Connections[:idx], m.data.Connections[idx+1:]...)
				_ = m.saveLocked()
				m.addLogLocked(fmt.Sprintf("ConnectionDeleteSuccess [%s]", key))
				m.mu.Unlock()
				m.closeSessionsByConnectionKey(key)
				writeJSON(w, 200, map[string]any{"ret": 0})
				return
			}
		}
		if len(parts) == 2 && parts[1] == "quickaccess" && r.Method == http.MethodPut {
			var body struct {
				QuickAccessDirs []string `json:"quickAccessDirs"`
			}
			if err := wtParseBody(r, &body); err != nil {
				wtParseError(w)
				return
			}
			m.mu.Lock()
			_, c := m.findConnectionLocked(key)
			if c == nil {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "connection not found: " + key, "ret": 2})
				return
			}
			c.QuickAccessDirs = body.QuickAccessDirs
			_ = m.saveLocked()
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
			return
		}
		if len(parts) == 2 && parts[1] == "ssh-host-key" {
			switch r.Method {
			case http.MethodPut:
				var body struct {
					Host               string `json:"host"`
					Port               int    `json:"port"`
					HostKey            string `json:"hostKey"`
					HostKeyFingerprint string `json:"hostKeyFingerprint"`
					KeyType            string `json:"keyType"`
				}
				if err := wtParseBody(r, &body); err != nil {
					wtParseError(w)
					return
				}
				m.mu.Lock()
				_, c := m.findConnectionLocked(key)
				if c == nil {
					m.mu.Unlock()
					writeJSON(w, 200, map[string]any{"msg": "connection not found: " + key, "ret": 3})
					return
				}
				if body.HostKey == "" || body.HostKeyFingerprint == "" || c.SSHConfig == nil {
					m.mu.Unlock()
					writeJSON(w, 200, map[string]any{"msg": "SSHHostKeyRequired", "ret": 2})
					return
				}
				if body.Host != c.SSHConfig.Host || body.Port != c.SSHConfig.Port {
					m.mu.Unlock()
					writeJSON(w, 200, map[string]any{"msg": "connection target changed while saving SSH host key: " + key, "ret": 3})
					return
				}
				c.SSHConfig.HostKey = body.HostKey
				c.SSHConfig.HostKeyFingerprint = body.HostKeyFingerprint
				c.SSHConfig.HostKeyTrustedAt = time.Now().UTC().Format(time.RFC3339)
				_ = m.saveLocked()
				m.addLogLocked(fmt.Sprintf("ConnectionSSHHostKeyTrusted [%s] fingerprint:%s", key, body.HostKeyFingerprint))
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"ret": 0})
				return
			case http.MethodDelete:
				m.mu.Lock()
				_, c := m.findConnectionLocked(key)
				if c == nil {
					m.mu.Unlock()
					writeJSON(w, 200, map[string]any{"msg": "connection not found: " + key, "ret": 1})
					return
				}
				if c.SSHConfig != nil {
					c.SSHConfig.HostKey = ""
					c.SSHConfig.HostKeyFingerprint = ""
					c.SSHConfig.HostKeyTrustedAt = ""
				}
				_ = m.saveLocked()
				m.addLogLocked(fmt.Sprintf("ConnectionSSHHostKeyReset [%s]", key))
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"ret": 0})
				return
			}
		}
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	// Sessions
	if path == "/api/webterminal/sessions" && r.Method == http.MethodGet {
		m.mu.Lock()
		var list []wtSessionDetail
		for _, id := range m.sessionOrder {
			s := m.sessions[id]
			if s == nil {
				continue
			}
			s.mu.Lock()
			if !s.closed {
				list = append(list, s.detailLocked())
			}
			s.mu.Unlock()
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"list": list, "ret": 0})
		return
	}
	if strings.HasPrefix(path, "/api/webterminal/sessions/") {
		rest := strings.TrimPrefix(path, "/api/webterminal/sessions/")
		parts := strings.Split(rest, "/")
		id := parts[0]
		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				s := m.getSession(id)
				if s == nil {
					writeJSON(w, 200, map[string]any{"msg": "session not found: " + id, "ret": 1})
					return
				}
				s.mu.Lock()
				detail := s.detailLocked()
				s.mu.Unlock()
				writeJSON(w, 200, map[string]any{"ret": 0, "session": detail})
				return
			case http.MethodDelete:
				if !m.closeSessionByID(id) {
					writeJSON(w, 200, map[string]any{"msg": "session not found: " + id, "ret": 1})
					return
				}
				writeJSON(w, 200, map[string]any{"ret": 0})
				return
			}
		}
		if len(parts) == 2 && parts[1] == "remark" && r.Method == http.MethodPut {
			s := m.getSession(id)
			if s == nil {
				writeJSON(w, 200, map[string]any{"msg": "session not found: " + id, "ret": 2})
				return
			}
			var body struct {
				Remark string `json:"remark"`
			}
			if err := wtParseBody(r, &body); err != nil {
				wtParseError(w)
				return
			}
			s.mu.Lock()
			s.Remark = body.Remark
			s.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
			return
		}
		if len(parts) == 2 && parts[1] == "stats" && r.Method == http.MethodGet {
			s := m.getSession(id)
			if s == nil {
				writeJSON(w, 200, map[string]any{"msg": "session not found: " + id, "ret": 1})
				return
			}
			m.handleSessionStats(w, s)
			return
		}
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	// File browser support
	if strings.HasPrefix(path, "/api/webterminal/filebrowser/") && strings.HasSuffix(path, "/support") && r.Method == http.MethodGet {
		rest := strings.TrimPrefix(path, "/api/webterminal/filebrowser/")
		rest = strings.TrimSuffix(rest, "/support")
		s := m.getSession(rest)
		if s == nil {
			writeJSON(w, 200, map[string]any{"msg": "session not found: " + rest, "ret": 1})
			return
		}
		m.handleFileBrowserSupport(w, s)
		return
	}
	// SFTP endpoints
	if strings.HasPrefix(path, "/api/webterminal/sftp/") {
		rest := strings.TrimPrefix(path, "/api/webterminal/sftp/")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) == 2 {
			s := m.getSession(parts[0])
			if s == nil {
				writeJSON(w, 200, map[string]any{"msg": "session not found: " + parts[0], "ret": 1})
				return
			}
			m.handleSFTP(w, r, s, parts[1])
			return
		}
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

// ---------------------------------------------------------------------------
// Connection test
// ---------------------------------------------------------------------------

func (m *webTerminalManager) handleTestConnection(w http.ResponseWriter, r *http.Request) {
	var c wtConnection
	if err := wtParseBody(r, &c); err != nil {
		wtParseError(w)
		return
	}
	if err := wtNormalizeConnection(&c); err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 2})
		return
	}
	switch c.Type {
	case "local":
		d, err := newWTLocalDriver(c.LocalConfig, 120, 30)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "connection failed: " + err.Error(), "ret": 4})
			return
		}
		_ = d.Close()
	case "ssh":
		d, err := newWTSSHDriver(c.SSHConfig, 120, 30, true)
		if err != nil {
			var hkErr *wtSSHHostKeyError
			if errors.As(err, &hkErr) {
				writeJSON(w, 200, map[string]any{"msg": "SSHHostKeyUntrusted", "ret": 409, "sshHostKey": hkErr.Info})
				return
			}
			writeJSON(w, 200, map[string]any{"msg": "connection failed: " + err.Error(), "ret": 4})
			return
		}
		_ = d.Close()
	case "telnet":
		timeout := c.TelnetConfig.Timeout
		if timeout <= 0 {
			timeout = 10
		}
		conn, err := wtDialProxy(c.TelnetConfig.Proxy, c.TelnetConfig.Host, c.TelnetConfig.Port, time.Duration(timeout)*time.Second)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "connection failed: " + err.Error(), "ret": 4})
			return
		}
		_ = conn.Close()
	}
	m.logf("ConnectionTestSuccess [%s] type:%s", c.Name, c.Type)
	writeJSON(w, 200, map[string]any{"msg": "ConnectionTestSuccess", "ret": 0})
}

// ---------------------------------------------------------------------------
// Stats
// ---------------------------------------------------------------------------

func wtReadMemInfo() (total, free, avail, buffers, cached, swapTotal, swapFree int64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch strings.TrimSuffix(fields[0], ":") {
		case "MemTotal":
			total = v
		case "MemFree":
			free = v
		case "MemAvailable":
			avail = v
		case "Buffers":
			buffers = v
		case "Cached":
			cached = v
		case "SwapTotal":
			swapTotal = v
		case "SwapFree":
			swapFree = v
		}
	}
	return
}

func wtCPUUsage() float64 {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return 0
	}
	var vals []float64
	for _, f := range fields[1:] {
		v, _ := strconv.ParseFloat(f, 64)
		vals = append(vals, v)
	}
	var total float64
	for _, v := range vals {
		total += v
	}
	if total <= 0 || len(vals) < 4 {
		return 0
	}
	idle := vals[3]
	if len(vals) > 4 {
		idle += vals[4]
	}
	usage := 100 - idle*100/total
	if usage < 0 {
		usage = 0
	}
	if usage > 100 {
		usage = 100
	}
	return math.Round(usage*10) / 10
}

func wtLocalStats() map[string]any {
	totalKB, freeKB, availKB, buffersKB, cachedKB, swapTotalKB, swapFreeKB := wtReadMemInfo()
	memTotal := totalKB * 1024
	memFree := freeKB * 1024
	var memUsed int64
	if availKB > 0 {
		memUsed = (totalKB - availKB) * 1024
	} else {
		memUsed = (totalKB - freeKB - buffersKB - cachedKB) * 1024
	}
	if memUsed < 0 {
		memUsed = 0
	}
	memUsage := 0.0
	if memTotal > 0 {
		memUsage = float64(memUsed) / float64(memTotal) * 100
	}
	swapTotal := swapTotalKB * 1024
	swapUsed := (swapTotalKB - swapFreeKB) * 1024
	if swapUsed < 0 {
		swapUsed = 0
	}
	var diskTotal, diskUsed int64
	var diskUsage float64
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil {
		diskTotal = int64(st.Blocks) * int64(st.Bsize)
		diskUsed = int64(st.Blocks-st.Bfree) * int64(st.Bsize)
		if diskTotal > 0 {
			diskUsage = float64(diskUsed) / float64(diskTotal) * 100
		}
	}
	load := ""
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			load = strings.Join(f[:3], " ")
		}
	}
	return map[string]any{
		"cpuUsage":    wtCPUUsage(),
		"memTotal":    memTotal,
		"memUsed":     memUsed,
		"memFree":     memFree,
		"memUsage":    memUsage,
		"swapTotal":   swapTotal,
		"swapUsed":    swapUsed,
		"diskTotal":   diskTotal,
		"diskUsed":    diskUsed,
		"diskUsage":   diskUsage,
		"uptime":      "",
		"loadAverage": load,
	}
}

func (m *webTerminalManager) handleSessionStats(w http.ResponseWriter, s *wtSession) {
	if s.ConnectionType == "telnet" {
		writeJSON(w, 200, map[string]any{"msg": "System stats not supported", "ret": 2})
		return
	}
	if s.ConnectionType == "ssh" {
		stats := m.sshStats(s)
		writeJSON(w, 200, map[string]any{"ret": 0, "stats": stats})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "stats": wtLocalStats()})
}

func wtSSHExecOutput(client *ssh.Client, cmd string) string {
	sess, err := client.NewSession()
	if err != nil {
		return ""
	}
	defer sess.Close()
	out, err := sess.Output(cmd)
	if err != nil && len(out) == 0 {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (m *webTerminalManager) sshStats(s *wtSession) map[string]any {
	stats := map[string]any{
		"cpuUsage": 0.0, "memTotal": int64(0), "memUsed": int64(0), "memFree": int64(0), "memUsage": 0.0,
		"swapTotal": int64(0), "swapUsed": int64(0), "diskTotal": int64(0), "diskUsed": int64(0), "diskUsage": 0.0,
		"uptime": "", "loadAverage": "",
	}
	s.mu.Lock()
	drv, ok := s.driver.(*wtSSHDriver)
	s.mu.Unlock()
	if !ok || drv == nil {
		return stats
	}
	cpuOut := wtSSHExecOutput(drv.client, `awk '/^cpu / {usage=100-($5*100/($2+$3+$4+$5+$6+$7+$8)); printf "%.1f\n", usage}' /proc/stat 2>/dev/null || top -bn1 | grep "Cpu(s)" | awk '{print $2}' 2>/dev/null`)
	if v, err := strconv.ParseFloat(strings.TrimSpace(cpuOut), 64); err == nil {
		stats["cpuUsage"] = v
	}
	memOut := wtSSHExecOutput(drv.client, `cat /proc/meminfo 2>/dev/null | grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapTotal|SwapFree):' | awk '{print $1, $2}'`)
	var totalKB, freeKB, availKB, buffersKB, cachedKB, swapTotalKB, swapFreeKB int64
	for _, line := range strings.Split(memOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseInt(fields[1], 10, 64)
		switch strings.TrimSuffix(fields[0], ":") {
		case "MemTotal":
			totalKB = v
		case "MemFree":
			freeKB = v
		case "MemAvailable":
			availKB = v
		case "Buffers":
			buffersKB = v
		case "Cached":
			cachedKB = v
		case "SwapTotal":
			swapTotalKB = v
		case "SwapFree":
			swapFreeKB = v
		}
	}
	memTotal := totalKB * 1024
	memFree := freeKB * 1024
	var memUsed int64
	if availKB > 0 {
		memUsed = (totalKB - availKB) * 1024
	} else if totalKB > 0 {
		memUsed = (totalKB - freeKB - buffersKB - cachedKB) * 1024
	}
	if memUsed < 0 {
		memUsed = 0
	}
	memUsage := 0.0
	if memTotal > 0 {
		memUsage = float64(memUsed) / float64(memTotal) * 100
	}
	swapTotal := swapTotalKB * 1024
	swapUsed := (swapTotalKB - swapFreeKB) * 1024
	if swapUsed < 0 {
		swapUsed = 0
	}
	stats["memTotal"] = memTotal
	stats["memUsed"] = memUsed
	stats["memFree"] = memFree
	stats["memUsage"] = memUsage
	stats["swapTotal"] = swapTotal
	stats["swapUsed"] = swapUsed
	diskOut := wtSSHExecOutput(drv.client, `df -B1 / 2>/dev/null | tail -1 | awk '{print $2, $3, $5}'`)
	df := strings.Fields(diskOut)
	if len(df) >= 2 {
		if v, err := strconv.ParseInt(df[0], 10, 64); err == nil {
			stats["diskTotal"] = v
		}
		if v, err := strconv.ParseInt(df[1], 10, 64); err == nil {
			stats["diskUsed"] = v
		}
		if len(df) >= 3 {
			if v, err := strconv.ParseFloat(strings.TrimSuffix(df[2], "%"), 64); err == nil {
				stats["diskUsage"] = v
			}
		}
	}
	stats["uptime"] = wtSSHExecOutput(drv.client, `uptime -p 2>/dev/null || uptime | awk -F'up ' '{print $2}' | awk -F',' '{print $1}'`)
	stats["loadAverage"] = wtSSHExecOutput(drv.client, `cat /proc/loadavg 2>/dev/null | awk '{print $1, $2, $3}'`)
	return stats
}

func (m *webTerminalManager) handleFileBrowserSupport(w http.ResponseWriter, s *wtSession) {
	switch s.ConnectionType {
	case "local":
		writeJSON(w, 200, map[string]any{"canDownload": true, "canUpload": true, "mode": "sftp", "ret": 0, "scp": true, "sftp": true, "supported": true})
	case "ssh":
		s.mu.Lock()
		drv, ok := s.driver.(*wtSSHDriver)
		s.mu.Unlock()
		sftpOK := false
		if ok && drv != nil {
			if sess, err := drv.client.NewSession(); err == nil {
				if err := sess.RequestSubsystem("sftp"); err == nil {
					sftpOK = true
				}
				_ = sess.Close()
			}
		}
		if sftpOK {
			writeJSON(w, 200, map[string]any{"canDownload": true, "canUpload": true, "mode": "sftp", "ret": 0, "scp": true, "sftp": true, "supported": true})
		} else {
			writeJSON(w, 200, map[string]any{"canDownload": true, "canUpload": true, "mode": "scp", "ret": 0, "scp": true, "sftp": false, "supported": true})
		}
	default:
		writeJSON(w, 200, map[string]any{"canDownload": false, "canUpload": false, "mode": "", "ret": 0, "scp": false, "sftp": false, "supported": false})
	}
}

// ---------------------------------------------------------------------------
// SFTP endpoints (local filesystem; SSH session limited support)
// ---------------------------------------------------------------------------

func wtCleanPath(p string) string {
	if p == "" {
		return "/"
	}
	return filepath.Clean(p)
}

func wtModeString(m os.FileMode) string {
	var b strings.Builder
	switch {
	case m&os.ModeSymlink != 0:
		b.WriteByte('l')
	case m.IsDir():
		b.WriteByte('d')
	default:
		b.WriteByte('-')
	}
	perm := m.Perm()
	bits := []os.FileMode{0400, 0200, 0100, 0040, 0020, 0010, 0004, 0002, 0001}
	chars := []byte{'r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'}
	for i, bit := range bits {
		if perm&bit != 0 {
			b.WriteByte(chars[i])
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

type wtSFTPFile struct {
	IsSymlink  bool   `json:"isSymlink,omitempty"`
	LinkTarget string `json:"linkTarget,omitempty"`
	LinkStatus string `json:"linkStatus,omitempty"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"`
	ModTime    int64  `json:"modTime"`
	IsDir      bool   `json:"isDir"`
}

func (m *webTerminalManager) handleSFTP(w http.ResponseWriter, r *http.Request, s *wtSession, op string) {
	if s.ConnectionType == "ssh" {
		m.handleSFTPSSH(w, r, s, op)
		return
	}
	if s.ConnectionType != "local" {
		writeJSON(w, 200, map[string]any{"msg": "SFTP not supported", "ret": 5})
		return
	}
	switch op {
	case "list":
		if r.Method != http.MethodGet {
			writePlain(w, 404, "Are you ok？")
			return
		}
		target := wtCleanPath(r.URL.Query().Get("path"))
		entries, err := os.ReadDir(target)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "failed to read directory: " + err.Error(), "ret": 3})
			return
		}
		files := make([]wtSFTPFile, 0, len(entries))
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				continue
			}
			f := wtSFTPFile{
				Name:    e.Name(),
				Path:    filepath.Join(target, e.Name()),
				Size:    info.Size(),
				Mode:    wtModeString(info.Mode()),
				ModTime: info.ModTime().Unix(),
				IsDir:   info.IsDir(),
			}
			if info.Mode()&os.ModeSymlink != 0 {
				f.IsSymlink = true
				f.LinkStatus = "unresolved"
				if lt, err := os.Readlink(f.Path); err == nil {
					f.LinkTarget = lt
				}
			}
			files = append(files, f)
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
		writeJSON(w, 200, map[string]any{"files": files, "mode": "sftp", "path": target, "ret": 0})
	case "resolve-link":
		if r.Method != http.MethodGet {
			writePlain(w, 404, "Are you ok？")
			return
		}
		p := r.URL.Query().Get("path")
		if p == "" {
			writeJSON(w, 200, map[string]any{"msg": "Invalid path", "ret": 1})
			return
		}
		target := wtCleanPath(p)
		info, err := os.Lstat(target)
		if err != nil {
			writeJSON(w, 200, map[string]any{"link": map[string]any{"isSymlink": true, "linkStatus": "missing"}, "ret": 0})
			return
		}
		if info.Mode()&os.ModeSymlink == 0 {
			writeJSON(w, 200, map[string]any{"link": map[string]any{"isSymlink": true, "linkStatus": "not_symlink"}, "ret": 0})
			return
		}
		lt, err := os.Readlink(target)
		if err != nil {
			writeJSON(w, 200, map[string]any{"link": map[string]any{"isSymlink": true, "linkStatus": "missing"}, "ret": 0})
			return
		}
		link := map[string]any{"isSymlink": true, "linkTarget": lt}
		resolved := lt
		if !filepath.IsAbs(resolved) {
			resolved = filepath.Join(filepath.Dir(target), lt)
		}
		resolved = filepath.Clean(resolved)
		st, err := os.Stat(resolved)
		if err != nil {
			link["linkStatus"] = "missing"
		} else {
			link["linkStatus"] = "ok"
			link["resolvedPath"] = resolved
			if st.IsDir() {
				link["targetIsDir"] = true
			}
		}
		writeJSON(w, 200, map[string]any{"link": link, "ret": 0})
	case "read":
		if r.Method != http.MethodGet {
			writePlain(w, 404, "Are you ok？")
			return
		}
		p := r.URL.Query().Get("path")
		if p == "" {
			writeJSON(w, 200, map[string]any{"msg": "path is required", "ret": 1})
			return
		}
		target := wtCleanPath(p)
		if st, err := os.Stat(target); err == nil && st.IsDir() {
			writeJSON(w, 200, map[string]any{"msg": fmt.Sprintf("read %s: is a directory", target), "ret": 5})
			return
		}
		data, err := os.ReadFile(target)
		if err != nil {
			if os.IsNotExist(err) {
				writeJSON(w, 200, map[string]any{"msg": "failed to open file: " + err.Error(), "ret": 4})
			} else {
				writeJSON(w, 200, map[string]any{"msg": "failed to open file: " + err.Error(), "ret": 4})
			}
			return
		}
		writeJSON(w, 200, map[string]any{"content": string(data), "path": target, "ret": 0})
	case "write":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "Are you ok？")
			return
		}
		var body struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if err := wtParseBody(r, &body); err != nil {
			wtParseError(w)
			return
		}
		if body.Path == "" {
			writeJSON(w, 200, map[string]any{"msg": "path is required", "ret": 1})
			return
		}
		target := wtCleanPath(body.Path)
		_ = os.MkdirAll(filepath.Dir(target), 0755)
		if err := os.WriteFile(target, []byte(body.Content), 0644); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
			return
		}
		writeJSON(w, 200, map[string]any{"path": target, "ret": 0})
	case "mkdir":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "Are you ok？")
			return
		}
		var body struct {
			Path string `json:"path"`
		}
		if err := wtParseBody(r, &body); err != nil {
			wtParseError(w)
			return
		}
		if body.Path != "" {
			if err := os.MkdirAll(wtCleanPath(body.Path), 0755); err != nil {
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
				return
			}
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
	case "touch":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "Are you ok？")
			return
		}
		var body struct {
			Path string `json:"path"`
		}
		if err := wtParseBody(r, &body); err != nil {
			wtParseError(w)
			return
		}
		if body.Path == "" {
			writeJSON(w, 200, map[string]any{"msg": "path is required", "ret": 1})
			return
		}
		target := wtCleanPath(body.Path)
		_ = os.MkdirAll(filepath.Dir(target), 0755)
		f, err := os.OpenFile(target, os.O_CREATE|os.O_RDWR, 0644)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
			return
		}
		_ = f.Close()
		now := time.Now()
		_ = os.Chtimes(target, now, now)
		writeJSON(w, 200, map[string]any{"ret": 0})
	case "remove":
		if r.Method != http.MethodDelete {
			writePlain(w, 404, "Are you ok？")
			return
		}
		p := r.URL.Query().Get("path")
		if p == "" {
			writeJSON(w, 200, map[string]any{"msg": "path is required", "ret": 1})
			return
		}
		target := wtCleanPath(p)
		if _, err := os.Lstat(target); err != nil {
			writeJSON(w, 200, map[string]any{"msg": "failed to stat: " + err.Error(), "ret": 4})
			return
		}
		if err := os.RemoveAll(target); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
	case "rename":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "Are you ok？")
			return
		}
		var body struct {
			OldPath string `json:"oldPath"`
			NewPath string `json:"newPath"`
		}
		if err := wtParseBody(r, &body); err != nil {
			wtParseError(w)
			return
		}
		oldp := wtCleanPath(body.OldPath)
		newp := wtCleanPath(body.NewPath)
		if err := os.Rename(oldp, newp); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
	case "copy":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "Are you ok？")
			return
		}
		var body struct {
			SrcPath string `json:"src_path"`
			DstPath string `json:"dst_path"`
		}
		if err := wtParseBody(r, &body); err != nil {
			wtParseError(w)
			return
		}
		if body.SrcPath == "" || body.DstPath == "" {
			writeJSON(w, 200, map[string]any{"msg": "src_path and dst_path are required", "ret": 1})
			return
		}
		src := wtCleanPath(body.SrcPath)
		dst := wtCleanPath(body.DstPath)
		st, err := os.Stat(src)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "source not found: " + err.Error(), "ret": 4})
			return
		}
		if err := wtCopyPath(src, dst, st); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
	case "chmod":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "Are you ok？")
			return
		}
		var body struct {
			Path        string `json:"path"`
			Permissions string `json:"permissions"`
		}
		if err := wtParseBody(r, &body); err != nil {
			wtParseError(w)
			return
		}
		if body.Path == "" || body.Permissions == "" {
			writeJSON(w, 200, map[string]any{"msg": "path and permissions are required", "ret": 1})
			return
		}
		mode, err := strconv.ParseUint(strings.TrimPrefix(body.Permissions, "0o"), 8, 32)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "invalid permissions: " + body.Permissions, "ret": 4})
			return
		}
		if err := os.Chmod(wtCleanPath(body.Path), os.FileMode(mode)); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
	case "compress":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "Are you ok？")
			return
		}
		var body struct {
			Paths      []string `json:"paths"`
			OutputPath string   `json:"output_path"`
			OutputName string   `json:"output_name"`
		}
		if err := wtParseBody(r, &body); err != nil {
			wtParseError(w)
			return
		}
		if len(body.Paths) == 0 {
			writeJSON(w, 200, map[string]any{"msg": "paths are required", "ret": 1})
			return
		}
		outPath := body.OutputPath
		if outPath == "" {
			outPath = filepath.Dir(wtCleanPath(body.Paths[0]))
		}
		name := body.OutputName
		if name == "" {
			name = "archive_" + time.Now().Format("20060102_150405") + ".tar.gz"
		} else if !strings.HasSuffix(strings.ToLower(name), ".tar.gz") {
			name += ".tar.gz"
		}
		full := filepath.Join(wtCleanPath(outPath), name)
		if err := wtCreateTarGz(full, body.Paths); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
			return
		}
		writeJSON(w, 200, map[string]any{"output": full, "ret": 0})
	case "decompress":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "Are you ok？")
			return
		}
		var body struct {
			FilePath   string `json:"file_path"`
			OutputPath string `json:"output_path"`
		}
		if err := wtParseBody(r, &body); err != nil {
			wtParseError(w)
			return
		}
		if body.FilePath == "" {
			writeJSON(w, 200, map[string]any{"msg": "file_path is required", "ret": 1})
			return
		}
		archive := wtCleanPath(body.FilePath)
		format := wtArchiveFormat(archive)
		if format == "" {
			writeJSON(w, 200, map[string]any{"msg": "unsupported archive format: " + filepath.Ext(archive), "ret": 4})
			return
		}
		out := body.OutputPath
		if out == "" {
			out = filepath.Dir(archive)
		}
		if err := wtExtractArchive(archive, wtCleanPath(out), format); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
	case "preview-archive":
		if r.Method != http.MethodGet {
			writePlain(w, 404, "Are you ok？")
			return
		}
		p := r.URL.Query().Get("path")
		if p == "" {
			writeJSON(w, 200, map[string]any{"msg": "path is required", "ret": 1})
			return
		}
		archive := wtCleanPath(p)
		format := wtArchiveFormat(archive)
		if format == "" {
			writeJSON(w, 200, map[string]any{"msg": "unsupported archive format: " + filepath.Ext(archive), "ret": 4})
			return
		}
		names, err := wtListArchive(archive, format)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
			return
		}
		content := ""
		if len(names) > 0 {
			content = strings.Join(names, "\n") + "\n"
		}
		writeJSON(w, 200, map[string]any{"content": content, "path": archive, "ret": 0})
	case "download.withoutcompression":
		if r.Method != http.MethodGet {
			writePlain(w, 404, "Are you ok？")
			return
		}
		m.handleSFTPDownload(w, r, s)
	case "upload":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "Are you ok？")
			return
		}
		m.handleSFTPUpload(w, r)
	case "upload-streaming":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "Are you ok？")
			return
		}
		m.handleSFTPUploadStreaming(w, r)
	default:
		writePlain(w, 404, "Are you ok？")
	}
}

func wtCopyPath(src, dst string, st os.FileInfo) error {
	if st.IsDir() {
		if err := os.MkdirAll(dst, st.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			sp := filepath.Join(src, e.Name())
			dp := filepath.Join(dst, e.Name())
			info, err := e.Info()
			if err != nil {
				continue
			}
			if err := wtCopyPath(sp, dp, info); err != nil {
				return err
			}
		}
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	_ = os.MkdirAll(filepath.Dir(dst), 0755)
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, st.Mode().Perm())
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	cerr := out.Close()
	if err != nil {
		return err
	}
	return cerr
}

func wtArchiveFormat(p string) string {
	l := strings.ToLower(p)
	switch {
	case strings.HasSuffix(l, ".tar.gz"), strings.HasSuffix(l, ".tgz"):
		return "tar.gz"
	case strings.HasSuffix(l, ".tar"):
		return "tar"
	case strings.HasSuffix(l, ".zip"):
		return "zip"
	}
	return ""
}

func wtCreateTarGz(dst string, paths []string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	var addPath func(abs, rel string) error
	addPath = func(abs, rel string) error {
		info, err := os.Stat(abs)
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if info.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.IsDir() {
			entries, err := os.ReadDir(abs)
			if err != nil {
				return err
			}
			for _, e := range entries {
				if err := addPath(filepath.Join(abs, e.Name()), filepath.Join(rel, e.Name())); err != nil {
					return err
				}
			}
			return nil
		}
		in, err := os.Open(abs)
		if err != nil {
			return err
		}
		_, err = io.Copy(tw, in)
		_ = in.Close()
		return err
	}
	for _, p := range paths {
		abs := wtCleanPath(p)
		base := filepath.Base(abs)
		if err := addPath(abs, base); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = f.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func wtListArchive(path, format string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var names []string
	switch format {
	case "tar.gz", "tar":
		var r io.Reader = f
		if format == "tar.gz" {
			gz, err := gzip.NewReader(f)
			if err != nil {
				return nil, err
			}
			defer gz.Close()
			r = gz
		}
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			names = append(names, h.Name)
		}
	case "zip":
		st, _ := f.Stat()
		zr, err := zip.NewReader(f, st.Size())
		if err != nil {
			return nil, err
		}
		for _, zf := range zr.File {
			names = append(names, zf.Name)
		}
	}
	return names, nil
}

func wtSafeJoin(base, name string) string {
	clean := filepath.Clean(filepath.FromSlash(name))
	if filepath.IsAbs(clean) {
		clean = strings.TrimPrefix(clean, string(filepath.Separator))
	}
	target := filepath.Join(base, clean)
	absBase, _ := filepath.Abs(base)
	absTarget, _ := filepath.Abs(target)
	if absTarget != absBase && !strings.HasPrefix(absTarget, absBase+string(filepath.Separator)) {
		return filepath.Join(base, filepath.Base(clean))
	}
	return target
}

func wtExtractArchive(path, outDir, format string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	switch format {
	case "tar.gz", "tar":
		var r io.Reader = f
		if format == "tar.gz" {
			gz, err := gzip.NewReader(f)
			if err != nil {
				return err
			}
			defer gz.Close()
			r = gz
		}
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			target := wtSafeJoin(outDir, h.Name)
			switch h.Typeflag {
			case tar.TypeDir:
				if err := os.MkdirAll(target, os.FileMode(h.Mode)); err != nil {
					return err
				}
			case tar.TypeReg, tar.TypeRegA:
				_ = os.MkdirAll(filepath.Dir(target), 0755)
				out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(h.Mode))
				if err != nil {
					return err
				}
				if _, err := io.Copy(out, tr); err != nil {
					_ = out.Close()
					return err
				}
				_ = out.Close()
			}
		}
	case "zip":
		st, _ := f.Stat()
		zr, err := zip.NewReader(f, st.Size())
		if err != nil {
			return err
		}
		for _, zf := range zr.File {
			target := wtSafeJoin(outDir, zf.Name)
			if zf.FileInfo().IsDir() {
				if err := os.MkdirAll(target, 0755); err != nil {
					return err
				}
				continue
			}
			_ = os.MkdirAll(filepath.Dir(target), 0755)
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, zf.Mode())
			if err != nil {
				_ = rc.Close()
				return err
			}
			_, err = io.Copy(out, rc)
			_ = rc.Close()
			_ = out.Close()
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *webTerminalManager) handleSFTPDownload(w http.ResponseWriter, r *http.Request, s *wtSession) {
	p := r.URL.Query().Get("path")
	if p == "" {
		writeJSON(w, 200, map[string]any{"msg": "path is required", "ret": 1})
		return
	}
	if s.ConnectionType == "ssh" {
		m.sshSFTPDownload(w, r, s, wtCleanPath(p))
		return
	}
	target := wtCleanPath(p)
	st, err := os.Stat(target)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "failed to stat: " + err.Error(), "ret": 4})
		return
	}
	if st.IsDir() {
		writeJSON(w, 200, map[string]any{"msg": "cannot download directory", "ret": 5})
		return
	}
	f, err := os.Open(target)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
		return
	}
	defer f.Close()
	name := filepath.Base(target)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, strings.ReplaceAll(name, `"`, `\"`), url.PathEscape(name)))
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.WriteHeader(200)
	_, _ = io.Copy(w, f)
}

func (m *webTerminalManager) handleSFTPUpload(w http.ResponseWriter, r *http.Request) {
	mr, err := r.MultipartReader()
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "parse form failed: " + err.Error(), "ret": 1})
		return
	}
	target := ""
	var fileData []byte
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "parse form failed: " + err.Error(), "ret": 1})
			return
		}
		name := part.FormName()
		if name == "path" {
			b, _ := io.ReadAll(io.LimitReader(part, 1<<20))
			target = string(b)
		} else if name == "file" {
			fileData, _ = io.ReadAll(part)
		}
		part.Close()
	}
	if target == "" {
		writeJSON(w, 200, map[string]any{"msg": "path is required", "ret": 1})
		return
	}
	target = wtCleanPath(target)
	f, err := os.Create(target)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "failed to create file: " + err.Error(), "ret": 5})
		return
	}
	_, werr := f.Write(fileData)
	_ = f.Close()
	if werr != nil {
		writeJSON(w, 200, map[string]any{"msg": "failed to write file: " + werr.Error(), "ret": 5})
		return
	}
	writeJSON(w, 200, map[string]any{"mode": "sftp", "path": target, "ret": 0})
}

func (m *webTerminalManager) handleSFTPUploadStreaming(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("filename")
	if filename == "" {
		writeJSON(w, 200, map[string]any{"msg": "filename is required", "ret": 1})
		return
	}
	target := wtCleanPath(r.URL.Query().Get("path"))
	f, err := os.Create(target)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "copy data error: failed to create file: " + err.Error(), "ret": 4})
		return
	}
	n, err := io.Copy(f, r.Body)
	_ = f.Close()
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "copy data error: " + err.Error(), "ret": 4})
		return
	}
	writeJSON(w, 200, map[string]any{"path": target, "ret": 0, "size": n})
}

// SSH SFTP endpoints: minimal exec fallback (mode scp) plus unsupported paths.
func (m *webTerminalManager) handleSFTPSSH(w http.ResponseWriter, r *http.Request, s *wtSession, op string) {
	s.mu.Lock()
	drv, ok := s.driver.(*wtSSHDriver)
	s.mu.Unlock()
	if !ok || drv == nil {
		writeJSON(w, 200, map[string]any{"msg": "SFTP not supported", "ret": 5})
		return
	}
	switch op {
	case "list":
		if r.Method != http.MethodGet {
			writePlain(w, 404, "Are you ok？")
			return
		}
		target := wtCleanPath(r.URL.Query().Get("path"))
		cmd := fmt.Sprintf("ls -la --time-style=+%%s '%s' 2>/dev/null || ls -la '%s'", strings.ReplaceAll(target, "'", "'\"'\"'"), strings.ReplaceAll(target, "'", "'\"'\"'"))
		out := wtSSHExecOutput(drv.client, cmd)
		files := make([]wtSFTPFile, 0)
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 9 {
				continue
			}
			name := strings.Join(fields[8:], " ")
			if name == "." || name == ".." {
				continue
			}
			mode := fields[0]
			var size int64
			if v, err := strconv.ParseInt(fields[4], 10, 64); err == nil {
				size = v
			}
			var mt int64
			if v, err := strconv.ParseInt(fields[5], 10, 64); err == nil {
				mt = v
			}
			files = append(files, wtSFTPFile{
				Name:    name,
				Path:    filepath.Join(target, name),
				Size:    size,
				Mode:    mode,
				ModTime: mt,
				IsDir:   strings.HasPrefix(mode, "d"),
			})
		}
		writeJSON(w, 200, map[string]any{"files": files, "mode": "scp", "path": target, "ret": 0})
	default:
		writeJSON(w, 200, map[string]any{"msg": "SFTP not supported", "ret": 5})
	}
}

func (m *webTerminalManager) sshSFTPDownload(w http.ResponseWriter, r *http.Request, s *wtSession, target string) {
	s.mu.Lock()
	drv, ok := s.driver.(*wtSSHDriver)
	s.mu.Unlock()
	if !ok || drv == nil {
		writeJSON(w, 200, map[string]any{"msg": "SFTP not supported", "ret": 5})
		return
	}
	sess, err := drv.client.NewSession()
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
		return
	}
	defer sess.Close()
	out, err := sess.Output("cat " + wtShellQuote(target))
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 4})
		return
	}
	name := filepath.Base(target)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, name, url.PathEscape(name)))
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(200)
	_, _ = w.Write(out)
}

// ---------------------------------------------------------------------------
// Search WebSocket
// ---------------------------------------------------------------------------

func (m *webTerminalManager) handleSearchWS(s *wtSession, r *http.Request, conn net.Conn, rw *bufio.ReadWriter) {
	client := newWTWSClient(conn, rw)
	defer client.close()
	q := r.URL.Query()
	base := wtCleanPath(q.Get("path"))
	keyword := q.Get("keyword")
	recursive := true
	if v := q.Get("recursive"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			recursive = b
		}
	}
	maxDepth := 5
	if v := q.Get("maxDepth"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			maxDepth = n
		}
	}
	_ = client.sendJSON(map[string]any{"keyword": keyword, "path": base, "type": "start"})
	count := 0
	scannedDirs := 0
	scannedEntries := 0
	truncated := false
	kw := strings.ToLower(keyword)
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if truncated {
			return
		}
		_ = client.sendJSON(map[string]any{"path": dir, "type": "scanning"})
		scannedDirs++
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			scannedEntries++
			info, err := e.Info()
			if err != nil {
				continue
			}
			name := e.Name()
			match := kw == "" || strings.Contains(strings.ToLower(name), kw)
			if match {
				count++
				if count > 5000 {
					count = 5000
					truncated = true
					return
				}
				_ = client.sendJSON(map[string]any{
					"file": map[string]any{
						"isDir":     info.IsDir(),
						"modTime":   info.ModTime().Unix(),
						"mode":      wtModeString(info.Mode()),
						"name":      name,
						"path":      filepath.Join(dir, name),
						"searchDir": dir,
						"size":      info.Size(),
					},
					"type": "result",
				})
			}
			if recursive && info.IsDir() && depth < maxDepth {
				walk(filepath.Join(dir, name), depth+1)
			}
		}
	}
	if st, err := os.Stat(base); err == nil && st.IsDir() {
		walk(base, 0)
	}
	_ = client.sendJSON(map[string]any{
		"count":          count,
		"scannedDirs":    scannedDirs,
		"scannedEntries": scannedEntries,
		"truncated":      truncated,
		"type":           "complete",
	})
}
