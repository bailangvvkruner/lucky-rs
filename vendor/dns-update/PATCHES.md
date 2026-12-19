# Local patch for lucky-rs

Source: `dns-update` 0.6.6 (crates.io, Apache-2.0 OR MIT, Stalwart Labs LLC).

Changes applied to the vendored copy:

1. `ring` feature: `reqwest/native-tls` → `reqwest/rustls-no-provider`.
   Upstream 0.6.6's `ring` feature still enabled OpenSSL via `reqwest/native-tls`, which
   breaks static musl/OpenWRT cross builds and duplicates the TLS stack already used by
   lucky-rs (rustls + ring). With `rustls-no-provider`, lucky-rs installs the rustls ring
   crypto provider at startup.
2. Removed `src/tests` and `pub mod tests;` plus `[dev-dependencies]` (test fixtures only,
   not needed by lucky-rs).

Everything else is unchanged upstream 0.6.6.
