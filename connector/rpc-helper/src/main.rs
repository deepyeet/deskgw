//! stdin NDJSON requests -> framed stdout responses.
//! Frame: u32 LE length + payload. Screenshot payload is raw PNG bytes
//! prefixed by b"PNG\n"; other payloads are small JSON. No file paths are
//! accepted or written; caller (deskgw) owns tmpfs/TTL handling.
//!
//! FAIL CLOSED: without the explicit `mock` test-harness feature this
//! binary exits nonzero immediately and emits no success frames. The real
//! ironrdp-rpc transport is not implemented until U0 verifies 0.4.0 shapes;
//! a deployed build must never silently serve mock screenshots/status.

#[cfg(feature = "mock")]
use rpc_helper::{parse_request, MockTransport, Response, Transport};
#[cfg(feature = "mock")]
use std::io::{BufRead, Write};

#[cfg(feature = "mock")]
fn frame(out: &mut impl Write, payload: &[u8]) -> std::io::Result<()> {
    out.write_all(&(payload.len() as u32).to_le_bytes())?;
    out.write_all(payload)?;
    out.flush()
}

#[cfg(not(feature = "mock"))]
fn main() {
    eprintln!("rpc-helper: ironrdp transport not implemented (U0); refusing to serve mock success");
    std::process::exit(2);
}

#[cfg(feature = "mock")]
fn main() {
    eprintln!("rpc-helper: MOCK transport (test harness only, not for deployment)");
    let mut transport = MockTransport::default();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = match line { Ok(l) => l, Err(_) => break };
        if line.trim().is_empty() { continue; }
        let payload: Vec<u8> = match parse_request(&line) {
            Ok(req) => match transport.send(&req) {
                Ok(Response::ScreenshotPng(png)) => {
                    let mut v = b"PNG\n".to_vec();
                    v.extend_from_slice(&png);
                    v
                }
                Ok(Response::Status(s)) => format!("{{\"ok\":true,\"status\":{:?}}}", s).into_bytes(),
                Ok(Response::Frame(n)) => format!("{{\"ok\":true,\"frame\":{n}}}").into_bytes(),
                Ok(Response::Ok) => b"{\"ok\":true}".to_vec(),
                Err(_) => b"{\"ok\":false,\"error\":\"transport\"}".to_vec(),
            },
            Err(e) => format!("{{\"ok\":false,\"error\":{:?}}}", e.to_string()).into_bytes(),
        };
        if frame(&mut stdout, &payload).is_err() { break; }
    }
}
