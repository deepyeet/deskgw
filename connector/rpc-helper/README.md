# rpc-helper (U1b skeleton)

Allowlist-only stdin helper between deskgw and the ironrdp-agent daemon.
Requests: NDJSON on stdin. Responses: u32-LE framed payloads on stdout;
screenshot payload is `PNG\n` + raw PNG bytes (pipe return, no file path).
Typed text travels on stdin, never argv. Connect properties come from a
fixed template in `src/lib.rs` (clipboard/rdpdr/drives/printers/smartcards
hard-off, mandatory SHA-256 cert pin, no password field — daemon overlay
owned by deskgw holds credentials). Forbidden upstream ops (now, rail,
clipboard, rdpdr, gw-forward, cert trust, shell/raw passthrough) have no
constructible variant; unknown ops/fields fail parsing.

## Compile probe report (2026-12-24)

- **Not compiled.** Muse VM has no cargo/rustc. `Cargo.lock` therefore not
  generated; pin is `ironrdp-rpc = "=0.4.0"` in Cargo.toml, lock to be
  generated and committed on first toolchain build (U0, arm64 cross-build).
- Downloaded `ironrdp-rpc-0.4.0.crate` (52,814 bytes) failed the runtime
  execution-risk check; it was not extracted/opened and was deleted.
  API surface below is from docs.rs text only.
- **Verified from docs.rs (latest, crawled 2026-12-24):**
  `ironrdp_rpc::transport::{send_request, open_stream, Endpoint,
  endpoint_from_string, default_endpoint}`; framing u32-LE + Encode body,
  16 MiB cap; Unix socket `$XDG_RUNTIME_DIR/ironrdp-agent-<uid>.sock`
  (fallback /tmp), socket mode 0600 set after bind, peer-uid check on
  connect. `Request::Connect` carries binary `PropertySet`;
  `Request::Screenshot` returns PNG bytes; `Request::Status` reports
  `credentials_loaded`; `Request::QueryLogs` exists (not exposed here).
- **Assumed / U0 must verify at exact 0.4.0:** Request/Response variant
  names and field shapes for mouse/keyboard/wait-frame/disconnect,
  PropertySet construction API and property key spellings
  (`ironrdp_rdpdr`, cert pin key), Response screenshot field shape,
  endpoint override into `/run/deskgw` (0700), no auto-reconnect.
  Hence `ironrdp` cargo feature is off by default and `Transport` is a
  trait with `MockTransport`; enabling the feature is the U0 mapping task,
  isolated to one impl block.
- Tests (`tests/policy.rs`) prove allowed ops construct and forbidden
  ops/property-smuggling/win-chords cannot; they run under `cargo test`
  once a toolchain exists. They have not been executed here.

## Next (U0)
Install/pin Rust toolchain on build host, `cargo generate-lockfile`,
verify 0.4.0 API, implement `Transport` for ironrdp-rpc, cross-build
arm64, spike against xrdp VM (screenshot/click/unicode/wait, wrong-cert
refusal, socket perms, latency). No Pi/host deployment in this unit.

## Fail-closed (deployment blocker fix)
Default build (and `ironrdp` feature build, transport not yet implemented)
exits 2 immediately with no success frames. Mock success requires explicit
`--features mock` (test harness only, stderr warning); `MockTransport` is
cfg-gated to `test`/`mock`. Never deploy a mock build.
