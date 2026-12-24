# desklib (A1)
Shared desktop ops: adapter (U1/U7, +no-NLA xrdp vm-only, explicit input_level
none/limited/full, cancellable Popen process-group runner, runtime-dir env),
batch/wait (+ strict host batch schema), imaging (pixel diff/crop/JPEG via
Pillow, fail-closed without it), SSH-tunnel VM target config.
Client desktop = direct desklib to muse-owned VM (env DESKLIB_SSH_HOST/BINARY/USERNAME/CERT_SHA256/PASSWORD_FILE), no deskgw/lease/human.
deskgw: vm direct; host view/control lease via deskgw (disabled by default);
lr-read/lr-write remain.
rdp_adapter.py is compat shim. ironrdp-agent 0.2.0 real CLI (verified
2026-12-24 against pinned binary --help-agent + Pi probes): no --target;
connect() stops any prior daemon, `cert trust HOST:PORT SHA256` pins the
config fingerprint, `daemon start --overlay <generated 0600 .rdp>` with
ClearTextPassword read from the 0600 raw password file (overlay unlinked
after start, password never in argv/logs), then `connect --no-prompt
--no-auto-start --prop ...` fixed template, polling `status` report
(state/frame/credentials loaded) until Connected+frame, then a socket
RPC status must match it or connect fails RPC_INCOMPATIBLE (U7, no CLI
typing fallback). Screenshot/input/status/wait go over the daemon Unix
socket (agent_rpc.py: eight typed requests, golden-byte tested, peer
uid checked before sending, typed text never in argv/logs/exceptions;
typed daemon refusal = OP_NOT_SENT/TYPE_PARTIAL, lease kept).
disconnect also stops the daemon.
