# desklib (A1)
Shared desktop ops for the deskgw host service: adapter (U1/U7, explicit
input_level none/limited/full, cancellable Popen process-group runner,
runtime-dir env), strict host batch schema, imaging (pixel diff/crop/JPEG
via Pillow, fail-closed without it). The VM-direct client, SSH tunnel and
loose VM batch runner were deleted in U13 (tag `vm-direct-last`).
Host view/control lease via deskgw (disabled by default); lr-read/lr-write
remain.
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
typed daemon refusal = OP_NOT_SENT (nothing in the op accepted) /
OP_PARTIAL (earlier messages in the op landed) / TYPE_PARTIAL,
lease kept; an unconfirmed button/modifier release is
outcome-unknown. RPC timeouts are total request deadlines, and
the socket registers for STOP before connect).
disconnect also stops the daemon.
Typing: printable ASCII goes as US-layout scancode KeyBatch events
(shift-wrapped, packed whole into <=10-event batches) because the
Windows host session silently drops RDP UnicodeText events while
reporting success; only non-ASCII (no layout-independent scancode)
still uses UnicodeText, chunked at 96 chars. Assumes US layout,
Caps Lock off.
