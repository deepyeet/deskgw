# deskgw U2 core

Leases (lr-write leased 480m max idle-exempt; host view/control leased
30m default, configured max 60m by default and owner-raisable to 480m, 10m idle, no renewal/upgrade, disabled by default),
session states + epoch, disconnect revokes host lease, kill switch,
audit JSONL hash-chain (0600, verified on open, per-event schema;
U9 durability: append returns only after write-all + fsync, parent-dir
fsync on create, failed append rolls back or marks the log broken,
torn unacked tail truncated on open, complete-but-invalid line refuses,
symlink/non-regular path refused),
Ed25519 lr-write grant signing per `../lrcrelay/GRANT.md` (pure-Python
RFC 8032, stdlib only — `cryptography` not available on Muse VM; verify
against relay in U4/U0), `deskgwctl` Unix-socket arm/kill/clear/status with
SO_PEERCRED uid allowlist.

Socket dir must be 0700 deskgw-owned; allowed uids must exclude agent.
Owner passkey is NOT implemented (token-hash stub only, disabled by default).

Tests: `python3 -m unittest discover -s deskgw/tests -v` from `connector/`.

## B2 HTTP API (lr-only)
`http_api.py`: bearer-hash auth (constant-time), 5/s rate limit, one relay op
at a time, kill blocks all, no HTTP arm (403 ARM_VIA_DESKGWCTL), unknown ops
404. Grant seam: gateway constructs canonical relay body, hashes exact bytes
into grant, sends same bytes; client body never forwarded. Leased lr-write
grant if lease active else auto lr-write-test (real catalog -> LEASE_REQUIRED).
Preview jpeg_b64 -> image/jpeg + X-Shot-Id. Audit op/status/body-hash only.
Daemon: `python3 -m deskgw --config ...` (loopback bind, tailscale serve https),
`python3 -m deskgw provision` pairing. Tests test_http_api.py.

## Arm (owner-only)
Wrapper: `connector/deskgwctl` in repo; installer writes
`/opt/deskgw/current/deskgwctl`. Peer-uid allowlist defaults to deskgw uid,
so run as deskgw:
```
sudo -u deskgw /opt/deskgw/current/deskgwctl arm lr-write --minutes 480 --reason edits
sudo -u deskgw /opt/deskgw/current/deskgwctl status|kill|clear|pair
```
lr-write max 480m, no renewal (re-arm). Test-catalog writes need no lease
(auto lr-write-test grant); real catalog without lease -> LEASE_REQUIRED.
Client has no session/arm commands. Relay URL must be tailnet-pinned
(`http://<host>.<tailnet>.ts.net:58790` or tailnet IP), provision requires it.

## Host RDP extension (DESIGN-RDP.md, disabled by default)
`host.py`: lease-gated host session via desklib (input_level none=view /
full=control), RAM screenshot cache (4 frames/32MiB/TTL 600s, random
`s_host_` ids), strict batch schema + pixel stale check + intent audit
before input. Nothing runs unless config
`host_rdp.enabled=true` with tailnet host, cert+binary sha256 pins and
username; invalid config fails closed (lr stays up, `host_config_refused`
audited). Config carries only the raw password file PATH
(`/var/lib/deskgw/host-rdp-password`, 0600 deskgw-owned); the gateway never
reads a password value. No host install is performed by this code; U0 spike
+ supervised view-only rollout (DESIGN-RDP s11-12) gate any enable.
Routes: `GET /v1/host/status` (bearer, no lease), `POST /v1/host/session`
open|close, `POST /v1/host/screenshot` (+region), `GET
/v1/host/screenshot/{id}`, `POST /v1/host/ack`, `POST /v1/host/batch`
(control lease). `POST /v1/session/request` stores a pending arm
request (mode/minutes/reason) for the owner page and grants nothing.
Owner passkey page (U11, `owner_http.py` + `webauthn.py`): separate
loopback listener `127.0.0.1:58792`, served as `tailscale serve
8444` and reachable by the phone only (never the PC: a synced
passkey in a PC browser the agent can drive would defeat it; the
tailnet policy must enforce phone-only). No `/owner/*` routes exist
on the agent listener and the agent bearer is refused on the owner
listener. Disabled unless config `owner.enabled=true` with the exact
https `origin` and matching `rp_id`. If enabled but unable to
start (host RDP disabled, invalid config, corrupt credential
file, owner port unavailable or equal to the agent port) startup
fails closed: the daemon refuses to start, refusal audited,
rather than running without the configured STOP/arm page. Enrollment: `deskgwctl owner-enroll` prints a one-time
code (10m); the phone registers an ES256 passkey (user verification
required, attestation none); only the public credential is stored
(`/var/lib/deskgw/owner-passkey.json`, 0600). Page session (15m idle,
CSRF) covers live view + STOP; every arm additionally needs a fresh
passkey assertion over a server-side challenge bound to the exact
mode/minutes/reason, so a stolen page session alone can never arm.
`deskgwctl pending` shows the pending request; on the page it
prefills only fields the owner has not edited, arm asks for a
confirm of the exact mode/minutes/reason before the passkey
prompt, and a failed STOP is shown, never silent. Challenges and
auth rate limits are per-purpose (enroll/login/arm) pools.
Re-enrollment replaces the credential generation: old sessions
and challenges die and a mid-ceremony assertion under the old
credential is refused. An enroll submission burns its one-time
code, success or failure. ES256 verification
requires python3-cryptography (role installs it); if it is missing
and the owner page is enabled the daemon refuses to start
(fail-closed, refusal audited) -- there is
no pure-Python fallback. Owner tests likewise need cryptography
installed (venv) and skip without it.
Arm/stop (owner, ctl socket):
```
sudo -u deskgw /opt/deskgw/current/bin/deskgwctl arm host --minutes 30
sudo -u deskgw /opt/deskgw/current/bin/deskgwctl arm host --control --minutes 15 --reason edits
sudo -u deskgw /opt/deskgw/current/bin/deskgwctl revoke host
sudo -u deskgw /opt/deskgw/current/bin/deskgwctl owner-enroll
sudo -u deskgw /opt/deskgw/current/bin/deskgwctl pending
```
Lease expiry/idle enforced by a 5s timer thread. Idle 10m closes the
RDP session and suspends the lease until its original expiry (U10
corrected): reopening needs no re-arm, raises the epoch, and clears
the mark; live-view frames and status polling are not activity.
Expiry/STOP/kill/session-loss/restart end the lease. Tests:
`python3 -m unittest discover -s deskgw/tests -v`.

Refused input never revokes (U1): the whole batch is validated up front
against the adapter's own chord/type rules (`BAD_BATCH` + gateway-written
`detail` + `op_index`, zero input); a `PolicyError` before any input child
spawned is `OP_REFUSED` and an undecodable frame in a wait is
`FRAME_UNREADABLE`, both keeping session+lease. Anything that may have
been delivered is still `OUTCOME_UNKNOWN` + revoke.
Errors/self-check/timings (U2): HTTP host errors are `{error, reason}`
with a fixed reason code (`BINARY_PIN_MISMATCH`, `PASSWORD_FILE`,
`CONNECT_REJECTED`, ...); adapter text goes only to stderr and
`deskgwctl status`. Only `CONNECT_REJECTED`/`CONNECT_TIMEOUT`/`UNKNOWN`
count toward the three-failure revoke; audit `session_close.why` is
`connect_failed:<REASON>`. `python3 -m deskgw selfcheck --config ...`
prints a JSON check list (desklib, Pillow decode+JPEG encode, binary pin,
password-file shape via lstat, runtime dir), exit 1 on failure; it also
runs at startup (gateway still starts, Lightroom stays up) and arming
host refuses naming the failed check. `/v1/host/status` adds `version`
(from the release `RELEASE` file, else `unknown`) and `health`; leased
host responses add `X-Lease-Remaining`, `X-Lease-Mode` and `Server-Timing`
(lock/capture/decode/encode/audit/total + capture count).
