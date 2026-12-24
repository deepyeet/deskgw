# deskgw U2 core

Leases (vm/lr-read free; host-view/host-control/lr-write leased, 30m default,
60m max, 10m idle, no renewal), session states + epoch, disconnect revokes
host lease, kill switch, audit JSONL hash-chain (0600, verified on open),
Ed25519 lr-write grant signing per `../lrcrelay/GRANT.md` (pure-Python
RFC 8032, stdlib only — `cryptography` not available on Muse VM; verify
against relay in U4/U0), `deskgwctl` Unix-socket arm/kill/clear/status with
SO_PEERCRED uid allowlist.

Not here: HTTP/WhoIs/client (U4), phone passkey (U9), daemon main, credential
storage. Socket dir must be 0700 deskgw-owned; allowed uids must exclude agent.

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
