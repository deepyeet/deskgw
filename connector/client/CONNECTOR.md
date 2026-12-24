# Connector (v3 draft, not deployed)

VM desktop: muse-owned, client -> desklib -> ironrdp-agent through SSH tunnel
client starts/stops itself (DESKLIB_SSH_HOST/USER/PORT/LOCAL_PORT/IDENTITY_FILE/
SSH_BINARY, DESKLIB_BINARY/USERNAME/CERT_SHA256/PASSWORD_FILE). No deskgw/lease.
Lightroom: client -> deskgw (Pi) -> lrcrelay -> plugin; bearer vault surrogate
DESKGW_BEARER, DESKGW_URL https tailnet-pinned.
Host desktop: client -> deskgw host API, owner-armed lease only (view/control;
client cannot arm). Disabled unless gateway host_rdp.enabled (default off).

## Commands
```
client.py desktop screenshot vm [--region x,y,w,h] [--out path.png]
client.py desktop batch vm ops.json [--region x,y,w,h] [--out path.png]
client.py desktop session host open|close|status
client.py desktop screenshot host [--region x,y,w,h]   # no --out, ever
client.py desktop batch host ops.json                  # control lease
client.py desktop ack [host] SHOT_ID
client.py lr status|search|preview|develop-plan|apply|restore|export ...
```

## Retention
VM shots (s_vm_*): tmpfs 0700/0600, TTL 24h reaper, ack deletes; --out explicitly
saves (workspace allowed). LR previews + host shots (s_host_*): tmpfs-only
(hard error if not tmpfs) 0600, TTL 10min, no --out. Host TTL is enforced by
the reaper on next client invocation; session close acks all host shots
(gateway + local). Viewed images enter model conversation regardless of TTL.

## Rules
Batch validation is canonical desklib.validate_batch (client delegates).
Batch <=20, base_shot required, win/meta/super/cmd chords refused.
No session/arm commands: real-catalog lr-write lease is owner-only via
deskgwctl on Pi (see deskgw/README.md); client gets LEASE_REQUIRED without it.
LR numeric IDs only, export <=20, no remove/delete/reset/import/undo.
Region crop validates bounds against actual PNG (Pillow).
Host batch: exact schema (base_shot s_host_*, ops with exact fields), stale-view
check gateway-side; typed text never audited (lengths only).
