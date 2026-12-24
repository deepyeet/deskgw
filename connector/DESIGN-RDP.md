# deskgw RDP machine-control extension: design

**Status: design only. No code, no credential handling, host scope stays
disabled.** This extends the built v3 system (`DESIGN3-opus.md`): VM desktop
stays direct `client.py -> desklib`, Lightroom stays `client.py -> deskgw ->
lrcrelay`. The extension adds one thing: owner-leased RDP control of the
Windows host through `deskgw`, using the same `desklib` adapter the VM path
already uses. It supersedes the "host deferred" notes in `DESIGN3-opus.md`
section 6 and `deskgw/README.md` only when implemented and enabled; until
then current behaviour (arm `host` refused, desktop via deskgw refused) is
the correct behaviour and must not change as a side effect of preparatory
work.

## 1. Shape

```
Muse VM                     Pi, user `deskgw`                    juju-pc
client.py --HTTPS/tailnet--> deskgw
  bearer (vault surrogate)    |- lr API (existing, unchanged)
                              |- host API (new, lease-gated)
                              |- lease/session/audit (existing core, extended)
                              |- desklib.RdpAdapter --CLI--> ironrdp-agent daemon
                              |        password overlay (0600, deskgw-owned)
                              |        cert pin, clipboard/rdpdr off
                              |                              --RDP/NLA--> Windows
                              '- owner page: live view + STOP (separate auth)
```

Decisions that follow from the existing code and prior reviews:

- **Gateway holds the Windows password; nobody else does.** CredSSP/NTLM
  needs the real password in the RDP-speaking process, so vault surrogate
  injection cannot work here (DESIGN-opus finding 1). The client, the agent,
  and the model never see it, in any form, including hashes.
- **No second RDP implementation.** `deskgw` imports `desklib` exactly as
  `client.py` does for the VM. The frozen `rpc-helper/` stays frozen unless
  the U0 spike (section 11) shows the stock CLI cannot do stdin typing or
  stdout screenshots; the adapter interface is the seam either way.
- **Lease is server-side state, not a token handed to the agent.** The
  existing client bearer authenticates the caller; the owner-armed lease
  authorizes the host scope. Issuing a lease token to the agent would add a
  second stealable credential and no security, because the bearer holder is
  the agent either way. A non-secret `lease_id` and session `epoch` are
  returned for correlation and audit only.
- **Input filtering is not containment.** Per the owner's v2 decision,
  typing is allowed under a control lease. A leased control session is
  full owner-desktop access; the real controls are the short lease, live
  view/STOP, audit, and the fact that arming is unreachable from the agent.
  Remaining input restrictions are accident guards, labelled as such.

## 2. Lease: `host` scope

One scope, `host`, with a mode chosen by the owner at arm time. This keeps
the merged scope from v3 and avoids two overlapping leases (view + control)
with ambiguous precedence. Escalation is revoke + re-arm, never in place.

| Mode | Allows | Default |
|---|---|---|
| `view` | session open, screenshots, live view | yes, if `--control` omitted |
| `control` | view + input batches (incl. typing) | only with explicit `--control` |

Rules (extending `LeaseManager`, which today leases only `lr-write`):

- Arm only via `deskgwctl` local socket (peer-uid allowlist, agent uid
  excluded). No HTTP arm; `POST /v1/session/request` keeps returning
  `403 ARM_VIA_DESKGWCTL`. The agent may *ask the owner* in chat; it cannot
  arm, extend, or re-arm.
- `deskgwctl arm host [--control] [--minutes N] [--reason TEXT]`.
  Default 30 minutes, maximum 60, idle timeout 10 minutes (host is *not*
  idle-exempt the way `lr-write` is; U10: idle closes the session and
  suspends the lease until its original expiry, reopening without
  re-arm raises the epoch). No renewal: arming while
  a host lease is active is refused, including mode upgrade.
- Reason is required for `control`, optional for `view`, max 200 chars,
  and is written to audit (today `arm` audits scope/minutes only; the
  reason is stored in memory and lost — fix as part of this work, for
  `lr-write` too).
- Expiry, owner STOP/revoke, kill switch, and unexpected
  session loss all revoke the lease *and* tear the session down;
  idle timeout tears the session down and suspends the lease (U10)
  (disconnect, clear screenshot cache, verify daemon gone; section 5).
  Enforcement must be proactive: a gateway timer thread sweeps at least
  every 5 s. Today `_sweep_locked` runs only when some call touches the
  lease manager, so an idle/expired lease would leave a live RDP session
  connected indefinitely if the agent simply stopped calling. That is
  acceptable for `lr-write` grants (checked per op) and unacceptable here.
- Gateway restart clears all leases (in-memory only, as today) and must
  also disconnect any orphaned ironrdp-agent daemon it finds on startup
  before accepting requests. A restart never resurrects a lease.
- `deskgwctl` gains `revoke host` (stop host only, Lightroom unaffected).
  Today the ctl dispatch has arm/kill/clear/status/pair but no per-scope
  revoke, so the only owner stop is the global kill. `kill` remains the
  full stop: all leases, all sessions, arming blocked until `clear`.

## 3. Credential custody (design only; nothing is handled now)

- The password lives in exactly one place: an overlay file in the deskgw
  state directory (`/var/lib/deskgw`, 0700), mode 0600, owned by `deskgw`,
  in whatever format `ironrdp-agent`'s `ironrdp_password_file` property
  expects. That format is unverified (U0, section 11); the adapter already
  refuses a password file that is a symlink, non-regular, not 0600, or not
  owned by the euid, and that check stays.
- It is **not** added to `config.json`. That file already holds the relay
  bearer in plaintext (0600); the Windows password is a different class of
  secret and gets its own file so config handling, backups, and debugging
  never touch it.
- Provisioning follows the owner's standing direction (Ansible end to end,
  no manual steps, no sudo installer scripts): an Ansible vault variable
  (e.g. `vault_deskgw_host_rdp_password`) rendered by the deskgw role to
  the overlay file with `no_log`, only when host RDP is enabled in role
  vars. Rotation = change the vault value, re-run the role, restart
  deskgw (which drops leases/sessions). The role must not print, log, or
  diff the value; check-mode must not leak it.
- Audit records `credential_provisioned` / `credential_rotated` with a
  monotonically increasing credential version from config. Never the
  value, never a hash of the value (a hash is an offline guessing oracle
  for a human password).
- Honest limit: the Pi has no TPM. `systemd-creds` encryption would be
  obfuscation against root or a stolen SD card, so it is not required;
  the real boundary is the separate `deskgw` uid versus the agent uid,
  plus root-owned release code. Root or card theft = Windows password =
  change the Windows password and rotate everything (DESIGN2 section 8).
- The daemon must not persist credentials anywhere else. Gateway launches
  the adapter with a scrubbed environment plus explicit
  `XDG_RUNTIME_DIR=/run/deskgw` (0700 tmpfs) and `HOME=/run/deskgw`, so
  any daemon state/socket lands in tmpfs under deskgw control, not in a
  home directory and not in a shared `/tmp`. U0 verifies where the daemon
  actually writes; if it writes outside those, host RDP does not enable
  until that is contained (e.g. `ProtectSystem=strict` already limits
  writes to state/runtime dirs — confirm the daemon still works under it).

## 4. Target configuration

All connection parameters come from gateway config, never from the client.
The client cannot name a host, port, user, property, or file. Config block
(absent or `enabled: false` = current behaviour, host routes refuse):

```json
"host_rdp": {
  "enabled": false,
  "host": "<juju-pc tailnet FQDN or tailnet IP>",
  "port": 3389,
  "username": "<owner Windows username>",
  "domain": "",
  "cert_sha256": "<64 hex, read at the PC, pinned>",
  "binary": "/opt/deskgw/ironrdp-agent",
  "binary_sha256": "<64 hex>",
  "password_file": "/var/lib/deskgw/host-rdp-password",
  "width": 1600, "height": 1000,
  "lease_max_minutes": 60,
  "shot_ttl_seconds": 600
}
```

Validation at startup, fail closed (refuse to start host API, keep lr API
up, audit the refusal): host must be a tailnet FQDN/IP (same pinning rule
as `validate_relay_url` — no bare MagicDNS name, no LAN/public address);
cert fingerprint present; binary absolute and sha256 pin matches (adapter
supports the pin; for host it is mandatory, not optional); password file
passes the adapter's checks; width/height within adapter bounds. The
gateway constructs `TargetConfig(profile="host", nla=True, ...)` itself.
No-NLA stays refused for host (adapter already enforces vm-only), clipboard
and drive redirection stay hard-coded off in the fixed property template,
and there is no cert-trust/skip subcommand anywhere in the allowlist.

Account-type unknowns from DESIGN-opus remain: a Windows PIN will not work
for RDP; a Microsoft account may need domain `MicrosoftAccount`. Resolved
in the supervised view-only step (section 12), not by trial from the agent.

## 5. Session lifecycle

Reuse `SessionManager` states `CLOSED -> CONNECTING -> READY -> LOST ->
CLOSED`, with the currently unreachable body of `open()` (it raises before
the state logic) replaced by real transitions. One host session at a time;
all host operations serialize on one gateway lock (the lr relay lock is
separate; a Lightroom op and a host screenshot may run concurrently, two
host ops may not).

- `POST /v1/host/session {"action":"open"}` — bearer + active host lease
  (either mode). Idempotent if already `READY` in the same lease (returns
  current epoch). Connects via desklib, then requires a `status` probe
  before `READY`. Connect timeout 30 s; failure -> `CLOSED`, lease kept
  (owner may retry open) but audited; three consecutive connect failures
  revoke the lease (stops credential-guessing-by-retry against a changed
  password and lockout risk).
- `POST /v1/host/session {"action":"close"}` — intentional disconnect.
  Lease survives; reopening within the lease increments `epoch`. Client
  close is not a security event; owner STOP is (section 8).
- `GET /v1/host/status` — bearer only, no lease required (so the agent
  can tell "ask owner to arm" from "gateway down"): session state, epoch,
  lease mode and seconds remaining if any, killed flag. No target host,
  username, or config values in the response.
- Any adapter error during an operation, a failed status probe, or the
  owner signing in at the physical console (RDP session taken over) ->
  `LOST`: lease revoked, cache cleared, daemon teardown attempted, audit
  `session_lost`. Never auto-reconnect. A person at the PC wins, always.
- Teardown is verified, not assumed: after `disconnect`, the gateway
  checks the daemon process/socket is gone within 5 s; if not, it kills
  the process group it spawned and audits `daemon_kill`. This requires
  the adapter runner to expose the child process (today `_default_runner`
  is a bare `subprocess.run` with no handle, no cancellation, and no
  process-group control). Whether `connect` spawns a long-lived daemon,
  who owns it, and whether `disconnect` ends it are U0 questions; the
  design requires gateway-owned lifecycle either way — if the CLI
  daemonizes opaquely, the gateway must still be able to find and kill it
  via its socket path under `/run/deskgw` before host RDP enables.
- Epoch binds everything: screenshots, batches (`base_shot`), and live
  view frames carry the epoch; anything from an older epoch is refused
  (`STALE_VIEW`), so a reconnect can never silently validate coordinates
  from a previous desktop.

## 6. Screenshots: tmpfs TTL, hash-only audit

- `POST /v1/host/screenshot` with optional `{"region":[x,y,w,h]}` captures
  a fresh frame; `GET /v1/host/screenshot/{shot_id}` returns a cached
  frame (used for batch results, section 7); `POST /v1/host/ack
  {"shot_id":...}` deletes it early. All require bearer + lease (view or
  control) + `READY` session. Response: PNG bytes, `Cache-Control:
  no-store`, headers `X-Shot-Id`, `X-Shot-Sha256`, `X-Session-Epoch`.
- Gateway cache: RAM only, last 4 frames, 32 MiB total cap, TTL 600 s,
  cleared on lease end/STOP/kill/session loss. `shot_id` is
  `s_host_` + 128-bit random hex — not a content hash (the VM client's
  hash-derived ids are fine for a muse-owned desktop; host ids must not
  let anyone confirm "is the desktop showing X" by guessing ids).
  Each cache entry records epoch, region, dimensions, sha256, expiry.
- Region crop happens gateway-side (Pillow) so uncropped pixels never
  leave the Pi when a crop was asked for. If Pillow is unavailable the
  request fails `501 REGION_UNAVAILABLE`; it must never silently return
  the full frame. Cropped shots record their region offset; batch
  coordinates are always full-frame pixels and the gateway transforms
  using the base shot's offset (section 7). Desktop size is fixed at
  config width/height in v1 — no scaling, so no scale factor to get wrong.
- Client side: host shots save through the existing `save_image` path
  (0700 dir, 0600 file, TTL 600 s by prefix, ack deletes) with two
  tightenings for host/Lightroom-class images: `--out` is refused for
  host (no workspace save, ever), and a non-tmpfs shot dir is a hard
  error, not today's stderr warning. The reaper currently runs only when
  the client is invoked; that plus ack-on-close is acceptable only if
  the connector doc states the TTL is enforced on next invocation, and
  the client acks the final shot on session close. A viewed screenshot
  enters the model conversation regardless of file TTL — stated in the
  connector doc, not solved here.
- Audit: `screenshot` event with shot_id, sha256, byte count, region,
  epoch. Hash only; image bytes never enter audit, logs, or error bodies.
  Live-view frames and wait-loop frames are not individually audited
  (fsync-per-frame would flood the chain); see sections 7-8.
- Cache reads obey the same lease check as capture, and lease end clears
  the cache, so a batch whose lease expires mid-run may return a final
  `shot_id` that is already unfetchable (`410 SHOT_GONE`). That is the
  correct failure: expiry must not leave a grace window for pulling
  host images. The outcome audit record still carries the final hash.

## 7. Input batch

`POST /v1/host/batch {"base_shot":"s_host_...","ops":[...]}` — bearer +
`control` lease + `READY`. Response JSON: `completed_ops`, `error`
(null or code), `shot_id` + `shot_sha256` of a fresh post-batch frame
(fetched via the cached-screenshot GET; no base64 in JSON).

Validation is stricter than today's `desklib.validate_batch`, which is
adequate for the muse-owned VM but not for the host: it allows unknown
fields, doesn't validate `button`, and checks `base_shot` shape only.
Gateway-side host schema, exact field sets per op, unknown fields refused:

- Ops: `move{x,y}`, `click{x,y,button,count}`, `drag{x,y,x2,y2}`,
  `scroll{x,y,dx,dy}`, `type{text}`, `key{chord}`, `wait_change
  {timeout_ms}`, `wait_stable{quiet_ms,timeout_ms}`. 1-20 ops, total
  deadline 60 s, coordinates within config desktop bounds, scroll deltas
  within adapter bounds, type text 1-4096 chars, wait timeouts <= 30 s.
- `base_shot` must exist in gateway cache, be unexpired, and match the
  current epoch. Before the first input op, stale check: capture a fresh
  frame, pixel-compare the region around the first op's target (64x64
  patch, >5% pixels changed -> `409 STALE_VIEW`, zero input sent). This
  needs real pixel diff; today's `imaging.diff_fraction` compares PNG
  bytes, which changes on any recompression and cannot implement this.
  Pillow decode + downscaled grayscale diff is required, and if it is
  unavailable, control mode does not enable (fail closed, like region).
- Lease and cancellation are re-checked between ops. Expiry, idle,
  STOP, or kill mid-batch: stop before the next op, release any held
  key/mouse state (disconnect if release cannot be confirmed), return
  `completed_ops` with `LEASE_EXPIRED`/`STOPPED`. Never replay a batch,
  never auto-retry an op whose outcome is unknown; a timed-out input op
  is `OUTCOME_UNKNOWN` and the session goes `LOST` (revoking the lease),
  because the desktop state can no longer be trusted.
- Keys: control lease implies typing and ordinary chords
  (ctrl/alt/shift + letter/digit, backspace/delete/home/end, arrows,
  PgUp/PgDn, enter/esc/tab/space). Today the adapter's host profile
  blocks all chords even with `allow_type=True`, which contradicts the
  owner's typing decision; the adapter needs an explicit input level
  (e.g. `input_level="none"|"limited"|"full"`) set by the gateway from
  lease mode — `view` constructs no input path at all, `control` gets
  `full`. Win/meta/super chords stay refused as an accident guard (the
  batch validator already refuses them), not as a security claim.
  Function keys and punctuation chord names (Lightroom uses several)
  are added only with spellings verified against ironrdp-agent in U0.
- `wait_change`/`wait_stable` poll screenshots inside the gateway at
  >=200 ms intervals within the batch deadline; frames are compared and
  discarded, never cached or audited individually. Cursor blink/clock
  noise is handled by the pixel-diff threshold, not frame counts.
- One batch at a time; concurrent batch/screenshot gets `409 BUSY`
  (live view yields instead, section 8). Rate limit: existing 5/s token
  bucket applies, keyed per peer; batch itself is the unit, so a batch
  of 20 ops is one request — the op cap and deadline are the real limits.
- Audit: `batch_intent` *before* any input (fail closed if the audit
  append fails — do not copy the lr path's audit-after-op pattern for
  input), containing a redacted summary: op types in order, coordinates,
  chord names, type *lengths* only, base_shot id+hash, epoch, lease_id.
  Then `batch_outcome`: completed_ops, error code, final shot id+hash,
  duration. Typed text is never audited, and no hash of typed text or of
  the raw request body is audited (short-text guessing oracle). The
  summary hash, if wanted, is over the redacted summary only.

Client surface mirrors the VM commands so agent muscle memory transfers:
`client.py desktop screenshot|batch|ack host ...` routes to deskgw instead
of desklib when target is `host`, plus `client.py desktop session host
open|close|status`. No arm command in the client, ever.

## 8. Live view and STOP (owner)

Purpose: the owner can watch a leased session from a phone and stop it in
one tap, since RDP locks the physical console and "watching at the PC" is
not possible. This is a separate trust domain from the agent API:

- Routes under `/owner/*` on the same HTTPS listener (tailnet serve).
  The client bearer does **not** authenticate here, and owner credentials
  do not authenticate the agent API. No CORS, `Cache-Control: no-store`
  on everything, strict rate limit on auth attempts.
- Auth decision needed (section 13). Recommendation: WebAuthn passkey
  registered by the owner, registration bootstrapped by a one-time code
  from `deskgwctl` (peer-uid gated), session cookie HttpOnly/Secure/
  SameSite=Strict, 15-minute idle expiry. Rationale: anything weaker
  (shared token typed on the phone, tailnet identity header) must first
  prove it cannot be spoofed by a local Pi user curling the loopback
  listener with forged headers — the gateway binds loopback behind
  tailscale serve, so header-based identity is only as strong as the
  guarantee that nothing else can reach that port, which is false for
  local uids. If passkey implementation cost in stdlib Python proves too
  high (CBOR/COSE verification; `cryptography` is not currently a deskgw
  dependency), the fallback is an owner token (256-bit, gateway stores
  hash only) **plus** nftables denying agent uids egress to the gateway
  port, and that combination gets its own review before use. The Windows
  host must never be an approval/viewing device with stored owner
  credentials reachable from the leased desktop itself — a leased agent
  must not be able to approve, view, or stop-then-rearm itself. (Stopping
  itself is harmless; the credential that could re-arm is not.)
- Live view: `GET /owner/view` page + frame endpoint returning JPEG
  (width <=1280, quality ~70) at most 1 fps, only while a viewer is
  connected and a lease+session are active. Frame capture try-locks the
  host lock and skips frames while a batch runs — viewing never delays
  input or STOP. Frames are transcoded in RAM, never written to disk,
  never cached beyond the current frame. Audit `view_start`/`view_stop`
  with frame count and duration; not per-frame hashes.
- STOP: `POST /owner/stop` (authenticated session + CSRF token) and
  equivalently `deskgwctl revoke host`. Semantics: revoke lease, set
  batch cancellation, terminate in-flight adapter subprocess if any,
  disconnect + verified daemon teardown, clear screenshot cache, audit
  `stop` with source (`owner_page`/`ctl`/`kill`). Target: input halted
  within 2 s of the tap, measured in acceptance tests. STOP does not
  require the session to be healthy; it works from `CONNECTING` and
  `LOST` too. After STOP, re-arming is a fresh owner decision via ctl;
  the page cannot arm in v1 (arming stays on the ctl socket; a passkey
  arm flow is a later, separately reviewed step).

## 9. Audit

Existing hash-chained JSONL (0600, fsync per append, verified on open)
carries the new events. Requirements beyond today:

- Event schema is an allowlist per event type, enforced in code, so a
  future caller cannot smuggle typed text, screenshot bytes, paths, or
  secrets into `data` (today `AuditLog.append` accepts any dict).
- Events: `lease_arm` (scope, mode, minutes, reason, lease_id),
  `lease_expire|session_idle_close|lease_revoke|lease_denied`, `stop`,
  `kill|kill_clear`, `session_open|session_ready|session_close|
  session_lost|daemon_kill`, `screenshot` (hash only), `batch_intent`,
  `batch_outcome`, `view_start|view_stop`, `credential_provisioned|
  credential_rotated` (version only), `host_config_refused`,
  `auth_failure` (sampled/counted, not per-attempt, to avoid chain
  flooding by an unauthenticated peer).
- Input-path audit failure is fail-closed (section 7). Screenshot/batch
  outcome audit failure after the fact is audited-on-recovery and
  surfaced in status; it does not retroactively un-send input.
- Retention/rotation: rotate by size with the new file's first record
  anchoring the previous file's head hash + seq; keep 90 days / 200 MB
  ceiling, whichever first (Pi disk discipline from DESIGN2). `deskgwctl
  status` exposes audit head + seq so the owner can record it out of
  band. Honest limit: the chain is tamper-evident only against someone
  who cannot rewrite the whole file; a deskgw-uid or root compromise can
  recompute it. Off-box anchoring was dropped in v3 for Lightroom; for
  host control, anchoring the head hash to the relay or client status
  every lease end is cheap and recommended, but it is an owner decision
  (section 13), not silently added.

## 10. Deployment changes (Ansible, per owner direction)

The current role cannot run this extension; these are required changes,
all in the role, none manual:

- **Packaging:** the release archive currently contains only the `deskgw`
  package (role archives `connector/deskgw` from the pinned commit).
  `desklib` must ship in the same release and be importable by the
  gateway; the pinned-commit/clean-tree verification stays.
- **ironrdp-agent binary:** pinned version + sha256, installed root-owned
  read-only (e.g. `/opt/deskgw/ironrdp-agent`), arch-appropriate for the
  Pi. No runtime download, no `npx`-style latest. Upgrades bump version +
  hash together and re-run the fake/VM acceptance ladder.
- **Pillow:** `python3-pil` via apt in the role (region crop, stale
  check, live-view transcode). Absence disables control/region, not the
  whole gateway.
- **nftables:** extend the existing uid-egress rules — agent uids
  (`muse`, `muse2`) denied egress to juju-pc:3389 as well as the relay
  port, so the gateway is the only RDP path from the Pi even if a
  credential ever leaked. Rules must persist across reboot (existing
  include-once + service-enable discipline).
- **systemd unit:** keep current hardening; add explicit
  `Environment=XDG_RUNTIME_DIR=/run/deskgw HOME=/run/deskgw`, confirm
  `ProtectSystem=strict` + state/runtime write paths suffice for the
  daemon, `PrivateTmp=true` stays. Memory self-watch: cgroup memory
  limits don't work on this Pi kernel (DESIGN2), so the gateway watches
  its own RSS and closes the host session above a cap (600 MB) rather
  than OOM-killing the lr gateway with it.
- **Host side:** Windows firewall allows 3389 only from the Pi's tailnet
  address (plus owner-named devices); tailnet ACL allows Pi -> juju-pc
  3389 and Muse VM -> deskgw, denies Muse VM -> juju-pc. Cert
  fingerprint read at the PC and pinned in config; a later mismatch
  blocks until the owner re-checks (Windows may rotate its RDP cert).
- **Rollback:** set `host_rdp.enabled=false` (or role var off), restart,
  revoke lease, remove overlay file and firewall rule. Lightroom path is
  untouched by rollback.

Residual bypass, stated plainly: WSL retirement was punted by the owner
("not making anything worse"). While an agent-reachable WSL route to the
host exists, this lease system controls *this connector*, not every route
to the PC. That does not make the extension useless — audit, accident
guards, and a supervised path still have value — but nobody should claim
containment from it until WSL is retired or proven unable to reach the
host desktop/files.

## 11. U0 spike gates (must pass before host enable)

Unverified assumptions, each a gate. VM target first, then supervised
host view-only. No gate is waived by "the fake passes".

1. Exact ironrdp-agent 0.2.0 CLI spelling for every allowlisted
   subcommand (adapter `_build_argv` mapping is assumed, per its own
   header note): connect properties, screenshot PNG on stdout, type via
   stdin, key chord names, wait-frame output, status output.
2. Connect property names/effects: cert fingerprint pin actually rejects
   a wrong cert; clipboard/rdpdr off actually disables both; password
   overlay file format; NLA/CredSSP against Windows 11 host.
3. Daemon lifecycle: who spawns it, socket path/permissions (0700 dir
   closes the bind-then-chmod window), peer-uid check, whether
   disconnect ends it, whether credentials persist in daemon memory or
   on disk after disconnect, no auto-reconnect after drop/takeover.
4. Session behaviour: owner already logged in at console, owner signs in
   mid-session, locked workstation, UAC prompt visibility, display size
   honoured at 1600x1000/100%.
5. Latency/memory on the Pi: p95 screenshot <=1.5 s, input <=300 ms
   (DESIGN2 gates), RSS within cap, no thermal throttling over a
   30-minute view session. Fail -> smaller desktop, region-first
   capture, or move deskgw; do not just accept it.
6. Typed text and screenshots never appear in argv, daemon logs, or
   gateway logs (`ps` as another uid, log inspection). QueryLogs-style
   upstream features stay unexposed.

## 12. Rollout and acceptance

1. **Fakes:** gateway host API against `fake_ironrdp_agent` extended with
   drop/delay/cert-mismatch/daemon-lingers scenarios. Lease/mode/expiry/
   idle/STOP/stale/batch-cancel/audit-schema tests green; existing lr
   tests unchanged and green.
2. **VM target:** same gateway code pointed at the muse VM xrdp (test
   config only, never shipped enabled) — screenshot/batch/wait/live view
   end to end, wrong cert refused.
3. **Host view-only, supervised:** owner arms `view` 15 min, agent
   screenshots Lightroom, owner watches live view, STOP halts <2 s,
   sign-in at PC ends lease with no reconnect, cache/TTL verified,
   audit chain verified, agent uid cannot read overlay/socket/state or
   reach 3389 directly.
4. **Host control, supervised:** owner arms `control` 15 min, typing in
   Lightroom search/numeric fields, batch stale-view refusal, expiry
   mid-batch leaves no key/mouse held, clipboard/drives unavailable.
5. **Normal use:** default 30 min, max 60. Any failure in 3-4 returns to
   view-only or disabled; rollback per section 10.

Work units (routing per standing ladder; reviewer is never the
implementer): R1 core lease/session/timer/revoke + audit schema (Sonnet
high — concurrency/security), R2 host HTTP API + batch/stale/imaging
(Sonnet high), R3 adapter input-level + cancellable runner + daemon
lifecycle (Sonnet high, after U0), R4 client host routing + tmpfs
tightening (Spark), R5 owner page auth/live view/STOP (Sonnet high),
R6 Ansible packaging/binary/nftables/unit (Spark, owner reviews diff),
R7 adversarial review of R1/R2/R5 + acceptance run (independent reviewer,
blocking findings fixed before step 3 above).

## 13. Open decisions (safe default if unanswered)

| Decision | Recommended default |
|---|---|
| Single `host` scope + mode vs `host-view`/`host-control` scopes | Single scope + mode (section 2) |
| Owner page auth | Passkey; token+ nftables only after separate review |
| Arm from owner page | No in v1; ctl socket only |
| Audit head anchoring off-box | Yes, at lease end; else owner records head manually |
| Desktop size | 1600x1000 fixed v1 |
| Region crop in v1 | Yes, gateway-side; batch coords full-frame |
| Enable while WSL route exists | Owner call; design assumes no containment claim |

## 14. Review findings on the current code/design

Findings from reading the built code against this extension. Severity is
for enabling host RDP, not for the current lr/VM system, where several
are harmless. All must be fixed or explicitly accepted before rollout
step 3.

- **F1 (blocking) Lease expiry is passive.** `_sweep_locked` runs only on
  lease-manager calls (`core.py`); nothing disconnects an expired/idle
  host session. Fix: proactive timer + teardown callback (section 2).
- **F2 (blocking) No per-scope revoke in ctl.** `LeaseManager.revoke`
  exists but `ctl.py` dispatch doesn't expose it; owner stop = global
  kill only. Fix: `revoke host` + STOP semantics (sections 2, 8).
- **F3 (blocking) Batch has no stale check.** `validate_batch` checks
  `base_shot` shape; nothing compares it to the desktop, and
  `run_batch` ignores `base_shot`/`observe` entirely. Coordinates from a
  minutes-old screenshot would click blind. Fix: section 7.
- **F4 (blocking) Pixel diff doesn't exist.** `imaging.diff_fraction` is
  a PNG byte diff; wait/stale logic built on it will false-fire on
  recompression and miss real changes. Fix: Pillow pixel diff; control
  mode requires it.
- **F5 (blocking) Adapter runner is uncancellable and daemon-blind.**
  `subprocess.run` with no handle: STOP/expiry cannot interrupt an
  in-flight op, and daemon spawn/teardown is unmanaged. Fix: Popen +
  process-group control + verified teardown (section 5), after U0
  establishes actual daemon behaviour.
- **F6 (blocking) Packaging can't run it.** Ansible archives only the
  `deskgw` package; `desklib`, ironrdp-agent, and Pillow are absent from
  the Pi deployment. Importing desklib in the gateway without R6 breaks
  the deployed service. Fix: section 10.
- **F7 (major) Host input profile contradicts owner decision.**
  `allow_type=True` still blocks every chord on host profile, so
  Lightroom shortcuts are impossible under a control lease. Fix:
  explicit input level from lease mode (section 7); do not weaken the
  VM/host distinction by just flipping profile to `vm` (that would also
  permit no-NLA).
- **F8 (major) `validate_batch` too loose for host.** Unknown fields
  allowed, `button` unvalidated, numeric ranges generic. Fine behind
  the adapter on the VM; gateway needs its own exact schema (section 7).
  Keep one canonical validator by parameterizing strictness, not by
  forking rules silently.
- **F9 (major) Audit accepts arbitrary data; arm reason unaudited.**
  Free-form `data` dict is a leak path for typed text/paths/secrets;
  reason is dropped. Fix: per-event schema allowlist (section 9).
- **F10 (major) Audit-after-op pattern must not extend to input.** The
  lr API audits after the relay call; for input, intent must be durable
  before the first op or a crash leaves unaudited input. Fix: section 7.
- **F11 (major) Client tmpfs/TTL is advisory.** Non-tmpfs shot dir only
  warns; reaper runs only on client invocation; `--out` exists. For host
  shots all three must tighten (section 6) or the retention claim in
  PLAN.md ("tmpfs, TTL, 0600, never workspace") is not met.
- **F12 (major) Live-view auth spoofing surface.** Loopback bind behind
  tailscale serve means local uids can reach the listener; any
  header-identity scheme is forgeable by them unless nftables/uid rules
  close it. Fix: passkey default (section 8); verify serve header
  behaviour before relying on it for anything.
- **F13 (minor) Stale lease constants.** `MAX_MINUTES_BY_SCOPE` still
  keys `host-view`/`host-control` which no longer exist; `status()`
  reports `idle_in` even for idle-exempt `lr-write`; `SessionManager.
  open()` has unreachable code after its raise. Clean up in R1 so the
  next reader isn't misled about what's enforced.
- **F14 (minor) Rate limiter/threading.** Per-peer token bucket +
  unbounded `ThreadingHTTPServer` threads is adequate for lr; host
  screenshot/batch/live-view need the single-op lock + BUSY semantics
  and a cap on concurrent owner-view connections, or a stuck viewer can
  starve STOP. STOP path must not queue behind the host lock.
- **F15 (accepted risk, restated) Bearer is the only caller barrier.**
  WhoIs was dropped in v3; a stolen bearer + active control lease =
  host control until expiry/STOP. Mitigations are lease brevity, live
  view, audit, and nftables — not caller identity. If that stops being
  acceptable, WhoIs/node pinning returns as its own reviewed change.

What already holds and should not be regressed: bearer stored as hash
with constant-time compare; no HTTP arm; adapter positive allowlist with
fixed connect-property template, cert pin mandatory, clipboard/rdpdr
off, password file checks, typed text via stdin; fake agent mirrors the
allowlist so smuggling regressions fail tests; audit chain verified on
open; leases in-memory only.

## Verification ledger

- **Verified by reading:** current `deskgw` core/http/ctl/provision,
  `desklib` adapter/batch/imaging/tunnel, client, fake agent, Ansible
  role + unit template, DESIGN/DESIGN2/DESIGN3 and PLAN.md decisions.
  Line-level claims above are from those files as of 2026-12-24.
- **Assumed, gated by U0:** every ironrdp-agent CLI/property/daemon
  behaviour in section 11; Windows account type and domain; Pi latency;
  tailscale serve header behaviour; Pillow availability via apt on the
  Pi.
- **Not done:** no code changed, no credential read/requested/stored, no
  connection to the host, no deployment. Host scope remains disabled.
