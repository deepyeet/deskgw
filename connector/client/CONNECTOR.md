# Deskgw

- `custom.deskgw` connects Muse to the deskgw gateway on the Pi through
  Tailscale serve HTTPS at `https://raspberrypi.tail1d4696.ts.net:8443`,
  proxying to gateway `127.0.0.1:58791`. It authenticates with the registered
  `api_key` credential as a bearer token, swapped in on egress by the proxy;
  the helper never sees or prints it. The credential already exists in secure
  storage, verified by `credentials.request_api_access` returning
  `already_connected` on 2026-12-24.

- Helper source lives in the deskgw repo at `connector/client/deskgw.py`
  (U3). Install into this connector directory with
  `python3 connector/client/install.py --dest ~/workspace/custom-connectors/custom.deskgw`
  — it shows a diff, copies `bin/deskgw.py` + this file atomically, and
  writes the source commit to `VERSION`. Do not edit the installed copy;
  edit the repo and reinstall.

## Connect

- Reuse these details to reconnect:

```json
{
  "provider": "deskgw",
  "auth_scheme": "api_key",
  "placement": "bearer_header",
  "api_hosts": ["raspberrypi.tail1d4696.ts.net"]
}
```

- Tailscale serve on the Pi was configured as root with
  `tailscale serve --bg --https=8443 http://127.0.0.1:58791`.
  Unauthenticated status through serve returns 401, verified 2026-12-24.
  Serve config persistence across Pi reboot is untested. The Ansible role
  should own this eventually.

- The tailnet policy must grant `tag:principal-yiyang-muse` to `raspberrypi`
  on `tcp:8443`. Without that grant the authenticated call fails at the
  network layer with a closed connection, observed 2026-12-24.

## Chained base shots (the important part)

Input is stale-checked gateway-side against a base shot. The helper
remembers the last full-size, non-black shot it returned to the agent and
uses it as the base for the next `click`/`key`/`type`/`batch`; the post-shot
becomes the next base. It never screenshots first to manufacture a base —
that compared now with now and silently disabled the stale check.

- State: `${XDG_RUNTIME_DIR:-/tmp}/deskgw-<uid>/<DESKGW_SESSION or
  "default">.json` (dir 0700, file 0600, symlinks refused). Fields: last
  shot id, epoch, image path, `opened_lease`, gateway `api` version.
  Two agents must set different `DESKGW_SESSION` values, or one agent's
  look becomes the other's base.
- No remembered shot: input commands fail `NO_BASE` and send nothing. Take a
  `screenshot` first. `--base-shot ID` overrides explicitly.
- `STALE_VIEW`: nothing was clicked (`"input_delivered": false`). The
  helper takes a new shot, stores it as the base, returns its path with
  the error, exit 1. Recovery never auto-opens: if the session closed
  meanwhile, the payload carries `recovery_error` instead of silently
  re-opening. Re-plan from that image; never blindly resend.
- **Do not resend.** `STALE_VIEW`, a batch `CONNECTION_ERROR`
  (`outcome_unknown`), a batch result error (partial/refused/unknown),
  and post-shot failures (`POST_SHOT_FETCH_FAILED`/`POST_SHOT_BLACK`,
  input was delivered) all carry `"do_not_resend": true`. Replaying the
  same ops could re-deliver input that already ran. Look at a fresh
  shot and re-plan; a corrected batch is a new batch, not a resend.
- **One request per action (api>=2, U5/U6).** The helper learns the
  gateway api version from `host-status` (`"api": 2`) or the
  `X-Deskgw-Api` response header and remembers it in state. Then a
  full screenshot is a full-size JPEG (q70, same coordinate space,
  never downscaled; region shots stay PNG) and `click`/`key`/`type`/
  `batch` is ONE request: a random `batch_id`, settle (wait for the
  UI to react, then 150ms quiet, `--settle-ms 0..3000`, default 800),
  JPEG post-shot inline with the JSON result (`completed_ops`,
  `error`, `op_index`, `op_ms`, `shot_id`) in the response. If that
  response is lost, the helper polls `GET /v1/host/batch/<id>` and
  reports the stored outcome (`"outcome"` in the payload,
  `outcome_unknown: false`) — it never resends. A repeated `batch_id`
  gateway-side is `409 DUPLICATE_BATCH` and never runs again. On an
  api-1 gateway the U3 flow (batch + post-shot fetch, 2 requests) is
  used unchanged. Only a positive api-1 signal (recognisable host
  status/batch/shot success, or a host-dispatch error doc) with no api
  field/header unlearns a remembered api=2 (gateway rollback), so the
  helper stops sending `batch_id`/`settle_ms`/`of` an api-1 gateway
  rejects; proxy/auth/rate-limit responses never downgrade it. The
  outcome poll shares one total deadline anchored at batch start. If the
  gateway JPEG transcode fails it serves the audited PNG instead
  (screenshot and inline batch post-shot); `format` reports which. The transport reuses one `http.client` connection
  per process; `bench --keepalive` measures reused vs fresh status
  calls (reused median <=0.25s plans a long-lived process).
- Region shots and black frames never become the base. A failed post-shot
  fetch clears the base (the screen may have changed unseen).
- Automatic session open happens once per lease. A session already open
  when first observed (pre-opened by the owner or another helper) counts:
  the helper records its lease from the `X-Lease-Id` response header (one
  status fetch as fallback on an older gateway). After a later close,
  `screenshot` returns `NEEDS_OPEN` — the owner may be back at the PC, and
  opening takes their console. Run explicit `open` only when that is
  intended. Input commands never auto-open.
- `BUSY`/`429` are retried up to 3 times with backoff only for safe
  requests (GETs, screenshot, ack, lr search); batch, session and lr
  writes surface them at once and are never replayed by the generic
  path. The transport likewise repeats a dead reused connection only
  for GETs and ack. A connection error on a batch is never retried: outcome unknown,
  base cleared, look before acting. Connection errors on every command
  print one JSON object (`CONNECTION_ERROR`), never a traceback.
- Client validation mirrors the gateway bounds: coords within
  1600x1000, scroll `dx`/`dy` -100..100, wait timeouts 1..30000ms
  (`quiet_ms <= timeout_ms`), chords 1..4 allowlisted keys. A typo is
  refused locally before any request.
- A trace (`<session>.trace.jsonl` beside the state) records command name,
  elapsed time, error code and request count only — never typed text,
  coordinates or images. `stats` prints p50/p95 per command from it.

## Helper commands

`python3 ~/workspace/custom-connectors/custom.deskgw/bin/deskgw.py <cmd>` —
all output is one JSON object; exit nonzero on error.

- `status` / `host-status` — lease + session state with timing. Run first.
  401 means the credential did not arrive or is wrong; a closed connection
  means the tailnet grant or serve is missing.
- `open` / `close` — explicit RDP session control; open is idempotent and
  keeps the chained base only if the epoch is unchanged. Close clears the
  base and does not reset the once-per-lease auto-open.
- `screenshot [--region x,y,w,h] [--zoom x,y,w,h] [--out /tmp/...]
  [--no-open]` — auto-opens a closed session once per lease, re-shoots
  past a black first frame, prints `shot_id`/`path`/`bytes`/
  `dimensions`/`format`/`server_timing`/`base_stored`/`elapsed_s`.
  Default path is a unique `/tmp/deskgw-host-*.jpg` (api>=2) or `.png`,
  mode 0600. Delete after use. Only while a host view/control lease is
  armed by the owner on the Pi with `deskgwctl arm host`. `--zoom`
  crops the remembered base shot gateway-side (`of`, api>=2): lossless
  PNG, no capture, base unchanged; on api 1 use `aim`.
- `batch --ops '[{...}]'` or `--ops-file FILE [--base-shot ID] [--out
  /tmp/...] [--settle-ms N]` — ops: `move/click/drag/scroll/type/key/
  wait_change/wait_stable/expect` (U8). Click `button`/`count`, scroll
  `dx`/`dy`, and wait timeouts default when omitted. Click/drag accept
  `mods` (unique subset of ctrl/shift/alt, held during the op, always
  released); drag accepts `steps` 1..50 (default 10 interpolated
  moves); `type` sends `\n` as Enter and `\t` as Tab. Keys include
  f1-f12, minus/equals/lbracket/rbracket/semicolon/quote/backtick/
  backslash/comma/period/slash, insert; `alt+f4` and win are refused.
  `expect {x,y,w,h,shot?,max_diff_pct=1,timeout_ms=5000}` waits until
  that full-frame region matches the cached shot (default base) within
  max_diff_pct, else stops with `EXPECT_FAILED` (nothing further sent,
  lease kept). Unknown op fields are refused locally. Prints
  `completed_ops`/`error`/`op_index`/`op_ms`/`shot_id`/`path` plus
  per-stage timings. Prefer `--ops-file` for typed text (argv is
  visible in `ps`).
- `click X Y [--mods ctrl,shift]`, `key CHORD`, `type TEXT` — one-op
  batch conveniences on the
  chained base (1 request on api>=2, 2 on api 1). Chords use `esc` not
  `escape` (alias accepted), e.g. `key ctrl+l`; invalid chords and control
  characters in typed text are rejected client-side before any input; the
  gateway validates the whole batch up front too (BAD_BATCH with detail +
  op_index, zero input, lease kept — U1), so a typo no longer revokes.
- `aim X Y [--size 160]` — local zoom crop of the remembered shot with a
  crosshair at X,Y; no capture, no input, base unchanged. Use to check a
  click point before clicking.
- `ack SHOT_ID` — delete a cached shot gateway-side; acking the remembered
  base clears it.
- `bench [--shots N] [--keepalive]` — status/screenshot/region latency
  with gateway `Server-Timing` per row; shots acked and deleted, chained
  base untouched. `--keepalive` adds 10 status calls on one connection
  vs 10 on new connections, with medians and the decision rule.
- `stats` — p50/p95 elapsed per command from the trace.
- `lr status|search [QUERY]|preview ID|plan ID SETTINGS.json|apply PLAN_ID|
  restore RECEIPT_ID|export ID...` — Lightroom through the same gateway and
  credential. Numeric IDs only, export at
  most 20. Preview JPEG is saved to `/tmp`, mode 0600. Untested through this
  connector until the relay is installed and paired; writes need the
  owner-armed lr-write lease.

Host screenshots and LR previews are temporary: `/tmp` only (`--out`
elsewhere is refused), mode 0600, never stored in the workspace or memory,
delete after use.

The old `client/client.py` VM-direct desktop path was deleted in U13;
the last state containing it is tagged `vm-direct-last`. This helper is
the host/LR path.

Measured 2026-12-24 (Hong Kong to Pi via tailnet serve): status ~0.50s,
full 1600x1000 screenshot ~1.50s / 519KB, region 400x100 ~1.20s / 17KB.
With chained bases an act-and-see cycle is 2 requests (batch + post-shot
fetch), down from 4. U5/U6 make it 1 request with a JPEG post-shot on
api>=2; live re-measure (20 actions, `bench --keepalive`) is still owed
against an owner-armed lease.

## Targets: host vs vm (D4, DESIGN467)

- `--target host` (default, env `DESKGW_TARGET`): Pi gateway over
  Tailscale serve HTTPS; host RDP + Lightroom (`lr`); lease-gated,
  owner-armed. Black-frame guard applies.
- `--target vm`: agent-owned XFCE desktop on muse-vm (Xvfb :90),
  same protocol, permanent control lease (no owner arming).
  `--via ssh` (default): SSH alias `muse-vm` + `curl --unix-socket`
  to the desktop service socket. `--via https`: remote-mcp
  `/desktop/` proxy on the VM instance (bearer + WhoIs).
  `lr` is host-only (`BAD_TARGET` on vm).
- `bin/desktop` is `--target vm` pre-set.
- State is per target (`default@vm.json`); every output object
  carries `"target"`.
- Errors: `DESKTOP_UNAVAILABLE` = desktop service/socket down,
  input NOT delivered, base kept. A lost batch response (502/504/
  HTML 200) means outcome unknown: the helper polls the batch_id,
  clears the base, and reports `do_not_resend` — never blind-retry
  input. Plain-text 401/403 = auth failure, base kept, no poll.
- Screenshots land in /tmp 0600 with TTL; audit keeps hashes only.
