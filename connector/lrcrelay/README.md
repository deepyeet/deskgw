# lrcrelay (U5 skeleton)

Go stdlib only. Host-side relay: deskgw -> HTTP bearer (+ Ed25519 grant for
writes, see GRANT.md) -> this relay -> Lightroom plugin NDJSON localhost
58763/64. Ops: status/search/preview/develop-plan (read), develop-apply/
restore/export (write, grant). Remove/delete/reset/import/undo not implemented.

Guards: catalog allowlist checked before every op and after writes, numeric
photo IDs only, develop key allowlist, plan/revision flow, restore only
relay-recorded snapshots, export JPEG ≤20 to relay-chosen folder, write
timeout = OUTCOME_UNKNOWN (never auto-retry).

Config env in main.go. No host install from here; installer is U11, Yiyang runs it.
Plugin action/param spellings assumed from DESIGN v1/v2, verify at pinned
v0.32.0 commit 0d377a06 before Phase 4.

Deployment validation: listen loopback/tailnet IP literal only
(100.64.0.0/10, fd7a:115c:a1e0::/48), plugin loopback only, export dir
local absolute Windows path (no UNC/relative/traversal/root). Search and
preview results path-scrubbed (path keys dropped, path values redacted).
Plugin client: 30s heartbeat ping, token re-read + one reconnect/retry on
read failure after rotation (writes never retried), bounded 64MiB line read.
B1 v3: test/real catalog scope binding, lr-write-test auto grant, start-test.
