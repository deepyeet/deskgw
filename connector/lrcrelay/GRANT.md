# lr-write grant format v1 (frozen 2026-12-24)

Write/export ops (`develop-apply`, `restore`, `export`) require, in addition to
bearer auth, a short-lived Ed25519 grant signed by deskgw. Reads
(`status`, `search`, `preview`, `develop-plan`) require bearer only.

## Wire format
Header: `X-Grant: <base64url(payload)>.<base64url(signature)>`
- No padding (`RawURLEncoding`), exactly one `.`, payload ≤ 1024 bytes.
- Signature: Ed25519 over the ASCII bytes `lrcrelay-grant-v1.` + base64url(payload)
  (domain separation; signature does not cover raw JSON directly).
- Relay config holds only the Ed25519 public key (32 bytes, hex or base64).
  Private key never leaves deskgw.

## Payload (JSON, exact fields, unknown fields rejected)
```json
{"v":1,"scope":"lr-write","op":"develop-apply","body_sha256":"<64 lowercase hex>","nonce":"<32 lowercase hex>","iat":1735000000,"exp":1735000060}
```
- `v` = 1. `scope` = `lr-write` exactly.
- `op` = relay op name exactly; must equal the requested op.
- `body_sha256` = SHA-256 of the exact HTTP request body bytes.
- `nonce` = 16 random bytes, hex. Single use.
- `iat`/`exp` = Unix seconds. `exp - iat` must be >0 and ≤60.
- Clock skew allowance: 30s both ways. Reject if `now > exp+30` or `now+30 < iat`.
  Effective max acceptance window is therefore 120s; nonce store covers it.

## Replay store
Relay keeps seen nonces in memory until `exp+30s` (pruned lazily on each
verify). A nonce is recorded only after signature, scope, op, body hash and
time checks all pass, atomically with the check (mutex), before the op runs.
Restart clears the store; window is ≤120s and bearer+tailnet still required,
accepted residual risk. Store is capped (10000 entries; full = reject).

## Failure
Any grant failure: HTTP 403 `{"error":"GRANT_INVALID"}`, no detail, op not run,
nonce not recorded (except replay, which is already recorded).

## v3 scopes (B1)
- `lr-write-test`: auto-issued by deskgw, no lease. Relay accepts only while a
  configured test catalog (`LRCRELAY_TEST_CATALOGS`) is open; refused on real.
  Also the only scope accepted for `start-test`.
- `lr-write`: leased (up to 8h). Required on real catalogs
  (`LRCRELAY_REAL_CATALOGS`; legacy `LRCRELAY_CATALOGS` counts as real).
  Also accepted on test catalog.
- Plans/receipts are bound to the catalog they were created on.
- Plan/receipt ids are 128-bit `crypto/rand` (`plan-<32hex>`,
  `receipt-<32hex>`), never sequential (U12): guessing an id plus a
  leased grant must not reach another snapshot. Plans expire in
  10m, receipts in 8h (max lr-write lease); both maps are capped
  at 256 with expired entries pruned. A receipt restores once
  (claimed atomically, put back only on plugin failure, consumed
  on success). No snapshot from apply means `receipt_id: null`.
- Relay bearer auth requires the exact `Bearer ` scheme; request
  bodies over 1MiB are refused (413), never truncated.
- `start-test`: fixed configured `LRCRELAY_LIGHTROOM_EXE` +
  `LRCRELAY_TEST_CATALOG`, empty body only, refuses (409) if Lightroom
  already running, never closes/switches catalogs.
