package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Ops are the complete surface. Remove/delete/reset/import/undo are not
// implemented anywhere and cannot be reached through this relay.
var readOps = map[string]bool{"status": true, "search": true, "preview": true, "develop-plan": true}
var writeOps = map[string]bool{"develop-apply": true, "restore": true, "export": true, "start-test": true}

var developKeys = map[string]bool{
	"Exposure": true, "Contrast": true, "Highlights": true, "Shadows": true,
	"Whites": true, "Blacks": true, "Temperature": true, "Tint": true,
	"Texture": true, "Clarity": true, "Dehaze": true, "Vibrance": true,
	"Saturation": true,
}

var numericID = regexp.MustCompile(`^[0-9]{1,19}$`)

type plan struct {
	photoID  string
	settings map[string]float64
	revision string
	expires  time.Time
	catalog  string // normalized catalog the plan was made on
}

type receipt struct {
	snapshot string
	catalog  string
	expires  time.Time
}

// Plan/receipt bounds (U12): ids are 128-bit crypto/rand, never
// sequential -- a guessed receipt id plus a leased grant must not
// restore someone else's snapshot. Maps are capped and expired
// entries pruned so bearer-only plan creation cannot grow memory
// without bound. Receipts live as long as a max lr-write lease.
const (
	maxPlans    = 256
	maxReceipts = 256
	receiptTTL  = 8 * time.Hour
	planTTL     = 10 * time.Minute
)

func newOpaqueID(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

type relay struct {
	bearerHash   [32]byte
	grants       *grantVerifier
	plugin       *pluginClient
	testCatalogs map[string]bool // normalized; lr-write-test scope bound to these
	realCatalogs map[string]bool // normalized; lr-write scope required
	exportDir    string
	lightroomExe string // fixed configured path for start-test
	testCatalog  string // fixed configured test catalog for start-test
	lrRunning    func() (bool, error)
	lrStart      func(exe, catalog string) error
	mu           sync.Mutex
	plans        map[string]*plan
	receipts     map[string]receipt // receiptID -> snapshot recorded by relay
	now          func() time.Time
}

func normalizePath(p string) string {
	return strings.ToLower(filepath.Clean(strings.ReplaceAll(p, "/", `\`)))
}

// pruneLocked drops expired plans/receipts. Caller holds r.mu.
func (r *relay) pruneLocked() {
	now := r.now()
	for id, p := range r.plans {
		if now.After(p.expires) {
			delete(r.plans, id)
		}
	}
	for id, rec := range r.receipts {
		if now.After(rec.expires) {
			delete(r.receipts, id)
		}
	}
}

// checkCatalog returns plugin info and catalog kind: "test" or "real".
func (r *relay) checkCatalog(ctx context.Context) (map[string]any, string, error) {
	raw, err := r.plugin.call(ctx, "get_catalog_info", map[string]any{}, 30*time.Second, false)
	if err != nil {
		return nil, "", err
	}
	var info map[string]any
	if json.Unmarshal(raw, &info) != nil {
		return nil, "", errors.New("bad catalog info")
	}
	path, _ := info["catalog_path"].(string)
	norm := normalizePath(path)
	if path != "" && r.testCatalogs[norm] {
		return info, "test", nil
	}
	if path != "" && r.realCatalogs[norm] {
		return info, "real", nil
	}
	return nil, "", errCatalog
}

var errCatalog = errors.New("catalog not allowed")

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (r *relay) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/lr/", r.handle)
	return mux
}

func (r *relay) handle(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "METHOD"})
		return
	}
	op := strings.TrimPrefix(req.URL.Path, "/v1/lr/")
	if !readOps[op] && !writeOps[op] {
		writeJSON(w, 404, map[string]string{"error": "UNKNOWN_OP"})
		return
	}
	// Exact "Bearer " scheme (U12): a bare token with no scheme
	// must not authenticate.
	authHeader := req.Header.Get("Authorization")
	auth, hasScheme := strings.CutPrefix(authHeader, "Bearer ")
	sum := sha256.Sum256([]byte(auth))
	if !hasScheme || auth == "" ||
		subtle.ConstantTimeCompare(sum[:], r.bearerHash[:]) != 1 {
		writeJSON(w, 401, map[string]string{"error": "UNAUTHORIZED"})
		return
	}
	// Read one byte past the cap so an oversize body is refused
	// outright, never silently truncated into a grant-hash/JSON
	// mismatch (or a valid prefix with trailing junk dropped).
	body, err := io.ReadAll(io.LimitReader(req.Body, (1<<20)+1))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "BAD_BODY"})
		return
	}
	if len(body) > 1<<20 {
		writeJSON(w, 413, map[string]string{"error": "BODY_TOO_LARGE"})
		return
	}
	var in map[string]any
	if len(body) > 0 && json.Unmarshal(body, &in) != nil {
		writeJSON(w, 400, map[string]string{"error": "BAD_JSON"})
		return
	}
	if in == nil {
		in = map[string]any{}
	}
	ctx := req.Context()
	// start-test runs when Lightroom/plugin may be down: no catalog check.
	// Fixed configured exe+catalog only; caller-supplied fields refused.
	if op == "start-test" {
		if len(in) != 0 {
			writeJSON(w, 400, map[string]string{"error": "BAD_REQUEST"})
			return
		}
		scope, err := r.grants.verify(req.Header.Get("X-Grant"), op, body)
		if err != nil || scope != "lr-write-test" {
			writeJSON(w, 403, map[string]string{"error": "GRANT_INVALID"})
			return
		}
		out, code, errCode := r.startTest()
		if errCode != "" {
			writeJSON(w, code, map[string]string{"error": errCode})
			return
		}
		writeJSON(w, 200, out)
		return
	}
	info, kind, err := r.checkCatalog(ctx)
	if errors.Is(err, errCatalog) {
		writeJSON(w, 403, map[string]string{"error": "CATALOG_NOT_ALLOWED"})
		return
	} else if err != nil {
		writeJSON(w, 502, map[string]string{"error": "PLUGIN_UNAVAILABLE"})
		return
	}
	if writeOps[op] {
		scope, err := r.grants.verify(req.Header.Get("X-Grant"), op, body)
		if err != nil {
			writeJSON(w, 403, map[string]string{"error": "GRANT_INVALID"})
			return
		}
		// Scope-catalog binding: test grants only on test catalog;
		// real catalog requires leased lr-write scope.
		if kind == "real" && scope != "lr-write" {
			writeJSON(w, 403, map[string]string{"error": "GRANT_SCOPE_CATALOG"})
			return
		}
	}
	out, code, errCode := r.dispatch(ctx, op, in, info)
	if errCode != "" {
		writeJSON(w, code, map[string]string{"error": errCode})
		return
	}
	if writeOps[op] {
		if _, kind2, err := r.checkCatalog(ctx); err != nil || kind2 != kind {
			writeJSON(w, 409, map[string]string{"error": "CATALOG_CHANGED"})
			return
		}
	}
	writeJSON(w, 200, out)
}

func photoID(in map[string]any) (string, bool) {
	v, ok := in["photo_id"].(string)
	return v, ok && numericID.MatchString(v)
}

func (r *relay) dispatch(ctx context.Context, op string, in, info map[string]any) (any, int, string) {
	switch op {
	case "status":
		return map[string]any{"catalog": baseName(fmt.Sprint(info["catalog_path"])), "version": info["version"]}, 200, ""
	case "search":
		raw, err := r.plugin.call(ctx, "search_photos", map[string]any{"query": in["query"], "limit": 100}, 30*time.Second, false)
		return rawJSONScrubbed(raw, err)
	case "preview":
		id, ok := photoID(in)
		if !ok {
			return nil, 400, "BAD_PHOTO_ID"
		}
		size := 1024
		if s, ok := in["size"].(float64); ok && s >= 64 && s <= 2048 {
			size = int(s)
		}
		raw, err := r.plugin.call(ctx, "get_photo_preview", map[string]any{"photo_id": id, "size": size}, 30*time.Second, false)
		return rawJSONScrubbed(raw, err)
	case "develop-plan":
		id, ok := photoID(in)
		settings, sok := parseSettings(in["settings"])
		if !ok || !sok {
			return nil, 400, "BAD_REQUEST"
		}
		raw, err := r.plugin.call(ctx, "set_develop_settings", map[string]any{
			"photo_id": id, "settings": settings, "dry_run": true}, 120*time.Second, false)
		if err != nil {
			return nil, 502, "PLUGIN_ERROR"
		}
		var res struct {
			Revision string `json:"revision"`
		}
		json.Unmarshal(raw, &res)
		pid, err := newOpaqueID("plan-")
		if err != nil {
			return nil, 500, "ID_GENERATION_FAILED"
		}
		r.mu.Lock()
		r.pruneLocked()
		if len(r.plans) >= maxPlans {
			r.mu.Unlock()
			return nil, 409, "PLAN_LIMIT"
		}
		for r.plans[pid] != nil { // collision: regenerate, never reuse
			if pid, err = newOpaqueID("plan-"); err != nil {
				r.mu.Unlock()
				return nil, 500, "ID_GENERATION_FAILED"
			}
		}
		r.plans[pid] = &plan{id, settings, res.Revision, r.now().Add(planTTL), normalizePath(fmt.Sprint(info["catalog_path"]))}
		r.mu.Unlock()
		return map[string]any{"plan_id": pid, "revision": res.Revision}, 200, ""
	case "develop-apply":
		pid, _ := in["plan_id"].(string)
		r.mu.Lock()
		p := r.plans[pid]
		delete(r.plans, pid)
		r.mu.Unlock()
		if p == nil || r.now().After(p.expires) {
			return nil, 409, "PLAN_EXPIRED"
		}
		if p.catalog != normalizePath(fmt.Sprint(info["catalog_path"])) {
			return nil, 409, "CATALOG_CHANGED"
		}
		raw, err := r.plugin.call(ctx, "set_develop_settings", map[string]any{
			"photo_id": p.photoID, "settings": p.settings, "dry_run": false,
			"expected_revision": p.revision, "verify": true, "pre_edit_snapshot": true}, 120*time.Second, true)
		if errors.Is(err, errOutcomeUnknown) {
			return nil, 504, "OUTCOME_UNKNOWN"
		} else if err != nil {
			return nil, 502, "PLUGIN_ERROR"
		}
		var res struct {
			Revision   string `json:"revision"`
			SnapshotID string `json:"snapshot_id"`
		}
		json.Unmarshal(raw, &res)
		// No snapshot: no receipt (receipt_id null), never an id
		// that restore would 404. Id generation failure after a
		// successful apply likewise yields null, not an error that
		// invites re-applying.
		var rid any
		if res.SnapshotID != "" {
			if id, err := newOpaqueID("receipt-"); err == nil {
				r.mu.Lock()
				r.pruneLocked()
				for len(r.receipts) >= maxReceipts {
					// Evict earliest-expiring to stay bounded.
					oldest, oldestExpires := "", time.Time{}
					for k, rec := range r.receipts {
						if oldest == "" || rec.expires.Before(oldestExpires) {
							oldest, oldestExpires = k, rec.expires
						}
					}
					delete(r.receipts, oldest)
				}
				for {
					if _, taken := r.receipts[id]; !taken {
						break
					}
					if id, err = newOpaqueID("receipt-"); err != nil {
						break
					}
				}
				if err == nil {
					r.receipts[id] = receipt{res.SnapshotID,
						normalizePath(fmt.Sprint(info["catalog_path"])),
						r.now().Add(receiptTTL)}
					rid = id
				}
				r.mu.Unlock()
			}
		}
		return map[string]any{"receipt_id": rid, "revision": res.Revision}, 200, ""
	case "restore":
		rid, _ := in["receipt_id"].(string)
		// Claim atomically (U12): a receipt restores once, and two
		// concurrent restores cannot both apply the snapshot. On a
		// definitive plugin failure the receipt is put back for a
		// retry; on success it stays consumed; on outcome-unknown
		// it also stays consumed -- the restore may already have
		// applied, and putting it back would invite a second
		// apply of the same snapshot.
		r.mu.Lock()
		r.pruneLocked()
		rec, ok := r.receipts[rid]
		if ok && rec.catalog == normalizePath(fmt.Sprint(info["catalog_path"])) {
			delete(r.receipts, rid)
		} else {
			ok = false
		}
		r.mu.Unlock()
		if rec.snapshot == "" {
			return nil, 404, "UNKNOWN_RECEIPT"
		}
		if rec.catalog != normalizePath(fmt.Sprint(info["catalog_path"])) {
			return nil, 409, "CATALOG_CHANGED"
		}
		if !ok {
			return nil, 404, "UNKNOWN_RECEIPT"
		}
		snap := rec.snapshot
		raw, err := r.plugin.call(ctx, "apply_develop_snapshot", map[string]any{"snapshot_id": snap}, 120*time.Second, true)
		if err != nil {
			if errors.Is(err, errOutcomeUnknown) {
				// No putback: outcome unknown means the snapshot
				// may have been applied; the receipt is consumed.
				return nil, 504, "OUTCOME_UNKNOWN"
			}
			r.mu.Lock()
			if r.now().Before(rec.expires) {
				if _, taken := r.receipts[rid]; !taken {
					r.receipts[rid] = rec
				}
			}
			r.mu.Unlock()
		}
		return rawJSON(raw, err)
	case "export":
		ids, ok := in["photo_ids"].([]any)
		if !ok || len(ids) == 0 || len(ids) > 20 {
			return nil, 400, "BAD_REQUEST"
		}
		strIDs := make([]string, len(ids))
		for i, v := range ids {
			s, ok := v.(string)
			if !ok || !numericID.MatchString(s) {
				return nil, 400, "BAD_PHOTO_ID"
			}
			strIDs[i] = s
		}
		raw, err := r.plugin.call(ctx, "export_photos", map[string]any{
			"photo_ids": strIDs, "format": "jpeg", "folder": r.exportDir,
			"on_existing": "rename"}, 300*time.Second, true)
		if errors.Is(err, errOutcomeUnknown) {
			return nil, 504, "OUTCOME_UNKNOWN"
		}
		return rawJSON(raw, err)
	}
	return nil, 404, "UNKNOWN_OP"
}

func (r *relay) startTest() (any, int, string) {
	if r.lightroomExe == "" || r.testCatalog == "" || !r.testCatalogs[normalizePath(r.testCatalog)] {
		return nil, 503, "START_NOT_CONFIGURED"
	}
	running, start := r.lrRunning, r.lrStart
	if running == nil {
		running = defaultLRRunning
	}
	if start == nil {
		start = defaultLRStart
	}
	isRunning, err := running()
	if err != nil {
		return nil, 502, "START_CHECK_FAILED"
	}
	if isRunning {
		return nil, 409, "LIGHTROOM_RUNNING"
	}
	if err := start(r.lightroomExe, r.testCatalog); err != nil {
		return nil, 502, "START_FAILED"
	}
	return map[string]any{"started": true, "catalog": baseName(r.testCatalog)}, 200, ""
}

func defaultLRRunning() (bool, error) {
	if runtime.GOOS != "windows" {
		return false, errors.New("unsupported platform")
	}
	out, err := exec.Command("tasklist", "/FI", "IMAGENAME eq Lightroom.exe", "/NH").Output()
	if err != nil {
		return false, err
	}
	return strings.Contains(strings.ToLower(string(out)), "lightroom.exe"), nil
}

func defaultLRStart(exe, catalog string) error {
	if runtime.GOOS != "windows" {
		return errors.New("unsupported platform")
	}
	cmd := exec.Command(exe, catalog)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// rawJSONScrubbed: search/preview results must not leak host paths.
func rawJSONScrubbed(raw json.RawMessage, err error) (any, int, string) {
	v, code, errCode := rawJSON(raw, err)
	if errCode != "" {
		return v, code, errCode
	}
	return scrubPaths(v), code, ""
}

func rawJSON(raw json.RawMessage, err error) (any, int, string) {
	if err != nil {
		return nil, 502, "PLUGIN_ERROR"
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil, 502, "PLUGIN_ERROR"
	}
	return v, 200, ""
}

func parseSettings(v any) (map[string]float64, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 || len(m) > len(developKeys) {
		return nil, false
	}
	out := map[string]float64{}
	for k, val := range m {
		f, ok := val.(float64)
		if !developKeys[k] || !ok {
			return nil, false
		}
		out[k] = f
	}
	return out, true
}

func baseName(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

var _ = hex.EncodeToString
