package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Fake plugin: NDJSON req/resp sockets, token check, canned actions.
type fakePlugin struct {
	reqLn, respLn net.Listener
	mu            sync.Mutex
	respConn      net.Conn
	actions       []string
	catalog       string
	token         string
	huge          bool
	restoreFail   string // "", "error" (definitive), "drop" (unknown)
}

func newFakePlugin(t *testing.T) *fakePlugin {
	f := &fakePlugin{catalog: `C:\LrTest\Test.lrcat`, token: "tok"}
	var err error
	f.reqLn, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.respLn, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := f.respLn.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.respConn = c
			f.mu.Unlock()
		}
	}()
	go func() {
		for {
			c, err := f.reqLn.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	t.Cleanup(func() { f.reqLn.Close(); f.respLn.Close() })
	return f
}

func (f *fakePlugin) serve(c net.Conn) {
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var req struct {
			ID     string         `json:"id"`
			Hello  string         `json:"hello"`
			Action string         `json:"action"`
			Params map[string]any `json:"params"`
		}
		f.mu.Lock()
		wantTok, huge := f.token, f.huge
		f.mu.Unlock()
		if json.Unmarshal(sc.Bytes(), &req) != nil || req.Hello != wantTok {
			continue // bad token silently dropped
		}
		f.mu.Lock()
		f.actions = append(f.actions, req.Action)
		f.mu.Unlock()
		var result any
		switch req.Action {
		case "ping":
			result = map[string]any{"pong": true}
		case "get_catalog_info":
			result = map[string]any{"catalog_path": f.catalog, "version": "16.0.1"}
		case "search_photos":
			if huge {
				f.mu.Lock()
				if f.respConn != nil {
					f.respConn.Write([]byte(strings.Repeat("x", 100<<10) + "\n"))
				}
				f.mu.Unlock()
				continue
			}
			result = map[string]any{"photos": []any{map[string]any{"id": 1, "file_path": `C:\Photos\a.jpg`, "filename": "a.jpg", "note": `D:\secret\b.jpg`}}}
		case "get_photo_preview":
			result = map[string]any{"jpeg_b64": "AA==", "path": `C:\Photos\a.jpg`, "preview_file": "/tmp/x.jpg"}
		case "set_develop_settings":
			f.send(map[string]any{"progressFor": req.ID, "progress": 0.5})
			result = map[string]any{"revision": strings.Repeat("a", 64), "snapshot_id": "snap1"}
		case "apply_develop_snapshot":
			f.mu.Lock()
			fail := f.restoreFail
			f.restoreFail = ""
			if fail == "drop" && f.respConn != nil {
				// Outcome unknown: connection dies mid-write,
				// plugin may or may not have applied it.
				f.respConn.Close()
				f.respConn = nil
			}
			f.mu.Unlock()
			if fail == "drop" {
				continue
			}
			if fail == "error" {
				f.send(map[string]any{"id": req.ID,
					"error": "snapshot refused"})
				continue
			}
			result = map[string]any{"restored": true}
		case "export_photos":
			result = map[string]any{"exported": 1}
		default:
			f.send(map[string]any{"id": req.ID, "error": "unknown"})
			continue
		}
		f.send(map[string]any{"id": req.ID, "result": result})
	}
}

func (f *fakePlugin) actionCount(action string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, a := range f.actions {
		if a == action {
			n++
		}
	}
	return n
}

func (f *fakePlugin) send(v any) {
	b, _ := json.Marshal(v)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.respConn != nil {
		f.respConn.Write(append(b, '\n'))
	}
}

type fixture struct {
	srv     *httptest.Server
	priv    ed25519.PrivateKey
	fake    *fakePlugin
	running bool
	started [][2]string
}

func newFixture(t *testing.T) *fixture {
	fake := newFakePlugin(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tokFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokFile, []byte("tok"), 0600)
	fx := &fixture{fake: fake}
	r := &relay{
		bearerHash: sha256.Sum256([]byte("bearer")),
		grants:     newGrantVerifier(pub),
		plugin: &pluginClient{reqAddr: fake.reqLn.Addr().String(), respAddr: fake.respLn.Addr().String(),
			tokenFile: tokFile, dialTimeout: 2 * time.Second},
		testCatalogs: map[string]bool{normalizePath(`C:\LrTest\Test.lrcat`): true},
		realCatalogs: map[string]bool{normalizePath(`C:\Real\Main.lrcat`): true},
		exportDir:    `C:\LrTest\export`, plans: map[string]*plan{}, receipts: map[string]receipt{}, now: time.Now,
		lightroomExe: `C:\Program Files\Adobe\Lightroom.exe`, testCatalog: `C:\LrTest\Test.lrcat`,
		lrRunning: func() (bool, error) { return fx.running, nil },
		lrStart:   func(exe, catalog string) error { fx.started = append(fx.started, [2]string{exe, catalog}); return nil },
	}
	srv := httptest.NewServer(r.handler())
	t.Cleanup(srv.Close)
	fx.srv, fx.priv = srv, priv
	return fx
}

func (f *fixture) grant(op string, body []byte, nonce string, iat, exp int64) string {
	return f.grantScope("lr-write", op, body, nonce, iat, exp)
}
func (f *fixture) grantScope(scope, op string, body []byte, nonce string, iat, exp int64) string {
	sum := sha256.Sum256(body)
	payload, _ := json.Marshal(grantPayload{1, scope, op, hex.EncodeToString(sum[:]), nonce, iat, exp})
	enc := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(f.priv, []byte("lrcrelay-grant-v1."+enc))
	return enc + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fixture) post(op string, body []byte, bearer, grant string) (int, map[string]any) {
	req, _ := http.NewRequest("POST", f.srv.URL+"/v1/lr/"+op, bytes.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if grant != "" {
		req.Header.Set("X-Grant", grant)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestReadsAndAuth(t *testing.T) {
	f := newFixture(t)
	if code, _ := f.post("status", nil, "", ""); code != 401 {
		t.Fatalf("no bearer %d", code)
	}
	if code, _ := f.post("status", nil, "wrong", ""); code != 401 {
		t.Fatalf("bad bearer %d", code)
	}
	code, out := f.post("status", nil, "bearer", "")
	if code != 200 || out["catalog"] != "Test.lrcat" {
		t.Fatalf("status %d %v", code, out)
	}
	if _, leaked := out["catalog_path"]; leaked {
		t.Fatal("path leaked")
	}
	for _, op := range []string{"remove", "delete", "reset", "import", "undo", "remove_photos"} {
		if code, _ := f.post(op, nil, "bearer", ""); code != 404 {
			t.Fatalf("%s %d", op, code)
		}
	}
	if code, _ := f.post("preview", []byte(`{"photo_id":"C:\\x.jpg"}`), "bearer", ""); code != 400 {
		t.Fatalf("path id %d", code)
	}
	if code, _ := f.post("preview", []byte(`{"photo_id":"123"}`), "bearer", ""); code != 200 {
		t.Fatalf("preview %d", code)
	}
}

func TestWriteGrantFlowAndReplay(t *testing.T) {
	f := newFixture(t)
	code, out := f.post("develop-plan", []byte(`{"photo_id":"123","settings":{"Exposure":0.5}}`), "bearer", "")
	if code != 200 {
		t.Fatalf("plan %d %v", code, out)
	}
	body := []byte(fmt.Sprintf(`{"plan_id":%q}`, out["plan_id"]))
	now := time.Now().Unix()
	// No grant, expired, wrong op, tampered body all fail.
	if code, _ := f.post("develop-apply", body, "bearer", ""); code != 403 {
		t.Fatalf("no grant %d", code)
	}
	g := f.grant("develop-apply", body, strings.Repeat("01", 16), now-120, now-60)
	if code, _ := f.post("develop-apply", body, "bearer", g); code != 403 {
		t.Fatalf("expired %d", code)
	}
	g = f.grant("export", body, strings.Repeat("02", 16), now, now+60)
	if code, _ := f.post("develop-apply", body, "bearer", g); code != 403 {
		t.Fatalf("wrong op %d", code)
	}
	g = f.grant("develop-apply", body, strings.Repeat("03", 16), now, now+60)
	if code, out := f.post("develop-apply", body, "bearer", g); code != 200 || out["receipt_id"] == nil {
		t.Fatalf("apply %d %v", code, out)
	} else {
		// Restore with fresh grant works; replay of apply grant fails.
		if code, _ := f.post("develop-apply", body, "bearer", g); code != 403 {
			t.Fatalf("replay %d", code)
		}
		rbody := []byte(fmt.Sprintf(`{"receipt_id":%q}`, out["receipt_id"]))
		rg := f.grant("restore", rbody, strings.Repeat("04", 16), now, now+60)
		if code, _ := f.post("restore", rbody, "bearer", rg); code != 200 {
			t.Fatalf("restore %d", code)
		}
	}
	// Unknown receipt, bad settings key, export limits.
	ub := []byte(`{"receipt_id":"receipt-999"}`)
	ug := f.grant("restore", ub, strings.Repeat("05", 16), now, now+60)
	if code, _ := f.post("restore", ub, "bearer", ug); code != 404 {
		t.Fatalf("unknown receipt %d", code)
	}
	if code, _ := f.post("develop-plan", []byte(`{"photo_id":"1","settings":{"Crop":1}}`), "bearer", ""); code != 400 {
		t.Fatalf("bad key %d", code)
	}
}

func TestCatalogAllowlist(t *testing.T) {
	f := newFixture(t)
	f.fake.catalog = `C:\Other\Nope.lrcat`
	if code, _ := f.post("status", nil, "bearer", ""); code != 403 {
		t.Fatalf("catalog %d", code)
	}
}

func TestTestScopeBindingAndStartTest(t *testing.T) {
	f := newFixture(t)
	now := time.Now().Unix()
	// Test-scope grant writes on test catalog without lease scope.
	code, out := f.post("develop-plan", []byte(`{"photo_id":"123","settings":{"Exposure":0.5}}`), "bearer", "")
	if code != 200 {
		t.Fatalf("plan %d %v", code, out)
	}
	body := []byte(fmt.Sprintf(`{"plan_id":%q}`, out["plan_id"]))
	g := f.grantScope("lr-write-test", "develop-apply", body, strings.Repeat("11", 16), now, now+60)
	if code, _ := f.post("develop-apply", body, "bearer", g); code != 200 {
		t.Fatalf("test apply %d", code)
	}
	// Same test scope refused on real catalog.
	f.fake.catalog = `C:\Real\Main.lrcat`
	code, out = f.post("develop-plan", []byte(`{"photo_id":"123","settings":{"Exposure":0.5}}`), "bearer", "")
	body = []byte(fmt.Sprintf(`{"plan_id":%q}`, out["plan_id"]))
	g = f.grantScope("lr-write-test", "develop-apply", body, strings.Repeat("12", 16), now, now+60)
	if code, _ := f.post("develop-apply", body, "bearer", g); code != 403 {
		t.Fatalf("test grant on real %d", code)
	}
	g = f.grantScope("lr-write", "develop-apply", body, strings.Repeat("13", 16), now, now+60)
	if code, _ := f.post("develop-apply", body, "bearer", g); code != 200 {
		t.Fatalf("real apply %d", code)
	}
	// start-test: fixed path, test scope only, refuse if running, no caller fields.
	g = f.grantScope("lr-write", "start-test", nil, strings.Repeat("14", 16), now, now+60)
	if code, _ := f.post("start-test", nil, "bearer", g); code != 403 {
		t.Fatalf("start-test real scope %d", code)
	}
	g = f.grantScope("lr-write-test", "start-test", nil, strings.Repeat("15", 16), now, now+60)
	if code, _ := f.post("start-test", nil, "bearer", g); code != 200 || len(f.started) != 1 ||
		f.started[0][1] != `C:\LrTest\Test.lrcat` {
		t.Fatalf("start-test %d %v", code, f.started)
	}
	f.running = true
	g = f.grantScope("lr-write-test", "start-test", nil, strings.Repeat("16", 16), now, now+60)
	if code, _ := f.post("start-test", nil, "bearer", g); code != 409 || len(f.started) != 1 {
		t.Fatalf("start-test running %d", code)
	}
	bad := []byte(`{"catalog":"C:\\Real\\Main.lrcat"}`)
	g = f.grantScope("lr-write-test", "start-test", bad, strings.Repeat("17", 16), now, now+60)
	if code, _ := f.post("start-test", bad, "bearer", g); code != 400 {
		t.Fatalf("start-test caller field %d", code)
	}
}

func TestOpaqueIDsReceiptLifecycleAndAuthFraming(t *testing.T) {
	// U12: plan/receipt ids are 128-bit random, receipts restore
	// once, bare-token auth and oversize bodies are refused.
	f := newFixture(t)
	now := time.Now().Unix()
	ids := map[string]bool{}
	var receiptID string
	for i := 0; i < 3; i++ {
		code, out := f.post("develop-plan",
			[]byte(`{"photo_id":"123","settings":{"Exposure":0.5}}`),
			"bearer", "")
		if code != 200 {
			t.Fatalf("plan %d %v", code, out)
		}
		pid, _ := out["plan_id"].(string)
		if len(pid) != len("plan-")+32 || ids[pid] {
			t.Fatalf("plan id not opaque/unique: %q", pid)
		}
		ids[pid] = true
		body := []byte(fmt.Sprintf(`{"plan_id":%q}`, pid))
		g := f.grant("develop-apply", body,
			fmt.Sprintf("%032x", 0x100+i), now, now+60)
		code, out = f.post("develop-apply", body, "bearer", g)
		if code != 200 {
			t.Fatalf("apply %d %v", code, out)
		}
		rid, _ := out["receipt_id"].(string)
		if len(rid) != len("receipt-")+32 || ids[rid] {
			t.Fatalf("receipt id not opaque/unique: %q", rid)
		}
		ids[rid] = true
		receiptID = rid
	}
	// Sequential guesses do not restore.
	for i, guess := range []string{"receipt-1", "receipt-2", "plan-1"} {
		ub := []byte(fmt.Sprintf(`{"receipt_id":%q}`, guess))
		ug := f.grant("restore", ub, fmt.Sprintf("%032x", 0x200+i), now, now+60)
		if code, _ := f.post("restore", ub, "bearer", ug); code != 404 {
			t.Fatalf("guessed receipt %s: %d", guess, code)
		}
	}
	// Real receipt restores exactly once.
	rbody := []byte(fmt.Sprintf(`{"receipt_id":%q}`, receiptID))
	rg := f.grant("restore", rbody, fmt.Sprintf("%032x", 0x300), now, now+60)
	if code, _ := f.post("restore", rbody, "bearer", rg); code != 200 {
		t.Fatalf("restore %d", code)
	}
	rg = f.grant("restore", rbody, fmt.Sprintf("%032x", 0x301), now, now+60)
	if code, _ := f.post("restore", rbody, "bearer", rg); code != 404 {
		t.Fatalf("second restore %d, want 404 (consumed)", code)
	}
	// Bare token (no Bearer scheme) must not authenticate.
	req, _ := http.NewRequest("POST", f.srv.URL+"/v1/lr/status", nil)
	req.Header.Set("Authorization", "bearer")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("bare token auth %d, want 401", resp.StatusCode)
	}
	// Oversize body refused, not truncated.
	big := []byte(`{"query":"` + strings.Repeat("x", 1<<20) + `"}`)
	if code, _ := f.post("search", big, "bearer", ""); code != 413 {
		t.Fatalf("oversize body %d, want 413", code)
	}
}

func TestReceiptPutbackOnlyOnDefinitiveFailure(t *testing.T) {
	// Review medium2: outcome-unknown restore consumes the
	// receipt (no putback -- it may have applied); a definitive
	// plugin error puts it back for one retry.
	f := newFixture(t)
	now := time.Now().Unix()
	apply := func(nonce int) string {
		code, out := f.post("develop-plan",
			[]byte(`{"photo_id":"123","settings":{"Exposure":0.5}}`),
			"bearer", "")
		if code != 200 {
			t.Fatalf("plan %d %v", code, out)
		}
		body := []byte(fmt.Sprintf(`{"plan_id":%q}`, out["plan_id"]))
		g := f.grant("develop-apply", body,
			fmt.Sprintf("%032x", nonce), now, now+60)
		code, out = f.post("develop-apply", body, "bearer", g)
		if code != 200 {
			t.Fatalf("apply %d %v", code, out)
		}
		rid, _ := out["receipt_id"].(string)
		if rid == "" {
			t.Fatalf("no receipt %v", out)
		}
		return rid
	}
	restore := func(rid string, nonce int) int {
		body := []byte(fmt.Sprintf(`{"receipt_id":%q}`, rid))
		g := f.grant("restore", body,
			fmt.Sprintf("%032x", nonce), now, now+60)
		code, _ := f.post("restore", body, "bearer", g)
		return code
	}
	// Definitive plugin error: receipt put back, retry succeeds.
	rid := apply(0x400)
	f.fake.mu.Lock()
	f.fake.restoreFail = "error"
	f.fake.mu.Unlock()
	if code := restore(rid, 0x401); code != 502 {
		t.Fatalf("definitive restore failure %d, want 502", code)
	}
	if code := restore(rid, 0x402); code != 200 {
		t.Fatalf("restore retry after definitive failure %d", code)
	}
	// Outcome unknown: 504 and receipt consumed, retry is 404.
	rid = apply(0x403)
	f.fake.mu.Lock()
	f.fake.restoreFail = "drop"
	f.fake.mu.Unlock()
	if code := restore(rid, 0x404); code != 504 {
		t.Fatalf("unknown restore %d, want 504", code)
	}
	if code := restore(rid, 0x405); code != 404 {
		t.Fatalf("restore after outcome-unknown %d, want 404 "+
			"(consumed, no putback)", code)
	}
}
