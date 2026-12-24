package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateListenPluginExport(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:58790", "[::1]:58790", "100.101.2.3:58790", "[fd7a:115c:a1e0::1]:58790"} {
		if err := validateListenAddr(ok); err != nil {
			t.Fatalf("listen %s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:58790", "[::]:58790", ":58790", "192.168.1.10:58790", "8.8.8.8:58790", "juju-pc:58790", "100.63.0.1:58790", "127.0.0.1:0", "127.0.0.1:99999"} {
		if err := validateListenAddr(bad); err == nil {
			t.Fatalf("listen %s accepted", bad)
		}
	}
	if err := validatePluginAddr("127.0.0.1:58763"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"100.101.2.3:58763", "192.168.1.10:58763", "0.0.0.0:58763", "localhost:58763"} {
		if err := validatePluginAddr(bad); err == nil {
			t.Fatalf("plugin %s accepted", bad)
		}
	}
	for _, ok := range []string{`C:\LrTest\export`, `D:\Exports\2026`} {
		if err := validateExportDir(ok); err != nil {
			t.Fatalf("export %s: %v", ok, err)
		}
	}
	for _, bad := range []string{`\\nas\share\export`, `relative\export`, `C:\`, `C:\LrTest\..\Windows`, "/tmp/export", ""} {
		if err := validateExportDir(bad); err == nil {
			t.Fatalf("export %q accepted", bad)
		}
	}
}

func TestSearchPreviewPathScrub(t *testing.T) {
	f := newFixture(t)
	code, out := f.post("search", []byte(`{"query":"x"}`), "bearer", "")
	if code != 200 {
		t.Fatalf("search %d %v", code, out)
	}
	blob, _ := json.Marshal(out)
	if strings.Contains(string(blob), `C:\Photos`) || strings.Contains(string(blob), "file_path") || strings.Contains(string(blob), `D:\secret`) {
		t.Fatalf("search leaked path: %s", blob)
	}
	if !strings.Contains(string(blob), "a.jpg") {
		t.Fatalf("search scrubbed filename too: %s", blob)
	}
	code, out = f.post("preview", []byte(`{"photo_id":"123"}`), "bearer", "")
	if code != 200 || out["jpeg_b64"] != "AA==" {
		t.Fatalf("preview %d %v", code, out)
	}
	blob, _ = json.Marshal(out)
	if strings.Contains(string(blob), "Photos") || strings.Contains(string(blob), "/tmp/") {
		t.Fatalf("preview leaked path: %s", blob)
	}
}

func TestPluginHeartbeat(t *testing.T) {
	fake := newFakePlugin(t)
	tokFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokFile, []byte("tok"), 0600)
	c := &pluginClient{reqAddr: fake.reqLn.Addr().String(), respAddr: fake.respLn.Addr().String(),
		tokenFile: tokFile, dialTimeout: 2 * time.Second, heartbeatInterval: 50 * time.Millisecond}
	if _, err := c.call(context.Background(), "ping", map[string]any{}, 2*time.Second, false); err != nil {
		t.Fatal(err)
	}
	defer func() { c.mu.Lock(); c.closeLocked(); c.mu.Unlock() }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && fake.actionCount("ping") < 3 {
		time.Sleep(20 * time.Millisecond)
	}
	if n := fake.actionCount("ping"); n < 3 {
		t.Fatalf("heartbeat pings = %d, want >=3", n)
	}
}

func TestPluginTokenRotationReconnect(t *testing.T) {
	fake := newFakePlugin(t)
	tokFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokFile, []byte("tok"), 0600)
	c := &pluginClient{reqAddr: fake.reqLn.Addr().String(), respAddr: fake.respLn.Addr().String(),
		tokenFile: tokFile, dialTimeout: 2 * time.Second, heartbeatInterval: -1}
	if _, err := c.call(context.Background(), "ping", map[string]any{}, 2*time.Second, false); err != nil {
		t.Fatal(err)
	}
	defer func() { c.mu.Lock(); c.closeLocked(); c.mu.Unlock() }()
	// Plugin restarts: token rotates, old hello silently dropped.
	fake.mu.Lock()
	fake.token = "tok2"
	fake.mu.Unlock()
	os.WriteFile(tokFile, []byte("tok2"), 0600)
	if !c.tokenChanged() {
		t.Fatal("tokenChanged false after rotation")
	}
	// Short timeout: first attempt dropped, reconnect+retry must succeed.
	if _, err := c.call(context.Background(), "ping", map[string]any{}, 300*time.Millisecond, false); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
}

func TestPluginBoundedLineRead(t *testing.T) {
	fake := newFakePlugin(t)
	tokFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokFile, []byte("tok"), 0600)
	c := &pluginClient{reqAddr: fake.reqLn.Addr().String(), respAddr: fake.respLn.Addr().String(),
		tokenFile: tokFile, dialTimeout: 2 * time.Second, heartbeatInterval: -1, maxLineBytes: 4096}
	if _, err := c.call(context.Background(), "ping", map[string]any{}, 2*time.Second, false); err != nil {
		t.Fatal(err)
	}
	defer func() { c.mu.Lock(); c.closeLocked(); c.mu.Unlock() }()
	fake.mu.Lock()
	fake.huge = true
	fake.mu.Unlock()
	_, err := c.call(context.Background(), "search_photos", map[string]any{}, 5*time.Second, false)
	if !errors.Is(err, errPluginLineTooLarge) {
		t.Fatalf("huge line err = %v, want errPluginLineTooLarge", err)
	}
}
