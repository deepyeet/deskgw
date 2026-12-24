package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

// Config via environment (set by installer, never chat):
// LRCRELAY_LISTEN (tailnet IP:58790), LRCRELAY_BEARER_SHA256 (hex),
// LRCRELAY_GRANT_PUBKEY (hex/base64 Ed25519), LRCRELAY_TEST_CATALOGS and
// LRCRELAY_REAL_CATALOGS (; separated; legacy LRCRELAY_CATALOGS = real),
// LRCRELAY_LIGHTROOM_EXE + LRCRELAY_TEST_CATALOG (fixed start-test target),
// LRCRELAY_TOKEN_FILE, LRCRELAY_EXPORT_DIR,
// LRCRELAY_PLUGIN_REQ (127.0.0.1:58763), LRCRELAY_PLUGIN_RESP (127.0.0.1:58764)
func main() {
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	bearer, err := hex.DecodeString(os.Getenv("LRCRELAY_BEARER_SHA256"))
	if err != nil || len(bearer) != 32 {
		log.Fatal("LRCRELAY_BEARER_SHA256 must be 64 hex chars")
	}
	pubRaw := os.Getenv("LRCRELAY_GRANT_PUBKEY")
	pub, err := hex.DecodeString(pubRaw)
	if err != nil {
		pub, err = base64.StdEncoding.DecodeString(pubRaw)
	}
	if err != nil || len(pub) != ed25519.PublicKeySize {
		log.Fatal("LRCRELAY_GRANT_PUBKEY must be Ed25519 public key hex/base64")
	}
	parseCatalogs := func(v string) map[string]bool {
		m := map[string]bool{}
		for _, c := range strings.Split(v, ";") {
			if strings.TrimSpace(c) != "" {
				m[normalizePath(strings.TrimSpace(c))] = true
			}
		}
		return m
	}
	testCatalogs := parseCatalogs(os.Getenv("LRCRELAY_TEST_CATALOGS"))
	realCatalogs := parseCatalogs(os.Getenv("LRCRELAY_REAL_CATALOGS"))
	for c := range parseCatalogs(os.Getenv("LRCRELAY_CATALOGS")) {
		realCatalogs[c] = true
	}
	for c := range testCatalogs {
		if realCatalogs[c] {
			log.Fatal("catalog in both test and real lists")
		}
	}
	if len(testCatalogs)+len(realCatalogs) == 0 {
		log.Fatal("no catalogs configured")
	}
	testCatalog := os.Getenv("LRCRELAY_TEST_CATALOG")
	if testCatalog != "" && !testCatalogs[normalizePath(testCatalog)] {
		log.Fatal("LRCRELAY_TEST_CATALOG not in LRCRELAY_TEST_CATALOGS")
	}
	var bh [32]byte
	copy(bh[:], bearer)
	_ = sha256.Size
	listen := env("LRCRELAY_LISTEN", "127.0.0.1:58790")
	if err := validateListenAddr(listen); err != nil {
		log.Fatalf("LRCRELAY_LISTEN: %v", err)
	}
	pluginReq := env("LRCRELAY_PLUGIN_REQ", "127.0.0.1:58763")
	pluginResp := env("LRCRELAY_PLUGIN_RESP", "127.0.0.1:58764")
	for _, a := range []string{pluginReq, pluginResp} {
		if err := validatePluginAddr(a); err != nil {
			log.Fatalf("plugin address: %v", err)
		}
	}
	exportDir := env("LRCRELAY_EXPORT_DIR", `C:\LrTest\export`)
	if err := validateExportDir(exportDir); err != nil {
		log.Fatalf("LRCRELAY_EXPORT_DIR: %v", err)
	}
	r := &relay{
		bearerHash: bh,
		grants:     newGrantVerifier(ed25519.PublicKey(pub)),
		plugin: &pluginClient{
			reqAddr:     pluginReq,
			respAddr:    pluginResp,
			tokenFile:   os.Getenv("LRCRELAY_TOKEN_FILE"),
			dialTimeout: 5 * time.Second,
		},
		testCatalogs: testCatalogs,
		realCatalogs: realCatalogs,
		lightroomExe: os.Getenv("LRCRELAY_LIGHTROOM_EXE"),
		testCatalog:  testCatalog,
		exportDir:    exportDir,
		plans:        map[string]*plan{},
		receipts:     map[string]receipt{},
		now:          time.Now,
	}
	srv := &http.Server{
		Addr: listen, Handler: r.handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}
