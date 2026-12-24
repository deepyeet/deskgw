package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

type grantPayload struct {
	V          int    `json:"v"`
	Scope      string `json:"scope"`
	Op         string `json:"op"`
	BodySHA256 string `json:"body_sha256"`
	Nonce      string `json:"nonce"`
	Iat        int64  `json:"iat"`
	Exp        int64  `json:"exp"`
}

type grantVerifier struct {
	pub   ed25519.PublicKey
	now   func() time.Time
	mu    sync.Mutex
	seen  map[string]int64 // nonce -> expiry unix (exp+skew)
	limit int
}

const grantSkew = 30

func newGrantVerifier(pub ed25519.PublicKey) *grantVerifier {
	return &grantVerifier{pub: pub, now: time.Now, seen: map[string]int64{}, limit: 10000}
}

var errGrant = errors.New("grant invalid")

func (g *grantVerifier) verify(header, op string, body []byte) (string, error) {
	if g == nil || len(g.pub) != ed25519.PublicKeySize {
		return "", errGrant
	}
	parts := strings.Split(header, ".")
	if len(parts) != 2 {
		return "", errGrant
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) > 1024 {
		return "", errGrant
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(g.pub, []byte("lrcrelay-grant-v1."+parts[0]), sig) {
		return "", errGrant
	}
	var p grantPayload
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || dec.More() {
		return "", errGrant
	}
	sum := sha256.Sum256(body)
	nonceBytes, nerr := hex.DecodeString(p.Nonce)
	if p.V != 1 || (p.Scope != "lr-write" && p.Scope != "lr-write-test") || p.Op != op ||
		subtle.ConstantTimeCompare([]byte(p.BodySHA256),
			[]byte(hex.EncodeToString(sum[:]))) != 1 ||
		nerr != nil || len(nonceBytes) != 16 || strings.ToLower(p.Nonce) != p.Nonce {
		return "", errGrant
	}
	now := g.now().Unix()
	if p.Exp-p.Iat <= 0 || p.Exp-p.Iat > 60 || now > p.Exp+grantSkew || now+grantSkew < p.Iat {
		return "", errGrant
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for n, exp := range g.seen {
		if now > exp {
			delete(g.seen, n)
		}
	}
	if _, replay := g.seen[p.Nonce]; replay {
		return "", errGrant
	}
	if len(g.seen) >= g.limit {
		return "", errGrant
	}
	g.seen[p.Nonce] = p.Exp + grantSkew
	return p.Scope, nil
}
