package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Plugin NDJSON client: requests -> reqAddr, responses <- respAddr.
// One persistent connection pair, serialized calls, token re-read on
// reconnect, heartbeat ping (plugin treats 90s silence as dead; ping 30s),
// bounded response line reads (preview base64 is large but finite).
type pluginClient struct {
	reqAddr, respAddr, tokenFile string
	dialTimeout                  time.Duration
	heartbeatInterval            time.Duration // 0 = default 30s; negative disables (tests)
	maxLineBytes                 int           // 0 = default 64MiB
	mu                           sync.Mutex
	reqConn, respConn            net.Conn
	respReader                   *bufio.Reader
	token                        string
	seq                          atomic.Uint64
	lastActivity                 time.Time
	hbStop                       chan struct{}
}

const defaultMaxPluginLine = 64 << 20

type pluginResponse struct {
	ID          string          `json:"id"`
	Result      json.RawMessage `json:"result"`
	Error       string          `json:"error"`
	ProgressFor string          `json:"progressFor"`
}

var errOutcomeUnknown = errors.New("outcome unknown")
var errPluginLineTooLarge = errors.New("plugin response too large")

func (c *pluginClient) maxLine() int {
	if c.maxLineBytes > 0 {
		return c.maxLineBytes
	}
	return defaultMaxPluginLine
}

func (c *pluginClient) stopHeartbeatLocked() {
	if c.hbStop != nil {
		close(c.hbStop)
		c.hbStop = nil
	}
}

func (c *pluginClient) closeLocked() {
	c.stopHeartbeatLocked()
	if c.reqConn != nil {
		c.reqConn.Close()
	}
	if c.respConn != nil {
		c.respConn.Close()
	}
	c.reqConn, c.respConn, c.respReader = nil, nil, nil
}

func (c *pluginClient) readTokenLocked() error {
	tok, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	c.token = strings.TrimSpace(string(tok))
	if c.token == "" {
		return errors.New("empty plugin token")
	}
	return nil
}

// tokenChanged reports whether the token file now holds a different token
// (plugin restart rotates it; mismatch is silently dropped by the plugin,
// so a timeout/EOF plus a changed file is the mismatch signal).
func (c *pluginClient) tokenChanged() bool {
	tok, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(tok)) != "" && strings.TrimSpace(string(tok)) != c.token
}

func (c *pluginClient) dialPairLocked(ctx context.Context) error {
	d := net.Dialer{Timeout: c.dialTimeout}
	// Request socket first: plugin rebinds response socket on request connect.
	req, err := d.DialContext(ctx, "tcp", c.reqAddr)
	if err != nil {
		return err
	}
	resp, err := d.DialContext(ctx, "tcp", c.respAddr)
	if err != nil {
		req.Close()
		return err
	}
	c.reqConn, c.respConn = req, resp
	c.respReader = bufio.NewReaderSize(resp, 64<<10)
	return nil
}

func (c *pluginClient) connectLocked(ctx context.Context) error {
	c.closeLocked()
	if err := c.readTokenLocked(); err != nil {
		return err
	}
	if err := c.dialPairLocked(ctx); err != nil {
		return err
	}
	// Ready only after ping round trip; one reconnect for the rebind drop
	// or a token rotated between read and dial (re-read token each attempt).
	if _, err := c.callLocked(ctx, "ping", map[string]any{}, 10*time.Second, false); err != nil {
		c.closeLocked()
		if err := c.readTokenLocked(); err != nil {
			return err
		}
		if err := c.dialPairLocked(ctx); err != nil {
			return err
		}
		if _, err := c.callLocked(ctx, "ping", map[string]any{}, 10*time.Second, false); err != nil {
			c.closeLocked()
			return err
		}
	}
	c.lastActivity = time.Now()
	c.startHeartbeatLocked()
	return nil
}

func (c *pluginClient) startHeartbeatLocked() {
	interval := c.heartbeatInterval
	if interval == 0 {
		interval = 30 * time.Second
	}
	if interval < 0 {
		return
	}
	stop := make(chan struct{})
	c.hbStop = stop
	go c.heartbeatLoop(stop, interval)
}

// heartbeatLoop pings when idle so the plugin's 90s silence limit never
// fires. On ping failure it reconnects once (re-reading the token, which
// covers plugin restart/rotation while idle); if that fails it stops and
// the next real call reconnects.
func (c *pluginClient) heartbeatLoop(stop chan struct{}, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		c.mu.Lock()
		if c.hbStop != stop || c.reqConn == nil {
			c.mu.Unlock()
			return
		}
		if time.Since(c.lastActivity) < interval {
			c.mu.Unlock()
			continue
		}
		if _, err := c.callLocked(context.Background(), "ping", map[string]any{}, 10*time.Second, false); err != nil {
			// callLocked already closed conns + stopped this heartbeat.
			// One reconnect attempt with fresh token; failure is final here.
			_ = c.connectLocked(context.Background())
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
	}
}

// readLineBounded reads one '\n'-terminated line, failing as soon as the
// accumulated size exceeds max instead of buffering unbounded input first.
func readLineBounded(r *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > max {
			return nil, errPluginLineTooLarge
		}
		buf = append(buf, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return buf, err
		}
		return buf, nil
	}
}

// callLocked assumes c.mu held and connection established (or ping during connect).
func (c *pluginClient) callLocked(ctx context.Context, action string, params any, timeout time.Duration, write bool) (json.RawMessage, error) {
	id := fmt.Sprintf("r%d", c.seq.Add(1))
	req, _ := json.Marshal(map[string]any{"id": id, "hello": c.token, "action": action, "params": params})
	deadline := time.Now().Add(timeout)
	c.reqConn.SetWriteDeadline(deadline)
	if _, err := c.reqConn.Write(append(req, '\n')); err != nil {
		c.closeLocked()
		if write {
			return nil, errOutcomeUnknown
		}
		return nil, err
	}
	for {
		c.respConn.SetReadDeadline(deadline)
		line, err := readLineBounded(c.respReader, c.maxLine())
		if err != nil {
			c.closeLocked()
			if errors.Is(err, errPluginLineTooLarge) {
				return nil, errPluginLineTooLarge
			}
			if write && !errors.Is(err, io.EOF) {
				// Timeout/reset mid-write: plugin may have applied it.
				return nil, errOutcomeUnknown
			}
			if write {
				return nil, errOutcomeUnknown
			}
			return nil, err
		}
		var resp pluginResponse
		if json.Unmarshal(line, &resp) != nil {
			continue
		}
		if resp.ProgressFor != "" {
			continue
		}
		if resp.ID != id {
			continue
		}
		c.lastActivity = time.Now()
		if resp.Error != "" {
			return nil, errors.New("plugin error")
		}
		return resp.Result, nil
	}
}

func (c *pluginClient) call(ctx context.Context, action string, params any, timeout time.Duration, write bool) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reqConn == nil {
		if err := c.connectLocked(ctx); err != nil {
			return nil, err
		}
	}
	raw, err := c.callLocked(ctx, action, params, timeout, write)
	if err == nil || write || errors.Is(err, errPluginLineTooLarge) {
		// Writes are never retried: outcome may be unknown.
		return raw, err
	}
	// Read failed (timeout/EOF/reset). If the token rotated (plugin
	// restart silently drops mismatched hello), reconnect with the fresh
	// token and retry the read exactly once. Also retry once on a plain
	// dropped connection with unchanged token.
	if c.reqConn != nil {
		return raw, err // plugin-level error, connection healthy
	}
	if err := c.connectLocked(ctx); err != nil {
		return nil, err
	}
	return c.callLocked(ctx, action, params, timeout, write)
}
