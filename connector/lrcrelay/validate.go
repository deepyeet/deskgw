package main

import (
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Deployment-blocking validation (DESIGN2 Phase 4): relay listen must be
// loopback or tailnet only, plugin sockets loopback only, export dir a
// local absolute Windows path. Hostnames, wildcards, LAN/public IPs fail.

var (
	tailnetV4 = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}
	// Tailscale IPv6 ULA fd7a:115c:a1e0::/48
	tailnetV6 = &net.IPNet{IP: net.ParseIP("fd7a:115c:a1e0::"), Mask: net.CIDRMask(48, 128)}
)

func parseIPPort(addr string) (net.IP, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return nil, 0, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, 0, errors.New("host must be an IP literal, not a hostname/wildcard")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, 0, errors.New("bad port")
	}
	return ip, port, nil
}

func isTailnetIP(ip net.IP) bool {
	return tailnetV4.Contains(ip) || tailnetV6.Contains(ip)
}

// validateListenAddr: loopback (dev/test) or tailnet IP only.
func validateListenAddr(addr string) error {
	ip, _, err := parseIPPort(addr)
	if err != nil {
		return err
	}
	if ip.IsLoopback() || isTailnetIP(ip) {
		return nil
	}
	return errors.New("listen address must be loopback or tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48)")
}

// validatePluginAddr: Lightroom plugin is localhost-only; never LAN/tailnet.
func validatePluginAddr(addr string) error {
	ip, _, err := parseIPPort(addr)
	if err != nil {
		return err
	}
	if !ip.IsLoopback() {
		return errors.New("plugin address must be loopback")
	}
	return nil
}

var winAbsPath = regexp.MustCompile(`^[A-Za-z]:\\[^\\/:*?"<>|]+(\\[^\\/:*?"<>|]+)*\\?$`)

// validateExportDir: local absolute Windows dir, no UNC/relative/traversal.
func validateExportDir(dir string) error {
	dir = strings.TrimSpace(dir)
	if strings.HasPrefix(dir, `\\`) || strings.HasPrefix(dir, "//") {
		return errors.New("export dir must not be UNC/network")
	}
	if !winAbsPath.MatchString(dir) {
		return errors.New("export dir must be an absolute local Windows path like C:\\LrTest\\export")
	}
	for _, part := range strings.Split(dir, `\`) {
		if part == ".." || part == "." {
			return errors.New("export dir must not contain . or .. components")
		}
	}
	// Require at least drive + one directory (not a drive root).
	trimmed := strings.TrimSuffix(dir, `\`)
	if len(strings.Split(trimmed, `\`)) < 2 {
		return errors.New("export dir must not be a drive root")
	}
	return nil
}

// --- search/preview path scrub ---
// Plugin results may embed absolute file paths. Relay must not leak host
// filesystem layout to callers: drop path-like keys, redact path-like
// string values (keep plain filenames / base64 / ids).

var pathKeySuffixes = []string{"_path", "_file", "_folder", "_dir", "_directory"}
var pathKeys = map[string]bool{
	"path": true, "filepath": true, "file": true, "folder": true,
	"dir": true, "directory": true, "catalog": true, "filename": false,
}
var winPathValue = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
var unixPathValue = regexp.MustCompile(`^/(home|Users|var|etc|tmp|mnt|opt|srv)/`)

func isPathKey(k string) bool {
	lk := strings.ToLower(k)
	if pathKeys[lk] {
		return true
	}
	for _, s := range pathKeySuffixes {
		if strings.HasSuffix(lk, s) {
			return true
		}
	}
	return false
}

func scrubPaths(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if isPathKey(k) {
				continue
			}
			out[k] = scrubPaths(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = scrubPaths(val)
		}
		return out
	case string:
		if winPathValue.MatchString(t) || strings.HasPrefix(t, `\\`) || unixPathValue.MatchString(t) {
			return "[path]"
		}
		return t
	default:
		return v
	}
}
