"""deskgw HTTP API, Lightroom only (B2, DESIGN3).

client.py --https/tailnet+bearer--> deskgw --bearer+signed grant--> lrcrelay

Grant seam (frozen): gateway constructs the exact relay request body
(canonical JSON), hashes those bytes into the grant, and sends the same
bytes. Client body is never forwarded or hashed.
Writes: leased lr-write grant if lease active (valid test+real), else
auto lr-write-test grant (relay refuses it on real catalog -> LEASE_REQUIRED).
No HTTP arm: leases only via deskgwctl local socket.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import math
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import PolicyError

READ_OPS = {"status", "search", "preview", "develop-plan"}
WRITE_OPS = {"develop-apply", "restore", "export", "start-test"}
# client op name -> relay op name
OP_MAP = {"apply": "develop-apply"}
MAX_BODY = 1 << 20
# Relay responses: preview jpeg_b64 (<=16MiB jpeg -> ~21.3MiB b64) needs
# a larger read cap than client request bodies; exceeding it is an error,
# never silent truncation (which corrupted large previews as bad JSON).
MAX_RELAY_BODY = 24 << 20
MAX_PREVIEW = 16 << 20
ID_RE = re.compile(r"^[0-9]{1,19}$")
PLAN_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def validate_bind(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise PolicyError("bind host must be an IP literal") from None
    if ip.is_loopback or ip in ipaddress.ip_network("100.64.0.0/10") \
            or ip in ipaddress.ip_network("fd7a:115c:a1e0::/48"):
        return host
    raise PolicyError("bind host must be loopback or tailnet IP")


class RateLimiter:
    """Token bucket, per key. Default 5/s burst 5 (DESIGN2, kept in v3)."""

    def __init__(self, rate=5.0, burst=5, clock=time.monotonic):
        self.rate, self.burst, self.clock = rate, burst, clock
        self._buckets = {}
        self._lock = threading.Lock()

    def allow(self, key):
        now = self.clock()
        with self._lock:
            tokens, last = self._buckets.get(key, (float(self.burst), now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens < 1:
                self._buckets[key] = (tokens, now)
                return False
            self._buckets[key] = (tokens - 1, now)
            return True


def validate_relay_url(base):
    """Tailnet pin for relay URL (bearer+grant destination): http(s) only,
    host *.ts.net, tailnet IP, or loopback (dev/tests); no userinfo/query/
    fragment/path. Bare MagicDNS names (juju-pc) refused: use FQDN/IP so a
    poisoned config cannot redirect bearer to LAN/public host."""
    u = urllib.parse.urlsplit(base or "")
    host = (u.hostname or "").lower()
    if u.scheme not in ("http", "https") or not host or u.username \
            or u.password or u.query or u.fragment or u.path not in ("", "/"):
        raise PolicyError("bad relay url")
    try:
        _ = u.port
    except ValueError:
        raise PolicyError("bad relay url port") from None
    if host.endswith(".ts.net") or host == "localhost":
        return base.rstrip("/")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise PolicyError("relay host is not a tailnet name/IP") from None
    if ip.is_loopback or ip in ipaddress.ip_network("100.64.0.0/10") \
            or ip in ipaddress.ip_network("fd7a:115c:a1e0::/48"):
        return base.rstrip("/")
    raise PolicyError("relay host is not a tailnet name/IP")


class RelayClient:
    """Default relay transport. Tests inject a callable with same signature:
    (op, body_bytes, grant_or_None) -> (status:int, json:dict)"""

    def __init__(self, base_url, bearer, timeout=320):
        self.base = validate_relay_url(base_url)
        self.bearer = bearer
        self.timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect())

    def __call__(self, op, body, grant):
        headers = {"Content-Type": "application/json",
                   "Authorization": f"Bearer {self.bearer}"}
        if grant:
            headers["X-Grant"] = grant
        req = urllib.request.Request(f"{self.base}/v1/lr/{op}", data=body,
                                     method="POST", headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                raw = r.read(MAX_RELAY_BODY + 1)
                if len(raw) > MAX_RELAY_BODY:
                    return 502, {"error": "RELAY_RESPONSE_TOO_LARGE"}
                return r.status, json.loads(raw or b"{}")
        except urllib.error.HTTPError as e:
            try:
                raw = e.read(MAX_RELAY_BODY + 1)
                if len(raw) > MAX_RELAY_BODY:
                    return e.code, {"error": "RELAY_RESPONSE_TOO_LARGE"}
                return e.code, json.loads(raw or b"{}")
            except Exception:
                return e.code, {"error": "RELAY_ERROR"}
        except Exception:
            return 502, {"error": "RELAY_UNAVAILABLE"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _photo_id(v):
    if isinstance(v, int) and not isinstance(v, bool):
        v = str(v)
    if not isinstance(v, str) or not ID_RE.match(v):
        raise PolicyError("numeric photo id only")
    return v


def build_relay_body(op, doc):
    """Validate client doc, construct exact relay body dict. Unknown fields
    refused. This construction is the grant seam."""
    if not isinstance(doc, dict):
        raise PolicyError("body must be a JSON object")
    keys = set(doc)
    if op == "status" or op == "start-test":
        if keys:
            raise PolicyError("no fields allowed")
        return {}
    if op == "search":
        if keys - {"query"}:
            raise PolicyError("unknown field")
        q = doc.get("query", "")
        if not isinstance(q, str) or len(q) > 500:
            raise PolicyError("bad query")
        return {"query": q}
    if op == "preview":
        if keys - {"id", "photo_id", "size"}:
            raise PolicyError("unknown field")
        body = {"photo_id": _photo_id(doc.get("photo_id", doc.get("id")))}
        size = doc.get("size", 1024)
        if not isinstance(size, int) or isinstance(size, bool) or not 64 <= size <= 2048:
            raise PolicyError("bad size")
        body["size"] = size
        return body
    if op == "develop-plan":
        if keys - {"id", "photo_id", "settings"}:
            raise PolicyError("unknown field")
        settings = doc.get("settings")
        if not isinstance(settings, dict) or not settings or len(settings) > 64:
            raise PolicyError("bad settings")
        for k, v in settings.items():
            if not isinstance(k, str) or not isinstance(v, (int, float)) \
                    or isinstance(v, bool) or not math.isfinite(v):
                raise PolicyError("bad settings")
        return {"photo_id": _photo_id(doc.get("photo_id", doc.get("id"))),
                "settings": settings}
    if op == "develop-apply":
        if keys != {"plan_id"} or not isinstance(doc["plan_id"], str) \
                or not PLAN_RE.match(doc["plan_id"]):
            raise PolicyError("bad plan_id")
        return {"plan_id": doc["plan_id"]}
    if op == "restore":
        if keys != {"receipt_id"} or not isinstance(doc["receipt_id"], str) \
                or not PLAN_RE.match(doc["receipt_id"]):
            raise PolicyError("bad receipt_id")
        return {"receipt_id": doc["receipt_id"]}
    if op == "export":
        if keys - {"ids", "photo_ids"}:
            raise PolicyError("unknown field")
        ids = doc.get("photo_ids", doc.get("ids"))
        if not isinstance(ids, list) or not 1 <= len(ids) <= 20:
            raise PolicyError("bad ids")
        return {"photo_ids": [_photo_id(i) for i in ids]}
    raise PolicyError(f"op {op!r} not implemented")


_PATH_KEY = re.compile(r"(^|_)(path|file|folder|dir|directory)$", re.I)
_PATH_VAL = re.compile(r"^([A-Za-z]:[\\/]|\\\\|/)")


def scrub(obj):
    if isinstance(obj, dict):
        return {k: scrub(v) for k, v in obj.items() if not _PATH_KEY.search(k)}
    if isinstance(obj, list):
        return [scrub(v) for v in obj]
    if isinstance(obj, str) and _PATH_VAL.match(obj):
        return "[path]"
    return obj


class LrApi:
    """Transport-independent handler: handle(method,path,headers,body,peer)
    -> (status, content_type, bytes, extra_headers)"""

    def __init__(self, gateway, client_bearer_sha256, relay,
                 rate_limiter=None, clock=time.time):
        if not re.fullmatch(r"[0-9a-f]{64}", client_bearer_sha256 or ""):
            raise PolicyError("client bearer sha256 must be 64 lowercase hex")
        self.gw = gateway
        self.bearer_hash = bytes.fromhex(client_bearer_sha256)
        self.relay = relay
        self.rl = rate_limiter or RateLimiter()
        self.clock = clock
        self._relay_lock = threading.Lock()  # one relay op at a time

    def _auth(self, headers):
        auth = headers.get("authorization", "")
        if not auth.startswith("Bearer ") or len(auth) > 512:
            return False
        digest = hashlib.sha256(auth[7:].encode()).digest()
        return hmac.compare_digest(digest, self.bearer_hash)

    @staticmethod
    def _json(code, obj):
        return code, "application/json", _canon(obj), {}

    def handle(self, method, path, headers, body=b"", peer="unknown"):
        headers = {k.lower(): v for k, v in headers.items()}
        if not self.rl.allow(peer):
            return self._json(429, {"error": "RATE_LIMITED"})
        if not self._auth(headers):
            return self._json(401, {"error": "UNAUTHORIZED"})
        if len(body) > MAX_BODY:
            return self._json(413, {"error": "BODY_TOO_LARGE"})
        # session status only; arming is ctl-only, never HTTP
        if path == "/v1/session/status" and method == "GET":
            return self._json(200, {"leases": self.gw.leases.status()})
        if path == "/v1/session/request":
            return self._json(403, {"error": "ARM_VIA_DESKGWCTL"})
        m = re.fullmatch(r"/v1/lr/([a-z-]+)(?:/([0-9]{1,19}))?", path)
        if not m:
            return self._json(404, {"error": "UNKNOWN_OP"})
        op = OP_MAP.get(m.group(1), m.group(1))
        if op not in READ_OPS and op not in WRITE_OPS:
            return self._json(404, {"error": "UNKNOWN_OP"})
        if self.gw.leases.killed:
            return self._json(403, {"error": "KILLED"})
        try:
            doc = json.loads(body) if body else {}
        except ValueError:
            return self._json(400, {"error": "BAD_JSON"})
        if op == "preview" and method == "GET":
            doc = {"id": m.group(2)}
        elif method != "POST" and not (op == "status" and method == "GET"):
            return self._json(405, {"error": "METHOD"})
        try:
            relay_body = _canon(build_relay_body(op, doc))
        except PolicyError as e:
            return self._json(400, {"error": "BAD_REQUEST", "detail": str(e)})
        grant = None
        if op in WRITE_OPS:
            if self.gw.grants is None:
                return self._json(503, {"error": "SIGNER_NOT_CONFIGURED"})
            try:
                if op == "start-test":
                    grant = self.gw.grants.issue(op, relay_body, scope="lr-write-test")
                elif self.gw.leases.active("lr-write"):
                    grant = self.gw.grants.issue(op, relay_body, scope="lr-write")
                else:
                    grant = self.gw.grants.issue(op, relay_body, scope="lr-write-test")
            except PolicyError as e:
                return self._json(403, {"error": "POLICY_DENIED", "detail": str(e)})
        with self._relay_lock:
            status, result = self.relay(op, relay_body, grant)
        if not isinstance(result, dict):
            result = {"error": "RELAY_ERROR"}
        # test grant refused on real catalog and no lease: clear signal
        if status == 403 and result.get("error") == "GRANT_SCOPE_CATALOG":
            result = {"error": "LEASE_REQUIRED"}
        self.gw.audit.append("lr_op", {
            "op": op, "status": status,
            "body_sha256": hashlib.sha256(relay_body).hexdigest(),
            "grant": bool(grant)})
        if op == "preview" and status == 200:
            return self._preview(result, doc)
        return self._json(status, scrub(result))

    def _preview(self, result, doc):
        for field in ("jpeg_b64", "image_b64", "preview_b64", "data_b64"):
            v = result.get(field)
            if isinstance(v, str):
                try:
                    data = base64.b64decode(v, validate=True)
                except Exception:
                    break
                if data.startswith(b"\xff\xd8") and len(data) <= MAX_PREVIEW:
                    pid = _photo_id(doc.get("photo_id", doc.get("id")))
                    return 200, "image/jpeg", data, {"X-Shot-Id": f"s_lr{pid}"}
                break
        return self._json(502, {"error": "PREVIEW_NO_IMAGE"})


def make_server(api, host, port):
    validate_bind(host)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise PolicyError("bad port")

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _do(self, method):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(length, MAX_BODY + 1)) if length else b""
            code, ctype, data, extra = api.handle(
                method, self.path.split("?")[0], dict(self.headers), body,
                peer=self.client_address[0])
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in extra.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._do("GET")

        def do_POST(self):
            self._do("POST")

    return ThreadingHTTPServer((host, port), H)
