"""deskgw HTTP API: Lightroom (B2, DESIGN3) + host RDP (DESIGN-RDP).

Host routes (/v1/host/*) need the client bearer + an owner-armed host lease;
owner routes (/owner/*: live view + STOP) use a separate auth stub and the
bearer does NOT authenticate there. Host is disabled unless configured.

deskgw.py helper --https/tailnet+bearer--> deskgw --bearer+signed grant--> lrcrelay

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
from .host import HostError
from .selfcheck import health_of, read_version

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
                 rate_limiter=None, clock=time.time, host=None, owner=None):
        if not re.fullmatch(r"[0-9a-f]{64}", client_bearer_sha256 or ""):
            raise PolicyError("client bearer sha256 must be 64 lowercase hex")
        self.gw = gateway
        self.bearer_hash = bytes.fromhex(client_bearer_sha256)
        self.relay = relay
        self.rl = rate_limiter or RateLimiter()
        self.clock = clock
        self._relay_lock = threading.Lock()  # one relay op at a time
        self.host = host if host is not None else getattr(gateway, "host", None)
        self.owner = owner
        self._owner_rl = RateLimiter(rate=2.0, burst=2)      # live-view frames
        self._owner_auth_rl = RateLimiter(rate=0.2, burst=5)  # login attempts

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
        if path.startswith("/owner/"):
            return self._owner(method, path, headers, body, peer)
        if not self.rl.allow(peer):
            return self._json(429, {"error": "RATE_LIMITED"})
        if not self._auth(headers):
            return self._json(401, {"error": "UNAUTHORIZED"})
        if len(body) > MAX_BODY:
            return self._json(413, {"error": "BODY_TOO_LARGE"})
        if path.startswith("/v1/host/"):
            return self._host(method, path, body, headers)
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


    # -- host RDP (bearer + lease; lease checked in HostService) ----------
    @staticmethod
    def _host_json(code, obj):
        return code, "application/json", _canon(obj), {"Cache-Control": "no-store"}

    @staticmethod
    def _accepts_jpeg(headers):
        for token in (headers.get("accept") or "").split(","):
            parts = [p.strip() for p in token.split(";")]
            if parts and parts[0].lower() == "image/jpeg" \
                    and "q=0" not in parts[1:]:
                return True
        return False

    def _host(self, method, path, body, headers=None):
        """Leased host responses carry lease + Server-Timing headers
        (U2). The lease snapshot is taken AFTER dispatch (review):
        a batch that revoked the lease (OUTCOME_UNKNOWN, connect
        failures, expiry mid-op) must not answer with the dead
        lease's remaining/mode/id -- the helper records X-Lease-Id
        as the opened lease. Snapshot via leases.get: reading it
        must not reset the idle timer. Timing stages are recorded
        by HostService on this thread; total is measured here, and
        Server-Timing is sent even when dispatch ended the lease."""
        if self.host is not None:
            self.host.begin_timing()
        started = time.monotonic()
        try:
            code, ctype, data, headers = self._host_dispatch(
                method, path, body, self._accepts_jpeg(headers or {}))
        finally:
            timing = self.host.end_timing() if self.host is not None \
                else {"lock": 0.0, "capture": 0.0, "decode": 0.0,
                      "encode": 0.0, "audit": 0.0, "captures": 0}
            total_ms = (time.monotonic() - started) * 1000.0
        headers = dict(headers)
        if self.host is not None:
            headers["X-Deskgw-Api"] = "2"
            headers["Server-Timing"] = (
                f"lock;dur={timing['lock']:.1f}, "
                f"capture;dur={timing['capture']:.1f}, "
                f"decode;dur={timing['decode']:.1f}, "
                f"encode;dur={timing['encode']:.1f}, "
                f"audit;dur={timing['audit']:.1f}, "
                f"total;dur={total_ms:.1f}, "
                f'captures;desc="{timing["captures"]}"')
        lease = self.gw.leases.get("host") \
            if self.host is not None and self.host.enabled else None
        if lease is not None:
            clock = self.host.clock if self.host is not None else self.clock
            headers["X-Lease-Remaining"] = str(max(
                0, int(lease["expires"] - clock())))
            headers["X-Lease-Mode"] = str(lease.get("mode") or "")
            # Lets the helper track a pre-opened session once per lease
            # (U3 review 1) without an extra status request per look.
            # The bearer holder already sees lease_id in host-status.
            headers["X-Lease-Id"] = str(lease.get("lease_id") or "")
        return code, ctype, data, headers

    def _host_dispatch(self, method, path, body, accept_jpeg=False):
        # Batch outcome (U5): bearer only (auth already done), no
        # lease -- readable after the lease ends mid-batch. Codes
        # and counts only, no image.
        m = re.fullmatch(r"/v1/host/batch/([0-9a-f]{32})", path)
        if m and method == "GET":
            outcome = self.host.batch_outcome(m.group(1)) \
                if self.host is not None else None
            if outcome is None:
                return self._host_json(404, {"error": "BATCH_NOT_FOUND",
                                             "reason": "UNKNOWN"})
            return self._host_json(200, outcome)
        if self.host is None or not self.host.enabled:
            # Status still answers (bearer only) so the agent can tell
            # "host disabled" from "gateway down"; everything else refuses.
            if path == "/v1/host/status" and method == "GET":
                return self._host_json(200, {
                    "enabled": False, "state": "CLOSED", "epoch": 0,
                    "killed": self.gw.leases.killed,
                    "version": self.host.version if self.host is not None
                               else read_version(),
                    "health": self.host.health if self.host is not None
                              else health_of([{
                                  "name": "host_config", "ok": False,
                                  "reason": "HOST_DISABLED"}]),
                    "api": 2, "lease": None})
            return self._host_json(403, {"error": "HOST_DISABLED",
                                         "reason": "UNKNOWN"})
        try:
            doc = json.loads(body) if body else {}
            if not isinstance(doc, dict):
                raise ValueError
        except ValueError:
            return self._host_json(400, {"error": "BAD_JSON", "reason": "UNKNOWN"})
        try:
            if path == "/v1/host/status" and method == "GET":
                return self._host_json(200, self.host.status())
            if path == "/v1/host/session" and method == "POST":
                if set(doc) != {"action"} or doc["action"] not in ("open", "close"):
                    return self._host_json(400, {"error": "BAD_REQUEST", "reason": "UNKNOWN"})
                out = self.host.session_open() if doc["action"] == "open" \
                    else self.host.session_close()
                return self._host_json(200, out)
            if path == "/v1/host/screenshot" and method == "POST":
                if set(doc) - {"region", "of"}:
                    return self._host_json(400, {"error": "BAD_REQUEST", "reason": "UNKNOWN"})
                shot = self.host.screenshot(doc.get("region"),
                                            of=doc.get("of"))
                # Region shots are always PNG (lossless crop); a
                # full frame transcodes only on Accept: image/jpeg.
                return self._shot_response(
                    shot, jpeg=accept_jpeg and shot.region is None)
            m = re.fullmatch(r"/v1/host/screenshot/(s_host_[0-9a-f]{32})", path)
            if m and method == "GET":
                shot = self.host.get_shot(m.group(1))
                return self._shot_response(
                    shot, jpeg=accept_jpeg and shot.region is None)
            if path == "/v1/host/ack" and method == "POST":
                if set(doc) != {"shot_id"} or not isinstance(doc["shot_id"], str):
                    return self._host_json(400, {"error": "BAD_REQUEST", "reason": "UNKNOWN"})
                return self._host_json(200, self.host.ack(doc["shot_id"]))
            if path == "/v1/host/batch" and method == "POST":
                result = self.host.batch(doc, detail=accept_jpeg)
                if accept_jpeg and result.get("shot_id"):
                    shot = self.host.shot_for_result(result["shot_id"])
                    if shot is not None:
                        # JPEG transcode failure falls back to the
                        # audited PNG inline (U5/U6 review): input
                        # already ran, so the post-shot must not be
                        # lost to an encode fault the PNG survives.
                        try:
                            data = self.host.jpeg_of_shot(shot)
                            ctype = "image/jpeg"
                        except HostError:
                            data, ctype = shot.data, "image/png"
                        header = json.dumps(
                            result, sort_keys=True,
                            separators=(",", ":"),
                            ensure_ascii=True)
                        if len(header.encode()) <= 4096:
                            return 200, ctype, data, {
                                "Cache-Control": "no-store",
                                "X-Deskgw-Result": header,
                                "X-Shot-Id": shot.shot_id,
                                "X-Shot-Sha256": shot.sha256,
                                "X-Body-Sha256": hashlib.sha256(
                                    data).hexdigest(),
                                "X-Session-Epoch": str(shot.epoch)}
                return self._host_json(200, result)
            return self._host_json(404, {"error": "UNKNOWN_OP", "reason": "UNKNOWN"})
        except HostError as e:
            # HTTP error body is {error, reason} (U2): reason is a fixed
            # code; adapter text/host/username/path never appear here.
            body = {"error": e.code, "reason": e.reason}
            # Detail only where it is gateway-written text (U1):
            # BAD_BATCH/BAD_REGION/STALE_VIEW. Never adapter text,
            # typed text, host names or paths. op_index names the
            # refused op in a BAD_BATCH (null if not op-specific).
            if e.code in ("BAD_BATCH", "BAD_REGION", "STALE_VIEW") \
                    and e.detail:
                body["detail"] = e.detail[:200]
            if e.code == "BAD_BATCH":
                body["op_index"] = e.op_index
            if e.code == "DUPLICATE_BATCH" and e.outcome is not None:
                body["outcome"] = e.outcome
            return self._host_json(e.status, body)
        except PolicyError:
            return self._host_json(403, {"error": "POLICY_DENIED",
                                         "reason": "UNKNOWN"})

    def _shot_response(self, shot, jpeg=False):
        # X-Shot-Sha256 is always the audited PNG hash (the stale
        # check's frame); X-Body-Sha256 covers the bytes sent (U5).
        # A JPEG transcode failure serves the PNG instead of failing
        # a shot that is already captured, audited and cached.
        if jpeg:
            try:
                data = self.host.jpeg_of_shot(shot)
                ctype = "image/jpeg"
            except HostError:
                data, ctype = shot.data, "image/png"
        else:
            data, ctype = shot.data, "image/png"
        return 200, ctype, data, {
            "Cache-Control": "no-store", "X-Shot-Id": shot.shot_id,
            "X-Shot-Sha256": shot.sha256,
            "X-Body-Sha256": hashlib.sha256(data).hexdigest(),
            "X-Session-Epoch": str(shot.epoch)}

    # -- owner live view / STOP (separate auth; bearer never valid here) --
    def _owner(self, method, path, headers, body, peer):
        no_store = {"Cache-Control": "no-store"}
        if self.owner is None or not self.owner.enabled or self.host is None:
            return 404, "application/json", _canon({"error": "OWNER_DISABLED"}), no_store
        if path == "/owner/login" and method == "POST":
            if not self._owner_auth_rl.allow(peer):
                return 429, "application/json", _canon({"error": "RATE_LIMITED"}), no_store
            try:
                doc = json.loads(body) if body else {}
            except ValueError:
                doc = {}
            result = self.owner.login(doc.get("token", "") if isinstance(doc, dict) else "")
            if result is None:
                if self.owner.failures % 10 == 0:
                    self.gw.audit.append("auth_failure",
                                         {"count": self.owner.failures,
                                          "surface": "owner"})
                return 401, "application/json", _canon({"error": "UNAUTHORIZED"}), no_store
            sid, csrf = result
            return 200, "application/json", _canon({"ok": True, "csrf": csrf}), \
                {**no_store, "Set-Cookie": self.owner.cookie_header(sid)}
        cookie = headers.get("cookie", "")
        if path == "/owner/view" and method == "GET":
            # Page itself carries no data; frame/stop require the session.
            return 200, "text/html; charset=utf-8", _OWNER_PAGE.encode(), no_store
        if not self.owner.authenticate(cookie):
            return 401, "application/json", _canon({"error": "UNAUTHORIZED"}), no_store
        if path == "/owner/frame" and method == "GET":
            if not self._owner_rl.allow(peer):
                return 429, "application/json", _canon({"error": "RATE_LIMITED"}), no_store
            try:
                jpeg = self.host.live_frame()
            except HostError as e:
                return e.status, "application/json", _canon({"error": e.code}), no_store
            return 200, "image/jpeg", jpeg, no_store
        if path == "/owner/stop" and method == "POST":
            if not self.owner.check_csrf(cookie, headers.get("x-csrf-token", "")):
                return 403, "application/json", _canon({"error": "CSRF"}), no_store
            stopped = self.host.stop(source="owner_page")
            return 200, "application/json", _canon({"ok": True, "stopped": stopped}), no_store
        if path == "/owner/status" and method == "GET":
            return 200, "application/json", _canon(self.host.status()), no_store
        return 404, "application/json", _canon({"error": "UNKNOWN_OP"}), no_store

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



_OWNER_PAGE = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>deskgw owner</title></head><body>
<h1>deskgw host session</h1>
<div id=login><input id=tok type=password autocomplete=current-password
 placeholder="owner token"><button id=go>Log in</button></div>
<div id=main hidden><img id=frame alt="live view" style="max-width:100%">
<p id=st></p><button id=stop style="font-size:2em">STOP</button></div>
<script>
let csrf="";
document.getElementById("go").onclick=async()=>{
 const r=await fetch("/owner/login",{method:"POST",
  headers:{"Content-Type":"application/json"},
  body:JSON.stringify({token:document.getElementById("tok").value})});
 if(!r.ok){alert("login failed");return}
 csrf=(await r.json()).csrf;
 document.getElementById("login").hidden=true;
 document.getElementById("main").hidden=false; tick(); setInterval(tick,1000);};
async function tick(){
 const r=await fetch("/owner/frame");
 if(r.ok){document.getElementById("frame").src=
  URL.createObjectURL(await r.blob());}
 const s=await fetch("/owner/status");
 if(s.ok)document.getElementById("st").textContent=await s.text();}
document.getElementById("stop").onclick=async()=>{
 await fetch("/owner/stop",{method:"POST",headers:{"X-CSRF-Token":csrf}});
 tick();};
</script></body></html>"""


def make_server(api, host, port):
    validate_bind(host)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise PolicyError("bad port")

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _do(self, method):
            # Keep-alive framing (U5/U6 review): any request body we
            # do not fully drain would be parsed as the next request
            # line on a reused connection. Oversize, chunked,
            # duplicate/invalid Content-Length and short reads are
            # answered, then the connection is closed -- never
            # drained unboundedly and never left desynced.
            close = False
            lengths = self.headers.get_all("Content-Length") or []
            length = 0
            framing_error = False
            if self.headers.get("Transfer-Encoding") is not None:
                framing_error = True
            elif len(set(lengths)) > 1:
                framing_error = True
            elif lengths:
                try:
                    length = int(lengths[0])
                except ValueError:
                    framing_error = True
                if length < 0:
                    framing_error = True
            if framing_error:
                close = True
                code, ctype, data, extra = (
                    400, "application/json",
                    b'{"error":"BAD_FRAMING"}', {})
            else:
                body = self.rfile.read(min(length, MAX_BODY + 1)) \
                    if length else b""
                if len(body) < min(length, MAX_BODY + 1) \
                        or length > MAX_BODY + 1:
                    close = True  # unread remainder / short read
                try:
                    code, ctype, data, extra = api.handle(
                        method, self.path.split("?")[0],
                        dict(self.headers), body,
                        peer=self.client_address[0])
                except Exception:
                    # A handler fault must still frame a response;
                    # connection state is unknown afterwards.
                    close = True
                    code, ctype, data, extra = (
                        500, "application/json",
                        b'{"error":"INTERNAL"}', {})
            if close:
                self.close_connection = True
            try:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                if close:
                    self.send_header("Connection", "close")
                for k, v in extra.items():
                    self.send_header(k, v)
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

        def do_GET(self):
            self._do("GET")

        def do_POST(self):
            self._do("POST")

        # Every other method goes through the same drain/close
        # framing instead of BaseHTTPRequestHandler's 501, which
        # would leave an unread body to desync keep-alive.
        def do_PUT(self):
            self._do("PUT")

        def do_DELETE(self):
            self._do("DELETE")

        def do_PATCH(self):
            self._do("PATCH")

        def do_HEAD(self):
            self._do("HEAD")

        def do_OPTIONS(self):
            self._do("OPTIONS")

    return ThreadingHTTPServer((host, port), H)
