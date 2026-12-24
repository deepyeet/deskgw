"""deskgw host RDP service (DESIGN-RDP.md): lease-gated session, RAM
screenshot cache, strict input batch with stale check, owner live view/STOP.

Disabled by default: nothing here runs unless config host_rdp.enabled=true
and validation passes (fail closed: lr API stays up, host routes refuse).
The gateway never reads the Windows password value; config carries only the
overlay file *path*, which the adapter passes to ironrdp-agent and checks
(0600, regular, euid-owned, no symlink) at connect. No host install here.

Adapter seam: adapter_factory(mode) -> object with connect/disconnect/
status/screenshot/move/click/drag/scroll/type_text/key and optional
cancel_current(). Default factory builds desklib.RdpAdapter from validated
config (profile=host, NLA on, input_level none for view / full for control,
binary sha256 pin mandatory, runtime dir = HOME/XDG_RUNTIME_DIR).
"""
import hashlib
import ipaddress
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .core import PolicyError

MAX_SHOTS = 4
MAX_CACHE_BYTES = 32 << 20
BATCH_DEADLINE_S = 60
CONNECT_TIMEOUT_S = 30
MAX_CONNECT_FAILURES = 3
STALE_PATCH = 64
STALE_FRACTION = 0.05
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class HostError(Exception):
    """HTTP-mappable host failure: (status, error_code)."""

    def __init__(self, status, code, detail=""):
        super().__init__(detail or code)
        self.status, self.code, self.detail = status, code, detail


def _tailnet_host(host):
    """Same pinning rule as validate_relay_url: *.ts.net FQDN or tailnet IP.
    Bare MagicDNS, LAN and public addresses refused. Loopback refused for
    host RDP (that would be the Pi itself)."""
    host = (host or "").strip().lower()
    if host.endswith(".ts.net") and len(host) > len(".ts.net"):
        return host
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise PolicyError("host_rdp.host must be a tailnet FQDN (*.ts.net) "
                          "or tailnet IP") from None
    if ip in ipaddress.ip_network("100.64.0.0/10") \
            or ip in ipaddress.ip_network("fd7a:115c:a1e0::/48"):
        return host
    raise PolicyError("host_rdp.host must be a tailnet FQDN (*.ts.net) "
                      "or tailnet IP")


@dataclass(frozen=True)
class HostConfig:
    enabled: bool = False
    host: str = ""
    port: int = 3389
    username: str = ""
    domain: str = ""
    cert_sha256: str = ""
    binary: str = "/opt/deskgw/ironrdp-agent"
    binary_sha256: str = ""
    password_file: str = "/var/lib/deskgw/host-rdp-password"  # overlay PATH only
    width: int = 1600
    height: int = 1000
    lease_max_minutes: int = 60
    shot_ttl_seconds: int = 600
    runtime_dir: str = "/run/deskgw"
    credential_version: int = 0

    @classmethod
    def from_dict(cls, doc):
        """Absent/None/enabled:false -> disabled config (current behaviour).
        Enabled -> every field validated, fail closed with PolicyError."""
        if not doc:
            return cls(enabled=False)
        if not isinstance(doc, dict):
            raise PolicyError("host_rdp must be an object")
        known = {f.name for f in cls.__dataclass_fields__.values()}
        if set(doc) - known:
            raise PolicyError(f"host_rdp unknown fields: {sorted(set(doc) - known)}")
        cfg = cls(**{k: doc[k] for k in doc})
        if not cfg.enabled:
            return cls(enabled=False,
                       password_file=cfg.password_file,
                       lease_max_minutes=cfg.lease_max_minutes
                       if isinstance(cfg.lease_max_minutes, int)
                       and 1 <= cfg.lease_max_minutes <= 60 else 60)
        cfg.validate()
        return cfg

    def validate(self):
        _tailnet_host(self.host)
        if not isinstance(self.port, int) or isinstance(self.port, bool) \
                or not 1 <= self.port <= 65535:
            raise PolicyError("host_rdp.port bad")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@\\-]{0,63}",
                            self.username or ""):
            raise PolicyError("host_rdp.username bad")
        if self.domain and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}",
                                            self.domain):
            raise PolicyError("host_rdp.domain bad")
        if not _HEX64.match(self.cert_sha256 or ""):
            raise PolicyError("host_rdp.cert_sha256 must be 64 lowercase hex (pinned)")
        if not Path(self.binary).is_absolute():
            raise PolicyError("host_rdp.binary must be absolute")
        if not _HEX64.match(self.binary_sha256 or ""):
            raise PolicyError("host_rdp.binary_sha256 pin is mandatory for host")
        pw = Path(self.password_file)
        if not pw.is_absolute() or ":" in str(pw):
            raise PolicyError("host_rdp.password_file must be an absolute overlay path")
        if not (320 <= self.width <= 7680 and 240 <= self.height <= 4320):
            raise PolicyError("host_rdp width/height out of adapter bounds")
        if not isinstance(self.lease_max_minutes, int) \
                or not 1 <= self.lease_max_minutes <= 60:
            raise PolicyError("host_rdp.lease_max_minutes must be 1..60")
        if not isinstance(self.shot_ttl_seconds, int) \
                or not 10 <= self.shot_ttl_seconds <= 3600:
            raise PolicyError("host_rdp.shot_ttl_seconds must be 10..3600")
        if not Path(self.runtime_dir).is_absolute():
            raise PolicyError("host_rdp.runtime_dir must be absolute")
        return self

    def target_config(self, mode):
        from desklib import TargetConfig
        return TargetConfig(
            target_id="host", host=_tailnet_host(self.host), port=self.port,
            username=self.username, domain=self.domain,
            cert_fingerprint=self.cert_sha256,
            password_file=Path(self.password_file),
            width=self.width, height=self.height,
            profile="host", nla=True,
            allow_type=(mode == "control"),
            input_level="full" if mode == "control" else "none")

    def adapter_factory(self, allow_fake_env=False):
        def make(mode):
            from desklib import RdpAdapter
            return RdpAdapter(Path(self.binary), self.target_config(mode),
                              timeout_s=CONNECT_TIMEOUT_S,
                              binary_sha256=self.binary_sha256,
                              allow_fake_env=allow_fake_env,
                              runtime_dir=self.runtime_dir)
        return make


@dataclass
class Shot:
    shot_id: str
    data: bytes
    sha256: str
    epoch: int
    region: tuple = None      # (x,y,w,h) in full-frame coords, None=full
    width: int = 0
    height: int = 0
    expires: float = 0.0


class ScreenshotCache:
    """RAM only: last 4 frames, 32MiB cap, TTL, cleared on lease end.
    shot_id is random, never a content hash (DESIGN-RDP s6)."""

    def __init__(self, ttl=600, clock=time.time, max_shots=MAX_SHOTS,
                 max_bytes=MAX_CACHE_BYTES):
        self.ttl, self.clock = ttl, clock
        self.max_shots, self.max_bytes = max_shots, max_bytes
        self._shots = {}  # shot_id -> Shot, insertion ordered
        self._lock = threading.Lock()

    def _prune_locked(self):
        now = self.clock()
        for sid in [s for s, v in self._shots.items() if now >= v.expires]:
            del self._shots[sid]
        while len(self._shots) > self.max_shots or \
                sum(len(v.data) for v in self._shots.values()) > self.max_bytes:
            if not self._shots:
                break
            self._shots.pop(next(iter(self._shots)))

    def put(self, data, epoch, region, width, height):
        shot = Shot(shot_id="s_host_" + secrets.token_hex(16), data=data,
                    sha256=hashlib.sha256(data).hexdigest(), epoch=epoch,
                    region=tuple(region) if region else None,
                    width=width, height=height,
                    expires=self.clock() + self.ttl)
        with self._lock:
            self._shots[shot.shot_id] = shot
            self._prune_locked()
            if shot.shot_id not in self._shots:
                raise HostError(413, "SHOT_TOO_LARGE")
        return shot

    def get(self, shot_id):
        with self._lock:
            self._prune_locked()
            return self._shots.get(shot_id)

    def delete(self, shot_id):
        with self._lock:
            return self._shots.pop(shot_id, None) is not None

    def clear(self):
        with self._lock:
            self._shots.clear()

    def __len__(self):
        with self._lock:
            self._prune_locked()
            return len(self._shots)


class OwnerAuth:
    """Owner-page auth STUB (DESIGN-RDP s8): passkey is the recommended
    final mechanism; this token stub is disabled unless a token hash is
    configured, stores only the hash, and must not be enabled for real use
    without the separate review (token + nftables) or passkey work.
    Sessions: server-side, HttpOnly/Secure/SameSite=Strict cookie, 15-min
    idle expiry, CSRF token required for STOP. The agent bearer never
    authenticates here and owner sessions never authenticate the agent API.
    """

    IDLE_SECONDS = 900

    def __init__(self, token_sha256=None, clock=time.time):
        if token_sha256 is not None and not _HEX64.match(token_sha256):
            raise PolicyError("owner token sha256 must be 64 lowercase hex")
        self._hash = bytes.fromhex(token_sha256) if token_sha256 else None
        self.clock = clock
        self._sessions = {}  # sid -> {csrf, last_used}
        self._lock = threading.Lock()
        self.failures = 0

    @property
    def enabled(self):
        return self._hash is not None

    def login(self, token):
        import hmac
        if not self.enabled or not isinstance(token, str) or len(token) > 512:
            self.failures += 1
            return None
        if not hmac.compare_digest(hashlib.sha256(token.encode()).digest(),
                                   self._hash):
            self.failures += 1
            return None
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[sid] = {"csrf": csrf, "last_used": self.clock()}
        return sid, csrf

    def _session(self, cookie_header):
        if not self.enabled or not cookie_header:
            return None, None
        sid = None
        for part in cookie_header.split(";"):
            part = part.strip()
            if part.startswith("deskgw_owner="):
                sid = part[len("deskgw_owner="):]
        if not sid:
            return None, None
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None, None
            if self.clock() - s["last_used"] > self.IDLE_SECONDS:
                del self._sessions[sid]
                return None, None
            s["last_used"] = self.clock()
            return sid, dict(s)

    def authenticate(self, cookie_header):
        return self._session(cookie_header)[1] is not None

    def check_csrf(self, cookie_header, csrf):
        import hmac
        _, s = self._session(cookie_header)
        return bool(s and csrf and hmac.compare_digest(csrf, s["csrf"]))

    def logout(self, cookie_header):
        sid, _ = self._session(cookie_header)
        if sid:
            with self._lock:
                self._sessions.pop(sid, None)

    @staticmethod
    def cookie_header(sid):
        return (f"deskgw_owner={sid}; HttpOnly; Secure; SameSite=Strict; "
                f"Path=/owner; Max-Age={OwnerAuth.IDLE_SECONDS}")


class HostService:
    """One host session, one op at a time (BUSY), STOP never queues."""

    def __init__(self, gateway, config, adapter_factory=None, clock=time.time,
                 sleep=time.sleep):
        self.gw = gateway
        self.cfg = config
        self.clock, self.sleep = clock, sleep
        self._factory = adapter_factory or config.adapter_factory()
        self.cache = ScreenshotCache(ttl=config.shot_ttl_seconds, clock=clock)
        self._op_lock = threading.Lock()
        self._cancel = threading.Event()
        self._adapter = None
        self._connect_failures = 0
        self._view = None  # {lease_id, epoch, frames, started}
        gateway.host = self
        gateway.leases.on_lease_end(self._on_lease_end)

    # -- lifecycle ------------------------------------------------------
    @property
    def enabled(self):
        return bool(self.cfg.enabled)

    def _require_enabled(self):
        if not self.enabled:
            raise HostError(403, "HOST_DISABLED")

    def _on_lease_end(self, scope, why, lease):
        if scope == "host":
            self._teardown(f"lease_{why}", revoke=False)

    def _teardown(self, why, revoke=True, source=None):
        """Cancel input, disconnect, clear cache. Idempotent; safe from any
        state including CONNECTING/LOST. Does not take the op lock (STOP
        must halt input within 2s, not queue behind a batch)."""
        self._cancel.set()
        adapter, self._adapter = self._adapter, None
        if adapter is not None:
            cancel = getattr(adapter, "cancel_current", None)
            if cancel is not None:
                try:
                    if cancel():
                        self.gw.audit.append("daemon_kill", {
                            "target": "host",
                            "epoch": self.gw.sessions.get("host")["epoch"]})
                except Exception:
                    pass
            try:
                adapter.disconnect()
            except Exception:
                pass
        self.cache.clear()
        self._end_view()
        if self.gw.sessions.get("host")["state"] in ("READY", "CONNECTING"):
            self.gw.sessions.close("host", why)  # LOST stays LOST until reopen
        if revoke:
            self.gw.leases.revoke_host(why)

    def stop(self, source="ctl", revoke=True):
        lease = self.gw.leases.get("host")
        was_active = lease is not None or self._adapter is not None or \
            self.gw.sessions.get("host")["state"] != "CLOSED"
        self._teardown(f"stop:{source}", revoke=revoke)
        self.gw.audit.append("stop", {"scope": "host", "source": source,
                                      "lease_id": lease.get("lease_id")
                                      if lease else None})
        return was_active

    def _lost(self, why):
        adapter, self._adapter = self._adapter, None
        self._cancel.set()
        if adapter is not None:
            try:
                adapter.disconnect()
            except Exception:
                pass
        self.cache.clear()
        self._end_view()
        self.gw.sessions.lost("host", why)  # revokes lease via callback-safe path

    # -- status / session -------------------------------------------------
    def status(self):
        lease = self.gw.leases.get("host")
        sess = self.gw.sessions.get("host")
        out = {"enabled": self.enabled, "state": sess["state"],
               "epoch": sess["epoch"], "killed": self.gw.leases.killed,
               "lease": None}
        if lease is not None:
            out["lease"] = {"mode": lease.get("mode"),
                            "lease_id": lease.get("lease_id"),
                            "seconds_remaining": max(
                                0, int(lease["expires"] - self.clock()))}
        return out

    def session_open(self):
        self._require_enabled()
        if self.gw.leases.killed:
            raise HostError(403, "KILLED")
        lease = self._require_lease("view")
        sess = self.gw.sessions.get("host")
        if sess["state"] == "READY" and self._adapter is not None:
            return {"state": "READY", "epoch": sess["epoch"],
                    "lease_id": lease["lease_id"], "mode": lease["mode"]}
        if not self._op_lock.acquire(blocking=False):
            raise HostError(409, "BUSY")
        try:
            return self._open_locked(lease)
        finally:
            self._op_lock.release()

    def _open_locked(self, lease):
        if lease["mode"] == "control":
            self._require_imaging()
        self._cancel.clear()
        opened = self.gw.sessions.open("host", mode=lease["mode"],
                                       lease_id=lease["lease_id"])
        adapter = self._factory(lease["mode"])
        try:
            adapter.connect()
            probe = adapter.status()
            if not isinstance(probe, str) or probe.lower() not in (
                    "ready", "connected", "ok"):
                raise HostError(502, "CONNECT_FAILED", f"status probe: {probe!r}")
        except Exception as e:
            try:
                adapter.disconnect()
            except Exception:
                pass
            self.gw.sessions.close("host", "connect_failed")
            self._connect_failures += 1
            if self._connect_failures >= MAX_CONNECT_FAILURES:
                self._connect_failures = 0
                self.gw.leases.revoke_host("connect_failures")
            if isinstance(e, HostError):
                raise
            raise HostError(502, "CONNECT_FAILED", type(e).__name__) from None
        self._connect_failures = 0
        self._adapter = adapter
        ready = self.gw.sessions.ready("host")
        return {"state": "READY", "epoch": ready["epoch"],
                "lease_id": lease["lease_id"], "mode": lease["mode"]}

    def session_close(self):
        self._require_enabled()
        self._require_lease("view")
        adapter, self._adapter = self._adapter, None
        if adapter is not None:
            try:
                adapter.disconnect()
            except Exception:
                pass
        self.cache.clear()
        self._end_view()
        sess = self.gw.sessions.close("host", "client_close")
        return {"state": "CLOSED", "epoch": sess["epoch"]}

    # -- helpers ------------------------------------------------------------
    def _require_lease(self, mode):
        try:
            return self.gw.leases.require("host", mode=mode)
        except PolicyError as e:
            raise HostError(403, "LEASE_REQUIRED", str(e)) from None

    def _require_ready(self):
        sess = self.gw.sessions.get("host")
        if sess["state"] != "READY" or self._adapter is None:
            raise HostError(409, "SESSION_NOT_READY")
        return sess

    def _require_imaging(self):
        from desklib.imaging import pillow_available
        if not pillow_available():
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            "Pillow required for control/region/live view")

    def _capture(self):
        """Fresh full frame; adapter error -> LOST (lease revoked)."""
        try:
            data = self._adapter.screenshot()
        except Exception as e:
            self._lost("screenshot_failed")
            raise HostError(502, "SESSION_LOST", type(e).__name__) from None
        from desklib.imaging import png_size
        try:
            w, h = png_size(data)
        except Exception:
            self._lost("bad_frame")
            raise HostError(502, "SESSION_LOST", "frame is not PNG") from None
        if (w, h) != (self.cfg.width, self.cfg.height):
            self._lost("frame_size_mismatch")
            raise HostError(502, "SESSION_LOST",
                            f"frame {w}x{h} != configured "
                            f"{self.cfg.width}x{self.cfg.height}")
        return data

    # -- screenshots ----------------------------------------------------------
    def screenshot(self, region=None):
        self._require_enabled()
        lease = self._require_lease("view")
        sess = self._require_ready()
        if not self._op_lock.acquire(blocking=False):
            raise HostError(409, "BUSY")
        try:
            return self._screenshot_locked(lease, sess, region)
        finally:
            self._op_lock.release()

    def _screenshot_locked(self, lease, sess, region):
        from desklib.imaging import ImagingUnavailable, crop_png, validate_region
        if region is not None:
            try:
                region = validate_region(region, self.cfg.width, self.cfg.height)
            except Exception as e:
                if type(e).__name__ != "PolicyError":
                    raise
                raise HostError(400, "BAD_REGION", str(e)) from None
        data = self._capture()
        w, h = self.cfg.width, self.cfg.height
        if region is not None:
            try:
                data = crop_png(data, region)
            except ImagingUnavailable:
                raise HostError(501, "REGION_UNAVAILABLE") from None
            w, h = region[2], region[3]
        shot = self.cache.put(data, sess["epoch"], region, w, h)
        self.gw.audit.append("screenshot", {
            "shot_id": shot.shot_id, "sha256": shot.sha256,
            "bytes": len(data), "region": list(region) if region else None,
            "epoch": sess["epoch"], "lease_id": lease["lease_id"]})
        return shot

    def get_shot(self, shot_id):
        self._require_enabled()
        self._require_lease("view")
        shot = self.cache.get(shot_id)
        if shot is None:
            raise HostError(410, "SHOT_GONE")
        if shot.epoch != self.gw.sessions.get("host")["epoch"]:
            raise HostError(410, "SHOT_GONE")
        return shot

    def ack(self, shot_id):
        self._require_enabled()
        self._require_lease("view")
        return {"acked": 1 if self.cache.delete(shot_id) else 0}

    # -- batch ------------------------------------------------------------------
    def batch(self, doc):
        self._require_enabled()
        lease = self._require_lease("control")
        sess = self._require_ready()
        from desklib.batch import validate_host_batch
        try:
            validate_host_batch(doc, self.cfg.width, self.cfg.height)
        except Exception as e:
            if type(e).__name__ != "PolicyError":
                raise
            raise HostError(400, "BAD_BATCH", str(e)) from None
        self._require_imaging()
        if not self._op_lock.acquire(blocking=False):
            raise HostError(409, "BUSY")
        try:
            return self._batch_locked(doc, lease, sess)
        finally:
            self._op_lock.release()

    def _stale_check(self, doc, sess):
        base = self.cache.get(doc["base_shot"])
        if base is None or base.epoch != sess["epoch"]:
            raise HostError(409, "STALE_VIEW", "base_shot missing/expired/old epoch")
        fresh = self._capture()
        # Patch around first targeted op; full frame if none (type/key/wait).
        target = next(((op["x"], op["y"]) for op in doc["ops"]
                       if "x" in op and "y" in op), None)
        from desklib.imaging import ImagingUnavailable, pixel_diff_fraction
        try:
            if target is None:
                frac = pixel_diff_fraction(base.data, fresh)
            else:
                half = STALE_PATCH // 2
                x0 = max(0, min(target[0] - half, self.cfg.width - STALE_PATCH))
                y0 = max(0, min(target[1] - half, self.cfg.height - STALE_PATCH))
                box_fresh = (x0, y0, x0 + STALE_PATCH, y0 + STALE_PATCH)
                if base.region is None:
                    box_base = box_fresh
                else:
                    bx, by = x0 - base.region[0], y0 - base.region[1]
                    if bx < 0 or by < 0 or bx + STALE_PATCH > base.region[2] \
                            or by + STALE_PATCH > base.region[3]:
                        raise HostError(409, "STALE_VIEW",
                                        "target outside base_shot region")
                    box_base = (bx, by, bx + STALE_PATCH, by + STALE_PATCH)
                frac = pixel_diff_fraction(base.data, fresh,
                                           box_a=box_base, box_b=box_fresh)
        except ImagingUnavailable:
            raise HostError(501, "IMAGING_UNAVAILABLE") from None
        if frac > STALE_FRACTION:
            raise HostError(409, "STALE_VIEW",
                            f"patch changed {frac:.1%} since base_shot")
        return base

    def _batch_locked(self, doc, lease, sess):
        from desklib.batch import redacted_batch_summary
        base = self._stale_check(doc, sess)  # zero input sent if stale
        # Intent audit BEFORE any input; failure is fail-closed.
        self.gw.audit.append("batch_intent", {
            "ops": redacted_batch_summary(doc), "base_shot": base.shot_id,
            "base_sha256": base.sha256, "epoch": sess["epoch"],
            "lease_id": lease["lease_id"]})
        started = self.clock()
        deadline = started + BATCH_DEADLINE_S
        completed, error = 0, None
        for op in doc["ops"]:
            if self._cancel.is_set() or self.gw.leases.killed:
                error = "STOPPED"
                break
            if self.gw.leases.get("host") is None:
                error = "LEASE_EXPIRED"
                break
            if self.clock() > deadline:
                error = "BATCH_DEADLINE"
                break
            try:
                self._run_op(op, deadline)
            except _WaitTimeout:
                error = "WAIT_TIMEOUT"
                break
            except HostError as e:
                error = e.code
                break
            except Exception as e:
                # Timed-out / failed input: outcome unknown, session untrusted.
                error = "OUTCOME_UNKNOWN"
                self._lost("input_failed")
                break
            completed += 1
            self.gw.leases.touch("host")
        shot_id = shot_sha = None
        if error != "OUTCOME_UNKNOWN" and self._adapter is not None \
                and self.gw.sessions.get("host")["state"] == "READY":
            try:
                shot = self._screenshot_locked(lease, sess, None)
                shot_id, shot_sha = shot.shot_id, shot.sha256
            except HostError:
                pass  # lease may have ended mid-batch: SHOT_GONE is correct
        self.gw.audit.append("batch_outcome", {
            "completed_ops": completed, "error": error, "shot_id": shot_id,
            "shot_sha256": shot_sha, "epoch": sess["epoch"],
            "lease_id": lease["lease_id"],
            "duration_ms": int((self.clock() - started) * 1000)})
        return {"completed_ops": completed, "error": error,
                "shot_id": shot_id, "shot_sha256": shot_sha,
                "epoch": sess["epoch"]}

    def _run_op(self, op, deadline):
        a, kind = self._adapter, op["op"]
        if kind == "move":
            a.move(op["x"], op["y"])
        elif kind == "click":
            a.click(op["x"], op["y"], op["button"], op["count"])
        elif kind == "drag":
            a.drag(op["x"], op["y"], op["x2"], op["y2"])
        elif kind == "scroll":
            a.scroll(op["x"], op["y"], op["dx"], op["dy"])
        elif kind == "type":
            a.type_text(op["text"])
        elif kind == "key":
            a.key(op["chord"])
        elif kind == "wait_change":
            if not self._wait(op["timeout_ms"], deadline, stable=False):
                raise _WaitTimeout()
        elif kind == "wait_stable":
            if not self._wait(op["timeout_ms"], deadline, stable=True,
                              quiet_ms=op["quiet_ms"]):
                raise _WaitTimeout()

    def _wait(self, timeout_ms, deadline, stable, quiet_ms=0):
        """Poll frames in-gateway; compared and discarded, never cached."""
        from desklib.imaging import pixel_diff_fraction
        end = min(deadline, self.clock() + timeout_ms / 1000.0)
        prev = self._capture()
        stable_since = self.clock()
        while self.clock() < end:
            if self._cancel.is_set():
                raise HostError(409, "STOPPED")
            self.sleep(0.2)
            cur = self._capture()
            changed = pixel_diff_fraction(prev, cur) > 0.001
            if not stable and changed:
                return True
            if stable:
                if changed:
                    stable_since = self.clock()
                elif (self.clock() - stable_since) * 1000 >= quiet_ms:
                    return True
            prev = cur
        return stable and (self.clock() - stable_since) * 1000 >= quiet_ms

    # -- owner live view ---------------------------------------------------------
    def live_frame(self):
        """JPEG frame, try-lock: viewing never delays input or STOP."""
        self._require_enabled()
        lease = self.gw.leases.get("host")
        sess = self.gw.sessions.get("host")
        if lease is None or sess["state"] != "READY" or self._adapter is None:
            raise HostError(409, "NO_ACTIVE_SESSION")
        if not self._op_lock.acquire(blocking=False):
            raise HostError(409, "BUSY")
        try:
            data = self._capture()
        finally:
            self._op_lock.release()
        from desklib.imaging import ImagingUnavailable, jpeg_frame
        try:
            jpeg = jpeg_frame(data, max_width=1280, quality=70)
        except ImagingUnavailable:
            raise HostError(501, "IMAGING_UNAVAILABLE") from None
        if self._view is None:
            self._view = {"lease_id": lease["lease_id"], "epoch": sess["epoch"],
                          "frames": 0, "started": self.clock()}
            self.gw.audit.append("view_start", {
                "lease_id": lease["lease_id"], "epoch": sess["epoch"]})
        self._view["frames"] += 1
        return jpeg

    def _end_view(self):
        view, self._view = self._view, None
        if view is not None:
            try:
                self.gw.audit.append("view_stop", {
                    "lease_id": view["lease_id"], "epoch": view["epoch"],
                    "frames": view["frames"],
                    "duration_ms": int((self.clock() - view["started"]) * 1000)})
            except Exception:
                pass


class _WaitTimeout(Exception):
    pass
