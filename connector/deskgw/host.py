"""deskgw host RDP service (DESIGN-RDP.md): lease-gated session, RAM
screenshot cache, strict input batch with stale check, owner live view/STOP.

Disabled by default: nothing here runs unless config host_rdp.enabled=true
and validation passes (fail closed: lr API stays up, host routes refuse).
Config carries only the raw password file *path*; at connect the adapter
(desklib, same process/uid) checks it (0600, regular, euid-owned, no
symlink), reads it, and generates a 0600 overlay .rdp with
ClearTextPassword for `daemon start --overlay`, unlinking the overlay
after start. The value never reaches argv, logs, audit, or the client.

Adapter seam: adapter_factory(mode) -> object with connect/disconnect/
status/screenshot/move/click/drag/scroll/type_text/key and optional
cancel_current(). Default factory builds desklib.RdpAdapter from validated
config (profile=host, NLA on, input_level none for view / full for control,
binary sha256 pin mandatory, runtime dir = HOME/XDG_RUNTIME_DIR).
"""
import contextlib
import hashlib
import ipaddress
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .core import PolicyError
from .frames import Frame, FrameStore
from .selfcheck import (COUNTED_CONNECT_REASONS, health_of, read_version,
                        reason_for_error, run_selfcheck)

MAX_SHOTS = 4
MAX_CACHE_BYTES = 32 << 20
BATCH_DEADLINE_S = 60
CONNECT_TIMEOUT_S = 30
MAX_CONNECT_FAILURES = 3
API_VERSION = 2  # U5: JPEG inline, settle, batch_id outcomes
BATCH_OUTCOME_MAX = 16
BATCH_OUTCOME_TTL_S = 600
DEFAULT_SETTLE_MS = 800
STALE_PATCH = 64
STALE_FRACTION = 0.05        # patch at the first coordinate target
# Full-frame check (key/type before any coordinate op, or none): 1%
# (U4 review). 5% of 1600x1000 is a whole dialog; text must not go
# into a window that changed that much. The patch keeps 5%: a caret
# or clock inside 64x64 is a larger fraction of a small patch.
STALE_FULL_FRACTION = 0.01
WAIT_PACE_MS = 150.0         # min interval between wait polls (U4 review)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class HostError(Exception):
    """HTTP-mappable host failure: (status, error_code)."""

    def __init__(self, status, code, detail="", op_index=None,
                 reason="UNKNOWN", outcome=None):
        super().__init__(detail or code)
        self.status, self.code, self.detail = status, code, detail
        self.op_index = op_index
        self.outcome = outcome  # DUPLICATE_BATCH stored outcome (U5)
        # U2: fixed reason code, the only failure detail HTTP may show.
        # detail itself may carry adapter text: stderr/ctl only.
        self.reason = reason


def _tailnet_host(host):
    """Same pinning rule as validate_relay_url: *.ts.net FQDN or tailnet IP.
    Bare MagicDNS, LAN and public addresses refused. Loopback refused for
    host RDP (that would be the Pi itself)."""
    if not isinstance(host, str):
        raise PolicyError("host_rdp.host must be a tailnet FQDN (*.ts.net) "
                          "or tailnet IP")
    host = host.strip().lower()
    if host.endswith(".ts.net") and len(host) > len(".ts.net"):
        return host
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise PolicyError("host_rdp.host must be a tailnet FQDN (*.ts.net) "
                          "or tailnet IP") from None
    # IPv6 refused here (review): TargetConfig/endpoint/cert-trust
    # shapes are host:port with no brackets, so a tailnet IPv6 host
    # validated here and then failed every connect as UNKNOWN --
    # counted toward the lease revoke. Use the *.ts.net name or the
    # 100.64/10 address instead.
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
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
    password_file: str = "/var/lib/deskgw/host-rdp-password"  # raw password PATH only
    width: int = 1600
    height: int = 1000
    lease_max_minutes: int = 60
    shot_ttl_seconds: int = 600
    runtime_dir: str = "/run/deskgw"
    credential_version: int = 0

    # Field types, checked for every present field even when disabled
    # (review M2): a malformed host_rdp must raise PolicyError so __main__
    # fails closed with the lr API up, never TypeError/AttributeError
    # crashing the whole gateway. bool is not an int here; "yes"/1 is not
    # a bool.
    _STR_FIELDS = ("host", "username", "domain", "cert_sha256", "binary",
                   "binary_sha256", "password_file", "runtime_dir")
    _INT_FIELDS = ("port", "width", "height", "lease_max_minutes",
                   "shot_ttl_seconds", "credential_version")

    @classmethod
    def from_dict(cls, doc):
        """Absent/None/{} / enabled:false -> disabled config (current
        behaviour). Enabled -> every field validated, fail closed with
        PolicyError. Wrong-typed fields are refused even when disabled."""
        if doc is None or doc == {}:
            return cls(enabled=False)
        if not isinstance(doc, dict):
            raise PolicyError("host_rdp must be an object")
        known = {f.name for f in cls.__dataclass_fields__.values()}
        if set(doc) - known:
            raise PolicyError(f"host_rdp unknown fields: {sorted(set(doc) - known)}")
        if "enabled" in doc and not isinstance(doc["enabled"], bool):
            raise PolicyError("host_rdp.enabled must be true or false")
        for name in cls._STR_FIELDS:
            if name in doc and not isinstance(doc[name], str):
                raise PolicyError(f"host_rdp.{name} must be a string")
        for name in cls._INT_FIELDS:
            if name in doc and (not isinstance(doc[name], int)
                                or isinstance(doc[name], bool)):
                raise PolicyError(f"host_rdp.{name} must be an integer")
        cfg = cls(**{k: doc[k] for k in doc})
        if not cfg.enabled:
            return cls(enabled=False,
                       password_file=cfg.password_file,
                       lease_max_minutes=cfg.lease_max_minutes
                       if 1 <= cfg.lease_max_minutes <= 60 else 60)
        cfg.validate()
        return cfg

    def validate(self):
        # Direct construction bypasses from_dict, so re-check types here;
        # every check below assumes str/int and must not raise TypeError.
        if not isinstance(self.enabled, bool):
            raise PolicyError("host_rdp.enabled must be true or false")
        for name in self._STR_FIELDS:
            if not isinstance(getattr(self, name), str):
                raise PolicyError(f"host_rdp.{name} must be a string")
        for name in self._INT_FIELDS:
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool):
                raise PolicyError(f"host_rdp.{name} must be an integer")
        _tailnet_host(self.host)
        if not 1 <= self.port <= 65535:
            raise PolicyError("host_rdp.port bad")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@\\-]{0,63}",
                            self.username):
            raise PolicyError("host_rdp.username bad")
        if self.domain and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}",
                                            self.domain):
            raise PolicyError("host_rdp.domain bad")
        if not _HEX64.match(self.cert_sha256):
            raise PolicyError("host_rdp.cert_sha256 must be 64 lowercase hex (pinned)")
        if not Path(self.binary).is_absolute():
            raise PolicyError("host_rdp.binary must be absolute")
        if not _HEX64.match(self.binary_sha256):
            raise PolicyError("host_rdp.binary_sha256 pin is mandatory for host")
        pw = Path(self.password_file)
        if not pw.is_absolute() or ":" in str(pw):
            raise PolicyError("host_rdp.password_file must be an absolute password file path")
        if not (320 <= self.width <= 7680 and 240 <= self.height <= 4320):
            raise PolicyError("host_rdp width/height out of adapter bounds")
        if not 1 <= self.lease_max_minutes <= 60:
            raise PolicyError("host_rdp.lease_max_minutes must be 1..60")
        if not 10 <= self.shot_ttl_seconds <= 3600:
            raise PolicyError("host_rdp.shot_ttl_seconds must be 10..3600")
        if not Path(self.runtime_dir).is_absolute():
            raise PolicyError("host_rdp.runtime_dir must be absolute")
        if self.credential_version < 0:
            raise PolicyError("host_rdp.credential_version must be >= 0")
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
    frame_number: int = None  # daemon frame this shot was taken from (U4)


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

    def make(self, data, epoch, region, width, height, frame_number=None):
        """Build a Shot (id/hash) without caching it, so the caller can
        audit and revalidate the lease before the frame becomes fetchable
        (review B2: STOP mid-capture must not repopulate the cache)."""
        return Shot(shot_id="s_host_" + secrets.token_hex(16), data=data,
                    sha256=hashlib.sha256(data).hexdigest(), epoch=epoch,
                    region=tuple(region) if region else None,
                    width=width, height=height,
                    expires=self.clock() + self.ttl,
                    frame_number=frame_number)

    def store(self, shot):
        with self._lock:
            self._shots[shot.shot_id] = shot
            self._prune_locked()
            if shot.shot_id not in self._shots:
                raise HostError(413, "SHOT_TOO_LARGE")
        return shot

    def put(self, data, epoch, region, width, height, frame_number=None):
        return self.store(self.make(data, epoch, region, width, height,
                                    frame_number=frame_number))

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
        if token_sha256 is not None and (not isinstance(token_sha256, str)
                                         or not _HEX64.match(token_sha256)):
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
                 sleep=time.sleep, selfcheck_fn=None, release_file=None,
                 monotonic=time.monotonic):
        self.gw = gateway
        self.cfg = config
        self.clock, self.sleep = clock, sleep
        # Durations/deadlines/pacing run on monotonic, never the
        # wall/lease clock (U7/U8 review): an NTP step must not
        # stretch a wait or expire a batch early. Tests inject a
        # fake monotonic tied to their fake clock+sleep.
        self._monotonic = monotonic
        self._selfcheck_fn = selfcheck_fn
        self._release_file = release_file
        self._factory = adapter_factory or config.adapter_factory()
        self.cache = ScreenshotCache(ttl=config.shot_ttl_seconds, clock=clock)
        # U4 frame store: last captured frame keyed on (epoch, daemon
        # frame number). Cleared with the cache under _state_lock.
        self.frames = FrameStore()
        # Frame the store held before the most recent input op in the
        # current batch: wait_change's reference (probe A).
        self._last_input_frame = None
        # U5 batch_id outcomes: RAM only, last 16, 10 minutes.
        # batch_id -> {state: reserved|done, outcome, expires}
        self._batch_outcomes = {}
        self._batch_outcomes_lock = threading.Lock()
        self._op_lock = threading.Lock()
        self._cancel = threading.Event()
        # _state_lock + _gen linearize STOP/teardown against connect,
        # screenshot-cache store and live-view creation (review B1/B2):
        # teardown bumps _gen and clears the cache under the lock; an op
        # that started under an older _gen drops its result instead of
        # returning/caching it. Never call leases.get() under this lock
        # (sweep callbacks re-enter teardown).
        self._state_lock = threading.Lock()
        self._gen = 0
        self._adapter = None
        # Counted connect failures are per lease (review): failures
        # under a lease that ended must not revoke the next lease on
        # its first failure.
        self._connect_failures = 0
        self._connect_failure_lease = None
        self._view = None  # {lease_id, epoch, frames, started}
        # U2: last adapter failure detail for stderr/deskgwctl status
        # only (never HTTP); health from the startup self-check, which
        # must not stop the gateway starting (Lightroom stays up).
        self._last_error = None
        self._tls = threading.local()
        gateway.host = self
        gateway.leases.on_lease_end(self._on_lease_end)
        gateway.leases.on_lease_suspend(self._on_lease_suspend)
        gateway.audit.timing_hook = lambda dur: self._record("audit", dur)
        self._checks = self.run_selfcheck()

    # -- self-check / health / errors / timings (U2) ---------------------
    def run_selfcheck(self):
        """Fresh self-check; updates health. Never raises: a broken
        check is a failing health, not a dead gateway."""
        try:
            checks = self._selfcheck_fn(self.cfg) if self._selfcheck_fn \
                else run_selfcheck(self.cfg)
        except Exception as e:
            checks = [{"name": "selfcheck", "ok": False,
                       "reason": reason_for_error(e)}]
        self._checks = checks
        return checks

    @property
    def health(self):
        return health_of(self._checks)

    @property
    def version(self):
        return read_version(self._release_file)

    def _note_error(self, code, reason, error):
        """Adapter text goes only to stderr (journald) and deskgwctl
        status (U2). HTTP gets the fixed reason code alone."""
        detail = str(error)[:500]
        self._last_error = {"code": code, "reason": reason,
                            "detail": detail, "ts": int(self.clock())}
        print(f"deskgw host {code} reason={reason}: {detail}",
              file=sys.stderr, flush=True)

    def ctl_status(self):
        """Owner-local status (ctl socket): HTTP status plus the last
        adapter error detail. Never served over HTTP."""
        out = self.status()
        out["last_error"] = dict(self._last_error) if self._last_error \
            else None
        return out

    def begin_timing(self):
        self._tls.timing = {"lock": 0.0, "capture": 0.0, "decode": 0.0,
                            "encode": 0.0, "audit": 0.0, "captures": 0}

    def end_timing(self):
        timing = getattr(self._tls, "timing", None)
        self._tls.timing = None
        return timing or {"lock": 0.0, "capture": 0.0, "decode": 0.0,
                          "encode": 0.0, "audit": 0.0, "captures": 0}

    def _record(self, stage, seconds):
        timing = getattr(self._tls, "timing", None)
        if timing is not None and stage in timing:
            timing[stage] += seconds * 1000.0

    @contextlib.contextmanager
    def _timed(self, stage):
        started = time.monotonic()
        try:
            yield
        finally:
            self._record(stage, time.monotonic() - started)

    def _acquire_op_lock(self, timeout=0.0):
        started = time.monotonic()
        if timeout > 0:
            acquired = self._op_lock.acquire(timeout=timeout)
        else:
            acquired = self._op_lock.acquire(blocking=False)
        self._record("lock", time.monotonic() - started)
        return acquired

    def _recheck_after_lock(self, lease, sess):
        """After waiting for the op lock (U4), lease and session must
        still be the ones validated before the wait."""
        if not self._lease_current(lease["lease_id"]):
            raise HostError(403, "LEASE_REQUIRED")
        if self._adapter is None or self.gw.sessions.get("host") != {
                "state": "READY", "epoch": sess["epoch"]}:
            raise HostError(409, "SESSION_NOT_READY")

    # -- lifecycle ------------------------------------------------------
    @property
    def enabled(self):
        return bool(self.cfg.enabled)

    def _require_enabled(self):
        if not self.enabled:
            raise HostError(403, "HOST_DISABLED")

    def _on_lease_end(self, scope, why, lease):
        if scope == "host":
            self._connect_failures = 0
            self._connect_failure_lease = None
            self._teardown(f"lease_{why}", revoke=False)

    def _on_lease_suspend(self, scope, lease):
        """Idle 10m (U10): tear the RDP session down exactly as a
        lease end would, but the lease itself stays suspended
        until its original expiry; reopen needs no re-arm."""
        if scope == "host":
            self._connect_failures = 0
            self._connect_failure_lease = None
            self._teardown("idle_close", revoke=False)

    def _begin_teardown(self):
        """Atomically invalidate in-flight ops and detach the adapter.
        Returns (adapter, view). Disconnect/audit happen outside the lock
        so STOP never queues behind a capture or an audit fsync."""
        self._cancel.set()
        with self._state_lock:
            self._gen += 1
            adapter, self._adapter = self._adapter, None
            view, self._view = self._view, None
            self.cache.clear()
            self.frames.clear()
            self._last_input_frame = None
        return adapter, view

    def _disconnect(self, adapter):
        if adapter is None:
            return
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

    def _teardown(self, why, revoke=True, source=None):
        """Cancel input, disconnect, clear cache. Idempotent; safe from any
        state including CONNECTING/LOST. Does not take the op lock (STOP
        must halt input within 2s, not queue behind a batch). Revoke is
        attempted even if session-close/audit fails (review M3)."""
        adapter, view = self._begin_teardown()
        try:
            self._disconnect(adapter)
            self._end_view(view)
            if self.gw.sessions.get("host")["state"] in ("READY", "CONNECTING"):
                self.gw.sessions.close("host", why)  # LOST stays LOST
        finally:
            if revoke:
                self.gw.leases.revoke_host(why)

    def stop(self, source="ctl", revoke=True):
        lease = self.gw.leases.get("host")
        was_active = lease is not None or self._adapter is not None or \
            self.gw.sessions.get("host")["state"] != "CLOSED"
        self._teardown(f"stop:{source}", revoke=revoke)
        try:
            self.gw.audit.append("stop", {"scope": "host", "source": source,
                                          "lease_id": lease.get("lease_id")
                                          if lease else None})
        except Exception:
            pass  # STOP already effected; audit loss must not undo it (M3)
        return was_active

    def _lost(self, why, gen=None, adapter=None):
        """Session lost. Guarded by gen/adapter identity so a stale op
        failing after STOP+re-arm cannot revoke the new lease or flip a
        healthy new session to LOST."""
        with self._state_lock:
            if gen is not None and gen != self._gen:
                return False
            if adapter is not None and adapter is not self._adapter:
                return False
            self._gen += 1
            current, self._adapter = self._adapter, None
            view, self._view = self._view, None
            self.cache.clear()
            self.frames.clear()
            self._last_input_frame = None
        self._cancel.set()
        try:
            if current is not None:
                try:
                    current.disconnect()
                except Exception:
                    pass
            self._end_view(view)
            self.gw.sessions.lost("host", why)  # revokes lease
        finally:
            self.gw.leases.revoke_host("session_lost")
        return True

    def _lease_current(self, lease_id):
        lease = self.gw.leases.get("host")  # may sweep -> teardown -> _gen++
        return lease is not None and lease.get("lease_id") == lease_id \
            and not self.gw.leases.killed

    def _stopped(self, gen):
        return self._cancel.is_set() or gen != self._gen

    # -- status / session -------------------------------------------------
    def status(self):
        # leases.get, not require: reading lease time must not reset
        # the idle timer (U2). Version/health carry codes only.
        lease = self.gw.leases.get("host")
        sess = self.gw.sessions.get("host")
        out = {"enabled": self.enabled, "state": sess["state"],
               "epoch": sess["epoch"], "killed": self.gw.leases.killed,
               "version": self.version, "health": self.health,
               "api": API_VERSION, "lease": None}
        if lease is not None:
            out["lease"] = {"mode": lease.get("mode"),
                            "lease_id": lease.get("lease_id"),
                            "suspended": bool(lease.get("suspended")),
                            "seconds_remaining": max(
                                0, int(lease["expires"] - self.clock()))}
        return out

    def session_open(self):
        self._require_enabled()
        if self.gw.leases.killed:
            raise HostError(403, "KILLED")
        lease = self._require_lease("view", allow_suspended=True)
        sess = self.gw.sessions.get("host")
        if sess["state"] == "READY" and self._adapter is not None \
                and not lease.get("suspended"):
            return {"state": "READY", "epoch": sess["epoch"],
                    "lease_id": lease["lease_id"], "mode": lease["mode"]}
        if not self._acquire_op_lock():
            raise HostError(409, "BUSY")
        try:
            return self._open_locked(lease)
        finally:
            self._op_lock.release()

    def _open_locked(self, lease):
        if lease["mode"] == "control":
            self._require_imaging()
        if not self._lease_current(lease["lease_id"]):
            raise HostError(403, "LEASE_REQUIRED")
        with self._state_lock:
            self._cancel.clear()
            gen = self._gen
        if not self._lease_current(lease["lease_id"]):
            raise HostError(403, "LEASE_REQUIRED")
        try:
            opened = self.gw.sessions.open("host", mode=lease["mode"],
                                           lease_id=lease["lease_id"])
        except PolicyError as e:
            # Audit failure opens nothing (M3); wrong state is a conflict.
            if self.gw.sessions.get("host")["state"] in ("READY", "CONNECTING"):
                raise HostError(409, "SESSION_NOT_READY", str(e)) from None
            self._note_error("CONNECT_FAILED", "UNKNOWN", e)
            raise HostError(502, "CONNECT_FAILED", type(e).__name__,
                            reason="UNKNOWN") from None
        epoch = opened["epoch"]
        adapter = None

        def stopped_now():
            sess = self.gw.sessions.get("host")
            return self._stopped(gen) or sess["epoch"] != epoch \
                or not self._lease_current(lease["lease_id"])

        def abort(adapter, why):
            """Disconnect a just-connected adapter and close CONNECTING/
            READY for this epoch; never leave an orphan session (B1)."""
            if adapter is not None:
                with self._state_lock:
                    if self._adapter is adapter:
                        self._adapter = None
                try:
                    adapter.disconnect()
                except Exception:
                    pass
            sess = self.gw.sessions.get("host")
            if sess["epoch"] == epoch and sess["state"] in (
                    "CONNECTING", "READY"):
                self.gw.sessions.close("host", why)

        try:
            # Factory inside the failure path (review M1): a pin mismatch
            # or missing binary must close CONNECTING, not wedge it.
            adapter = self._factory(lease["mode"])
            with self._state_lock:
                if self._stopped(gen):
                    raise HostError(409, "STOPPED")
                # Assign BEFORE connect (review B1) so STOP during
                # CONNECTING can cancel/disconnect this adapter.
                self._adapter = adapter
            adapter.connect()
            probe = adapter.status()
            if not isinstance(probe, str) or probe.lower() not in (
                    "ready", "connected", "ok"):
                raise HostError(502, "CONNECT_FAILED",
                                f"status probe: {probe!r}",
                                reason="CONNECT_REJECTED")
        except Exception as e:
            if stopped_now():
                abort(adapter, "stopped_during_connect")
                raise HostError(409, "STOPPED") from None
            reason = e.reason if isinstance(e, HostError) \
                else reason_for_error(e)
            abort(adapter, f"connect_failed:{reason}")
            self._note_error("CONNECT_FAILED", reason, e)
            # Only rejected/timeout/unknown count toward the revoke
            # (U2): pin, password, daemon, cert and CLI faults are
            # owner-fixable and keep the lease for a retry.
            if reason in COUNTED_CONNECT_REASONS:
                if self._connect_failure_lease != lease["lease_id"]:
                    self._connect_failure_lease = lease["lease_id"]
                    self._connect_failures = 0
                self._connect_failures += 1
                if self._connect_failures >= MAX_CONNECT_FAILURES:
                    self._connect_failures = 0
                    self._connect_failure_lease = None
                    self.gw.leases.revoke_host("connect_failures")
            if isinstance(e, HostError) and e.code == "CONNECT_FAILED":
                raise
            raise HostError(502, "CONNECT_FAILED", type(e).__name__,
                            reason=reason) from None
        # STOP/revoke may have landed while connect() was in flight and
        # disconnect() already ran against a not-yet-connected adapter:
        # revalidate before READY, disconnect on any mismatch (B1).
        if stopped_now() or self._adapter is not adapter:
            abort(adapter, "stopped_during_connect")
            raise HostError(409, "STOPPED")
        try:
            ready = self.gw.sessions.ready("host")
        except Exception as e:
            abort(adapter, "connect_failed:UNKNOWN")
            if stopped_now():
                raise HostError(409, "STOPPED") from None
            self._note_error("CONNECT_FAILED", "UNKNOWN", e)
            raise HostError(502, "CONNECT_FAILED", "ready_failed",
                            reason="UNKNOWN") from None
        if stopped_now() or self._adapter is not adapter \
                or self.gw.sessions.get("host")["state"] != "READY":
            abort(adapter, "stopped_during_connect")
            raise HostError(409, "STOPPED")
        # Successful (re)open clears the idle-suspended mark and
        # restarts idle; expiry never moves (U10). Epoch already
        # raised in sessions.open, so old base shots are refused.
        self.gw.leases.resume("host", lease["lease_id"])
        self._connect_failures = 0
        self._connect_failure_lease = None
        self._last_error = None
        return {"state": "READY", "epoch": ready["epoch"],
                "lease_id": lease["lease_id"], "mode": lease["mode"]}

    def session_close(self):
        self._require_enabled()
        self._require_lease("view", allow_suspended=True)
        adapter, view = self._begin_teardown()
        if adapter is not None:
            try:
                adapter.disconnect()
            except Exception:
                pass
        self._end_view(view)
        sess = self.gw.sessions.close("host", "client_close")
        return {"state": "CLOSED", "epoch": sess["epoch"]}

    # -- helpers ------------------------------------------------------------
    def _require_lease(self, mode, allow_suspended=False):
        try:
            return self.gw.leases.require(
                "host", mode=mode, allow_suspended=allow_suspended)
        except PolicyError as e:
            lease = self.gw.leases.get("host")
            if lease is not None and lease.get("suspended") \
                    and not allow_suspended \
                    and (mode != "control"
                         or lease.get("mode") == "control"):
                # Suspended is not unleased: the fix is reopen,
                # not re-arm (U10). Never authorize the op itself.
                raise HostError(409, "SESSION_NOT_READY",
                                "lease suspended (idle); reopen") \
                    from None
            raise HostError(403, "LEASE_REQUIRED", str(e)) from None

    def _require_ready(self):
        sess = self.gw.sessions.get("host")
        if sess["state"] != "READY" or self._adapter is None:
            raise HostError(409, "SESSION_NOT_READY")
        return sess

    def _require_imaging(self):
        try:
            from desklib.imaging import pillow_available
        except ImportError as e:
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            "imaging import failed",
                            reason=reason_for_error(e)) from None
        if not pillow_available():
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            "Pillow required for control/region/live view",
                            reason="PILLOW_MISSING")

    def _capture(self, adapter=None, gen=None):
        """Fresh full frame from a bound adapter; adapter error -> LOST
        (lease revoked), unless STOP/teardown already superseded this op
        (gen changed), in which case STOPPED and no state is touched."""
        adapter = adapter if adapter is not None else self._adapter
        if adapter is None:
            raise HostError(409, "STOPPED")
        started = time.monotonic()
        try:
            data = adapter.screenshot()
        except Exception as e:
            if gen is not None and self._stopped(gen):
                raise HostError(409, "STOPPED") from None
            reason = reason_for_error(e)
            self._note_error("SESSION_LOST", reason, e)
            self._lost("screenshot_failed", gen=gen, adapter=adapter)
            raise HostError(502, "SESSION_LOST", type(e).__name__,
                            reason=reason) from None
        finally:
            self._record("capture", time.monotonic() - started)
            timing = getattr(self._tls, "timing", None)
            if timing is not None:
                timing["captures"] += 1
        try:
            from desklib.imaging import png_size
        except ImportError as e:
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            "imaging import failed",
                            reason=reason_for_error(e)) from None
        try:
            w, h = png_size(data)
        except Exception:
            if gen is not None and self._stopped(gen):
                raise HostError(409, "STOPPED") from None
            self._note_error("SESSION_LOST", "CLI_ERROR",
                             "frame is not PNG")
            self._lost("bad_frame", gen=gen, adapter=adapter)
            raise HostError(502, "SESSION_LOST", "frame is not PNG",
                            reason="CLI_ERROR") from None
        if (w, h) != (self.cfg.width, self.cfg.height):
            if gen is not None and self._stopped(gen):
                raise HostError(409, "STOPPED") from None
            self._note_error("SESSION_LOST", "CLI_ERROR",
                             f"frame {w}x{h} != configured "
                             f"{self.cfg.width}x{self.cfg.height}")
            self._lost("frame_size_mismatch", gen=gen, adapter=adapter)
            raise HostError(502, "SESSION_LOST",
                            f"frame {w}x{h} != configured "
                            f"{self.cfg.width}x{self.cfg.height}",
                            reason="CLI_ERROR")
        return data

    def _current_frame(self, adapter, gen, epoch):
        """Frame-store current frame (U4): reuse on exact (epoch,
        frame number) match, else capture via _capture (which owns
        SESSION_LOST/size/timing semantics). A capture racing teardown
        is not stored."""
        return self.frames.current(
            adapter, gen, epoch,
            capture=lambda: self._capture(adapter, gen),
            still_current=lambda: not self._stopped(gen)
            and self._adapter is adapter)

    # -- screenshots ----------------------------------------------------------
    def screenshot(self, region=None, of=None):
        self._require_enabled()
        lease = self._require_lease("view")
        if of is not None:
            return self._crop_cached(lease, region, of)
        sess = self._require_ready()
        # Wait up to 2s for the op lock before BUSY (U4): live view
        # holding it briefly must not fail the agent's look.
        if not self._acquire_op_lock(timeout=2.0):
            raise HostError(409, "BUSY")
        try:
            self._recheck_after_lock(lease, sess)
            return self._screenshot_locked(lease, sess, region)
        finally:
            self._op_lock.release()

    def _crop_cached(self, lease, region, of):
        """Lossless crop of a cached full frame (U5 `of`): no capture,
        coordinates in full-frame space. The source must be a cached
        full-size shot of the current epoch; the crop is audited and
        cached like any region shot. No region = the cached shot
        itself (same as GET cached-shot)."""
        if not isinstance(of, str) or not re.fullmatch(
                r"s_host_[0-9a-f]{32}", of):
            raise HostError(400, "BAD_REGION", "bad of shot_id")
        source = self.cache.get(of)
        epoch = self.gw.sessions.get("host")["epoch"]
        if source is None or source.epoch != epoch:
            raise HostError(410, "SHOT_GONE")
        if region is None:
            return source
        if source.region is not None:
            raise HostError(400, "BAD_REGION",
                            "of shot is a region; crop a full frame")
        try:
            from desklib.imaging import (ImagingUnavailable, crop_png,
                                         validate_region)
        except ImportError as e:
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            "imaging import failed",
                            reason=reason_for_error(e)) from None
        try:
            region = validate_region(region, self.cfg.width, self.cfg.height)
        except Exception as e:
            if type(e).__name__ != "PolicyError":
                raise
            raise HostError(400, "BAD_REGION", str(e)) from None
        try:
            with self._timed("encode"):
                data = crop_png(source.data, region)
        except ImagingUnavailable as e:
            if reason_for_error(e) != "PILLOW_MISSING":
                self.cache.delete(source.shot_id)
            raise HostError(501, "REGION_UNAVAILABLE",
                            reason=reason_for_error(e)) from None
        if not self._lease_current(lease["lease_id"]):
            raise HostError(403, "LEASE_REQUIRED")
        shot = self.cache.make(data, epoch, region, region[2], region[3],
                               frame_number=source.frame_number)
        self.gw.audit.append("screenshot", {
            "shot_id": shot.shot_id, "sha256": shot.sha256,
            "bytes": len(data), "region": list(region),
            "epoch": epoch, "lease_id": lease["lease_id"]})
        with self._state_lock:
            if self.gw.sessions.get("host")["epoch"] != epoch \
                    or self.cache.get(source.shot_id) is None:
                raise HostError(410, "SHOT_GONE")
            self.cache.store(shot)
        return shot

    def jpeg_of_shot(self, shot):
        """Full-size JPEG q70 transcode of a cached PNG shot (U5).
        The shot's audited PNG and its hash are untouched; callers
        hash the JPEG separately as X-Body-Sha256."""
        try:
            from desklib.imaging import ImagingUnavailable, jpeg_frame
        except ImportError as e:
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            "imaging import failed",
                            reason=reason_for_error(e)) from None
        try:
            with self._timed("encode"):
                return jpeg_frame(shot.data, max_width=None, quality=70)
        except ImagingUnavailable as e:
            raise HostError(502, "FRAME_UNREADABLE",
                            reason=reason_for_error(e)) from None

    def shot_for_result(self, shot_id):
        """Cached shot by id without a lease check, for rendering a
        batch result the caller already earned; None if evicted or
        the lease ending cleared the cache."""
        if not shot_id:
            return None
        shot = self.cache.get(shot_id)
        if shot is None or shot.epoch != \
                self.gw.sessions.get("host")["epoch"]:
            return None
        return shot

    def _screenshot_locked(self, lease, sess, region):
        try:
            from desklib.imaging import (ImagingUnavailable, crop_png,
                                         validate_region)
        except ImportError as e:
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            "imaging import failed",
                            reason=reason_for_error(e)) from None
        if region is not None:
            try:
                region = validate_region(region, self.cfg.width, self.cfg.height)
            except Exception as e:
                if type(e).__name__ != "PolicyError":
                    raise
                raise HostError(400, "BAD_REGION", str(e)) from None
        # Bind adapter/gen/epoch at capture start; revalidate after
        # capture (review B2): STOP mid-capture drops the frame -- it is
        # neither returned nor cached for a later lease.
        gen, adapter = self._gen, self._adapter
        if adapter is None or not self._lease_current(lease["lease_id"]) \
                or self.gw.sessions.get("host") != {
                    "state": "READY", "epoch": sess["epoch"]}:
            raise HostError(409, "STOPPED")
        frame = self._current_frame(adapter, gen, sess["epoch"])
        data = frame.png
        w, h = self.cfg.width, self.cfg.height
        if region is not None:
            try:
                with self._timed("encode"):  # crop decode+PNG encode
                    data = crop_png(data, region)
            except ImagingUnavailable as e:
                if reason_for_error(e) != "PILLOW_MISSING":
                    self.frames.evict(frame)
                raise HostError(501, "REGION_UNAVAILABLE",
                                reason=reason_for_error(e)) from None
            w, h = region[2], region[3]
        else:
            # Decode-validate before caching (review: corrupt
            # post-shot): _capture checks only the PNG header, so a
            # frame with a valid IHDR and garbage body was cached,
            # returned as the batch post-shot, and then failed every
            # stale check as the next base. A corrupt frame is
            # FRAME_UNREADABLE, evicted from the frame store, never
            # cached; session and lease are kept (U1). Pillow absent
            # is not corruption: a view screenshot stays a PNG
            # passthrough, as before. The grey decode is cached on
            # the frame, so the next stale check reuses it.
            try:
                with self._timed("decode"):
                    frame.grey()
            except ImagingUnavailable as e:
                if reason_for_error(e) != "PILLOW_MISSING":
                    self.frames.evict(frame)
                    self._note_error("FRAME_UNREADABLE", "CLI_ERROR", e)
                    raise HostError(502, "FRAME_UNREADABLE",
                                    reason="CLI_ERROR") from None
        if self._stopped(gen) or not self._lease_current(lease["lease_id"]):
            raise HostError(409, "STOPPED")
        shot = self.cache.make(data, sess["epoch"], region, w, h,
                               frame_number=frame.number)
        # Audit before the frame becomes fetchable; failure returns nothing.
        self.gw.audit.append("screenshot", {
            "shot_id": shot.shot_id, "sha256": shot.sha256,
            "bytes": len(data), "region": list(region) if region else None,
            "epoch": sess["epoch"], "lease_id": lease["lease_id"]})
        # Final linearization vs teardown: store only if no STOP/lease-end
        # landed during capture/crop/audit. Teardown bumps _gen and clears
        # the cache under this same lock, so a dropped frame can never
        # repopulate the cache after the clear.
        with self._state_lock:
            sess_now = self.gw.sessions.get("host")
            if self._stopped(gen) or self._adapter is not adapter \
                    or sess_now != {"state": "READY", "epoch": sess["epoch"]}:
                raise HostError(409, "STOPPED")
            self.cache.store(shot)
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
    def _prune_outcomes_locked(self, limit=BATCH_OUTCOME_MAX):
        """Expire done outcomes and evict oldest done past `limit`.
        Retention is the last BATCH_OUTCOME_MAX outcomes (U5/U6
        review): pruning to MAX-1 on every poll/store silently kept
        only 15, and a long-running batch stored at capacity could
        evict itself (its reservation held the oldest slot)."""
        now = self.clock()
        for bid in [b for b, v in self._batch_outcomes.items()
                    if v["state"] == "done" and now >= v["expires"]]:
            del self._batch_outcomes[bid]
        while len(self._batch_outcomes) > limit:
            done = [b for b, v in self._batch_outcomes.items()
                    if v["state"] == "done"]
            if not done:
                break
            del self._batch_outcomes[done[0]]

    def _reserve_batch_id(self, batch_id):
        """Reserve before the op lock (U5): a repeated id never runs
        again, concurrent or after the fact. Returns the stored
        public outcome via DUPLICATE_BATCH; a still-running batch
        reports state=running. Released only if the batch is refused
        before its intent audit (nothing ran, retry may proceed)."""
        with self._batch_outcomes_lock:
            self._prune_outcomes_locked()
            existing = self._batch_outcomes.get(batch_id)
            if existing is not None:
                outcome = existing["outcome"] or {
                    "batch_id": batch_id, "state": "running",
                    "completed_ops": None, "error": None}
                raise HostError(409, "DUPLICATE_BATCH", outcome=outcome)
            # Make room for this reservation by evicting oldest done
            # outcomes only; reserved (running/queued) entries are
            # never evicted, so a full house of them is BUSY.
            self._prune_outcomes_locked(limit=BATCH_OUTCOME_MAX - 1)
            if len(self._batch_outcomes) >= BATCH_OUTCOME_MAX:
                raise HostError(409, "BUSY")
            self._batch_outcomes[batch_id] = {
                "state": "reserved", "outcome": None,
                "expires": self.clock() + BATCH_OUTCOME_TTL_S}

    def _release_batch_id(self, batch_id):
        if batch_id:
            with self._batch_outcomes_lock:
                entry = self._batch_outcomes.get(batch_id)
                if entry is not None and entry["state"] == "reserved":
                    del self._batch_outcomes[batch_id]

    def _store_batch_outcome(self, batch_id, result):
        """Public outcome: codes and counts, no image, no shot id
        (fetching a shot still needs a lease). Readable bearer-only
        for 10 minutes, including after the lease ends mid-batch."""
        if not batch_id:
            return
        outcome = {"batch_id": batch_id, "state": "done",
                   "completed_ops": result["completed_ops"],
                   "error": result["error"], "epoch": result["epoch"],
                   "op_index": result.get("op_index"),
                   "op_ms": result.get("op_ms", [])}
        if result.get("typed_chars") is not None:
            outcome["typed_chars"] = result["typed_chars"]
        with self._batch_outcomes_lock:
            # Reinsert at the newest end: completion order, not
            # reservation order, decides retention, so the outcome
            # just stored is never the one pruned at capacity.
            self._batch_outcomes.pop(batch_id, None)
            self._batch_outcomes[batch_id] = {
                "state": "done", "outcome": outcome,
                "expires": self.clock() + BATCH_OUTCOME_TTL_S}
            self._prune_outcomes_locked()

    def batch_outcome(self, batch_id):
        with self._batch_outcomes_lock:
            self._prune_outcomes_locked()
            entry = self._batch_outcomes.get(batch_id)
            if entry is None:
                return None
            if entry["state"] == "reserved":
                return {"batch_id": batch_id, "state": "running",
                        "completed_ops": None, "error": None}
            return dict(entry["outcome"])

    def batch(self, doc, detail=False):
        self._require_enabled()
        try:
            from desklib.batch import validate_host_batch
        except ImportError as e:
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            "desklib import failed",
                            reason=reason_for_error(e)) from None
        try:
            validate_host_batch(doc, self.cfg.width, self.cfg.height)
        except Exception as e:
            if type(e).__name__ != "PolicyError":
                raise
            raise HostError(400, "BAD_BATCH", str(e),
                            op_index=getattr(e, "op_index", None)) from None
        batch_id = doc.get("batch_id")
        # New-style requests (batch_id/settle_ms/Accept: image/jpeg)
        # get op_index/op_ms in the result; old-style batch JSON is
        # byte-identical to before U5.
        detail = detail or batch_id is not None or "settle_ms" in doc
        ctx = {"intent": False, "result": None}
        if batch_id:
            self._reserve_batch_id(batch_id)
        try:
            lease = self._require_lease("control")
            sess = self._require_ready()
            self._require_imaging()
            if not self._acquire_op_lock(timeout=2.0):
                raise HostError(409, "BUSY")
            try:
                self._recheck_after_lock(lease, sess)
                return self._batch_locked(doc, lease, sess, ctx, detail)
            finally:
                self._op_lock.release()
        except BaseException:
            if batch_id and not ctx["intent"]:
                self._release_batch_id(batch_id)
            raise
        finally:
            if batch_id and ctx["intent"]:
                # Even if the outcome audit raised after input ran,
                # the stored outcome must answer a later poll.
                self._store_batch_outcome(batch_id, ctx["result"] or {
                    "completed_ops": ctx.get("completed_ops", 0),
                    "error": ctx.get("error") or "OUTCOME_UNKNOWN",
                    "epoch": ctx.get("epoch", 0),
                    "op_index": ctx.get("op_index"),
                    "op_ms": ctx.get("op_ms", [])})

    def _stale_check(self, doc, sess, gen=None, adapter=None):
        """Stale-view guard (U4 rules): the region guard runs first --
        a target outside a region base is STALE even on the same
        daemon frame (U4 review: the equal-frame shortcut used to
        return before the guard, so an unseen target passed).
        Equal frame numbers then pass with no diff. Otherwise check
        the 64x64 patch at the first coordinate op, AND the full
        frame (1% threshold) if any key/type comes before it or
        there is no such op (probe 4: text into an unchecked
        window). A region base compares against the same region, with
        the patch shrunk to fit it (probes 5b/5c)."""
        base = self.cache.get(doc["base_shot"])
        if base is None or base.epoch != sess["epoch"]:
            raise HostError(409, "STALE_VIEW", "base_shot missing/expired/old epoch")
        ops = doc["ops"]
        coord_index = next((i for i, op in enumerate(ops)
                            if op["op"] in ("move", "click", "drag",
                                            "scroll")), None)
        target = None
        if coord_index is not None:
            first = ops[coord_index]
            target = (first["x"], first["y"])
        if base.region is not None:
            # Region guard for EVERY coordinate op (U7/U8 review),
            # not just the first: a later click/drag-end/scroll
            # outside the region the agent actually saw is unseen
            # territory however fresh the frame is.
            rx, ry, rw, rh = base.region
            for op in ops:
                if op["op"] not in ("move", "click", "drag", "scroll"):
                    continue
                points = [(op["x"], op["y"])]
                if op["op"] == "drag":
                    points.append((op["x2"], op["y2"]))
                if any(not (rx <= px < rx + rw and ry <= py < ry + rh)
                       for px, py in points):
                    raise HostError(409, "STALE_VIEW",
                                    "target outside base_shot region")
        fresh = self._current_frame(adapter, gen, sess["epoch"])
        if base.frame_number is not None \
                and fresh.number == base.frame_number:
            return base  # same daemon frame: same picture, no diff
        try:
            from desklib.imaging import ImagingUnavailable
        except ImportError as e:
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            "imaging import failed",
                            reason=reason_for_error(e)) from None
        base_frame = Frame(base.frame_number, base.epoch, base.data,
                           base.sha256)
        full_needed = coord_index is None or any(
            op["op"] in ("key", "type") for op in ops[:coord_index])
        checks = []  # (label, box_base, box_fresh, threshold)
        if full_needed:
            if base.region is None:
                checks.append(("full frame", None, None,
                               STALE_FULL_FRACTION))
            else:
                rx, ry, rw, rh = base.region
                checks.append(("full frame", (0, 0, rw, rh),
                               (rx, ry, rx + rw, ry + rh),
                               STALE_FULL_FRACTION))
        if target is not None:
            if base.region is not None:
                rx, ry, rw, rh = base.region
                size = min(STALE_PATCH, rw, rh)
                x0 = min(max(rx, target[0] - size // 2), rx + rw - size)
                y0 = min(max(ry, target[1] - size // 2), ry + rh - size)
                checks.append(("patch", (x0 - rx, y0 - ry,
                                         x0 - rx + size, y0 - ry + size),
                               (x0, y0, x0 + size, y0 + size),
                               STALE_FRACTION))
            else:
                size = min(STALE_PATCH, self.cfg.width, self.cfg.height)
                x0 = min(max(0, target[0] - size // 2),
                         self.cfg.width - size)
                y0 = min(max(0, target[1] - size // 2),
                         self.cfg.height - size)
                box = (x0, y0, x0 + size, y0 + size)
                checks.append(("patch", box, box, STALE_FRACTION))
        try:
            with self._timed("decode"):
                for label, box_base, box_fresh, threshold in checks:
                    frac = base_frame.diff_fraction(
                        fresh, box_self=box_base, box_other=box_fresh)
                    if frac > threshold:
                        raise HostError(
                            409, "STALE_VIEW",
                            f"{label} changed {frac:.1%} since base_shot")
        except ImagingUnavailable as e:
            if reason_for_error(e) != "PILLOW_MISSING":
                # Corrupt fresh or base frame: neither may be served
                # again (frame store / shot cache), or every retry
                # fails the same way instead of recapturing/re-planning.
                self.frames.evict(fresh)
                self.cache.delete(base.shot_id)
            self._note_error("IMAGING_UNAVAILABLE", reason_for_error(e), e)
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            reason=reason_for_error(e)) from None
        return base

    def _settle(self, settle_ms, gen, adapter, lease):
        """Settle before the post-shot (U5): wait up to 300ms for a
        frame newer than the one held when settling starts, then
        until 150ms with no newer frame, never past settle_ms.
        Returns an error code if STOP/session-loss/lease-end cut it
        short (input already ran; the outcome must still return),
        else None. No frame number = cannot settle, post-shot now."""
        if settle_ms <= 0:
            return None
        frame_number = getattr(adapter, "frame_number", None)
        try:
            current = frame_number() if frame_number else None
        except Exception:
            current = None
        if not isinstance(current, int) or isinstance(current, bool):
            return None
        start = self._monotonic()
        deadline = start + settle_ms / 1000.0
        first_deadline = min(deadline, start + 0.300)
        last_change = start
        seen_new = False
        for _ in range(200):
            now = self._monotonic()
            if self._cancel.is_set() or self.gw.leases.killed:
                return "STOPPED"
            if not self._lease_current(lease["lease_id"]):
                return "LEASE_EXPIRED"
            if seen_new and now - last_change >= 0.150:
                return None
            if not seen_new and now >= first_deadline:
                return None  # 300ms with no new frame is already quiet
            if now >= deadline:
                return None
            limit = first_deadline if not seen_new else min(
                deadline, last_change + 0.150)
            slice_ms = max(1.0, (limit - now) * 1000)
            wait_started = self._monotonic()
            try:
                number = self._wait_slice(adapter, current, slice_ms, gen)
            except HostError as e:
                return e.code
            if number is not None and number > current:
                current = number
                seen_new = True
                last_change = self._monotonic()
                if last_change - wait_started < 0.005:
                    # Instant newer frame every call (fake/buggy
                    # adapter): pace instead of spinning children.
                    time.sleep(0.01)
        return None

    def _prevalidate_expect(self, doc, sess, base):
        """Resolve and pin every expect reference BEFORE any input
        (U7/U8 review): a missing/wrong-epoch/out-of-region/corrupt
        reference at op i must not send ops 0..i-1 first, and a
        reference evicted/acked/expired mid-batch must not fail an
        expect that was valid at batch start. Returns
        (pinned, error_code, error_index); pinned maps op index to
        (Shot, decoded Frame) held for the batch duration."""
        from desklib.imaging import ImagingUnavailable
        pinned = {}
        for index, op in enumerate(doc["ops"]):
            if op["op"] != "expect":
                continue
            ref = base if not op.get("shot") \
                else self.cache.get(op["shot"])
            if ref is None or ref.epoch != sess["epoch"]:
                return pinned, "EXPECT_FAILED", index
            if ref.region is not None:
                rx, ry, rw, rh = ref.region
                if op["x"] < rx or op["y"] < ry \
                        or op["x"] + op["w"] > rx + rw \
                        or op["y"] + op["h"] > ry + rh:
                    return pinned, "EXPECT_FAILED", index
            frame = Frame(ref.frame_number, sess["epoch"], ref.data,
                          ref.sha256)
            try:
                with self._timed("decode"):
                    frame.grey()
            except ImagingUnavailable as e:
                if reason_for_error(e) == "PILLOW_MISSING":
                    return pinned, "IMAGING_UNAVAILABLE", index
                self.cache.delete(ref.shot_id)
                self._note_error("FRAME_UNREADABLE",
                                 reason_for_error(e), e)
                return pinned, "FRAME_UNREADABLE", index
            pinned[index] = (ref, frame)
        return pinned, None, None

    def _batch_locked(self, doc, lease, sess, ctx=None, detail=False):
        from desklib.adapter import InputNotSent
        from desklib.adapter import PolicyError as AdapterPolicyError
        from desklib.batch import redacted_batch_summary
        from desklib.imaging import ImagingUnavailable
        gen, adapter = self._gen, self._adapter
        self._last_input_frame = None
        base = self._stale_check(doc, sess, gen, adapter)  # zero input if stale
        # Intent audit BEFORE any input; failure is fail-closed.
        intent = {"ops": redacted_batch_summary(doc),
                  "base_shot": base.shot_id,
                  "base_sha256": base.sha256, "epoch": sess["epoch"],
                  "lease_id": lease["lease_id"]}
        if doc.get("batch_id"):
            intent["batch_id"] = doc["batch_id"]
        self.gw.audit.append("batch_intent", intent)
        if ctx is not None:
            ctx.update(intent=True, epoch=sess["epoch"])
        started = self._monotonic()
        deadline = started + BATCH_DEADLINE_S
        completed, error, typed_chars = 0, None, None
        op_index, op_ms = None, []
        attempted = False
        pinned_expect, pre_error, pre_index = \
            self._prevalidate_expect(doc, sess, base)
        ops_to_run = [] if pre_error is not None else doc["ops"]
        for index, op in enumerate(ops_to_run):
            attempted = False
            if self._cancel.is_set() or self.gw.leases.killed:
                error = "STOPPED"
                break
            if not self._lease_current(lease["lease_id"]):
                error = "LEASE_EXPIRED"
                break
            if self._monotonic() > deadline:
                error = "BATCH_DEADLINE"
                break
            # Per-op sent reset at the seam (the real adapter also
            # resets at each public op). An adapter without `sent`
            # counts as sent below: unknown, never refused.
            if hasattr(adapter, "sent"):
                try:
                    adapter.sent = False
                except Exception:
                    pass
            op_started = time.monotonic()
            attempted = True
            try:
                if op["op"] in ("move", "click", "drag", "scroll",
                                "type", "key") and next(
                        (later["op"] for later in doc["ops"][index + 1:]
                         if later["op"] in ("wait_change", "move",
                                            "click", "drag", "scroll",
                                            "type", "key")),
                        None) == "wait_change":
                    # wait_change's reference (U4 review): refresh to
                    # the frame current before THIS input -- the last
                    # input before the wait -- not whatever stale
                    # frame the store happened to hold from before an
                    # earlier input. Only when a wait_change follows
                    # before the next input, so ordinary batches pay
                    # no extra capture (frame-store reuse when the
                    # number has not moved). A refresh failure is
                    # SESSION_LOST before this op sends anything.
                    self._last_input_frame = self._current_frame(
                        adapter, gen, sess["epoch"])
                self._run_op(op, deadline, gen, adapter, sess["epoch"],
                             base_shot_id=doc["base_shot"],
                             pinned_expect=pinned_expect.get(index))
            except _WaitTimeout:
                error = "WAIT_TIMEOUT"
                break
            except HostError as e:
                error = e.code
                break
            except ImagingUnavailable as e:
                # Before PolicyError: ImagingUnavailable subclasses it.
                # An undecodable frame in a wait is not failed input:
                # stop the batch, keep session and lease (U1).
                if self._stopped(gen):
                    error = "STOPPED"
                else:
                    error = "FRAME_UNREADABLE"
                    self._note_error(error, reason_for_error(e), e)
                break
            except InputNotSent as e:
                # Typed daemon refusal (U7): the message was not
                # queued. OP_NOT_SENT only if nothing in the op was
                # accepted, OP_PARTIAL if earlier messages landed,
                # TYPE_PARTIAL for type with its character count
                # (U7/U8 review per-op accounting). Stop the batch,
                # keep session/lease.
                if self._stopped(gen):
                    error = "STOPPED"
                else:
                    error = e.code
                    if error == "OP_NOT_SENT" and getattr(
                            e, "accepted", 0):
                        error = "OP_PARTIAL"
                    typed_chars = getattr(e, "typed_chars", None)
                    self._note_error(error, reason_for_error(e), e)
                break
            except AdapterPolicyError as e:
                if self._stopped(gen):
                    error = "STOPPED"
                elif getattr(adapter, "sent", True) is False:
                    # Refused before any input was sent: stop the
                    # batch, keep session and lease (U1).
                    error = "OP_REFUSED"
                    self._note_error(error, reason_for_error(e), e)
                else:
                    error = "OUTCOME_UNKNOWN"
                    self._note_error(error, reason_for_error(e), e)
                    self._lost("input_failed", gen=gen, adapter=adapter)
                break
            except Exception as e:
                if self._stopped(gen):
                    error = "STOPPED"  # STOP killed the op; teardown owns state
                else:
                    # Timed-out/failed input: outcome unknown, untrusted.
                    error = "OUTCOME_UNKNOWN"
                    self._note_error(error, reason_for_error(e), e)
                    self._lost("input_failed", gen=gen, adapter=adapter)
                break
            op_ms.append(int((time.monotonic() - op_started) * 1000))
            completed += 1
            self.gw.leases.touch("host")
        else:
            index = len(ops_to_run)
        if pre_error is not None:
            error, op_index = pre_error, pre_index
        elif error is not None:
            op_index = index
            # The failed op's time counts too (attempted ops only).
            if attempted and len(op_ms) == completed:
                op_ms.append(int((time.monotonic() - op_started) * 1000))
        if ctx is not None:
            ctx.update(completed_ops=completed, error=error,
                       op_index=op_index, op_ms=list(op_ms))
        # Settle (U5) when input ran and the last op was not a wait:
        # the post-shot should show the UI after it reacts, not the
        # frame from before it did. Skipped on OUTCOME_UNKNOWN (the
        # session is being torn down) and settle_ms=0.
        if error != "OUTCOME_UNKNOWN" and completed > 0 \
                and doc["ops"][-1]["op"] not in ("wait_change", "wait_stable",
                                                 "expect") \
                and self._adapter is adapter \
                and self.gw.sessions.get("host")["state"] == "READY":
            # Cap settle by the batch deadline and isolate its
            # failures (U5/U6 review): settle is a best-effort wait
            # for the post-shot, never a reason to lose the batch
            # result or its outcome audit after input already ran.
            remaining_ms = max(
                0, int((deadline - self._monotonic()) * 1000))
            try:
                settle_error = self._settle(
                    min(doc.get("settle_ms", DEFAULT_SETTLE_MS),
                        remaining_ms), gen, adapter, lease)
            except Exception as e:
                self._note_error("SETTLE_FAILED", reason_for_error(e), e)
                settle_error = None
            if settle_error is not None and error is None:
                error = settle_error
                op_index = len(doc["ops"]) - 1
            if ctx is not None:
                ctx.update(error=error, op_index=op_index)
        shot_id = shot_sha = None
        if error != "OUTCOME_UNKNOWN" and self._adapter is not None \
                and self.gw.sessions.get("host")["state"] == "READY":
            try:
                shot = self._screenshot_locked(lease, sess, None)
                shot_id, shot_sha = shot.shot_id, shot.sha256
            except HostError:
                pass  # lease may have ended mid-batch: SHOT_GONE is correct
        result = {"completed_ops": completed, "error": error,
                  "shot_id": shot_id, "shot_sha256": shot_sha,
                  "epoch": sess["epoch"]}
        if typed_chars is not None:
            result["typed_chars"] = typed_chars
        if detail:
            result.update(op_index=op_index, op_ms=op_ms)
            if doc.get("batch_id"):
                result["batch_id"] = doc["batch_id"]
        if ctx is not None:
            ctx["result"] = {**result, "op_index": op_index,
                             "op_ms": op_ms}
        outcome_audit = {
            "completed_ops": completed, "error": error, "shot_id": shot_id,
            "shot_sha256": shot_sha, "epoch": sess["epoch"],
            "lease_id": lease["lease_id"],
            "duration_ms": int((self._monotonic() - started) * 1000)}
        if typed_chars is not None:
            outcome_audit["typed_chars"] = typed_chars
        if doc.get("batch_id"):
            outcome_audit["batch_id"] = doc["batch_id"]
        self.gw.audit.append("batch_outcome", outcome_audit)
        return result

    def _run_op(self, op, deadline, gen=None, adapter=None, epoch=None,
                base_shot_id=None, pinned_expect=None):
        a, kind = adapter if adapter is not None else self._adapter, op["op"]
        if a is None:
            raise HostError(409, "STOPPED")
        if kind == "move":
            a.move(op["x"], op["y"])
        elif kind == "click":
            a.click(op["x"], op["y"], op["button"], op["count"],
                    mods=op.get("mods", ()))
        elif kind == "drag":
            a.drag(op["x"], op["y"], op["x2"], op["y2"],
                   mods=op.get("mods", ()), steps=op.get("steps", 10))
        elif kind == "scroll":
            a.scroll(op["x"], op["y"], op["dx"], op["dy"])
        elif kind == "type":
            a.type_text(op["text"])
        elif kind == "key":
            a.key(op["chord"])
        elif kind == "wait_change":
            if not self._wait(op["timeout_ms"], deadline, stable=False,
                              gen=gen, adapter=a, epoch=epoch):
                raise _WaitTimeout()
        elif kind == "wait_stable":
            if not self._wait(op["timeout_ms"], deadline, stable=True,
                              quiet_ms=op["quiet_ms"],
                              gen=gen, adapter=a, epoch=epoch):
                raise _WaitTimeout()
        elif kind == "expect":
            self._expect(op, deadline, gen, a, epoch, base_shot_id,
                         pinned_expect=pinned_expect)

    def _expect(self, op, deadline, gen, adapter, epoch, base_shot_id,
                pinned_expect=None):
        """expect (U8): wait until a full-frame region matches the
        same region of a cached shot (op shot, default the batch
        base) within max_diff_pct, else EXPECT_FAILED. Sends no
        input; the reference must be same-epoch. A region reference
        shot must contain the expect region (offset-adjusted)."""
        from desklib.imaging import ImagingUnavailable
        ref_id = op.get("shot") or base_shot_id
        if pinned_expect is not None:
            ref, ref_frame = pinned_expect
        else:
            ref = self.cache.get(ref_id) if ref_id else None
            ref_frame = None
        if ref is None or ref.epoch != epoch:
            raise HostError(409, "EXPECT_FAILED")
        x, y, w, h = op["x"], op["y"], op["w"], op["h"]
        box = (x, y, x + w, y + h)
        if ref.region is None:
            ref_box = box
        else:
            rx, ry, rw, rh = ref.region
            if x < rx or y < ry or x + w > rx + rw or y + h > ry + rh:
                raise HostError(409, "EXPECT_FAILED")
            ref_box = (x - rx, y - ry, x - rx + w, y - ry + h)
        if ref_frame is None:
            ref_frame = Frame(ref.frame_number, epoch, ref.data)
        end = min(deadline,
                  self._monotonic() + op["timeout_ms"] / 1000.0)
        while True:
            if self._cancel.is_set():
                raise HostError(409, "STOPPED")
            cur = self._current_frame(adapter, gen, epoch)
            try:
                with self._timed("decode"):
                    diff = ref_frame.diff_fraction(
                        cur, box_self=ref_box, box_other=box)
            except ImagingUnavailable:
                # Corrupt fresh or reference frame: evict/delete so
                # it is never served again; host loop reports
                # FRAME_UNREADABLE and keeps the lease (U1).
                self.frames.evict(cur)
                self.cache.delete(ref_id)
                raise
            if diff * 100.0 <= op["max_diff_pct"]:
                return
            now = self._monotonic()
            if now >= end:
                raise HostError(409, "EXPECT_FAILED")
            self._wait_slice(adapter, cur.number,
                             min(250.0, (end - now) * 1000), gen)

    def _wait_slice(self, adapter, after_number, slice_ms, gen):
        """Block up to slice_ms for a newer frame. STOP never queues:
        slices are <=250ms and cancel kills the wait child, so a wait
        returns promptly after STOP. Session-ended raises SESSION_LOST
        (lease revoked, as a failed capture would)."""
        if self._cancel.is_set():
            raise HostError(409, "STOPPED")
        wait_after = getattr(adapter, "wait_frame_after", None)
        if after_number is None or wait_after is None:
            self.sleep(slice_ms / 1000.0)
            return None
        started = self._monotonic()
        try:
            number = wait_after(after_number, int(slice_ms))
        except HostError:
            raise
        except Exception as e:
            if gen is not None and self._stopped(gen):
                raise HostError(409, "STOPPED") from None
            reason = reason_for_error(e)
            self._note_error("SESSION_LOST", reason, e)
            self._lost("wait_failed", gen=gen, adapter=adapter)
            raise HostError(502, "SESSION_LOST", type(e).__name__,
                            reason=reason) from None
        elapsed = self._monotonic() - started
        # Pace every wait poll to at least WAIT_PACE_MS (U4 review):
        # a timeout slice paces to the whole slice, and a newer frame
        # arriving instantly (caret blink, video, fake) paces to
        # 150ms instead of spinning capture+diff+child processes as
        # fast as the daemon can answer. The caller captures after
        # the pace, so frames arriving during it are still seen.
        pace_s = slice_ms / 1000.0 if number is None else min(
            WAIT_PACE_MS, slice_ms) / 1000.0
        if elapsed < pace_s:
            self.sleep(pace_s - elapsed)
        if self._cancel.is_set():
            raise HostError(409, "STOPPED")
        return number

    def _wait(self, timeout_ms, deadline, stable, quiet_ms=0,
              gen=None, adapter=None, epoch=None):
        """Wait on frame numbers (U4). wait_change compares against
        the frame refreshed before the most recent input, so a UI
        that already reacted to the click counts (probe A); on
        success the reference is consumed/refreshed to the frame
        that satisfied it, so a second wait_change waits for the
        NEXT change instead of re-passing on the same one (U4
        review). wait_stable: quiet means no frame differing by
        >0.1% from the anchor frame at the start of the quiet
        period (a blinking caret does not reset it, but slow drift
        in <=0.1% steps accumulates against the anchor and does --
        U4 review: comparing only with the previous frame let drift
        pass as stable). Compared frames are discarded, never
        cached as shots."""
        end = min(deadline, self._monotonic() + timeout_ms / 1000.0)
        if stable:
            anchor = self._current_frame(adapter, gen, epoch)
            with self._timed("decode"):
                anchor.grey()  # undecodable frame: FRAME_UNREADABLE (U1)
            last = anchor
            stable_since = self._monotonic()
            while True:
                if self._cancel.is_set():
                    raise HostError(409, "STOPPED")
                now = self._monotonic()
                if (now - stable_since) * 1000 >= quiet_ms:
                    return True
                if now >= end:
                    return False
                slice_ms = min(250.0, (end - now) * 1000,
                               quiet_ms - (now - stable_since) * 1000)
                self._wait_slice(adapter, last.number,
                                 max(1.0, slice_ms), gen)
                cur = self._current_frame(adapter, gen, epoch)
                if cur.number is not None and cur.number == last.number:
                    continue  # no newer frame: quiet keeps accruing
                last = cur
                with self._timed("decode"):
                    changed = anchor.diff_fraction(cur) > 0.001
                if changed:
                    anchor = cur
                    stable_since = self._monotonic()
        reference = self._last_input_frame
        if reference is None or reference.epoch != epoch:
            reference = self._current_frame(adapter, gen, epoch)
        while True:
            if self._cancel.is_set():
                raise HostError(409, "STOPPED")
            cur = self._current_frame(adapter, gen, epoch)
            if not (cur.number is not None
                    and cur.number == reference.number):
                with self._timed("decode"):
                    if reference.diff_fraction(cur) > 0.001:
                        self._last_input_frame = cur  # consume/refresh
                        return True
            now = self._monotonic()
            if now >= end:
                return False
            self._wait_slice(adapter, cur.number,
                             min(250.0, (end - now) * 1000), gen)

    # -- owner live view ---------------------------------------------------------
    def live_frame(self):
        """JPEG frame, try-lock: viewing never delays input or STOP.
        If the op lock is taken, serve the stored frame instead of
        BUSY (U4, probe C) -- the owner watching must not block the
        agent, and the agent must not block the owner. STOP
        mid-capture/encode drops the frame and does not resurrect the
        view for a dead lease (review B2)."""
        self._require_enabled()
        lease = self.gw.leases.get("host")
        sess = self.gw.sessions.get("host")
        gen, adapter = self._gen, self._adapter
        if lease is None or lease.get("suspended") \
                or sess["state"] != "READY" or adapter is None:
            raise HostError(409, "NO_ACTIVE_SESSION")
        if self._acquire_op_lock():
            try:
                data = self._current_frame(adapter, gen,
                                           sess["epoch"]).png
            finally:
                self._op_lock.release()
        else:
            stored = self.frames.peek()
            if stored is None or stored.epoch != sess["epoch"]:
                raise HostError(409, "BUSY")
            data = stored.png
        try:
            from desklib.imaging import ImagingUnavailable, jpeg_frame
        except ImportError as e:
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            "imaging import failed",
                            reason=reason_for_error(e)) from None
        try:
            with self._timed("encode"):  # PNG decode + JPEG encode
                jpeg = jpeg_frame(data, max_width=1280, quality=70)
        except ImagingUnavailable as e:
            raise HostError(501, "IMAGING_UNAVAILABLE",
                            reason=reason_for_error(e)) from None
        if self._stopped(gen) or not self._lease_current(lease["lease_id"]):
            raise HostError(409, "NO_ACTIVE_SESSION")
        with self._state_lock:
            sess_now = self.gw.sessions.get("host")
            if self._stopped(gen) or self._adapter is not adapter \
                    or sess_now != {"state": "READY", "epoch": sess["epoch"]}:
                raise HostError(409, "NO_ACTIVE_SESSION")
            if self._view is None or self._view["lease_id"] != lease["lease_id"] \
                    or self._view["epoch"] != sess["epoch"]:
                self._view = {"lease_id": lease["lease_id"],
                              "epoch": sess["epoch"], "frames": 0,
                              "started": self.clock()}
                try:
                    self.gw.audit.append("view_start", {
                        "lease_id": lease["lease_id"], "epoch": sess["epoch"]})
                except Exception:
                    self._view = None
                    raise
            self._view["frames"] += 1
        # Live-view frames are NOT activity (U10 corrected): idle
        # closes the session and suspends the lease even while
        # the owner watches. Status polling likewise never
        # touches the idle timer (U2).
        return jpeg

    def _end_view(self, view):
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
