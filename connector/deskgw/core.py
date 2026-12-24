"""deskgw U2 core: leases, sessions, audit hash-chain, lr-write grants.

No network except local ctl socket (ctl.py). No deployment side effects.
All time via injectable clock (unix seconds float).
"""
import base64
import hashlib
import json
import os
import secrets
import threading
import time

from .ed25519 import Ed25519Signer

SCOPES = ("lr-read", "lr-write", "lr-write-test", "host")  # vm deleted (direct desklib), host merged+disabled (deferred)
LEASE_SCOPES = frozenset({"lr-write"})
DISABLED_SCOPES = frozenset({"host"})
DEFAULT_MINUTES = 30
MAX_MINUTES = 60
MAX_MINUTES_BY_SCOPE = {"host-view": 60, "host-control": 60, "lr-write": 480}  # real-catalog lease up to 8h (v3)
IDLE_SECONDS = 600
LR_WRITE_OPS = frozenset({"develop-apply", "restore", "export"})
LR_TEST_OPS = LR_WRITE_OPS | {"start-test"}
LR_READ_OPS = frozenset({"status", "search", "preview", "develop-plan"})


class PolicyError(Exception):
    pass


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class AuditLog:
    """Append-only JSONL hash chain. Hash covers seq/ts/event/data/prev."""

    def __init__(self, path, clock=time.time):
        self.path = path
        self.clock = clock
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = "0" * 64
        if path and os.path.exists(path):
            ok, seq, prev = self.verify(path)
            if not ok:
                raise PolicyError("audit chain verification failed on open")
            self._seq, self._prev = seq, prev

    @property
    def head(self):
        return self._prev

    def append(self, event, data=None):
        with self._lock:
            rec = {"seq": self._seq + 1, "ts": int(self.clock()),
                   "event": event, "data": data or {}, "prev": self._prev}
            rec["hash"] = hashlib.sha256(_canon(rec)).hexdigest()
            if self.path:
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, _canon(rec) + b"\n")
                    os.fsync(fd)
                finally:
                    os.close(fd)
            self._seq, self._prev = rec["seq"], rec["hash"]
            return rec

    @staticmethod
    def verify(path):
        seq, prev = 0, "0" * 64
        with open(path, "rb") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    return False, seq, prev
                h = rec.pop("hash", None)
                if rec.get("seq") != seq + 1 or rec.get("prev") != prev:
                    return False, seq, prev
                if hashlib.sha256(_canon(rec)).hexdigest() != h:
                    return False, seq, prev
                seq, prev = rec["seq"], h
        return True, seq, prev


class LeaseManager:
    def __init__(self, audit, clock=time.time):
        self.audit, self.clock = audit, clock
        self._lock = threading.RLock()
        self._leases = {}  # scope -> {expires,last_used,reason,armed_at}
        self.killed = False

    def arm(self, scope, minutes=DEFAULT_MINUTES, reason=""):
        if scope in DISABLED_SCOPES:
            raise PolicyError(f"scope {scope!r} disabled (host RDP deferred)")
        if scope not in LEASE_SCOPES:
            raise PolicyError(f"scope {scope!r} does not take a lease")
        max_minutes = MAX_MINUTES_BY_SCOPE.get(scope, MAX_MINUTES)
        if not isinstance(minutes, int) or isinstance(minutes, bool) \
                or not (1 <= minutes <= max_minutes):
            raise PolicyError(f"minutes must be 1..{max_minutes}")
        with self._lock:
            if self.killed:
                raise PolicyError("kill switch active")
            self._sweep_locked()
            if scope in self._leases:
                raise PolicyError("lease already active; no renewal")
            now = self.clock()
            self._leases[scope] = {"armed_at": now, "expires": now + minutes * 60,
                                   "last_used": now, "reason": str(reason)[:200]}
            self.audit.append("lease_arm", {"scope": scope, "minutes": minutes})
            return dict(self._leases[scope])

    def _sweep_locked(self):
        now = self.clock()
        for scope in list(self._leases):
            l = self._leases[scope]
            if now >= l["expires"]:
                del self._leases[scope]
                self.audit.append("lease_expire", {"scope": scope})
            elif scope != "lr-write" and now - l["last_used"] >= IDLE_SECONDS:
                del self._leases[scope]
                self.audit.append("lease_idle_revoke", {"scope": scope})

    def active(self, scope):
        with self._lock:
            self._sweep_locked()
            return scope in self._leases

    def require(self, scope):
        """Authorize + touch idle timer. Raises PolicyError if not leased."""
        if scope not in LEASE_SCOPES:
            return
        with self._lock:
            self._sweep_locked()
            if scope not in self._leases:
                self.audit.append("lease_denied", {"scope": scope})
                raise PolicyError(f"no active {scope} lease")
            self._leases[scope]["last_used"] = self.clock()

    def require_any(self, scopes):
        """Authorize if any scope leased."""
        with self._lock:
            self._sweep_locked()
            for scope in scopes:
                if scope in self._leases:
                    self._leases[scope]["last_used"] = self.clock()
                    return scope
            self.audit.append("lease_denied", {"scopes": list(scopes)})
            raise PolicyError(f"no active lease for any of {list(scopes)}")

    def revoke(self, scope, why="revoke"):
        with self._lock:
            if self._leases.pop(scope, None) is not None:
                self.audit.append("lease_revoke", {"scope": scope, "why": why})

    def revoke_host(self, why="disconnect"):
        self.revoke("host", why)

    def kill(self):
        with self._lock:
            self.killed = True
            scopes = list(self._leases)
            self._leases.clear()
            self.audit.append("kill", {"revoked": scopes})

    def clear_kill(self):
        with self._lock:
            self.killed = False
            self.audit.append("kill_clear", {})

    def status(self):
        with self._lock:
            self._sweep_locked()
            now = self.clock()
            return {"killed": self.killed,
                    "leases": {s: {"expires_in": int(l["expires"] - now),
                                   "idle_in": int(IDLE_SECONDS - (now - l["last_used"]))}
                               for s, l in self._leases.items()}}


class SessionManager:
    """Per-target desktop session: CLOSED->CONNECTING->READY->LOST->CLOSED."""

    STATES = ("CLOSED", "CONNECTING", "READY", "LOST")

    def __init__(self, audit, leases, clock=time.time):
        self.audit, self.leases, self.clock = audit, leases, clock
        self._lock = threading.RLock()
        self._s = {}  # target -> {state, epoch}

    def _get(self, target):
        return self._s.setdefault(target, {"state": "CLOSED", "epoch": 0})

    def open(self, target):
        if target != "host":
            raise PolicyError(f"unknown target {target!r} (vm is direct desklib, not deskgw)")
        raise PolicyError("host desktop disabled (deferred)")
        with self._lock:
            s = self._get(target)
            if s["state"] not in ("CLOSED", "LOST"):
                raise PolicyError(f"session {target} is {s['state']}")
            s["state"] = "CONNECTING"
            s["epoch"] += 1
            self.audit.append("session_open", {"target": target, "epoch": s["epoch"]})
            return dict(s)

    def ready(self, target):
        with self._lock:
            s = self._get(target)
            if s["state"] != "CONNECTING":
                raise PolicyError("ready only from CONNECTING")
            s["state"] = "READY"
            return dict(s)

    def close(self, target, why="close"):
        with self._lock:
            s = self._get(target)
            s["state"] = "CLOSED"
            self.audit.append("session_close", {"target": target, "why": why})
            return dict(s)

    def lost(self, target):
        """Unexpected disconnect: host lease ends, never auto-reconnect."""
        with self._lock:
            s = self._get(target)
            s["state"] = "LOST"
            self.audit.append("session_lost", {"target": target})
            if target == "host":
                self.leases.revoke_host("disconnect")
            return dict(s)

    def status(self):
        with self._lock:
            return {t: dict(s) for t, s in self._s.items()}


class GrantIssuer:
    """Signs lr-write grants per lrcrelay/GRANT.md v1, lease-gated."""

    def __init__(self, signer: Ed25519Signer, leases, audit, clock=time.time):
        self.signer, self.leases, self.audit, self.clock = signer, leases, audit, clock

    @property
    def public_key_hex(self):
        return self.signer.public_key.hex()

    def issue(self, op, body: bytes, scope="lr-write") -> str:
        if scope == "lr-write-test":
            # Auto-issued, no lease/human: relay binds it to test catalog only.
            if op not in LR_TEST_OPS:
                raise PolicyError(f"op {op!r} is not an lr-write-test op")
            if self.leases.killed:
                raise PolicyError("kill switch active")
        elif scope == "lr-write":
            if op not in LR_WRITE_OPS:
                raise PolicyError(f"op {op!r} is not an lr-write op")
            self.leases.require("lr-write")
        else:
            raise PolicyError(f"unknown grant scope {scope!r}")
        now = int(self.clock())
        payload = {"v": 1, "scope": scope, "op": op,
                   "body_sha256": hashlib.sha256(body).hexdigest(),
                   "nonce": secrets.token_hex(16), "iat": now, "exp": now + 60}
        p64 = base64.urlsafe_b64encode(_canon(payload)).rstrip(b"=").decode()
        sig = self.signer.sign(f"lrcrelay-grant-v1.{p64}".encode())
        s64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
        self.audit.append("grant_issue", {"op": op, "scope": scope, "nonce": payload["nonce"]})
        return f"{p64}.{s64}"


class Gateway:
    """Facade U4 HTTP layer will call. Authorization decisions only here."""

    def __init__(self, audit_path=None, signer=None, clock=time.time):
        self.audit = AuditLog(audit_path, clock)
        self.leases = LeaseManager(self.audit, clock)
        self.sessions = SessionManager(self.audit, self.leases, clock)
        self.grants = GrantIssuer(signer, self.leases, self.audit, clock) if signer else None

    def authorize_desktop(self, target, input_op=False):
        raise PolicyError("desktop via deskgw disabled: vm direct desklib, host deferred")

    def authorize_lr(self, op, body=b"", catalog_kind="real"):
        """Returns grant header for writes, None for reads.

        catalog_kind="test": auto lr-write-test grant, no lease (relay
        refuses it on real catalog). "real": leased lr-write grant.
        start-test is test-only by construction.
        """
        if op in LR_READ_OPS:
            return None
        if op == "start-test":
            catalog_kind = "test"
        if op in LR_TEST_OPS:
            if catalog_kind not in ("test", "real"):
                raise PolicyError(f"unknown catalog_kind {catalog_kind!r}")
            if self.grants is None:
                raise PolicyError("grant signer not configured")
            scope = "lr-write-test" if catalog_kind == "test" else "lr-write"
            return self.grants.issue(op, body, scope=scope)
        raise PolicyError(f"op {op!r} not implemented")

    def kill(self):
        self.leases.kill()
        for t in list(self.sessions.status()):
            self.sessions.close(t, "kill")

    def status(self):
        return {"leases": self.leases.status(), "sessions": self.sessions.status(),
                "audit_head": self.audit.head}
