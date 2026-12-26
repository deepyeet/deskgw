"""deskgw core: leases, sessions, audit hash-chain, lr-write grants.

Host scope (DESIGN-RDP.md): one `host` lease, mode view|control chosen at
arm time, disabled unless the gateway is constructed with host_enabled=True
(config host_rdp.enabled; default false = previous behaviour). Escalation is
revoke + re-arm, never in place. Expiry/idle are enforced proactively by a
timer thread (start_timer) whose sweep invokes lease-end callbacks so a live
host session is torn down even if the agent stops calling.

No network except local ctl socket (ctl.py). All time via injectable clock.
"""
import base64
import hashlib
import json
import os
import secrets
import threading
import time

from .ed25519 import Ed25519Signer

SCOPES = ("lr-read", "lr-write", "lr-write-test", "host")
LEASE_SCOPES = frozenset({"lr-write", "host"})
HOST_MODES = ("view", "control")
DEFAULT_MINUTES = 30
# Host lease ceiling: owner-configurable via host_rdp.lease_max_minutes
# (Ansible deskgw_host_rdp_lease_max_minutes), default 60, hard ceiling
# 480 (8h, matching lr-write). Raising the configured max is an owner
# config decision; the code ceiling only bounds it.
HOST_MAX_MINUTES_CEILING = 480
HOST_DEFAULT_MAX_MINUTES = 60
MAX_MINUTES = 60
# Host entry is the ceiling only; arm() uses the configured
# host_max_minutes for host scope, never this dict.
MAX_MINUTES_BY_SCOPE = {"host": HOST_MAX_MINUTES_CEILING,
                        "lr-write": 480}  # lr real lease up to 8h (v3)
IDLE_SECONDS = 600
IDLE_EXEMPT = frozenset({"lr-write"})  # host is NOT idle-exempt (DESIGN-RDP s2)
LR_WRITE_OPS = frozenset({"develop-apply", "restore", "export"})
LR_TEST_OPS = LR_WRITE_OPS | {"start-test"}
LR_READ_OPS = frozenset({"status", "search", "preview", "develop-plan"})

# Per-event audit data allowlist (DESIGN-RDP s9/F9): a caller cannot smuggle
# typed text, image bytes, paths, or secrets into the chain. Unknown event
# or unknown field raises PolicyError before anything is written.
AUDIT_SCHEMA = {
    "lease_arm": {"scope", "mode", "minutes", "reason", "lease_id",
                  "source"},
    "session_idle_close": {"scope", "mode", "lease_id"},
    "lease_expire": {"scope", "mode", "lease_id"},
    "lease_idle_revoke": {"scope", "mode", "lease_id"},
    "lease_revoke": {"scope", "mode", "lease_id", "why"},
    "lease_denied": {"scope", "scopes", "mode"},
    "kill": {"revoked"},
    "kill_clear": set(),
    "stop": {"scope", "source", "lease_id"},
    "session_open": {"target", "epoch", "mode", "lease_id"},
    "session_ready": {"target", "epoch"},
    "session_close": {"target", "epoch", "why"},
    "session_lost": {"target", "epoch", "why"},
    "daemon_kill": {"target", "epoch"},
    "screenshot": {"shot_id", "sha256", "bytes", "region", "epoch", "lease_id"},
    "batch_intent": {"ops", "base_shot", "base_sha256", "epoch", "lease_id",
                     "batch_id"},
    "batch_outcome": {"completed_ops", "error", "shot_id", "shot_sha256",
                      "epoch", "lease_id", "duration_ms", "batch_id",
                      "typed_chars"},
    "view_start": {"lease_id", "epoch"},
    "view_stop": {"lease_id", "epoch", "frames", "duration_ms"},
    "credential_provisioned": {"version"},
    "credential_rotated": {"version"},
    "host_config_refused": {"reason"},
    "auth_failure": {"count", "surface"},
    "session_request": {"mode", "minutes", "reason"},
    "owner_enroll": {"credential_id_sha256"},
    "owner_login": {"credential_id_sha256"},
    "grant_issue": {"op", "scope", "nonce"},
    "lr_op": {"op", "status", "body_sha256", "grant"},
}


class PolicyError(Exception):
    pass


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class AuditLog:
    """Append-only JSONL hash chain. Hash covers seq/ts/event/data/prev.

    Durability (U9): an append returns only after the whole record
    is written (write loop, never a short os.write) and fsynced,
    plus a parent-directory fsync when the file is created, so a
    crash cannot lose an intent the caller acted on or the file
    entry itself. A failed append rolls the file back to its prior
    length; if rollback itself fails the log is marked broken and
    refuses further appends rather than compounding a torn chain.
    On open, a torn final record (crash mid-append: invalid bytes
    with no trailing newline, never acknowledged to a caller) is
    truncated and fsynced, as are blank line(s) at EOF; a
    complete-but-invalid line (including a mid-chain blank line)
    is tamper or corruption and refuses to open. The chain scan
    streams line by line with a bounded record size. A hash-valid final record
    missing only its newline is kept and repaired. Symlink or
    non-regular audit paths are refused; mode is tightened to 0600.
    """

    def __init__(self, path, clock=time.time):
        self.path = path
        self.clock = clock
        self.timing_hook = None  # U2: callable(seconds), host Server-Timing
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = "0" * 64
        self._broken = False
        if path:
            self._open_existing()

    def _open_existing(self):
        import stat as _stat
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            return  # created (with directory fsync) on first append
        if _stat.S_ISLNK(st.st_mode) or not _stat.S_ISREG(st.st_mode):
            raise PolicyError("audit path must be a regular file, "
                              "no symlink")
        ok, seq, prev, valid_len, needs_newline = self._scan(self.path)
        if not ok:
            raise PolicyError("audit chain verification failed on open")
        if valid_len < st.st_size or needs_newline:
            fd = os.open(self.path, os.O_WRONLY
                         | getattr(os, "O_NOFOLLOW", 0))
            try:
                if valid_len < st.st_size:
                    os.ftruncate(fd, valid_len)  # torn tail, unacked
                if needs_newline:
                    os.lseek(fd, 0, os.SEEK_END)
                    self._write_all(fd, b"\n")
                os.fchmod(fd, 0o600)
                os.fsync(fd)
            finally:
                os.close(fd)
            self._fsync_dir()
        elif (st.st_mode & 0o777) != 0o600:
            os.chmod(self.path, 0o600)
        self._seq, self._prev = seq, prev

    @staticmethod
    def _write_all(fd, data):
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short audit write")
            view = view[written:]

    def _fsync_dir(self):
        parent = os.path.dirname(os.path.abspath(self.path))
        fd = os.open(parent, os.O_RDONLY
                     | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @property
    def head(self):
        return self._prev

    @property
    def seq(self):
        return self._seq

    def append(self, event, data=None):
        started = time.monotonic()
        try:
            return self._append(event, data)
        finally:
            if self.timing_hook is not None:
                try:
                    self.timing_hook(time.monotonic() - started)
                except Exception:
                    pass

    def _append(self, event, data=None):
        data = data or {}
        allowed = AUDIT_SCHEMA.get(event)
        if allowed is None:
            raise PolicyError(f"audit event {event!r} not in schema")
        if not isinstance(data, dict) or set(data) - allowed:
            raise PolicyError(f"audit data for {event!r} outside schema")
        with self._lock:
            if self._broken:
                raise PolicyError(
                    "audit log broken after a failed append; "
                    "restart to recover the chain")
            rec = {"seq": self._seq + 1, "ts": int(self.clock()),
                   "event": event, "data": data, "prev": self._prev}
            rec["hash"] = hashlib.sha256(_canon(rec)).hexdigest()
            if self.path:
                self._append_durable(_canon(rec) + b"\n")
            self._seq, self._prev = rec["seq"], rec["hash"]
            return rec

    def _append_durable(self, line):
        import stat as _stat
        existed = os.path.lexists(self.path)
        fd = os.open(self.path,
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            st = os.fstat(fd)
            if not _stat.S_ISREG(st.st_mode):
                raise PolicyError("audit path must be a regular file")
            offset = st.st_size
            try:
                os.fchmod(fd, 0o600)
                self._write_all(fd, line)
                os.fsync(fd)
                if not existed or offset == 0:
                    self._fsync_dir()
            except BaseException:
                # Roll back any partial/torn bytes so the next
                # append starts at a record boundary. If rollback
                # fails, refuse all further appends (broken) rather
                # than chain onto unknown bytes.
                try:
                    os.ftruncate(fd, offset)
                    os.fsync(fd)
                except Exception:
                    self._broken = True
                raise
        finally:
            os.close(fd)

    # A legit audit record is well under this (allowlisted fields,
    # reason capped at 200 chars); a longer line is corruption,
    # and bounding it keeps the streaming scan's memory bounded.
    MAX_RECORD_BYTES = 65536

    @staticmethod
    def _scan(path):
        """(ok, seq, prev, valid_len, needs_newline), streaming
        line by line -- the audit file grows for the life of the
        deployment and must never be read whole into memory on
        open/verify. ok=False only for a complete-but-invalid
        line; a torn final segment (no trailing newline) ends the
        valid prefix at valid_len. Blank lines are invalid in the
        middle of the chain, but blank line(s) at EOF (an editor
        or a stray append) are treated like a torn tail: the
        valid prefix ends before them, verify reports not-ok, and
        open truncates them instead of refusing to start."""
        seq, prev, offset = 0, "0" * 64, 0
        blank_start = None  # offset of trailing blank line(s)
        with open(path, "rb") as f:
            while True:
                line = f.readline(AuditLog.MAX_RECORD_BYTES + 2)
                if not line:
                    break
                complete = line.endswith(b"\n")
                segment = line[:-1] if complete else line
                if len(segment) > AuditLog.MAX_RECORD_BYTES:
                    return False, seq, prev, offset, False
                if not segment.strip():
                    # Blank/whitespace-only: remember where the
                    # trailing run starts; a later record makes
                    # it a mid-chain blank line (invalid), EOF
                    # makes it a truncatable tail.
                    if blank_start is None:
                        blank_start = offset
                    offset += len(line)
                    continue
                if blank_start is not None:
                    return False, seq, prev, blank_start, False
                rec = AuditLog._valid_record(segment, seq, prev)
                if rec is None:
                    if complete:
                        return False, seq, prev, offset, False
                    return True, seq, prev, offset, False  # torn
                seq, prev = rec["seq"], rec["hash"]
                offset += len(line)
                if not complete:
                    return True, seq, prev, offset, True
        if blank_start is not None:
            return True, seq, prev, blank_start, False
        return True, seq, prev, offset, False

    @staticmethod
    def _valid_record(segment, seq, prev):
        if not segment.strip():
            return None
        try:
            rec = json.loads(segment)
        except ValueError:
            return None
        if not isinstance(rec, dict) \
                or not {"seq", "ts", "event", "data", "prev",
                        "hash"} <= set(rec) \
                or rec["seq"] != seq + 1 \
                or isinstance(rec["seq"], bool) \
                or not isinstance(rec["ts"], int) \
                or isinstance(rec["ts"], bool) \
                or not isinstance(rec["event"], str) \
                or not isinstance(rec["data"], dict) \
                or rec["prev"] != prev \
                or not isinstance(rec["hash"], str):
            return None
        h = rec.pop("hash")
        if hashlib.sha256(_canon(rec)).hexdigest() != h:
            return None
        rec["hash"] = h
        return rec

    @staticmethod
    def verify(path):
        """Read-only chain check: (ok, seq, prev). A torn or
        newline-missing tail is not ok here; recovery on AuditLog
        open is what repairs it."""
        ok, seq, prev, valid_len, needs_newline = AuditLog._scan(path)
        if needs_newline or valid_len != os.path.getsize(path):
            return False, seq, prev
        return ok, seq, prev


class LeaseManager:
    """Leases: lr-write (idle-exempt) and host view/control.

    Host idle (U10, corrected): 10 idle minutes closes the RDP
    session and marks the lease suspended until its ORIGINAL
    expiry -- it does not revoke the lease, and owner live-view
    frames are not activity. Reopening the session (no re-arm)
    clears the mark and raises the epoch; expiry never moves.
    STOP/kill/revoke/session-loss/restart still end the lease.

    on_lease_end(scope, why, lease_dict) callbacks fire outside the
    lease lock whenever a lease ends (expire/revoke/kill);
    on_lease_suspend callbacks fire on idle suspend so the host
    service tears the session down while the lease survives.
    Callbacks must not raise; exceptions are swallowed (the host
    service also re-checks the lease on every operation).

    Audit-failure policy (review M3): granting requires audit -- arm and
    clear_kill audit *before* mutating, so an audit failure (disk full)
    grants nothing. Ending never requires audit -- expire/idle/revoke/kill
    mutate, attempt audit, and fire teardown callbacks regardless, so a
    broken audit log can never keep a lease or a live RDP session alive.
    New grants/input still fail closed on the same broken log.
    """

    def __init__(self, audit, clock=time.time, host_enabled=False,
                 host_max_minutes=HOST_DEFAULT_MAX_MINUTES):
        self.audit, self.clock = audit, clock
        self.host_enabled = bool(host_enabled)
        if not isinstance(host_max_minutes, int) or isinstance(host_max_minutes, bool) \
                or not 1 <= host_max_minutes <= HOST_MAX_MINUTES_CEILING:
            raise PolicyError(
                f"host_max_minutes must be 1..{HOST_MAX_MINUTES_CEILING}")
        self.host_max_minutes = host_max_minutes
        self._lock = threading.RLock()
        self._leases = {}  # scope -> {expires,last_used,reason,armed_at,mode,lease_id}
        self.killed = False
        self._end_callbacks = []
        self._suspend_callbacks = []
        self._timer = None
        self._timer_stop = threading.Event()

    def on_lease_end(self, fn):
        self._end_callbacks.append(fn)
        return fn

    def on_lease_suspend(self, fn):
        self._suspend_callbacks.append(fn)
        return fn

    def _fire_suspend(self, suspended):
        for scope, lease in suspended:
            for fn in list(self._suspend_callbacks):
                try:
                    fn(scope, dict(lease))
                except Exception:
                    pass

    def _fire_end(self, ended):
        for scope, why, lease in ended:
            for fn in list(self._end_callbacks):
                try:
                    fn(scope, why, dict(lease))
                except Exception:
                    pass

    def arm(self, scope, minutes=DEFAULT_MINUTES, reason="", mode=None,
            source="ctl"):
        if source not in ("ctl", "owner_page"):
            raise PolicyError("bad arm source")
        if scope == "host" and not self.host_enabled:
            raise PolicyError("scope 'host' disabled (host_rdp.enabled is false)")
        if scope not in LEASE_SCOPES:
            raise PolicyError(f"scope {scope!r} does not take a lease")
        if scope == "host":
            mode = mode or "view"
            if mode not in HOST_MODES:
                raise PolicyError(f"host mode must be one of {HOST_MODES}")
            max_minutes = self.host_max_minutes
        else:
            if mode is not None:
                raise PolicyError("mode only applies to host scope")
            max_minutes = MAX_MINUTES_BY_SCOPE.get(scope, MAX_MINUTES)
        if not isinstance(minutes, int) or isinstance(minutes, bool) \
                or not (1 <= minutes <= max_minutes):
            raise PolicyError(f"minutes must be 1..{max_minutes}")
        reason = str(reason or "")
        if len(reason) > 200:
            raise PolicyError("reason max 200 chars")
        if scope == "host" and mode == "control" and not reason.strip():
            raise PolicyError("control lease requires a reason")
        ended, suspended = [], []
        try:
            with self._lock:
                if self.killed:
                    raise PolicyError("kill switch active")
                ended, suspended = self._sweep_locked()
                if scope in self._leases:
                    raise PolicyError("lease already active; no renewal or mode upgrade")
                now = self.clock()
                lease = {"armed_at": now, "expires": now + minutes * 60,
                         "last_used": now, "reason": reason,
                         "mode": mode, "lease_id": secrets.token_hex(8),
                         "suspended": False, "source": source}
                # Audit before insert: audit failure grants no lease (M3).
                self.audit.append("lease_arm", {
                    "scope": scope, "mode": mode, "minutes": minutes,
                    "reason": reason, "lease_id": lease["lease_id"],
                    "source": source})
                self._leases[scope] = lease
                result = dict(lease)
        finally:
            # Swept leases tear down even if this arm was refused/unaudited.
            self._fire_suspend(suspended)
            self._fire_end(ended)
        return result

    def _audit_end(self, event, data):
        """Best-effort audit for lease/session *ending* (see class policy):
        failure is swallowed so teardown always proceeds."""
        try:
            self.audit.append(event, data)
        except Exception:
            pass

    def _sweep_locked(self):
        """(ended, suspended). Expiry ends even a suspended lease
        at its original minute; idle suspends a host lease once
        (session teardown via callback) and never extends it."""
        now = self.clock()
        ended, suspended = [], []
        for scope in list(self._leases):
            l = self._leases[scope]
            if now >= l["expires"]:
                del self._leases[scope]
                ended.append((scope, "expire", l))
                self._audit_end("lease_expire", {
                    "scope": scope, "mode": l.get("mode"),
                    "lease_id": l.get("lease_id")})
            elif scope not in IDLE_EXEMPT \
                    and not l.get("suspended") \
                    and now - l["last_used"] >= IDLE_SECONDS:
                l["suspended"] = True
                suspended.append((scope, l))
                self._audit_end("session_idle_close", {
                    "scope": scope, "mode": l.get("mode"),
                    "lease_id": l.get("lease_id")})
        return ended, suspended

    def sweep(self):
        """Proactive expiry/idle enforcement; timer thread calls this."""
        with self._lock:
            ended, suspended = self._sweep_locked()
        self._fire_suspend(suspended)
        self._fire_end(ended)
        return [s for s, _, _ in ended]

    def start_timer(self, interval=5.0):
        if interval > 5.0:
            raise PolicyError("lease timer interval must be <= 5s")
        if self._timer is not None:
            return self._timer
        self._timer_stop.clear()

        def run():
            while not self._timer_stop.wait(interval):
                try:
                    self.sweep()
                except Exception:
                    pass

        self._timer = threading.Thread(target=run, daemon=True,
                                       name="deskgw-lease-timer")
        self._timer.start()
        return self._timer

    def stop_timer(self):
        self._timer_stop.set()
        t, self._timer = self._timer, None
        if t is not None:
            t.join(timeout=2)

    def active(self, scope):
        with self._lock:
            ended, suspended = self._sweep_locked()
            ok = scope in self._leases
        self._fire_suspend(suspended)
        self._fire_end(ended)
        return ok

    def get(self, scope):
        with self._lock:
            ended, suspended = self._sweep_locked()
            lease = self._leases.get(scope)
            result = dict(lease) if lease else None
        self._fire_suspend(suspended)
        self._fire_end(ended)
        return result

    def require(self, scope, mode=None, allow_suspended=False):
        """Authorize + touch idle timer. Raises PolicyError if not leased.
        mode='control' requires a control host lease; mode='view' accepts
        either host mode. A suspended (idle-closed) lease authorizes
        only session reopen/close (allow_suspended=True) and does
        not touch idle until resume() on a successful reopen.
        Returns the lease dict."""
        if scope not in LEASE_SCOPES:
            return None
        ended, suspended = [], []
        try:
            with self._lock:
                ended, suspended = self._sweep_locked()
                lease = self._leases.get(scope)
                if lease is None or self.killed:
                    self._audit_end("lease_denied", {"scope": scope, "mode": mode})
                    raise PolicyError(f"no active {scope} lease")
                if mode not in (None, "view", "control"):
                    raise PolicyError(f"bad mode {mode!r}")
                if mode == "control" and lease.get("mode") != "control":
                    self._audit_end("lease_denied", {"scope": scope, "mode": mode})
                    raise PolicyError("host lease is view-only; control required")
                if lease.get("suspended") and not allow_suspended:
                    raise PolicyError(
                        "host lease suspended (idle); reopen session")
                if not lease.get("suspended"):
                    lease["last_used"] = self.clock()
                return dict(lease)
        finally:
            self._fire_suspend(suspended)
            self._fire_end(ended)

    def resume(self, scope, lease_id):
        """Clear the suspended mark after a successful reopen of
        the same lease and restart its idle timer. Expiry is
        untouched. False if that lease is no longer current."""
        ended, suspended = [], []
        try:
            with self._lock:
                ended, suspended = self._sweep_locked()
                lease = self._leases.get(scope)
                if lease is None or self.killed \
                        or lease.get("lease_id") != lease_id:
                    return False
                lease["suspended"] = False
                lease["last_used"] = self.clock()
                return True
        finally:
            self._fire_suspend(suspended)
            self._fire_end(ended)

    def touch(self, scope):
        with self._lock:
            lease = self._leases.get(scope)
            if lease is not None and not lease.get("suspended"):
                lease["last_used"] = self.clock()

    def require_any(self, scopes):
        """Authorize if any scope leased (suspended does not count)."""
        ended, suspended = [], []
        try:
            with self._lock:
                ended, suspended = self._sweep_locked()
                for scope in scopes:
                    lease = self._leases.get(scope)
                    if lease is not None and not lease.get("suspended"):
                        lease["last_used"] = self.clock()
                        return scope
                self._audit_end("lease_denied", {"scopes": list(scopes)})
                raise PolicyError(f"no active lease for any of {list(scopes)}")
        finally:
            self._fire_suspend(suspended)
            self._fire_end(ended)

    def revoke(self, scope, why="revoke"):
        ended = []
        with self._lock:
            lease = self._leases.pop(scope, None)
            if lease is not None:
                ended.append((scope, why, lease))
                self._audit_end("lease_revoke", {
                    "scope": scope, "mode": lease.get("mode"),
                    "lease_id": lease.get("lease_id"), "why": str(why)[:64]})
        self._fire_end(ended)
        return bool(ended)

    def revoke_host(self, why="disconnect"):
        return self.revoke("host", why)

    def kill(self):
        with self._lock:
            self.killed = True
            ended = [(s, "kill", l) for s, l in self._leases.items()]
            scopes = list(self._leases)
            self._leases.clear()
            self._audit_end("kill", {"revoked": scopes})
        self._fire_end(ended)

    def clear_kill(self):
        with self._lock:
            # Granting-like: audit first; failure leaves the kill active.
            self.audit.append("kill_clear", {})
            self.killed = False

    def status(self):
        with self._lock:
            ended, suspended = self._sweep_locked()
            now = self.clock()
            result = {"killed": self.killed,
                      "leases": {s: {"expires_in": int(l["expires"] - now),
                                     "idle_in": None if s in IDLE_EXEMPT else
                                     0 if l.get("suspended") else
                                     int(IDLE_SECONDS - (now - l["last_used"])),
                                     "mode": l.get("mode"),
                                     "suspended": bool(l.get("suspended")),
                                     "lease_id": l.get("lease_id")}
                                 for s, l in self._leases.items()}}
        self._fire_suspend(suspended)
        self._fire_end(ended)
        return result


class SessionManager:
    """Host desktop session: CLOSED->CONNECTING->READY->LOST->CLOSED.
    Epoch increments on every open so stale coordinates/shots are refused.
    open() is refused unless host is enabled in config."""

    STATES = ("CLOSED", "CONNECTING", "READY", "LOST")

    def __init__(self, audit, leases, clock=time.time, host_enabled=False):
        self.audit, self.leases, self.clock = audit, leases, clock
        self.host_enabled = bool(host_enabled)
        self._lock = threading.RLock()
        self._s = {}  # target -> {state, epoch}

    def _get(self, target):
        return self._s.setdefault(target, {"state": "CLOSED", "epoch": 0})

    def open(self, target, mode=None, lease_id=None):
        if target != "host":
            raise PolicyError(f"unknown target {target!r} (vm is direct desklib, not deskgw)")
        if not self.host_enabled:
            raise PolicyError("host desktop disabled (host_rdp.enabled is false)")
        with self._lock:
            s = self._get(target)
            if s["state"] not in ("CLOSED", "LOST"):
                raise PolicyError(f"session {target} is {s['state']}")
            # Audit before mutate (M3): failure opens nothing.
            self.audit.append("session_open", {"target": target,
                                               "epoch": s["epoch"] + 1,
                                               "mode": mode,
                                               "lease_id": lease_id})
            s["state"] = "CONNECTING"
            s["epoch"] += 1
            return dict(s)

    def ready(self, target):
        with self._lock:
            s = self._get(target)
            if s["state"] != "CONNECTING":
                raise PolicyError("ready only from CONNECTING")
            self.audit.append("session_ready", {"target": target,
                                                "epoch": s["epoch"]})
            s["state"] = "READY"
            return dict(s)

    def _audit_end(self, event, data):
        try:
            self.audit.append(event, data)
        except Exception:
            pass  # ending proceeds regardless (M3)

    def close(self, target, why="close"):
        with self._lock:
            s = self._get(target)
            s["state"] = "CLOSED"
            epoch = s["epoch"]
            self._audit_end("session_close", {"target": target,
                                              "epoch": epoch,
                                              "why": str(why)[:64]})
            return dict(s)

    def lost(self, target, why="lost"):
        """Unexpected disconnect: host lease ends, never auto-reconnect."""
        with self._lock:
            s = self._get(target)
            s["state"] = "LOST"
            epoch = s["epoch"]
            self._audit_end("session_lost", {"target": target, "epoch": epoch,
                                             "why": str(why)[:64]})
        if target == "host":
            self.leases.revoke_host("session_lost")
        return {"state": "LOST", "epoch": epoch}

    def status(self):
        with self._lock:
            return {t: dict(s) for t, s in self._s.items()}

    def get(self, target="host"):
        with self._lock:
            return dict(self._get(target))


class GrantIssuer:
    """Signs lr-write grants per lrcrelay/GRANT.md v1, lease-gated."""

    def __init__(self, signer: Ed25519Signer, leases, audit, clock=time.time):
        self.signer, self.leases, self.audit, self.clock = signer, leases, audit, clock

    @property
    def public_key_hex(self):
        return self.signer.public_key.hex()

    def issue(self, op, body: bytes, scope="lr-write") -> str:
        if scope == "lr-write-test":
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
    """Facade HTTP/ctl layers call. Authorization decisions only here.
    host_service (deskgw.host.HostService) is attached by __main__/tests when
    host_rdp is configured; None = host routes refuse (default)."""

    def __init__(self, audit_path=None, signer=None, clock=time.time,
                 host_enabled=False,
                 host_max_minutes=HOST_DEFAULT_MAX_MINUTES,
                 lease_manager_factory=None):
        self.audit = AuditLog(audit_path, clock)
        # lease_manager_factory(audit, clock) is for the agent-owned
        # desktop service only (deskgw.desktop.OwnedLeases); the Pi
        # gateway never passes it and no config value can reach it.
        self.leases = lease_manager_factory(self.audit, clock) \
            if lease_manager_factory is not None else LeaseManager(
                self.audit, clock, host_enabled=host_enabled,
                host_max_minutes=host_max_minutes)
        self.sessions = SessionManager(self.audit, self.leases, clock,
                                       host_enabled=host_enabled)
        self.grants = GrantIssuer(signer, self.leases, self.audit, clock) if signer else None
        self.host_enabled = bool(host_enabled)
        self.host = None  # HostService, attached externally
        self.owner = None  # OwnerService (U11), attached externally
        self.clock = clock
        # Pending arm request (U11): agent-asked, owner-decided.
        # Grants nothing; shown on the owner page / deskgwctl
        # pending; expires in 30 minutes; one at a time.
        self._pending = None
        self._pending_lock = threading.Lock()

    def arm_host(self, mode, minutes, reason, source="ctl"):
        """Arm host with the self-check gate (U2), shared by
        deskgwctl and the owner passkey page (U11): a failed
        check refuses the arm naming the check, whichever surface
        asked. All LeaseManager rules still apply."""
        if self.host is not None:
            failed = [c for c in self.host.run_selfcheck()
                      if not c["ok"]]
            if failed:
                raise PolicyError(
                    "host selfcheck failed: " + ", ".join(
                        f"{c['name']} ({c['reason']})"
                        for c in failed))
        elif self.host_enabled:
            raise PolicyError(
                "host selfcheck failed: host_service (UNKNOWN)")
        return self.leases.arm("host", minutes, reason, mode=mode,
                               source=source)

    def request_arm(self, mode, minutes, reason):
        """Store a pending arm request (U11). Validation mirrors
        arm (mode/minutes/reason) so the owner page never shows a
        request that could not be armed; nothing is granted."""
        if mode not in HOST_MODES:
            raise PolicyError(f"host mode must be one of {HOST_MODES}")
        if not isinstance(minutes, int) or isinstance(minutes, bool) \
                or not 1 <= minutes <= self.leases.host_max_minutes:
            raise PolicyError(
                f"minutes must be 1..{self.leases.host_max_minutes}")
        reason = str(reason or "")
        if len(reason) > 200:
            raise PolicyError("reason max 200 chars")
        if mode == "control" and not reason.strip():
            raise PolicyError("control lease requires a reason")
        # Audit before store: an unaudited request is not shown.
        self.audit.append("session_request", {
            "mode": mode, "minutes": minutes, "reason": reason})
        pending = {"mode": mode, "minutes": minutes,
                   "reason": reason, "requested_at": self.clock(),
                   "expires": self.clock() + 1800}
        with self._pending_lock:
            self._pending = pending
        return dict(pending)

    def pending_request(self):
        with self._pending_lock:
            if self._pending is not None \
                    and self.clock() >= self._pending["expires"]:
                self._pending = None
            return dict(self._pending) if self._pending else None

    def clear_pending(self):
        with self._pending_lock:
            self._pending = None

    def authorize_desktop(self, target, input_op=False):
        if target != "host" or not self.host_enabled:
            raise PolicyError("desktop via deskgw disabled: vm direct desklib, "
                              "host requires host_rdp.enabled")
        return self.leases.require("host",
                                   mode="control" if input_op else "view")

    def authorize_lr(self, op, body=b"", catalog_kind="real"):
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

    def stop_host(self, source="ctl"):
        """Owner STOP: revoke host lease + tear session down. Works from any
        session state; Lightroom unaffected. Returns True if a lease or
        session was active."""
        lease = self.leases.get("host")
        if self.host is not None:
            return self.host.stop(source=source)
        revoked = self.leases.revoke_host(f"stop:{source}")
        if lease is not None:
            try:
                self.audit.append("stop", {"scope": "host", "source": source,
                                           "lease_id": lease.get("lease_id")})
            except Exception:
                pass  # STOP already effected; audit loss must not undo it
        self.sessions.close("host", "stop")
        return revoked

    def kill(self):
        # Host teardown first (cancel in-flight input), then lease kill.
        if self.host is not None:
            self.host.stop(source="kill", revoke=False)
        self.leases.kill()
        for t in list(self.sessions.status()):
            if self.sessions.get(t)["state"] != "CLOSED":
                self.sessions.close(t, "kill")

    def status(self):
        # Host detail (incl. last adapter error) is ctl-socket only;
        # this status is never served over HTTP (U2).
        return {"leases": self.leases.status(), "sessions": self.sessions.status(),
                "audit_head": self.audit.head, "audit_seq": self.audit.seq,
                "host_enabled": self.host_enabled,
                "host": self.host.ctl_status() if self.host is not None
                        else {"enabled": False}}
