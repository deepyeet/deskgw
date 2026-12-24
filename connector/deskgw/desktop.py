"""Agent-owned desktop service (D3, DESIGN467 items 4+7).

The same engine as the Pi gateway -- Gateway + HostService + api=2
HTTP -- with an X11 backend instead of RDP, listening only on a
0600 unix socket in a 0700 directory. No bearer: the socket peer
uid check (http_api.make_unix_server) plus filesystem permissions
are the auth; remote-mcp forwards /desktop/ to it after its own
bearer+WhoIs check, and SSH+curl reaches it directly.

Lease model: the VM desktop is the agent's own machine and the
/mcp credential already grants the whole muse account, so a lease
would protect nothing. OwnedLeases holds a permanent control lease
that only this module can construct; the Pi gateway cannot reach
it through any config value (AST-tested). Host/Lightroom arming on
the Pi is unchanged. revoke_host mints a NEW lease_id (the helper
auto-opens once per lease id, so an X crash must not leave the
desktop shut) and fires end callbacks outside the lock.
"""
import os
import secrets
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .core import Gateway, PolicyError
from .host import HostService
from .http_api import LrApi, RateLimiter, make_unix_server

_TEN_YEARS = 10 * 365 * 24 * 3600


class OwnedLeases:
    """LeaseManager-shaped, permanent host control lease. Only
    run_desktop constructs this; it listens on a unix socket only."""
    killed = False
    host_enabled = True

    def __init__(self, audit, clock=time.time):
        self.audit, self.clock = audit, clock
        self._lock = threading.RLock()
        self._end_callbacks = []
        self._suspend_callbacks = []
        self._lease = self._new_lease()

    def _new_lease(self):
        now = self.clock()
        return {"armed_at": now, "expires": now + _TEN_YEARS,
                "last_used": now, "reason": "agent-owned desktop",
                "mode": "control", "lease_id": secrets.token_hex(8),
                "suspended": False, "source": "desktop"}

    def on_lease_end(self, fn):
        self._end_callbacks.append(fn); return fn

    def on_lease_suspend(self, fn):
        self._suspend_callbacks.append(fn); return fn

    def _check_scope(self, scope):
        if scope != "host":
            raise PolicyError(f"scope {scope!r} does not exist here")

    def get(self, scope):
        self._check_scope(scope)
        with self._lock:
            return dict(self._lease)

    def require(self, scope, mode=None, allow_suspended=False):
        self._check_scope(scope)
        if mode not in (None, "view", "control"):
            raise PolicyError(f"bad mode {mode!r}")
        with self._lock:
            self._lease["last_used"] = self.clock()
            return dict(self._lease)

    def resume(self, scope, lease_id):
        self._check_scope(scope)
        with self._lock:
            if self._lease["lease_id"] != lease_id:
                return False
            self._lease["last_used"] = self.clock()
            return True

    def touch(self, scope):
        self._check_scope(scope)
        with self._lock:
            self._lease["last_used"] = self.clock()

    def active(self, scope):
        return scope == "host"

    def require_any(self, scopes):
        if "host" in scopes:
            return "host"
        raise PolicyError(f"no active lease for any of {list(scopes)}")

    def revoke_host(self, why="disconnect"):
        with self._lock:
            old = self._lease
            self._lease = self._new_lease()
        try:
            self.audit.append("lease_revoke", {
                "scope": "host", "mode": "control",
                "lease_id": old["lease_id"], "why": str(why)[:64],
                "new_lease_id": self._lease["lease_id"]})
        except Exception:
            pass  # ending proceeds regardless (M3)
        for fn in list(self._end_callbacks):
            try:
                fn("host", why, dict(old))
            except Exception:
                pass
        return True

    def revoke(self, scope, why="revoke"):
        self._check_scope(scope)
        return self.revoke_host(why)

    def arm(self, *a, **k):
        raise PolicyError("owned desktop lease cannot be armed")

    def kill(self):
        raise PolicyError("owned desktop lease cannot be killed")

    def clear_kill(self):
        raise PolicyError("owned desktop lease cannot be killed")

    def status(self):
        with self._lock:
            lease = dict(self._lease)
        return {"killed": False,
                "leases": {"host": {
                    "expires_in": int(lease["expires"] - self.clock()),
                    "idle_in": None, "mode": "control",
                    "suspended": False,
                    "lease_id": lease["lease_id"]}}}


@dataclass(frozen=True)
class DesktopConfig:
    display: str
    width: int = 1600
    height: int = 1000
    shot_ttl_seconds: int = 600
    enabled: bool = True

    def adapter_factory(self):
        cfg = self
        def make(mode):
            from desklib.x11 import X11Adapter, X11Config
            return X11Adapter(X11Config(
                cfg.display, cfg.width, cfg.height,
                input_level="full" if mode == "control" else "none",
                profile="host", allow_type=True))
        return make


def desktop_selfcheck(cfg):
    checks = []
    try:
        import PIL.Image  # noqa: F401
        checks.append({"name": "pillow", "ok": True, "reason": "OK"})
    except Exception:
        checks.append({"name": "pillow", "ok": False,
                       "reason": "PILLOW_MISSING"})
    try:
        import Xlib  # noqa: F401
        checks.append({"name": "xlib", "ok": True, "reason": "OK"})
    except Exception:
        checks.append({"name": "xlib", "ok": False,
                       "reason": "DESKLIB_MISSING"})
    try:
        from desklib.x11 import X11Backend
        backend = X11Backend(cfg.display, cfg.width, cfg.height,
                             threading.Event())
        backend.close()
        checks.append({"name": "display", "ok": True, "reason": "OK"})
    except Exception as e:
        checks.append({"name": "display", "ok": False,
                       "reason": getattr(e, "reason",
                                         "DISPLAY_UNAVAILABLE")})
    return checks


def build_desktop(cfg, state_dir, adapter_factory=None):
    """Gateway+HostService+LrApi(peer) wired for the owned desktop.
    Audit is the same hash chain, at <state-dir>/audit.log."""
    state = Path(state_dir)
    state.mkdir(parents=True, exist_ok=True)
    leases_holder = {}
    gw = Gateway(audit_path=str(state / "audit.log"),
                 host_enabled=True,
                 lease_manager_factory=lambda audit, clock:
                     leases_holder.setdefault(
                         "leases", OwnedLeases(audit, clock)))
    host_svc = HostService(gw, cfg, adapter_factory=adapter_factory,
                           selfcheck_fn=desktop_selfcheck)
    gw.host = host_svc
    api = LrApi(gw, None, None, host=host_svc, transport_auth="peer",
                rate_limiter=RateLimiter(rate=20.0, burst=20))
    return gw, host_svc, api


def run_desktop(args):
    cfg = DesktopConfig(display=args.display, width=args.width,
                        height=args.height)
    gw, host_svc, api = build_desktop(cfg, args.state_dir)
    for check in host_svc.run_selfcheck():
        if not check["ok"]:
            print(f"deskgw desktop selfcheck failed: {check['name']} "
                  f"({check['reason']})", flush=True)
    srv = make_unix_server(api, args.socket)
    print(f"deskgw desktop on unix:{args.socket} display {args.display}",
          flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0
