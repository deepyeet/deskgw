"""deskgwctl local socket: arm/revoke/kill/clear/status/pair,
owner-enroll (one-time passkey enrollment code, U11), pending
(show the agent's pending arm request). Unix socket, peer-uid checked.
Arm: `arm lr-write --minutes 480 --reason edits`;
     `arm host [--control] [--minutes 30] [--reason TEXT]` (view default,
     control requires reason, max = configured lease_max_minutes
     (default 60, owner-configurable to 480), no renewal/upgrade;
     host_rdp must be enabled in gateway config or arm is refused).
Stop host only (Lightroom unaffected): `revoke host`. `kill` stops all.
Phone passkey page (separate listener) arms only with a per-arm
assertion; `owner-enroll` prints its one-time enrollment code.

Socket must live in 0700 deskgw-owned dir (/run/deskgw). Allowed uids are
explicit config (Yiyang + deskgw itself); agent uid must not be listed.
No HTTP equivalent exists by design.
"""
import argparse
import json
import os
import socket
import struct
import sys
import threading

from .core import Gateway, PolicyError


def _peer_uid(conn):
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                            struct.calcsize("iII"))
    _pid, uid, _gid = struct.unpack("iII", creds)
    return uid


class CtlServer:
    def __init__(self, gateway: Gateway, sock_path, allowed_uids):
        self.gw, self.path = gateway, sock_path
        self.allowed = set(allowed_uids)
        self._srv = None
        self._thread = None

    def start(self):
        if os.path.exists(self.path):
            os.unlink(self.path)
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.path)
        os.chmod(self.path, 0o600)
        self._srv.listen(8)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        if self._srv:
            self._srv.close()
        if os.path.exists(self.path):
            os.unlink(self.path)

    def _serve(self):
        while True:
            try:
                conn, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn:
            try:
                uid = _peer_uid(conn)
                if uid not in self.allowed:
                    conn.sendall(b'{"error":"forbidden"}\n')
                    return
                data = b""
                while b"\n" not in data and len(data) <= 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                req = json.loads(data.split(b"\n")[0])
                resp = self.dispatch(req)
            except Exception as e:  # noqa: BLE001 - ctl must not die on bad input
                resp = {"error": str(e)[:200]}
            conn.sendall(json.dumps(resp).encode() + b"\n")

    def dispatch(self, req):
        cmd = req.get("cmd")
        if cmd == "arm":
            scope = req.get("scope")
            mode = req.get("mode")
            if scope == "host":
                lease = self.gw.arm_host(
                    mode or "view", req.get("minutes", 30),
                    req.get("reason", ""), source="ctl")
            else:
                lease = self.gw.leases.arm(
                    scope, req.get("minutes", 30),
                    req.get("reason", ""), mode=mode, source="ctl")
            return {"ok": True, "expires": lease["expires"],
                    "lease_id": lease["lease_id"], "mode": lease.get("mode")}
        if cmd == "owner-enroll":
            owner = getattr(self.gw, "owner", None)
            if owner is None or not owner.enabled:
                raise PolicyError("owner passkey page not configured")
            return {"ok": True, "code": owner.begin_enroll(),
                    "expires_in": 600}
        if cmd == "pending":
            return {"ok": True, "pending": self.gw.pending_request()}
        if cmd == "revoke":
            scope = req.get("scope")
            if scope == "host":
                return {"ok": True, "stopped": self.gw.stop_host(source="ctl")}
            if scope == "lr-write":
                return {"ok": True, "revoked": self.gw.leases.revoke(scope, "ctl")}
            raise PolicyError(f"cannot revoke scope {scope!r}")
        if cmd == "kill":
            self.gw.kill()
            return {"ok": True}
        if cmd == "clear":
            self.gw.leases.clear_kill()
            return {"ok": True}
        if cmd == "status":
            return {"ok": True, "status": self.gw.status()}
        if cmd == "pair":
            pairing = getattr(self.gw, "pairing_code", None)
            if not pairing:
                raise PolicyError("pairing not configured (run provision)")
            return {"ok": True, "pairing_code": pairing}
        raise PolicyError(f"unknown cmd {cmd!r}")


def ctl_request(sock_path, req):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(sock_path)
        s.sendall(json.dumps(req).encode() + b"\n")
        data = b""
        while b"\n" not in data:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    return json.loads(data.split(b"\n")[0])


def main(argv=None):
    p = argparse.ArgumentParser(prog="deskgwctl")
    p.add_argument("--socket", default="/run/deskgw/ctl.sock")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("arm")
    a.add_argument("scope")
    a.add_argument("--minutes", type=int, default=30)
    a.add_argument("--reason", default="")
    a.add_argument("--control", action="store_true",
                   help="host scope only: control mode (default view)")
    r = sub.add_parser("revoke")
    r.add_argument("scope")
    sub.add_parser("kill")
    sub.add_parser("clear")
    sub.add_parser("status")
    sub.add_parser("pair")
    sub.add_parser("owner-enroll")
    sub.add_parser("pending")
    args = p.parse_args(argv)
    req = {"cmd": args.cmd}
    if args.cmd == "arm":
        if args.control and args.scope != "host":
            p.error("--control only applies to host scope")
        req.update(scope=args.scope, minutes=args.minutes, reason=args.reason,
                   mode=("control" if args.control else
                         "view" if args.scope == "host" else None))
    if args.cmd == "revoke":
        req.update(scope=args.scope)
    resp = ctl_request(args.socket, req)
    print(json.dumps(resp, indent=2))
    return 0 if resp.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
