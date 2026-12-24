"""D3 desktop service tests (DESIGN467): OwnedLeases, peer API,
unix socket server. Fake adapter; no X needed."""
import ast, http.client, json, os, socket, tempfile, threading
import unittest
from pathlib import Path

from deskgw.core import AuditLog, PolicyError
from deskgw.desktop import DesktopConfig, OwnedLeases, build_desktop
from deskgw.http_api import LrApi, make_server, make_unix_server
from deskgw.tests.test_host import FakeAdapter, W, H


def build(tmp, adapter=None):
    cfg = DesktopConfig(display=":99", width=W, height=H)
    made = []
    def factory(mode):
        a = adapter or FakeAdapter(mode)
        made.append(a)
        return a
    gw, svc, api = build_desktop(cfg, tmp, adapter_factory=factory)
    return gw, svc, api, made


class OwnedLeasesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.leases = OwnedLeases(AuditLog(os.path.join(self.tmp, "a.log")))

    def test_permanent_control_lease(self):
        lease = self.leases.require("host", mode="control")
        self.assertEqual(lease["mode"], "control")
        self.assertFalse(lease["suspended"])
        self.assertEqual(self.leases.get("host")["lease_id"],
                         lease["lease_id"])
        self.assertTrue(self.leases.active("host"))
        self.assertFalse(self.leases.killed)

    def test_other_scopes_refused(self):
        for fn in (lambda: self.leases.get("lr-write"),
                   lambda: self.leases.require("lr-write"),
                   lambda: self.leases.touch("lr-write")):
            with self.assertRaises(PolicyError):
                fn()

    def test_arm_and_kill_refused(self):
        with self.assertRaises(PolicyError):
            self.leases.arm("host", 30, "x", mode="control")
        with self.assertRaises(PolicyError):
            self.leases.kill()

    def test_revoke_mints_new_id_and_fires_callback(self):
        old = self.leases.get("host")["lease_id"]
        seen = []
        self.leases.on_lease_end(
            lambda scope, why, lease: seen.append((scope, why, lease)))
        self.leases.revoke_host("session_lost")
        new = self.leases.get("host")["lease_id"]
        self.assertNotEqual(old, new)
        self.assertEqual(seen[0][0], "host")
        self.assertEqual(seen[0][2]["lease_id"], old)
        self.assertFalse(self.leases.resume("host", old))
        self.assertTrue(self.leases.resume("host", new))


class PeerApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw, self.svc, self.api, self.made = build(self.tmp)

    def handle(self, method, path, body=b"", headers=None):
        return self.api.handle(method, path, headers or {}, body,
                               peer="unix")

    def test_lr_and_request_404(self):
        for path in ("/v1/lr/status", "/v1/session/request"):
            code, _, data, _ = self.handle("POST", path, b"{}")
            self.assertEqual(code, 404, path)
            self.assertEqual(json.loads(data)["error"], "UNKNOWN_OP")

    def test_no_bearer_needed_session_status(self):
        code, _, data, _ = self.handle("GET", "/v1/session/status")
        self.assertEqual(code, 200)
        self.assertIn("host", json.loads(data)["leases"]["leases"])

    def test_screenshot_and_batch_inline_jpeg(self):
        code, _, data, _ = self.handle(
            "POST", "/v1/host/session", b'{"action":"open"}')
        self.assertEqual(code, 200, data)
        code, ctype, data, headers = self.handle(
            "POST", "/v1/host/screenshot", b"{}",
            headers={"Accept": "image/jpeg"})
        self.assertEqual(code, 200, data[:200])
        self.assertEqual(ctype, "image/jpeg")
        body = json.dumps({
            "ops": [{"op": "click", "x": 10, "y": 10, "button": "left", "count": 1}],
            "base_shot": headers["X-Shot-Id"],
            "batch_id": "a" * 32, "settle_ms": 0}).encode()
        code, ctype, data, headers = self.handle(
            "POST", "/v1/host/batch", body,
            headers={"Accept": "image/jpeg"})
        self.assertEqual(code, 200, data[:200])
        self.assertIn("X-Deskgw-Result", headers)

    def test_alt_f4_refused_like_host(self):
        self.handle("POST", "/v1/host/session", b'{"action":"open"}')
        _, _, _, headers = self.handle(
            "POST", "/v1/host/screenshot", b"{}",
            headers={"Accept": "image/jpeg"})
        body = json.dumps({"ops": [{"op": "key", "chord": "alt+f4"}],
                           "base_shot": headers["X-Shot-Id"],
                           "batch_id": "b" * 32,
                           "settle_ms": 0}).encode()
        code, _, data, headers = self.handle(
            "POST", "/v1/host/batch", body,
            headers={"Accept": "image/jpeg"})
        result = json.loads(headers.get("X-Deskgw-Result", "{}")) \
            if code == 200 else json.loads(data)
        self.assertTrue(result.get("error"), result)


class UnixServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.chmod(self.tmp, 0o700)
        self.gw, self.svc, self.api, self.made = build(
            tempfile.mkdtemp())
        self.sock = os.path.join(self.tmp, "desktop.sock")

    def serve(self, **kw):
        srv = make_unix_server(self.api, self.sock, **kw)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)
        return srv

    def get(self, path):
        conn = http.client.HTTPConnection("unix", timeout=5)
        conn.sock = socket.socket(socket.AF_UNIX)
        conn.sock.settimeout(5)
        conn.sock.connect(self.sock)
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read()

    def test_socket_mode_and_roundtrip(self):
        self.serve()
        self.assertEqual(os.stat(self.sock).st_mode & 0o777, 0o600)
        code, data = self.get("/v1/session/status")
        self.assertEqual(code, 200)

    def test_wrong_uid_refused(self):
        self.serve(peer_uid=os.getuid() + 12345)
        with self.assertRaises((ConnectionResetError, BrokenPipeError,
                                http.client.RemoteDisconnected)):
            self.get("/v1/session/status")

    def test_existing_non_socket_refused(self):
        Path(self.sock).write_text("x")
        with self.assertRaises(PolicyError):
            make_unix_server(self.api, self.sock)

    def test_live_socket_refused_dead_replaced(self):
        self.serve()
        with self.assertRaises(PolicyError):
            make_unix_server(self.api, self.sock)

    def test_dead_socket_replaced(self):
        s = socket.socket(socket.AF_UNIX)
        s.bind(self.sock); s.close()
        self.serve()
        code, _ = self.get("/v1/session/status")
        self.assertEqual(code, 200)

    def test_open_directory_mode_refused(self):
        os.chmod(self.tmp, 0o755)
        with self.assertRaises(PolicyError):
            make_unix_server(self.api, self.sock)

    def test_tcp_refuses_peer_bearer_refuses_unix(self):
        with self.assertRaises(PolicyError):
            make_server(self.api, "127.0.0.1", 0)
        bearer_api = LrApi(self.gw, "0" * 64, lambda *a: (200, {}))
        with self.assertRaises(PolicyError):
            make_unix_server(bearer_api, self.sock)


class OwnedLeasesReachabilityTest(unittest.TestCase):
    def test_only_desktop_module_names_owned_leases(self):
        root = Path(__file__).resolve().parents[2]
        offenders = []
        for path in root.rglob("*.py"):
            if "tests" in path.parts or "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) \
                        and node.id == "OwnedLeases" \
                        and path.name != "desktop.py":
                    offenders.append(str(path))
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
