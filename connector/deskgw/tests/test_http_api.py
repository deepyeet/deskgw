import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from deskgw import Gateway, Ed25519Signer, PolicyError
from deskgw.http_api import (LrApi, RateLimiter, RelayClient, build_relay_body,
                             make_server,
                             validate_bind, validate_relay_url)
from deskgw.provision import pairing_decode, pairing_encode, provision

TOKEN = "client-token"
HASH = hashlib.sha256(TOKEN.encode()).hexdigest()
AUTH = {"Authorization": f"Bearer {TOKEN}"}


class FakeRelay:
    def __init__(self, script=None):
        self.calls = []
        self.script = script or {}

    def __call__(self, op, body, grant):
        self.calls.append((op, body, grant))
        return self.script.get(op, (200, {"ok": True, "op": op}))


def api(relay=None, clock=None):
    gw = Gateway(signer=Ed25519Signer(b"\x02" * 32))
    return gw, LrApi(gw, HASH, relay or FakeRelay(),
                     rate_limiter=RateLimiter(rate=1000, burst=1000))


class TestAuthRate(unittest.TestCase):
    def test_bearer_hash_and_rate(self):
        gw, a = api()
        self.assertEqual(a.handle("GET", "/v1/lr/status", {})[0], 401)
        self.assertEqual(a.handle("GET", "/v1/lr/status",
                                  {"Authorization": "Bearer wrong"})[0], 401)
        self.assertEqual(a.handle("GET", "/v1/lr/status", AUTH)[0], 200)
        a.rl = RateLimiter(rate=0, burst=2)
        self.assertEqual(a.handle("GET", "/v1/lr/status", AUTH, peer="p")[0], 200)
        self.assertEqual(a.handle("GET", "/v1/lr/status", AUTH, peer="p")[0], 200)
        self.assertEqual(a.handle("GET", "/v1/lr/status", AUTH, peer="p")[0], 429)

    def test_no_http_arm_unknown_op_kill(self):
        gw, a = api()
        code, _, body, _ = a.handle("POST", "/v1/session/request", AUTH,
                                    b'{"scope":"lr-write","minutes":30}')
        self.assertEqual((code, json.loads(body)["error"]), (403, "ARM_VIA_DESKGWCTL"))
        self.assertFalse(gw.leases.active("lr-write"))
        self.assertEqual(a.handle("POST", "/v1/lr/remove", AUTH, b"{}")[0], 404)
        gw.kill()
        self.assertEqual(a.handle("GET", "/v1/lr/status", AUTH)[0], 403)

    def test_bind_validation(self):
        validate_bind("127.0.0.1"); validate_bind("100.68.1.2")
        for bad in ("0.0.0.0", "192.168.1.2", "example.com"):
            with self.assertRaises(PolicyError):
                validate_bind(bad)


class TestGrantSeam(unittest.TestCase):
    def _payload(self, grant):
        return json.loads(base64.urlsafe_b64decode(grant.split(".")[0] + "=="))

    def test_gateway_constructs_body_and_hashes_it(self):
        relay = FakeRelay()
        gw, a = api(relay)
        code, _, _, _ = a.handle("POST", "/v1/lr/apply", AUTH,
                                 b'{"plan_id":"plan-1","extra":1}')
        self.assertEqual(code, 400)  # unknown field, client body never forwarded
        code, _, _, _ = a.handle("POST", "/v1/lr/apply", AUTH, b'{"plan_id":"plan-1"}')
        self.assertEqual(code, 200)
        op, body, grant = relay.calls[-1]
        self.assertEqual(op, "develop-apply")
        self.assertEqual(body, b'{"plan_id":"plan-1"}')  # canonical relay body
        payload = self._payload(grant)
        self.assertEqual(payload["body_sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(payload["scope"], "lr-write-test")  # no lease: test auto
        gw.leases.arm("lr-write", 30)
        a.handle("POST", "/v1/lr/export", AUTH, b'{"ids":[1,2]}')
        op, body, grant = relay.calls[-1]
        self.assertEqual(json.loads(body), {"photo_ids": ["1", "2"]})
        self.assertEqual(self._payload(grant)["scope"], "lr-write")

    def test_lease_required_signal_and_start_test(self):
        relay = FakeRelay({"develop-apply": (403, {"error": "GRANT_SCOPE_CATALOG"})})
        gw, a = api(relay)
        code, _, body, _ = a.handle("POST", "/v1/lr/apply", AUTH, b'{"plan_id":"p"}')
        self.assertEqual((code, json.loads(body)["error"]), (403, "LEASE_REQUIRED"))
        code, _, _, _ = a.handle("POST", "/v1/lr/start-test", AUTH, b"{}")
        self.assertEqual(code, 200)
        self.assertEqual(self._payload(relay.calls[-1][2])["scope"], "lr-write-test")


class TestOps(unittest.TestCase):
    def test_preview_image_and_scrub(self):
        jpg = b"\xff\xd8fake"
        relay = FakeRelay({"preview": (200, {"jpeg_b64": base64.b64encode(jpg).decode(),
                                             "file_path": r"C:\photos\a.jpg"})})
        gw, a = api(relay)
        code, ctype, body, extra = a.handle("GET", "/v1/lr/preview/7", AUTH)
        self.assertEqual((code, ctype, body), (200, "image/jpeg", jpg))
        self.assertEqual(extra["X-Shot-Id"], "s_lr7")
        relay.script["search"] = (200, {"results": [{"id": 1, "path": "/home/x/a.jpg"}]})
        code, _, body, _ = a.handle("POST", "/v1/lr/search", AUTH, b'{"query":"cat"}')
        self.assertNotIn(b"/home", body)

    def test_body_validation(self):
        for op, doc in [("preview", {"id": "/etc/passwd"}),
                        ("export", {"ids": list(range(21))}),
                        ("develop-plan", {"id": 1, "settings": {"Exposure": "x"}}),
                        ("status", {"x": 1})]:
            with self.assertRaises(PolicyError):
                build_relay_body(op, doc)
        self.assertEqual(build_relay_body("develop-plan",
                                          {"id": 3, "settings": {"Exposure": 0.5}}),
                         {"photo_id": "3", "settings": {"Exposure": 0.5}})


class TestProvision(unittest.TestCase):
    def test_provision_pairing_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            out = provision(d, relay_url="http://juju-pc.tail123.ts.net:58790")
            pair = pairing_decode(out["pairing_code"])
            self.assertEqual(pair["grant_pubkey"], out["grant_pubkey"])
            cfg = json.load(open(out["config_path"]))
            self.assertEqual(cfg["client_bearer_sha256"],
                             hashlib.sha256(out["client_bearer"].encode()).hexdigest())
            self.assertEqual(pair["relay_bearer_sha256"],
                             hashlib.sha256(cfg["relay_bearer"].encode()).hexdigest())
            self.assertNotIn(out["client_bearer"], json.dumps(cfg))
            self.assertEqual(os.stat(out["config_path"]).st_mode & 0o777, 0o600)
            with self.assertRaises(PolicyError):
                provision(d, relay_url='http://juju-pc.tail123.ts.net:58790')
            with self.assertRaises(PolicyError):
                pairing_decode("bogus!!")
            self.assertEqual(pairing_decode(pairing_encode("a" * 64, "b" * 64))["v"], 1)


if __name__ == "__main__":
    unittest.main()


class TestRelayPinPreviewCapCtlE2E(unittest.TestCase):
    def test_relay_url_pin(self):
        for ok in ("http://juju-pc.tail123.ts.net:58790", "http://100.68.1.2:58790",
                   "https://[fd7a:115c:a1e0::1]:58790", "http://127.0.0.1:58790"):
            self.assertEqual(validate_relay_url(ok), ok)
            RelayClient(ok, "bearer")
        for bad in ("http://juju-pc:58790", "http://192.168.1.2:58790",
                    "http://example.com:58790", "ftp://x.tail123.ts.net",
                    "http://user@x.tail123.ts.net:58790",
                    "http://x.tail123.ts.net:58790/path",
                    "http://x.tail123.ts.net.evil.com:58790", "", None):
            with self.assertRaises(PolicyError):
                validate_relay_url(bad)

    def test_preview_over_1mb_not_truncated(self):
        # RelayClient read cap: >MAX_BODY b64 preview must parse whole.
        import io
        jpg = b"\xff\xd8" + b"x" * (2 << 20)
        payload = json.dumps({"jpeg_b64": base64.b64encode(jpg).decode()}).encode()
        self.assertGreater(len(payload), 1 << 20)
        class Resp(io.BytesIO):
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): pass
        rc = RelayClient("http://127.0.0.1:58790", "bearer")
        rc._opener = type("O", (), {"open": lambda s, req, timeout=None: Resp(payload)})()
        status, result = rc("preview", b"{}", None)
        self.assertEqual(status, 200)
        self.assertEqual(base64.b64decode(result["jpeg_b64"]), jpg)
        # and through LrApi preview path
        relay = FakeRelay({"preview": (200, result)})
        gw, a = api(relay)
        code, ctype, body, _ = a.handle("GET", "/v1/lr/preview/7", AUTH)
        self.assertEqual((code, ctype, body), (200, "image/jpeg", jpg))

    def test_deskgwctl_wrapper_arm_e2e_fake(self):
        # Owner arms via wrapper subprocess -> ctl socket -> leased grant scope.
        import subprocess
        from deskgw.ctl import CtlServer
        relay = FakeRelay()
        gw, a = api(relay)
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            sock = os.path.join(d, "ctl.sock")
            ctl = CtlServer(gw, sock, [os.getuid()]).start()
            try:
                wrapper = os.path.join(os.path.dirname(__file__), "..", "..", "deskgwctl")
                r = subprocess.run([sys.executable, wrapper, "--socket", sock,
                                    "arm", "lr-write", "--minutes", "480",
                                    "--reason", "edits"],
                                   capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(json.loads(r.stdout)["ok"])
                self.assertTrue(gw.leases.active("lr-write"))
                code, _, _, _ = a.handle("POST", "/v1/lr/apply", AUTH,
                                         b'{"plan_id":"plan-1"}')
                self.assertEqual(code, 200)
                payload = json.loads(base64.urlsafe_b64decode(
                    relay.calls[-1][2].split(".")[0] + "=="))
                self.assertEqual(payload["scope"], "lr-write")  # leased, not test
                r = subprocess.run([sys.executable, wrapper, "--socket", sock, "kill"],
                                   capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(a.handle("GET", "/v1/lr/status", AUTH)[0], 403)
            finally:
                ctl.stop()

class TestKeepaliveFraming(unittest.TestCase):
    """U5/U6 review: unread/oversize/chunked bodies must close the
    connection, never desync the next request on a reused socket."""

    def _server(self, api_obj=None):
        import threading
        _gw, a = api()
        if api_obj is not None:
            a = api_obj
        # Ephemeral port: make_server requires an explicit port, so
        # find a free one first.
        import socket as _s
        sk = _s.socket(); sk.bind(("127.0.0.1", 0))
        port = sk.getsockname()[1]; sk.close()
        srv = make_server(a, "127.0.0.1", port)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return port

    def _read_response(self, f):
        status = f.readline().decode().strip()
        headers = {}
        while True:
            line = f.readline().decode()
            if line in ("\r\n", "\n", ""):
                break
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        body = f.read(int(headers.get("content-length") or 0))
        return status, headers, body

    def test_keepalive_two_requests_one_connection(self):
        import socket
        port = self._server()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            f = s.makefile("rb")
            for _ in range(2):
                s.sendall(b"GET /v1/lr/status HTTP/1.1\r\nHost: x\r\n"
                          b"Authorization: Bearer " +
                          TOKEN.encode() + b"\r\n\r\n")
                status, headers, _body = self._read_response(f)
                self.assertIn(" 200 ", status)
                self.assertNotEqual(headers.get("connection"), "close")

    def test_oversize_body_closes_not_desyncs(self):
        import socket
        from deskgw.http_api import MAX_BODY
        port = self._server()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            f = s.makefile("rb")
            body = b"x" * (MAX_BODY + 100)
            s.sendall(b"POST /v1/lr/search HTTP/1.1\r\nHost: x\r\n"
                      b"Authorization: Bearer " + TOKEN.encode() +
                      b"\r\nContent-Length: " +
                      str(len(body)).encode() + b"\r\n\r\n" + body)
            status, headers, _body = self._read_response(f)
            self.assertIn(" 413 ", status)
            self.assertEqual(headers.get("connection"), "close")
            # Server closed: no leftover body parsed as a request.
            self.assertEqual(f.readline(), b"")

    def test_chunked_and_bad_length_close(self):
        import socket
        port = self._server()
        for req in (b"POST /v1/lr/search HTTP/1.1\r\nHost: x\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                    b"POST /v1/lr/search HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Length: nope\r\n\r\n",
                    b"POST /v1/lr/search HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Length: -1\r\n\r\n",
                    # Strict CL (review low): duplicate even when
                    # identical, sign, underscore, leading zeros,
                    # comma-joined and internal space all refuse.
                    b"POST /v1/lr/search HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Length: 2\r\nContent-Length: 2\r\n"
                    b"\r\n{}",
                    b"POST /v1/lr/search HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Length: +2\r\n\r\n{}",
                    b"POST /v1/lr/search HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Length: 0_2\r\n\r\n{}",
                    b"POST /v1/lr/search HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Length: 002\r\n\r\n{}",
                    b"POST /v1/lr/search HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Length: 2, 2\r\n\r\n{}",
                    b"POST /v1/lr/search HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Length: 2 2\r\n\r\n{}"):
            with socket.create_connection(("127.0.0.1", port),
                                          timeout=5) as s:
                f = s.makefile("rb")
                s.sendall(req)
                status, headers, _body = self._read_response(f)
                self.assertIn(" 400 ", status)
                self.assertEqual(headers.get("connection"), "close")

    def test_handler_fault_logged_without_message(self):
        # Review medium3: a handler fault frames 500+close AND
        # logs method/path/type/frames to stderr, never the
        # exception message (could carry typed text/secrets).
        import contextlib
        import io
        import socket

        class Boom:
            def handle(self, method, path, headers, body=b"",
                       peer="unknown"):
                raise RuntimeError("typed-secret-text")
        port = self._server(api_obj=Boom())
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with socket.create_connection(("127.0.0.1", port),
                                          timeout=5) as s:
                f = s.makefile("rb")
                s.sendall(b"GET /v1/host/status?x=secret HTTP/1.1\r\n"
                          b"Host: x\r\n\r\n")
                status, headers, body = self._read_response(f)
        self.assertIn(" 500 ", status)
        self.assertEqual(headers.get("connection"), "close")
        self.assertEqual(json.loads(body), {"error": "INTERNAL"})
        log = err.getvalue()
        self.assertIn("handler fault: GET /v1/host/status "
                      "RuntimeError", log)
        self.assertNotIn("typed-secret-text", log)
        self.assertNotIn("x=secret", log)
