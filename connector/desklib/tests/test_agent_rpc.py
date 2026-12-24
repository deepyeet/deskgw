"""U7 agent_rpc: golden request bytes (ironrdp-rpc 0.4.0 ipc.rs),
strict reply decoding, peer-uid check before sending, and a
cross-check against the independent fake daemon socket."""
import json
import re
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from desklib import agent_rpc
from desklib.agent_rpc import (AgentRpc, RpcError, RpcTimeout,
                               RpcTransportError, _encode_key_batch,
                               _encode_mouse_button, _encode_mouse_move,
                               _encode_screenshot, _encode_status,
                               _encode_unicode_text, _encode_wait_frame,
                               _encode_wheel, _frame)

FAKE_SOCKET = (Path(__file__).resolve().parents[2]
               / "fakes" / "fake_agent_socket.py")


def framed(body):
    return struct.pack("<I", len(body)) + body


def string(text):
    data = text.encode()
    return struct.pack("<I", len(data)) + data


def opt_string(text):
    return b"\x00" if text is None else b"\x01" + string(text)


def opt_u16(value):
    return b"\x00" if value is None else b"\x01" + struct.pack("<H", value)


def opt_u64(value):
    return b"\x00" if value is None else b"\x01" + struct.pack("<Q", value)


def status_reply(state=2, destination="host:3389", width=1600,
                 height=1000, message=None, credentials=True,
                 certificate=None, frame=42, session=7):
    payload = (bytes((state,)) + opt_string(destination)
               + opt_u16(width) + opt_u16(height) + opt_string(message)
               + bytes((1 if credentials else 0,))
               + (b"\x00" if certificate is None else
                  b"\x01" + b"".join(string(p) for p in certificate))
               + opt_u64(frame) + opt_u64(session))
    return b"\x00\x01" + payload


class OneShotServer:
    """Accepts one connection, records the request frame, replies
    with fixed raw bytes (or stays silent)."""

    def __init__(self, reply=b"", delay=0.0):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "agent.sock")
        self.reply = reply
        self.delay = delay
        self.received = None
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(self.path)
        os.chmod(self.path, 0o600)
        self._server.listen(1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        try:
            conn, _ = self._server.accept()
            conn.settimeout(2)
            data = b""
            try:
                while len(data) < 4 or len(data) < 4 + struct.unpack(
                        "<I", data[:4])[0]:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass
            self.received = data
            if self.delay:
                time.sleep(self.delay)
            if self.reply:
                try:
                    conn.sendall(self.reply)
                except OSError:
                    pass
            conn.close()
        except OSError:
            pass

    def rpc(self, **kw):
        return AgentRpc(self.path, timeout_s=kw.pop("timeout_s", 2.0),
                        **kw)

    def close(self):
        self._thread.join(timeout=3)
        self._server.close()
        self.tmp.cleanup()


class GoldenBytesTests(unittest.TestCase):
    def test_golden_request_bytes(self):
        cases = [
            (_encode_status(), "0100000002"),
            (_encode_wait_frame(6, 250),
             "0d0000002a0600000000000000fa000000"),
            (_encode_screenshot(), "0100000005"),
            (_encode_mouse_move(10, 20), "05000000060a001400"),
            (_encode_mouse_button("left", True), "03000000070001"),
            (_encode_mouse_button("middle", False), "03000000070100"),
            (_encode_mouse_button("right", True), "03000000070201"),
            (_encode_wheel(-120, False), "040000000888ff00"),
            (_encode_wheel(120, True), "0400000008780001"),
            (_encode_key_batch([("scancode", 0x1D, True),
                                ("scancode", 0x1F, True),
                                ("scancode", 0x1F, False),
                                ("scancode", 0x1D, False)]),
             "120000002804001d0001001f0001001f0000001d0000"),
            (_encode_unicode_text("hi"), "0700000015020000006869"),
            (_encode_unicode_text("é"), "070000001502000000c3a9"),
        ]
        for body, want_hex in cases:
            self.assertEqual(_frame(body).hex(), want_hex)
        # Exactly the eight allowlisted tags are constructible.
        self.assertEqual({body[0] for body, _ in cases},
                         {2, 42, 5, 6, 7, 8, 40, 21})

    def test_encoder_validation(self):
        for fn in (lambda: _encode_mouse_move(-1, 0),
                   lambda: _encode_mouse_move(0, 65536),
                   lambda: _encode_mouse_button("x1", True),
                   lambda: _encode_mouse_button("left", 1),
                   lambda: _encode_wheel(32768, False),
                   lambda: _encode_wait_frame(0, 60001),
                   lambda: _encode_key_batch([]),
                   lambda: _encode_key_batch(
                       [("scancode", 1, True)] * 11),
                   lambda: _encode_key_batch([("scancode", 65536, True)]),
                   lambda: _encode_unicode_text(""),
                   lambda: _encode_unicode_text("x" * 97),
                   lambda: _encode_unicode_text("\ud800")):
            with self.assertRaises(ValueError):
                fn()

    def test_no_generic_send_surface(self):
        public = {name for name in dir(AgentRpc)
                  if not name.startswith("_")}
        self.assertEqual(public, {"status", "wait_frame", "screenshot",
                                  "mouse_move", "mouse_button", "wheel",
                                  "key_batch", "unicode_text"})
        source = Path(agent_rpc.__file__).read_text().lower()
        for word in ("clipboard", "rail", "resize", "now"):
            self.assertIsNone(re.search(rf"\b{word}\b", source), word)


class ReplyDecodeTests(unittest.TestCase):
    def roundtrip(self, reply_body, call):
        server = OneShotServer(framed(reply_body))
        try:
            return call(server.rpc())
        finally:
            server.close()

    def test_status_full_and_certificate(self):
        info = self.roundtrip(
            status_reply(certificate=("host:3389", "ab" * 32, "untrusted")),
            lambda rpc: rpc.status())
        self.assertEqual(info.state, "Connected")
        self.assertEqual(info.destination, "host:3389")
        self.assertEqual((info.width, info.height), (1600, 1000))
        self.assertTrue(info.credentials_loaded)
        self.assertEqual(info.untrusted_certificate,
                         ("host:3389", "ab" * 32, "untrusted"))
        self.assertEqual((info.frame_number, info.session_id), (42, 7))

    def test_status_legacy_truncation(self):
        full = status_reply()
        # Ends after credentials_loaded: frame/session absent.
        legacy = full[:2 + 1 + len(opt_string("host:3389"))
                      + len(opt_u16(1600)) + len(opt_u16(1000))
                      + len(opt_string(None)) + 1]
        info = self.roundtrip(legacy, lambda rpc: rpc.status())
        self.assertEqual(info.state, "Connected")
        self.assertIsNone(info.frame_number)
        self.assertIsNone(info.session_id)
        # Ends after frame_number: session absent.
        info = self.roundtrip(full[:-len(opt_u64(7))],
                              lambda rpc: rpc.status())
        self.assertEqual(info.frame_number, 42)
        self.assertIsNone(info.session_id)

    def test_screenshot_and_empty_replies(self):
        png = b"\x89PNGdata"
        body = b"\x00\x04" + struct.pack("<HHI", 1600, 1000, len(png)) + png
        self.assertEqual(
            self.roundtrip(body, lambda rpc: rpc.screenshot()),
            (1600, 1000, png))
        self.assertIsNone(self.roundtrip(
            b"\x00\x00", lambda rpc: rpc.mouse_move(1, 2)))

    def test_typed_error_reply(self):
        body = b"\x01\x01" + string("session input channel is full")
        with self.assertRaises(RpcError) as cm:
            self.roundtrip(body, lambda rpc: rpc.unicode_text("secret"))
        self.assertEqual(cm.exception.category, "Unavailable")
        self.assertNotIn("secret", str(cm.exception))

    def test_malformed_replies(self):
        bad_bodies = [
            b"\x09\x00",                       # unknown response tag
            b"\x00\x09",                       # unknown payload tag
            b"\x00\x00",                       # wrong payload for status
            status_reply() + b"\x00",          # trailing bytes
            status_reply(state=9),             # bad state tag
            b"\x01\x09" + string("x"),         # bad error category
            b"\x01\x01\x05\x00\x00\x00ab",     # truncated error string
            status_reply()[:-3],               # truncated session id
        ]
        for body in bad_bodies:
            with self.assertRaises(RpcTransportError,msg=body.hex()):
                self.roundtrip(body, lambda rpc: rpc.status())
        # Invalid UTF-8 destination and invalid bool/presence bytes.
        payload = (b"\x02\x01\x01\x00\x00\x00\xff" + opt_u16(1)
                   + opt_u16(1) + opt_string(None) + b"\x01\x00"
                   + opt_u64(1) + opt_u64(1))
        with self.assertRaises(RpcTransportError):
            self.roundtrip(b"\x00\x01" + payload, lambda rpc: rpc.status())
        payload = (b"\x02" + opt_string("h:1") + opt_u16(1) + opt_u16(1)
                   + opt_string(None) + b"\x02\x00"
                   + opt_u64(1) + opt_u64(1))
        with self.assertRaises(RpcTransportError):
            self.roundtrip(b"\x00\x01" + payload, lambda rpc: rpc.status())

    def test_truncated_and_oversized_frames(self):
        for raw in (b"\x05\x00",  # truncated header
                    struct.pack("<I", 10) + b"\x00\x01",  # truncated body
                    struct.pack("<I", 0),  # zero length
                    struct.pack("<I", 16 * 1024 * 1024 + 1)):  # oversized
            server = OneShotServer(raw)
            try:
                with self.assertRaises(RpcTransportError,msg=raw.hex()):
                    server.rpc().status()
            finally:
                server.close()

    def test_timeout_after_send_and_connect_failure(self):
        server = OneShotServer(framed(status_reply()), delay=1.0)
        try:
            with self.assertRaises(RpcTimeout) as cm:
                server.rpc(timeout_s=0.2).status()
            self.assertTrue(cm.exception.sent)
        finally:
            server.close()
        with tempfile.TemporaryDirectory() as td:
            rpc = AgentRpc(os.path.join(td, "missing.sock"))
            with self.assertRaises(RpcTransportError) as cm:
                rpc.status()
            self.assertFalse(cm.exception.sent)


    def test_total_deadline_not_per_recv(self):
        # A reply trickled a byte at a time must hit the total
        # request deadline, not reset it on every recv.
        reply = framed(status_reply())
        tmp = tempfile.TemporaryDirectory()
        path = os.path.join(tmp.name, "agent.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path); os.chmod(path, 0o600); srv.listen(1)
        def serve():
            conn, _ = srv.accept()
            conn.settimeout(2)
            data = b""
            while len(data) < 5:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            try:
                for i in range(len(reply)):
                    conn.sendall(reply[i:i+1])
                    time.sleep(0.05)
            except OSError:
                pass
            conn.close()
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            started = time.monotonic()
            with self.assertRaises(RpcTimeout) as cm:
                AgentRpc(path, timeout_s=0.25).status()
            self.assertTrue(cm.exception.sent)
            self.assertLess(time.monotonic() - started, 0.8)
        finally:
            thread.join(timeout=3); srv.close(); tmp.cleanup()

    def test_registration_before_connect_and_before_send_gate(self):
        # Socket registers before connect and unregisters by
        # identity; before_send refusal sends nothing (STOP race).
        server = OneShotServer(framed(status_reply()))
        events = []
        def on_socket(sock, registered):
            events.append((sock, registered))
        def before_send():
            raise RpcTransportError("cancelled before send",
                                    sent=False)
        try:
            with self.assertRaises(RpcTransportError) as cm:
                server.rpc(on_socket=on_socket,
                           before_send=before_send).unicode_text(
                               "secret")
            self.assertFalse(cm.exception.sent)
            self.assertEqual([r for _, r in events], [True, False])
            self.assertIs(events[0][0], events[1][0])
        finally:
            server.close()
        self.assertIn(server.received, (b"", None))


class PeerUidTests(unittest.TestCase):
    def test_wrong_peer_uid_sends_nothing(self):
        # Socket file passes the lstat gate (patched owner), but the
        # actual peer uid is ours, not the expected one: the check
        # must fire before any request byte is sent.
        server = OneShotServer(framed(status_reply()))
        expected = os.getuid() + 12345
        fake_stat = SimpleNamespace(
            st_mode=0o140600, st_uid=expected)
        try:
            with mock.patch("desklib.agent_rpc.os.lstat",
                            return_value=fake_stat):
                with self.assertRaises(RpcTransportError) as cm:
                    server.rpc(expected_uid=expected).unicode_text(
                        "secret")
            self.assertFalse(cm.exception.sent)
            self.assertNotIn("secret", str(cm.exception))
        finally:
            server.close()
        self.assertIn(server.received, (b"", None))

    def test_socket_path_gates(self):
        with tempfile.TemporaryDirectory() as td:
            plain = os.path.join(td, "plain")
            Path(plain).write_text("x")
            with self.assertRaises(RpcTransportError):
                AgentRpc(plain).status()
            server = OneShotServer(framed(status_reply()))
            try:
                link = os.path.join(td, "link.sock")
                os.symlink(server.path, link)
                with self.assertRaises(RpcTransportError):
                    AgentRpc(link).status()
                os.chmod(server.path, 0o640)  # group-readable: refuse
                with self.assertRaises(RpcTransportError):
                    server.rpc().status()
            finally:
                server.close()


class FakeSocketIntegrationTests(unittest.TestCase):
    def test_fake_daemon_socket_cross_check(self):
        with tempfile.TemporaryDirectory() as td:
            state = {"daemon": True, "connected": True,
                     "credentials": True, "destination": "host:3389",
                     "width": 320, "height": 240, "frame": 5}
            state_path = os.path.join(td, "s.json")
            log_path = os.path.join(td, "log.jsonl")
            Path(state_path).write_text(json.dumps(state))
            sock = os.path.join(td, f"ironrdp-agent-{os.getuid()}.sock")
            env = dict(os.environ, FAKE_RDP_STATE=state_path,
                       FAKE_RDP_LOG=log_path)
            proc = subprocess.Popen(
                [sys.executable, str(FAKE_SOCKET), sock], env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(200):
                    if os.path.exists(sock):
                        break
                    time.sleep(0.01)
                rpc = AgentRpc(sock, timeout_s=5)
                info = rpc.status()
                self.assertEqual((info.state, info.frame_number),
                                 ("Connected", 5))
                width, height, png = rpc.screenshot()
                self.assertEqual((width, height), (320, 240))
                self.assertTrue(png.startswith(b"\x89PNG"))
                rpc.mouse_move(3, 4)
                rpc.unicode_text("secret-text")
                info = rpc.wait_frame(5, 1000)
                self.assertGreater(info.frame_number, 5)
                with self.assertRaises(RpcError) as cm:
                    rpc.wait_frame(info.frame_number, 50)
                self.assertIn("timed out", cm.exception.message)
                log = Path(log_path).read_text()
                self.assertNotIn("secret-text", log)
                entries = [json.loads(line)
                           for line in log.splitlines()]
                self.assertIn({"rpc": "unicode_text", "text_len": 11},
                              entries)
            finally:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
