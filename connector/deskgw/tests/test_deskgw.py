import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from deskgw import Gateway, Ed25519Signer, PolicyError
from deskgw.core import AuditLog
from deskgw.ctl import CtlServer, ctl_request


class Clock:
    def __init__(self):
        self.t = 1_735_000_000.0

    def __call__(self):
        return self.t


def gw(clock=None, audit=None):
    return Gateway(audit_path=audit, signer=Ed25519Signer(b"\x01" * 32),
                   clock=clock or Clock())


class TestLeases(unittest.TestCase):
    def test_arm_require_expire(self):
        c = Clock(); g = gw(c)
        with self.assertRaises(PolicyError):  # host merged+disabled, vm deleted
            g.leases.arm("host", 30)
        with self.assertRaises(PolicyError):
            g.authorize_desktop("host")
        with self.assertRaises(PolicyError):
            g.authorize_desktop("vm")
        g.leases.arm("lr-write", 30, "test")
        self.assertTrue(g.leases.active("lr-write"))
        c.t += 31 * 60
        self.assertFalse(g.leases.active("lr-write"))

    def test_no_renewal_max_idle_kill(self):
        c = Clock(); g = gw(c)
        with self.assertRaises(PolicyError):
            g.leases.arm("lr-write", 481)  # v3 real lease max 8h
        with self.assertRaises(PolicyError):
            g.leases.arm("vm", 30)  # deleted scope
        g.leases.arm("lr-write", 60)
        with self.assertRaises(PolicyError):
            g.leases.arm("lr-write", 30)
        c.t += 601  # lr-write: no idle revoke within 8h lease (v3)
        self.assertTrue(g.leases.active("lr-write"))
        g.leases.revoke("lr-write")
        g.leases.arm("lr-write", 30)
        g.kill()
        self.assertFalse(g.leases.active("lr-write"))
        with self.assertRaises(PolicyError):
            g.leases.arm("lr-write", 30)
        g.leases.clear_kill()
        g.leases.arm("lr-write", 30)

    def test_lr_read_no_lease(self):
        g = gw()
        self.assertIsNone(g.authorize_lr("preview"))
        with self.assertRaises(PolicyError):
            g.authorize_lr("remove")
        with self.assertRaises(PolicyError):  # write needs lease
            g.authorize_lr("export", b"{}")


class TestSessions(unittest.TestCase):
    def test_host_disabled_vm_not_deskgw(self):
        g = gw()
        for t in ("host", "vm", "bogus"):
            with self.assertRaises(PolicyError):
                g.sessions.open(t)


class TestAudit(unittest.TestCase):
    def test_chain_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            g = gw(audit=path)
            g.leases.arm("lr-write", 30)
            g.kill()
            ok, seq, _ = AuditLog.verify(path)
            self.assertTrue(ok); self.assertGreaterEqual(seq, 2)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            lines = open(path).read().splitlines()
            rec = json.loads(lines[0]); rec["event"] = "forged"
            lines[0] = json.dumps(rec)
            open(path, "w").write("\n".join(lines) + "\n")
            self.assertFalse(AuditLog.verify(path)[0])
            with self.assertRaises(PolicyError):
                Gateway(audit_path=path)


class TestGrant(unittest.TestCase):
    def test_rfc8032_vector(self):
        # RFC 8032 TEST 1: empty message
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc4"
                             "4449c5697b326919703bac031cae7f60")
        s = Ed25519Signer(seed)
        self.assertEqual(s.public_key.hex(),
                         "d75a980182b10ab7d54bfed3c964073a"
                         "0ee172f3daa62325af021a68f707511a")
        self.assertEqual(s.sign(b"").hex(),
                         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974"
                         "d873e065224901555fb8821590a33bacc61e39701cf9b46b"
                         "d25bf5f0595bbe24655141438e7a100b")

    def test_grant_format(self):
        g = gw()
        g.leases.arm("lr-write", 30)
        body = b'{"photo_id":123}'
        header = g.authorize_lr("develop-apply", body)
        p64, s64 = header.split(".")
        payload = json.loads(base64.urlsafe_b64decode(p64 + "=="))
        self.assertEqual(payload["scope"], "lr-write")
        self.assertEqual(payload["op"], "develop-apply")
        self.assertEqual(payload["body_sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(payload["exp"] - payload["iat"], 60)
        self.assertEqual(len(payload["nonce"]), 32)
        self.assertEqual(len(base64.urlsafe_b64decode(s64 + "==")), 64)


class TestCtl(unittest.TestCase):
    def test_socket_arm_status_kill_and_uid(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ctl.sock")
            g = gw()
            srv = CtlServer(g, path, allowed_uids=[os.getuid()]).start()
            try:
                r = ctl_request(path, {"cmd": "arm", "scope": "lr-write",
                                       "minutes": 30, "reason": "t"})
                self.assertTrue(r["ok"])
                r = ctl_request(path, {"cmd": "status"})
                self.assertIn("lr-write", r["status"]["leases"]["leases"])
                r = ctl_request(path, {"cmd": "kill"})
                self.assertTrue(r["ok"])
                r = ctl_request(path, {"cmd": "bogus"})
                self.assertIn("error", r)
            finally:
                srv.stop()
            srv = CtlServer(g, path, allowed_uids=[os.getuid() + 9999]).start()
            try:
                self.assertEqual(ctl_request(path, {"cmd": "status"}),
                                 {"error": "forbidden"})
            finally:
                srv.stop()


class TestTestGrant(unittest.TestCase):
    def _payload(self, header):
        return json.loads(base64.urlsafe_b64decode(header.split(".")[0] + "=="))

    def test_auto_test_grant_no_lease(self):
        g = gw()
        h = g.authorize_lr("develop-apply", b"{}", catalog_kind="test")
        self.assertEqual(self._payload(h)["scope"], "lr-write-test")
        h = g.authorize_lr("start-test", b"")
        self.assertEqual(self._payload(h)["scope"], "lr-write-test")
        self.assertEqual(self._payload(h)["op"], "start-test")
        with self.assertRaises(PolicyError):  # real still leased
            g.authorize_lr("develop-apply", b"{}", catalog_kind="real")
        with self.assertRaises(PolicyError):
            g.authorize_lr("develop-apply", b"{}", catalog_kind="bogus")

    def test_kill_blocks_auto_and_lr_write_8h(self):
        c = Clock(); g = gw(c)
        g.leases.arm("lr-write", 480)
        with self.assertRaises(PolicyError):
            g.leases.arm("lr-write", 481)
        c.t += 3600  # no idle revoke for lr-write
        self.assertTrue(g.leases.active("lr-write"))
        g.kill()
        with self.assertRaises(PolicyError):
            g.authorize_lr("export", b"{}", catalog_kind="test")


if __name__ == "__main__":
    unittest.main()
