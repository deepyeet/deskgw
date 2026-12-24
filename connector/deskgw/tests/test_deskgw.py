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

    def test_torn_tail_recovered_on_open(self):
        # U9: crash mid-append leaves invalid bytes with no trailing
        # newline; that record was never acked, so open truncates it
        # and the chain continues from the last durable record.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            log = AuditLog(path)
            log.append("kill_clear", {})
            log.append("kill_clear", {})
            durable = open(path, "rb").read()
            with open(path, "ab") as f:
                f.write(b'{"seq":3,"ts":1,"eve')  # torn, no newline
            self.assertFalse(AuditLog.verify(path)[0])  # read-only
            log2 = AuditLog(path)
            self.assertEqual(log2.seq, 2)
            self.assertEqual(open(path, "rb").read(), durable)
            log2.append("kill_clear", {})
            ok, seq, _ = AuditLog.verify(path)
            self.assertTrue(ok); self.assertEqual(seq, 3)

    def test_missing_final_newline_repaired(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            AuditLog(path).append("kill_clear", {})
            data = open(path, "rb").read()
            assert data.endswith(b"\n")
            open(path, "wb").write(data[:-1])  # hash-valid, no newline
            log = AuditLog(path)
            self.assertEqual(log.seq, 1)
            self.assertTrue(open(path, "rb").read().endswith(b"\n"))
            log.append("kill_clear", {})
            self.assertTrue(AuditLog.verify(path)[0])

    def test_partial_write_rolls_back(self):
        # A short/failed write must not advance seq or leave torn
        # bytes for the next append to chain onto.
        import unittest.mock as mock
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            log = AuditLog(path)
            log.append("kill_clear", {})
            durable = open(path, "rb").read()
            real_write = os.write
            calls = []

            def flaky(fd, data):
                calls.append(1)
                if len(calls) == 1:
                    return real_write(fd, data[:10])  # partial
                raise OSError("disk full")
            with mock.patch("deskgw.core.os.write", flaky):
                with self.assertRaises(OSError):
                    log.append("kill_clear", {})
            self.assertEqual(log.seq, 1)
            self.assertEqual(open(path, "rb").read(), durable)
            log.append("kill_clear", {})  # chain still usable
            ok, seq, _ = AuditLog.verify(path)
            self.assertTrue(ok); self.assertEqual(seq, 2)

    def test_trailing_blank_lines_truncated_mid_blank_refused(self):
        # Review low6: blank line(s) at EOF are a truncatable
        # tail (verify not-ok, open repairs); a blank line in the
        # middle of the chain is corruption and refuses open.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            log = AuditLog(path)
            log.append("kill_clear", {})
            durable = open(path, "rb").read()
            with open(path, "ab") as f:
                f.write(b"\n  \n")
            self.assertFalse(AuditLog.verify(path)[0])
            log2 = AuditLog(path)
            self.assertEqual(log2.seq, 1)
            self.assertEqual(open(path, "rb").read(), durable)
            log2.append("kill_clear", {})
            self.assertTrue(AuditLog.verify(path)[0])
            lines = open(path, "rb").read().splitlines(True)
            with open(path, "wb") as f:
                f.write(lines[0] + b"\n" + lines[1])
            self.assertFalse(AuditLog.verify(path)[0])
            with self.assertRaises(PolicyError):
                AuditLog(path)

    def test_scan_streams_and_bounds_record_size(self):
        # Review medium5: _scan streams (no whole-file read) and
        # an oversize line is corruption, not a torn tail.
        import unittest.mock as mock
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            log = AuditLog(path)
            for _ in range(5):
                log.append("kill_clear", {})
            real_open = open

            class NoWholeRead:
                def __init__(self, f):
                    self._f = f

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return self._f.__exit__(*a)

                def readline(self, n=-1):
                    return self._f.readline(n)

                def read(self, *a):
                    raise AssertionError("whole-file audit read")
            with mock.patch("deskgw.core.open",
                            lambda *a, **k: NoWholeRead(
                                real_open(*a, **k))):
                ok, seq, _ = AuditLog.verify(path)
            self.assertTrue(ok)
            self.assertEqual(seq, 5)
            with open(path, "ab") as f:
                f.write(b"x" * (AuditLog.MAX_RECORD_BYTES + 10)
                        + b"\n")
            self.assertFalse(AuditLog.verify(path)[0])
            with self.assertRaises(PolicyError):
                AuditLog(path)

    def test_symlink_refused_and_mode_tightened(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            AuditLog(path).append("kill_clear", {})
            os.chmod(path, 0o644)
            AuditLog(path)  # reopen tightens
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            link = os.path.join(d, "link.jsonl")
            os.symlink(path, link)
            with self.assertRaises(PolicyError):
                AuditLog(link)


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
