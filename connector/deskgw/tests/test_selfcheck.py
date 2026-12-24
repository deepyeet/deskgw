import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from deskgw.__main__ import main as deskgw_main
from deskgw.host import HostConfig
from deskgw.selfcheck import (REASON_CODES, read_version, reason_for_error,
                              run_selfcheck)


def real_cfg(d, **kw):
    binary = Path(d) / "ironrdp-agent"
    binary.write_bytes(b"fake-binary")
    os.chmod(binary, 0o755)
    password = Path(d) / "host-rdp-password"
    password.write_text("not-a-real-password")
    os.chmod(password, 0o600)
    runtime = Path(d) / "run"
    runtime.mkdir(exist_ok=True)
    os.chmod(runtime, 0o700)
    base = dict(enabled=True, host="juju-pc.tail123.ts.net",
                username="owner", cert_sha256="a" * 64,
                binary=str(binary),
                binary_sha256=hashlib.sha256(b"fake-binary").hexdigest(),
                password_file=str(password), runtime_dir=str(runtime))
    base.update(kw)
    return HostConfig(**base)


def by_name(checks):
    return {c["name"]: c for c in checks}


class TestSelfcheck(unittest.TestCase):
    def test_reason_codes_in_sync_with_desklib(self):
        from desklib import REASON_CODES as desklib_codes
        self.assertEqual(REASON_CODES, desklib_codes)

    def test_reason_for_error_mapping(self):
        from desklib import AdapterError
        self.assertEqual(
            reason_for_error(AdapterError("x", reason="CERT_TRUST")),
            "CERT_TRUST")
        self.assertEqual(reason_for_error(AdapterError("x")), "UNKNOWN")
        self.assertEqual(reason_for_error(RuntimeError("x")), "UNKNOWN")
        for name, want in (("desklib", "DESKLIB_MISSING"),
                           ("desklib.adapter", "DESKLIB_MISSING"),
                           ("PIL", "PILLOW_MISSING"),
                           ("PIL.Image", "PILLOW_MISSING"),
                           ("something_else", "UNKNOWN")):
            e = ImportError(f"no {name}")
            e.name = name
            self.assertEqual(reason_for_error(e), want, msg=name)

    def test_all_checks_pass_with_real_files(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            checks = run_selfcheck(real_cfg(d))
            self.assertEqual([c["name"] for c in checks],
                             ["desklib", "pillow", "binary_pin",
                              "password_file", "runtime_dir"])
            self.assertTrue(all(c["ok"] and c["reason"] is None
                                for c in checks), checks)

    def test_binary_pin_mismatch_and_unreadable(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            checks = by_name(run_selfcheck(real_cfg(d, binary_sha256="b" * 64)))
            self.assertEqual(checks["binary_pin"],
                             {"name": "binary_pin", "ok": False,
                              "reason": "BINARY_PIN_MISMATCH"})
            cfg = real_cfg(d, binary=os.path.join(d, "missing"))
            checks = by_name(run_selfcheck(cfg))
            self.assertEqual(checks["binary_pin"]["reason"],
                             "BINARY_UNREADABLE")

    def test_password_file_shape_lstat_only(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            cfg = real_cfg(d)
            opened = []
            real_open = open

            def tracking_open(path, *a, **kw):
                opened.append(str(path))
                return real_open(path, *a, **kw)
            with mock.patch("builtins.open", tracking_open):
                checks = by_name(run_selfcheck(cfg))
            self.assertTrue(checks["password_file"]["ok"])
            self.assertNotIn(cfg.password_file, opened)  # never read
            os.chmod(cfg.password_file, 0o644)
            checks = by_name(run_selfcheck(cfg))
            self.assertEqual(checks["password_file"]["reason"],
                             "PASSWORD_FILE")
            os.chmod(cfg.password_file, 0o600)
            link = os.path.join(d, "pw-link")
            os.symlink(cfg.password_file, link)
            checks = by_name(run_selfcheck(real_cfg(d, password_file=link)))
            self.assertEqual(checks["password_file"]["reason"],
                             "PASSWORD_FILE")
            checks = by_name(run_selfcheck(
                real_cfg(d, password_file=os.path.join(d, "missing"))))
            self.assertEqual(checks["password_file"]["reason"],
                             "PASSWORD_FILE")

    def test_runtime_dir_shape(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            cfg = real_cfg(d)
            os.chmod(cfg.runtime_dir, 0o755)
            checks = by_name(run_selfcheck(cfg))
            self.assertEqual(checks["runtime_dir"]["reason"], "RUNTIME_DIR")
            # Missing under a writable parent is OK: the adapter
            # makedirs it 0700 at connect (review false not-ready).
            checks = by_name(run_selfcheck(
                real_cfg(d, runtime_dir=os.path.join(d, "missing"))))
            self.assertTrue(checks["runtime_dir"]["ok"], checks)
            # Missing under an unwritable ancestor cannot be created.
            checks = by_name(run_selfcheck(
                real_cfg(d, runtime_dir="/proc/deskgw-missing")))
            self.assertEqual(checks["runtime_dir"]["reason"], "RUNTIME_DIR")
            # 0500: no group/other bits, but the daemon cannot write
            # its socket/overlay there (review false-ready).
            os.chmod(cfg.runtime_dir, 0o500)
            checks = by_name(run_selfcheck(cfg))
            self.assertEqual(checks["runtime_dir"]["reason"], "RUNTIME_DIR")
            os.chmod(cfg.runtime_dir, 0o700)

    def test_binary_lstat_regular_size_exec(self):
        # Review: selfcheck opened whatever the binary path pointed
        # at -- FIFO hangs, symlink followed, non-exec/empty/huge
        # passed if the pin matched.
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            cfg = real_cfg(d)
            os.chmod(cfg.binary, 0o644)  # pin matches, not executable
            checks = by_name(run_selfcheck(cfg))
            self.assertEqual(checks["binary_pin"]["reason"],
                             "BINARY_UNREADABLE")
            os.chmod(cfg.binary, 0o755)
            link = os.path.join(d, "bin-link")
            os.symlink(cfg.binary, link)
            checks = by_name(run_selfcheck(real_cfg(d, binary=link)))
            self.assertEqual(checks["binary_pin"]["reason"],
                             "BINARY_UNREADABLE")
            fifo = os.path.join(d, "bin-fifo")
            os.mkfifo(fifo)
            checks = by_name(run_selfcheck(real_cfg(d, binary=fifo)))
            self.assertEqual(checks["binary_pin"]["reason"],
                             "BINARY_UNREADABLE")  # returns, never hangs
            empty = Path(d) / "bin-empty"
            empty.write_bytes(b"")
            os.chmod(empty, 0o755)
            checks = by_name(run_selfcheck(real_cfg(
                d, binary=str(empty),
                binary_sha256=hashlib.sha256(b"").hexdigest())))
            self.assertEqual(checks["binary_pin"]["reason"],
                             "BINARY_UNREADABLE")
            huge = Path(d) / "bin-huge"
            with open(huge, "wb") as f:
                f.truncate((256 << 20) + 1)  # sparse, size checked first
            os.chmod(huge, 0o755)
            checks = by_name(run_selfcheck(real_cfg(d, binary=str(huge))))
            self.assertEqual(checks["binary_pin"]["reason"],
                             "BINARY_UNREADABLE")

    def test_empty_and_oversize_password_file_not_ready(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            cfg = real_cfg(d)
            Path(cfg.password_file).write_text("")
            os.chmod(cfg.password_file, 0o600)
            checks = by_name(run_selfcheck(cfg))
            self.assertEqual(checks["password_file"]["reason"],
                             "PASSWORD_FILE")
            Path(cfg.password_file).write_text("x" * 4097)
            os.chmod(cfg.password_file, 0o600)
            checks = by_name(run_selfcheck(cfg))
            self.assertEqual(checks["password_file"]["reason"],
                             "PASSWORD_FILE")

    def test_pillow_hidden_fails_pillow_check_only(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            cfg = real_cfg(d)
            with mock.patch.dict(sys.modules, {"PIL": None}):
                checks = by_name(run_selfcheck(cfg))
            self.assertEqual(checks["pillow"]["reason"], "PILLOW_MISSING")
            self.assertFalse(checks["pillow"]["ok"])
            self.assertTrue(checks["desklib"]["ok"])

    def test_desklib_hidden_fails_desklib_check(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            cfg = real_cfg(d)
            with mock.patch.dict(sys.modules, {"desklib": None}):
                checks = by_name(run_selfcheck(cfg))
            self.assertEqual(checks["desklib"]["reason"], "DESKLIB_MISSING")

    def test_disabled_host_is_not_ready(self):
        checks = run_selfcheck(HostConfig(enabled=False))
        self.assertEqual(checks, [{"name": "host_config", "ok": False,
                                   "reason": "HOST_DISABLED"}])

    def test_read_version(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            path = os.path.join(d, "RELEASE")
            self.assertEqual(read_version(path), "unknown")
            Path(path).write_text("abc1234\n")
            self.assertEqual(read_version(path), "abc1234")
            Path(path).write_text("/opt/deskgw/abc1234\n")
            self.assertEqual(read_version(path), "unknown")  # no paths out
            Path(path).write_text("not a version!\n")
            self.assertEqual(read_version(path), "unknown")

    def _write_config(self, d, cfg):
        doc = {"host_rdp": {
            "enabled": cfg.enabled, "host": cfg.host,
            "username": cfg.username, "cert_sha256": cfg.cert_sha256,
            "binary": cfg.binary, "binary_sha256": cfg.binary_sha256,
            "password_file": cfg.password_file,
            "runtime_dir": cfg.runtime_dir}}
        path = os.path.join(d, "config.json")
        Path(path).write_text(json.dumps(doc))
        os.chmod(path, 0o600)
        return path

    def test_cli_selfcheck_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            path = self._write_config(d, real_cfg(d))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = deskgw_main(["selfcheck", "--config", path])
            self.assertEqual(rc, 0)
            checks = json.loads(out.getvalue())
            self.assertTrue(all(c["ok"] for c in checks), checks)
            # Failing pin: exit 1, reason in JSON, no path in output.
            path = self._write_config(d, real_cfg(d, binary_sha256="b" * 64))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = deskgw_main(["selfcheck", "--config", path])
            self.assertEqual(rc, 1)
            checks = by_name(json.loads(out.getvalue()))
            self.assertEqual(checks["binary_pin"]["reason"],
                             "BINARY_PIN_MISMATCH")
            self.assertNotIn(d, out.getvalue())

    def test_cli_selfcheck_always_json_on_config_failure(self):
        # Review: missing/malformed config raised a traceback with
        # no JSON on stdout.
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            bad_json = os.path.join(d, "bad.json")
            Path(bad_json).write_text("{not json")
            os.chmod(bad_json, 0o600)
            not_object = os.path.join(d, "list.json")
            Path(not_object).write_text("[1, 2]")
            os.chmod(not_object, 0o600)
            wide_mode = self._write_config(d, real_cfg(d))
            os.chmod(wide_mode, 0o644)
            fifo = os.path.join(d, "config-fifo")
            os.mkfifo(fifo)
            for path in (os.path.join(d, "missing.json"), bad_json,
                         not_object, wide_mode, fifo, d):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), \
                        contextlib.redirect_stderr(err):
                    rc = deskgw_main(["selfcheck", "--config", path])
                self.assertEqual(rc, 1, msg=path)
                checks = json.loads(out.getvalue())  # JSON, no traceback
                self.assertEqual(checks, [{"name": "config", "ok": False,
                                           "reason": "UNKNOWN"}],
                                 msg=path)


if __name__ == "__main__":
    unittest.main()
