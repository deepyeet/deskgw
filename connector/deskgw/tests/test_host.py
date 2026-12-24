import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from deskgw import Gateway, Ed25519Signer, PolicyError
from deskgw.core import AuditLog
from deskgw.ctl import CtlServer, ctl_request
from deskgw.host import (HostConfig, HostError, HostService, OwnerAuth,
                         ScreenshotCache)
from deskgw.http_api import LrApi, RateLimiter

TOKEN = "client-token"
HASH = hashlib.sha256(TOKEN.encode()).hexdigest()
AUTH = {"Authorization": f"Bearer {TOKEN}"}
W, H = 320, 240


def png(color=(64, 128, 192), size=(W, H)):
    from PIL import Image
    b = io.BytesIO()
    Image.new("RGB", size, color).save(b, format="PNG")
    return b.getvalue()


class Clock:
    def __init__(self):
        self.t = 1_735_000_000.0

    def __call__(self):
        return self.t


class FakeAdapter:
    """In-memory adapter seam; frame colour / failures scriptable."""

    def __init__(self, mode):
        self.mode = mode
        self.calls = []
        self.connected = False
        self.color = (64, 128, 192)
        self.fail_connect = False
        self.fail_screenshot = False
        self.fail_input = False
        self.cancelled = False
        self.sent = False
        # U4 frame semantics: number rises when the server sends a new
        # frame (input effect / scripted change), not on screenshot.
        self.frame_seq = 1
        self.frame_moves = True
        self.on_wait = None  # hook(after) run inside wait_frame_after
        self.captures = 0

    def connect(self):
        self.calls.append(("connect", self.mode))
        if self.fail_connect:
            raise RuntimeError("connect boom")
        self.connected = True

    def disconnect(self):
        self.calls.append(("disconnect",))
        self.connected = False

    def status(self):
        return "ready" if self.connected else "closed"

    def screenshot(self):
        self.calls.append(("screenshot",))
        self.captures += 1
        if self.fail_screenshot or not self.connected:
            raise RuntimeError("dropped")
        return png(self.color)

    def frame_number(self):
        if self.fail_screenshot or not self.connected:
            return None
        return self.frame_seq

    def wait_frame_after(self, after, timeout_ms):
        if not self.connected:
            raise RuntimeError("session ended")
        if self.on_wait is not None:
            self.on_wait(after)
        return self.frame_seq if self.frame_seq > after else None

    def change_screen(self, color):
        """Scripted desktop change: new colour AND new frame number,
        as the real daemon would report."""
        self.color = color
        self.frame_seq += 1

    def move(self, x, y):
        self._input(("move", x, y))

    def click(self, x, y, button="left", count=1, mods=()):
        call = ("click", x, y, button, count)
        if mods:
            call += (tuple(mods),)
        self._input(call)

    def drag(self, x, y, x2, y2, mods=(), steps=10):
        call = ("drag", x, y, x2, y2)
        if mods or steps != 10:
            call += (tuple(mods), steps)
        self._input(call)

    def scroll(self, x, y, dx, dy):
        self._input(("scroll", x, y, dx, dy))

    def type_text(self, text):
        self._input(("type", text))

    def key(self, chord):
        self._input(("key", chord))

    def _input(self, call):
        self.sent = True
        self.calls.append(call)
        if self.frame_moves:
            self.frame_seq += 1
        if self.fail_input:
            raise RuntimeError("input boom")

    def cancel_current(self):
        self.cancelled = True
        return True


def passing_selfcheck(cfg):
    return [{"name": name, "ok": True, "reason": None}
            for name in ("desklib", "pillow", "binary_pin",
                         "password_file", "runtime_dir")]


def make(clock=None, audit=None, selfcheck_fn=None, **cfgkw):
    clock = clock or Clock()
    cfg = HostConfig(enabled=True, host="juju-pc.tail123.ts.net",
                     username="owner", cert_sha256="a" * 64,
                     binary="/opt/deskgw/ironrdp-agent",
                     binary_sha256="b" * 64,
                     password_file="/var/lib/deskgw/host-rdp-password",
                     width=W, height=H, **cfgkw)
    gw = Gateway(audit_path=audit, signer=Ed25519Signer(b"\x03" * 32),
                 clock=clock, host_enabled=True,
                 host_max_minutes=cfg.lease_max_minutes)
    adapters = []

    def factory(mode):
        a = FakeAdapter(mode)
        adapters.append(a)
        return a

    def advancing_sleep(seconds):
        clock.t += seconds
    # Fake cfg paths do not exist on disk, so the real self-check would
    # fail; tests inject a passing one unless they test selfcheck itself.
    svc = HostService(gw, cfg, adapter_factory=factory, clock=clock,
                      sleep=advancing_sleep,
                      monotonic=lambda: clock.t,
                      selfcheck_fn=selfcheck_fn or passing_selfcheck)
    return gw, svc, adapters, clock


def arm_open(gw, svc, mode="view", minutes=30):
    gw.leases.arm("host", minutes, "reason" if mode == "control" else "",
                  mode=mode)
    return svc.session_open()


class TestHostConfig(unittest.TestCase):
    def test_disabled_default_and_overlay_path_only(self):
        self.assertFalse(HostConfig.from_dict(None).enabled)
        self.assertFalse(HostConfig.from_dict({}).enabled)
        cfg = HostConfig.from_dict({"enabled": False,
                                    "password_file": "/var/lib/deskgw/host-rdp-password"})
        self.assertFalse(cfg.enabled)
        with self.assertRaises(PolicyError):  # password value field refused
            HostConfig.from_dict({"enabled": False, "password": "hunter2"})

    def test_enabled_validation_fail_closed(self):
        base = {"enabled": True, "host": "juju-pc.tail123.ts.net",
                "username": "owner", "cert_sha256": "a" * 64,
                "binary": "/opt/deskgw/ironrdp-agent",
                "binary_sha256": "b" * 64,
                "password_file": "/var/lib/deskgw/host-rdp-password"}
        HostConfig.from_dict(base)
        for bad in [{"host": "juju-pc"}, {"host": "192.168.1.5"},
                    {"host": "8.8.8.8"}, {"host": "127.0.0.1"},
                    {"cert_sha256": ""}, {"binary_sha256": ""},
                    {"binary": "ironrdp-agent"},
                    {"password_file": "relative"},
                    {"lease_max_minutes": 61}, {"width": 10}]:
            with self.assertRaises(PolicyError, msg=str(bad)):
                HostConfig.from_dict({**base, **bad})
        cfg = HostConfig.from_dict({**base, "host": "100.68.1.2"})
        self.assertEqual(cfg.target_config("view").input_level, "none")
        self.assertEqual(cfg.target_config("control").input_level, "full")
        self.assertTrue(cfg.target_config("control").nla)


class TestHostLease(unittest.TestCase):
    def test_modes_reason_no_upgrade_max(self):
        gw, svc, _, _ = make()
        with self.assertRaises(PolicyError):  # control needs reason
            gw.leases.arm("host", 30, "", mode="control")
        with self.assertRaises(PolicyError):  # max 60
            gw.leases.arm("host", 61, mode="view")
        lease = gw.leases.arm("host", 30)  # default view
        self.assertEqual(lease["mode"], "view")
        with self.assertRaises(PolicyError):  # no in-place upgrade/renewal
            gw.leases.arm("host", 30, "r", mode="control")
        with self.assertRaises(PolicyError):  # view cannot control
            gw.leases.require("host", mode="control")
        gw.leases.revoke_host("test")
        gw.leases.arm("host", 15, "edit", mode="control")
        self.assertEqual(gw.leases.require("host", mode="control")["mode"],
                         "control")

    def test_disabled_gateway_refuses_arm_and_session(self):
        gw = Gateway(signer=Ed25519Signer(b"\x03" * 32))
        with self.assertRaises(PolicyError):
            gw.leases.arm("host", 30)
        with self.assertRaises(PolicyError):
            gw.sessions.open("host")
        with self.assertRaises(PolicyError):
            gw.authorize_desktop("host", input_op=True)

    def test_expiry_and_idle_teardown_via_sweep(self):
        # U10 corrected: idle closes the session and suspends the
        # lease until its original expiry; it does not revoke.
        gw, svc, adapters, clock = make()
        opened = arm_open(gw, svc, mode="control", minutes=30)
        shot = svc.screenshot()
        self.assertEqual(gw.sessions.get("host")["state"], "READY")
        clock.t += 601  # idle 10m, no calls in between
        gw.leases.sweep()
        lease = gw.leases.get("host")
        self.assertIsNotNone(lease)
        self.assertTrue(lease["suspended"])
        self.assertEqual(lease["lease_id"], opened["lease_id"])
        self.assertEqual(gw.sessions.get("host")["state"], "CLOSED")
        self.assertIn(("disconnect",), adapters[0].calls)
        self.assertEqual(len(svc.cache), 0)
        status = svc.status()
        self.assertTrue(status["lease"]["suspended"])
        self.assertEqual(status["lease"]["seconds_remaining"],
                         30 * 60 - 601)
        # Ops while suspended: SESSION_NOT_READY (reopen), not
        # LEASE_REQUIRED (re-arm), and zero input.
        with self.assertRaises(HostError) as cm:
            svc.batch({"base_shot": shot.shot_id, "ops": [
                {"op": "move", "x": 1, "y": 1}]})
        self.assertEqual(cm.exception.code, "SESSION_NOT_READY")
        with self.assertRaises(HostError) as cm:
            svc.screenshot()
        self.assertEqual(cm.exception.code, "SESSION_NOT_READY")
        # No renewal/re-arm while suspended.
        with self.assertRaises(PolicyError):
            gw.leases.arm("host", 30, "again", mode="control")
        # Reopen without re-arm: epoch raises, mark clears, old
        # base shot refused, expiry unchanged.
        reopened = svc.session_open()
        self.assertEqual(reopened["lease_id"], opened["lease_id"])
        self.assertEqual(reopened["epoch"], opened["epoch"] + 1)
        self.assertFalse(gw.leases.get("host")["suspended"])
        with self.assertRaises(HostError) as cm:
            svc.batch({"base_shot": shot.shot_id, "ops": [
                {"op": "move", "x": 1, "y": 1}]})
        self.assertEqual(cm.exception.code, "STALE_VIEW")
        svc.screenshot()
        self.assertEqual(len(svc.cache), 1)
        # Expiry at the original minute ends it for good.
        clock.t += 30 * 60 - 601
        gw.leases.sweep()
        self.assertFalse(gw.leases.active("host"))
        self.assertEqual(len(svc.cache), 0)
        with self.assertRaises(HostError) as cm:
            svc.session_open()
        self.assertEqual(cm.exception.code, "LEASE_REQUIRED")

    def test_idle_suspended_expiry_and_stop_end_lease(self):
        gw, svc, adapters, clock = make()
        arm_open(gw, svc, minutes=30)
        clock.t += 601
        gw.leases.sweep()
        self.assertTrue(gw.leases.get("host")["suspended"])
        clock.t += 30 * 60  # past original expiry while suspended
        gw.leases.sweep()
        self.assertIsNone(gw.leases.get("host"))
        # STOP while suspended ends the lease (no reopen after).
        arm_open(gw, svc, minutes=30)
        clock.t += 601
        gw.leases.sweep()
        self.assertTrue(gw.leases.get("host")["suspended"])
        self.assertTrue(gw.stop_host(source="ctl"))
        self.assertIsNone(gw.leases.get("host"))
        # Failed reopen keeps the lease suspended for a retry;
        # close while suspended is allowed and does not resume.
        arm_open(gw, svc, minutes=30)
        clock.t += 601
        gw.leases.sweep()
        real_factory = svc._factory
        def failing_factory(mode):
            a = real_factory(mode)
            a.fail_connect = True
            return a
        svc._factory = failing_factory
        with self.assertRaises(HostError):
            svc.session_open()
        self.assertTrue(gw.leases.get("host")["suspended"])
        svc._factory = real_factory
        self.assertEqual(svc.session_close()["state"], "CLOSED")
        self.assertTrue(gw.leases.get("host")["suspended"])
        svc.session_open()
        self.assertFalse(gw.leases.get("host")["suspended"])

    def test_live_view_frames_are_not_activity(self):
        # U10 corrected (bb1d88a was wrong): owner watching does
        # not reset idle; the session closes and lease suspends.
        gw, svc, adapters, clock = make()
        arm_open(gw, svc, minutes=60)
        clock.t += 500
        svc.live_frame()
        clock.t += 500  # 1000s since arm/open, 500s since frame
        gw.leases.sweep()
        self.assertTrue(gw.leases.get("host")["suspended"])
        self.assertEqual(gw.sessions.get("host")["state"], "CLOSED")
        with self.assertRaises(HostError) as cm:
            svc.live_frame()
        self.assertEqual(cm.exception.code, "NO_ACTIVE_SESSION")

    def test_timer_thread_proactive(self):
        gw, svc, adapters, clock = make()
        arm_open(gw, svc, minutes=1)
        clock.t += 61
        gw.leases.start_timer(interval=0.05)
        try:
            deadline = time.time() + 3
            while time.time() < deadline and gw.leases.active("host"):
                time.sleep(0.02)
        finally:
            gw.leases.stop_timer()
        self.assertFalse(gw.leases.active("host"))
        self.assertIn(("disconnect",), adapters[0].calls)
        with self.assertRaises(PolicyError):
            gw.leases.start_timer(interval=6)

    def test_revoke_host_leaves_lr_and_kill_blocks(self):
        gw, svc, _, _ = make()
        gw.leases.arm("lr-write", 30, "edits")
        arm_open(gw, svc)
        self.assertTrue(gw.stop_host(source="ctl"))
        self.assertFalse(gw.leases.active("host"))
        self.assertTrue(gw.leases.active("lr-write"))
        arm_open(gw, svc)
        gw.kill()
        self.assertFalse(gw.leases.active("host"))
        self.assertFalse(gw.leases.active("lr-write"))
        with self.assertRaises(PolicyError):
            gw.leases.arm("host", 30)

    def test_reason_audited_and_schema_enforced(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            gw, svc, _, _ = make(audit=path)
            gw.leases.arm("host", 15, "fix catalog", mode="control")
            gw.leases.arm("lr-write", 30, "edits")
            recs = [json.loads(l) for l in open(path)]
            arms = [r for r in recs if r["event"] == "lease_arm"]
            self.assertEqual(arms[0]["data"]["reason"], "fix catalog")
            self.assertEqual(arms[0]["data"]["mode"], "control")
            self.assertEqual(arms[1]["data"]["reason"], "edits")
            self.assertTrue(AuditLog.verify(path)[0])
            with self.assertRaises(PolicyError):  # smuggled field refused
                gw.audit.append("screenshot", {"shot_id": "x", "text": "secret"})
            with self.assertRaises(PolicyError):  # unknown event refused
                gw.audit.append("whatever", {})


class TestScreenshotCache(unittest.TestCase):
    def test_ram_cache_ttl_cap_random_ids(self):
        clock = Clock()
        cache = ScreenshotCache(ttl=600, clock=clock, max_shots=2)
        a = cache.put(b"a" * 10, 1, None, 1, 1)
        b = cache.put(b"b" * 10, 1, None, 1, 1)
        c = cache.put(b"c" * 10, 1, None, 1, 1)
        self.assertTrue(a.shot_id.startswith("s_host_"))
        self.assertNotEqual(a.shot_id, "s_host_" + a.sha256[:32])
        self.assertIsNone(cache.get(a.shot_id))  # evicted, cap 2
        clock.t += 601
        self.assertIsNone(cache.get(c.shot_id))  # TTL

    def test_screenshot_region_ack_epoch(self):
        gw, svc, _, _ = make()
        with self.assertRaises(HostError):  # no lease
            svc.screenshot()
        out = arm_open(gw, svc)
        shot = svc.screenshot()
        self.assertEqual(shot.epoch, out["epoch"])
        region = svc.screenshot(region=[10, 10, 40, 30])
        from desklib.imaging import png_size
        self.assertEqual(png_size(region.data), (40, 30))
        self.assertEqual(svc.get_shot(region.shot_id).shot_id, region.shot_id)
        self.assertEqual(svc.ack(region.shot_id), {"acked": 1})
        with self.assertRaises(HostError) as cm:
            svc.get_shot(region.shot_id)
        self.assertEqual(cm.exception.code, "SHOT_GONE")
        with self.assertRaises(HostError):  # bad region, never full frame
            svc.screenshot(region=[W - 1, 0, 40, 30])
        # close + reopen increments epoch; old shots gone
        svc.session_close()
        gw.leases.revoke_host("t")
        out2 = arm_open(gw, svc)
        self.assertEqual(out2["epoch"], out["epoch"] + 1)
        with self.assertRaises(HostError):
            svc.get_shot(shot.shot_id)


class TestBatch(unittest.TestCase):
    def _control(self):
        gw, svc, adapters, clock = make()
        arm_open(gw, svc, mode="control")
        return gw, svc, adapters, clock

    def test_view_lease_cannot_batch(self):
        gw, svc, _, _ = make()
        arm_open(gw, svc, mode="view")
        shot = svc.screenshot()
        with self.assertRaises(HostError) as cm:
            svc.batch({"base_shot": shot.shot_id,
                       "ops": [{"op": "move", "x": 1, "y": 1}]})
        self.assertEqual(cm.exception.code, "LEASE_REQUIRED")

    def test_batch_happy_audit_redacted(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            gw, svc, adapters, _ = make(audit=path)
            arm_open(gw, svc, mode="control")
            shot = svc.screenshot()
            out = svc.batch({"base_shot": shot.shot_id, "ops": [
                {"op": "click", "x": 10, "y": 10, "button": "left", "count": 1},
                {"op": "type", "text": "SENTINEL-TYPED"},
                {"op": "key", "chord": "ctrl+s"}]})
            self.assertEqual((out["completed_ops"], out["error"]), (3, None))
            self.assertTrue(out["shot_id"].startswith("s_host_"))
            self.assertEqual(svc.get_shot(out["shot_id"]).sha256,
                             out["shot_sha256"])
            raw = open(path).read()
            self.assertNotIn("SENTINEL-TYPED", raw)
            self.assertIn('"text_len":14', raw)
            self.assertTrue(AuditLog.verify(path)[0])

    def test_batch_schema_strict(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        for ops in [[{"op": "click", "x": 1, "y": 1}],  # missing fields
                    [{"op": "move", "x": 1, "y": 1, "z": 2}],
                    [{"op": "move", "x": W, "y": 1}],
                    [{"op": "key", "chord": "win+r"}],
                    [{"op": "shell"}],
                    [{"op": "type", "text": ""}]]:
            with self.assertRaises(HostError, msg=str(ops)):
                svc.batch({"base_shot": shot.shot_id, "ops": ops})
        with self.assertRaises(HostError):  # unknown top-level field
            svc.batch({"base_shot": shot.shot_id, "ops": [
                {"op": "move", "x": 1, "y": 1}], "observe": True})

    def test_stale_view_zero_input(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        adapters[0].change_screen((255, 255, 255))  # changed since base
        before = list(adapters[0].calls)
        with self.assertRaises(HostError) as cm:
            svc.batch({"base_shot": shot.shot_id,
                       "ops": [{"op": "click", "x": 10, "y": 10,
                                "button": "left", "count": 1}]})
        self.assertEqual(cm.exception.code, "STALE_VIEW")
        inputs = [c for c in adapters[0].calls[len(before):]
                  if c[0] in ("click", "type", "key", "move")]
        self.assertEqual(inputs, [])

    def test_input_failure_lost_and_lease_revoked(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        adapters[0].fail_input = True
        out = svc.batch({"base_shot": shot.shot_id,
                         "ops": [{"op": "move", "x": 1, "y": 1}]})
        self.assertEqual(out["error"], "OUTCOME_UNKNOWN")
        self.assertEqual(gw.sessions.get("host")["state"], "LOST")
        self.assertFalse(gw.leases.active("host"))

    def test_screenshot_drop_lost_no_reconnect(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc)
        adapters[0].fail_screenshot = True
        with self.assertRaises(HostError) as cm:
            svc.screenshot()
        self.assertEqual(cm.exception.code, "SESSION_LOST")
        self.assertFalse(gw.leases.active("host"))
        self.assertEqual(len(adapters), 1)  # never auto-reconnects

    def test_wait_ops(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "wait_stable", "quiet_ms": 400, "timeout_ms": 5000}]})
        self.assertEqual((out["completed_ops"], out["error"]), (1, None))
        shot = svc.screenshot()
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "wait_change", "timeout_ms": 1000}]})
        self.assertEqual(out["error"], "WAIT_TIMEOUT")

    def test_connect_failures_revoke_after_three(self):
        gw, svc, adapters, _ = make()
        gw.leases.arm("host", 30, mode="view")
        orig_factory = svc._factory

        def failing(mode):
            a = orig_factory(mode)
            a.fail_connect = True
            return a
        svc._factory = failing
        for _ in range(3):
            with self.assertRaises(HostError):
                svc.session_open()
        self.assertFalse(gw.leases.active("host"))



class TestRefusedInputU1(unittest.TestCase):
    """U1: refused input never revokes the lease. Whole-batch validation
    up front (BAD_BATCH + op_index, zero input), OP_REFUSED for a
    PolicyError before any input child spawned, FRAME_UNREADABLE for an
    undecodable frame in a wait; anything that may have been delivered
    is still OUTCOME_UNKNOWN + revoke."""

    def _control(self):
        gw, svc, adapters, clock = make()
        arm_open(gw, svc, mode="control")
        return gw, svc, adapters, clock

    def test_bad_ops_bad_batch_zero_input_lease_kept(self):
        bad_ops = [
            {"op": "key", "chord": "escape"},
            {"op": "key", "chord": "alt+f4"},
            {"op": "key", "chord": "foo"},
            {"op": "key", "chord": "ctrl+alt+delete"},
            {"op": "key", "chord": "delete+alt+ctrl"},
            {"op": "type", "text": "a" * 100 + "\x1b"},
            {"op": "type", "text": "\ud800"},
            {"op": "type", "text": "ok\x7f"},
        ]
        for op in bad_ops:
            gw, svc, adapters, _ = self._control()
            shot = svc.screenshot()
            before = list(adapters[0].calls)
            with self.assertRaises(HostError, msg=str(op)) as cm:
                svc.batch({"base_shot": shot.shot_id, "ops": [op]})
            self.assertEqual(cm.exception.code, "BAD_BATCH", msg=str(op))
            self.assertEqual(cm.exception.op_index, 0, msg=str(op))
            # Zero input, not even a stale-check capture: validation is
            # before everything.
            self.assertEqual(adapters[0].calls, before, msg=str(op))
            self.assertTrue(gw.leases.active("host"), msg=str(op))
            self.assertEqual(gw.sessions.get("host")["state"], "READY")
            # And the session still works afterwards.
            out = svc.batch({"base_shot": shot.shot_id,
                             "ops": [{"op": "move", "x": 1, "y": 1}]})
            self.assertEqual((out["completed_ops"], out["error"]), (1, None))

    def test_bad_op_at_index_3_sends_nothing_for_ops_0_to_2(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        before = list(adapters[0].calls)
        ops = [{"op": "move", "x": 1, "y": 1},
               {"op": "click", "x": 2, "y": 2, "button": "left", "count": 1},
               {"op": "key", "chord": "ctrl+s"},
               {"op": "key", "chord": "foo"}]
        with self.assertRaises(HostError) as cm:
            svc.batch({"base_shot": shot.shot_id, "ops": ops})
        self.assertEqual(cm.exception.code, "BAD_BATCH")
        self.assertEqual(cm.exception.op_index, 3)
        self.assertEqual(adapters[0].calls, before)  # ops 0-2 never ran
        self.assertTrue(gw.leases.active("host"))

    def test_undecodable_frame_in_wait_stable_keeps_lease(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        adapter = adapters[0]
        orig_screenshot = adapter.screenshot
        corrupt = png()[:33] + b"\x00" * 100  # header/size ok, undecodable
        state = {"corrupt": False}
        orig_click = adapter.click

        def click(x, y, button="left", count=1, **kw):
            orig_click(x, y, button, count)  # bumps frame number
            state["corrupt"] = True

        def screenshot():
            if state["corrupt"]:
                adapter.calls.append(("screenshot",))
                adapter.captures += 1
                return corrupt
            return orig_screenshot()
        adapter.click = click
        adapter.screenshot = screenshot
        # U4: the wait only captures when a newer frame arrives; the
        # click's new frame is the undecodable one.
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "click", "x": 1, "y": 1, "button": "left", "count": 1},
            {"op": "wait_stable", "quiet_ms": 400, "timeout_ms": 5000}]})
        self.assertEqual(out["error"], "FRAME_UNREADABLE")
        self.assertEqual(out["completed_ops"], 1)
        self.assertTrue(gw.leases.active("host"))
        self.assertEqual(gw.sessions.get("host")["state"], "READY")
        adapter.screenshot = orig_screenshot
        adapter.click = orig_click
        shot = svc.screenshot()
        out = svc.batch({"base_shot": shot.shot_id,
                         "ops": [{"op": "move", "x": 1, "y": 1}]})
        self.assertEqual((out["completed_ops"], out["error"]), (1, None))

    def test_policy_error_before_sent_is_op_refused_lease_kept(self):
        from desklib import PolicyError as AdapterPolicyError
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()

        def refused(chord):
            raise AdapterPolicyError("key chord not allowlisted")
        adapters[0].key = refused
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "move", "x": 1, "y": 1},
            {"op": "key", "chord": "ctrl+s"},
            {"op": "move", "x": 2, "y": 2}]})
        self.assertEqual(out["error"], "OP_REFUSED")
        self.assertEqual(out["completed_ops"], 1)  # batch stopped at op 1
        self.assertTrue(gw.leases.active("host"))
        self.assertEqual(gw.sessions.get("host")["state"], "READY")

    def test_input_not_sent_and_type_partial_keep_lease(self):
        # U7: typed daemon refusal = message not queued. OP_NOT_SENT
        # / TYPE_PARTIAL stop the batch, keep session and lease, and
        # TYPE_PARTIAL carries the accepted character count into the
        # result and the stored batch outcome.
        from desklib import InputNotSent, TypePartial
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()

        def refused(x, y, button="left", count=1, **kw):
            adapters[0].sent = True
            raise InputNotSent("daemon refused input")
        adapters[0].click = refused
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "click", "x": 1, "y": 1, "button": "left",
             "count": 1},
            {"op": "move", "x": 2, "y": 2}]})
        self.assertEqual((out["completed_ops"], out["error"]),
                         (0, "OP_NOT_SENT"))
        self.assertTrue(gw.leases.active("host"))
        self.assertEqual(gw.sessions.get("host")["state"], "READY")
        self.assertIsNotNone(out["shot_id"])  # post-shot still taken

        def partial(text):
            adapters[0].sent = True
            raise TypePartial(96)
        adapters[0].type_text = partial
        shot = svc.screenshot()
        out = svc.batch({"base_shot": shot.shot_id,
                         "batch_id": "b" * 32,
                         "ops": [{"op": "type", "text": "x" * 200}]})
        self.assertEqual((out["completed_ops"], out["error"],
                          out["typed_chars"]), (0, "TYPE_PARTIAL", 96))
        self.assertTrue(gw.leases.active("host"))
        outcome = svc.batch_outcome("b" * 32)
        self.assertEqual((outcome["error"], outcome["typed_chars"]),
                         ("TYPE_PARTIAL", 96))

    def test_policy_error_after_sent_is_outcome_unknown_revoked(self):
        from desklib import PolicyError as AdapterPolicyError
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()

        def refused_after_send(chord):
            adapters[0].sent = True  # an input child already spawned
            raise AdapterPolicyError("refused mid-chord")
        adapters[0].key = refused_after_send
        out = svc.batch({"base_shot": shot.shot_id,
                         "ops": [{"op": "key", "chord": "ctrl+s"}]})
        self.assertEqual(out["error"], "OUTCOME_UNKNOWN")
        self.assertFalse(gw.leases.active("host"))
        self.assertEqual(gw.sessions.get("host")["state"], "LOST")

    def test_adapter_without_sent_counts_as_sent(self):
        from desklib import PolicyError as AdapterPolicyError
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        del adapters[0].sent

        def refused(chord):
            raise AdapterPolicyError("key chord not allowlisted")
        adapters[0].key = refused
        out = svc.batch({"base_shot": shot.shot_id,
                         "ops": [{"op": "key", "chord": "ctrl+s"}]})
        self.assertEqual(out["error"], "OUTCOME_UNKNOWN")
        self.assertFalse(gw.leases.active("host"))

    def test_every_validator_word_accepted_by_adapter(self):
        from desklib.adapter import (ALLOWED_KEYS, HOST_ALLOWED_KEYS,
                                     KEY_SCANCODES, validate_chord)
        from desklib.batch import validate_host_batch
        base = "s_host_" + "a" * 32
        for word in sorted(ALLOWED_KEYS):
            self.assertIn(word, KEY_SCANCODES)
            self.assertEqual(validate_chord(word, "full"), [word])
            validate_host_batch(
                {"base_shot": base, "ops": [{"op": "key", "chord": word}]},
                W, H)
        for word in sorted(HOST_ALLOWED_KEYS):
            self.assertEqual(validate_chord(word, "limited"), [word])
        for chord in ("ctrl+s", "alt+tab", "shift+tab", "ctrl+shift+z"):
            validate_host_batch(
                {"base_shot": base, "ops": [{"op": "key", "chord": chord}]},
                W, H)

    def test_http_detail_and_op_index_only_where_gateway_written(self):
        gw, svc, adapters, _ = self._control()
        api = LrApi(gw, HASH, lambda op, body, grant: (200, {"ok": True}),
                    rate_limiter=RateLimiter(rate=1000, burst=1000),
                    host=svc)
        code, _, body, hdr = api.handle("POST", "/v1/host/screenshot",
                                        AUTH, b"{}")
        sid = hdr["X-Shot-Id"]
        # BAD_BATCH: detail + op_index, typed text never in detail.
        doc = {"base_shot": sid, "ops": [
            {"op": "move", "x": 1, "y": 1},
            {"op": "type", "text": "SENTINEL-TYPED" + "a" * 100 + "\x1b"}]}
        code, _, body, _ = api.handle("POST", "/v1/host/batch", AUTH,
                                      json.dumps(doc).encode())
        out = json.loads(body)
        self.assertEqual(code, 400)
        self.assertEqual(out["error"], "BAD_BATCH")
        self.assertEqual(out["op_index"], 1)
        self.assertIn("detail", out)
        self.assertNotIn("SENTINEL-TYPED", body.decode())
        self.assertTrue(gw.leases.active("host"))
        # BAD_REGION: detail.
        code, _, body, _ = api.handle(
            "POST", "/v1/host/screenshot", AUTH,
            json.dumps({"region": [W - 1, 0, 40, 30]}).encode())
        out = json.loads(body)
        self.assertEqual((code, out["error"]), (400, "BAD_REGION"))
        self.assertIn("detail", out)
        # STALE_VIEW: detail.
        adapters[0].change_screen((255, 255, 255))
        doc = {"base_shot": sid, "ops": [{"op": "move", "x": 1, "y": 1}]}
        code, _, body, _ = api.handle("POST", "/v1/host/batch", AUTH,
                                      json.dumps(doc).encode())
        out = json.loads(body)
        self.assertEqual((code, out["error"]), (409, "STALE_VIEW"))
        self.assertIn("detail", out)
        self.assertNotIn("op_index", out)
        # Other host errors: no detail at all.
        gw.leases.revoke_host("test")
        code, _, body, _ = api.handle("POST", "/v1/host/batch", AUTH,
                                      json.dumps(doc).encode())
        out = json.loads(body)
        self.assertEqual(out["error"], "LEASE_REQUIRED")
        self.assertNotIn("detail", out)


class TestInputVocabU8(unittest.TestCase):
    """U8: required+optional field sets, mods/steps pass-through,
    expect against a cached shot (EXPECT_FAILED keeps the lease and
    sends nothing further)."""

    def _control(self):
        gw, svc, adapters, clock = make()
        arm_open(gw, svc, mode="control")
        return gw, svc, adapters, clock

    def test_schema_unknown_optional_and_bad_values_zero_input(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        bad_ops = [
            {"op": "click", "x": 1, "y": 1, "button": "left",
             "count": 1, "foo": 1},
            {"op": "click", "x": 1, "y": 1, "button": "left",
             "count": 1, "mods": ["ctrl", "ctrl"]},
            {"op": "click", "x": 1, "y": 1, "button": "left",
             "count": 1, "mods": ["win"]},
            {"op": "drag", "x": 1, "y": 1, "x2": 2, "y2": 2, "steps": 0},
            {"op": "drag", "x": 1, "y": 1, "x2": 2, "y2": 2, "steps": 51},
            {"op": "expect", "x": 0, "y": 0, "h": 10,
             "max_diff_pct": 1, "timeout_ms": 1000},
            {"op": "expect", "x": 300, "y": 0, "w": 21, "h": 10,
             "max_diff_pct": 1, "timeout_ms": 1000},
            {"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10,
             "max_diff_pct": 101, "timeout_ms": 1000},
            {"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10,
             "max_diff_pct": float("nan"), "timeout_ms": 1000},
            {"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10,
             "max_diff_pct": 1, "timeout_ms": 1000, "shot": "nope"},
            {"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10,
             "max_diff_pct": 1, "timeout_ms": 1000, "foo": 1},
        ]
        for op in bad_ops:
            with self.assertRaises(HostError, msg=str(op)) as cm:
                svc.batch({"base_shot": shot.shot_id, "ops": [op]})
            self.assertEqual(cm.exception.code, "BAD_BATCH", str(op))
        inputs = [c for c in adapters[0].calls
                  if c[0] in ("click", "drag", "move", "key", "type")]
        self.assertEqual(inputs, [])
        self.assertTrue(gw.leases.active("host"))

    def test_mods_steps_pass_through(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "click", "x": 10, "y": 10, "button": "left",
             "count": 1, "mods": ["ctrl"]},
            {"op": "drag", "x": 10, "y": 10, "x2": 50, "y2": 50,
             "mods": ["shift"], "steps": 5},
            {"op": "key", "chord": "f5"}]})
        self.assertEqual((out["completed_ops"], out["error"]), (3, None))
        self.assertIn(("click", 10, 10, "left", 1, ("ctrl",)),
                      adapters[0].calls)
        self.assertIn(("drag", 10, 10, 50, 50, ("shift",), 5),
                      adapters[0].calls)

    def test_expect_immediate_and_region_reference_offset(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "expect", "x": 0, "y": 0, "w": W, "h": H,
             "max_diff_pct": 0, "timeout_ms": 1000}]})
        self.assertEqual((out["completed_ops"], out["error"]), (1, None))
        # Region reference: expect region inside it, offset-adjusted.
        region = svc.screenshot(region=[10, 10, 64, 48])
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "expect", "x": 20, "y": 20, "w": 32, "h": 24,
             "shot": region.shot_id, "max_diff_pct": 0,
             "timeout_ms": 1000}]})
        self.assertEqual((out["completed_ops"], out["error"]), (1, None))
        # Expect region outside the reference region: EXPECT_FAILED.
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "expect", "x": 200, "y": 20, "w": 32, "h": 24,
             "shot": region.shot_id, "max_diff_pct": 0,
             "timeout_ms": 1000}]})
        self.assertEqual((out["completed_ops"], out["error"]),
                         (0, "EXPECT_FAILED"))
        self.assertTrue(gw.leases.active("host"))

    def test_expect_success_after_change_and_timeout_keeps_lease(self):
        gw, svc, adapters, _ = self._control()
        base = svc.screenshot()  # blue
        adapters[0].change_screen((255, 255, 255))
        white = svc.screenshot()
        adapters[0].change_screen((64, 128, 192))
        orig_click = adapters[0].click

        def click(x, y, button="left", count=1, **kw):
            orig_click(x, y, button, count, **kw)
            adapters[0].color = (255, 255, 255)
        adapters[0].click = click
        out = svc.batch({"base_shot": base.shot_id, "ops": [
            {"op": "click", "x": 10, "y": 10, "button": "left",
             "count": 1},
            {"op": "expect", "x": 0, "y": 0, "w": W, "h": H,
             "shot": white.shot_id, "max_diff_pct": 0,
             "timeout_ms": 1000}]})
        self.assertEqual((out["completed_ops"], out["error"]), (2, None))
        # Now white vs blue base: expect fails, later op not sent.
        out = svc.batch({"base_shot": white.shot_id, "ops": [
            {"op": "expect", "x": 0, "y": 0, "w": W, "h": H,
             "shot": base.shot_id, "max_diff_pct": 0,
             "timeout_ms": 1000},
            {"op": "move", "x": 1, "y": 1}]})
        self.assertEqual((out["completed_ops"], out["error"]),
                         (0, "EXPECT_FAILED"))
        self.assertTrue(gw.leases.active("host"))
        self.assertEqual(gw.sessions.get("host")["state"], "READY")
        moves = [c for c in adapters[0].calls if c[0] == "move"]
        self.assertEqual(moves, [])

    def test_expect_missing_and_wrong_epoch_shot(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        missing = "s_host_" + "0" * 32
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10,
             "shot": missing, "max_diff_pct": 0, "timeout_ms": 1000}]})
        self.assertEqual(out["error"], "EXPECT_FAILED")
        epoch = gw.sessions.get("host")["epoch"]
        stale = svc.cache.put(png(), epoch + 99, None, W, H)
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10,
             "shot": stale.shot_id, "max_diff_pct": 0,
             "timeout_ms": 1000}]})
        self.assertEqual(out["error"], "EXPECT_FAILED")
        self.assertTrue(gw.leases.active("host"))


    def test_u7u8_review_region_guard_all_coord_ops(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc, mode="control")
        region = svc.screenshot(region=[10, 10, 32, 24])
        # First op inside, later ops outside: zero input, STALE.
        for ops in (
                [{"op": "move", "x": 20, "y": 20},
                 {"op": "click", "x": 200, "y": 20,
                  "button": "left", "count": 1}],
                [{"op": "move", "x": 20, "y": 20},
                 {"op": "drag", "x": 20, "y": 20,
                  "x2": 20, "y2": 200}],
                [{"op": "key", "chord": "esc"},
                 {"op": "scroll", "x": 200, "y": 20,
                  "dx": 0, "dy": 1}]):
            with self.assertRaises(HostError) as cm:
                svc.batch({"base_shot": region.shot_id, "ops": ops})
            self.assertEqual(cm.exception.code, "STALE_VIEW")
        inputs = [c for c in adapters[0].calls
                  if c[0] in ("click", "drag", "move", "scroll", "key")]
        self.assertEqual(inputs, [])

    def test_u7u8_review_expect_prevalidate_and_pin(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc, mode="control")
        shot = svc.screenshot()
        # Bad expect reference at index 1: ops before it send
        # nothing (prevalidated), result names the expect op.
        out = svc.batch({"base_shot": shot.shot_id,
                         "settle_ms": 0, "ops": [
            {"op": "click", "x": 5, "y": 5, "button": "left",
             "count": 1},
            {"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10,
             "max_diff_pct": 0, "timeout_ms": 100,
             "shot": "s_host_" + "0" * 32}]})
        self.assertEqual((out["completed_ops"], out["error"],
                          out["op_index"]),
                         (0, "EXPECT_FAILED", 1))
        self.assertNotIn(("click", 5, 5, "left", 1),
                         adapters[0].calls)
        self.assertTrue(gw.leases.active("host"))
        # Pinned: reference evicted from the cache mid-batch (by
        # the click) still satisfies the expect.
        shot = svc.screenshot()
        ref = svc.screenshot()
        orig_click = adapters[0].click
        def click_and_evict(x, y, button="left", count=1, **kw):
            orig_click(x, y, button, count)
            svc.cache.delete(ref.shot_id)
        adapters[0].click = click_and_evict
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "click", "x": 5, "y": 5, "button": "left",
             "count": 1},
            {"op": "expect", "x": 0, "y": 0, "w": W, "h": H,
             "max_diff_pct": 0, "timeout_ms": 100,
             "shot": ref.shot_id}]})
        self.assertEqual((out["completed_ops"], out["error"]),
                         (2, None))

    def test_u7u8_review_unhashable_mods_bad_batch(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc, mode="control")
        shot = svc.screenshot()
        with self.assertRaises(HostError) as cm:
            svc.batch({"base_shot": shot.shot_id, "ops": [
                {"op": "click", "x": 5, "y": 5, "button": "left",
                 "count": 1, "mods": [["ctrl"]]}]})
        self.assertEqual(cm.exception.code, "BAD_BATCH")
        self.assertEqual(cm.exception.op_index, 0)

    def test_u7u8_review_monotonic_pacing_ignores_wall_jump(self):
        gw, svc, adapters, clock = make()
        arm_open(gw, svc, mode="control")
        mono = [1000.0]
        sleeps = []
        svc._monotonic = lambda: mono[0]
        def fake_sleep(seconds):
            sleeps.append(seconds)
            mono[0] += seconds
        svc.sleep = fake_sleep
        def jump_wall(after):
            clock.t += 10000  # wall/lease clock leaps forward
            adapters[0].frame_seq = after + 1
        adapters[0].on_wait = jump_wall
        number = svc._wait_slice(adapters[0],
                                 adapters[0].frame_seq, 250.0,
                                 svc._gen)
        self.assertIsNotNone(number)
        # Paced to ~150ms of monotonic time despite the wall jump
        # (wall-based pacing would have slept 0 or negative).
        self.assertEqual(len(sleeps), 1)
        self.assertAlmostEqual(sleeps[0], 0.150, places=3)


class TestHttpOwner(unittest.TestCase):
    def _api(self, owner=True):
        gw, svc, adapters, clock = make()
        auth = OwnerAuth(hashlib.sha256(b"owner-secret").hexdigest(),
                         clock=clock) if owner else None
        api = LrApi(gw, HASH, lambda op, body, grant: (200, {"ok": True}),
                    rate_limiter=RateLimiter(rate=1000, burst=1000),
                    host=svc, owner=auth)
        return gw, svc, adapters, api

    def test_host_http_flow_and_no_http_arm(self):
        gw, svc, _, api = self._api()
        code, _, body, _ = api.handle("GET", "/v1/host/status", AUTH)
        self.assertEqual((code, json.loads(body)["enabled"]), (200, True))
        self.assertEqual(api.handle("GET", "/v1/host/status", {})[0], 401)
        code, _, body, _ = api.handle("POST", "/v1/session/request", AUTH,
                                      b'{"scope":"host"}')
        self.assertEqual((code, json.loads(body)["error"]),
                         (403, "ARM_VIA_DESKGWCTL"))
        code, _, body, _ = api.handle("POST", "/v1/host/session", AUTH,
                                      b'{"action":"open"}')
        self.assertEqual((code, json.loads(body)["error"]),
                         (403, "LEASE_REQUIRED"))
        gw.leases.arm("host", 30, "r", mode="control")
        code, _, body, hdr = api.handle("POST", "/v1/host/session", AUTH,
                                        b'{"action":"open"}')
        self.assertEqual(code, 200)
        code, ctype, body, hdr = api.handle("POST", "/v1/host/screenshot",
                                            AUTH, b"{}")
        self.assertEqual((code, ctype), (200, "image/png"))
        self.assertEqual(hdr["Cache-Control"], "no-store")
        sid = hdr["X-Shot-Id"]
        doc = {"base_shot": sid, "ops": [{"op": "move", "x": 5, "y": 5}]}
        code, _, body, _ = api.handle("POST", "/v1/host/batch", AUTH,
                                      json.dumps(doc).encode())
        self.assertEqual(json.loads(body)["completed_ops"], 1)

    def test_host_disabled_status_only(self):
        gw = Gateway(signer=Ed25519Signer(b"\x03" * 32))
        api = LrApi(gw, HASH, lambda op, body, grant: (200, {"ok": True}),
                    rate_limiter=RateLimiter(rate=1000, burst=1000))
        code, _, body, _ = api.handle("GET", "/v1/host/status", AUTH)
        self.assertEqual(json.loads(body)["enabled"], False)
        code, _, body, _ = api.handle("POST", "/v1/host/screenshot", AUTH, b"{}")
        self.assertEqual((code, json.loads(body)["error"]),
                         (403, "HOST_DISABLED"))
        self.assertEqual(api.handle("GET", "/owner/view", AUTH)[0], 404)

    def test_owner_stub_separate_auth_stop(self):
        gw, svc, adapters, api = self._api()
        arm_open(gw, svc, mode="control")
        # bearer does not authenticate owner routes
        self.assertEqual(api.handle("GET", "/owner/frame", AUTH)[0], 401)
        self.assertEqual(api.handle("POST", "/owner/stop", AUTH)[0], 401)
        # wrong token, then right token
        code, _, _, _ = api.handle("POST", "/owner/login", {},
                                   b'{"token":"wrong"}', peer="phone")
        self.assertEqual(code, 401)
        code, _, body, hdr = api.handle("POST", "/owner/login", {},
                                        b'{"token":"owner-secret"}',
                                        peer="phone")
        self.assertEqual(code, 200)
        csrf = json.loads(body)["csrf"]
        cookie = hdr["Set-Cookie"].split(";")[0]
        self.assertIn("HttpOnly", hdr["Set-Cookie"])
        self.assertIn("SameSite=Strict", hdr["Set-Cookie"])
        # owner cookie does not authenticate agent API
        self.assertEqual(api.handle("GET", "/v1/host/status",
                                    {"Cookie": cookie})[0], 401)
        code, ctype, body, hdr = api.handle("GET", "/owner/frame",
                                            {"Cookie": cookie}, peer="phone")
        self.assertEqual((code, ctype), (200, "image/jpeg"))
        self.assertTrue(body.startswith(b"\xff\xd8"))
        # STOP needs CSRF, then halts session+lease
        self.assertEqual(api.handle("POST", "/owner/stop",
                                    {"Cookie": cookie}, peer="phone")[0], 403)
        code, _, body, _ = api.handle(
            "POST", "/owner/stop",
            {"Cookie": cookie, "X-CSRF-Token": csrf}, peer="phone")
        self.assertEqual(code, 200)
        self.assertFalse(gw.leases.active("host"))
        self.assertIn(("disconnect",), adapters[0].calls)



class TestErrorsSelfcheckTimingsU2(unittest.TestCase):
    """U2: reason codes over HTTP (adapter text only to stderr/ctl),
    counted connect failures, self-check arm gate, version/health,
    lease + Server-Timing headers, status does not extend idle."""

    def _api(self, gw, svc):
        return LrApi(gw, HASH, lambda op, body, grant: (200, {"ok": True}),
                     rate_limiter=RateLimiter(rate=1000, burst=1000),
                     host=svc)

    def _failing_factory(self, svc, make_error):
        orig_factory = svc._factory

        def factory(mode):
            a = orig_factory(mode)

            def connect():
                raise make_error()
            a.connect = connect
            return a
        svc._factory = factory

    def test_each_reason_reaches_http_without_adapter_text(self):
        from desklib import AdapterError, REASON_CODES
        for reason in sorted(REASON_CODES):
            gw, svc, adapters, _ = make()
            api = self._api(gw, svc)
            gw.leases.arm("host", 30, mode="view")
            self._failing_factory(svc, lambda r=reason: AdapterError(
                "boom for SECRETUSER at secrethost.example", reason=r))
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code, _, body, hdr = api.handle(
                    "POST", "/v1/host/session", AUTH, b'{"action":"open"}')
            out = json.loads(body)
            self.assertEqual(code, 502, msg=reason)
            self.assertEqual(out, {"error": "CONNECT_FAILED",
                                   "reason": reason}, msg=reason)
            self.assertNotIn("SECRETUSER", body.decode())
            self.assertNotIn("secrethost", body.decode())
            self.assertIn("SECRETUSER", err.getvalue())  # stderr only
            # ... and deskgwctl status only.
            ctl = CtlServer(gw, "/tmp/unused-ctl.sock", [os.getuid()])
            status = ctl.dispatch({"cmd": "status"})["status"]
            self.assertIn("SECRETUSER",
                          status["host"]["last_error"]["detail"])
            self.assertEqual(status["host"]["last_error"]["reason"], reason)
            # HTTP status never carries the detail.
            code, _, body, _ = api.handle("GET", "/v1/host/status", AUTH)
            self.assertNotIn("SECRETUSER", body.decode())
            self.assertNotIn("last_error", body.decode())
            self.assertTrue(gw.leases.active("host"), msg=reason)

    def test_import_errors_map_to_reason(self):
        for name, want in (("desklib", "DESKLIB_MISSING"),
                           ("PIL", "PILLOW_MISSING")):
            gw, svc, adapters, _ = make()
            api = self._api(gw, svc)
            gw.leases.arm("host", 30, mode="view")

            def make_error(n=name):
                e = ImportError(f"No module named {n}")
                e.name = n
                return e
            self._failing_factory(svc, make_error)
            with contextlib.redirect_stderr(io.StringIO()):
                code, _, body, _ = api.handle(
                    "POST", "/v1/host/session", AUTH, b'{"action":"open"}')
            self.assertEqual(json.loads(body)["reason"], want)

    def test_three_pin_mismatch_keep_lease_three_rejected_revoke(self):
        from desklib import AdapterError
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            audit = os.path.join(d, "audit.jsonl")
            gw, svc, adapters, _ = make(audit=audit)
            gw.leases.arm("host", 30, mode="view")
            self._failing_factory(svc, lambda: AdapterError(
                "pin", reason="BINARY_PIN_MISMATCH"))
            with contextlib.redirect_stderr(io.StringIO()):
                for _ in range(3):
                    with self.assertRaises(HostError) as cm:
                        svc.session_open()
                    self.assertEqual(cm.exception.reason,
                                     "BINARY_PIN_MISMATCH")
            self.assertTrue(gw.leases.active("host"))  # not counted
            recs = [json.loads(l) for l in open(audit)]
            closes = [r["data"]["why"] for r in recs
                      if r["event"] == "session_close"]
            self.assertEqual(closes, ["connect_failed:BINARY_PIN_MISMATCH"] * 3)
            self._failing_factory(svc, lambda: AdapterError(
                "refused", reason="CONNECT_REJECTED"))
            with contextlib.redirect_stderr(io.StringIO()):
                for _ in range(3):
                    with self.assertRaises(HostError):
                        svc.session_open()
            self.assertFalse(gw.leases.active("host"))  # counted, revoked

    def test_pillow_hidden_arm_refused_lr_status_still_works(self):
        from deskgw.selfcheck import run_selfcheck
        from deskgw.tests.test_selfcheck import real_cfg
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            gw, svc, adapters, _ = make()
            svc.cfg = real_cfg(d, width=W, height=H)
            svc._selfcheck_fn = run_selfcheck
            api = self._api(gw, svc)
            ctl = CtlServer(gw, "/tmp/unused-ctl.sock", [os.getuid()])
            import unittest.mock as mock
            with mock.patch.dict(sys.modules, {"PIL": None}):
                with self.assertRaises(PolicyError) as cm:
                    ctl.dispatch({"cmd": "arm", "scope": "host",
                                  "minutes": 15, "reason": "edit",
                                  "mode": "control"})
                self.assertIn("pillow (PILLOW_MISSING)", str(cm.exception))
                self.assertFalse(gw.leases.active("host"))
                # Health names it too; Lightroom status still answers.
                self.assertFalse(svc.health["ok"])
                code, _, body, _ = api.handle("POST", "/v1/lr/status",
                                              AUTH, b"{}")
                self.assertEqual(code, 200)
                code, _, body, _ = api.handle("GET", "/v1/host/status",
                                              AUTH)
                health = json.loads(body)["health"]
                self.assertFalse(health["ok"])
                self.assertIn({"name": "pillow", "ok": False,
                               "reason": "PILLOW_MISSING"},
                              health["checks"])
            # Pillow back: arm succeeds (fresh self-check each arm).
            r = ctl.dispatch({"cmd": "arm", "scope": "host", "minutes": 15,
                              "reason": "edit", "mode": "control"})
            self.assertTrue(r["ok"], r)

    def test_status_version_health_and_idle_not_extended(self):
        gw, svc, adapters, clock = make()
        api = self._api(gw, svc)
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            release = os.path.join(d, "RELEASE")
            Path(release).write_text("abc1234\n")
            svc._release_file = release
            code, _, body, hdr = api.handle("GET", "/v1/host/status", AUTH)
            out = json.loads(body)
            self.assertEqual(out["version"], "abc1234")
            self.assertTrue(out["health"]["ok"])
            self.assertNotIn("X-Lease-Remaining", hdr)  # unleased
            gw.leases.arm("host", 30, mode="view")
            clock.t += 500
            for _ in range(5):  # repeated status must not touch idle
                code, _, body, hdr = api.handle("GET", "/v1/host/status",
                                                AUTH)
                out = json.loads(body)
                self.assertEqual(out["lease"]["seconds_remaining"], 1300)
                self.assertEqual(hdr["X-Lease-Remaining"], "1300")
                self.assertEqual(hdr["X-Lease-Mode"], "view")
                self.assertIn("total;dur=", hdr["Server-Timing"])
            clock.t += 101  # 601s idle since arm, despite status calls
            code, _, body, _ = api.handle("GET", "/v1/host/status", AUTH)
            lease = json.loads(body)["lease"]
            self.assertTrue(lease["suspended"])  # U10: not revoked
            self.assertEqual(lease["seconds_remaining"], 1199)
            self.assertTrue(gw.leases.active("host"))

    def test_leased_responses_carry_timing_headers(self):
        gw, svc, adapters, _ = make()
        api = self._api(gw, svc)
        gw.leases.arm("host", 30, "edit", mode="control")
        code, _, body, hdr = api.handle("POST", "/v1/host/session", AUTH,
                                        b'{"action":"open"}')
        self.assertEqual(code, 200)
        self.assertEqual(hdr["X-Lease-Mode"], "control")
        # U3 review 1: helper pre-open tracking without a status call.
        self.assertEqual(hdr["X-Lease-Id"],
                         gw.leases.get("host")["lease_id"])
        self.assertGreater(int(hdr["X-Lease-Remaining"]), 0)
        for stage in ("lock", "capture", "decode", "encode", "audit",
                      "total"):
            self.assertIn(f"{stage};dur=", hdr["Server-Timing"])
        code, ctype, body, hdr = api.handle("POST", "/v1/host/screenshot",
                                            AUTH, b"{}")
        self.assertEqual((code, ctype), (200, "image/png"))
        self.assertIn('captures;desc="1"', hdr["Server-Timing"])
        sid = hdr["X-Shot-Id"]
        code, _, body, hdr = api.handle(
            "POST", "/v1/host/screenshot", AUTH,
            json.dumps({"region": [0, 0, 40, 30]}).encode())
        # U4 frame store: same frame number, region crops the stored
        # frame -- zero captures.
        self.assertIn('captures;desc="0"', hdr["Server-Timing"])
        doc = {"base_shot": sid, "ops": [{"op": "move", "x": 5, "y": 5}]}
        code, _, body, hdr = api.handle("POST", "/v1/host/batch", AUTH,
                                        json.dumps(doc).encode())
        self.assertEqual(json.loads(body)["completed_ops"], 1)
        # U4: stale check reuses the stored frame (0 captures); the
        # move's new frame makes the post-shot capture once.
        self.assertIn('captures;desc="1"', hdr["Server-Timing"])
        self.assertEqual(hdr["X-Lease-Mode"], "control")
        # Leased error responses carry them too, with {error, reason}.
        doc = {"base_shot": sid, "ops": [{"op": "key", "chord": "foo"}]}
        code, _, body, hdr = api.handle("POST", "/v1/host/batch", AUTH,
                                        json.dumps(doc).encode())
        out = json.loads(body)
        self.assertEqual((code, out["error"], out["reason"]),
                         (400, "BAD_BATCH", "UNKNOWN"))
        self.assertIn("Server-Timing", hdr)


class TestU1U2ReviewFixes(unittest.TestCase):
    """U1/U2 review findings 1-10: unhashable op, spawn reason,
    IPv6 host, per-lease connect counter, post-dispatch lease
    headers, corrupt post-shot never cached. (Selfcheck lstat /
    false-ready / CLI JSON live in test_selfcheck.py.)"""

    def _api(self, gw, svc):
        return LrApi(gw, HASH, lambda op, body, grant: (200, {"ok": True}),
                     rate_limiter=RateLimiter(rate=1000, burst=1000),
                     host=svc)

    def test_unhashable_op_is_bad_batch_zero_input_lease_kept(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc, mode="control")
        shot = svc.screenshot()
        before = list(adapters[0].calls)
        for ops, index in ([{"op": []}], 0), ([{"op": {}}], 0), \
                ([{"op": "move", "x": 1, "y": 1}, {"op": ["click"]}], 1):
            with self.assertRaises(HostError) as cm:
                svc.batch({"base_shot": shot.shot_id, "ops": ops})
            self.assertEqual(cm.exception.code, "BAD_BATCH", msg=str(ops))
            self.assertEqual(cm.exception.op_index, index, msg=str(ops))
        inputs = [c for c in adapters[0].calls[len(before):]
                  if c[0] in ("click", "type", "key", "move")]
        self.assertEqual(inputs, [])
        self.assertTrue(gw.leases.active("host"))

    def test_ipv6_host_rejected_in_host_config(self):
        base = {"enabled": True, "host": "fd7a:115c:a1e0::1",
                "username": "owner", "cert_sha256": "a" * 64,
                "binary": "/opt/deskgw/ironrdp-agent",
                "binary_sha256": "b" * 64,
                "password_file": "/var/lib/deskgw/host-rdp-password"}
        with self.assertRaises(PolicyError):
            HostConfig.from_dict(base)
        with self.assertRaises(PolicyError):
            HostConfig(**{**base, "host": "[fd7a:115c:a1e0::1]"}).validate()
        # Tailnet IPv4 and FQDN still accepted.
        HostConfig.from_dict({**base, "host": "100.68.1.2"})
        HostConfig.from_dict({**base, "host": "juju-pc.tail123.ts.net"})

    def test_connect_counter_is_per_lease_and_spawn_not_counted(self):
        from desklib import AdapterError
        gw, svc, adapters, _ = make()
        orig_factory = svc._factory
        error = [AdapterError("refused", reason="CONNECT_REJECTED")]

        def factory(mode):
            a = orig_factory(mode)

            def connect():
                raise error[0]
            a.connect = connect
            return a
        svc._factory = factory
        with contextlib.redirect_stderr(io.StringIO()):
            gw.leases.arm("host", 30, mode="view")
            for _ in range(2):  # two counted failures, lease kept
                with self.assertRaises(HostError):
                    svc.session_open()
            self.assertTrue(gw.leases.active("host"))
            gw.leases.revoke_host("test")
            gw.leases.arm("host", 30, mode="view")  # new lease, fresh count
            with self.assertRaises(HostError):
                svc.session_open()
            self.assertTrue(gw.leases.active("host"),
                            "prior lease's failures revoked the new lease")
            for _ in range(2):  # failures 2 and 3 in THIS lease revoke
                with self.assertRaises(HostError):
                    svc.session_open()
            self.assertFalse(gw.leases.active("host"))
            # Spawn OSError reason (BINARY_UNREADABLE) never counts.
            error[0] = AdapterError("cannot spawn binary",
                                    reason="BINARY_UNREADABLE")
            gw.leases.arm("host", 30, mode="view")
            for _ in range(3):
                with self.assertRaises(HostError) as cm:
                    svc.session_open()
                self.assertEqual(cm.exception.reason, "BINARY_UNREADABLE")
            self.assertTrue(gw.leases.active("host"))

    def test_lease_headers_reflect_post_dispatch_lease(self):
        gw, svc, adapters, _ = make()
        api = self._api(gw, svc)
        gw.leases.arm("host", 30, "edit", mode="control")
        code, _, _, hdr = api.handle("POST", "/v1/host/session", AUTH,
                                     b'{"action":"open"}')
        self.assertEqual(code, 200)
        self.assertIn("X-Lease-Id", hdr)
        code, _, _, hdr = api.handle("POST", "/v1/host/screenshot",
                                     AUTH, b"{}")
        sid = hdr["X-Shot-Id"]
        adapters[0].fail_input = True  # OUTCOME_UNKNOWN revokes mid-batch
        doc = {"base_shot": sid, "ops": [{"op": "move", "x": 5, "y": 5}]}
        with contextlib.redirect_stderr(io.StringIO()):
            code, _, body, hdr = api.handle(
                "POST", "/v1/host/batch", AUTH, json.dumps(doc).encode())
        self.assertEqual(json.loads(body)["error"], "OUTCOME_UNKNOWN")
        self.assertFalse(gw.leases.active("host"))
        # The dead lease's headers must not ride the response; timing does.
        for name in ("X-Lease-Remaining", "X-Lease-Mode", "X-Lease-Id"):
            self.assertNotIn(name, hdr)
        self.assertIn("Server-Timing", hdr)

    def test_corrupt_post_shot_not_cached_lease_kept(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc, mode="control")
        shot = svc.screenshot()
        self.assertEqual(len(svc.cache), 1)
        corrupt = png()[:40] + b"garbage-body" * 8  # valid IHDR, bad body
        orig_screenshot = adapters[0].screenshot
        adapters[0].screenshot = lambda: corrupt
        out = svc.batch({"base_shot": shot.shot_id,
                         "ops": [{"op": "move", "x": 5, "y": 5}]})
        self.assertEqual((out["completed_ops"], out["error"]), (1, None))
        self.assertIsNone(out["shot_id"])  # corrupt post-shot dropped
        self.assertEqual(len(svc.cache), 1)  # only the base; not cached
        self.assertTrue(gw.leases.active("host"))
        self.assertEqual(gw.sessions.get("host")["state"], "READY")
        # Direct screenshot of the corrupt frame: FRAME_UNREADABLE,
        # still nothing cached, and the frame store evicted it so a
        # repaired daemon frame is captured fresh on the next look.
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(HostError) as cm:
                svc.screenshot()
        self.assertEqual(cm.exception.code, "FRAME_UNREADABLE")
        self.assertEqual(len(svc.cache), 1)
        adapters[0].screenshot = orig_screenshot
        adapters[0].frame_seq += 1
        fresh = svc.screenshot()
        self.assertTrue(fresh.shot_id.startswith("s_host_"))
        self.assertTrue(gw.leases.active("host"))


class TestOneRequestU5(unittest.TestCase):
    """U5: Accept image/jpeg inline, settle, batch_id outcomes,
    crop of cached frame, api:2. Old-style requests unchanged."""

    def _api(self, gw, svc):
        return LrApi(gw, HASH, lambda op, body, grant: (200, {"ok": True}),
                     rate_limiter=RateLimiter(rate=1000, burst=1000),
                     host=svc)

    def _open(self, gw, svc, api):
        gw.leases.arm("host", 30, "edit", mode="control")
        code, _, _, _ = api.handle("POST", "/v1/host/session", AUTH,
                                   b'{"action":"open"}')
        self.assertEqual(code, 200)

    def test_status_api2_and_old_style_png_byte_identical(self):
        gw, svc, adapters, _ = make()
        api = self._api(gw, svc)
        code, _, body, _ = api.handle("GET", "/v1/host/status", AUTH)
        self.assertEqual(json.loads(body)["api"], 2)
        self._open(gw, svc, api)
        code, ctype, body, hdr = api.handle(
            "POST", "/v1/host/screenshot", AUTH, b"{}")
        self.assertEqual((code, ctype), (200, "image/png"))
        self.assertEqual(body, png())  # exact PNG bytes as before U5
        self.assertEqual(hdr["X-Shot-Sha256"],
                         hashlib.sha256(body).hexdigest())
        self.assertEqual(hdr["X-Body-Sha256"], hdr["X-Shot-Sha256"])
        # Old-style batch JSON: exactly the pre-U5 fields.
        doc = {"base_shot": hdr["X-Shot-Id"],
               "ops": [{"op": "move", "x": 5, "y": 5}]}
        code, ctype, body, _ = api.handle(
            "POST", "/v1/host/batch", AUTH, json.dumps(doc).encode())
        self.assertEqual(set(json.loads(body)),
                         {"completed_ops", "error", "shot_id",
                          "shot_sha256", "epoch"})

    def test_jpeg_screenshot_cached_and_batch_inline(self):
        gw, svc, adapters, _ = make()
        api = self._api(gw, svc)
        self._open(gw, svc, api)
        accept = {**AUTH, "Accept": "image/jpeg"}
        code, ctype, body, hdr = api.handle(
            "POST", "/v1/host/screenshot", accept, b"{}")
        self.assertEqual((code, ctype), (200, "image/jpeg"))
        self.assertTrue(body.startswith(b"\xff\xd8"))
        from PIL import Image
        self.assertEqual(Image.open(io.BytesIO(body)).size, (W, H))
        # X-Shot-Sha256 = audited PNG; X-Body-Sha256 = JPEG bytes.
        shot = svc.get_shot(hdr["X-Shot-Id"])
        self.assertEqual(hdr["X-Shot-Sha256"], shot.sha256)
        self.assertEqual(hdr["X-Body-Sha256"],
                         hashlib.sha256(body).hexdigest())
        self.assertNotEqual(hdr["X-Body-Sha256"], hdr["X-Shot-Sha256"])
        # Cached-shot fetch transcodes too; region stays PNG.
        code, ctype, _, _ = api.handle(
            "GET", f"/v1/host/screenshot/{shot.shot_id}", accept)
        self.assertEqual(ctype, "image/jpeg")
        code, ctype, body, _ = api.handle(
            "POST", "/v1/host/screenshot", accept,
            json.dumps({"region": [0, 0, 40, 30]}).encode())
        self.assertEqual(ctype, "image/png")
        # Batch: one request, JPEG body + JSON result header.
        doc = {"base_shot": shot.shot_id, "batch_id": "a" * 32,
               "ops": [{"op": "click", "x": 5, "y": 5,
                        "button": "left", "count": 1}]}
        code, ctype, body, hdr = api.handle(
            "POST", "/v1/host/batch", accept, json.dumps(doc).encode())
        self.assertEqual((code, ctype), (200, "image/jpeg"))
        result = json.loads(hdr["X-Deskgw-Result"])
        self.assertEqual(result["completed_ops"], 1)
        self.assertIsNone(result["error"])
        self.assertIsNone(result["op_index"])
        self.assertEqual(len(result["op_ms"]), 1)
        self.assertEqual(result["batch_id"], "a" * 32)
        self.assertEqual(hdr["X-Shot-Id"], result["shot_id"])
        self.assertLessEqual(len(hdr["X-Deskgw-Result"].encode()), 4096)
        # No post-shot (outcome unknown): JSON body as today.
        adapters[0].fail_input = True
        doc = {"base_shot": result["shot_id"],
               "ops": [{"op": "move", "x": 5, "y": 5}]}
        with contextlib.redirect_stderr(io.StringIO()):
            code, ctype, body, _ = api.handle(
                "POST", "/v1/host/batch", accept, json.dumps(doc).encode())
        self.assertEqual(ctype, "application/json")
        self.assertEqual(json.loads(body)["error"], "OUTCOME_UNKNOWN")

    def test_batch_id_duplicate_outcome_and_release_rules(self):
        gw, svc, adapters, clock = make()
        api = self._api(gw, svc)
        self._open(gw, svc, api)
        shot = svc.screenshot()
        doc = {"base_shot": shot.shot_id, "batch_id": "b" * 32,
               "settle_ms": 0,
               "ops": [{"op": "move", "x": 5, "y": 5}]}
        code, _, body, _ = api.handle("POST", "/v1/host/batch", AUTH,
                                      json.dumps(doc).encode())
        self.assertEqual(json.loads(body)["completed_ops"], 1)
        moves = [c for c in adapters[0].calls if c[0] == "move"]
        # Repeated id: 409 + stored outcome, never runs again.
        code, _, body, _ = api.handle("POST", "/v1/host/batch", AUTH,
                                      json.dumps(doc).encode())
        out = json.loads(body)
        self.assertEqual((code, out["error"]), (409, "DUPLICATE_BATCH"))
        self.assertEqual(out["outcome"]["completed_ops"], 1)
        self.assertEqual(out["outcome"]["state"], "done")
        self.assertNotIn("shot_id", out["outcome"])  # codes/counts only
        self.assertEqual([c for c in adapters[0].calls if c[0] == "move"],
                         moves)
        # Outcome readable bearer-only after the lease ends.
        gw.leases.revoke_host("test")
        code, _, body, _ = api.handle("GET", "/v1/host/batch/" + "b" * 32,
                                      AUTH)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["completed_ops"], 1)
        code, _, _, _ = api.handle("GET", "/v1/host/batch/" + "c" * 32,
                                   AUTH)
        self.assertEqual(code, 404)
        # 10-minute expiry.
        clock.t += 601
        code, _, _, _ = api.handle("GET", "/v1/host/batch/" + "b" * 32,
                                   AUTH)
        self.assertEqual(code, 404)

    def test_batch_id_refused_before_intent_releases_id(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc, mode="control")
        shot = svc.screenshot()
        adapters[0].change_screen((255, 255, 255))  # stale base
        doc = {"base_shot": shot.shot_id, "batch_id": "d" * 32,
               "settle_ms": 0, "ops": [{"op": "move", "x": 5, "y": 5}]}
        with self.assertRaises(HostError) as cm:
            svc.batch(doc)
        self.assertEqual(cm.exception.code, "STALE_VIEW")
        self.assertIsNone(svc.batch_outcome("d" * 32))  # released
        # Same id with a fresh base runs (nothing ran before).
        fresh = svc.screenshot()
        out = svc.batch({**doc, "base_shot": fresh.shot_id})
        self.assertEqual(out["completed_ops"], 1)
        # Bad settle/batch_id shapes are BAD_BATCH.
        for bad in ({"settle_ms": 3001}, {"settle_ms": True},
                    {"batch_id": "xyz"}, {"batch_id": "A" * 32}):
            with self.assertRaises(HostError) as cm:
                svc.batch({"base_shot": fresh.shot_id,
                           "ops": [{"op": "move", "x": 1, "y": 1}], **bad})
            self.assertEqual(cm.exception.code, "BAD_BATCH", msg=str(bad))

    def test_batch_id_concurrent_duplicate_runs_once(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc, mode="control")
        shot = svc.screenshot()
        entered, release = threading.Event(), threading.Event()
        orig_move = adapters[0].move

        def blocking_move(x, y):
            entered.set()
            release.wait(timeout=5)
            orig_move(x, y)
        adapters[0].move = blocking_move
        doc = {"base_shot": shot.shot_id, "batch_id": "e" * 32,
               "settle_ms": 0, "ops": [{"op": "move", "x": 5, "y": 5}]}
        results = {}
        t = threading.Thread(
            target=lambda: results.setdefault("first", svc.batch(doc)))
        t.start()
        self.assertTrue(entered.wait(timeout=5))
        with self.assertRaises(HostError) as cm:
            svc.batch(doc)
        self.assertEqual(cm.exception.code, "DUPLICATE_BATCH")
        self.assertEqual(cm.exception.outcome["state"], "running")
        self.assertEqual(svc.batch_outcome("e" * 32)["state"], "running")
        release.set()
        t.join(timeout=5)
        self.assertEqual(results["first"]["completed_ops"], 1)
        self.assertEqual(len([c for c in adapters[0].calls
                              if c[0] == "move"]), 1)
        self.assertEqual(svc.batch_outcome("e" * 32)["state"], "done")

    def test_batch_outcome_last_16(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc, mode="control")
        shot = svc.screenshot()
        for i in range(17):
            out = svc.batch({"base_shot": shot.shot_id,
                             "batch_id": f"{i:032x}", "settle_ms": 0,
                             "ops": [{"op": "move", "x": 5, "y": 5}]})
            shot = svc.get_shot(out["shot_id"])
        self.assertIsNone(svc.batch_outcome(f"{0:032x}"))  # evicted
        # Exactly the last 16 are retained (U5/U6 review: pruning
        # to MAX-1 kept only 15), and polling does not shrink it.
        for i in range(1, 17):
            self.assertIsNotNone(svc.batch_outcome(f"{i:032x}"), i)
        self.assertIsNotNone(svc.batch_outcome(f"{1:032x}"))

    def test_jpeg_transcode_failure_falls_back_to_png(self):
        gw, svc, adapters, _ = make()
        api = self._api(gw, svc)
        self._open(gw, svc, api)
        accept = {**AUTH, "Accept": "image/jpeg"}

        def boom(shot):
            raise HostError(502, "FRAME_UNREADABLE", reason="CLI_ERROR")
        svc.jpeg_of_shot = boom
        code, ctype, body, hdr = api.handle(
            "POST", "/v1/host/screenshot", accept, b"{}")
        self.assertEqual((code, ctype), (200, "image/png"))
        self.assertEqual(body, png())
        self.assertEqual(hdr["X-Body-Sha256"], hdr["X-Shot-Sha256"])
        # Batch: PNG inline with the result header, not a lost shot.
        doc = {"base_shot": hdr["X-Shot-Id"], "batch_id": "9" * 32,
               "settle_ms": 0,
               "ops": [{"op": "move", "x": 5, "y": 5}]}
        code, ctype, body, hdr = api.handle(
            "POST", "/v1/host/batch", accept, json.dumps(doc).encode())
        self.assertEqual((code, ctype), (200, "image/png"))
        self.assertEqual(json.loads(hdr["X-Deskgw-Result"])
                         ["completed_ops"], 1)

    def test_settle_failure_isolated_and_capped_by_deadline(self):
        gw, svc, adapters, clock = make()
        arm_open(gw, svc, mode="control")
        shot = svc.screenshot()

        def boom(*a):
            raise RuntimeError("settle boom")
        svc._settle = boom
        with contextlib.redirect_stderr(io.StringIO()):
            out = svc.batch({"base_shot": shot.shot_id,
                             "settle_ms": 800,
                             "ops": [{"op": "move", "x": 5, "y": 5}]})
        self.assertEqual(out["completed_ops"], 1)
        self.assertIsNone(out["error"])  # result + post-shot survive
        self.assertIsNotNone(out["shot_id"])
        # Past the batch deadline, settle is capped to zero.
        shot = svc.get_shot(out["shot_id"])
        orig_move = adapters[0].move

        def slow_move(x, y):
            clock.t += 61  # batch deadline (60s) passes during the op
            orig_move(x, y)
        adapters[0].move = slow_move
        seen = []
        svc._settle = lambda ms, *a: seen.append(ms)
        out = svc.batch({"base_shot": shot.shot_id, "settle_ms": 3000,
                         "ops": [{"op": "move", "x": 5, "y": 5}]})
        self.assertEqual(seen, [0])
        self.assertEqual(out["completed_ops"], 1)

    def test_settle_waits_for_reaction_visible_in_post_shot(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc, mode="control")
        shot = svc.screenshot()
        reacted = []

        def on_wait(after):
            if not reacted:  # UI reacts during the settle wait
                reacted.append(True)
                adapters[0].change_screen((255, 0, 0))
        adapters[0].on_wait = on_wait
        out = svc.batch({"base_shot": shot.shot_id, "settle_ms": 800,
                         "ops": [{"op": "click", "x": 5, "y": 5,
                                  "button": "left", "count": 1}]})
        self.assertEqual(out["completed_ops"], 1)
        self.assertEqual(svc.get_shot(out["shot_id"]).data,
                         png((255, 0, 0)))
        # settle_ms=0: no wait, post-shot is the pre-reaction frame.
        adapters[0].color = (64, 128, 192)
        adapters[0].frame_seq += 1
        shot = svc.screenshot()
        reacted.clear()
        out = svc.batch({"base_shot": shot.shot_id, "settle_ms": 0,
                         "ops": [{"op": "click", "x": 5, "y": 5,
                                  "button": "left", "count": 1}]})
        self.assertEqual(reacted, [])
        self.assertEqual(svc.get_shot(out["shot_id"]).data, png())

    def test_crop_of_cached_frame_no_capture(self):
        gw, svc, adapters, _ = make()
        api = self._api(gw, svc)
        self._open(gw, svc, api)
        shot = svc.screenshot()
        captures = adapters[0].captures
        code, ctype, body, hdr = api.handle(
            "POST", "/v1/host/screenshot", {**AUTH, "Accept": "image/jpeg"},
            json.dumps({"region": [10, 10, 40, 30],
                        "of": shot.shot_id}).encode())
        self.assertEqual((code, ctype), (200, "image/png"))  # region=PNG
        from desklib.imaging import png_size
        self.assertEqual(png_size(body), (40, 30))
        self.assertEqual(adapters[0].captures, captures)  # no capture
        # Unknown / region-source / bad region refused.
        for doc, want in (({"region": [0, 0, 10, 10],
                            "of": "s_host_" + "0" * 32}, 410),
                          ({"region": [0, 0, 10, 10],
                            "of": hdr["X-Shot-Id"]}, 400),
                          ({"region": [W - 1, 0, 40, 30],
                            "of": shot.shot_id}, 400)):
            code, _, _, _ = api.handle(
                "POST", "/v1/host/screenshot", AUTH,
                json.dumps(doc).encode())
            self.assertEqual(code, want, msg=str(doc))

    def test_twenty_ops_result_header_fits(self):
        gw, svc, adapters, _ = make()
        api = self._api(gw, svc)
        self._open(gw, svc, api)
        shot = svc.screenshot()
        doc = {"base_shot": shot.shot_id, "batch_id": "f" * 32,
               "settle_ms": 0,
               "ops": [{"op": "move", "x": i, "y": i} for i in range(20)]}
        code, ctype, _, hdr = api.handle(
            "POST", "/v1/host/batch", {**AUTH, "Accept": "image/jpeg"},
            json.dumps(doc).encode())
        self.assertEqual((code, ctype), (200, "image/jpeg"))
        result = json.loads(hdr["X-Deskgw-Result"])
        self.assertEqual(len(result["op_ms"]), 20)
        self.assertLessEqual(len(hdr["X-Deskgw-Result"].encode()), 4096)


class TestCtlHost(unittest.TestCase):
    def test_ctl_arm_control_revoke_host(self):
        gw, svc, _, _ = make()
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            sock = os.path.join(d, "ctl.sock")
            srv = CtlServer(gw, sock, [os.getuid()]).start()
            try:
                r = ctl_request(sock, {"cmd": "arm", "scope": "host",
                                       "minutes": 15, "reason": "edit",
                                       "mode": "control"})
                self.assertTrue(r["ok"], r)
                self.assertEqual(r["mode"], "control")
                r = ctl_request(sock, {"cmd": "arm", "scope": "host",
                                       "minutes": 15, "mode": "view"})
                self.assertIn("error", r)  # no renewal/upgrade
                r = ctl_request(sock, {"cmd": "revoke", "scope": "host"})
                self.assertTrue(r["ok"])
                self.assertFalse(gw.leases.active("host"))
            finally:
                srv.stop()


class TestReviewRegressions(unittest.TestCase):
    """Review B1/B2/M1-M3 (2026-12-24): STOP races, factory failure,
    malformed config types, audit-failure lease semantics."""

    def _blocking_adapter(self, svc, adapters, hook):
        orig_factory = svc._factory

        def factory(mode):
            a = orig_factory(mode)
            hook(a)
            return a
        svc._factory = factory
        return orig_factory

    def test_b1_stop_during_connect_no_orphan(self):
        gw, svc, adapters, _ = make()
        entered, release = threading.Event(), threading.Event()

        def hook(a):
            orig_connect = a.connect

            def connect():
                entered.set()
                release.wait(5)
                orig_connect()
            a.connect = connect
        self._blocking_adapter(svc, adapters, hook)
        gw.leases.arm("host", 30, mode="view")
        outcome = {}

        def opener():
            try:
                outcome["result"] = svc.session_open()
            except HostError as e:
                outcome["error"] = e.code
        t = threading.Thread(target=opener)
        t.start()
        self.assertTrue(entered.wait(5))
        self.assertTrue(gw.stop_host(source="ctl"))
        release.set()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertEqual(outcome.get("error"), "STOPPED")
        self.assertFalse(adapters[0].connected)  # disconnected post-connect
        self.assertIn(("disconnect",), adapters[0].calls)
        self.assertIsNone(svc._adapter)
        self.assertEqual(gw.sessions.get("host")["state"], "CLOSED")
        self.assertFalse(gw.leases.active("host"))
        # Re-arm + reopen works; old adapter stays disconnected.
        arm_open(gw, svc)
        self.assertTrue(adapters[1].connected)
        self.assertFalse(adapters[0].connected)

    def test_b2_stop_during_screenshot_drops_frame(self):
        gw, svc, adapters, _ = make()
        entered, release = threading.Event(), threading.Event()

        def hook(a):
            orig_shot = a.screenshot

            def screenshot():
                entered.set()
                release.wait(5)
                return png()  # frame completes after STOP
            a.screenshot = screenshot
        self._blocking_adapter(svc, adapters, hook)
        arm_open(gw, svc)
        outcome = {}

        def shooter():
            try:
                outcome["shot"] = svc.screenshot()
            except HostError as e:
                outcome["error"] = e.code
        t = threading.Thread(target=shooter)
        t.start()
        self.assertTrue(entered.wait(5))
        self.assertTrue(gw.stop_host(source="ctl"))
        # Re-arm before the capture completes: frame must not become
        # fetchable under the new lease either.
        gw.leases.arm("host", 30, mode="view")
        release.set()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertEqual(outcome.get("error"), "STOPPED")
        self.assertNotIn("shot", outcome)
        self.assertEqual(len(svc.cache), 0)
        svc.session_open()
        self.assertEqual(len(svc.cache), 0)

    def test_b2_stop_during_live_frame_drops_frame(self):
        gw, svc, adapters, _ = make()
        entered, release = threading.Event(), threading.Event()

        def hook(a):
            orig_shot = a.screenshot

            def screenshot():
                entered.set()
                release.wait(5)
                return png()  # frame completes after STOP
            a.screenshot = screenshot
        self._blocking_adapter(svc, adapters, hook)
        arm_open(gw, svc)
        outcome = {}

        def viewer():
            try:
                outcome["jpeg"] = svc.live_frame()
            except HostError as e:
                outcome["error"] = e.code
        t = threading.Thread(target=viewer)
        t.start()
        self.assertTrue(entered.wait(5))
        self.assertTrue(gw.stop_host(source="ctl"))
        release.set()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertEqual(outcome.get("error"), "NO_ACTIVE_SESSION")
        self.assertNotIn("jpeg", outcome)
        self.assertIsNone(svc._view)

    def test_m1_factory_failure_does_not_wedge_connecting(self):
        gw, svc, adapters, _ = make()
        gw.leases.arm("host", 30, mode="view")
        good_factory = svc._factory

        def bad_factory(mode):
            raise RuntimeError("binary sha256 pin mismatch")
        svc._factory = bad_factory
        with self.assertRaises(HostError) as cm:
            svc.session_open()
        self.assertEqual(cm.exception.code, "CONNECT_FAILED")
        self.assertEqual(gw.sessions.get("host")["state"], "CLOSED")
        self.assertTrue(gw.leases.active("host"))  # one failure, not revoked
        svc._factory = good_factory
        self.assertEqual(svc.session_open()["state"], "READY")

    def test_m2_malformed_host_rdp_types_fail_closed(self):
        base = {"enabled": True, "host": "juju-pc.tail123.ts.net",
                "username": "owner", "cert_sha256": "a" * 64,
                "binary": "/opt/deskgw/ironrdp-agent",
                "binary_sha256": "b" * 64,
                "password_file": "/var/lib/deskgw/host-rdp-password"}
        HostConfig.from_dict(base)
        bad_values = [
            {"enabled": "yes"}, {"enabled": 1}, {"enabled": None},
            {"host": 123}, {"host": None}, {"port": "3389"},
            {"port": True}, {"username": 123}, {"domain": 123},
            {"cert_sha256": 123}, {"binary": 123}, {"binary_sha256": None},
            {"password_file": 123}, {"width": "1600"}, {"height": 1000.5},
            {"lease_max_minutes": True}, {"lease_max_minutes": "60"},
            {"shot_ttl_seconds": True}, {"runtime_dir": 123},
            {"credential_version": "1"}, {"credential_version": -1},
        ]
        for bad in bad_values:
            with self.assertRaises(PolicyError, msg=str(bad)):
                HostConfig.from_dict({**base, **bad})
        # Malformed types refused even when disabled; non-object refused.
        for doc in [{"enabled": False, "lease_max_minutes": True},
                    {"enabled": False, "password_file": 123},
                    {"enabled": "no"}, [], "host", 123, True]:
            with self.assertRaises(PolicyError, msg=repr(doc)):
                HostConfig.from_dict(doc)
        with self.assertRaises(PolicyError):  # owner hash wrong type
            OwnerAuth(123)

    def _fail_audit(self, gw, events):
        orig = gw.audit.append

        def append(event, data=None):
            if event in events:
                raise OSError("audit disk full")
            return orig(event, data)
        gw.audit.append = append
        return orig

    def test_m3_arm_audit_failure_grants_no_lease(self):
        gw, svc, _, _ = make()
        self._fail_audit(gw, {"lease_arm"})
        with self.assertRaises(OSError):
            gw.leases.arm("host", 30, "edit", mode="control")
        self.assertIsNone(gw.leases.get("host"))
        self.assertFalse(gw.leases.active("host"))

    def test_m3_expiry_audit_failure_still_tears_down(self):
        gw, svc, adapters, clock = make()
        arm_open(gw, svc)
        svc.screenshot()
        self.assertEqual(len(svc.cache), 1)
        self._fail_audit(gw, {"session_idle_close", "lease_expire",
                              "session_close"})
        clock.t += 601  # idle: suspend + disconnect despite audit
        gw.leases.sweep()  # timer path: must disconnect despite audit
        self.assertTrue(gw.leases.get("host")["suspended"])
        self.assertIn(("disconnect",), adapters[0].calls)
        self.assertFalse(adapters[0].connected)
        self.assertIsNone(svc._adapter)
        self.assertEqual(gw.sessions.get("host")["state"], "CLOSED")
        self.assertEqual(len(svc.cache), 0)
        clock.t += 3600  # expiry audit failure still ends the lease
        gw.leases.sweep()
        self.assertIsNone(gw.leases.get("host"))

    def test_m3_revoke_and_kill_audit_failure_still_tear_down(self):
        gw, svc, adapters, _ = make()
        arm_open(gw, svc)
        self._fail_audit(gw, {"lease_revoke", "session_close", "stop"})
        self.assertTrue(gw.stop_host(source="ctl"))
        self.assertFalse(gw.leases.active("host"))
        self.assertFalse(adapters[0].connected)
        # Kill likewise; clear_kill is granting-like and stays killed.
        gw2, svc2, adapters2, _ = make()
        arm_open(gw2, svc2)
        orig = self._fail_audit(gw2, {"kill", "session_close", "stop"})
        gw2.kill()
        self.assertTrue(gw2.leases.killed)
        self.assertFalse(gw2.leases.active("host"))
        self.assertFalse(adapters2[0].connected)
        gw2.audit.append = orig
        self._fail_audit(gw2, {"kill_clear"})
        with self.assertRaises(OSError):
            gw2.leases.clear_kill()
        self.assertTrue(gw2.leases.killed)


class TestFrameStoreU4(unittest.TestCase):
    """U4: frame store keyed on (epoch, frame number), correct waits,
    stale-check gaps closed, live view never BUSYs the agent."""

    def _control(self):
        gw, svc, adapters, clock = make()
        arm_open(gw, svc, mode="control")
        return gw, svc, adapters, clock

    def test_probe_a_fast_ui_wait_change_after_click(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        orig_click = adapters[0].click

        def click(x, y, button="left", count=1, **kw):
            orig_click(x, y, button, count)
            adapters[0].color = (255, 255, 255)  # menu already open
        adapters[0].click = click
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "click", "x": 10, "y": 10, "button": "left", "count": 1},
            {"op": "wait_change", "timeout_ms": 5000}]})
        self.assertEqual((out["completed_ops"], out["error"]), (2, None))

    def test_probe4_type_before_click_full_frame_checked(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        # Left half changes; click patch at bottom-right is untouched.
        from PIL import Image
        img = Image.new("RGB", (W, H), adapters[0].color)
        for x in range(W // 2):
            for y in range(H):
                img.putpixel((x, y), (255, 255, 255))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        changed = buf.getvalue()
        adapters[0].screenshot = lambda: changed
        adapters[0].frame_seq += 1
        # Click alone: patch unchanged, passes.
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "click", "x": 300, "y": 220, "button": "left",
             "count": 1}]})
        self.assertEqual(out["error"], None)
        # Type before the click: full frame checked, STALE, zero input.
        shot = svc.get_shot(out["shot_id"])
        adapters[0].frame_seq += 1
        # Base is now the changed frame; revert screen to solid.
        adapters[0].screenshot = lambda: png((64, 128, 192))
        before = [c for c in adapters[0].calls if c[0] in ("type", "click")]
        with self.assertRaises(HostError) as cm:
            svc.batch({"base_shot": shot.shot_id, "ops": [
                {"op": "type", "text": "hello"},
                {"op": "click", "x": 300, "y": 220, "button": "left",
                 "count": 1}]})
        self.assertEqual(cm.exception.code, "STALE_VIEW")
        after = [c for c in adapters[0].calls if c[0] in ("type", "click")]
        self.assertEqual(before, after)  # zero input delivered

    def test_probe5b_region_base_key_only_not_false_stale(self):
        gw, svc, adapters, _ = self._control()
        region = svc.screenshot(region=[10, 10, 80, 60])
        self.assertEqual(region.frame_number, adapters[0].frame_seq)
        adapters[0].frame_seq += 1  # new frame, same picture
        out = svc.batch({"base_shot": region.shot_id, "ops": [
            {"op": "key", "chord": "esc"}]})
        self.assertEqual((out["completed_ops"], out["error"]), (1, None))

    def test_probe5c_small_region_click_inside_passes(self):
        gw, svc, adapters, _ = self._control()
        region = svc.screenshot(region=[10, 10, 32, 24])  # < 64x64
        adapters[0].frame_seq += 1
        out = svc.batch({"base_shot": region.shot_id, "ops": [
            {"op": "click", "x": 20, "y": 20, "button": "left",
             "count": 1}]})
        self.assertEqual((out["completed_ops"], out["error"]), (1, None))
        # Target outside the region base is still STALE.
        region = svc.screenshot(region=[10, 10, 32, 24])
        adapters[0].frame_seq += 1
        with self.assertRaises(HostError) as cm:
            svc.batch({"base_shot": region.shot_id, "ops": [
                {"op": "click", "x": 200, "y": 200, "button": "left",
                 "count": 1}]})
        self.assertEqual(cm.exception.code, "STALE_VIEW")

    def test_frame_number_never_moves_batch_zero_captures(self):
        gw, svc, adapters, _ = self._control()
        adapters[0].frame_moves = False
        shot = svc.screenshot()
        self.assertEqual(shot.frame_number, 1)
        adapters[0].captures = 0
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "click", "x": 5, "y": 5, "button": "left", "count": 1},
            {"op": "key", "chord": "esc"}]})
        self.assertEqual((out["completed_ops"], out["error"]), (2, None))
        self.assertEqual(adapters[0].captures, 0)  # not 2
        svc.screenshot()
        self.assertEqual(adapters[0].captures, 0)

    def test_reopen_same_frame_number_epoch_differs_no_reuse(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        svc.session_close()
        self.assertIsNone(svc.frames.peek())  # teardown clears store
        gw.leases.revoke_host("t")
        arm_open(gw, svc, mode="control")
        adapters[1].color = (10, 20, 30)
        adapters[1].frame_seq = 1  # same number, new epoch
        shot2 = svc.screenshot()
        self.assertEqual(adapters[1].captures, 1)  # captured, not reused
        self.assertNotEqual(shot2.sha256, shot.sha256)
        with self.assertRaises(HostError) as cm:
            svc.batch({"base_shot": shot.shot_id, "ops": [
                {"op": "move", "x": 1, "y": 1}]})
        self.assertEqual(cm.exception.code, "STALE_VIEW")

    def test_frame_store_label_older_never_newer(self):
        from deskgw.frames import FrameStore
        store = FrameStore()

        class Stub:
            def __init__(self):
                self.number = 5
                self.captures = 0

            def frame_number(self):
                return self.number

            def screenshot(self):
                self.captures += 1
                self.number += 1  # frame arrives during capture
                return png()
        stub = Stub()
        frame = store.current(stub, gen=0, epoch=1)
        self.assertEqual(frame.number, 5)  # label read before capture
        store.current(stub, gen=0, epoch=1)
        self.assertEqual(stub.captures, 2)  # next call captures again
        # Number None always captures; still_current False never stores.
        stub.frame_number = lambda: None
        store.current(stub, gen=0, epoch=1)
        self.assertEqual(stub.captures, 3)
        store2 = FrameStore()
        store2.current(stub, gen=1, epoch=1, still_current=lambda: False)
        self.assertIsNone(store2.peek())

    def test_stop_during_wait_returns_fast_stores_nothing(self):
        gw, svc, adapters, _ = self._control()
        svc.clock = time.time
        svc.sleep = time.sleep
        shot = svc.screenshot()
        outcome = {}

        def run_batch():
            try:
                outcome["out"] = svc.batch(
                    {"base_shot": shot.shot_id, "ops": [
                        {"op": "wait_change", "timeout_ms": 30000}]})
            except HostError as e:
                outcome["error"] = e.code
        t = threading.Thread(target=run_batch)
        started = time.time()
        t.start()
        time.sleep(0.3)
        self.assertTrue(gw.stop_host(source="ctl"))
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertLess(time.time() - started, 2)
        self.assertEqual(outcome.get("out", {}).get("error"), "STOPPED")
        self.assertIsNone(svc.frames.peek())
        self.assertFalse(gw.leases.active("host"))

    def test_live_view_serves_stored_and_never_busys_screenshot(self):
        gw, svc, adapters, _ = self._control()
        svc.screenshot()  # populate the store
        # Lock held (agent op in flight): live serves the stored frame.
        self.assertTrue(svc._op_lock.acquire(blocking=False))
        try:
            jpeg = svc.live_frame()
        finally:
            svc._op_lock.release()
        self.assertTrue(jpeg.startswith(b"\xff\xd8"))
        # Continuous live view: screenshots wait for the lock (2s)
        # instead of failing BUSY.
        stop = threading.Event()
        errors = []

        def viewer():
            while not stop.is_set():
                try:
                    svc.live_frame()
                except HostError as e:
                    errors.append(e.code)
                time.sleep(0.005)
        t = threading.Thread(target=viewer)
        t.start()
        try:
            for _ in range(5):
                svc.screenshot()
        finally:
            stop.set()
            t.join(5)
        self.assertEqual(errors, [])

    def test_wait_stable_blinking_caret_does_not_reset(self):
        gw, svc, adapters, clock = self._control()
        shot = svc.screenshot()
        from PIL import Image
        img = Image.new("RGB", (W, H), adapters[0].color)
        img.putpixel((5, 5), (255, 255, 255))  # caret: 1 pixel
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        caret = buf.getvalue()
        state = {"on": False}

        def on_wait(after):
            # Caret frame arrives during the wait slice: time passes.
            clock.t += 0.25
            state["on"] = not state["on"]
            adapters[0].frame_seq += 1
        adapters[0].on_wait = on_wait
        adapters[0].screenshot = lambda: caret if state["on"] else png()
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "wait_stable", "quiet_ms": 400, "timeout_ms": 5000}]})
        self.assertEqual((out["completed_ops"], out["error"]), (1, None))

    def test_wait_change_during_wait(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        adapters[0].on_wait = lambda after: adapters[0].change_screen(
            (255, 255, 255))
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "wait_change", "timeout_ms": 5000}]})
        self.assertEqual((out["completed_ops"], out["error"]), (1, None))

    # -- U4 review fixes 1-7 -------------------------------------------
    def test_review1_region_guard_before_equal_frame(self):
        gw, svc, adapters, _ = self._control()
        region = svc.screenshot(region=[10, 10, 32, 24])
        # Same daemon frame (no frame_seq bump): the equal-frame
        # shortcut must not skip the outside-region guard.
        self.assertEqual(region.frame_number, adapters[0].frame_seq)
        for ops in ([{"op": "click", "x": 200, "y": 200,
                      "button": "left", "count": 1}],
                    [{"op": "drag", "x": 20, "y": 20,
                      "x2": 200, "y2": 200}]):  # drag end outside
            with self.assertRaises(HostError) as cm:
                svc.batch({"base_shot": region.shot_id, "ops": ops})
            self.assertEqual(cm.exception.code, "STALE_VIEW")
        inputs = [c for c in adapters[0].calls
                  if c[0] in ("click", "drag", "move")]
        self.assertEqual(inputs, [])  # zero input

    def test_review2_wait_change_reference_refreshed_before_last_input(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()  # blue
        orig_click = adapters[0].click
        state = {"white": False}

        def click(x, y, button="left", count=1, **kw):
            orig_click(x, y, button, count)
            state["white"] = not state["white"]
            adapters[0].color = (255, 255, 255) if state["white"] \
                else (64, 128, 192)
        adapters[0].click = click
        # Click toggles blue->white->blue. The reference must be the
        # white frame before the SECOND click; the stale pre-first
        # blue reference would diff 0 against the final blue and
        # time out.
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "click", "x": 10, "y": 10, "button": "left",
             "count": 1},
            {"op": "click", "x": 10, "y": 10, "button": "left",
             "count": 1},
            {"op": "wait_change", "timeout_ms": 1000}]})
        self.assertEqual((out["completed_ops"], out["error"]), (3, None))

    def test_review2_wait_change_consumed_second_wait_needs_new_change(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        orig_click = adapters[0].click

        def click(x, y, button="left", count=1, **kw):
            orig_click(x, y, button, count)
            adapters[0].color = (255, 255, 255)
        adapters[0].click = click
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "click", "x": 10, "y": 10, "button": "left",
             "count": 1},
            {"op": "wait_change", "timeout_ms": 1000},
            {"op": "wait_change", "timeout_ms": 1000}]})
        # First wait consumes the click's change; the second must
        # wait for another and time out, not re-pass on the same one.
        self.assertEqual((out["completed_ops"], out["error"]),
                         (2, "WAIT_TIMEOUT"))

    def test_review3_wait_pacing_150ms_on_instant_frame(self):
        gw, svc, adapters, clock = self._control()
        arm_epoch = gw.sessions.get("host")["epoch"]
        adapters[0].on_wait = lambda after: setattr(
            adapters[0], "frame_seq", after + 1)
        started = clock.t
        number = svc._wait_slice(adapters[0], adapters[0].frame_seq,
                                 250.0, svc._gen)
        self.assertIsNotNone(number)
        # Instant newer frame still paced to 150ms (fake sleep
        # advances the fake clock).
        self.assertGreaterEqual(clock.t - started, 0.150)
        self.assertLess(clock.t - started, 0.250)
        self.assertEqual(arm_epoch, gw.sessions.get("host")["epoch"])

    def test_review4_atomic_gen_store_clear_cannot_be_undone(self):
        from deskgw.frames import Frame, FrameStore
        store = FrameStore()
        frame = Frame(1, 1, png())
        cleared = threading.Event()

        def predicate():
            # Teardown clear racing the store: with an atomic
            # check-and-store it blocks on the store lock until the
            # store lands, then removes the frame. Split check/store
            # let the clear finish here and the store repopulate.
            t = threading.Thread(
                target=lambda: (store.clear(), cleared.set()))
            t.start()
            time.sleep(0.1)
            self.assertFalse(cleared.is_set())  # clear is blocked
            return True
        self.assertTrue(store.store_if(frame, predicate))
        self.assertTrue(cleared.wait(2))
        self.assertIsNone(store.peek())  # clear won, nothing stored
        # Predicate false (gen moved) stores nothing.
        self.assertFalse(store.store_if(frame, lambda: False))
        self.assertIsNone(store.peek())

    def test_review5_wait_stable_anchor_catches_slow_drift(self):
        gw, svc, adapters, clock = self._control()
        shot = svc.screenshot()
        from PIL import Image
        state = {"step": 0}

        def shot_png():
            img = Image.new("RGB", (W, H), adapters[0].color)
            for x in range(min(W, state["step"] * 10)):
                for y in range(5):
                    img.putpixel((x, y), (255, 255, 255))
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            return buf.getvalue()

        def on_wait(after):
            # Each step adds ~0.065% white: under the 0.1% per-frame
            # threshold, over it cumulatively against the anchor.
            clock.t += 0.25
            state["step"] += 1
            adapters[0].frame_seq += 1
        adapters[0].on_wait = on_wait
        adapters[0].screenshot = shot_png
        out = svc.batch({"base_shot": shot.shot_id, "ops": [
            {"op": "wait_stable", "quiet_ms": 400, "timeout_ms": 2000}]})
        self.assertEqual(out["error"], "WAIT_TIMEOUT")

    def test_review7_full_frame_stale_threshold_1pct(self):
        gw, svc, adapters, _ = self._control()
        shot = svc.screenshot()
        from PIL import Image
        img = Image.new("RGB", (W, H), adapters[0].color)
        for x in range(7):  # ~2.2% of the frame: >1%, <5%
            for y in range(H):
                img.putpixel((x, y), (255, 255, 255))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        adapters[0].screenshot = lambda: buf.getvalue()
        adapters[0].frame_seq += 1
        with self.assertRaises(HostError) as cm:
            svc.batch({"base_shot": shot.shot_id, "ops": [
                {"op": "key", "chord": "esc"}]})
        self.assertEqual(cm.exception.code, "STALE_VIEW")
        inputs = [c for c in adapters[0].calls if c[0] == "key"]
        self.assertEqual(inputs, [])

    def test_screenshot_waits_for_op_lock(self):
        gw, svc, adapters, _ = self._control()
        svc.screenshot()
        self.assertTrue(svc._op_lock.acquire(blocking=False))
        outcome = {}

        def shoot():
            try:
                outcome["shot"] = svc.screenshot()
            except HostError as e:
                outcome["error"] = e.code
        t = threading.Thread(target=shoot)
        t.start()
        time.sleep(0.3)
        svc._op_lock.release()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertIn("shot", outcome)


class TestFakeCliIntegration(unittest.TestCase):
    """Gateway host API against fake_ironrdp_agent (real adapter, fake CLI)."""

    def test_fake_agent_end_to_end(self):
        fake = Path(__file__).resolve().parents[2] / "fakes" / "fake_ironrdp_agent.py"
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            overlay = Path(d) / "host-rdp-password"
            overlay.write_text("overlay-placeholder-not-a-real-password")
            os.chmod(overlay, 0o600)
            os.environ.update(FAKE_RDP_STATE=os.path.join(d, "s.json"),
                              FAKE_RDP_LOG=os.path.join(d, "log.jsonl"),
                              FAKE_RDP_SCENARIO="normal")
            try:
                cfg = HostConfig(
                    enabled=True, host="juju-pc.tail123.ts.net",
                    username="owner", cert_sha256="a" * 64,
                    binary=str(fake),
                    binary_sha256=hashlib.sha256(fake.read_bytes()).hexdigest(),
                    password_file=str(overlay), width=W, height=H,
                    runtime_dir=d)
                clock = Clock()
                gw = Gateway(signer=Ed25519Signer(b"\x03" * 32), clock=clock,
                             host_enabled=True)
                svc = HostService(gw, cfg,
                                  adapter_factory=cfg.adapter_factory(
                                      allow_fake_env=True),
                                  clock=clock, sleep=lambda s: None)
                gw.leases.arm("host", 15, "edit", mode="control")
                svc.session_open()
                shot = svc.screenshot()
                out = svc.batch({"base_shot": shot.shot_id, "ops": [
                    {"op": "type", "text": "SENTINEL-TYPED"},
                    {"op": "key", "chord": "ctrl+s"}]})
                self.assertEqual(out["completed_ops"], 2)
                self.assertTrue(gw.stop_host(source="ctl"))
                log = Path(d, "log.jsonl").read_text()
                self.assertNotIn("SENTINEL-TYPED", log)
                self.assertNotIn("overlay-placeholder", log)
            finally:
                for k in list(os.environ):
                    if k.startswith("FAKE_RDP_"):
                        del os.environ[k]


if __name__ == "__main__":
    unittest.main()
