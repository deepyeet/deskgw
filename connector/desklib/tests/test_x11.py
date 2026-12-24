"""D2 unit tests: no display needed."""
import os, threading, unittest
from desklib.agent_rpc import RpcError, RpcTransportError
from desklib.ops import KEY_SCANCODES
from desklib.x11 import (X11Backend, keysym_for, plan_groups,
                         scancode_to_keycode)


class KeymapTest(unittest.TestCase):
    def test_all_77_scancodes_map(self):
        self.assertEqual(len(KEY_SCANCODES), 77)
        for name, code in KEY_SCANCODES.items():
            kc = scancode_to_keycode(code)
            self.assertTrue(8 <= kc <= 255, (name, code, kc))

    def test_known_keycodes(self):
        # evdev/us: enter 36, a 38, up 111, esc 9, space 65
        self.assertEqual(scancode_to_keycode(KEY_SCANCODES["enter"]), 36)
        self.assertEqual(scancode_to_keycode(KEY_SCANCODES["a"]), 38)
        self.assertEqual(scancode_to_keycode(KEY_SCANCODES["up"]), 111)
        self.assertEqual(scancode_to_keycode(KEY_SCANCODES["esc"]), 9)
        self.assertEqual(scancode_to_keycode(KEY_SCANCODES["space"]), 65)

    def test_keysym_for(self):
        self.assertEqual(keysym_for("a"), 0x61)
        self.assertEqual(keysym_for("é"), 0xE9)
        self.assertEqual(keysym_for("€"), 0x010020AC)
        self.assertEqual(keysym_for("漢"), 0x01006F22)


class PlanGroupsTest(unittest.TestCase):
    SPARES = list(range(200, 219))  # 19 spares, as measured

    def lookup_none(self, ks):
        return None

    def test_group_sizes(self):
        for distinct, want_groups in [(0, 1), (1, 1), (19, 1),
                                      (20, 2), (96, 6)]:
            text = "".join(chr(0x4E00 + i) for i in range(distinct))
            groups = plan_groups(text, self.SPARES, self.lookup_none)
            self.assertEqual(len(groups), want_groups, distinct)
            for need, plan in groups:
                self.assertLessEqual(len(need), 19)
            self.assertEqual(sum(len(p) for _, p in groups), distinct)

    def test_repeated_chars_one_slot(self):
        groups = plan_groups("漢漢漢字漢", self.SPARES, self.lookup_none)
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0][0]), 2)
        self.assertEqual(len(groups[0][1]), 5)

    def test_mapped_chars_need_no_slot(self):
        groups = plan_groups("abc漢", self.SPARES,
                             lambda ks: (38, 0) if ks < 0x100 else None)
        self.assertEqual(len(groups[0][0]), 1)


class _FakeRoot:
    pass


class _FakeScreen:
    root = _FakeRoot()


class _FakeDisplay:
    """Raises ConnectionClosedError-like OSError on the nth sync."""
    def __init__(self, fail_on_sync=None):
        self.syncs = 0; self.fail_on_sync = fail_on_sync
        self.extension_event = type("E", (), {"DamageNotify": 999})
    def screen(self): return _FakeScreen()
    def sync(self):
        self.syncs += 1
        if self.fail_on_sync == self.syncs:
            raise OSError("connection closed")
    def pending_events(self): return 0
    _r, _w = os.pipe()
    def fileno(self): return self._r
    def close(self): pass


class ErrorContractTest(unittest.TestCase):
    def backend(self, fake):
        return X11Backend(":99", 1600, 1000, threading.Event(),
                          _display=fake)

    def test_status_dead_display_not_sent(self):
        b = self.backend(_FakeDisplay(fail_on_sync=1))
        with self.assertRaises(RpcTransportError) as cm:
            b.status()
        self.assertFalse(cm.exception.sent)

    def test_bad_button_is_typed_refusal(self):
        b = self.backend(_FakeDisplay())
        with self.assertRaises(RpcError):
            b.mouse_button("side", True)

    def test_bad_key_kind_is_typed_refusal(self):
        b = self.backend(_FakeDisplay())
        with self.assertRaises(RpcError):
            b.key_batch([("keysym", 97, True)])

    def test_wait_frame_timeout_text(self):
        b = self.backend(_FakeDisplay())
        with self.assertRaises(RpcError) as cm:
            b.wait_frame(after_frame=10**9, timeout_ms=1)
        self.assertIn("timed out", cm.exception.message)


if __name__ == "__main__":
    unittest.main()
