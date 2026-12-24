"""desklib x11: the eight backend calls on a local X display (D2).

Xvfb/Xvnc agent desktop (DESIGN467 item 7): XCB grab via Pillow for
pixels, XTEST for input, XDamage for frame numbers. Same call shape
and error contract as agent_rpc.AgentRpc, so InputOps cannot tell
the difference:

- RpcError only when no event has been sent (typed refusal).
- RpcTransportError(sent=False) when the connection died before the
  first event, sent=True from just before the first fake_input on.
- wait_frame timeout is RpcError with "timed out" in the message
  (ops.wait_frame_after matches on that text).

Typing characters outside the layout temporarily assigns spare
keycodes, in groups of at most len(spares) distinct characters, with
a delay before and after each group (measured: 0/40 stress lines
right with no wait, 40/40 at 50 ms). Spare keycodes are recorded in
the root window property _DESKGW_SPARE_KEYCODES on first use: once
used they no longer look empty, so a naive rescan finds fewer each
reconnect (19, 7, 0) and typing then fails.

Xlib and Pillow are imported inside functions so the Pi gateway can
import desklib without python3-xlib installed.
"""
from __future__ import annotations
import io, select, threading, time
from dataclasses import dataclass
from .agent_rpc import RpcError, RpcTransportError, StatusInfo
from .ops import AdapterError, InputOps

# Set-1 extended scancodes (0xE0xx) to evdev codes; X keycode is
# evdev + 8. Plain scancodes are already evdev codes.
_EXT = {0xE047: 102, 0xE048: 103, 0xE049: 104, 0xE04B: 105, 0xE04D: 106,
        0xE04F: 107, 0xE050: 108, 0xE051: 109, 0xE052: 110, 0xE053: 111}
_BUTTONS = {"left": 1, "middle": 2, "right": 3}
_SPARE_PROP = "_DESKGW_SPARE_KEYCODES"


def scancode_to_keycode(code):
    return (_EXT[code] if code > 0xFF else code) + 8


def keysym_for(char):
    o = ord(char)
    return o if 0x20 <= o < 0x7F or 0xA0 <= o <= 0xFF else 0x01000000 | o


def plan_groups(text, spares, lookup):
    """Group text so each group needs at most len(spares) remapped
    keycodes. lookup(keysym) -> (keycode, index) or None for a
    character already in the layout. Returns [(need, plan)] where
    need is the group's distinct unmapped keysyms and plan is
    [(keysym, hit-or-None)] in text order."""
    groups, need, plan = [], [], []
    for char in text:
        ks = keysym_for(char)
        hit = lookup(ks)
        if hit is None and ks not in need:
            if len(need) == len(spares):
                groups.append((need, plan)); need, plan = [], []
            need.append(ks)
        plan.append((ks, hit))
    groups.append((need, plan))
    return groups


@dataclass(frozen=True)
class X11Config:
    display: str; width: int; height: int
    input_level: str = "full"; profile: str = "host"; allow_type: bool = True


class X11Backend:
    """The eight calls. One RLock around all Xlib use; wait_frame
    never holds it while sleeping."""

    def __init__(self, display_name, width, height, cancelled,
                 type_delay_s=0.1, _display=None, _grab=None):
        self.name, self.size = display_name, (width, height)
        self._cancelled = cancelled
        self.type_delay_s = type_delay_s
        self.timeout_s = 30.0
        self.lock = threading.RLock()
        self._held_keys = set(); self._held_buttons = set()
        self._spare = None; self._n = 1
        self._grab = _grab
        if _display is not None:      # test seam
            self.d = _display
            self.root = self.d.screen().root
            self._dmg = None
            return
        from Xlib import display as xdisplay
        try:
            self.d = xdisplay.Display(display_name)
        except Exception as e:
            raise AdapterError(f"cannot open display {display_name}: {e}",
                               reason="DISPLAY_UNAVAILABLE") from None
        self.root = self.d.screen().root
        self._check_display()
        from Xlib.ext import damage
        self.d.damage_query_version()
        self._dmg = self.root.damage_create(damage.DamageReportNonEmpty)
        self.d.sync()

    def _check_display(self):
        geom = self.root.get_geometry()
        if (geom.width, geom.height) != self.size:
            raise AdapterError(
                f"display is {geom.width}x{geom.height}, "
                f"configured {self.size[0]}x{self.size[1]}",
                reason="DISPLAY_UNAVAILABLE")
        if not self.d.has_extension("XTEST") \
                or not self.d.has_extension("DAMAGE"):
            raise AdapterError("XTEST/DAMAGE extension missing",
                               reason="DISPLAY_UNAVAILABLE")
        # Layout sanity: scancode mapping assumes evdev/us. Keycode
        # 38 must be 'a' and 111 must be Up, else chords type the
        # wrong keys silently.
        from Xlib import XK
        if self.d.keycode_to_keysym(38, 0) != XK.XK_a \
                or self.d.keycode_to_keysym(111, 0) != XK.XK_Up:
            raise AdapterError("unexpected keyboard layout (want us/evdev)",
                               reason="DISPLAY_UNAVAILABLE")

    def close(self):
        with self.lock:
            self._release_held()
            try: self.d.close()
            except Exception: pass

    # -- frames ------------------------------------------------------
    def _drain(self):
        """Consume events; bump the frame number if damage was
        reported. Same number must mean same pixels."""
        with self.lock:
            try:
                self.d.sync()
                hit = False
                while self.d.pending_events():
                    e = self.d.next_event()
                    if e.type == self.d.extension_event.DamageNotify:
                        hit = True
                    elif e.type == 34:  # MappingNotify
                        self.d.refresh_keyboard_mapping(e)
                if hit:
                    from Xlib import X
                    self.d.damage_subtract(self._dmg, X.NONE, X.NONE)
                    self.d.sync()
                    self._n += 1
            except Exception as e:
                raise RpcTransportError(f"display lost: {e}",
                                        sent=False) from None
            return self._n

    def status(self, timeout_s=None):
        return StatusInfo("Connected", width=self.size[0],
                          height=self.size[1], credentials_loaded=True,
                          frame_number=self._drain())

    def wait_frame(self, after_frame, timeout_ms, timeout_s=None):
        end = time.monotonic() + timeout_ms / 1000
        while True:
            if self._drain() > after_frame:
                return self.status()
            left = end - time.monotonic()
            if left <= 0:
                raise RpcError("Unavailable", "timed out waiting for frame")
            if self._cancelled.is_set():
                raise RpcTransportError("cancelled", sent=False)
            select.select([self.d.fileno()], [], [], min(left, 0.25))

    def screenshot(self, timeout_s=None):
        try:
            if self._grab is not None:
                im = self._grab()
            else:
                from PIL import ImageGrab
                im = ImageGrab.grab(xdisplay=self.name)
        except Exception as e:
            raise RpcTransportError(f"capture failed: {e}",
                                    sent=False) from None
        buf = io.BytesIO()
        im.save(buf, "PNG", compress_level=1)
        return (*im.size, buf.getvalue())

    # -- input -------------------------------------------------------
    def _send(self, events):
        """events: [(x_type, detail, kwargs)]. sent=False only if
        the failure happened before the first fake_input."""
        from Xlib.ext import xtest
        with self.lock:
            sent = False
            try:
                for x_type, detail, kwargs in events:
                    sent = True
                    xtest.fake_input(self.d, x_type, detail, **kwargs)
                    if x_type == 2:    # KeyPress
                        self._held_keys.add(detail)
                    elif x_type == 3:  # KeyRelease
                        self._held_keys.discard(detail)
                    elif x_type == 4:  # ButtonPress
                        self._held_buttons.add(detail)
                    elif x_type == 5:  # ButtonRelease
                        self._held_buttons.discard(detail)
                self.d.sync()
            except Exception as e:
                raise RpcTransportError(f"input failed: {e}",
                                        sent=sent) from None

    def _release_held(self):
        if not self._held_keys and not self._held_buttons:
            return
        from Xlib import X
        events = [(X.KeyRelease, kc, {}) for kc in sorted(self._held_keys)]
        events += [(X.ButtonRelease, b, {})
                   for b in sorted(self._held_buttons)]
        try: self._send(events)
        except Exception: pass
        self._held_keys.clear(); self._held_buttons.clear()

    def release_held(self):
        with self.lock:
            self._release_held()

    def mouse_move(self, x, y, timeout_s=None):
        from Xlib import X
        self._send([(X.MotionNotify, 0, {"x": x, "y": y})])

    def mouse_button(self, button, pressed, timeout_s=None):
        if button not in _BUTTONS:
            raise RpcError("InvalidRequest", f"bad button {button!r}")
        from Xlib import X
        self._send([(X.ButtonPress if pressed else X.ButtonRelease,
                     _BUTTONS[button], {})])

    def wheel(self, delta, horizontal, timeout_s=None):
        from Xlib import X
        # delta>0 is up/right (ops.scroll sign convention).
        b = (7 if delta > 0 else 6) if horizontal \
            else (4 if delta > 0 else 5)
        self._send([(X.ButtonPress, b, {}), (X.ButtonRelease, b, {})])

    def key_batch(self, events, timeout_s=None):
        out = []
        for kind, value, pressed in events:
            if kind != "scancode":
                raise RpcError("InvalidRequest", f"bad key kind {kind!r}")
            out.append((2 if pressed else 3,
                        scancode_to_keycode(value), {}))
        self._send(out)

    def _spares(self):
        if self._spare is not None:
            return self._spare
        from Xlib import X
        atom = self.d.intern_atom(_SPARE_PROP)
        prop = self.root.get_property(atom, X.AnyPropertyType, 0, 256)
        if prop is not None and prop.value:
            import array
            vals = array.array("I"); vals.frombytes(bytes(prop.value))
            self._spare = list(vals)
            return self._spare
        lo = self.d.display.info.min_keycode
        hi = self.d.display.info.max_keycode
        mapping = self.d.get_keyboard_mapping(lo, hi - lo + 1)
        self._spare = [lo + i for i, syms in enumerate(mapping)
                       if not any(syms)]
        if self._spare:
            import array
            self.root.change_property(
                atom, self.d.intern_atom("CARDINAL"), 32,
                array.array("I", self._spare).tobytes())
            self.d.sync()
        return self._spare

    def unicode_text(self, text, timeout_s=None):
        from Xlib import X, XK
        with self.lock:
            sent = False
            try:
                spares = self._spares()
                if not spares:
                    raise RpcError("Unavailable", "no spare keycodes")
                shift = self.d.keysym_to_keycode(XK.XK_Shift_L)

                def lookup(ks):
                    return next(((kc, i)
                                 for kc, i in
                                 self.d.keysym_to_keycodes(ks)
                                 if i in (0, 1) and kc not in spares),
                                None)
                for need, plan in plan_groups(text, spares, lookup):
                    slot = dict(zip(need, spares))
                    for ks, kc in slot.items():
                        self.d.change_keyboard_mapping(kc, [[ks, ks]])
                    if need:
                        self.d.sync(); time.sleep(self.type_delay_s)
                    events = []
                    for ks, hit in plan:
                        kc, idx = hit or (slot[ks], 0)
                        if idx: events.append((X.KeyPress, shift, {}))
                        events.append((X.KeyPress, kc, {}))
                        events.append((X.KeyRelease, kc, {}))
                        if idx: events.append((X.KeyRelease, shift, {}))
                    sent = True
                    self._send(events)
                    if need:
                        time.sleep(self.type_delay_s)
            except (RpcTransportError, RpcError):
                raise
            except Exception as e:
                raise RpcTransportError(f"typing failed: {e}",
                                        sent=sent) from None


class X11Adapter(InputOps):
    """InputOps on a local X display. connect() opens the display
    (checks geometry/extensions/layout); disconnect releases held
    keys/buttons and closes."""

    def __init__(self, cfg, timeout_s=30.0, type_delay_s=0.1):
        InputOps.__init__(self, cfg, timeout_s)
        self._type_delay_s = type_delay_s
        self._backend = None

    def _rpc(self):
        if self._backend is None:
            self.connect()
        self._backend.timeout_s = self._timeout
        return self._backend

    def connect(self):
        if self._cancelled.is_set():
            raise AdapterError("cancelled")
        if self._backend is not None:
            return
        self._backend = X11Backend(self._cfg.display, self._cfg.width,
                                   self._cfg.height, self._cancelled,
                                   type_delay_s=self._type_delay_s)

    def disconnect(self):
        backend, self._backend = self._backend, None
        if backend is not None:
            backend.close()

    def cancel_current(self):
        self._cancelled.set()
        if self._backend is not None:
            self._backend.release_held()
        return True
