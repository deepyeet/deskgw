"""desklib ops: generic desktop operations shared by every backend.

Split out of adapter.py (D1, DESIGN467): constants, errors, validators
and InputOps -- clicks, drags, chords, typing, frames built from eight
small backend calls (status/wait_frame/screenshot/mouse_move/
mouse_button/wheel/key_batch/unicode_text, the agent_rpc.AgentRpc
shape). Backends supply _rpc(), connect(), disconnect() and
cancel_current(): RdpAdapter (ironrdp-agent daemon socket) and
X11Adapter (local X server). No subprocess, socket or password code
here; nothing imports adapter.py.
"""
from __future__ import annotations
import threading
from .agent_rpc import RpcError, RpcTimeout, RpcTransportError

ALLOWED_KEYS = frozenset({"ctrl", "alt", "shift", "enter", "esc", "tab",
    "space", "backspace", "delete", "home", "end", "pageup", "pagedown",
    "up", "down", "left", "right", "insert",
    "minus", "equals", "lbracket", "rbracket", "semicolon", "quote",
    "backtick", "backslash", "comma", "period", "slash"}
    | {f"f{i}" for i in range(1, 13)}
    | {chr(c) for c in range(ord("a"), ord("z") + 1)}
    | {str(d) for d in range(10)})
# Click/drag modifiers (U8): unique subset, full input level only.
MOD_KEYS = frozenset({"ctrl", "shift", "alt"})
HOST_ALLOWED_KEYS = frozenset({"enter", "esc", "tab", "space", "up", "down",
    "left", "right", "pageup", "pagedown"})
# PS/2 set-1 scancodes; extended keys carry the 0xE0 prefix in the high
# byte; the daemon KeyBatch scancode is a u16 (0xE048 etc).
KEY_SCANCODES = {
    "esc": 0x01, "backspace": 0x0E, "tab": 0x0F, "enter": 0x1C,
    "ctrl": 0x1D, "shift": 0x2A, "alt": 0x38, "space": 0x39,
    "home": 0xE047, "up": 0xE048, "pageup": 0xE049, "left": 0xE04B,
    "right": 0xE04D, "end": 0xE04F, "down": 0xE050, "pagedown": 0xE051,
    "delete": 0xE053,
    "1": 0x02, "2": 0x03, "3": 0x04, "4": 0x05, "5": 0x06, "6": 0x07,
    "7": 0x08, "8": 0x09, "9": 0x0A, "0": 0x0B,
    "q": 0x10, "w": 0x11, "e": 0x12, "r": 0x13, "t": 0x14, "y": 0x15,
    "u": 0x16, "i": 0x17, "o": 0x18, "p": 0x19,
    "a": 0x1E, "s": 0x1F, "d": 0x20, "f": 0x21, "g": 0x22, "h": 0x23,
    "j": 0x24, "k": 0x25, "l": 0x26,
    "z": 0x2C, "x": 0x2D, "c": 0x2E, "v": 0x2F, "b": 0x30, "n": 0x31,
    "m": 0x32,
    # U8 vocabulary (set-1): F1-F10 0x3B-0x44, F11/F12 0x57/0x58,
    # punctuation row, Insert extended. Win stays unallowlisted.
    "f1": 0x3B, "f2": 0x3C, "f3": 0x3D, "f4": 0x3E, "f5": 0x3F,
    "f6": 0x40, "f7": 0x41, "f8": 0x42, "f9": 0x43, "f10": 0x44,
    "f11": 0x57, "f12": 0x58,
    "minus": 0x0C, "equals": 0x0D, "lbracket": 0x1A, "rbracket": 0x1B,
    "semicolon": 0x27, "quote": 0x28, "backtick": 0x29,
    "backslash": 0x2B, "comma": 0x33, "period": 0x34, "slash": 0x35,
    "insert": 0xE052}
MAX_SCREENSHOT_BYTES = 33554432
MAX_TYPE_CHARS = 4096
TYPE_CHUNK_CHARS = 96  # UnicodeText hard limit in 0.2.0 (non-ASCII runs)
TYPE_KEY_BATCH_EVENTS = 10  # daemon KeyBatch hard limit (agent_rpc)
# Printable ASCII is typed as US-layout scancodes, not UnicodeText:
# the Windows host session silently drops RDP unicode keyboard
# events (tag 21 reports completed, nothing is typed) while
# scancode chords land. Non-ASCII has no layout-independent
# scancode, so it keeps the UnicodeText path. Assumes a US layout
# with Caps Lock off, same as the KEY_SCANCODES chords (and the
# X11 backend's layout check).
def _ascii_keys():
    pairs = [(" ", "space", False)]
    for c in (chr(n) for n in range(ord("a"), ord("z") + 1)):
        pairs += [(c, c, False), (c.upper(), c, True)]
    for digit, shifted in zip("1234567890", "!@#$%^&*()"):
        pairs += [(digit, digit, False), (shifted, digit, True)]
    for plain, name, shifted in (
            ("-", "minus", "_"), ("=", "equals", "+"),
            ("[", "lbracket", "{"), ("]", "rbracket", "}"),
            ("\\", "backslash", "|"), (";", "semicolon", ":"),
            ("'", "quote", '"'), ("`", "backtick", "~"),
            (",", "comma", "<"), (".", "period", ">"),
            ("/", "slash", "?")):
        pairs += [(plain, name, False), (shifted, name, True)]
    return {char: (KEY_SCANCODES[name], shift)
            for char, name, shift in pairs}
_ASCII_KEYS = _ascii_keys()  # char -> (scancode, needs_shift)
WHEEL_NOTCH = 120      # RDP wheel delta per notch; scroll dx/dy are notches
WAIT_FRAME_GRACE_S = 5.0  # socket grace past a wait slice (U4/U7)
_STATE_MAP = {"Connected": "ready", "Connecting": "connecting",
              "NoSession": "closed", "Disconnected": "closed",
              "Disconnecting": "closed", "Failed": "failed"}

REASON_CODES = frozenset({
    "BINARY_PIN_MISMATCH", "BINARY_UNREADABLE", "PASSWORD_FILE",
    "DAEMON_START", "CERT_TRUST", "CONNECT_REJECTED", "CONNECT_TIMEOUT",
    "CLI_ERROR", "DESKLIB_MISSING", "PILLOW_MISSING", "RPC_INCOMPATIBLE",
    "DISPLAY_UNAVAILABLE", "UNKNOWN"})

class AdapterError(Exception):
    """reason (U2) is the only part safe to show over HTTP: a fixed code
    naming where the failure happened. The message may carry host,
    username, paths or daemon text and goes only to stderr/ctl status."""
    def __init__(self, message="", reason="UNKNOWN"):
        super().__init__(message)
        self.reason = reason if reason in REASON_CODES else "UNKNOWN"
class AdapterTimeout(AdapterError):
    """Op timed out: outcome unknown, caller must not retry blindly."""
class PolicyError(AdapterError):
    """Requested operation is outside the positive allowlist."""
class InputNotSent(AdapterError):
    """Typed daemon error reply (U7): the input message was refused
    before queueing, so that message definitely did not reach the
    session. Per-op accounting (U7/U8 review): a multi-message op
    (click = move+press+release, drag, scroll notches) may already
    have delivered earlier messages when a later one is refused;
    `accepted` counts them and the host code is OP_PARTIAL then,
    OP_NOT_SENT only when nothing in the op was accepted. Either
    way the daemon answered, so the host keeps the lease."""
    code = "OP_NOT_SENT"
    def __init__(self, message="input not sent", accepted=0):
        super().__init__(message, reason="CLI_ERROR")
        self.accepted = accepted
        if accepted:
            self.code = "OP_PARTIAL"
class TypePartial(InputNotSent):
    """A later type chunk was refused (U7): `typed_chars` characters
    were accepted before the refusal. Host reports TYPE_PARTIAL with
    the count and keeps the lease."""
    code = "TYPE_PARTIAL"
    def __init__(self, typed_chars, accepted=0):
        super().__init__(f"type refused after {typed_chars} chars",
                         accepted=accepted)
        self.code = "TYPE_PARTIAL"
        self.typed_chars = typed_chars

def validate_chord(chord, level):
    """One chord rule set for RdpAdapter and validate_host_batch (U1):
    a typo is refused here, before any input, instead of reaching the
    adapter mid-batch. Returns the list of key names. Messages never
    echo the chord. level is the adapter input_level."""
    if level not in ("none", "limited", "full"):
        raise PolicyError("bad input_level")
    if not isinstance(chord, str) or not chord:
        raise PolicyError("bad chord")
    parts = chord.lower().split("+")
    if len(parts) > 4 or any(not p for p in parts):
        raise PolicyError("bad chord")
    if len(set(parts)) != len(parts):
        raise PolicyError("duplicate key in chord")
    if set(parts) == {"ctrl", "alt", "delete"}:
        raise PolicyError("ctrl+alt+delete refused")
    if set(parts) == {"alt", "f4"}:
        raise PolicyError("alt+f4 refused (accident guard)")
    if level == "none":
        raise PolicyError("input_level=none: no input path (view lease)")
    if level == "limited":
        if len(parts) != 1 or parts[0] not in HOST_ALLOWED_KEYS:
            raise PolicyError("key chord not allowlisted at limited input")
    elif any(p not in ALLOWED_KEYS for p in parts):
        raise PolicyError("key chord not allowlisted")
    return parts

def validate_mods(mods, level):
    """Click/drag modifiers (U8): a unique subset of ctrl/shift/alt,
    full input level only (limited has no modifier keys). Returns the
    list in caller order. Empty/None means no modifiers."""
    if mods is None:
        mods = []
    # isinstance str first: an unhashable element ([["ctrl"]]) must
    # be a PolicyError, not a TypeError escaping batch validation
    # as a 500 (U7/U8 review).
    if not isinstance(mods, (list, tuple)) \
            or any(not isinstance(m, str) or m not in MOD_KEYS
                   for m in mods) \
            or len(set(mods)) != len(mods):
        raise PolicyError("mods must be a unique subset of ctrl/shift/alt")
    if mods and level != "full":
        raise PolicyError("click/drag mods require full input level")
    return list(mods)

def check_type_text(text):
    """One type-text rule set for RdpAdapter and validate_host_batch
    (U1). Refuses control characters except \\n \\r \\t (DEL/C1 count
    as control) and lone surrogates U+D800-DFFF, for the whole text
    before the first chunk is typed. Messages never echo the text."""
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_TYPE_CHARS:
        raise PolicyError("bad type text")
    for c in text:
        o = ord(c)
        if 0xD800 <= o <= 0xDFFF or ((o < 32 or 0x7F <= o <= 0x9F)
                                     and c not in "\n\r\t"):
            raise PolicyError(
                "type text contains control or surrogate characters")
    return text

def _check_coord(name, value, limit):
    if not isinstance(value, int) or isinstance(value, bool):
        raise PolicyError(f"{name} must be int")
    if not 0 <= value < limit:
        raise PolicyError(f"{name} out of range")
    return value


class InputOps:
    """Clicks, drags, chords, typing, frames over a backend's eight
    calls. Subclasses supply _rpc(), connect(), disconnect(),
    cancel_current(). cfg needs width, height, input_level, profile,
    allow_type."""
    def __init__(self, cfg, timeout_s):
        self._cfg = cfg; self._timeout = timeout_s
        # U1: False when an input op starts, True once its first input
        # message is being sent. Lets the gateway tell "refused before
        # any input" (OP_REFUSED, lease kept) from "may have been
        # delivered" (OUTCOME_UNKNOWN, lease revoked). A typed daemon
        # refusal is InputNotSent instead (U7, also lease kept).
        self.sent = False
        self._op_accepted = 0  # messages accepted in the current op
        self._cancelled = threading.Event()
        self._tls = threading.local()
    def _rpc(self): raise NotImplementedError
    def _check_input_allowed(self):
        if self._cfg.input_level == "none":
            raise PolicyError("input_level=none: no input path (view lease)")

    def _check_type_allowed(self):
        self._check_input_allowed()
        if self._cfg.input_level == "full":
            return
        if self._cfg.profile == "host" and not self._cfg.allow_type:
            raise PolicyError("typing on host profile requires allow_type")

    def _validate_chord(self, chord):
        return validate_chord(chord, self._cfg.input_level)

    def _rpc_call(self, fn, teardown=False):
        """Non-input RPC: typed refusal and transport failure both
        surface as AdapterError (the caller cannot use the frame)."""
        if self._cancelled.is_set() and not teardown:
            raise AdapterError("cancelled")
        self._tls.rpc_teardown = teardown
        try:
            return fn(self._rpc())
        except RpcError as e:
            raise AdapterError(
                f"daemon refused request ({e.category}): {e.message}",
                reason="CLI_ERROR") from None
        except RpcTimeout:
            raise AdapterTimeout("daemon socket timed out",
                                 reason="CLI_ERROR") from None
        except RpcTransportError as e:
            raise AdapterError(str(e), reason="CLI_ERROR") from None
        finally:
            self._tls.rpc_teardown = False

    def _begin_op(self):
        self.sent = False
        self._op_accepted = 0

    def _rpc_input(self, fn, teardown=False):
        """Input RPC: a typed error reply means the message was not
        queued (InputNotSent/OP_PARTIAL by accepted count, lease
        kept); a transport failure with sent=False (connect/peer/
        cancelled before the frame) likewise delivered nothing.
        Timeout/broken connection after sending, or the daemon
        vanishing mid-op after earlier messages landed, is
        outcome-unknown (AdapterError). `sent` is set before
        sending, the safe direction for the U1 line."""
        if self._cancelled.is_set() and not teardown:
            raise AdapterError("cancelled")
        self.sent = True
        self._tls.rpc_teardown = teardown
        try:
            result = fn(self._rpc())
        except RpcError as e:
            raise InputNotSent(
                f"daemon refused input ({e.category}): {e.message}",
                accepted=self._op_accepted) from None
        except RpcTimeout as e:
            if not e.sent and self._op_accepted == 0:
                raise InputNotSent(
                    "daemon request timed out before sending",
                    accepted=0) from None
            raise AdapterTimeout("daemon socket input timed out",
                                 reason="CLI_ERROR") from None
        except RpcTransportError as e:
            if not e.sent and self._op_accepted == 0:
                raise InputNotSent(str(e), accepted=0) from None
            raise AdapterError(str(e), reason="CLI_ERROR") from None
        finally:
            self._tls.rpc_teardown = False
        self._op_accepted += 1
        return result

    def _rpc_release(self, fn):
        """A release (button/modifier up) that is refused or cannot
        be delivered may leave state held on the desktop: that is
        outcome-unknown, never OP_NOT_SENT/OP_PARTIAL, however the
        press went. Callers decide whether a known-unpressed
        release failure is secondary to the primary error."""
        try:
            return self._rpc_input(fn, teardown=True)
        except InputNotSent as e:
            raise AdapterError(
                f"release not confirmed: {e}",
                reason="CLI_ERROR") from None

    def status(self):
        """Session state over the daemon socket (U7). The CLI status
        report is only the connect poll / compat reference."""
        info = self._rpc_call(lambda rpc: rpc.status())
        return _STATE_MAP.get(info.state, "unknown")

    # -- session ----------------------------------------------------------------
    def screenshot(self):
        """PNG of the daemon's held frame over the socket (U7)."""
        width, height, data = self._rpc_call(lambda rpc: rpc.screenshot())
        if (width, height) != (self._cfg.width, self._cfg.height):
            raise AdapterError(
                f"screenshot size {width}x{height} != configured "
                f"{self._cfg.width}x{self._cfg.height}", reason="CLI_ERROR")
        if len(data) > MAX_SCREENSHOT_BYTES:
            raise AdapterError("screenshot too large", reason="CLI_ERROR")
        if not data.startswith(b"\x89PNG"):
            raise AdapterError("screenshot is not PNG", reason="CLI_ERROR")
        return data

    # -- input (daemon socket, U7) ---------------------------------------
    def move(self, x, y):
        self._begin_op()
        self._move(x, y)

    def _move(self, x, y):
        # No sent reset: click/drag/scroll call this mid-op, after input
        # may already have been delivered (drag's second move).
        self._check_input_allowed()
        _check_coord("x", x, self._cfg.width); _check_coord("y", y, self._cfg.height)
        self._rpc_input(lambda rpc: rpc.mouse_move(x, y))

    def _button(self, button, pressed):
        # Releases bypass the cancellation latch: STOP mid-click must
        # not leave the button held. An unconfirmed release is
        # outcome-unknown (_rpc_release), never not-sent.
        if pressed:
            self._rpc_input(lambda rpc: rpc.mouse_button(button, True))
        else:
            self._rpc_release(
                lambda rpc: rpc.mouse_button(button, False))

    @staticmethod
    def _release(fn):
        """Run a release, returning its exception instead of raising:
        the original press/move error stays primary (a typed release
        refusal must not mask an outcome-unknown press as not-sent)."""
        try:
            fn()
            return None
        except Exception as e:
            return e

    def _press_mods(self, mods):
        self._rpc_input(lambda rpc: rpc.key_batch(
            [("scancode", KEY_SCANCODES[m], True) for m in mods]))

    def _release_mods(self, mods):
        # Releases bypass the cancellation latch (STOP mid-click must
        # not leave modifiers held).
        self._rpc_release(lambda rpc: rpc.key_batch(
            [("scancode", KEY_SCANCODES[m], False)
             for m in reversed(mods)]))

    def _with_mods(self, mods, fn):
        """Run fn with modifiers held (U8). Releases always run once
        the press may have landed; a typed press refusal pressed
        nothing, so no release is sent. A failed release escalates
        over a typed/partial primary (modifiers may still be held);
        only an already outcome-unknown primary stays primary."""
        if not mods:
            return fn()
        error = None
        active = False
        result = None
        try:
            try:
                self._press_mods(mods)
                active = True
            except InputNotSent:
                raise
            except Exception:
                active = True  # press may have landed: release anyway
                raise
            # No return inside the try: a release failure in the
            # finally must not be swallowed by a successful fn().
            result = fn()
        except Exception as e:
            error = e
        finally:
            if active:
                release_error = self._release(
                    lambda: self._release_mods(mods))
                if release_error is not None and (
                        error is None
                        or isinstance(error, InputNotSent)):
                    error = release_error
        if error is not None:
            raise error
        return result

    def click(self, x, y, button="left", count=1, mods=()):
        self._begin_op()
        self._check_input_allowed()
        _check_coord("x", x, self._cfg.width); _check_coord("y", y, self._cfg.height)
        if button not in ("left", "right", "middle"): raise PolicyError("bad button")
        if count not in (1, 2): raise PolicyError("bad click count")
        mods = validate_mods(mods, self._cfg.input_level)
        self._move(x, y)

        def press_cycles():
            for _ in range(count):
                try:
                    self._button(button, True)
                except InputNotSent:
                    raise  # refused press: nothing held, no release
                except Exception as e:
                    # Press may have been delivered: release, but
                    # the outcome-unknown primary stays primary.
                    self._release(lambda: self._button(button, False))
                    raise e
                # Press accepted: an unconfirmed release is
                # outcome-unknown (button may stay held).
                self._button(button, False)
        self._with_mods(mods, press_cycles)

    def drag(self, x1, y1, x2, y2, mods=(), steps=10):
        """Stepped drag (U8): `steps` interpolated moves (1..50,
        default 10) so sliders/scrollbars that track motion see a
        path, not a teleport. steps=1 jumps straight to the end."""
        self._begin_op()
        self._check_input_allowed()
        for n, v, lim in (("x1", x1, self._cfg.width), ("y1", y1, self._cfg.height),
                          ("x2", x2, self._cfg.width), ("y2", y2, self._cfg.height)):
            _check_coord(n, v, lim)
        mods = validate_mods(mods, self._cfg.input_level)
        if isinstance(steps, bool) or not isinstance(steps, int) \
                or not 1 <= steps <= 50:
            raise PolicyError("drag steps must be int 1..50")
        self._move(x1, y1)

        def press_and_move():
            try:
                self._button("left", True)
            except InputNotSent:
                raise  # refused press: nothing held, no release
            except Exception as e:
                self._release(lambda: self._button("left", False))
                raise e
            error = None
            try:
                for i in range(1, steps + 1):
                    self._move(
                        int((x1 * (steps - i) + x2 * i) / steps + 0.5),
                        int((y1 * (steps - i) + y2 * i) / steps + 0.5))
            except Exception as e:
                error = e
            release_error = self._release(
                lambda: self._button("left", False))
            # A failed release escalates over a typed/partial move
            # failure: the button may still be held.
            if release_error is not None and (
                    error is None or isinstance(error, InputNotSent)):
                raise release_error
            if error is not None: raise error
        self._with_mods(mods, press_and_move)

    def scroll(self, x, y, dx, dy):
        self._begin_op()
        self._check_input_allowed()
        _check_coord("x", x, self._cfg.width); _check_coord("y", y, self._cfg.height)
        for n, v in (("dx", dx), ("dy", dy)):
            if not isinstance(v, int) or isinstance(v, bool) or not -100 <= v <= 100:
                raise PolicyError(f"{n} out of range")
        self._move(x, y)
        # One wheel message per notch: the daemon/input layer clamps or
        # truncates larger deltas. dy>0 scrolls down (negative delta),
        # dx>0 scrolls right (positive horizontal delta).
        for _ in range(abs(dy)):
            delta = -WHEEL_NOTCH if dy > 0 else WHEEL_NOTCH
            self._rpc_input(lambda rpc, d=delta: rpc.wheel(d, False))
        for _ in range(abs(dx)):
            delta = WHEEL_NOTCH if dx > 0 else -WHEEL_NOTCH
            self._rpc_input(lambda rpc, d=delta: rpc.wheel(d, True))

    def type_text(self, text):
        """Printable ASCII as scancode KeyBatch events, non-ASCII as
        chunked UnicodeText (<=96 chars/message): the Windows host
        silently drops RDP unicode events (see _ASCII_KEYS), so only
        characters with no US-layout scancode take that path. ASCII
        chars pack whole into <=10-event batches (2 events, 4 when
        shifted incl. shift press+release), never splitting a char
        or leaving shift held across a batch, so a typed refusal
        means that batch typed nothing and partial counts stay
        exact. Text never transits argv, logs or exceptions (U7).
        The whole text is checked before the first segment (U1), so
        a control character at position 100 cannot leave a prefix
        typed. A typed refusal on the first segment is
        InputNotSent; on a later segment, TypePartial with the
        accepted character count. Newline becomes Enter and tab
        becomes Tab (U8) as scancode press+release; CRLF is one
        Enter, a lone CR is Enter too, so Windows line endings
        never double-fire."""
        self._begin_op()
        self._check_type_allowed()
        check_type_text(text)
        segments = []  # (kind, value, original_char_count)
        events, chars = [], 0  # pending ASCII batch
        run = []  # pending non-ASCII chars
        def flush_keys():
            nonlocal events, chars
            if events:
                segments.append(("keys", tuple(events), chars))
                events, chars = [], 0
        def flush_run():
            nonlocal run
            if run:
                segments.append(("text", "".join(run), len(run)))
                run = []
        i = 0
        while i < len(text):
            c = text[i]
            if c in "\n\r\t":
                flush_keys(); flush_run()
                crlf = c == "\r" and text[i:i + 2] == "\r\n"
                code = KEY_SCANCODES["tab" if c == "\t" else "enter"]
                segments.append(("keys", (("scancode", code, True),
                                          ("scancode", code, False)),
                                 2 if crlf else 1))
                i += 2 if crlf else 1
            elif c in _ASCII_KEYS:
                flush_run()
                code, shift = _ASCII_KEYS[c]
                char_events = [("scancode", code, True),
                               ("scancode", code, False)]
                if shift:
                    shift_code = KEY_SCANCODES["shift"]
                    char_events = [("scancode", shift_code, True)] \
                        + char_events \
                        + [("scancode", shift_code, False)]
                if len(events) + len(char_events) \
                        > TYPE_KEY_BATCH_EVENTS:
                    flush_keys()
                events += char_events; chars += 1; i += 1
            else:
                flush_keys()
                run.append(c); i += 1
                if len(run) == TYPE_CHUNK_CHARS:
                    flush_run()
        flush_keys(); flush_run()
        typed = 0
        for kind, value, count in segments:
            try:
                if kind == "text":
                    self._rpc_input(
                        lambda rpc, c=value: rpc.unicode_text(c))
                else:
                    self._rpc_input(
                        lambda rpc, e=value: rpc.key_batch(list(e)))
            except InputNotSent:
                if typed == 0:
                    raise
                raise TypePartial(
                    typed, accepted=self._op_accepted) from None
            typed += count

    def key(self, chord):
        """One atomic KeyBatch (press in order, release reversed;
        <=8 events for a <=4-part chord, daemon limit 10): a typed
        refusal means nothing was pressed, so no separate releases."""
        self._begin_op()
        parts = self._validate_chord(chord)
        events = [("scancode", KEY_SCANCODES[part], True)
                  for part in parts]
        events += [("scancode", KEY_SCANCODES[part], False)
                   for part in reversed(parts)]
        self._rpc_input(lambda rpc: rpc.key_batch(events))

    def frame_number(self):
        """Daemon frame number of the held frame, or None if it cannot
        be read (no session, socket failure). None means "always
        capture" to the frame store; the capture then surfaces the
        real session failure."""
        try:
            info = self._rpc().status(
                timeout_s=min(self._timeout, 5.0))
        except Exception:
            return None
        if info.state != "Connected":
            return None
        return info.frame_number

    def wait_frame_after(self, after, timeout_ms):
        """Wait for a frame newer than `after`; return its number, or
        None on timeout. A session that ended while waiting raises
        AdapterError -- the daemon's typed timeout and session-ended
        replies differ only in message text, so that text is the
        discriminator (U4). Socket timeout is the wait slice plus
        grace and RAISES AdapterTimeout: the daemon answers a wait
        itself at timeout_ms, so silence slice+grace later is a hung
        daemon, not a wait timeout (U4 review, kept over RPC)."""
        if not isinstance(after, int) or isinstance(after, bool) \
                or not 0 <= after <= 2**63 - 1:
            raise PolicyError("bad after_frame")
        if not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool) \
                or not 0 <= timeout_ms <= 60000:
            raise PolicyError("bad wait timeout")
        if self._cancelled.is_set():
            raise AdapterError("cancelled")
        proc_timeout = timeout_ms / 1000.0 + WAIT_FRAME_GRACE_S
        try:
            info = self._rpc().wait_frame(
                after, timeout_ms, timeout_s=proc_timeout)
        except RpcError as e:
            if "timed out" in e.message.lower():
                return None
            raise AdapterError(
                f"session ended while waiting for frame: {e.message}",
                reason="CLI_ERROR") from None
        except RpcTimeout:
            raise AdapterTimeout(
                "daemon socket wait timed out (hung daemon)",
                reason="CLI_ERROR") from None
        except RpcTransportError as e:
            raise AdapterError(str(e), reason="CLI_ERROR") from None
        if info.state != "Connected":
            raise AdapterError(
                f"session ended while waiting for frame "
                f"(state={info.state!r})", reason="CLI_ERROR")
        if info.frame_number is None:
            raise AdapterError("bad wait-frame reply", reason="CLI_ERROR")
        return info.frame_number if info.frame_number > after else None

    def wait_frame(self, timeout_ms):
        """Wait for a frame newer than the current one; return its number."""
        if not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool) \
                or not 0 <= timeout_ms <= 60000:
            raise PolicyError("bad wait timeout")
        after = self.frame_number() or 0
        number = self.wait_frame_after(after, timeout_ms)
        if number is None:
            raise AdapterTimeout("wait-frame timed out", reason="CLI_ERROR")
        return number
