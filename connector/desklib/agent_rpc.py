"""Direct daemon socket RPC (U7): typed input/frames without child argv.

Speaks the pinned ironrdp-agent 0.2.0 daemon protocol (ironrdp-rpc
0.4.0 `ipc.rs`/`transport.rs`, read from the published crate source):
one Unix-socket connection per request, a little-endian u32 length
prefix, a one-byte request tag, fixed-width little-endian fields.
Only the eight requests the adapter needs exist here -- status (2),
wait_frame (42), screenshot (5), mouse_move (6), mouse_button (7),
wheel (8), key_batch (40), unicode_text (21) -- and there is no
generic send, so no other daemon operation is constructible from
this module. Replies are response tag 0 with payload tag 0 (empty),
1 (status) or 4 (screenshot), or response tag 1 with a typed
AgentError (category byte + message string): a typed error means
the daemon refused the message before queueing it.

Typed text travels only inside the socket frame: never in argv,
logs or exception messages (errors here carry category/message from
the daemon or a fixed transport description, never request data).

The peer uid is checked (SO_PEERCRED) against our uid before any
byte is sent, and the socket path must lstat as an owner-only socket
owned by that uid. The protocol has no version byte, so the adapter
runs a compatibility check against the CLI status at connect time
and refuses to fall back to CLI typing on mismatch.
"""
import math
import os
import socket
import stat
import struct
import time
from dataclasses import dataclass

MAX_MESSAGE_LEN = 16 * 1024 * 1024  # transport.rs MAX_MESSAGE_LEN
MAX_KEY_BATCH_EVENTS = 10           # ipc.rs MAX_KEY_BATCH_EVENTS
MAX_UNICODE_TEXT_CHARS = 96         # ipc.rs MAX_UNICODE_TEXT_CHARS

_STATE_NAMES = ("NoSession", "Connecting", "Connected", "Disconnected",
                "Failed", "Disconnecting")
_ERROR_CATEGORIES = ("InvalidRequest", "Unavailable", "Conflict",
                     "Transport", "Remote", "Internal")
# ironrdp-input 0.10 MouseButton::as_idx: Left=0, Middle=1, Right=2
# (X1/X2 exist upstream and are deliberately not exposed here).
_BUTTON_INDEX = {"left": 0, "middle": 1, "right": 2}


class RpcError(Exception):
    """Typed daemon error reply: the message was NOT queued.

    `category` is the AgentErrorCategory name, `message` the daemon's
    text (lowercase, no trailing punctuation upstream). Neither ever
    contains typed text: the daemon does not echo request data."""

    def __init__(self, category, message):
        super().__init__(message)
        self.category = category
        self.message = message


class RpcTransportError(Exception):
    """Connection/timeout/framing/decode failure.

    `sent` is True once sending the request frame had begun, so the
    caller can tell "definitely not delivered" (connect/peer-uid
    failure) from "may have been delivered" (timeout or broken
    connection after sending)."""

    def __init__(self, message, sent=False):
        super().__init__(message)
        self.sent = sent


class RpcTimeout(RpcTransportError):
    """Socket timeout; `sent` distinguishes connect from reply wait."""


@dataclass(frozen=True)
class StatusInfo:
    state: str
    destination: str = None
    width: int = None
    height: int = None
    message: str = None
    credentials_loaded: bool = False
    untrusted_certificate: tuple = None  # (endpoint, sha256, reason)
    frame_number: int = None
    session_id: int = None


# -- request encoders (golden-byte tested) --------------------------------
# Framing: u32 LE body length + body. Body: tag byte + fields, all
# little-endian; bool is one byte 0/1; string/bytes are u32 LE byte
# length + raw bytes; char is a u32 LE Unicode scalar.

def _frame(body):
    return struct.pack("<I", len(body)) + body


def _check_int(name, value, lo, hi):
    if isinstance(value, bool) or not isinstance(value, int) \
            or not lo <= value <= hi:
        raise ValueError(f"bad {name}")
    return value


def _check_bool(name, value):
    if not isinstance(value, bool):
        raise ValueError(f"bad {name}")
    return value


def _encode_string(text):
    data = text.encode("utf-8")
    return struct.pack("<I", len(data)) + data


def _encode_status():
    return b"\x02"


def _encode_wait_frame(after_frame, timeout_ms):
    _check_int("after_frame", after_frame, 0, 2**64 - 1)
    _check_int("timeout_ms", timeout_ms, 0, 60000)
    return b"\x2a" + struct.pack("<QI", after_frame, timeout_ms)


def _encode_screenshot():
    return b"\x05"


def _encode_mouse_move(x, y):
    _check_int("x", x, 0, 65535)
    _check_int("y", y, 0, 65535)
    return b"\x06" + struct.pack("<HH", x, y)


def _encode_mouse_button(button, pressed):
    if button not in _BUTTON_INDEX:
        raise ValueError("bad button")
    _check_bool("pressed", pressed)
    return bytes((7, _BUTTON_INDEX[button], 1 if pressed else 0))


def _encode_wheel(delta, horizontal):
    _check_int("delta", delta, -32768, 32767)
    _check_bool("horizontal", horizontal)
    return b"\x08" + struct.pack("<hB", delta, 1 if horizontal else 0)


def _encode_key_batch(events):
    """events: [("scancode", code, pressed) | ("unicode", ch, pressed)].
    One atomic daemon message: a chord presses and releases in order
    through a single input transaction (limit 10, chord needs <=8)."""
    events = list(events)
    if not 1 <= len(events) <= MAX_KEY_BATCH_EVENTS:
        raise ValueError("bad key batch event count")
    out = bytearray((40, len(events)))
    for event in events:
        if not isinstance(event, tuple) or len(event) != 3:
            raise ValueError("bad key batch event")
        kind, value, pressed = event
        _check_bool("pressed", pressed)
        if kind == "scancode":
            _check_int("scancode", value, 0, 65535)
            out += b"\x00" + struct.pack(
                "<HB", value, 1 if pressed else 0)
        elif kind == "unicode":
            if not isinstance(value, str) or len(value) != 1 \
                    or 0xD800 <= ord(value) <= 0xDFFF:
                raise ValueError("bad unicode key")
            out += b"\x01" + struct.pack(
                "<IB", ord(value), 1 if pressed else 0)
        else:
            raise ValueError("bad key batch event")
    return bytes(out)


def _encode_unicode_text(text):
    if not isinstance(text, str) \
            or not 1 <= len(text) <= MAX_UNICODE_TEXT_CHARS \
            or any(0xD800 <= ord(c) <= 0xDFFF for c in text):
        raise ValueError("bad unicode text")
    return b"\x15" + _encode_string(text)


# -- reply decoding ---------------------------------------------------------

class _Reader:
    """Bounds-checked cursor; every failure is a transport error
    (the reply arrived after sending, so sent=True)."""

    def __init__(self, data):
        self._data = data
        self._pos = 0

    def remaining(self):
        return len(self._data) - self._pos

    def take(self, count):
        if count < 0 or self.remaining() < count:
            raise RpcTransportError("truncated daemon reply", sent=True)
        chunk = self._data[self._pos:self._pos + count]
        self._pos += count
        return chunk

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def u64(self):
        return struct.unpack("<Q", self.take(8))[0]

    def boolean(self):
        value = self.u8()
        if value not in (0, 1):
            raise RpcTransportError("bad bool in daemon reply", sent=True)
        return value == 1

    def string(self):
        length = self.u32()
        raw = self.take(length)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise RpcTransportError(
                "bad string in daemon reply", sent=True) from None

    def opt_string(self):
        return self.string() if self.boolean() else None

    def opt_u16(self):
        return self.u16() if self.boolean() else None

    def opt_u64(self):
        return self.u64() if self.boolean() else None

    def bytes(self):
        return self.take(self.u32())

    def finish(self):
        if self.remaining():
            raise RpcTransportError(
                "trailing bytes in daemon reply", sent=True)


def _decode_status(reader):
    state_tag = reader.u8()
    if state_tag >= len(_STATE_NAMES):
        raise RpcTransportError("bad state in daemon reply", sent=True)
    destination = reader.opt_string()
    width = reader.opt_u16()
    height = reader.opt_u16()
    message = reader.opt_string()
    credentials_loaded = reader.boolean()
    # Legacy truncation points upstream: a reply from a daemon that
    # predates the certificate/frame/session fields ends early. It
    # decodes with those fields absent; the adapter compatibility
    # check then refuses it (frame_number is required there).
    certificate = None
    if reader.remaining() and reader.boolean():
        certificate = (reader.string(), reader.string(), reader.string())
    frame_number = reader.opt_u64() if reader.remaining() else None
    session_id = reader.opt_u64() if reader.remaining() else None
    return StatusInfo(
        state=_STATE_NAMES[state_tag], destination=destination,
        width=width, height=height, message=message,
        credentials_loaded=credentials_loaded,
        untrusted_certificate=certificate,
        frame_number=frame_number, session_id=session_id)


def _decode_response(body, expect_payload_tag):
    """Response body -> payload value (None / StatusInfo /
    (width, height, png)). Typed error replies raise RpcError."""
    reader = _Reader(body)
    response_tag = reader.u8()
    if response_tag == 1:
        category_tag = reader.u8()
        if category_tag >= len(_ERROR_CATEGORIES):
            raise RpcTransportError(
                "bad error category in daemon reply", sent=True)
        message = reader.string()
        reader.finish()
        raise RpcError(_ERROR_CATEGORIES[category_tag], message)
    if response_tag != 0:
        raise RpcTransportError("unknown daemon reply tag", sent=True)
    payload_tag = reader.u8()
    if payload_tag != expect_payload_tag:
        raise RpcTransportError(
            "unexpected payload in daemon reply", sent=True)
    if payload_tag == 0:
        value = None
    elif payload_tag == 1:
        value = _decode_status(reader)
    elif payload_tag == 4:
        width, height = reader.u16(), reader.u16()
        value = (width, height, reader.bytes())
    else:  # unreachable: expect tag is one of 0/1/4 at call sites
        raise RpcTransportError(
            "unexpected payload in daemon reply", sent=True)
    reader.finish()
    return value


class AgentRpc:
    """One connection per request, as the daemon expects."""

    def __init__(self, path, timeout_s=30.0, expected_uid=None,
                 on_socket=None, before_send=None):
        if not os.path.isabs(path):
            raise ValueError("daemon socket path must be absolute")
        self._path = str(path)
        self.timeout_s = timeout_s
        self._expected_uid = os.getuid() if expected_uid is None \
            else expected_uid
        # on_socket(sock, True) registers the socket for STOP
        # shutdown the moment it exists (before connect, U7/U8
        # review: registering after connect left a window where
        # STOP saw no socket and the request then sent input);
        # on_socket(sock, False) unregisters that exact socket.
        # before_send() runs after peer-uid verification and
        # immediately before the frame is sent, so a STOP that
        # landed during connect (shutdown on an unconnected
        # socket is a no-op) still prevents the send.
        self._on_socket = on_socket
        self._before_send = before_send

    @staticmethod
    def _remaining(deadline, sent):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RpcTimeout("daemon request timed out", sent=sent)
        return remaining

    def _unregister(self, sock):
        if self._on_socket is not None:
            try:
                self._on_socket(sock, False)
            except Exception:
                pass

    # -- transport ------------------------------------------------------
    def _connect(self, deadline):
        try:
            st = os.lstat(self._path)
        except OSError:
            raise RpcTransportError(
                "daemon socket unavailable", sent=False) from None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode) \
                or st.st_uid != self._expected_uid \
                or stat.S_IMODE(st.st_mode) & 0o077:
            raise RpcTransportError(
                "daemon socket has wrong owner or mode", sent=False)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            if self._on_socket is not None:
                self._on_socket(sock, True)
            sock.settimeout(self._remaining(deadline, sent=False))
            sock.connect(self._path)
            self._check_peer_uid(sock)
        except RpcTransportError:
            self._unregister(sock)
            sock.close()
            raise
        except socket.timeout:
            self._unregister(sock)
            sock.close()
            raise RpcTimeout("daemon connect timed out",
                             sent=False) from None
        except OSError:
            self._unregister(sock)
            sock.close()
            raise RpcTransportError(
                "daemon socket connect failed", sent=False) from None
        return sock

    def _check_peer_uid(self, sock):
        """Peer uid must equal ours before sending (U7 invariant):
        the runtime dir is private, but a replaced socket must not
        receive typed text."""
        if not hasattr(socket, "SO_PEERCRED"):
            raise RpcTransportError(
                "peer credentials unavailable", sent=False)
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                  struct.calcsize("iII"))
            _pid, uid, _gid = struct.unpack("iII", raw)
        except OSError:
            raise RpcTransportError(
                "peer credentials unavailable", sent=False) from None
        if uid != self._expected_uid:
            raise RpcTransportError(
                "daemon socket peer uid mismatch", sent=False)

    def _recv_exact(self, sock, count, deadline):
        chunks = []
        remaining = count
        while remaining:
            # Total deadline (U7/U8 review): each recv gets only
            # what is left of the request budget, so a daemon
            # trickling a byte per socket-timeout cannot hold the
            # op (and the host op lock) indefinitely.
            sock.settimeout(self._remaining(deadline, sent=True))
            chunk = sock.recv(remaining)
            if not chunk:
                raise RpcTransportError(
                    "daemon closed the connection", sent=True)
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _request(self, body, expect_payload_tag, timeout_s=None):
        timeout = self.timeout_s if timeout_s is None else timeout_s
        if isinstance(timeout, bool) \
                or not isinstance(timeout, (int, float)) \
                or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("bad rpc timeout")
        deadline = time.monotonic() + timeout
        sock = self._connect(deadline)
        try:
            if self._before_send is not None:
                self._before_send()
            try:
                sock.settimeout(
                    self._remaining(deadline, sent=False))
                sock.sendall(_frame(body))
            except RpcTimeout:
                raise
            except socket.timeout:
                raise RpcTimeout("daemon request send timed out",
                                 sent=True) from None
            except OSError:
                raise RpcTransportError(
                    "daemon request send failed", sent=True) from None
            try:
                header = self._recv_exact(sock, 4, deadline)
                length = struct.unpack("<I", header)[0]
                if not 1 <= length <= MAX_MESSAGE_LEN:
                    raise RpcTransportError(
                        "oversized daemon reply", sent=True)
                reply = self._recv_exact(sock, length, deadline)
            except RpcTimeout:
                raise
            except socket.timeout:
                raise RpcTimeout("daemon reply timed out",
                                 sent=True) from None
            except RpcTransportError:
                raise
            except OSError:
                raise RpcTransportError(
                    "daemon reply read failed", sent=True) from None
        finally:
            self._unregister(sock)
            sock.close()
        return _decode_response(reply, expect_payload_tag)

    # -- the eight requests ---------------------------------------------
    def status(self, timeout_s=None):
        return self._request(_encode_status(), 1, timeout_s)

    def wait_frame(self, after_frame, timeout_ms, timeout_s=None):
        return self._request(
            _encode_wait_frame(after_frame, timeout_ms), 1, timeout_s)

    def screenshot(self, timeout_s=None):
        """(width, height, png_bytes) of the daemon's held frame."""
        return self._request(_encode_screenshot(), 4, timeout_s)

    def mouse_move(self, x, y, timeout_s=None):
        self._request(_encode_mouse_move(x, y), 0, timeout_s)

    def mouse_button(self, button, pressed, timeout_s=None):
        self._request(_encode_mouse_button(button, pressed), 0, timeout_s)

    def wheel(self, delta, horizontal, timeout_s=None):
        self._request(_encode_wheel(delta, horizontal), 0, timeout_s)

    def key_batch(self, events, timeout_s=None):
        self._request(_encode_key_batch(events), 0, timeout_s)

    def unicode_text(self, text, timeout_s=None):
        self._request(_encode_unicode_text(text), 0, timeout_s)
