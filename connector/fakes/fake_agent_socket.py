#!/usr/bin/env python3
"""Fake ironrdp-agent daemon socket (U7).

Serves the daemon side of the ironrdp-rpc 0.4.0 protocol for the
eight requests desklib.agent_rpc may send (status 2, wait_frame 42,
screenshot 5, mouse_move 6, mouse_button 7, wheel 8, key_batch 40,
unicode_text 21), sharing the FAKE_RDP_STATE JSON file with
fake_ironrdp_agent.py, which spawns this server on `daemon start`
and kills it on `daemon stop`. The protocol encoding here is
written independently of desklib.agent_rpc so the two cross-check
each other; unknown/malformed requests close the connection with
no reply, as the real daemon's framing layer does.

Env: FAKE_RDP_STATE, FAKE_RDP_LOG (one JSON line per RPC request;
typed text is redacted to a length, its frame bytes are never
logged), FAKE_RDP_SCENARIO (a "scenario" key in the state file
overrides it per request, so tests can flip drop/delay/wait-timeout
after connect, when no CLI child runs to inherit a new env value).
Scenarios: normal|drop|delay|change|status-closed|wait-timeout|
input-refused|type-partial|rpc-mismatch|rpc-no-frame.
Frame number rises on input, not on screenshot (U4 semantics).
"""
import json
import os
import socket
import stat
import struct
import sys
import threading
import time

_LOCK = threading.RLock()
_STATE_NAMES = {"NoSession": 0, "Connecting": 1, "Connected": 2,
                "Disconnected": 3, "Failed": 4, "Disconnecting": 5}
_CATEGORIES = {"InvalidRequest": 0, "Unavailable": 1, "Conflict": 2,
               "Transport": 3, "Remote": 4, "Internal": 5}


def _png(w=64, h=48, rgb=b"\x40\x80\xc0"):
    import zlib

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(
            ">I", zlib.crc32(t + d) & 0xffffffff)
    raw = b"".join(b"\x00" + rgb * w for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def load_state():
    path = os.environ.get("FAKE_RDP_STATE")
    if path and os.path.exists(path):
        try:
            return path, json.load(open(path))
        except (OSError, ValueError):
            return path, {}
    return path, {}


def save_state(path, state):
    if path:
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, path)


def scenario_of(state):
    return state.get("scenario") or os.environ.get(
        "FAKE_RDP_SCENARIO", "normal")


def log_request(entry):
    log = os.environ.get("FAKE_RDP_LOG")
    if log:
        with _LOCK:
            with open(log, "a") as f:
                f.write(json.dumps(entry) + "\n")


# -- reply encoding (independent of desklib.agent_rpc) ---------------------

def _string(text):
    data = text.encode("utf-8")
    return struct.pack("<I", len(data)) + data


def _opt_string(text):
    return b"\x00" if text is None else b"\x01" + _string(text)


def _opt_u16(value):
    return b"\x00" if value is None else b"\x01" + struct.pack("<H", value)


def _opt_u64(value):
    return b"\x00" if value is None else b"\x01" + struct.pack("<Q", value)


def status_body(state, scenario):
    if scenario == "status-closed" or not state.get("daemon"):
        name, destination, frame = "NoSession", None, None
    elif state.get("failed"):
        name = "Failed"
        destination, frame = state.get("destination"), None
    elif state.get("connecting"):
        name = "Connecting"
        destination, frame = state.get("destination"), None
    elif state.get("connected"):
        name = "Connected"
        destination = state.get("destination")
        frame = None if scenario == "rpc-no-frame" \
            else state.get("frame", 1)
    else:
        name, destination, frame = "NoSession", None, None
    if scenario == "rpc-mismatch" and name == "Connected":
        destination = "evil.invalid:3389"
    connected = name == "Connected"
    payload = (
        bytes((_STATE_NAMES[name],))
        + _opt_string(destination)
        + _opt_u16(state.get("width") if connected else None)
        + _opt_u16(state.get("height") if connected else None)
        + _opt_string(state.get("failed") if name == "Failed" else None)
        + bytes((1 if state.get("credentials") else 0, 0))
        + _opt_u64(frame)
        + _opt_u64(1 if connected else None))
    return b"\x00\x01" + payload  # Ok(Status(...))


def error_body(category, message):
    return b"\x01" + bytes((_CATEGORIES[category],)) + _string(message)


def screenshot_body(state, scenario):
    width, height = state.get("width", 64), state.get("height", 48)
    rgb = b"\xff\xff\xff" if scenario == "change" \
        and state.get("shots", 0) > 1 else b"\x40\x80\xc0"
    png = _png(width, height, rgb)
    return (b"\x00\x04" + struct.pack("<HHI", width, height, len(png))
            + png)


# -- request handling --------------------------------------------------------

def handle(body):
    """Request body -> reply body, or None to close without replying
    (unknown tag / malformed: the real framing layer drops it)."""
    if not body:
        return None
    tag, rest = body[0], body[1:]
    with _LOCK:
        path, state = load_state()
        scenario = scenario_of(state)
        connected = bool(state.get("connected")) and bool(
            state.get("daemon"))

        def input_done(entry):
            state["frame"] = state.get("frame", 1) + 1
            save_state(path, state)
            log_request(entry)
            return b"\x00\x00"  # Ok(Empty)

        if tag == 2 and not rest:  # status
            log_request({"rpc": "status", "frame_hex": body.hex()})
            return status_body(state, scenario)
        if tag == 5 and not rest:  # screenshot
            log_request({"rpc": "screenshot", "frame_hex": body.hex()})
            if not connected:
                return error_body("Unavailable", "no active session")
            if scenario == "drop":
                return error_body("Unavailable", "session dropped")
            if scenario == "delay":
                time.sleep(2)
            state["shots"] = state.get("shots", 0) + 1
            save_state(path, state)
            return screenshot_body(state, scenario)
        if tag == 42 and len(rest) == 12:  # wait_frame
            after, timeout_ms = struct.unpack("<QI", rest)
            log_request({"rpc": "wait_frame", "after_frame": after,
                         "timeout_ms": timeout_ms,
                         "frame_hex": body.hex()})
            return _wait_frame(after, timeout_ms)
        if tag == 6 and len(rest) == 4:  # mouse_move
            x, y = struct.unpack("<HH", rest)
            if not connected:
                return error_body("Unavailable", "no active session")
            if scenario == "input-refused":
                return error_body("Unavailable",
                                  "session input channel is full")
            return input_done({"rpc": "mouse_move", "x": x, "y": y,
                               "frame_hex": body.hex()})
        if tag == 7 and len(rest) == 2 and rest[0] <= 2 \
                and rest[1] in (0, 1):  # mouse_button
            if not connected:
                return error_body("Unavailable", "no active session")
            if scenario == "input-refused":
                return error_body("Unavailable",
                                  "session input channel is full")
            return input_done({"rpc": "mouse_button",
                               "button": rest[0],
                               "pressed": bool(rest[1]),
                               "frame_hex": body.hex()})
        if tag == 8 and len(rest) == 3 and rest[2] in (0, 1):  # wheel
            delta = struct.unpack("<h", rest[:2])[0]
            if not connected:
                return error_body("Unavailable", "no active session")
            if scenario == "input-refused":
                return error_body("Unavailable",
                                  "session input channel is full")
            return input_done({"rpc": "wheel", "delta": delta,
                               "horizontal": bool(rest[2]),
                               "frame_hex": body.hex()})
        if tag == 40:  # key_batch
            events = _parse_key_batch(rest)
            if events is None:
                return error_body("InvalidRequest",
                                  "invalid key batch event count")
            if not connected:
                return error_body("Unavailable", "no active session")
            if scenario == "input-refused":
                return error_body("Unavailable",
                                  "session input channel is full")
            if scenario == "type-partial":
                # ASCII typing arrives as key_batch now: first
                # typing batch accepted, the rest refused.
                calls = state.get("rpc_type_calls", 0) + 1
                state["rpc_type_calls"] = calls
                if calls > 1:
                    save_state(path, state)
                    return error_body(
                        "Unavailable", "session input channel is full")
            return input_done({"rpc": "key_batch", "events": events,
                               "frame_hex": body.hex()})
        if tag == 21 and len(rest) >= 4:  # unicode_text
            length = struct.unpack("<I", rest[:4])[0]
            if len(rest) != 4 + length:
                return None
            try:
                text = rest[4:].decode("utf-8")
            except UnicodeDecodeError:
                return None
            # Text itself is never logged: length only, no frame hex.
            entry = {"rpc": "unicode_text", "text_len": len(text)}
            if len(text) > 96:
                log_request(entry)
                return error_body(
                    "InvalidRequest",
                    "unicode text exceeds the 96-character limit")
            if not connected:
                log_request(entry)
                return error_body("Unavailable", "no active session")
            if scenario == "input-refused":
                log_request(entry)
                return error_body("Unavailable",
                                  "session input channel is full")
            if scenario == "type-partial":
                calls = state.get("rpc_type_calls", 0) + 1
                state["rpc_type_calls"] = calls
                if calls > 1:
                    save_state(path, state)
                    log_request(entry)
                    return error_body(
                        "Unavailable", "session input channel is full")
            return input_done(entry)
    return None


def _parse_key_batch(rest):
    if not rest or not 1 <= rest[0] <= 10:
        return None
    events, pos = [], 1
    for _ in range(rest[0]):
        if pos >= len(rest):
            return None
        kind = rest[pos]
        if kind == 0 and pos + 4 <= len(rest) \
                and rest[pos + 3] in (0, 1):
            code = struct.unpack("<H", rest[pos + 1:pos + 3])[0]
            events.append(["scancode", code, bool(rest[pos + 3])])
            pos += 4
        elif kind == 1 and pos + 6 <= len(rest) \
                and rest[pos + 5] in (0, 1):
            char = struct.unpack("<I", rest[pos + 1:pos + 5])[0]
            events.append(["unicode", char, bool(rest[pos + 5])])
            pos += 6
        else:
            return None
    return events if pos == len(rest) else None


def _wait_frame(after, timeout_ms):
    """Called with _LOCK held; polls the state file (input requests
    on other connections need the lock, so release it while waiting
    by polling in short slices)."""
    deadline = time.monotonic() + timeout_ms / 1000.0
    while True:
        _path, state = load_state()
        scenario = scenario_of(state)
        frame = state.get("frame", 1)
        if not state.get("connected") or not state.get("daemon"):
            return error_body("Unavailable", "no active session")
        if frame > after:
            return status_body(state, scenario)
        if scenario == "wait-timeout" or time.monotonic() >= deadline:
            return error_body(
                "Unavailable", f"frame wait timed out at frame {frame}")
        # Sleep without holding the lock so input can land.
        _LOCK.release()
        try:
            time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))
        finally:
            _LOCK.acquire()


def serve(sock_path):
    try:
        st = os.lstat(sock_path)
        if stat.S_ISSOCK(st.st_mode):
            os.unlink(sock_path)
    except FileNotFoundError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    os.chmod(sock_path, 0o600)
    server.listen(16)
    while True:
        conn, _ = server.accept()
        threading.Thread(target=_serve_conn, args=(conn,),
                         daemon=True).start()


def _serve_conn(conn):
    try:
        header = _recv_exact(conn, 4)
        if header is None:
            return
        length = struct.unpack("<I", header)[0]
        if not 1 <= length <= 16 * 1024 * 1024:
            return
        body = _recv_exact(conn, length)
        if body is None:
            return
        reply = handle(body)
        if reply is not None:
            conn.sendall(struct.pack("<I", len(reply)) + reply)
    except OSError:
        pass
    finally:
        conn.close()


def _recv_exact(conn, count):
    chunks, remaining = [], count
    while remaining:
        chunk = conn.recv(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


if __name__ == "__main__":
    serve(sys.argv[1])
