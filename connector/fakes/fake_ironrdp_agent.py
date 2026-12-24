#!/usr/bin/env python3
"""Fake ironrdp-agent 0.2.0 CLI (U6). Mirrors the real shapes verified
against the pinned binary (2026-12-24): no --target; `daemon start
--overlay FILE` / `daemon stop`; `cert trust HOST:PORT SHA256`;
`connect --no-prompt --no-auto-start --prop KEY:TYPE:VALUE ...`;
`status` report lines (state/destination/frame/credentials loaded);
`screenshot PATH` writes PNG + prints `wrote PATH (WxH, N bytes)`;
mouse-move/mouse-button/wheel/type-unicode/key-scancode;
`wait-frame --after-frame N --timeout-ms M` prints the status report;
`disconnect` leaves the daemon running.

Strictly validates argv/properties, fails rc=2 on forbidden, mirroring
the adapter allowlist so flag/property smuggling regressions fail
integration tests. Env: FAKE_RDP_STATE, FAKE_RDP_LOG (argv JSONL with
type-unicode text redacted; overlay contents never read beyond checking
a ClearTextPassword line exists, never logged),
FAKE_RDP_SCENARIO=normal|drop|delay|cert-mismatch|change|status-closed|
disconnect-fail|connect-fail|wait-timeout. Frame number rises on input
(server sends a new frame), not on screenshot (daemon encodes the held
frame) -- the U4 frame store keys reuse on it. Screenshot size follows connect
desktopwidth/height; "change" alters frame colour per screenshot
(stale/wait tests).
"""
import json, os, re, signal, subprocess, sys, time
ALLOWED = {"connect", "disconnect", "status", "screenshot", "daemon",
           "cert", "mouse-move", "mouse-button", "wheel", "type-unicode",
           "key-scancode", "wait-frame"}
FORBIDDEN = ("skip-certificate", "skip_certificate", "rail", "gw-forward",
             "now", "clipboard-get", "clipboard-set", "attach", "sandbox",
             "--target", "--property", "--format", "--stdin", "--rdpdr",
             "--smartcard", "--foreground", "--endpoint", "--backend",
             "--password", "--server", "--username", "--domain")
PROPS = {"full address": ("s", r"[A-Za-z0-9][A-Za-z0-9._-]*:[0-9]{1,5}"),
         "username": ("s", r"[A-Za-z0-9][A-Za-z0-9._@\\-]*"),
         "domain": ("s", r"[A-Za-z0-9._-]*"),
         "desktopwidth": ("i", r"[0-9]+"), "desktopheight": ("i", r"[0-9]+"),
         "redirectclipboard": ("i", r"0"), "drivestoredirect": ("s", r""),
         "redirectprinters": ("i", r"0"), "redirectcomports": ("i", r"0"),
         "redirectsmartcards": ("i", r"0"), "redirectposdevices": ("i", r"0"),
         "audiomode": ("i", r"2"), "audiocapturemode": ("i", r"0"),
         "camerastoredirect": ("s", r""), "redirectlocation": ("i", r"0"),
         "enablecredsspsupport": ("i", r"[01]")}
SCANCODE_RE = re.compile(r"0x[0-9A-F]{1,4}")
ALLOWED_SCANCODES = {"0x1", "0xE", "0xF", "0x1C", "0x1D", "0x2A", "0x38",
    "0x39", "0xE047", "0xE048", "0xE049", "0xE04B", "0xE04D", "0xE04F",
    "0xE050", "0xE051", "0xE052", "0xE053"} | {
    f"0x{c:X}" for c in (0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,
    0x0C,0x0D,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,
    0x1E,0x1F,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2B,
    0x2C,0x2D,0x2E,0x2F,0x30,0x31,0x32,0x33,0x34,0x35,
    0x3B,0x3C,0x3D,0x3E,0x3F,0x40,0x41,0x42,0x43,0x44,0x57,0x58)}

def _png(w=64, h=48, rgb=b"\x40\x80\xc0"):
    import struct, zlib
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(
            ">I", zlib.crc32(t + d) & 0xffffffff)
    raw = b"".join(b"\x00" + rgb * w for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))

def fail(m):
    print(f"fake: forbidden/invalid: {m}", file=sys.stderr); return 2

def int_arg(a, lo, hi):
    return bool(re.fullmatch(r"-?(0|[1-9][0-9]*)", a)) and lo <= int(a) <= hi

def validate(sub, args):
    if sub not in ALLOWED: return f"subcommand {sub}"
    for a in args:
        if any(t == a or t in a for t in FORBIDDEN
               if t.startswith("--")) and sub != "type-unicode":
            return f"token {a}"
    if sub == "daemon":
        if args == ["stop"]: return None
        if len(args) == 3 and args[:2] == ["start", "--overlay"] \
                and re.fullmatch(r"/.*/overlay-[0-9a-f]{16}\.rdp", args[2]):
            return None
        return "daemon args"
    if sub == "cert":
        ok = len(args) == 3 and args[0] == "trust" \
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*:[0-9]{1,5}", args[1]) \
            and re.fullmatch(r"[0-9a-f]{64}", args[2])
        return None if ok else "cert args"
    if sub == "connect":
        if args[:2] != ["--no-prompt", "--no-auto-start"]:
            return "connect must start --no-prompt --no-auto-start"
        rest = args[2:]
        if len(rest) != 2 * len(PROPS): return "connect property count"
        seen = {}
        for i in range(0, len(rest), 2):
            if rest[i] != "--prop": return "connect flag"
            m = re.fullmatch(r"([^:]+):([si]):(.*)", rest[i + 1])
            if not m: return "property shape"
            name, typ, val = m.groups()
            if name not in PROPS or name in seen: return f"property {name}"
            wt, pat = PROPS[name]
            if typ != wt or not re.fullmatch(pat, val):
                return f"property value {name}"
            seen[name] = val
        return None if set(seen) == set(PROPS) else "missing property"
    if sub in ("disconnect", "status"):
        return None if not args else f"{sub} args"
    if sub == "screenshot":
        ok = len(args) == 1 and re.fullmatch(r"/.*/shot-[0-9a-f]{16}\.png", args[0])
        return None if ok else "screenshot args"
    if sub == "mouse-move":
        ok = len(args) == 4 and args[0] == "--x" and args[2] == "--y" \
            and int_arg(args[1], 0, 7679) and int_arg(args[3], 0, 4319)
        return None if ok else "mouse-move args"
    if sub == "mouse-button":
        ok = len(args) == 4 and args[0] == "--button" and args[2] == "--pressed" \
            and args[1] in ("left", "right", "middle") \
            and args[3] in ("true", "false")
        return None if ok else "mouse-button args"
    if sub == "wheel":
        ok = len(args) in (2, 3) and args[0] == "--delta" \
            and args[1] in ("120", "-120") \
            and (len(args) == 2 or args[2] == "--horizontal")
        return None if ok else "wheel args"
    if sub == "type-unicode":
        ok = len(args) == 1 and args[0].startswith("--text=") \
            and 1 <= len(args[0]) - len("--text=") <= 96
        return None if ok else "type-unicode args"
    if sub == "key-scancode":
        ok = len(args) == 4 and args[0] == "--scancode" \
            and args[2] == "--pressed" and args[1] in ALLOWED_SCANCODES \
            and args[3] in ("true", "false")
        return None if ok else "key-scancode args"
    if sub == "wait-frame":
        ok = len(args) == 4 and args[0] == "--after-frame" \
            and args[2] == "--timeout-ms" \
            and int_arg(args[1], 0, 2**31 - 1) and int_arg(args[3], 0, 60000)
        return None if ok else "wait-frame args"
    return "unreachable"

def load_state():
    path = os.environ.get("FAKE_RDP_STATE")
    if path and os.path.exists(path):
        return path, json.load(open(path))
    return path, {}

def save_state(path, state):
    if path:
        json.dump(state, open(path, "w"))

def status_report(state, scenario):
    if scenario == "status-closed" or not state.get("daemon"):
        lines = ["state: NoSession"]
    elif state.get("failed"):
        lines = ["state: Failed",
                 f"destination: {state.get('destination', '')}",
                 f"detail: {state['failed']}"]
    elif state.get("connecting"):
        lines = ["state: Connecting",
                 f"destination: {state.get('destination', '')}"]
    elif state.get("connected"):
        lines = ["state: Connected",
                 f"destination: {state.get('destination', '')}",
                 f"frame: {state.get('frame', 1)}"]
    else:
        lines = ["state: NoSession"]
    lines.append("credentials loaded: "
                 + ("true" if state.get("credentials") else "false"))
    return "\n".join(lines)

def _stop_rpc_server(state):
    pid = state.pop("rpc_pid", None)
    sock = state.pop("rpc_socket", None)
    if pid:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                ours = b"fake_agent_socket" in f.read()
        except OSError:
            ours = False
        if ours:
            try: os.kill(pid, signal.SIGTERM)
            except OSError: pass
            for _ in range(100):
                try: os.kill(pid, 0)
                except OSError: break
                time.sleep(0.01)
            else:
                try: os.kill(pid, signal.SIGKILL)
                except OSError: pass
    if sock:
        try: os.unlink(sock)
        except OSError: pass

def main(argv):
    if len(argv) < 2:
        return fail("argv head")
    sub, args = argv[1], argv[2:]
    err = validate(sub, args)
    if err: return fail(err)
    log = os.environ.get("FAKE_RDP_LOG")
    if log:
        shown = list(argv)
        if sub == "type-unicode":
            shown[2] = "--text=<redacted>"
        with open(log, "a") as f:
            f.write(json.dumps({"argv": shown}) + "\n")
    state_path, state = load_state()
    # State-file scenario overrides env per invocation (U7): after
    # connect no CLI child runs, so tests flip drop/delay/etc by
    # writing state["scenario"], which the socket server also reads.
    scenario = state.get("scenario") or os.environ.get(
        "FAKE_RDP_SCENARIO", "normal")
    if scenario == "delay" and sub == "screenshot":
        time.sleep(2)
    if sub == "cert":
        state["trusted"] = args[1]
    elif sub == "daemon" and args[0] == "start":
        # Overlay must exist, be 0600, carry a ClearTextPassword line.
        # Content is checked for shape only and never logged/echoed.
        try:
            st = os.lstat(args[2])
            body = open(args[2], "rb").read()
        except OSError:
            print("Error: overlay unreadable", file=sys.stderr); return 1
        if (st.st_mode & 0o777) != 0o600 \
                or not re.search(rb"(?m)^ClearTextPassword:s:.+$", body):
            print("Error: overlay must be 0600 with ClearTextPassword",
                  file=sys.stderr); return 1
        _stop_rpc_server(state)
        state.update(daemon=True, credentials=True, connected=False,
                     failed=None)
        sock = os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"),
                            f"ironrdp-agent-{os.getuid()}.sock")
        if scenario != "rpc-down":
            # Spawn the fake daemon socket server (U7): input/frames
            # arrive there, not as CLI children.
            server = os.path.join(os.path.dirname(
                os.path.abspath(__file__)), "fake_agent_socket.py")
            proc = subprocess.Popen(
                [sys.executable, server, sock], env=dict(os.environ),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True)
            state["rpc_pid"] = proc.pid
            state["rpc_socket"] = sock
            for _ in range(200):
                if os.path.exists(sock):
                    break
                time.sleep(0.01)
        print(f"daemon started at {sock}")
    elif sub == "daemon":  # stop
        _stop_rpc_server(state)
        if not state.get("daemon"):
            save_state(state_path, state)
            print("Error: daemon is not running", file=sys.stderr); return 1
        state.update(daemon=False, credentials=False, connected=False,
                     failed=None)
        print("daemon stopped")
    elif sub == "connect":
        if not state.get("daemon"):
            print("Error: connect to daemon: No such file or directory",
                  file=sys.stderr); return 1
        if not state.get("credentials"):
            print("Error: missing required fields: password",
                  file=sys.stderr); return 1
        props = {}
        rest = args[2:]
        for i in range(0, len(rest), 2):
            name, _, val = rest[i + 1].partition(":")
            props[name] = val
        state["destination"] = props.get("full address", "s:").split(":", 1)[-1]
        if state.get("trusted") != state["destination"]:
            state.update(connected=False,
                         failed="certificate not trusted for destination")
            print("ok"); save_state(state_path, state); return 0
        state["width"] = int(props.get("desktopwidth", "i:64").split(":")[-1])
        state["height"] = int(props.get("desktopheight", "i:48").split(":")[-1])
        if scenario == "cert-mismatch":
            state.update(connected=False,
                         failed="certificate fingerprint mismatch")
        elif scenario == "connect-fail":
            state.update(connected=False,
                         failed="[TCP connect] Connection refused")
        elif scenario == "connect-slow":
            state.update(connected=False, failed=None, connecting=2,
                         frame=0, shots=0)
        else:
            state.update(connected=True, failed=None, frame=1, shots=0)
        print("ok")
    elif sub == "status":
        if not state.get("daemon"):
            print("Error: connect to daemon: No such file or directory",
                  file=sys.stderr); return 1
        print(status_report(state, scenario))
        if state.get("connecting"):
            state["connecting"] -= 1
            if not state["connecting"]:
                state.update(connected=True, frame=1)
    elif sub == "disconnect":
        if scenario == "disconnect-fail":
            print("Error: disconnect failed", file=sys.stderr); return 1
        if not state.get("connected"):
            print("Error: no active session", file=sys.stderr); return 1
        state["connected"] = False
    else:
        if not state.get("connected"):
            print("Error: no active session", file=sys.stderr); return 1
        if scenario == "drop" and sub == "screenshot":
            print("Error: session dropped", file=sys.stderr); return 1
        if sub in ("mouse-move", "mouse-button", "wheel",
                   "type-unicode", "key-scancode"):
            state["frame"] = state.get("frame", 1) + 1
        elif sub == "screenshot":
            state["shots"] = state.get("shots", 0) + 1
            rgb = b"\xff\xff\xff" if scenario == "change" \
                and state["shots"] > 1 else b"\x40\x80\xc0"
            data = _png(state.get("width", 64), state.get("height", 48), rgb)
            fd = os.open(args[0], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try: os.write(fd, data)
            finally: os.close(fd)
            print(f"wrote {args[0]} ({state.get('width', 64)}x"
                  f"{state.get('height', 48)}, {len(data)} bytes)")
        elif sub == "wait-frame":
            if scenario == "wait-timeout":
                print("Error: timed out waiting for frame",
                      file=sys.stderr)
                save_state(state_path, state)
                return 1
            # A new server frame arrives during the wait.
            state["frame"] = max(state.get("frame", 1), int(args[1]) + 1)
            print(status_report(state, scenario))
    save_state(state_path, state)
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
