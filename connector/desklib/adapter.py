"""desklib adapter: typed, positive-allowlist ironrdp-agent 0.2.0 CLI wrapper.

Real 0.2.0 CLI (verified against the pinned binary's --help-agent and by
probing it on the Pi, 2026-12-24; the pre-U0 invented shapes --target,
--property, screenshot --format png, type --stdin -- do not exist):

- No --target anywhere: one daemon per user/runtime dir, one session.
- `daemon start --overlay FILE` preloads a .rdp overlay (overlay wins over
  connect props). connect() generates a 0600 overlay .rdp in the runtime
  dir carrying only `ClearTextPassword:s:<password>` read from the 0600
  password file, starts the daemon with it, then unlinks the overlay.
  The password never appears in argv, logs, or error messages.
- `cert trust HOST:PORT SHA256` pins the server certificate in the
  known-certificates store (redirected into the runtime dir via
  IRONRDP_AGENT_KNOWN_CERTIFICATES). Strict validation stays on;
  --skip-certificate-check is never allowlisted.
- `connect --no-prompt --no-auto-start --prop KEY:TYPE:VALUE ...` with a
  fixed property template from validated TargetConfig. Clipboard/drive/
  printer/smartcard/etc redirection hard-coded off. Returns once the
  daemon accepts; connect() polls `status` until Connected with a frame,
  Failed, or timeout.
- `status` prints `state: X` / `destination:` / `detail:` / `frame: N` /
  `credentials loaded: bool`. status() normalizes to
  ready/connecting/closed/failed.
- `screenshot PATH` writes a PNG file and prints `wrote PATH (WxH, N
  bytes)`; screenshot() uses a generated 0600 path in the runtime dir,
  reads it back capped, and unlinks it.
- Input: mouse-move/mouse-button/wheel/key-scancode/type-unicode
  (<=96 chars per call, chunked). Typed text therefore transits argv of
  a short-lived child -- the only typing path the real CLI offers; it is
  never logged by this adapter and the fake redacts it from its log.
- `wait-frame --after-frame N --timeout-ms M` prints the status report.
- disconnect() ends the session and stops the daemon (verified teardown;
  credentials leave daemon memory). An already-running daemon retains
  its startup overlay, so connect() stops any prior daemon first.

Security model (DESIGN-opus.md I1-I5, DESIGN-RDP):
- Only subcommands in ALLOWED_SUBCOMMANDS, each with an exact argument
  shape validated in _build_argv. No flag smuggling: unexpected flags,
  extra args, or out-of-range values raise PolicyError before exec.
- Input level explicit: "none" = no input path (host view lease),
  "limited" = legacy host profile (click/drag/scroll, Enter/Esc/Tab/
  Space/arrows/PgUp/PgDn, typing only with allow_type=True),
  "full" = typing + ordinary ctrl/alt/shift chords (host control, VM).
  Win/meta/super chords never allowlisted (accident guard).
  Default when unset: vm->full, host->limited.
- Password file checked at connect: absolute, no colon/control in path,
  not symlink, regular, 0600, euid-owned.
- Binary must be absolute; optional sha256 pin verified at init.
- FAKE_RDP_* env passthrough only with allow_fake_env=True (tests).
- Subprocess argv list, no shell, scrubbed env. Runtime dir (explicit,
  or a private 0700 temp dir) is HOME + XDG_RUNTIME_DIR + XDG_STATE_HOME
  for children, so daemon socket/log/cert store/overlay/screenshots all
  land inside it.
"""
from __future__ import annotations
import hashlib, os, re, secrets, signal, stat, subprocess, tempfile
import threading, time
from dataclasses import dataclass
from pathlib import Path

ALLOWED_SUBCOMMANDS = frozenset({
    "connect", "disconnect", "status", "screenshot", "daemon", "cert",
    "mouse-move", "mouse-button", "wheel", "type-unicode",
    "key-scancode", "wait-frame"})
CONNECT_PROPERTIES = ("full address", "username", "domain", "desktopwidth",
    "desktopheight", "redirectclipboard", "drivestoredirect",
    "redirectprinters", "redirectcomports", "redirectsmartcards",
    "redirectposdevices", "audiomode", "audiocapturemode",
    "camerastoredirect", "redirectlocation", "enablecredsspsupport")
ALLOWED_KEYS = frozenset({"ctrl", "alt", "shift", "enter", "esc", "tab",
    "space", "backspace", "delete", "home", "end", "pageup", "pagedown",
    "up", "down", "left", "right"}
    | {chr(c) for c in range(ord("a"), ord("z") + 1)}
    | {str(d) for d in range(10)})
HOST_ALLOWED_KEYS = frozenset({"enter", "esc", "tab", "space", "up", "down",
    "left", "right", "pageup", "pagedown"})
# PS/2 set-1 scancodes; extended keys carry the 0xE0 prefix in the high
# byte, which key-scancode accepts as a u16 (probed: 0xE048 parses).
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
    "m": 0x32}
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\\-]{0,63}$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FINGERPRINT_RE = re.compile(r"^(sha256:)?[0-9a-fA-F]{64}$")
_TARGET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_GENERATED_RE = re.compile(r"^(overlay|shot)-[0-9a-f]{16}\.(rdp|png)$")
MAX_SCREENSHOT_BYTES = 33554432
MAX_TYPE_CHARS = 4096
TYPE_CHUNK_CHARS = 96  # type-unicode hard limit in 0.2.0
WHEEL_NOTCH = 120      # RDP wheel delta per notch; scroll dx/dy are notches
WAIT_FRAME_GRACE_S = 5.0  # child startup/IPC grace past a wait slice
_STATE_MAP = {"connected": "ready", "connecting": "connecting",
              "nosession": "closed", "disconnected": "closed",
              "failed": "failed"}

REASON_CODES = frozenset({
    "BINARY_PIN_MISMATCH", "BINARY_UNREADABLE", "PASSWORD_FILE",
    "DAEMON_START", "CERT_TRUST", "CONNECT_REJECTED", "CONNECT_TIMEOUT",
    "CLI_ERROR", "DESKLIB_MISSING", "PILLOW_MISSING", "UNKNOWN"})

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

INPUT_SUBCOMMANDS = frozenset({
    "mouse-move", "mouse-button", "wheel", "type-unicode", "key-scancode"})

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
    if level == "none":
        raise PolicyError("input_level=none: no input path (view lease)")
    if level == "limited":
        if len(parts) != 1 or parts[0] not in HOST_ALLOWED_KEYS:
            raise PolicyError("key chord not allowlisted at limited input")
    elif any(p not in ALLOWED_KEYS for p in parts):
        raise PolicyError("key chord not allowlisted")
    return parts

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

@dataclass(frozen=True)
class TargetConfig:
    """All connection parameters. The only source of target/identity data."""
    target_id: str; host: str; port: int; username: str
    cert_fingerprint: str; password_file: Path
    domain: str = ""; width: int = 1600; height: int = 1000
    profile: str = "host"; allow_type: bool = False; nla: bool = True
    input_level: str = None  # None -> vm:full, host:limited
    def __post_init__(self):
        if not _TARGET_ID_RE.match(self.target_id or ""):
            raise PolicyError(f"bad target_id: {self.target_id!r}")
        if not _HOST_RE.match(self.host or ""):
            raise PolicyError("bad host (config only, no property smuggling)")
        if not isinstance(self.port, int) or isinstance(self.port, bool) \
                or not 1 <= self.port <= 65535:
            raise PolicyError("bad port")
        if not _USER_RE.match(self.username or ""):
            raise PolicyError("bad username")
        if self.domain and not _DOMAIN_RE.match(self.domain):
            raise PolicyError("bad domain")
        if not _FINGERPRINT_RE.match(self.cert_fingerprint or ""):
            raise PolicyError("cert fingerprint must be pinned sha256 hex", reason="CERT_TRUST")
        if not (320 <= self.width <= 7680 and 240 <= self.height <= 4320):
            raise PolicyError("bad desktop size")
        p = Path(self.password_file)
        if not p.is_absolute():
            raise PolicyError("password_file must be absolute path", reason="PASSWORD_FILE")
        if ":" in str(p) or any(ord(c) < 32 for c in str(p)):
            raise PolicyError("password_file must not contain colon/control", reason="PASSWORD_FILE")
        if self.profile not in ("host", "vm"):
            raise PolicyError("bad profile")
        if not isinstance(self.allow_type, bool):
            raise PolicyError("allow_type must be bool")
        if not isinstance(self.nla, bool):
            raise PolicyError("nla must be bool")
        if not self.nla and self.profile != "vm":
            raise PolicyError("no-NLA (xrdp) only on vm profile")
        level = self.input_level or ("full" if self.profile == "vm" else "limited")
        if level not in ("none", "limited", "full"):
            raise PolicyError("bad input_level")
        object.__setattr__(self, "input_level", level)
        object.__setattr__(self, "password_file", p)
    @property
    def endpoint(self):
        return f"{self.host}:{self.port}"
    @property
    def fingerprint(self):
        fp = self.cert_fingerprint.lower()
        return fp[7:] if fp.startswith("sha256:") else fp
    def connect_properties(self):
        """Fixed template. No caller input reaches this dict. The password
        is not here: it rides the daemon overlay (ClearTextPassword)."""
        return (("full address", f"s:{self.endpoint}"),
                ("username", f"s:{self.username}"),
                ("domain", f"s:{self.domain}"),
                ("desktopwidth", f"i:{self.width}"),
                ("desktopheight", f"i:{self.height}"),
                ("redirectclipboard", "i:0"),
                ("drivestoredirect", "s:"),
                ("redirectprinters", "i:0"),
                ("redirectcomports", "i:0"),
                ("redirectsmartcards", "i:0"),
                ("redirectposdevices", "i:0"),
                ("audiomode", "i:2"),
                ("audiocapturemode", "i:0"),
                ("camerastoredirect", "s:"),
                ("redirectlocation", "i:0"),
                ("enablecredsspsupport", f"i:{1 if self.nla else 0}"))

def _check_coord(name, value, limit):
    if not isinstance(value, int) or isinstance(value, bool):
        raise PolicyError(f"{name} must be int")
    if not 0 <= value < limit:
        raise PolicyError(f"{name} out of range")
    return value

def _cli_failure_reason(argv):
    """Reason code for a nonzero CLI exit, by subcommand (U2)."""
    sub = argv[1] if len(argv) > 1 else ""
    if sub == "daemon" and len(argv) > 2 and argv[2] == "start":
        return "DAEMON_START"
    if sub == "cert":
        return "CERT_TRUST"
    if sub == "connect":
        return "CONNECT_REJECTED"
    return "CLI_ERROR"

class RdpAdapter:
    def __init__(self, binary, config, timeout_s=30.0, runner=None,
                 binary_sha256=None, allow_fake_env=False, runtime_dir=None):
        binary = Path(binary)
        if not binary.is_absolute():
            raise PolicyError("binary must be absolute path", reason="BINARY_UNREADABLE")
        if binary_sha256 is not None:
            if not _SHA256_RE.match(binary_sha256):
                raise PolicyError("binary_sha256 must be sha256 hex", reason="BINARY_PIN_MISMATCH")
            # lstat before reading (review): a FIFO/symlink/huge file
            # at the binary path must refuse, not hang or be followed.
            try:
                st = os.lstat(binary)
            except OSError as e:
                raise AdapterError(f"cannot read binary for pin check: {e}", reason="BINARY_UNREADABLE")
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) \
                    or not 0 < st.st_size <= (256 << 20):
                raise AdapterError("binary is not a bounded regular file", reason="BINARY_UNREADABLE")
            h = hashlib.sha256()
            try:
                fd = os.open(binary, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    remaining = (256 << 20) + 1
                    while remaining > 0:
                        chunk = os.read(fd, min(1 << 20, remaining))
                        if not chunk: break
                        h.update(chunk); remaining -= len(chunk)
                    if remaining == 0:
                        raise AdapterError("binary too large", reason="BINARY_UNREADABLE")
                finally:
                    os.close(fd)
            except AdapterError:
                raise
            except OSError as e:
                raise AdapterError(f"cannot read binary for pin check: {e}", reason="BINARY_UNREADABLE")
            if h.hexdigest() != binary_sha256.lower():
                raise PolicyError("binary sha256 pin mismatch", reason="BINARY_PIN_MISMATCH")
        self._binary = str(binary); self._cfg = config; self._timeout = timeout_s
        self._allow_fake_env = bool(allow_fake_env)
        self._runner = runner or self._default_runner
        # Daemon state/socket containment (DESIGN-RDP s3): explicit tmpfs
        # runtime dir becomes HOME + XDG_RUNTIME_DIR for the child. With
        # none, a private 0700 temp dir is created lazily at connect so
        # the daemon socket/cert store/overlay never land in a shared
        # /tmp or the real home.
        if runtime_dir is not None and not Path(runtime_dir).is_absolute():
            raise PolicyError("runtime_dir must be absolute")
        self._runtime_dir = str(runtime_dir) if runtime_dir else None
        self._owned_runtime_dir = None
        self._proc = None; self._proc_lock = threading.Lock()
        # U1: False when an input op starts, True once its first input
        # child is spawned. Lets the gateway tell "refused before any
        # input" (OP_REFUSED, lease kept) from "may have been delivered"
        # (OUTCOME_UNKNOWN, lease revoked).
        self.sent = False
        self._cancelled = threading.Event()
        self._tls = threading.local()

    # -- runtime dir -----------------------------------------------------
    def _ensure_runtime_dir(self, create=False):
        if self._runtime_dir:
            if create:
                os.makedirs(self._runtime_dir, mode=0o700, exist_ok=True)
                st = os.lstat(self._runtime_dir)
                if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode) \
                        or st.st_uid != os.geteuid() \
                        or stat.S_IMODE(st.st_mode) & 0o777 != 0o700:
                    raise PolicyError(
                        "runtime_dir must be a private (0700) euid-owned dir")
            return self._runtime_dir
        if self._owned_runtime_dir is None:
            self._owned_runtime_dir = tempfile.mkdtemp(prefix="desklib-rdp-")
            os.chmod(self._owned_runtime_dir, 0o700)
        return self._owned_runtime_dir

    def _generated_path(self, kind, suffix):
        name = f"{kind}-{secrets.token_hex(8)}.{suffix}"
        return str(Path(self._ensure_runtime_dir(create=True)) / name)

    def _check_generated_path(self, path, kind, suffix):
        p = Path(path)
        if p.parent != Path(self._ensure_runtime_dir()) \
                or not _GENERATED_RE.match(p.name) \
                or not p.name.startswith(kind + "-") \
                or p.suffix != "." + suffix:
            raise PolicyError(f"{kind} path must be adapter-generated in runtime dir")

    # -- argv construction (positive allowlist, exact shapes) -------------
    def _build_argv(self, subcommand, *args):
        if subcommand not in ALLOWED_SUBCOMMANDS:
            raise PolicyError(f"subcommand not allowlisted: {subcommand}")
        for a in args:
            if not isinstance(a, str) or "\x00" in a:
                raise PolicyError("control character in argument")
            # Typed text may carry \n/\t; every other argument may not
            # carry control characters at all.
            if subcommand != "type-unicode" and any(ord(c) < 32 for c in a):
                raise PolicyError("control character in argument")
        self._validate_shape(subcommand, args)
        return [self._binary, subcommand, *args]

    def _int_arg(self, a, name, lo, hi):
        if not re.fullmatch(r"-?(0|[1-9][0-9]*)", a):
            raise PolicyError(f"{name} must be canonical int")
        if not lo <= int(a) <= hi:
            raise PolicyError(f"{name} out of range")

    def _validate_shape(self, sub, args):
        self._check_input_allowed(sub)
        w, h = self._cfg.width, self._cfg.height
        if sub == "daemon":
            if args == ("stop",):
                pass
            elif len(args) == 3 and args[0] == "start" and args[1] == "--overlay":
                self._check_generated_path(args[2], "overlay", "rdp")
            else:
                raise PolicyError("daemon shape is start --overlay <generated> | stop")
        elif sub == "cert":
            if args != ("trust", self._cfg.endpoint, self._cfg.fingerprint):
                raise PolicyError("cert shape is trust <config endpoint> <config fingerprint> only")
        elif sub == "connect":
            if list(args) != self._connect_args():
                raise PolicyError("connect must match fixed --no-prompt --prop template")
        elif sub in ("disconnect", "status"):
            if args: raise PolicyError(f"{sub} takes no arguments")
        elif sub == "screenshot":
            if len(args) != 1: raise PolicyError("screenshot takes one generated path")
            self._check_generated_path(args[0], "shot", "png")
        elif sub == "mouse-move":
            if len(args) != 4 or args[0] != "--x" or args[2] != "--y":
                raise PolicyError("mouse-move shape is --x X --y Y")
            self._int_arg(args[1], "x", 0, w - 1); self._int_arg(args[3], "y", 0, h - 1)
        elif sub == "mouse-button":
            if len(args) != 4 or args[0] != "--button" or args[2] != "--pressed":
                raise PolicyError("mouse-button shape is --button B --pressed true|false")
            if args[1] not in ("left", "right", "middle"):
                raise PolicyError("bad button")
            if args[3] not in ("true", "false"):
                raise PolicyError("bad pressed")
        elif sub == "wheel":
            if len(args) not in (2, 3) or args[0] != "--delta" \
                    or (len(args) == 3 and args[2] != "--horizontal"):
                raise PolicyError("wheel shape is --delta N [--horizontal]")
            if args[1] not in (str(WHEEL_NOTCH), str(-WHEEL_NOTCH)):
                raise PolicyError("wheel delta must be one notch (+/-120)")
        elif sub == "type-unicode":
            # Single --text=<chunk> argument: a separate value starting
            # with "-" would be parsed as a flag by the real CLI
            # (no allow_hyphen_values), and "--help" would exit 0
            # having typed nothing.
            if len(args) != 1 or not args[0].startswith("--text="):
                raise PolicyError("type-unicode shape is --text=TEXT")
            self._check_type_allowed()
            text = args[0][len("--text="):]
            if not 1 <= len(text) <= TYPE_CHUNK_CHARS:
                raise PolicyError("type chunk must be 1..96 chars")
            check_type_text(text)
        elif sub == "key-scancode":
            if len(args) != 4 or args[0] != "--scancode" or args[2] != "--pressed":
                raise PolicyError("key-scancode shape is --scancode 0xN --pressed true|false")
            if args[1] not in {f"0x{code:X}" for code in KEY_SCANCODES.values()}:
                raise PolicyError("scancode not allowlisted")
            if args[3] not in ("true", "false"):
                raise PolicyError("bad pressed")
            if self._cfg.input_level == "limited":
                allowed = {f"0x{KEY_SCANCODES[k]:X}" for k in HOST_ALLOWED_KEYS}
                if args[1] not in allowed:
                    raise PolicyError("scancode not allowlisted at limited input")
        elif sub == "wait-frame":
            if len(args) != 4 or args[0] != "--after-frame" or args[2] != "--timeout-ms":
                raise PolicyError("wait-frame shape is --after-frame N --timeout-ms M")
            self._int_arg(args[1], "after_frame", 0, 2**31 - 1)
            self._int_arg(args[3], "timeout_ms", 0, 60000)

    def _check_input_allowed(self, sub):
        if self._cfg.input_level == "none" and sub in (
                "mouse-move", "mouse-button", "wheel", "type-unicode",
                "key-scancode"):
            raise PolicyError("input_level=none: no input path (view lease)")

    def _check_type_allowed(self):
        self._check_input_allowed("type-unicode")
        if self._cfg.input_level == "full":
            return
        if self._cfg.profile == "host" and not self._cfg.allow_type:
            raise PolicyError("typing on host profile requires allow_type")

    def _validate_chord(self, chord):
        return validate_chord(chord, self._cfg.input_level)

    def _connect_args(self):
        args = ["--no-prompt", "--no-auto-start"]
        for key, value in self._cfg.connect_properties():
            args += ["--prop", f"{key}:{value}"]
        return args

    def _connect_argv(self):
        return self._build_argv("connect", *self._connect_args())

    # -- subprocess ---------------------------------------------------------
    def _child_env(self):
        runtime = self._ensure_runtime_dir()
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "LANG": "C.UTF-8",
               "HOME": runtime,
               "XDG_RUNTIME_DIR": runtime,
               "XDG_STATE_HOME": runtime,
               "IRONRDP_AGENT_KNOWN_CERTIFICATES":
                   str(Path(runtime) / "known_certificates")}
        if self._allow_fake_env:
            for k in ("FAKE_RDP_STATE", "FAKE_RDP_SCENARIO", "FAKE_RDP_LOG"):
                if k in os.environ: env[k] = os.environ[k]
        return env

    def _default_runner(self, argv, stdin_bytes, timeout_s):
        """Popen in its own process group so STOP/expiry can terminate an
        in-flight op (cancel_current). Raises TimeoutExpired like
        subprocess.run did."""
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=self._child_env(), shell=False, start_new_session=True,
            umask=0o077)
        with self._proc_lock: self._proc = proc
        if self._cancelled.is_set() and not getattr(self._tls, "teardown", False):
            self._kill_group(proc)  # STOP landed between check and spawn
        try:
            out, err = proc.communicate(input=stdin_bytes, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            self._kill_group(proc)
            try: proc.communicate(timeout=5)
            except Exception: pass
            raise
        finally:
            with self._proc_lock:
                if self._proc is proc: self._proc = None
        return subprocess.CompletedProcess(argv, proc.returncode, out, err)

    @staticmethod
    def _kill_group(proc):
        try: os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError): pass
        try: proc.wait(timeout=2)
        except Exception:
            try: os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError): pass

    def cancel_current(self):
        """STOP path: latch cancellation (no further non-teardown spawn,
        including between connect poll steps or type chunks) and
        terminate the in-flight subprocess group, if any. Must not queue
        behind the host op lock. Returns True if a child was killed.
        The adapter is single-session; a cancelled adapter stays
        cancelled (host builds a fresh adapter per session open)."""
        self._cancelled.set()
        with self._proc_lock: proc = self._proc
        if proc is None or proc.poll() is not None: return False
        self._kill_group(proc)
        return True

    @property
    def current_pid(self):
        with self._proc_lock:
            return self._proc.pid if self._proc is not None else None

    def _run(self, argv, stdin_bytes=b"", timeout_s=None, teardown=False,
             kill_on_cancel=True):
        if self._cancelled.is_set() and not teardown:
            raise AdapterError("cancelled")
        if argv[1] in INPUT_SUBCOMMANDS:
            # Set before spawning: a spawn/timeout failure after this
            # point may still have delivered input, so it counts as sent
            # (the safe direction for the U1 refused/unknown line).
            self.sent = True
        timeout = self._timeout if timeout_s is None else timeout_s
        self._tls.teardown = teardown or not kill_on_cancel
        try:
            proc = self._runner(argv, stdin_bytes, timeout)
        except OSError as e:
            # Spawn failure (binary deleted / not executable / ENOENT
            # interpreter): BINARY_UNREADABLE, so a connect failing
            # this way does not count toward the three-failure lease
            # revoke (review). from None: argv may carry typed text.
            raise AdapterError(
                f"cannot spawn binary for {argv[1]}: {e.strerror or e}",
                reason="BINARY_UNREADABLE") from None
        except subprocess.TimeoutExpired:
            # from None: the chained exception carries argv, which for
            # type-unicode is the typed text.
            raise AdapterTimeout(f"{argv[1]} timed out", reason="CONNECT_TIMEOUT" if argv[1] == "connect" else "CLI_ERROR") from None
        finally:
            self._tls.teardown = False
        if proc.returncode != 0:
            detail = ""
            # Never echo typed text or daemon-start stderr (the overlay
            # loader's parse errors are unverified and may quote it).
            if argv[1] not in ("type-unicode", "daemon"):
                detail = (proc.stderr or b"").decode("utf-8", "replace").strip()
                detail = ": " + detail[:200] if detail else ""
            raise AdapterError(
                f"{argv[1]} failed rc={proc.returncode}{detail}",
                reason=_cli_failure_reason(argv))
        return proc.stdout

    def _run_quiet(self, argv, teardown=False):
        """Best-effort step: True on rc=0, False otherwise."""
        try:
            self._run(argv, teardown=teardown)
            return True
        except Exception:
            return False

    def _daemon_stop_confirmed(self):
        """True only if the daemon stopped or was already not running;
        a failed stop must never be reported as teardown (the daemon
        would keep holding overlay credentials)."""
        argv = self._build_argv("daemon", "stop")
        self._tls.teardown = True
        try:
            proc = self._runner(argv, b"", self._timeout)
        except subprocess.TimeoutExpired:
            return False
        except Exception:
            return False
        finally:
            self._tls.teardown = False
        if proc.returncode == 0:
            return True
        err = (proc.stderr or b"").decode("utf-8", "replace").lower()
        return "not running" in err or "no such file" in err

    # -- password overlay -----------------------------------------------------
    def _read_password(self):
        """Validate and read the raw password file. Value is returned to
        the overlay writer only; never logged or put in argv/errors."""
        p = self._cfg.password_file
        try: st = os.lstat(p)
        except OSError as e: raise AdapterError(f"password_file unreadable: {e}", reason="PASSWORD_FILE")
        if stat.S_ISLNK(st.st_mode):
            raise PolicyError("password_file must not be a symlink", reason="PASSWORD_FILE")
        if not stat.S_ISREG(st.st_mode):
            raise PolicyError("password_file must be a regular file", reason="PASSWORD_FILE")
        if stat.S_IMODE(st.st_mode) != 0o600:
            raise PolicyError("password_file must be mode 0600", reason="PASSWORD_FILE")
        if st.st_uid != os.geteuid():
            raise PolicyError("password_file must be owned by euid", reason="PASSWORD_FILE")
        try:
            raw = p.read_bytes()
        except OSError as e:
            raise AdapterError(f"password_file unreadable: {e}", reason="PASSWORD_FILE")
        if len(raw) > 4096:
            raise PolicyError("password_file too large", reason="PASSWORD_FILE")
        try:
            password = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise PolicyError("password_file must be utf-8 text", reason="PASSWORD_FILE") from None
        if password.endswith("\r\n"): password = password[:-2]
        elif password.endswith("\n"): password = password[:-1]
        if not password or any(c in password for c in "\x00\r\n"):
            raise PolicyError("password must be non-empty single line", reason="PASSWORD_FILE")
        return password

    def _write_overlay(self, password):
        """Generated 0600 .rdp overlay with ClearTextPassword only."""
        path = self._generated_path("overlay", "rdp")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                data = f"ClearTextPassword:s:{password}\n".encode("utf-8")
                while data:
                    data = data[os.write(fd, data):]
            finally:
                os.close(fd)
        except OSError:
            try: os.unlink(path)
            except OSError: pass
            raise AdapterError("overlay write failed", reason="DAEMON_START") from None
        return path

    # -- status ---------------------------------------------------------------
    def _status_report(self):
        out = self._run(self._build_argv("status"))
        report = {}
        for line in out.decode("utf-8", "replace").splitlines():
            key, sep, value = line.partition(":")
            if sep:
                report[key.strip().lower()] = value.strip()
        return report

    def status(self):
        state = self._status_report().get("state", "")
        return _STATE_MAP.get(state.replace(" ", "").lower(), "unknown")

    # -- session ----------------------------------------------------------------
    def connect(self):
        if self._cancelled.is_set():
            raise AdapterError("cancelled")
        # Sweep crash leftovers (a stale overlay carries the password).
        runtime = Path(self._ensure_runtime_dir(create=True))
        for stale in list(runtime.glob("overlay-*.rdp")) \
                + list(runtime.glob("shot-*.png")):
            if _GENERATED_RE.match(stale.name):
                try: stale.unlink()
                except OSError: pass
        password = self._read_password()
        overlay = None
        try:
            overlay = self._write_overlay(password)
            password = None
            # A running daemon retains its startup overlay/settings; stop
            # it so this connect's overlay and cert pin are the live ones.
            self._run_quiet(self._build_argv("daemon", "stop"))
            self._run(self._build_argv("cert", "trust",
                                       self._cfg.endpoint,
                                       self._cfg.fingerprint))
            try:
                # kill_on_cancel=False: let daemon start finish so the
                # daemon is listening and the cleanup stop below (or
                # the cancelled check at the next step) can reach it;
                # killing the launcher could orphan a detached daemon
                # that starts listening after our stop attempt.
                self._run(self._build_argv("daemon", "start",
                                           "--overlay", overlay),
                          kill_on_cancel=False)
            except Exception:
                # The daemon detaches (setsid): a timed-out launcher
                # does not kill it. Stop it; retry while a stop
                # attempt itself fails. (A daemon that only starts
                # listening after a "not running" stop is the narrow
                # residual window; kill_on_cancel=False above keeps
                # STOP from creating it.)
                for _ in range(10):
                    if self._daemon_stop_confirmed():
                        break
                    time.sleep(0.5)
                raise
        finally:
            password = None
            if overlay:
                try: os.unlink(overlay)
                except OSError: pass
        try:
            report = self._status_report()
            if report.get("credentials loaded", "").lower() != "true":
                raise AdapterError("daemon did not load overlay credentials", reason="DAEMON_START")
            self._run(self._connect_argv())
            self._poll_connected()
        except Exception:
            # Never leave a daemon holding overlay credentials after a
            # failed/timed-out connect; caller disconnect is then a no-op
            # teardown confirmation, not the only cleanup path.
            self._run_quiet(self._build_argv("daemon", "stop"),
                            teardown=True)
            raise

    def _poll_connected(self):
        deadline = time.monotonic() + self._timeout
        while True:
            report = self._status_report()
            state = report.get("state", "").replace(" ", "").lower()
            if state == "connected":
                frame = report.get("frame", "")
                m = re.match(r"(\d+)", frame)
                if m and int(m.group(1)) >= 1:
                    return
                # Connected but no frame yet: keep polling to deadline.
            elif state in ("failed", "nosession", "disconnected"):
                detail = report.get("detail", "")[:200]
                raise AdapterError(
                    f"connect {state}" + (f": {detail}" if detail else ""),
                    reason="CONNECT_REJECTED")
            if time.monotonic() >= deadline:
                raise AdapterTimeout(
                    f"connect not ready within {self._timeout}s "
                    f"(state={state or 'unknown'})",
                    reason="CONNECT_TIMEOUT")
            time.sleep(0.25)

    def disconnect(self):
        """End session and stop daemon. Teardown is verified only when
        the daemon is confirmed stopped/gone (it holds the overlay
        credentials); a failed stop raises and keeps the runtime dir.
        Idempotent when everything is already gone."""
        self._cancelled.set()
        self._run_quiet(self._build_argv("disconnect"), teardown=True)
        if not self._daemon_stop_confirmed():
            raise AdapterError("daemon stop not confirmed", reason="CLI_ERROR")
        if self._owned_runtime_dir:
            import shutil
            shutil.rmtree(self._owned_runtime_dir, ignore_errors=True)
            self._owned_runtime_dir = None

    def screenshot(self):
        path = self._generated_path("shot", "png")
        try:
            # Pre-create 0600 so the PNG is never group/other-readable
            # regardless of the CLI's write mode/umask.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            self._run(self._build_argv("screenshot", path))
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                raise AdapterError("screenshot output is not a regular file", reason="CLI_ERROR")
            if st.st_size > MAX_SCREENSHOT_BYTES:
                raise AdapterError("screenshot too large", reason="CLI_ERROR")
            with open(path, "rb") as f:
                data = f.read(MAX_SCREENSHOT_BYTES + 1)
        except OSError as e:
            raise AdapterError(f"screenshot output unreadable: {e}", reason="CLI_ERROR")
        finally:
            try: os.unlink(path)
            except OSError: pass
        if len(data) > MAX_SCREENSHOT_BYTES:
            raise AdapterError("screenshot too large", reason="CLI_ERROR")
        if not data.startswith(b"\x89PNG"):
            raise AdapterError("screenshot is not PNG", reason="CLI_ERROR")
        return data

    # -- input ------------------------------------------------------------------
    def move(self, x, y):
        self.sent = False
        self._move(x, y)

    def _move(self, x, y):
        # No sent reset: click/drag/scroll call this mid-op, after input
        # may already have been delivered (drag's second move).
        _check_coord("x", x, self._cfg.width); _check_coord("y", y, self._cfg.height)
        self._run(self._build_argv("mouse-move", "--x", str(x), "--y", str(y)))

    def _button(self, button, pressed):
        # Releases bypass the cancellation latch: STOP mid-click must
        # not leave the button held.
        self._run(self._build_argv("mouse-button", "--button", button,
                                   "--pressed", "true" if pressed else "false"),
                  teardown=not pressed)

    def click(self, x, y, button="left", count=1):
        self.sent = False
        _check_coord("x", x, self._cfg.width); _check_coord("y", y, self._cfg.height)
        if button not in ("left", "right", "middle"): raise PolicyError("bad button")
        if count not in (1, 2): raise PolicyError("bad click count")
        self._move(x, y)
        for _ in range(count):
            try:
                self._button(button, True)
            finally:
                # Release even if the press timed out: it may have
                # been delivered.
                self._button(button, False)

    def drag(self, x1, y1, x2, y2):
        self.sent = False
        for n, v, lim in (("x1", x1, self._cfg.width), ("y1", y1, self._cfg.height),
                          ("x2", x2, self._cfg.width), ("y2", y2, self._cfg.height)):
            _check_coord(n, v, lim)
        self._move(x1, y1)
        try:
            self._button("left", True)
            self._move(x2, y2)
        finally:
            self._button("left", False)

    def scroll(self, x, y, dx, dy):
        self.sent = False
        _check_coord("x", x, self._cfg.width); _check_coord("y", y, self._cfg.height)
        for n, v in (("dx", dx), ("dy", dy)):
            if not isinstance(v, int) or isinstance(v, bool) or not -100 <= v <= 100:
                raise PolicyError(f"{n} out of range")
        self._move(x, y)
        # One wheel call per notch: the daemon/input layer clamps or
        # truncates larger deltas. dy>0 scrolls down (negative delta),
        # dx>0 scrolls right (positive horizontal delta).
        for _ in range(abs(dy)):
            delta = -WHEEL_NOTCH if dy > 0 else WHEEL_NOTCH
            self._run(self._build_argv("wheel", "--delta", str(delta)))
        for _ in range(abs(dx)):
            delta = WHEEL_NOTCH if dx > 0 else -WHEEL_NOTCH
            self._run(self._build_argv("wheel", "--delta", str(delta),
                                       "--horizontal"))

    def type_text(self, text):
        """Chunked type-unicode (<=96 chars/call). Text transits child
        argv -- the real CLI has no stdin typing path; never logged here.
        The whole text is checked before the first chunk (U1), so a
        control character at position 100 cannot leave 96 chars typed."""
        self.sent = False
        self._check_type_allowed()
        check_type_text(text)
        for i in range(0, len(text), TYPE_CHUNK_CHARS):
            chunk = text[i:i + TYPE_CHUNK_CHARS]
            self._run(self._build_argv("type-unicode", f"--text={chunk}"))

    def key(self, chord):
        self.sent = False
        parts = self._validate_chord(chord)
        pressed = []
        error = None
        try:
            for part in parts:
                pressed.append(part)  # release even if press times out
                self._run(self._build_argv(
                    "key-scancode", "--scancode",
                    f"0x{KEY_SCANCODES[part]:X}", "--pressed", "true"))
        except Exception as e:
            error = e
        for part in reversed(pressed):
            try:
                self._run(self._build_argv(
                    "key-scancode", "--scancode",
                    f"0x{KEY_SCANCODES[part]:X}", "--pressed", "false"),
                    teardown=True)
            except Exception as e:
                # A stuck key is outcome-unknown; surface it if the
                # press itself did not already fail.
                if error is None: error = e
        if error is not None: raise error

    def frame_number(self):
        """Daemon frame number of the held frame, or None if it cannot
        be read (no session, status failure, unparsable report). None
        means "always capture" to the frame store; the capture then
        surfaces the real session failure."""
        try:
            report = self._status_report()
        except Exception:
            return None
        if report.get("state", "").replace(" ", "").lower() != "connected":
            return None
        m = re.match(r"(\d+)", report.get("frame", ""))
        return int(m.group(1)) if m else None

    def wait_frame_after(self, after, timeout_ms):
        """Wait for a frame newer than `after`; return its number, or
        None on timeout. A session that ended while waiting raises
        AdapterError -- the daemon's timeout and session-ended replies
        differ only in message text, so that text is the discriminator
        (U4)."""
        if not isinstance(after, int) or isinstance(after, bool) \
                or not 0 <= after <= 2**31 - 1:
            raise PolicyError("bad after_frame")
        if not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool) \
                or not 0 <= timeout_ms <= 60000:
            raise PolicyError("bad wait timeout")
        # Proc timeout is the wait slice plus a grace for child
        # startup/IPC, never the (much larger) connect timeout, and
        # exceeding it RAISES (U4 review): the daemon answers a wait
        # itself at timeout_ms, so a child still running slice+grace
        # later is a hung daemon, not a wait timeout. Returning None
        # here masked the hang as "no new frame" and the host looped
        # slices against a dead daemon until the batch deadline.
        proc_timeout = timeout_ms / 1000.0 + WAIT_FRAME_GRACE_S
        try:
            out = self._run(self._build_argv(
                "wait-frame", "--after-frame", str(after),
                "--timeout-ms", str(timeout_ms)), timeout_s=proc_timeout)
        except AdapterTimeout:
            raise  # hung daemon (slice+grace exceeded): not a timeout reply
        except AdapterError as e:
            text = str(e).lower()
            if "timed out" in text or "timeout" in text:
                return None
            raise  # session ended / no session / CLI failure
        report = {}
        for line in out.decode("utf-8", "replace").splitlines():
            key, sep, value = line.partition(":")
            if sep:
                report[key.strip().lower()] = value.strip()
        if report.get("state", "").replace(" ", "").lower() not in (
                "connected", ""):
            raise AdapterError(
                f"session ended while waiting for frame "
                f"(state={report.get('state')!r})", reason="CLI_ERROR")
        m = re.match(r"(\d+)", report.get("frame", ""))
        if not m:
            raise AdapterError("bad wait-frame output", reason="CLI_ERROR")
        number = int(m.group(1))
        return number if number > after else None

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
