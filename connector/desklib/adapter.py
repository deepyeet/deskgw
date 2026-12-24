"""desklib adapter: ironrdp-agent 0.2.0 CLI for lifecycle, daemon socket for ops.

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
- Screenshot, input, status and wait-frame go over the daemon Unix
  socket (U7, desklib.agent_rpc: eight typed requests, peer uid
  checked before sending, no generic send). Typed text therefore
  never transits child argv, logs or exceptions. The CLI keeps only
  daemon/cert/connect/disconnect plus status for the connect poll;
  after the CLI poll reports Connected, an RPC status must decode
  and match it (destination, credentials, frame, size) or connect
  fails RPC_INCOMPATIBLE -- there is no fallback to CLI typing.
  A typed daemon error reply means the message was not queued
  (InputNotSent / TypePartial, lease kept by the host); a timeout or
  broken connection after sending is outcome-unknown.
- disconnect() ends the session and stops the daemon (verified teardown;
  credentials leave daemon memory). An already-running daemon retains
  its startup overlay, so connect() stops any prior daemon first.

Security model (DESIGN-opus.md I1-I5, DESIGN-RDP):
- Only subcommands in ALLOWED_SUBCOMMANDS, each with an exact argument
  shape validated in _build_argv. No flag smuggling: unexpected flags,
  extra args, or out-of-range values raise PolicyError before exec.
  Socket input is validated the same way before sending (coords,
  button, chord allowlist, type text) and agent_rpc exposes no other
  daemon operation.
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
import socket, threading, time
from dataclasses import dataclass
from pathlib import Path
from .agent_rpc import AgentRpc, RpcError, RpcTimeout, RpcTransportError
from .ops import (ALLOWED_KEYS, HOST_ALLOWED_KEYS, KEY_SCANCODES,
    MAX_SCREENSHOT_BYTES, MAX_TYPE_CHARS, MOD_KEYS, REASON_CODES,
    TYPE_CHUNK_CHARS, WAIT_FRAME_GRACE_S, WHEEL_NOTCH, _STATE_MAP,
    AdapterError, AdapterTimeout, InputNotSent, InputOps, PolicyError,
    TypePartial, _check_coord, check_type_text, validate_chord,
    validate_mods)

# U7: lifecycle only. Screenshot/input/status/wait are socket RPC;
# the input CLI subcommands are deliberately not allowlisted, so
# typed text can never fall back into child argv.
ALLOWED_SUBCOMMANDS = frozenset({
    "connect", "disconnect", "status", "daemon", "cert"})
CONNECT_PROPERTIES = ("full address", "username", "domain", "desktopwidth",
    "desktopheight", "redirectclipboard", "drivestoredirect",
    "redirectprinters", "redirectcomports", "redirectsmartcards",
    "redirectposdevices", "audiomode", "audiocapturemode",
    "camerastoredirect", "redirectlocation", "enablecredsspsupport")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\\-]{0,63}$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FINGERPRINT_RE = re.compile(r"^(sha256:)?[0-9a-fA-F]{64}$")
_TARGET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_GENERATED_RE = re.compile(r"^(overlay|shot)-[0-9a-f]{16}\.(rdp|png)$")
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

class RdpAdapter(InputOps):
    def __init__(self, binary, config, timeout_s=30.0, runner=None,
                 binary_sha256=None, allow_fake_env=False, runtime_dir=None,
                 rpc_factory=None):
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
        self._binary = str(binary)
        InputOps.__init__(self, config, timeout_s)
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
        # U7 socket RPC. rpc_factory(path, timeout_s, on_socket) is the
        # test seam; the client is built lazily once the runtime dir
        # (and therefore the socket path) is settled.
        self._rpc_factory = rpc_factory
        self._rpc_client = None
        self._rpc_sock = None
        self._rpc_lock = threading.Lock()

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
            if not isinstance(a, str) or "\x00" in a \
                    or any(ord(c) < 32 for c in a):
                raise PolicyError("control character in argument")
        self._validate_shape(subcommand, args)
        return [self._binary, subcommand, *args]

    def _int_arg(self, a, name, lo, hi):
        if not re.fullmatch(r"-?(0|[1-9][0-9]*)", a):
            raise PolicyError(f"{name} must be canonical int")
        if not lo <= int(a) <= hi:
            raise PolicyError(f"{name} out of range")

    def _validate_shape(self, sub, args):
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
        else:  # unreachable: _build_argv checks the allowlist first
            raise PolicyError(f"subcommand not allowlisted: {sub}")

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
        terminate the in-flight subprocess group, if any, and shut down
        the open RPC socket (U7) so a blocked wait/input returns at
        once. Releases still bypass the latch (teardown=True paths).
        Must not queue behind the host op lock. Returns True if an
        in-flight child/socket was interrupted. The adapter is
        single-session; a cancelled adapter stays cancelled (host
        builds a fresh adapter per session open)."""
        self._cancelled.set()
        interrupted = self._shutdown_rpc_socket()
        with self._proc_lock: proc = self._proc
        if proc is None or proc.poll() is not None: return interrupted
        self._kill_group(proc)
        return True

    # -- daemon socket RPC (U7) ------------------------------------------
    def _rpc(self):
        if self._rpc_client is None:
            runtime = self._ensure_runtime_dir()
            path = str(Path(runtime)
                       / f"ironrdp-agent-{os.getuid()}.sock")
            if self._rpc_factory is not None:
                self._rpc_client = self._rpc_factory(
                    path, self._timeout, self._register_rpc_socket)
            else:
                self._rpc_client = AgentRpc(
                    path, timeout_s=self._timeout,
                    on_socket=self._register_rpc_socket,
                    before_send=self._before_rpc_send)
        # Adapter timeout is the per-request socket timeout, even if
        # adjusted after the client was built.
        try:
            self._rpc_client.timeout_s = self._timeout
        except Exception:
            pass
        return self._rpc_client

    def _register_rpc_socket(self, sock, registered=True):
        """STOP registration (U7/U8 review): the socket registers
        before connect, so cancel_current can always find it; a
        request that registers after STOP (and is not a release)
        is refused before sending. Unregister clears only that
        exact socket, never a newer request's."""
        with self._rpc_lock:
            if registered:
                self._rpc_sock = sock
                if self._cancelled.is_set() and not getattr(
                        self._tls, "rpc_teardown", False):
                    raise RpcTransportError(
                        "cancelled before send", sent=False)
            elif self._rpc_sock is sock:
                self._rpc_sock = None

    def _before_rpc_send(self):
        # STOP during connect: shutdown on the then-unconnected
        # socket was a no-op, so re-check the latch immediately
        # before the frame is sent. Releases bypass it.
        if self._cancelled.is_set() and not getattr(
                self._tls, "rpc_teardown", False):
            raise RpcTransportError("cancelled before send",
                                    sent=False)

    def _shutdown_rpc_socket(self):
        with self._rpc_lock:
            sock = self._rpc_sock
        if sock is None:
            return False
        try:
            sock.shutdown(socket.SHUT_RDWR)
            return True
        except OSError:
            return False

    @property
    def current_pid(self):
        with self._proc_lock:
            return self._proc.pid if self._proc is not None else None

    def _run(self, argv, stdin_bytes=b"", timeout_s=None, teardown=False,
             kill_on_cancel=True):
        if self._cancelled.is_set() and not teardown:
            raise AdapterError("cancelled")
        timeout = self._timeout if timeout_s is None else timeout_s
        self._tls.teardown = teardown or not kill_on_cancel
        try:
            proc = self._runner(argv, stdin_bytes, timeout)
        except OSError as e:
            # Spawn failure (binary deleted / not executable / ENOENT
            # interpreter): BINARY_UNREADABLE, so a connect failing
            # this way does not count toward the three-failure lease
            # revoke (review).
            raise AdapterError(
                f"cannot spawn binary for {argv[1]}: {e.strerror or e}",
                reason="BINARY_UNREADABLE") from None
        except subprocess.TimeoutExpired:
            raise AdapterTimeout(f"{argv[1]} timed out", reason="CONNECT_TIMEOUT" if argv[1] == "connect" else "CLI_ERROR") from None
        finally:
            self._tls.teardown = False
        if proc.returncode != 0:
            detail = ""
            # Never echo daemon-start stderr (the overlay loader's
            # parse errors are unverified and may quote it).
            if argv[1] != "daemon":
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

    # -- session -------------------------------------------------------------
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
            report = self._poll_connected()
            self._compat_check(report)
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
                    return report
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

    def _compat_check(self, cli_report):
        """U7 compatibility check: the protocol has no version byte,
        so after the CLI reports Connected the socket status must
        decode and match it -- destination, credentials loaded, a
        frame number at least the CLI's, and the configured desktop
        size. Any failure is RPC_INCOMPATIBLE and connect's cleanup
        stops the daemon; there is no fallback to CLI input/typing,
        which would quietly put typed text back in argv."""
        if self._cancelled.is_set():
            raise AdapterError("cancelled")
        try:
            info = self._rpc().status(timeout_s=self._timeout)
        except Exception:
            raise AdapterError(
                "daemon socket RPC status failed after CLI connect",
                reason="RPC_INCOMPATIBLE") from None
        m = re.match(r"(\d+)", cli_report.get("frame", ""))
        cli_frame = int(m.group(1)) if m else 0
        if info.state != "Connected" \
                or info.destination != self._cfg.endpoint \
                or not info.credentials_loaded \
                or info.frame_number is None \
                or info.frame_number < max(1, cli_frame) \
                or info.width != self._cfg.width \
                or info.height != self._cfg.height:
            raise AdapterError(
                "daemon socket RPC status does not match CLI status",
                reason="RPC_INCOMPATIBLE")

    def disconnect(self):
        """End session and stop daemon. Teardown is verified only when
        the daemon is confirmed stopped/gone (it holds the overlay
        credentials); a failed stop raises and keeps the runtime dir.
        Idempotent when everything is already gone."""
        self._cancelled.set()
        self._shutdown_rpc_socket()
        self._run_quiet(self._build_argv("disconnect"), teardown=True)
        if not self._daemon_stop_confirmed():
            raise AdapterError("daemon stop not confirmed", reason="CLI_ERROR")
        if self._owned_runtime_dir:
            import shutil
            shutil.rmtree(self._owned_runtime_dir, ignore_errors=True)
            self._owned_runtime_dir = None

