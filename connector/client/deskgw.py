#!/usr/bin/env python3
"""deskgw connector helper: host RDP view/control + Lightroom via Pi gateway.

Chained base shots (U3): the helper remembers the last full-size, non-black
shot it returned to the agent (per DESKGW_SESSION) and uses it as the
stale-check base for click/key/type/batch. It never takes a fresh screenshot
to use as its own base -- that would compare now with now and defeat the
gateway stale-view check. With no remembered shot, input commands fail with
NO_BASE and send nothing. On STALE_VIEW a new shot is taken, stored as the
next base, and returned with the error; the batch is never resent.

Automatic session open happens once per lease_id. A session that was
already open when first observed (pre-opened by the owner or another
helper) counts too: its lease_id is recorded from the X-Lease-Id header
on the screenshot/batch response. After a later close the helper returns
NEEDS_OPEN (the owner may be back at the PC); an explicit `open` command
re-opens. STALE_VIEW recovery never auto-opens. BUSY/429 are retried
(refused before any input); a connection error on a batch is never
retried and clears the base.

Do not resend: STALE_VIEW, CONNECTION_ERROR on a batch, a batch result
error, and post-shot failures all carry "do_not_resend": true in the JSON
payload. The batch may have run (or, for STALE_VIEW, the screen changed);
re-plan from a fresh shot instead of replaying the same ops.

Commands:
  status | host-status       lease/session status (JSON)
  open | close               explicit RDP session open/close
  screenshot [--region x,y,w,h] [--zoom x,y,w,h] [--out PATH] [--no-open]
  batch --ops '[{...}]' | --ops-file FILE [--base-shot ID] [--out PATH]
        [--settle-ms N]
  click X Y [--button B] [--count N] [--mods ctrl,shift]
        [--base-shot ID] [--out PATH] [--settle-ms N]
  key CHORD | type TEXT      one-op batches (chained base)
Batch ops (U8): move/click(mods)/drag(mods,steps)/scroll/type
(\n=Enter, \t=Tab)/key (f1-f12, punctuation, insert; alt+f4 and win
refused)/wait_change/wait_stable/expect{x,y,w,h,shot?,max_diff_pct,
timeout_ms} (region must match cached shot, else EXPECT_FAILED).

On a gateway with api>=2 (learned from host-status or the
X-Deskgw-Api header and remembered in state), a full screenshot is a
full-size JPEG and an action is ONE request: batch_id + settle, JPEG
post-shot inline with the JSON result in a header. A lost batch
response is resolved by polling the batch_id outcome, never by
resending. On api 1 the U3 flow (batch + post-shot fetch) is used.
--zoom crops the remembered base shot gateway-side (no capture).
  ack SHOT_ID                delete a cached shot gateway-side
  aim X Y [--size 160]       local zoom crop of last shot, crosshair, no input
  bench [--shots N] [--keepalive]
                             latency + server timings; --keepalive
                             compares reused vs fresh connections
  stats                      p50/p95 per command from the local trace
  lr status|search [QUERY]|preview ID|plan ID SETTINGS.json|
     apply PLAN_ID|restore RECEIPT_ID|export ID...

Screenshots are host screen captures: /tmp only, mode 0600, delete after use.
Never print or log the credential; it is a surrogate swapped in on egress.
The trace records command name, timings and error code only -- never typed
text, coordinates or images.
"""
import argparse, http.client, json, math, os, re, secrets, ssl, stat
import subprocess, sys
from dataclasses import dataclass
import time, urllib.error, urllib.parse, urllib.request

BASE = "https://raspberrypi.tail1d4696.ts.net:8443"
HOST = "raspberrypi.tail1d4696.ts.net"
SHOT_RE = re.compile(r"^s_host_[0-9a-f]{32}$")
SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
JPEG_MAGIC = b"\xff\xd8"
# Errors after which the remembered base can no longer be trusted.
CLEAR_BASE_ERRORS = {"OUTCOME_UNKNOWN", "SESSION_LOST", "STOPPED",
                     "LEASE_REQUIRED", "KILLED", "HOST_DISABLED"}
# Gateway desktop geometry (HostConfig default; CONNECTOR.md). Client
# validation mirrors validate_host_batch bounds so a typo is refused
# locally with the same limits the gateway would apply (U3 review 5).
DESKTOP_W, DESKTOP_H = 1600, 1000


@dataclass(frozen=True)
class Target:
    """One desktop surface (D4, DESIGN467): host = owner's Windows
    desktop via Pi gateway (lease-armed, Lightroom alongside);
    vm = agent-owned desktop on muse-vm (unix socket via ssh, or
    /desktop/ through remote-mcp https). Same protocol, same
    helper; state/base shots never shared between targets."""
    name: str; base: str; host: str; provider: str; prefix: str
    vias: tuple; default_via: str; ssh_dest: str
    black_guard: bool; has_lr: bool
    # owned: agent's own desktop, permanent lease, no owner console
    # to protect -- auto-open may repeat after idle close (observed
    # live: 10-min idle close left vm target at NEEDS_OPEN).
    owned: bool = False


TARGETS = {
    "host": Target("host", BASE, HOST, "custom.deskgw", "",
                   ("https",), "https", "", True, True),
    "vm": Target("vm", "https://vm-muse.tail1d4696.ts.net",
                 "vm-muse.tail1d4696.ts.net", "custom.vm_muse",
                 "/desktop", ("ssh", "https"), "ssh", "muse-vm",
                 False, False, owned=True),
}


class HelperError(Exception):
    """Error with a stable code; payload is printed as one JSON object."""
    def __init__(self, error, http=None, **extra):
        super().__init__(error)
        self.error = error
        self.http = http
        self.extra = extra

    def payload(self):
        out = {"error": self.error, **self.extra}
        if self.http is not None:
            out = {"http": self.http, **out}
        return out


class TransportError(Exception):
    """Connection-level failure: outcome of a batch is unknown."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        raise RuntimeError("redirect refused")


class HttpTransport:
    """Real transport: surrogate credential via egress proxy, host pinned.

    Refuses without a proxy (the surrogate swap path), refuses redirects,
    and only ever talks to the allowlisted gateway host. One
    http.client connection per process, reused across requests (U6):
    whether that saves round trips depends on the egress proxy
    reusing its own upstream connection, which `bench --keepalive`
    measures. A reused connection that died idle is retried once on
    a fresh connection only for requests that are safe to repeat
    (GETs and ack, an idempotent delete). Screenshot (creates and
    may evict cached shots), session open/close (could reopen or
    close a session the owner changed meanwhile), batch and lr
    writes are never retried here -- a batch's batch_id outcome
    lookup resolves what happened.
    """
    _REPEATABLE_PATHS = ("/v1/host/ack",)

    def __init__(self, base=BASE, host=HOST, provider="custom.deskgw",
                 prefix=""):
        parsed = urllib.parse.urlsplit(base)
        if parsed.scheme != "https" or (parsed.hostname or "") != host:
            raise HelperError("HOST_NOT_ALLOWED",
                              detail="gateway host is not allowlisted")
        self.base = base.rstrip("/")
        self.host = host
        self.provider = provider
        self.prefix = prefix
        self.port = parsed.port or 443
        self._conn = None

    def _proxy_endpoint(self):
        proxy_env = (os.environ.get("HTTPS_PROXY")
                     or os.environ.get("https_proxy") or "")
        if not proxy_env:
            raise HelperError(
                "NO_PROXY",
                detail="HTTPS_PROXY unset: refusing direct connection "
                       "(surrogate swap path required)")
        # The surrogate swap listens on the proxy host, port 3130.
        parsed = urllib.parse.urlsplit(
            proxy_env.rsplit(":", 1)[0] + ":3130")
        return parsed.hostname, parsed.port or 3130

    def _request_headers(self, path, headers):
        # Proxy first (D4): without it there is no surrogate swap
        # path, and dynamic_credentials may not even exist (the old
        # baseline test error off the Muse VM).
        self._proxy_endpoint()
        # Imported lazily: only present on the Muse VM, and tests
        # inject a fake transport instead of touching credentials.
        sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
        from dynamic_credentials import add_surrogate_to_request
        req = urllib.request.Request(self.base + self.prefix + path,
                                     method="GET")
        add_surrogate_to_request(req, self.provider,
                                 allowed_hosts=[self.host])
        out = {"Content-Type": "application/json"}
        out.update(headers or {})
        for k, v in req.headers.items():  # Authorization surrogate
            out[k] = v
        return out

    def _new_connection(self, timeout):
        proxy_host, proxy_port = self._proxy_endpoint()
        conn = http.client.HTTPSConnection(
            proxy_host, proxy_port, timeout=timeout,
            context=ssl.create_default_context())
        conn.set_tunnel(self.host, self.port)
        return conn

    def _drop_connection(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def close(self):
        self._drop_connection()

    def _send(self, conn, method, path, data, headers, timeout):
        if conn.sock is not None:
            conn.sock.settimeout(timeout)
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        if 300 <= resp.status < 400:
            raise TransportError("redirect refused")
        return (resp.status,
                {k.lower(): v for k, v in resp.headers.items()},
                raw, resp.will_close)

    def __call__(self, method, path, body=None, timeout=60,
                 headers=None, fresh=False):
        data = json.dumps(body).encode() if body is not None else None
        hdrs = self._request_headers(path, headers)
        repeatable = method == "GET" or path in self._REPEATABLE_PATHS
        t0 = time.monotonic()
        attempts = 2 if repeatable and not fresh else 1
        for attempt in range(attempts):
            conn = None
            try:
                if fresh:
                    conn = self._new_connection(timeout)
                else:
                    if self._conn is None:
                        self._conn = self._new_connection(timeout)
                    conn = self._conn
                status, resp_headers, raw, will_close = self._send(
                    conn, method, self.prefix + path, data, hdrs,
                    timeout)
                if fresh or will_close:
                    conn.close()
                    if conn is self._conn:
                        self._conn = None
                return status, resp_headers, raw, time.monotonic() - t0
            except HelperError:
                raise
            except Exception as e:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    if conn is self._conn:
                        self._conn = None
                if attempt + 1 < attempts:
                    continue  # idle connection died; repeatable only
                raise TransportError(type(e).__name__) from None


class SshTransport:
    """VM desktop via ssh + curl --unix-socket (D4). Same call
    signature/return as HttpTransport. Nothing user-supplied
    reaches the remote shell: method, path, headers and timeout
    are validated against fixed shapes before ssh starts; the
    JSON body travels on stdin. curl exit 7 (socket missing/
    refused) is DESKTOP_UNAVAILABLE -- nothing was sent. Every
    other failure is TransportError (outcome unknown)."""
    _PATH_RE = re.compile(r"/v1/[A-Za-z0-9/_-]+")
    _REPEATABLE_PATHS = ("/v1/host/ack",)

    def __init__(self, dest="muse-vm", state_dir=None, runner=None,
                 ssh_config=None):
        self.dest = dest
        self.state_dir = state_dir
        self._runner = runner or subprocess.run
        # Muse VM: ssh resolves ~ from passwd (/root), ignoring the
        # durable /home/hatch/.ssh/config with the muse-vm stanza and
        # tunnel ProxyCommand (observed live: exit 255). Pin -F to
        # $HOME/.ssh/config when it exists.
        if ssh_config is None:
            cand = os.path.expanduser("~/.ssh/config")
            ssh_config = cand if os.path.exists(cand) else ""
        self.ssh_config = ssh_config

    def close(self):
        pass

    def _argv(self, method, path, headers, timeout):
        if method not in ("GET", "POST"):
            raise HelperError("BAD_METHOD", detail=method)
        if not self._PATH_RE.fullmatch(path):
            raise HelperError("BAD_PATH", detail=path)
        accept = ""
        for k, v in (headers or {}).items():
            if k.lower() == "accept" and v == "image/jpeg":
                accept = " -H Accept:image/jpeg"
            else:
                raise HelperError("BAD_HEADER", detail=k)
        # Batch timeouts are fractional (60 + settle); ceil to whole
        # seconds for curl --max-time (REVIEW467 B1).
        n = math.ceil(timeout)
        if not 1 <= n <= 3600:
            raise HelperError("BAD_TIMEOUT", detail=str(timeout))
        if self.state_dir:
            os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        remote = (
            "exec curl -q -sS -i --http1.1 --max-time %d "
            "--unix-socket /run/user/$(id -u)/deskgw/desktop.sock "
            "-X %s -H Expect: -H Content-Type:application/json%s "
            "--data-binary @- http://desktop%s"
            % (n, method, accept, path))
        argv = ["ssh", "-T"]
        if self.ssh_config:
            argv += ["-F", self.ssh_config]
        argv += ["-o", "BatchMode=yes",
                 "-o", "ConnectTimeout=15",
                 "-o", "ControlMaster=auto"]
        if self.state_dir:
            argv += ["-o",
                     f"ControlPath={self.state_dir}/cm-%C",
                     "-o", "ControlPersist=300"]
        argv += [self.dest, remote]
        return argv

    def __call__(self, method, path, body=None, timeout=60,
                 headers=None, fresh=False):
        argv = self._argv(method, path, headers, timeout)
        data = json.dumps(body).encode() if body is not None else b"{}"
        repeatable = method == "GET" or path in self._REPEATABLE_PATHS
        # The ssh config's ProxyCommand reads tunnel_proxy (tailnet
        # tunnel on port 3130, same derivation as tailnet-ssh).
        env = dict(os.environ)
        if not env.get("tunnel_proxy") and env.get("HTTPS_PROXY"):
            env["tunnel_proxy"] = \
                env["HTTPS_PROXY"].rsplit(":", 1)[0] + ":3130"
        t0 = time.monotonic()
        for attempt in range(2 if repeatable else 1):
            try:
                proc = self._runner(argv, input=data,
                                    capture_output=True,
                                    timeout=timeout + 30, env=env)
            except Exception as e:
                if attempt == 0 and repeatable:
                    continue
                raise TransportError(type(e).__name__) from None
            if proc.returncode == 7:
                raise HelperError(
                    "DESKTOP_UNAVAILABLE", http=503,
                    input_delivered=False,
                    detail="desktop socket unreachable; nothing sent")
            if proc.returncode != 0:
                if attempt == 0 and repeatable:
                    continue
                raise TransportError(f"ssh/curl exit {proc.returncode}")
            head, sep, raw = proc.stdout.partition(b"\r\n\r\n")
            if not sep:
                head, sep, raw = proc.stdout.partition(b"\n\n")
            lines = head.decode("iso-8859-1", "replace").splitlines()
            if not lines or not lines[0].startswith("HTTP/"):
                raise TransportError("bad curl -i output")
            status = int(lines[0].split()[1])
            resp_headers = {}
            for line in lines[1:]:
                k, _, v = line.partition(":")
                if k.strip():
                    resp_headers[k.strip().lower()] = v.strip()
            if 300 <= status < 400:
                raise TransportError("redirect refused")
            return status, resp_headers, raw, time.monotonic() - t0


class StateStore:
    """Per-session chained-base state + trace, 0700 dir / 0600 files.

    ${XDG_RUNTIME_DIR:-/tmp}/deskgw-<uid>/<DESKGW_SESSION or "default">.json
    Fields: shot_id, epoch, image_path, opened_lease. Symlinks refused.
    Two agents must use different DESKGW_SESSION values, or one agent's
    look becomes the other's base.
    """
    def __init__(self, session=None, root=None, suffix=""):
        session = session or os.environ.get("DESKGW_SESSION") or "default"
        if not SESSION_RE.match(session):
            raise HelperError("BAD_SESSION",
                              detail="DESKGW_SESSION must match "
                                     "[A-Za-z0-9_-]{1,64}")
        self.session = session
        if root is None:
            root = os.environ.get("XDG_RUNTIME_DIR") or "/tmp"
            if not os.path.isabs(root) or not os.path.isdir(root):
                root = "/tmp"
        self.dir = os.path.join(root, f"deskgw-{os.getuid()}")
        # suffix "@vm" for the vm target (D4): "@" cannot occur in
        # a session name, so targets can never share a base shot.
        self.path = os.path.join(self.dir, session + suffix + ".json")
        self.trace_path = os.path.join(
            self.dir, session + suffix + ".trace.jsonl")

    def _ensure_dir(self):
        try:
            st = os.lstat(self.dir)
        except FileNotFoundError:
            os.mkdir(self.dir, 0o700)
            st = os.lstat(self.dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise HelperError("STATE_DIR_REFUSED",
                              detail="state dir is a symlink or not a dir")
        if st.st_uid != os.getuid():
            raise HelperError("STATE_DIR_REFUSED",
                              detail="state dir not owned by current user")
        if (st.st_mode & 0o777) != 0o700:
            os.chmod(self.dir, 0o700)

    def load(self):
        empty = {"shot_id": None, "epoch": None, "image_path": None,
                 "opened_lease": None, "api": None}
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            return empty
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise HelperError("STATE_REFUSED",
                              detail="state file is a symlink or not regular")
        try:
            with open(self.path, "rb") as f:
                doc = json.loads(f.read().decode())
        except Exception:
            raise HelperError("STATE_CORRUPT",
                              detail="state file unreadable; delete it and "
                                     "take a fresh screenshot") from None
        if not isinstance(doc, dict):
            raise HelperError("STATE_CORRUPT", detail="state is not an object")
        return {k: doc.get(k) for k in empty}

    def save(self, state):
        self._ensure_dir()
        try:
            st = os.lstat(self.path)
            if stat.S_ISLNK(st.st_mode):
                raise HelperError("STATE_REFUSED",
                                  detail="state file is a symlink")
        except FileNotFoundError:
            pass
        fd, tmp = _mkstemp(self.dir, prefix=".state-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(state, f, sort_keys=True)
                f.write("\n")
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def update(self, **fields):
        state = self.load()
        state.update(fields)
        self.save(state)
        return state

    def clear_base(self):
        return self.update(shot_id=None, epoch=None, image_path=None)

    def trace(self, record):
        """Append one JSON line: name/timings/error only, never content."""
        try:
            self._ensure_dir()
            try:
                st = os.lstat(self.trace_path)
                if stat.S_ISLNK(st.st_mode):
                    return
            except FileNotFoundError:
                pass
            fd = os.open(self.trace_path,
                         os.O_WRONLY | os.O_CREAT | os.O_APPEND
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
        except Exception:
            pass  # trace must never break the command it describes

    def read_trace(self):
        try:
            st = os.lstat(self.trace_path)
            if stat.S_ISLNK(st.st_mode):
                return []
            with open(self.trace_path) as f:
                return [json.loads(line) for line in f if line.strip()]
        except Exception:
            return []


def _mkstemp(directory, prefix, suffix):
    import tempfile
    return tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=directory)


_KNOWN_ERRORS = frozenset({
    "BUSY", "STALE_VIEW", "SESSION_LOST", "SESSION_NOT_READY",
    "NO_LEASE", "LEASE_EXPIRED", "BAD_REQUEST", "BAD_OP",
    "EXPECT_FAILED", "DESKTOP_UNAVAILABLE", "DISPLAY_UNAVAILABLE",
    "UNAUTHORIZED", "FORBIDDEN", "NOT_FOUND", "RATE_LIMITED"})


def _err_doc(raw):
    try:
        doc = json.loads(raw or b"{}")
        return doc if isinstance(doc, dict) else {"error": "NON_JSON"}
    except Exception:
        return {"error": "NON_JSON"}


def _slim(doc):
    if not isinstance(doc, dict):
        return {"result": str(doc)[:200]}
    return {k: (v[:80] + "..." if isinstance(v, str) and len(v) > 80 else v)
            for k, v in doc.items()}


def parse_region(text):
    try:
        r = [int(v) for v in text.split(",")]
    except (ValueError, AttributeError):
        raise HelperError("BAD_REGION", detail="bad --region x,y,w,h") \
            from None
    if len(r) != 4 or r[0] < 0 or r[1] < 0 or r[2] <= 0 or r[3] <= 0 \
            or r[0] + r[2] > DESKTOP_W or r[1] + r[3] > DESKTOP_H:
        raise HelperError("BAD_REGION", detail="bad --region x,y,w,h")
    return r


def png_dimensions(png):
    if len(png) >= 24 and png[:8] == PNG_MAGIC and png[12:16] == b"IHDR":
        return [int.from_bytes(png[16:20], "big"),
                int.from_bytes(png[20:24], "big")]
    return None


def image_dimensions(data):
    """PNG or JPEG dimensions without decoding the whole frame."""
    dims = png_dimensions(data)
    if dims:
        return dims
    if data.startswith(JPEG_MAGIC):
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                return None
            marker = data[i + 1]
            if marker in (0xC0, 0xC1, 0xC2):  # SOF0/1/2
                return [int.from_bytes(data[i + 7:i + 9], "big"),
                        int.from_bytes(data[i + 5:i + 7], "big")]
            length = int.from_bytes(data[i + 2:i + 4], "big")
            if length < 2:
                return None
            i += 2 + length
    return None


def is_black_frame(png):
    """First frame after connect can be black+cursor; detect near-black."""
    try:
        import io
        from PIL import Image
        im = Image.open(io.BytesIO(png)).convert("L").resize((64, 40))
        px = list(im.getdata())
        return sum(1 for p in px if p > 24) / len(px) < 0.01
    except Exception:
        return False


def validate_out(out):
    if out and not os.path.abspath(out).startswith("/tmp/"):
        raise HelperError("BAD_OUT",
                          detail="host screenshots: --out must be under /tmp")


def save_image(data, out=None, magic=None, prefix="deskgw-host-",
               suffix=None):
    validate_out(out)
    if magic is None:  # PNG (api 1 / region) or JPEG (api 2 full frame)
        magic = JPEG_MAGIC if data.startswith(JPEG_MAGIC) else PNG_MAGIC
        suffix = suffix or (".jpg" if magic is JPEG_MAGIC else ".png")
    suffix = suffix or ".png"
    if not data.startswith(magic):
        raise HelperError("BAD_IMAGE",
                          detail="gateway returned unexpected image body")
    if out:
        try:
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except OSError as e:
            raise HelperError("BAD_OUT",
                              detail=f"cannot write --out: {e.strerror}") \
                from None
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return out
    fd, path = _mkstemp("/tmp", prefix=prefix, suffix=suffix)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


def normalize_ops(ops, width=DESKTOP_W, height=DESKTOP_H):
    """Client-side validation so a typo is caught before the gateway
    (which also refuses the whole batch up front as BAD_BATCH, U1).
    Bounds mirror validate_host_batch exactly (U3 review 5): coords in
    [0,width) x [0,height), scroll dx/dy in -100..100, wait timeouts
    1..30000 with quiet_ms <= timeout_ms, click count int 1..2, chord
    1..4 allowlisted parts (aliases normalized first)."""
    if not isinstance(ops, list) or not (1 <= len(ops) <= 20):
        raise HelperError("BAD_OPS", detail="ops must be a JSON list of 1..20")

    def check_mods(op):
        if "mods" not in op:
            return
        mods = op["mods"]
        if not isinstance(mods, list) \
                or any(not isinstance(m, str)
                       or m not in ("ctrl", "shift", "alt")
                       for m in mods) \
                or len(set(mods)) != len(mods):
            raise HelperError(
                "BAD_OPS",
                detail="mods must be a unique subset of ctrl/shift/alt")
        if not mods:
            del op["mods"]  # empty = absent (older gateway compat)
    out = []
    for op in ops:
        if not isinstance(op, dict) or "op" not in op:
            raise HelperError("BAD_OPS", detail=f"bad op: {op!r}")
        op = dict(op)
        kind = op["op"]
        if not isinstance(kind, str):
            raise HelperError("BAD_OPS", detail="bad op kind")
        if kind == "click":
            op.setdefault("button", "left")
            op.setdefault("count", 1)
            check_mods(op)
            if op["button"] not in ("left", "right", "middle") \
                    or isinstance(op["count"], bool) \
                    or not isinstance(op["count"], int) \
                    or op["count"] not in (1, 2):
                raise HelperError("BAD_OPS", detail="bad click button/count")
        elif kind == "scroll":
            op.setdefault("dx", 0)
            op.setdefault("dy", 0)
        elif kind == "drag":
            check_mods(op)
            if "steps" in op and (isinstance(op["steps"], bool)
                                  or not isinstance(op["steps"], int)
                                  or not 1 <= op["steps"] <= 50):
                raise HelperError("BAD_OPS",
                                  detail="drag steps must be int 1..50")
        elif kind == "expect":
            op.setdefault("timeout_ms", 5000)
            op.setdefault("max_diff_pct", 1)
        elif kind == "wait_change":
            op.setdefault("timeout_ms", 5000)
        elif kind == "wait_stable":
            op.setdefault("quiet_ms", 400)
            op.setdefault("timeout_ms", 10000)
        elif kind == "key":
            alias = {"escape": "esc", "return": "enter", "del": "delete",
                     "pgup": "pageup", "pgdn": "pagedown",
                     "control": "ctrl"}
            allowed = {"ctrl", "alt", "shift", "enter", "esc", "tab",
                       "space", "backspace", "delete", "home", "end",
                       "pageup", "pagedown", "up", "down", "left",
                       "right", "insert", "minus", "equals",
                       "lbracket", "rbracket", "semicolon", "quote",
                       "backtick", "backslash", "comma", "period",
                       "slash"} \
                | {f"f{i}" for i in range(1, 13)} \
                | {chr(c) for c in range(97, 123)} \
                | {str(d) for d in range(10)}
            chord = op.get("chord")
            if not isinstance(chord, str) or not chord:
                raise HelperError("BAD_CHORD", detail="bad chord")
            parts = [alias.get(x, x) for x in chord.lower().split("+")]
            if set(parts) == {"ctrl", "alt", "delete"}:
                raise HelperError("BAD_CHORD",
                                  detail="ctrl+alt+delete refused")
            if set(parts) == {"alt", "f4"}:
                raise HelperError("BAD_CHORD",
                                  detail="alt+f4 refused (accident guard)")
            # Gateway parity: 1..4 parts, no empty/duplicate/unknown.
            # Detail never echoes the chord (gateway messages don't).
            if not 1 <= len(parts) <= 4 \
                    or len(set(parts)) != len(parts) \
                    or any(x not in allowed for x in parts):
                raise HelperError(
                    "BAD_CHORD",
                    detail=f"bad chord: allowed keys {sorted(allowed)} "
                           f"(esc not escape), at most 4 keys")
            op["chord"] = "+".join(parts)
        elif kind == "type":
            text = op.get("text")
            if not isinstance(text, str) or not (1 <= len(text) <= 4096):
                raise HelperError("BAD_OPS", detail="bad type text")
            bad = [c for c in text
                   if (ord(c) < 0x20 and c not in "\n\r\t")
                   or 0x7f <= ord(c) <= 0x9f
                   or 0xd800 <= ord(c) <= 0xdfff]
            if bad:
                raise HelperError(
                    "BAD_TYPE_TEXT",
                    detail="type text contains control/surrogate characters")
        elif kind != "move":
            raise HelperError("BAD_OPS", detail=f"unknown op {kind!r}")
        required = {"move": {"op", "x", "y"},
                    "click": {"op", "x", "y", "button", "count"},
                    "drag": {"op", "x", "y", "x2", "y2"},
                    "scroll": {"op", "x", "y", "dx", "dy"},
                    "type": {"op", "text"}, "key": {"op", "chord"},
                    "wait_change": {"op", "timeout_ms"},
                    "wait_stable": {"op", "quiet_ms", "timeout_ms"},
                    "expect": {"op", "x", "y", "w", "h", "max_diff_pct",
                               "timeout_ms"}}[kind]
        optional = {"click": {"mods"}, "drag": {"mods", "steps"},
                    "expect": {"shot"}}.get(kind, set())
        if not required <= set(op) or set(op) - required - optional:
            raise HelperError(
                "BAD_OPS",
                detail=f"{kind} fields must be {sorted(required)} "
                       f"plus optional {sorted(optional)}")
        for k in ("x", "y", "x2", "y2", "dx", "dy", "w", "h",
                  "timeout_ms", "quiet_ms"):
            if k in op and (isinstance(op[k], bool)
                            or not isinstance(op[k], int)):
                raise HelperError("BAD_OPS", detail=f"bad {k}")
        # Range parity with validate_host_batch (U3 review 5).
        for k, hi in (("x", width), ("x2", width),
                      ("y", height), ("y2", height)):
            if k in op and not 0 <= op[k] < hi:
                raise HelperError("BAD_OPS",
                                  detail=f"{k} out of range 0..{hi - 1}")
        for k in ("dx", "dy"):
            if k in op and not -100 <= op[k] <= 100:
                raise HelperError("BAD_OPS",
                                  detail=f"{k} out of range -100..100")
        for k in ("timeout_ms", "quiet_ms"):
            if k in op and not 1 <= op[k] <= 30000:
                raise HelperError("BAD_OPS",
                                  detail=f"{k} out of range 1..30000")
        if kind == "wait_stable" and op["quiet_ms"] > op["timeout_ms"]:
            raise HelperError("BAD_OPS",
                              detail="quiet_ms must be <= timeout_ms")
        if kind == "expect":
            if not (1 <= op["w"] <= width and 1 <= op["h"] <= height
                    and op["x"] + op["w"] <= width
                    and op["y"] + op["h"] <= height):
                raise HelperError("BAD_OPS",
                                  detail="expect region outside desktop")
            v = op["max_diff_pct"]
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or not math.isfinite(v) or not 0 <= v <= 100:
                raise HelperError("BAD_OPS",
                                  detail="max_diff_pct must be 0..100")
            if "shot" in op and not SHOT_RE.match(str(op["shot"])):
                raise HelperError("BAD_OPS", detail="bad expect shot")
        out.append(op)
    return out


class Helper:
    """Library layer; the CLI below is a thin command dispatch over it."""

    def __init__(self, transport=None, state=None, sleep=time.sleep,
                 target=None):
        self.target = target if target is not None else TARGETS["host"]
        self.transport = transport if transport is not None \
            else HttpTransport()
        self.state = state if state is not None else StateStore()
        self.sleep = sleep
        self.requests = 0

    # -- transport with BUSY/429 retry ------------------------------------
    # Safe to retry on BUSY/429 (refused before any input/write, or a
    # pure read). Everything else -- batch, session, lr writes/plan --
    # surfaces BUSY/429 at once: the generic path must never replay
    # a request whose first attempt may have acted.
    _RETRY_SAFE_PATHS = frozenset({"/v1/host/screenshot",
                                   "/v1/host/ack", "/v1/lr/search"})

    def call(self, method, path, body=None, timeout=60, headers=None,
             fresh=False, retry=True):
        """Retry BUSY/RATE_LIMITED/429 up to 3 times with backoff, safe
        requests only. Connection errors are never retried here; the
        caller decides what an unknown outcome means."""
        safe = retry and (method == "GET"
                          or path in self._RETRY_SAFE_PATHS)
        delay = 0.25
        for attempt in range(4 if safe else 1):
            self.requests += 1
            try:
                status, headers, raw, dt = self.transport(
                    method, path, body, timeout, headers=headers,
                    fresh=fresh)
            except TransportError as e:
                # JSON everywhere (U3 review 3): no command may die with
                # a raw TransportError traceback. Batch callers upgrade
                # this to outcome_unknown + do_not_resend.
                raise HelperError(
                    "CONNECTION_ERROR",
                    detail=f"connection error ({e})") from None
            error = _err_doc(raw).get("error") if status != 200 else None
            if safe and attempt < 3 and (status == 429
                                         or error in ("BUSY",
                                                      "RATE_LIMITED")):
                self.sleep(delay)
                delay *= 2
                continue
            return status, headers, raw, dt

    def call_json(self, method, path, body=None, timeout=60, fresh=False,
                  retry=True):
        status, _h, raw, dt = self.call(method, path, body, timeout,
                                        fresh=fresh, retry=retry)
        return status, _err_doc(raw), dt

    # Host-dispatch error codes (http_api _host_dispatch): an error
    # doc carrying one of these plus a reason string positively
    # identifies a deskgw host response. Anything else without an
    # api signal -- proxy 502 HTML, 401/429, a bare 500 INTERNAL,
    # a non-host JSON doc -- proves nothing about the gateway's
    # api version and must not unlearn api=2.
    _HOST_ERRORS = frozenset({
        "BAD_BATCH", "BAD_JSON", "BAD_REGION", "BAD_REQUEST", "BUSY",
        "EXPECT_FAILED", "HOST_DISABLED", "KILLED", "LEASE_REQUIRED",
        "NO_ACTIVE_SESSION", "OP_NOT_SENT", "OP_PARTIAL",
        "OP_REFUSED", "OUTCOME_UNKNOWN", "POLICY_DENIED",
        "SESSION_LOST", "SESSION_NOT_READY", "SHOT_GONE",
        "STALE_VIEW", "STOPPED", "UNKNOWN_OP", "WAIT_TIMEOUT"})

    @classmethod
    def _api1_positive(cls, status, doc=None, headers=None):
        """True only on a positive api-1 signal: a recognisable
        host success (status doc shape, batch result shape, or a
        shot response carrying X-Shot-Id) or a host-dispatch error
        doc, in each case with no api field/header (checked by
        the caller). Absence of a header alone is not evidence --
        intermediaries and auth/rate-limit refusals also lack it."""
        if status == 200:
            if headers and headers.get("x-shot-id"):
                return True
            if not isinstance(doc, dict):
                return False
            if doc.get("state") in ("READY", "CLOSED", "CONNECTING") \
                    and "lease" in doc and "epoch" in doc:
                return True  # host-status doc shape
            return isinstance(doc.get("completed_ops"), int) \
                and not isinstance(doc.get("completed_ops"), bool) \
                and "shot_id" in doc  # batch result shape
        if status in (401, 429, 502, 503, 504) \
                or not isinstance(doc, dict):
            return False
        return doc.get("error") in cls._HOST_ERRORS \
            and isinstance(doc.get("reason"), str) \
            and bool(doc["reason"])

    def _learn_api(self, headers=None, doc=None, positive=False):
        """Record gateway api version (status doc or X-Deskgw-Api
        header) so the next batch knows whether the one-request
        JPEG/batch_id flow is available without spending a request
        to ask -- that would defeat it. Unlearns to api=1 only on
        a positive api-1 signal (see _api1_positive; e.g. after a
        rollback), so a remembered api=2 must not keep sending
        batch_id/settle_ms/`of` an api-1 gateway will reject, and
        a proxy/auth/rate-limit response cannot downgrade it."""
        api = None
        if isinstance(doc, dict) and isinstance(doc.get("api"), int) \
                and not isinstance(doc.get("api"), bool):
            api = doc["api"]
        elif headers and str(headers.get("x-deskgw-api", "")).isdigit():
            api = int(headers["x-deskgw-api"])
        elif positive:
            api = 1
        if api is not None and self.state.load().get("api") != api:
            self.state.update(api=api)
        return api

    def _json_or_die(self, method, path, body=None, timeout=60):
        status, doc, dt = self.call_json(method, path, body, timeout)
        if status != 200:
            raise HelperError(doc.get("error", "GATEWAY_ERROR"),
                              http=status, elapsed_s=round(dt, 3))
        return doc, dt

    # -- status / session ---------------------------------------------------
    def status(self):
        doc, dt = self._json_or_die("GET", "/v1/session/status")
        return {"http": 200, "elapsed_s": round(dt, 3), **_slim(doc)}

    def host_status(self):
        doc, dt = self._json_or_die("GET", "/v1/host/status")
        self._learn_api(doc=doc, positive=self._api1_positive(200, doc=doc))
        # Observing a READY session counts as this lease's open
        # (pre-open tracking, U3 review 1).
        if doc.get("state") == "READY" \
                and isinstance(doc.get("lease"), dict):
            self._record_opened_lease(doc["lease"].get("lease_id"))
        return {"http": 200, "elapsed_s": round(dt, 3), **_slim(doc)}

    def _record_opened_lease(self, lease_id):
        if lease_id and self.state.load().get("opened_lease") != lease_id:
            self.state.update(opened_lease=lease_id)

    def open(self):
        doc, dt = self._json_or_die("POST", "/v1/host/session",
                                    {"action": "open"})
        state = self.state.load()
        fields = {"opened_lease": doc.get("lease_id")
                  or state.get("opened_lease")}
        # A newly opened session has a new epoch: the old base is stale.
        # Idempotent open of the same epoch keeps the chained base.
        if state.get("shot_id") and str(doc.get("epoch")) != \
                str(state.get("epoch")):
            fields.update(shot_id=None, epoch=None, image_path=None)
        self.state.update(**fields)
        return {"http": 200, "elapsed_s": round(dt, 3), **_slim(doc)}

    def close(self):
        doc, dt = self._json_or_die("POST", "/v1/host/session",
                                    {"action": "close"})
        # Keep opened_lease: auto-open already happened for this lease, so
        # the next look must be an explicit open (NEEDS_OPEN), not silent.
        self.state.clear_base()
        return {"http": 200, "elapsed_s": round(dt, 3), **_slim(doc)}

    def _ensure_open_once(self):
        status, doc, _dt = self.call_json("GET", "/v1/host/status")
        if status != 200:
            raise HelperError(doc.get("error", "GATEWAY_ERROR"),
                              http=status)
        if status == 200:
            self._learn_api(doc=doc, positive=self._api1_positive(200, doc=doc))
        lease_id = None
        if status == 200 and isinstance(doc.get("lease"), dict):
            lease_id = doc["lease"].get("lease_id")
        state = self.state.load()
        if lease_id and state.get("opened_lease") == lease_id \
                and not self.target.owned:
            raise HelperError(
                "NEEDS_OPEN",
                detail="session was already opened once for this lease "
                       "(auto-opened or observed pre-open) and later "
                       "closed; run explicit `open` if the owner is "
                       "not at the PC")
        opened, _dt = self._json_or_die("POST", "/v1/host/session",
                                        {"action": "open"})
        self.state.update(opened_lease=opened.get("lease_id") or lease_id)
        return opened

    def ack(self, shot_id):
        doc, _dt = self._json_or_die("POST", "/v1/host/ack",
                                     {"shot_id": shot_id})
        if self.state.load().get("shot_id") == shot_id:
            self.state.clear_base()
        return {"http": 200, **_slim(doc)}

    def _ack_quiet(self, shot_id):
        if shot_id:
            try:
                self.call_json("POST", "/v1/host/ack", {"shot_id": shot_id})
            except Exception:
                pass

    # -- screenshot -----------------------------------------------------------
    def screenshot(self, region=None, out=None, auto_open=True,
                   store_base=True, of=None):
        validate_out(out)
        body = {}
        if region:
            body["region"] = region
        if of:
            body["of"] = of
        # Full frame: ask for JPEG (api>=2 transcodes full-size q70;
        # api 1 ignores Accept and returns PNG, detected by magic).
        # Region shots are always PNG, so no Accept there.
        req_headers = {"Accept": "image/jpeg"} if region is None else None
        t0 = time.monotonic()
        status, headers, raw, _dt = self.call(
            "POST", "/v1/host/screenshot", body, headers=req_headers)
        opened = False
        if status == 409 and auto_open \
                and _err_doc(raw).get("error") == "SESSION_NOT_READY":
            self._ensure_open_once()
            opened = True
            for _ in range(5):
                self.sleep(0.5)
                status, headers, raw, _dt = self.call(
                    "POST", "/v1/host/screenshot", body,
                    headers=req_headers)
                if status != 409:
                    break
        if status != 200:
            self._learn_api(
                headers=headers,
                positive=self._api1_positive(status, doc=_err_doc(raw)))
            raise HelperError(_err_doc(raw).get("error", "GATEWAY_ERROR"),
                              http=status)
        attempts = 1
        while region is None and self.target.black_guard \
                and is_black_frame(raw) and attempts < 4:
            self._ack_quiet(headers.get("x-shot-id"))
            self.sleep(1.0)
            status, headers, raw, _dt = self.call(
                "POST", "/v1/host/screenshot", body, headers=req_headers)
            if status != 200:
                raise HelperError(
                    _err_doc(raw).get("error", "GATEWAY_ERROR"), http=status)
            attempts += 1
        shot_id = headers.get("x-shot-id")
        if not shot_id:
            raise HelperError("NO_SHOT_ID",
                              detail="gateway screenshot missing X-Shot-Id")
        path = save_image(raw, out)
        black = self.target.black_guard and is_black_frame(raw)
        # Pre-open tracking (U3 review 1): a successful shot proves the
        # session was open under this lease, whoever opened it. Record
        # it so a later close yields NEEDS_OPEN, not a silent re-open
        # taking the owner's console. X-Lease-Id costs no extra request;
        # an older gateway without it gets one status fetch as fallback.
        fields = {}
        self._learn_api(headers=headers, positive=self._api1_positive(200, headers=headers))
        lease_id = headers.get("x-lease-id") or None
        if lease_id is None:
            try:
                _st, sdoc, _sdt = self.call_json("GET", "/v1/host/status")
                if _st == 200 and sdoc.get("state") == "READY" \
                        and isinstance(sdoc.get("lease"), dict):
                    lease_id = sdoc["lease"].get("lease_id")
            except HelperError:
                lease_id = None  # shot already saved; tracking is best
                # effort only against a pre-header gateway
        if lease_id:
            fields["opened_lease"] = lease_id
        base_stored = False
        if region is None and store_base:
            if black:
                # Only a full-size, non-black shot the agent saw may become
                # the base; a black frame also invalidates any older base.
                fields.update(shot_id=None, epoch=None, image_path=None)
            else:
                epoch = headers.get("x-session-epoch")
                fields.update(
                    shot_id=shot_id,
                    epoch=int(epoch) if str(epoch).isdigit() else epoch,
                    image_path=path)
                base_stored = True
        if fields:
            self.state.update(**fields)
        return {"shot_id": shot_id, "path": path, "bytes": len(raw),
                "sha256": headers.get("x-shot-sha256"),
                "epoch": headers.get("x-session-epoch"), "region": region,
                "dimensions": image_dimensions(raw),
                "format": "jpeg" if raw.startswith(JPEG_MAGIC) else "png",
                "server_timing": headers.get("server-timing"),
                "opened_session": opened, "attempts": attempts,
                "black_frame": black, "base_stored": base_stored,
                "elapsed_s": round(time.monotonic() - t0, 3)}

    def zoom(self, region, out=None):
        """Lossless crop of the remembered base shot via gateway
        `of` (api>=2): no capture, base unchanged. On api 1 use
        `aim` (local crop) instead."""
        state = self.state.load()
        if not state.get("shot_id"):
            raise HelperError("NO_BASE",
                              detail="no remembered shot to zoom from; "
                                     "take a screenshot first")
        if state.get("api") is not None and state["api"] < 2:
            raise HelperError("ZOOM_REQUIRES_API2",
                              detail="gateway api<2 has no crop-of-cached; "
                                     "use aim for a local crop")
        return self.screenshot(region=region, out=out, auto_open=False,
                               store_base=False, of=state["shot_id"])

    # -- batch / input --------------------------------------------------------
    def _resolve_base(self, base_shot):
        if base_shot:
            if not SHOT_RE.match(base_shot):
                raise HelperError("BAD_BASE_SHOT",
                                  detail="--base-shot must be s_host_<32 hex>")
            return base_shot
        state = self.state.load()
        if state.get("shot_id") and SHOT_RE.match(state["shot_id"]):
            return state["shot_id"]
        raise HelperError(
            "NO_BASE",
            detail="no remembered shot for this session; take a screenshot "
                   "first (input is never based on a fresh unseen shot)")

    def _batch_http_error(self, status, doc, bheaders):
        """Non-200 batch response: STALE_VIEW recovery shot, base
        clearing, never a resend. Always raises."""
        error = doc.get("error", "GATEWAY_ERROR")
        if error == "DUPLICATE_BATCH":
            self.state.clear_base()
            raise HelperError(
                "DUPLICATE_BATCH", http=status,
                outcome=doc.get("outcome"), do_not_resend=True,
                detail="batch_id already ran; outcome attached, "
                       "do not resend, look before acting")
        if error == "STALE_VIEW":
            # Re-plan at once: fresh shot becomes the new base, the
            # batch is NOT resent (zero input was delivered).
            # Recovery never auto-opens (U3 review 2): if the
            # session closed meanwhile, surface that instead of
            # silently taking the console again.
            self._record_opened_lease(bheaders.get("x-lease-id"))
            self.state.clear_base()
            stale = {"do_not_resend": True, "input_delivered": False,
                     "detail": "nothing was sent; re-plan from the "
                               "new shot, do not resend the batch"}
            try:
                info = self.screenshot(auto_open=False)
            except HelperError as rec:
                raise HelperError("STALE_VIEW", http=status,
                                  recovery_error=rec.error,
                                  **stale) from None
            raise HelperError("STALE_VIEW", http=status,
                              shot_id=info["shot_id"], path=info["path"],
                              bytes=info["bytes"], epoch=info["epoch"],
                              dimensions=info["dimensions"],
                              base_stored=info["base_stored"], **stale)
        if error in CLEAR_BASE_ERRORS:
            self.state.clear_base()
        raise HelperError(error, http=status)

    def _store_post_shot(self, result, raw, out, t0, epoch_hint=None):
        """Save a post-shot image (PNG or JPEG) and chain it as the
        next base; black frame clears the base and raises. Mutates
        and returns result."""
        shot_id = result.get("shot_id")
        if self.target.black_guard and is_black_frame(raw):
            self.state.clear_base()
            result.update(path=save_image(raw, out), bytes=len(raw),
                          base_stored=False, do_not_resend=True,
                          detail="input was delivered; do not resend",
                          total_elapsed_s=round(time.monotonic() - t0, 3))
            raise HelperError(
                "POST_SHOT_BLACK",
                **{k: v for k, v in result.items() if k != "error"})
        result["path"] = save_image(raw, out)
        result["bytes"] = len(raw)
        result["dimensions"] = image_dimensions(raw)
        result["format"] = "jpeg" if raw.startswith(JPEG_MAGIC) else "png"
        epoch = epoch_hint
        if epoch is None:
            epoch = result.get("epoch", self.state.load().get("epoch"))
        self.state.update(
            shot_id=shot_id,
            epoch=int(epoch) if str(epoch).isdigit() else epoch,
            image_path=result["path"])
        result["base_stored"] = True
        return result

    def _finish_batch(self, result, t0):
        result["total_elapsed_s"] = round(time.monotonic() - t0, 3)
        if result.get("error"):
            # Partial/refused/unknown outcome: replaying the whole
            # batch could re-deliver completed ops (U3 review 4).
            result.setdefault("do_not_resend", True)
            raise HelperError(result["error"],
                              **{k: v for k, v in result.items()
                                 if k != "error"})
        return result

    def _poll_batch_outcome(self, batch_id, wait_s, deadline=None):
        """Response lost after a batch_id batch: poll the stored
        outcome (bearer-only, no lease) and report it. Never resend.
        Returns the done outcome dict or None. The deadline is a
        TOTAL deadline anchored at batch start (t0 + 65 + wait_s,
        passed in by _batch_v2): the batch request itself may
        already have consumed 60 + wait_s before the connection
        dropped, so a fresh 65 + wait_s here would stretch the
        whole operation to ~125 + 2*wait_s. It bounds every poll
        request too: no BUSY/429 retry loop and a per-request
        timeout inside the remaining time, so a hung gateway
        cannot stretch the poll past it."""
        if deadline is None:
            deadline = time.monotonic() + 65 + wait_s
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                status, doc, _dt = self.call_json(
                    "GET", f"/v1/host/batch/{batch_id}",
                    timeout=min(5.0, remaining), retry=False)
            except HelperError:
                status, doc = 0, {}
            if status == 200 and doc.get("state") == "done":
                return doc
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self.sleep(min(0.5, remaining))

    def batch(self, ops, base_shot=None, out=None, settle_ms=None):
        validate_out(out)
        if settle_ms is not None and (isinstance(settle_ms, bool)
                                      or not isinstance(settle_ms, int)
                                      or not 0 <= settle_ms <= 3000):
            raise HelperError("BAD_SETTLE",
                              detail="settle_ms must be int 0..3000")
        ops = normalize_ops(ops)
        base = self._resolve_base(base_shot)
        if (self.state.load().get("api") or 0) >= 2:
            return self._batch_v2(ops, base, out, settle_ms)
        return self._batch_v1(ops, base, out)

    def _lost_batch(self, batch_id, wait_s, t0, http=None):
        """Batch response lost (connection, proxy 502, bare 500):
        poll the batch_id outcome, clear the base, never resend.
        Always raises."""
        outcome = self._poll_batch_outcome(
            batch_id, wait_s, deadline=t0 + 65 + wait_s)
        self.state.clear_base()
        extra = {"http": http} if http is not None else {}
        if outcome is not None:
            raise HelperError(
                "CONNECTION_ERROR", outcome=outcome,
                outcome_unknown=False, do_not_resend=True,
                batch_id=batch_id,
                detail="batch response lost; outcome recovered by "
                       "batch_id, do not resend, base cleared, "
                       "look before acting", **extra) from None
        raise HelperError(
            "CONNECTION_ERROR", outcome_unknown=True,
            do_not_resend=True, batch_id=batch_id,
            detail="batch outcome unknown; do not resend, base "
                   "cleared, look before acting", **extra) from None

    def _batch_v2(self, ops, base, out, settle_ms):
        """One request per action (U6): batch_id + Accept image/jpeg;
        JPEG post-shot inline, JSON result in X-Deskgw-Result. A lost
        response is resolved by polling the batch_id outcome."""
        t0 = time.monotonic()
        wait_s = sum(op.get("timeout_ms", 0) for op in ops
                     if op["op"] in ("wait_change", "wait_stable",
                                     "expect")) / 1000.0 \
            + (settle_ms if settle_ms is not None else 800) / 1000.0
        batch_id = secrets.token_hex(16)
        body = {"base_shot": base, "ops": ops, "batch_id": batch_id}
        if settle_ms is not None:
            body["settle_ms"] = settle_ms
        try:
            status, bheaders, raw, dt = self.call(
                "POST", "/v1/host/batch", body, timeout=60 + wait_s,
                headers={"Accept": "image/jpeg"})
        except HelperError as e:
            if e.error == "DESKTOP_UNAVAILABLE":
                raise  # nothing sent; base stays valid
            if e.error != "CONNECTION_ERROR":
                raise
            self._lost_batch(batch_id, wait_s, t0)
        self._learn_api(
            headers=bheaders,
            positive=self._api1_positive(
                status, doc=_err_doc(raw), headers=bheaders))
        if not (raw.startswith(JPEG_MAGIC)
                or raw.startswith(PNG_MAGIC)):
            doc = _err_doc(raw)
            if doc.get("error") == "DESKTOP_UNAVAILABLE":
                # Desktop service never reached: nothing sent,
                # base stays valid (D4).
                raise HelperError(
                    "DESKTOP_UNAVAILABLE", http=status,
                    input_delivered=False,
                    detail="desktop unavailable; nothing sent")
            if status in (401, 403) and doc.get("error") == "NON_JSON":
                # Plain-text auth refusal from remote-mcp before
                # forwarding: nothing sent, keep base, do not poll.
                raise HelperError(
                    "UNAUTHORIZED" if status == 401 else "FORBIDDEN",
                    http=status, input_delivered=False,
                    detail="auth refused before forwarding; "
                           "nothing sent")
            if status in (200, 408) or status >= 500:
                # M1: lost unless positively a gateway document.
                # Empty-body 502 (Go ReverseProxy default), foreign
                # JSON, HTML: the click may have landed.
                positive = (
                    isinstance(doc.get("error"), str)
                    and ("reason" in doc or doc["error"] in _KNOWN_ERRORS)
                    or any(k in doc for k in
                           ("ops", "results", "shot_id", "batch_id")))
                if not positive or doc.get("error") == "INTERNAL":
                    self._lost_batch(batch_id, wait_s, t0,
                                     http=status)
        if raw.startswith(JPEG_MAGIC) or raw.startswith(PNG_MAGIC):
            # Inline post-shot: JPEG normally, PNG when the gateway
            # JPEG transcode fell back (U5/U6 review).
            try:
                doc = json.loads(bheaders.get("x-deskgw-result") or "")
                if not isinstance(doc, dict):
                    raise ValueError
            except ValueError:
                self.state.clear_base()
                raise HelperError(
                    "BAD_RESULT_HEADER", http=status, do_not_resend=True,
                    detail="input was delivered; do not resend, "
                           "look before acting") from None
            if status != 200:
                self._batch_http_error(status, doc, bheaders)
            self._record_opened_lease(bheaders.get("x-lease-id"))
            result = {**doc, "base_shot": base,
                      "batch_elapsed_s": round(dt, 3),
                      "server_timing": bheaders.get("server-timing")}
            if not result.get("shot_id"):
                self.state.clear_base()
                result["base_stored"] = False
            else:
                self._store_post_shot(
                    result, raw, out, t0,
                    epoch_hint=bheaders.get("x-session-epoch"))
            return self._finish_batch(result, t0)
        doc = _err_doc(raw)
        if status != 200:
            self._batch_http_error(status, doc, bheaders)
        if not isinstance(doc, dict):
            self.state.clear_base()
            raise HelperError("NON_JSON_BATCH", http=status)
        # JSON body: no post-shot, or JPEG transcode fell back and
        # the shot is fetchable by id (one extra request, rare).
        self._record_opened_lease(bheaders.get("x-lease-id"))
        result = {**doc, "base_shot": base,
                  "batch_elapsed_s": round(dt, 3),
                  "server_timing": bheaders.get("server-timing")}
        if not result.get("shot_id"):
            self.state.clear_base()
            result["base_stored"] = False
            return self._finish_batch(result, t0)
        return self._fetch_post_shot(result, out, t0)

    def _fetch_post_shot(self, result, out, t0):
        shot_id = result["shot_id"]
        sid = urllib.parse.quote(shot_id, safe="")
        try:
            s2, _h, raw, dt2 = self.call(
                "GET", f"/v1/host/screenshot/{sid}",
                headers={"Accept": "image/jpeg"})
        except HelperError as e:
            if e.error != "CONNECTION_ERROR":
                raise
            s2, _h, raw, dt2 = 0, {}, b"", 0.0
        result["fetch_elapsed_s"] = round(dt2, 3)
        if s2 == 200 and (raw.startswith(PNG_MAGIC)
                          or raw.startswith(JPEG_MAGIC)):
            self._store_post_shot(result, raw, out, t0,
                                  epoch_hint=_h.get("x-session-epoch"))
        else:
            # A failed post-shot fetch clears the base: the screen may
            # have changed and the agent has not seen it.
            self.state.clear_base()
            result["base_stored"] = False
            result["fetch_http"] = s2
            result["fetch_error"] = _err_doc(raw).get("error") \
                if s2 else "CONNECTION_ERROR"
            result["do_not_resend"] = True
            result["detail"] = "input was delivered; do not resend"
            result["total_elapsed_s"] = round(time.monotonic() - t0, 3)
            raise HelperError("POST_SHOT_FETCH_FAILED",
                              **{k: v for k, v in result.items()
                                 if k != "error"})
        return self._finish_batch(result, t0)

    def _batch_v1(self, ops, base, out):
        """Api 1 flow (U3): batch JSON, then fetch the post-shot.
        Also the first batch against an api-2 gateway whose version
        is not yet learned; the response header teaches it."""
        t0 = time.monotonic()
        wait_s = sum(op.get("timeout_ms", 0) for op in ops
                     if op["op"] in ("wait_change", "wait_stable",
                                     "expect")) / 1000.0
        try:
            status, bheaders, raw, dt = self.call(
                "POST", "/v1/host/batch", {"base_shot": base, "ops": ops},
                timeout=60 + wait_s)
            doc = _err_doc(raw)
        except HelperError as e:
            if e.error != "CONNECTION_ERROR":
                raise
            # Never retried, never resent: the batch may have run.
            # Base is untrusted now (U3 reviews 3+4).
            self.state.clear_base()
            raise HelperError(
                "CONNECTION_ERROR", outcome_unknown=True,
                do_not_resend=True,
                detail="batch outcome unknown; do not resend, base "
                       "cleared, look before acting") from None
        self._learn_api(
            headers=bheaders,
            positive=self._api1_positive(status, doc=doc,
                                         headers=bheaders))
        if status != 200:
            self._batch_http_error(status, doc, bheaders)
        if not isinstance(doc, dict):
            self.state.clear_base()
            raise HelperError("NON_JSON_BATCH", http=status)
        # A completed batch proves the session was open under this
        # lease (pre-open tracking for explicit-base callers too).
        self._record_opened_lease(bheaders.get("x-lease-id"))
        result = {**doc, "base_shot": base,
                  "batch_elapsed_s": round(dt, 3),
                  "server_timing": bheaders.get("server-timing")}
        if not result.get("shot_id"):
            self.state.clear_base()
            result["base_stored"] = False
            return self._finish_batch(result, t0)
        return self._fetch_post_shot(result, out, t0)

    def click(self, x, y, button="left", count=1, base_shot=None, out=None,
              settle_ms=None, mods=None):
        op = {"op": "click", "x": x, "y": y, "button": button,
              "count": count}
        if mods:
            op["mods"] = list(mods)
        return self.batch([op], base_shot, out, settle_ms=settle_ms)

    def key(self, chord, base_shot=None, out=None, settle_ms=None):
        return self.batch([{"op": "key", "chord": chord}], base_shot, out,
                          settle_ms=settle_ms)

    def type_text(self, text, base_shot=None, out=None, settle_ms=None):
        return self.batch([{"op": "type", "text": text}], base_shot, out,
                          settle_ms=settle_ms)

    # -- local tools ------------------------------------------------------------
    def aim(self, x, y, size=160):
        """Zoomed crop of the last shot with a crosshair. No capture, no
        input, base unchanged. Coordinates stay in full-screen space."""
        if size < 16 or size > 2000:
            raise HelperError("BAD_SIZE", detail="--size must be 16..2000")
        state = self.state.load()
        path = state.get("image_path")
        if not path or not state.get("shot_id"):
            raise HelperError("NO_BASE",
                              detail="no remembered shot to aim from; "
                                     "take a screenshot first")
        if not os.path.abspath(path).startswith("/tmp/") \
                or os.path.islink(path) or not os.path.isfile(path):
            raise HelperError("NO_BASE",
                              detail="remembered image is gone; take a "
                                     "fresh screenshot")
        try:
            from PIL import Image, ImageDraw
        except Exception:
            raise HelperError("AIM_UNAVAILABLE",
                              detail="Pillow required for aim") from None
        im = Image.open(path).convert("RGB")
        w, h = im.size
        if not (0 <= x < w and 0 <= y < h):
            raise HelperError("BAD_COORDS",
                              detail=f"aim point outside {w}x{h} shot")
        half = size // 2
        x0 = min(max(0, x - half), max(0, w - size))
        y0 = min(max(0, y - half), max(0, h - size))
        crop = im.crop((x0, y0, min(w, x0 + size), min(h, y0 + size)))
        draw = ImageDraw.Draw(crop)
        cx, cy = x - x0, y - y0
        for color, inset in (("black", 1), ("red", 0)):
            draw.line([(0, cy - inset), (crop.width, cy - inset)],
                      fill=color)
            draw.line([(cx - inset, 0), (cx - inset, crop.height)],
                      fill=color)
        fd, out_path = _mkstemp("/tmp", prefix="deskgw-aim-", suffix=".png")
        with os.fdopen(fd, "wb") as f:
            crop.save(f, "PNG")
        return {"path": out_path, "origin": [x0, y0],
                "dimensions": list(crop.size), "aim": [x, y],
                "crosshair": [cx, cy], "shot_id": state["shot_id"]}

    def bench(self, shots=3, keepalive=False):
        rows = []
        doc, dt = self._json_or_die("GET", "/v1/session/status")
        rows.append({"bench": "status", "http": 200,
                     "elapsed_s": round(dt, 3)})
        if keepalive:
            rows.append(self._bench_keepalive())
        for i in range(shots):
            # store_base=False: bench shots are acked/deleted and must not
            # clobber the agent's chained base. Server-Timing rides
            # each screenshot row (server_timing field).
            info = self.screenshot(store_base=False)
            rows.append({"bench": f"screenshot-{i}", **info})
            self._ack_quiet(info["shot_id"])
            os.unlink(info["path"])
        info = self.screenshot(region=[0, 900, 400, 100],
                               out="/tmp/deskgw-bench-region.png",
                               store_base=False)
        rows.append({"bench": "region-400x100", **info})
        self._ack_quiet(info["shot_id"])
        os.unlink(info["path"])
        return {"bench": rows}

    def _bench_keepalive(self, n=10):
        """10 status calls on one connection vs 10 on new ones (U6).
        Decision rule: reused median <=0.25s plans a long-lived
        process; otherwise the warm-connection idea is dropped.
        Calls are paced under the gateway rate limit; pacing sleep
        is outside the measured request time."""
        def median(values):
            values = sorted(values)
            mid = len(values) // 2
            return values[mid] if len(values) % 2 else \
                (values[mid - 1] + values[mid]) / 2
        reused, fresh = [], []
        for i in range(n):
            _s, _doc, dt = self.call_json("GET", "/v1/host/status")
            reused.append(dt)
            self.sleep(0.21)
        for i in range(n):
            _s, _doc, dt = self.call_json("GET", "/v1/host/status",
                                          fresh=True)
            fresh.append(dt)
            self.sleep(0.21)
        reused_median = round(median(reused), 3)
        return {"bench": "keepalive", "calls": n,
                "reused_median_s": reused_median,
                "fresh_median_s": round(median(fresh), 3),
                "decision": "plan_long_lived_process"
                if reused_median <= 0.25 else "drop_warm_connection"}

    def stats(self):
        by_cmd = {}
        for rec in self.state.read_trace():
            if isinstance(rec.get("elapsed_s"), (int, float)) \
                    and rec.get("cmd"):
                by_cmd.setdefault(rec["cmd"], []).append(rec["elapsed_s"])
        out = {}
        for cmd, values in sorted(by_cmd.items()):
            values.sort()
            def pct(p):
                idx = min(len(values) - 1,
                          max(0, int(p * len(values) + 0.999999) - 1))
                return round(values[idx], 3)
            out[cmd] = {"count": len(values), "p50_s": pct(0.50),
                        "p95_s": pct(0.95)}
        return {"stats": out}

    # -- Lightroom via gateway -------------------------------------------------
    def lr(self, cmd, args=()):
        if not self.target.has_lr:
            raise HelperError("BAD_TARGET",
                              detail="lr exists only on --target host")
        if cmd == "status":
            doc, _dt = self._json_or_die("GET", "/v1/lr/status")
            return doc
        if cmd == "search":
            doc, _dt = self._json_or_die(
                "POST", "/v1/lr/search", {"query": args[0] if args else ""})
            return doc
        if cmd == "preview":
            if not str(args[0]).isdigit():
                raise HelperError("BAD_ID", detail="numeric id only")
            status, headers, raw, _dt = self.call(
                "GET", f"/v1/lr/preview/{args[0]}")
            if status != 200:
                raise HelperError(_err_doc(raw).get("error", "GATEWAY_ERROR"),
                                  http=status)
            path = save_image(raw, magic=JPEG_MAGIC,
                              prefix="deskgw-lr-", suffix=".jpg")
            return {"shot_id": headers.get("x-shot-id"), "path": path,
                    "bytes": len(raw)}
        if cmd in ("plan", "develop-plan"):
            if not str(args[0]).isdigit():
                raise HelperError("BAD_ID", detail="numeric id only")
            with open(args[1]) as f:
                settings = json.load(f)
            doc, _dt = self._json_or_die(
                "POST", "/v1/lr/develop-plan",
                {"id": int(args[0]), "settings": settings})
            return doc
        if cmd == "apply":
            doc, _dt = self._json_or_die("POST", "/v1/lr/apply",
                                         {"plan_id": args[0]})
            return doc
        if cmd == "restore":
            doc, _dt = self._json_or_die("POST", "/v1/lr/restore",
                                         {"receipt_id": args[0]})
            return doc
        if cmd == "export":
            if not all(str(i).isdigit() for i in args) or len(args) > 20:
                raise HelperError("BAD_ID",
                                  detail="numeric ids, at most 20")
            doc, _dt = self._json_or_die(
                "POST", "/v1/lr/export", {"ids": [int(i) for i in args]})
            return doc
        raise HelperError("BAD_LR_CMD", detail=f"unknown lr command {cmd!r}")


def build_parser():
    ap = argparse.ArgumentParser(prog="deskgw.py")
    ap.add_argument("--target", default=None,
                    help="host (default) or vm; env DESKGW_TARGET")
    ap.add_argument("--via", default=None,
                    help="vm only: ssh (default) or https")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("host-status")
    sub.add_parser("open")
    sub.add_parser("close")
    p = sub.add_parser("screenshot")
    p.add_argument("--region")
    p.add_argument("--zoom",
                   help="x,y,w,h lossless crop of the remembered base "
                        "shot (api>=2, no capture)")
    p.add_argument("--out")
    p.add_argument("--no-open", action="store_true")
    p = sub.add_parser("batch")
    p.add_argument("--ops")
    p.add_argument("--ops-file")
    p.add_argument("--base-shot")
    p.add_argument("--out")
    p.add_argument("--settle-ms", type=int)
    p = sub.add_parser("click")
    p.add_argument("x", type=int)
    p.add_argument("y", type=int)
    p.add_argument("--button", default="left")
    p.add_argument("--count", type=int, default=1)
    p.add_argument("--mods", help="comma list: ctrl,shift,alt")
    p.add_argument("--base-shot")
    p.add_argument("--out")
    p.add_argument("--settle-ms", type=int)
    p = sub.add_parser("key")
    p.add_argument("chord")
    p.add_argument("--base-shot")
    p.add_argument("--out")
    p.add_argument("--settle-ms", type=int)
    p = sub.add_parser("type")
    p.add_argument("text")
    p.add_argument("--base-shot")
    p.add_argument("--out")
    p.add_argument("--settle-ms", type=int)
    p = sub.add_parser("ack")
    p.add_argument("shot_id")
    p = sub.add_parser("aim")
    p.add_argument("x", type=int)
    p.add_argument("y", type=int)
    p.add_argument("--size", type=int, default=160)
    p = sub.add_parser("bench")
    p.add_argument("--shots", type=int, default=3)
    p.add_argument("--keepalive", action="store_true",
                   help="compare 10 status calls on one connection "
                        "with 10 on new connections")
    sub.add_parser("stats")
    p = sub.add_parser("lr")
    lr = p.add_subparsers(dest="lr_cmd", required=True)
    lr.add_parser("status")
    q = lr.add_parser("search")
    q.add_argument("query", nargs="?", default="")
    q = lr.add_parser("preview")
    q.add_argument("id")
    for name in ("plan", "develop-plan"):
        q = lr.add_parser(name)
        q.add_argument("id")
        q.add_argument("settings")
    q = lr.add_parser("apply")
    q.add_argument("plan_id")
    q = lr.add_parser("restore")
    q.add_argument("receipt_id")
    q = lr.add_parser("export")
    q.add_argument("ids", nargs="+")
    return ap


def _dispatch(helper, a):
    if a.cmd == "status":
        return helper.status()
    if a.cmd == "host-status":
        return helper.host_status()
    if a.cmd == "open":
        return helper.open()
    if a.cmd == "close":
        return helper.close()
    if a.cmd == "screenshot":
        if a.zoom and a.region:
            raise HelperError("BAD_REGION",
                              detail="--zoom and --region are exclusive")
        if a.zoom:
            return helper.zoom(parse_region(a.zoom), out=a.out)
        return helper.screenshot(
            region=parse_region(a.region) if a.region else None,
            out=a.out, auto_open=not a.no_open)
    if a.cmd == "batch":
        if bool(a.ops) == bool(a.ops_file):
            raise HelperError(
                "BAD_OPS",
                detail="batch needs exactly one of --ops / --ops-file")
        text = a.ops if a.ops else open(a.ops_file).read()
        return helper.batch(json.loads(text), a.base_shot, a.out,
                            settle_ms=a.settle_ms)
    if a.cmd == "click":
        mods = [m.strip() for m in a.mods.split(",") if m.strip()] \
            if a.mods else None
        return helper.click(a.x, a.y, a.button, a.count, a.base_shot, a.out,
                            settle_ms=a.settle_ms, mods=mods)
    if a.cmd == "key":
        return helper.key(a.chord, a.base_shot, a.out, settle_ms=a.settle_ms)
    if a.cmd == "type":
        return helper.type_text(a.text, a.base_shot, a.out,
                                settle_ms=a.settle_ms)
    if a.cmd == "ack":
        return helper.ack(a.shot_id)
    if a.cmd == "aim":
        return helper.aim(a.x, a.y, a.size)
    if a.cmd == "bench":
        return helper.bench(a.shots, keepalive=a.keepalive)
    if a.cmd == "stats":
        return helper.stats()
    if a.cmd == "lr":
        # Lazy: argparse only sets the chosen subparser's fields, so
        # building every tuple up front AttributeErrors (lr status).
        if a.lr_cmd == "status":
            args = ()
        elif a.lr_cmd == "search":
            args = (a.query,)
        elif a.lr_cmd == "preview":
            args = (a.id,)
        elif a.lr_cmd in ("plan", "develop-plan"):
            args = (a.id, a.settings)
        elif a.lr_cmd == "apply":
            args = (a.plan_id,)
        elif a.lr_cmd == "restore":
            args = (a.receipt_id,)
        else:
            args = tuple(a.ids)
        return helper.lr(a.lr_cmd, args)
    raise HelperError("BAD_CMD", detail=str(a.cmd))


def make_helper(target_name, via):
    target = TARGETS.get(target_name)
    if target is None:
        raise HelperError("BAD_TARGET", detail=str(target_name))
    via = via or target.default_via
    if via not in target.vias:
        raise HelperError("BAD_VIA",
                          detail=f"--via {via} not valid for "
                                 f"--target {target.name}")
    state = StateStore(suffix="@vm" if target.name == "vm" else "")
    if via == "ssh":
        transport = SshTransport(dest=target.ssh_dest,
                                 state_dir=state.dir)
    else:
        transport = HttpTransport(base=target.base, host=target.host,
                                  provider=target.provider,
                                  prefix=target.prefix)
    return Helper(transport=transport, state=state, target=target)


def main(argv=None, helper=None):
    a = build_parser().parse_args(argv)
    cmd = a.cmd if a.cmd != "lr" else f"lr-{a.lr_cmd}"
    target_name = a.target or os.environ.get("DESKGW_TARGET") or "host"
    t0 = time.monotonic()
    error = None
    try:
        if helper is None:
            helper = make_helper(target_name, a.via)
        if a.cmd == "lr" and not helper.target.has_lr:
            raise HelperError("BAD_TARGET",
                              detail="lr exists only on --target host")
        result = _dispatch(helper, a)
        if isinstance(result, dict):
            result = {"target": helper.target.name, **result}
        print(json.dumps(result))
        return 0
    except HelperError as e:
        error = e.error
        payload = e.payload()
        payload.setdefault("target", target_name)
        print(json.dumps(payload))
        return 1
    except TransportError as e:
        # Backstop (U3 review 3): every command prints one JSON object.
        error = "CONNECTION_ERROR"
        print(json.dumps({"error": error,
                          "detail": f"connection error ({e})"}))
        return 1
    except (OSError, ValueError) as e:
        error = "LOCAL_ERROR"
        print(json.dumps({"error": error, "detail": str(e)[:200]}))
        return 1
    finally:
        # Trace: name/timings/error/request count only. Never text, coords,
        # paths or images.
        try:
            store = helper.state if helper is not None else StateStore()
            store.trace({"cmd": cmd,
                         "elapsed_s": round(time.monotonic() - t0, 3),
                         "error": error,
                         "requests": getattr(helper, "requests", None)})
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
