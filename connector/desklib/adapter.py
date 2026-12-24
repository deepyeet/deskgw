"""desklib adapter: typed, positive-allowlist ironrdp-agent CLI wrapper (A1, from U1).

Security model (DESIGN-opus.md I1-I5):
- Only subcommands in ALLOWED_SUBCOMMANDS, each with an exact argument
  shape validated in _build_argv. No flag smuggling: unexpected flags,
  extra args, or out-of-range values raise PolicyError before exec.
- connect uses a FIXED property template from validated TargetConfig.
  Clipboard/drive redirection hard-coded off, cert pin mandatory.
- Input level is explicit (DESIGN-RDP s7/F7): "none" = no input path at
  all (host view lease), "limited" = legacy host profile (click/drag/scroll,
  Enter/Esc/Tab/Space/arrows/PgUp/PgDn, typing only with allow_type=True),
  "full" = typing + ordinary ctrl/alt/shift chords (host control lease, VM).
  Win/meta/super chords are never allowlisted (accident guard).
  Default when unset: vm->full, host->limited (back-compatible).
- Secrets never in argv/logs: password in 0600 overlay file (checked
  at connect: no colon in path, not symlink, regular, 0600, euid-owned);
  typed text over stdin only.
- Binary must be absolute; optional sha256 pin verified at init.
- FAKE_RDP_* env passthrough only with allow_fake_env=True (tests).
- Subprocess argv list, no shell, scrubbed env.
NOTE: exact ironrdp-agent 0.2.0 CLI spelling pinned/verified in U0;
mapping isolated in _build_argv/_connect_argv.
"""
from __future__ import annotations
import hashlib, os, re, signal, stat, subprocess, threading
from dataclasses import dataclass
from pathlib import Path

ALLOWED_SUBCOMMANDS = frozenset({"connect","disconnect","status","screenshot","move","click","drag","scroll","type","key","wait-frame"})
CONNECT_PROPERTIES = ("full address","username","domain","desktopwidth","desktopheight","redirectclipboard","ironrdp_rdpdr","enablecredsspsupport","ironrdp_cert_fingerprint","ironrdp_password_file")
ALLOWED_KEYS = frozenset({"ctrl","alt","shift","enter","esc","tab","space","backspace","delete","home","end","pageup","pagedown","up","down","left","right"} | {chr(c) for c in range(ord("a"),ord("z")+1)} | {str(d) for d in range(10)})
HOST_ALLOWED_KEYS = frozenset({"enter","esc","tab","space","up","down","left","right","pageup","pagedown"})
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\\-]{0,63}$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FINGERPRINT_RE = re.compile(r"^(sha256:)?[0-9a-fA-F]{64}$")
_TARGET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MAX_SCREENSHOT_BYTES = 33554432
MAX_TYPE_CHARS = 4096

class AdapterError(Exception): pass
class AdapterTimeout(AdapterError):
    """Op timed out: outcome unknown, caller must not retry blindly."""
class PolicyError(AdapterError):
    """Requested operation is outside the positive allowlist."""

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
        if not isinstance(self.port,int) or isinstance(self.port,bool) or not 1<=self.port<=65535:
            raise PolicyError("bad port")
        if not _USER_RE.match(self.username or ""):
            raise PolicyError("bad username")
        if self.domain and not _DOMAIN_RE.match(self.domain):
            raise PolicyError("bad domain")
        if not _FINGERPRINT_RE.match(self.cert_fingerprint or ""):
            raise PolicyError("cert fingerprint must be pinned sha256 hex")
        if not (320<=self.width<=7680 and 240<=self.height<=4320):
            raise PolicyError("bad desktop size")
        p = Path(self.password_file)
        if not p.is_absolute():
            raise PolicyError("password_file must be absolute path")
        if ":" in str(p) or any(ord(c)<32 for c in str(p)):
            raise PolicyError("password_file must not contain colon/control")
        if self.profile not in ("host","vm"):
            raise PolicyError("bad profile")
        if not isinstance(self.allow_type,bool):
            raise PolicyError("allow_type must be bool")
        if not isinstance(self.nla,bool):
            raise PolicyError("nla must be bool")
        if not self.nla and self.profile!="vm":
            raise PolicyError("no-NLA (xrdp) only on vm profile")
        level=self.input_level or ("full" if self.profile=="vm" else "limited")
        if level not in ("none","limited","full"):
            raise PolicyError("bad input_level")
        object.__setattr__(self,"input_level",level)
        object.__setattr__(self,"password_file",p)
    def connect_properties(self):
        """Fixed template. No caller input reaches this dict."""
        fp = self.cert_fingerprint.lower()
        if fp.startswith("sha256:"): fp = fp[7:]
        return (("full address",f"s:{self.host}:{self.port}"),("username",f"s:{self.username}"),("domain",f"s:{self.domain}"),("desktopwidth",f"i:{self.width}"),("desktopheight",f"i:{self.height}"),("redirectclipboard","i:0"),("ironrdp_rdpdr","i:0"),("enablecredsspsupport",f"i:{1 if self.nla else 0}"),("ironrdp_cert_fingerprint",f"s:{fp}"),("ironrdp_password_file",f"s:{self.password_file}"))

def _check_coord(name,value,limit):
    if not isinstance(value,int) or isinstance(value,bool):
        raise PolicyError(f"{name} must be int")
    if not 0<=value<limit:
        raise PolicyError(f"{name} out of range")
    return value

class RdpAdapter:
    def __init__(self,binary,config,timeout_s=30.0,runner=None,binary_sha256=None,allow_fake_env=False,runtime_dir=None):
        binary = Path(binary)
        if not binary.is_absolute():
            raise PolicyError("binary must be absolute path")
        if binary_sha256 is not None:
            if not _SHA256_RE.match(binary_sha256):
                raise PolicyError("binary_sha256 must be sha256 hex")
            h = hashlib.sha256()
            try:
                with open(binary,"rb") as f:
                    for chunk in iter(lambda:f.read(1<<20),b""): h.update(chunk)
            except OSError as e:
                raise AdapterError(f"cannot read binary for pin check: {e}")
            if h.hexdigest() != binary_sha256.lower():
                raise PolicyError("binary sha256 pin mismatch")
        self._binary=str(binary); self._cfg=config; self._timeout=timeout_s
        self._allow_fake_env=bool(allow_fake_env)
        self._runner=runner or self._default_runner
        # Daemon state/socket containment (DESIGN-RDP s3): explicit tmpfs
        # runtime dir becomes HOME + XDG_RUNTIME_DIR for the child.
        if runtime_dir is not None and not Path(runtime_dir).is_absolute():
            raise PolicyError("runtime_dir must be absolute")
        self._runtime_dir=str(runtime_dir) if runtime_dir else None
        self._proc=None; self._proc_lock=threading.Lock()

    def _build_argv(self,subcommand,*args):
        if subcommand not in ALLOWED_SUBCOMMANDS:
            raise PolicyError(f"subcommand not allowlisted: {subcommand}")
        for a in args:
            if not isinstance(a,str) or any(c in a for c in "\x00\n\r"):
                raise PolicyError("control character in argument")
        self._validate_shape(subcommand,args)
        return [self._binary,subcommand,"--target",self._cfg.target_id,*args]

    def _int_arg(self,a,name,lo,hi):
        if not re.fullmatch(r"-?(0|[1-9][0-9]*)",a):
            raise PolicyError(f"{name} must be canonical int")
        if not lo<=int(a)<=hi:
            raise PolicyError(f"{name} out of range")

    def _validate_shape(self,sub,args):
        self._check_input_allowed(sub)
        w,h=self._cfg.width,self._cfg.height
        if sub in ("disconnect","status"):
            if args: raise PolicyError(f"{sub} takes no arguments")
        elif sub=="connect":
            expected=[]
            for k,v in self._cfg.connect_properties():
                expected+=["--property",f"{k}:{v}"]
            if list(args)!=expected:
                raise PolicyError("connect properties must match fixed template")
        elif sub=="screenshot":
            if args!=("--format","png"):
                raise PolicyError("screenshot shape is --format png only")
        elif sub=="move":
            if len(args)!=2: raise PolicyError("move takes x y")
            self._int_arg(args[0],"x",0,w-1); self._int_arg(args[1],"y",0,h-1)
        elif sub=="click":
            if len(args)!=4: raise PolicyError("click takes x y button count")
            self._int_arg(args[0],"x",0,w-1); self._int_arg(args[1],"y",0,h-1)
            if args[2] not in ("left","right","middle"): raise PolicyError("bad button")
            if args[3] not in ("1","2"): raise PolicyError("bad click count")
        elif sub=="drag":
            if len(args)!=4: raise PolicyError("drag takes x1 y1 x2 y2")
            for i,lim in enumerate((w,h,w,h)): self._int_arg(args[i],f"coord{i}",0,lim-1)
        elif sub=="scroll":
            if len(args)!=4: raise PolicyError("scroll takes x y dx dy")
            self._int_arg(args[0],"x",0,w-1); self._int_arg(args[1],"y",0,h-1)
            self._int_arg(args[2],"dx",-100,100); self._int_arg(args[3],"dy",-100,100)
        elif sub=="type":
            if args!=("--stdin",): raise PolicyError("type shape is --stdin only")
            self._check_type_allowed()
        elif sub=="key":
            if len(args)!=1: raise PolicyError("key takes one chord")
            self._validate_chord(args[0])
        elif sub=="wait-frame":
            if len(args)!=1: raise PolicyError("wait-frame takes timeout_ms")
            self._int_arg(args[0],"timeout_ms",0,60000)

    def _check_input_allowed(self,sub):
        if self._cfg.input_level=="none" and sub in ("move","click","drag","scroll","type","key"):
            raise PolicyError("input_level=none: no input path (view lease)")
    def _check_type_allowed(self):
        self._check_input_allowed("type")
        if self._cfg.input_level=="full":
            return
        if self._cfg.profile=="host" and not self._cfg.allow_type:
            raise PolicyError("typing on host profile requires allow_type")

    def _validate_chord(self,chord):
        parts=chord.lower().split("+")
        if not parts or len(parts)>4 or any(not p for p in parts):
            raise PolicyError(f"key chord not allowlisted: {chord}")
        if len(set(parts))!=len(parts):
            raise PolicyError("duplicate key in chord")
        self._check_input_allowed("key")
        if self._cfg.input_level=="limited":
            if len(parts)!=1 or parts[0] not in HOST_ALLOWED_KEYS:
                raise PolicyError(f"key chord not allowlisted at limited input: {chord}")
        elif any(p not in ALLOWED_KEYS for p in parts):
            raise PolicyError(f"key chord not allowlisted: {chord}")
        return parts

    def _connect_argv(self):
        args=[]
        for key,value in self._cfg.connect_properties():
            args+=["--property",f"{key}:{value}"]
        return self._build_argv("connect",*args)

    def _child_env(self):
        env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"LANG":"C.UTF-8"}
        if self._runtime_dir:
            env["HOME"]=self._runtime_dir
            env["XDG_RUNTIME_DIR"]=self._runtime_dir
        if self._allow_fake_env:
            for k in ("FAKE_RDP_STATE","FAKE_RDP_SCENARIO","FAKE_RDP_LOG"):
                if k in os.environ: env[k]=os.environ[k]
        return env
    def _default_runner(self,argv,stdin_bytes,timeout_s):
        """Popen in its own process group so STOP/expiry can terminate an
        in-flight op (cancel_current) and teardown can kill the group.
        Raises subprocess.TimeoutExpired like subprocess.run did."""
        proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,env=self._child_env(),shell=False,
            start_new_session=True)
        with self._proc_lock: self._proc=proc
        try:
            out,err=proc.communicate(input=stdin_bytes,timeout=timeout_s)
        except subprocess.TimeoutExpired:
            self._kill_group(proc)
            try: proc.communicate(timeout=5)
            except Exception: pass
            raise
        finally:
            with self._proc_lock:
                if self._proc is proc: self._proc=None
        return subprocess.CompletedProcess(argv,proc.returncode,out,err)
    @staticmethod
    def _kill_group(proc):
        try: os.killpg(proc.pid,signal.SIGTERM)
        except (ProcessLookupError,PermissionError,OSError): pass
        try: proc.wait(timeout=2)
        except Exception:
            try: os.killpg(proc.pid,signal.SIGKILL)
            except (ProcessLookupError,PermissionError,OSError): pass
    def cancel_current(self):
        """Terminate in-flight adapter subprocess group, if any (STOP path;
        must not queue behind the host op lock). Returns True if killed."""
        with self._proc_lock: proc=self._proc
        if proc is None or proc.poll() is not None: return False
        self._kill_group(proc)
        return True
    @property
    def current_pid(self):
        with self._proc_lock:
            return self._proc.pid if self._proc is not None else None

    def _run(self,argv,stdin_bytes=b"",timeout_s=None):
        timeout=self._timeout if timeout_s is None else timeout_s
        try:
            proc=self._runner(argv,stdin_bytes,timeout)
        except subprocess.TimeoutExpired:
            raise AdapterTimeout(f"{argv[1]} timed out")
        if proc.returncode!=0:
            raise AdapterError(f"{argv[1]} failed rc={proc.returncode}")
        return proc.stdout

    def _validate_password_file(self):
        p=self._cfg.password_file
        try: st=os.lstat(p)
        except OSError as e: raise AdapterError(f"password_file unreadable: {e}")
        if stat.S_ISLNK(st.st_mode): raise PolicyError("password_file must not be a symlink")
        if not stat.S_ISREG(st.st_mode): raise PolicyError("password_file must be a regular file")
        if stat.S_IMODE(st.st_mode)!=0o600: raise PolicyError("password_file must be mode 0600")
        if st.st_uid!=os.geteuid(): raise PolicyError("password_file must be owned by euid")

    def connect(self):
        self._validate_password_file(); self._run(self._connect_argv())
    def disconnect(self): self._run(self._build_argv("disconnect"))
    def status(self):
        out=self._run(self._build_argv("status"))
        lines=out.decode("utf-8","replace").strip().splitlines()
        return lines[0][:64] if lines else "unknown"
    def screenshot(self):
        out=self._run(self._build_argv("screenshot","--format","png"))
        if len(out)>MAX_SCREENSHOT_BYTES: raise AdapterError("screenshot too large")
        if not out.startswith(b"\x89PNG"): raise AdapterError("screenshot is not PNG")
        return out
    def move(self,x,y):
        _check_coord("x",x,self._cfg.width); _check_coord("y",y,self._cfg.height)
        self._run(self._build_argv("move",str(x),str(y)))
    def click(self,x,y,button="left",count=1):
        _check_coord("x",x,self._cfg.width); _check_coord("y",y,self._cfg.height)
        if button not in ("left","right","middle"): raise PolicyError("bad button")
        if count not in (1,2): raise PolicyError("bad click count")
        self._run(self._build_argv("click",str(x),str(y),button,str(count)))
    def drag(self,x1,y1,x2,y2):
        for n,v,lim in (("x1",x1,self._cfg.width),("y1",y1,self._cfg.height),("x2",x2,self._cfg.width),("y2",y2,self._cfg.height)):
            _check_coord(n,v,lim)
        self._run(self._build_argv("drag",str(x1),str(y1),str(x2),str(y2)))
    def scroll(self,x,y,dx,dy):
        _check_coord("x",x,self._cfg.width); _check_coord("y",y,self._cfg.height)
        for n,v in (("dx",dx),("dy",dy)):
            if not isinstance(v,int) or isinstance(v,bool) or not -100<=v<=100:
                raise PolicyError(f"{n} out of range")
        self._run(self._build_argv("scroll",str(x),str(y),str(dx),str(dy)))
    def type_text(self,text):
        """Text over stdin only: never argv, never logged by adapter."""
        self._check_type_allowed()
        if not isinstance(text,str) or len(text)>MAX_TYPE_CHARS:
            raise PolicyError("bad type payload")
        if "\x00" in text: raise PolicyError("NUL in type payload")
        self._run(self._build_argv("type","--stdin"),text.encode("utf-8"))
    def key(self,chord):
        parts=self._validate_chord(chord)
        self._run(self._build_argv("key","+".join(parts)))
    def wait_frame(self,timeout_ms):
        if not isinstance(timeout_ms,int) or isinstance(timeout_ms,bool) or not 0<=timeout_ms<=60000:
            raise PolicyError("bad wait timeout")
        proc_timeout=max(self._timeout,timeout_ms/1000.0+5.0)
        out=self._run(self._build_argv("wait-frame",str(timeout_ms)),timeout_s=proc_timeout)
        try: return int(out.decode("utf-8","replace").strip())
        except ValueError: raise AdapterError("bad wait-frame output")
