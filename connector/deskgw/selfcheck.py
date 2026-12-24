"""deskgw host self-check, version and reason codes (U2).

Stdlib only and no deskgw/desklib imports at module level, so this
module still loads when desklib or Pillow is missing -- which is
exactly what it has to report. Checks return {name, ok, reason} with
reason a fixed code (or None when ok); no host name, username, path
or adapter text ever appears in a check result, so health is safe to
show over HTTP. Detail belongs on stderr / deskgwctl status only.
"""
import hashlib
import io
import os
import re
import stat
from pathlib import Path

# Keep in sync with desklib.adapter.REASON_CODES (test asserts equality).
REASON_CODES = frozenset({
    "BINARY_PIN_MISMATCH", "BINARY_UNREADABLE", "PASSWORD_FILE",
    "DAEMON_START", "CERT_TRUST", "CONNECT_REJECTED", "CONNECT_TIMEOUT",
    "CLI_ERROR", "DESKLIB_MISSING", "PILLOW_MISSING", "UNKNOWN"})
# Only these count toward the three-connect-failure lease revoke (U2):
# a broken pin/password/daemon/cert is an owner-fixable config fault,
# not evidence the desktop is refusing us.
COUNTED_CONNECT_REASONS = frozenset(
    {"CONNECT_REJECTED", "CONNECT_TIMEOUT", "UNKNOWN"})

_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# 1x1 PNG for the Pillow decode check (created once, embedded so the
# check does not need Pillow to make its own input).
_TINY_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de"
    "0000000c49444154789c63606060000000040001f61738550000000049454e44"
    "ae426082")


def reason_for_error(e):
    """Fixed reason code for an exception: AdapterError.reason where
    set, import errors mapped to DESKLIB_MISSING/PILLOW_MISSING,
    everything else UNKNOWN. Never returns exception text."""
    reason = getattr(e, "reason", None)
    if reason in REASON_CODES:
        return reason
    if isinstance(e, ImportError):
        name = (getattr(e, "name", None) or "").split(".")[0]
        if name == "PIL":
            return "PILLOW_MISSING"
        if name == "desklib":
            return "DESKLIB_MISSING"
    return "UNKNOWN"


def read_version(release_file=None):
    """Release version from the RELEASE file the installer writes in
    the release dir (parent of the deskgw package), else "unknown".
    Content is validated to a bare version token: a path or free text
    in the file is never echoed over HTTP."""
    path = Path(release_file) if release_file else \
        Path(__file__).resolve().parent.parent / "RELEASE"
    try:
        with open(path, "rb") as f:
            raw = f.read(128)
    except OSError:
        return "unknown"
    try:
        version = raw.decode("utf-8").strip().splitlines()[0].strip()
    except (UnicodeDecodeError, IndexError):
        return "unknown"
    return version if _VERSION_RE.match(version) else "unknown"


def _check(name, ok, reason=None):
    return {"name": name, "ok": bool(ok), "reason": None if ok else reason}


def _check_desklib():
    try:
        import desklib  # noqa: F401
        import desklib.adapter  # noqa: F401
        import desklib.batch  # noqa: F401
        import desklib.imaging  # noqa: F401
    except ImportError as e:
        return _check("desklib", False, reason_for_error(e)
                      if reason_for_error(e) != "UNKNOWN"
                      else "DESKLIB_MISSING")
    except Exception:
        return _check("desklib", False, "UNKNOWN")
    return _check("desklib", True)


def _check_pillow():
    """Real PNG decode and JPEG encode, not just an import: a Pillow
    that imports but cannot decode would pass a weaker check and then
    fail every stale check."""
    try:
        from PIL import Image
    except ImportError:
        return _check("pillow", False, "PILLOW_MISSING")
    try:
        with Image.open(io.BytesIO(_TINY_PNG)) as im:
            im.load()
            rgb = im.convert("RGB")
            if rgb.size != (1, 1):
                return _check("pillow", False, "UNKNOWN")
            out = io.BytesIO()
            rgb.save(out, format="JPEG", quality=70)
        if not out.getvalue().startswith(b"\xff\xd8"):
            return _check("pillow", False, "UNKNOWN")
    except Exception:
        return _check("pillow", False, "UNKNOWN")
    return _check("pillow", True)


def _check_binary_pin(cfg):
    pin = (getattr(cfg, "binary_sha256", "") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        return _check("binary_pin", False, "BINARY_PIN_MISMATCH")
    h = hashlib.sha256()
    try:
        with open(cfg.binary, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except (OSError, TypeError, ValueError):
        return _check("binary_pin", False, "BINARY_UNREADABLE")
    if h.hexdigest() != pin:
        return _check("binary_pin", False, "BINARY_PIN_MISMATCH")
    return _check("binary_pin", True)


def _check_password_file(cfg):
    """Shape only, via lstat: the password value is never read here."""
    try:
        st = os.lstat(cfg.password_file)
    except (OSError, TypeError, ValueError):
        return _check("password_file", False, "PASSWORD_FILE")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) \
            or stat.S_IMODE(st.st_mode) != 0o600 \
            or st.st_uid != os.geteuid():
        return _check("password_file", False, "PASSWORD_FILE")
    return _check("password_file", True)


def _check_runtime_dir(cfg):
    try:
        st = os.lstat(cfg.runtime_dir)
    except (OSError, TypeError, ValueError):
        return _check("runtime_dir", False, "RUNTIME_DIR")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) \
            or st.st_uid != os.geteuid() \
            or stat.S_IMODE(st.st_mode) & 0o077:
        return _check("runtime_dir", False, "RUNTIME_DIR")
    return _check("runtime_dir", True)


def run_selfcheck(cfg):
    """All host checks against a HostConfig (duck-typed). A disabled
    host is not healthy-as-host: one failing host_config check, so
    `deskgw selfcheck` exit status means "host ready to arm"."""
    if cfg is None or not getattr(cfg, "enabled", False):
        return [_check("host_config", False, "HOST_DISABLED")]
    return [_check_desklib(), _check_pillow(), _check_binary_pin(cfg),
            _check_password_file(cfg), _check_runtime_dir(cfg)]


def health_of(checks):
    return {"ok": all(c["ok"] for c in checks), "checks": checks}
