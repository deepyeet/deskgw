"""Owner phone page (U11): passkey arm, live view, STOP.

A SEPARATE listener (127.0.0.1:58792, tailscale serve 8444) from
the agent API: the agent port has no owner routes at all, and
the agent bearer is invalid here (an Authorization header is
refused outright). Network rule (owner, deployment): serve 8444
must be reachable only from the phone, never the PC -- synced
passkeys may exist in the PC browser the agent can drive.

Auth model:
- Enrollment is bootstrapped by a one-time code from
  `deskgwctl owner-enroll` (peer-uid socket), valid 10 minutes,
  single use, attempt-capped, stored hashed. The phone registers
  an ES256 passkey, user verification required, attestation none.
  One credential; re-enrollment replaces it.
- Login is a passkey assertion creating a 15-minute idle page
  session (HttpOnly/Secure/SameSite=Strict cookie + CSRF token).
  The session alone can view and STOP; it can NEVER arm.
- Every arm needs its own passkey assertion over a fresh
  single-use 2-minute challenge bound server-side to the exact
  mode/minutes/reason (and page session). Changed values, replay,
  expiry, wrong origin/RP, missing UV all fail. All LeaseManager
  rules and the host self-check gate still apply; audit records
  source=owner_page.
- STOP needs only the page session + CSRF and never queues
  behind the host op lock (works during CONNECTING and batches).
- Re-enrollment bumps a credential generation: challenges and
  sessions from the old credential die, and an assertion verified
  against a credential that was replaced mid-ceremony is refused
  at commit (it can neither grant nor overwrite the new record
  via a sign-count update).
- Challenges and auth rate limits are per-purpose pools
  (enroll/login/arm), so unauthenticated login spam cannot starve
  the owner's arm or enrollment. An enroll submission burns its
  one-time code atomically, success or failure.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from .core import PolicyError
from .host import HostError
from .webauthn import (Credential, WebAuthnError, b64url_decode,
                       b64url_encode, cryptography_available,
                       verify_assertion, verify_registration)

OWNER_PORT = 58792
ENROLL_CODE_TTL_S = 600
CHALLENGE_TTL_S = 120
SESSION_IDLE_S = 900
# Per-purpose challenge pools: login spam fills only its own.
MAX_CHALLENGES = {"enroll": 4, "login": 8, "arm": 8}
MAX_BODY = 65536
_HOSTNAME_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


@dataclass(frozen=True)
class OwnerConfig:
    enabled: bool = False
    origin: str = ""
    rp_id: str = ""
    port: int = OWNER_PORT
    credential_file: str = "/var/lib/deskgw/owner-passkey.json"

    @classmethod
    def from_dict(cls, doc):
        if doc is None or doc == {}:
            return cls(enabled=False)
        if not isinstance(doc, dict):
            raise PolicyError("owner must be an object")
        known = {f for f in cls.__dataclass_fields__}
        if set(doc) - known:
            raise PolicyError(
                f"owner unknown fields: {sorted(set(doc) - known)}")
        cfg = cls(**{k: doc[k] for k in doc})
        if not isinstance(cfg.enabled, bool):
            raise PolicyError("owner.enabled must be true or false")
        if not cfg.enabled:
            return cls(enabled=False)
        cfg.validate()
        return cfg

    def validate(self):
        if not isinstance(self.origin, str) \
                or not isinstance(self.rp_id, str) \
                or not isinstance(self.credential_file, str) \
                or not isinstance(self.port, int) \
                or isinstance(self.port, bool):
            raise PolicyError("owner config field types bad")
        u = urllib.parse.urlsplit(self.origin)
        if u.scheme != "https" or not u.hostname \
                or u.username or u.password or u.path not in ("", "/") \
                or u.query or u.fragment:
            raise PolicyError(
                "owner.origin must be https://host[:port]")
        try:
            _port = u.port
        except ValueError:
            raise PolicyError("owner.origin port bad") from None
        if self.rp_id != u.hostname or not _HOSTNAME_RE.match(self.rp_id):
            raise PolicyError(
                "owner.rp_id must equal the origin hostname")
        if self.origin != f"https://{u.netloc}":
            raise PolicyError("owner.origin must be exact, no path")
        if not 1 <= self.port <= 65535:
            raise PolicyError("owner.port bad")
        if not Path(self.credential_file).is_absolute():
            raise PolicyError("owner.credential_file must be absolute")
        return self


class OwnerService:
    """Passkey credential, enroll codes, challenges, page
    sessions. All state in memory except the credential record
    (public key only, 0600 file, atomic replace)."""

    def __init__(self, gateway, config, clock=time.time):
        if config.enabled and not cryptography_available():
            # ES256 fail-closed: no pure-Python fallback, so the
            # owner page stays off entirely (no enroll, no login,
            # no arm) until python3-cryptography is installed.
            raise PolicyError(
                "owner page disabled: python3-cryptography "
                "missing (ES256 fail-closed)")
        self.gw = gateway
        self.cfg = config
        self.clock = clock
        self._lock = threading.Lock()
        # Serializes arm grant vs credential replacement commit.
        self._arm_lock = threading.Lock()
        self._credential = self._load_credential()
        self._credential_generation = 0
        self._enroll = None  # {code_hash, expires, attempts}
        self._challenges = {}  # challenge bytes -> record
        self._sessions = {}  # sid -> {csrf, last_used}
        self.failures = 0
        gateway.owner = self

    @property
    def enabled(self):
        return bool(self.cfg.enabled)

    @property
    def enrolled(self):
        return self._credential is not None

    # -- credential persistence --------------------------------------
    def _load_credential(self):
        path = self.cfg.credential_file
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) \
                or stat.S_IMODE(st.st_mode) & 0o077 \
                or st.st_uid != os.geteuid() or st.st_size > 16384:
            raise PolicyError(
                "owner credential file must be regular 0600 "
                "euid-owned, no symlink")
        try:
            with open(path, "rb") as f:
                doc = json.loads(f.read().decode("utf-8"))
            if not isinstance(doc, dict) \
                    or set(doc) != {"rp_id", "credential"} \
                    or doc["rp_id"] != self.cfg.rp_id:
                raise WebAuthnError("bad credential file")
            return Credential.from_dict(doc["credential"])
        except Exception:
            raise PolicyError(
                "owner credential file unreadable/corrupt") from None

    def _persist_credential(self, credential):
        path = self.cfg.credential_file
        data = json.dumps(
            {"rp_id": self.cfg.rp_id,
             "credential": credential.public_dict()},
            sort_keys=True).encode() + b"\n"
        parent = os.path.dirname(path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, mode=0o700, exist_ok=True)
        tmp = f"{path}.tmp-{secrets.token_hex(6)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.replace(tmp, path)
            dir_fd = os.open(os.path.dirname(path) or ".",
                             os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # -- enrollment ----------------------------------------------------
    def begin_enroll(self):
        """One-time code for deskgwctl owner-enroll (10 minutes).
        Only its hash is kept; issuing a new code kills the old."""
        code = secrets.token_urlsafe(18)
        with self._lock:
            self._enroll = {
                "code_hash": hashlib.sha256(code.encode()).digest(),
                "expires": self.clock() + ENROLL_CODE_TTL_S,
                "attempts": 0}
        return code

    def _check_enroll_code(self, code):
        """Return the code hash on success, else None. Attempts
        (right or wrong) are capped; expiry clears the code."""
        with self._lock:
            enroll = self._enroll
            if enroll is None:
                return None
            if self.clock() >= enroll["expires"]:
                self._enroll = None
                return None
            if not isinstance(code, str) or len(code) > 128:
                return None
            enroll["attempts"] += 1
            if enroll["attempts"] > 5:
                self._enroll = None
                return None
            if hmac.compare_digest(
                    hashlib.sha256(code.encode()).digest(),
                    enroll["code_hash"]):
                return enroll["code_hash"]
            return None

    def _claim_enroll_code(self, code_hash):
        """Atomically burn the code if it is the live one. Called
        at enroll submission: success or failure, the code is
        spent, and a second ceremony issued under the same code
        can never also register (no concurrent-enroll race)."""
        with self._lock:
            enroll = self._enroll
            if enroll is None or not code_hash:
                return False
            if self.clock() >= enroll["expires"]:
                self._enroll = None
                return False
            if not hmac.compare_digest(code_hash,
                                       enroll["code_hash"]):
                return False
            self._enroll = None
            return True

    # -- challenges ------------------------------------------------------
    def _issue_challenge(self, purpose, binding=None, session_id=None,
                         generation=None):
        challenge = secrets.token_bytes(32)
        with self._lock:
            now = self.clock()
            self._challenges = {
                c: r for c, r in self._challenges.items()
                if now < r["expires"]}
            outstanding = sum(
                1 for r in self._challenges.values()
                if r["purpose"] == purpose)
            if outstanding >= MAX_CHALLENGES[purpose]:
                raise PolicyError(
                    f"too many outstanding {purpose} challenges")
            self._challenges[challenge] = {
                "purpose": purpose, "binding": binding or {},
                "session_id": session_id,
                "generation": (self._credential_generation
                               if generation is None else generation),
                "expires": now + CHALLENGE_TTL_S}
        return challenge

    def _take_challenge(self, client_data_json, purpose,
                        session_id=None):
        """Pop the challenge named in clientData (single use even
        on later verification failure) and return (challenge,
        binding). The full clientData checks run in webauthn."""
        try:
            doc = json.loads(client_data_json.decode("utf-8"))
            presented = b64url_decode(doc["challenge"], 64)
        except Exception:
            raise WebAuthnError("bad clientDataJSON") from None
        with self._lock:
            record = self._challenges.pop(presented, None)
            generation = self._credential_generation
        if record is None or self.clock() >= record["expires"] \
                or record["purpose"] != purpose \
                or record["session_id"] != session_id:
            raise WebAuthnError("challenge unknown/expired/replayed")
        # A challenge issued under a since-replaced credential is
        # dead even if it survived in the pool (enroll also clears
        # the pool; this is the belt to that braces). Enroll
        # challenges are exempt: replacing the credential is
        # their whole point, gated by the one-time code instead.
        if purpose != "enroll" \
                and record["generation"] != generation:
            raise WebAuthnError(
                "credential replaced since challenge issued")
        return presented, record["binding"]

    # -- sessions ----------------------------------------------------------
    def _new_session(self, generation=None):
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        with self._lock:
            if generation is not None \
                    and generation != self._credential_generation:
                raise WebAuthnError(
                    "credential replaced during ceremony")
            self._sessions[sid] = {"csrf": csrf,
                                   "last_used": self.clock()}
        return sid, csrf

    def _credential_snapshot(self):
        with self._lock:
            return self._credential_generation, self._credential

    def _check_generation(self, generation):
        with self._lock:
            if generation != self._credential_generation:
                raise WebAuthnError(
                    "credential replaced during ceremony")

    def session(self, cookie_header):
        sid = None
        for part in (cookie_header or "").split(";"):
            part = part.strip()
            if part.startswith("deskgw_owner="):
                sid = part[len("deskgw_owner="):]
        if not sid:
            return None, None
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None, None
            if self.clock() - s["last_used"] > SESSION_IDLE_S:
                del self._sessions[sid]
                return None, None
            s["last_used"] = self.clock()
            return sid, dict(s)

    def check_csrf(self, cookie_header, csrf):
        _sid, s = self.session(cookie_header)
        return bool(s and isinstance(csrf, str) and csrf
                    and hmac.compare_digest(csrf, s["csrf"]))

    def logout(self, cookie_header):
        sid, _s = self.session(cookie_header)
        if sid:
            with self._lock:
                self._sessions.pop(sid, None)

    @staticmethod
    def cookie_header(sid):
        return (f"deskgw_owner={sid}; HttpOnly; Secure; "
                f"SameSite=Strict; Path=/; Max-Age={SESSION_IDLE_S}")

    # -- ceremonies ---------------------------------------------------------
    def enroll_options(self, code):
        code_hash = self._check_enroll_code(code)
        if code_hash is None:
            self.failures += 1
            raise WebAuthnError("enroll code invalid/expired")
        # Challenge bound to this code: replacing/expiring the
        # code before submission kills the ceremony.
        challenge = self._issue_challenge(
            "enroll", binding={"enroll_code_hash":
                               code_hash.hex()})
        return {
            "challenge": b64url_encode(challenge),
            "rp": {"id": self.cfg.rp_id, "name": "deskgw"},
            "user": {"id": b64url_encode(b"deskgw-owner"),
                     "name": "owner", "displayName": "deskgw owner"},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {
                "residentKey": "preferred",
                "userVerification": "required"},
            "attestation": "none",
            "timeout": CHALLENGE_TTL_S * 1000,
            "excludeCredentials": []}

    def enroll(self, doc):
        cred_id, client_data, attestation = _credential_fields(
            doc, ("clientDataJSON", "attestationObject"))
        challenge, binding = self._take_challenge(
            client_data, "enroll")
        try:
            code_hash = bytes.fromhex(
                binding.get("enroll_code_hash", ""))
        except ValueError:
            code_hash = b""
        # Burn the code now, atomically: any failure below (bad
        # ceremony, audit, persist) spends it, and no second
        # ceremony under the same code can register.
        if not self._claim_enroll_code(code_hash):
            raise WebAuthnError("enroll code invalid/expired")
        credential = verify_registration(
            credential_id=cred_id, client_data_json=client_data,
            attestation_object=attestation, challenge=challenge,
            origin=self.cfg.origin, rp_id=self.cfg.rp_id)
        # Audit before the credential becomes usable (granting).
        self.gw.audit.append("owner_enroll", {
            "credential_id_sha256": hashlib.sha256(
                credential.credential_id).hexdigest()})
        # Commit under the arm lock so a lease cannot be granted
        # under the old credential after the new one lands, and
        # a sign-count persist cannot overwrite the new record.
        with self._arm_lock:
            with self._lock:
                self._persist_credential(credential)
                self._credential = credential
                self._credential_generation += 1
                generation = self._credential_generation
                # Old sessions and every outstanding challenge
                # (login/arm/enroll) die on re-enroll.
                self._sessions.clear()
                self._challenges.clear()
        return self._new_session(generation)

    def login_options(self):
        generation, credential = self._credential_snapshot()
        if credential is None:
            raise WebAuthnError("no passkey enrolled")
        challenge = self._issue_challenge(
            "login", generation=generation)
        return self._assertion_options(challenge, credential)

    def _assertion_options(self, challenge, credential):
        return {
            "challenge": b64url_encode(challenge),
            "rpId": self.cfg.rp_id,
            "allowCredentials": [{
                "type": "public-key",
                "id": b64url_encode(credential.credential_id)}],
            "userVerification": "required",
            "timeout": CHALLENGE_TTL_S * 1000}

    def _verify_assertion_doc(self, doc, purpose, session_id=None):
        """Verify an assertion and commit its sign count.
        Returns (binding, generation). The credential is
        snapshotted before verification and rechecked under the
        lock at commit: if re-enrollment replaced it mid-ceremony
        this refuses, grants nothing, and never persists the old
        record over the new one."""
        cred_id, client_data, auth_data, signature = \
            _credential_fields(
                doc, ("clientDataJSON", "authenticatorData",
                      "signature"))
        generation, credential = self._credential_snapshot()
        if credential is None:
            raise WebAuthnError("no passkey enrolled")
        challenge, binding = self._take_challenge(
            client_data, purpose, session_id=session_id)
        sign_count = verify_assertion(
            credential=credential, credential_id=cred_id,
            client_data_json=client_data,
            authenticator_data=auth_data, signature=signature,
            challenge=challenge, origin=self.cfg.origin,
            rp_id=self.cfg.rp_id)
        with self._lock:
            if generation != self._credential_generation \
                    or self._credential is None \
                    or not hmac.compare_digest(
                        self._credential.credential_id,
                        credential.credential_id):
                raise WebAuthnError(
                    "credential replaced during ceremony")
            current = self._credential
            # Clone detection: once a nonzero counter is on
            # record, every assertion must strictly rise --
            # a presented zero is a regression, not "no counter
            # support", and must never reset the stored count.
            # Zero-on-zero (synced passkeys) stays accepted.
            if current.sign_count \
                    and sign_count <= current.sign_count:
                raise WebAuthnError("sign count did not increase")
            if sign_count > current.sign_count:
                updated = Credential(
                    current.credential_id, current.x, current.y,
                    sign_count)
                self._persist_credential(updated)
                self._credential = updated
        return binding, generation, credential.credential_id

    def login(self, doc):
        _binding, generation, cred_id = \
            self._verify_assertion_doc(doc, "login")
        self._check_generation(generation)
        self.gw.audit.append("owner_login", {
            "credential_id_sha256": hashlib.sha256(
                cred_id).hexdigest()})
        # Final generation check is atomic with session creation.
        return self._new_session(generation)

    def arm_options(self, session_id, mode, minutes, reason):
        # Validate exactly as arm would, so the challenge binds
        # only armable values; the binding is the exact triple.
        if mode not in ("view", "control"):
            raise PolicyError("mode must be view or control")
        if not isinstance(minutes, int) \
                or isinstance(minutes, bool) \
                or not 1 <= minutes <= self.gw.leases.host_max_minutes:
            raise PolicyError("minutes out of range")
        if not isinstance(reason, str) or len(reason) > 200:
            raise PolicyError("reason max 200 chars")
        if mode == "control" and not reason.strip():
            raise PolicyError("control lease requires a reason")
        generation, credential = self._credential_snapshot()
        if credential is None:
            raise WebAuthnError("no passkey enrolled")
        challenge = self._issue_challenge(
            "arm", binding={"mode": mode, "minutes": minutes,
                            "reason": reason},
            session_id=session_id, generation=generation)
        return self._assertion_options(challenge, credential)

    def arm(self, session_id, doc):
        mode, minutes, reason = doc.get("mode"), doc.get("minutes"), \
            doc.get("reason", "")
        # Held across verify+grant: re-enrollment commit waits,
        # so the lease is granted under the credential that was
        # current at verification, never after its replacement.
        with self._arm_lock:
            binding, generation, _cred = \
                self._verify_assertion_doc(
                    doc.get("credential"), "arm",
                    session_id=session_id)
            if binding != {"mode": mode, "minutes": minutes,
                           "reason": reason}:
                raise WebAuthnError(
                    "arm values differ from the challenged values")
            self._check_generation(generation)
            with self._lock:
                live = session_id in self._sessions
            if not live:
                raise WebAuthnError("page session no longer live")
            lease = self.gw.arm_host(mode, minutes, reason,
                                     source="owner_page")
            self.gw.clear_pending()
            return lease


def _credential_fields(doc, response_fields):
    """Browser credential JSON -> decoded bytes, strict shapes.
    Returns (credential_id, *response field bytes in order)."""
    if not isinstance(doc, dict) or doc.get("type") != "public-key":
        raise WebAuthnError("bad credential")
    cred_id = b64url_decode(doc.get("id"), 1024)
    if "rawId" in doc and b64url_decode(doc["rawId"], 1024) != cred_id:
        raise WebAuthnError("credential id mismatch")
    response = doc.get("response")
    if not isinstance(response, dict):
        raise WebAuthnError("bad credential response")
    out = [cred_id]
    for field in response_fields:
        out.append(b64url_decode(response.get(field)))
    return out


class _RateLimiter:
    def __init__(self, rate, burst, clock=time.monotonic):
        self.rate, self.burst, self.clock = rate, burst, clock
        self._buckets = {}
        self._lock = threading.Lock()

    def allow(self, key):
        now = self.clock()
        with self._lock:
            tokens, last = self._buckets.get(
                key, (float(self.burst), now))
            tokens = min(self.burst,
                         tokens + (now - last) * self.rate)
            if tokens < 1:
                self._buckets[key] = (tokens, now)
                return False
            self._buckets[key] = (tokens - 1, now)
            return True


class OwnerApi:
    """Transport-independent owner handler, same shape as LrApi:
    handle(method, path, headers, body, peer) -> tuple."""

    def __init__(self, gateway, owner):
        self.gw = gateway
        self.owner = owner
        # Per-purpose buckets (peer is the tailscale-serve proxy,
        # so buckets are effectively global): login spam cannot
        # spend the arm or enroll budget.
        self._auth_rls = {
            purpose: _RateLimiter(rate=0.2, burst=10)
            for purpose in ("enroll", "login", "arm")}
        self._frame_rl = _RateLimiter(rate=2.0, burst=2)

    @staticmethod
    def _json(code, obj, extra=None):
        headers = {"Cache-Control": "no-store",
                   "X-Content-Type-Options": "nosniff",
                   "Referrer-Policy": "no-referrer",
                   "Content-Security-Policy":
                       "default-src 'self'; script-src 'unsafe-inline'; "
                       "style-src 'unsafe-inline'; img-src 'self' blob:; "
                       "frame-ancestors 'none'; base-uri 'none'"}
        if extra:
            headers.update(extra)
        return code, "application/json", json.dumps(
            obj, sort_keys=True, separators=(",", ":")).encode(), headers

    def handle(self, method, path, headers, body=b"", peer="unknown"):
        headers = {k.lower(): v for k, v in headers.items()}
        if not self.owner.enabled:
            return self._json(404, {"error": "OWNER_DISABLED"})
        # The agent bearer is invalid on this listener, full stop.
        if "authorization" in headers:
            return self._json(401, {"error": "BEARER_NOT_ACCEPTED"})
        if method == "GET" and path in ("/", "/owner/view"):
            return 200, "text/html; charset=utf-8", \
                _OWNER_PAGE.encode(), {
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                    "Content-Security-Policy":
                        "default-src 'self'; "
                        "script-src 'unsafe-inline'; "
                        "style-src 'unsafe-inline'; "
                        "img-src 'self' blob:; "
                        "frame-ancestors 'none'; base-uri 'none'"}
        if len(body) > MAX_BODY:
            return self._json(413, {"error": "BODY_TOO_LARGE"})
        doc = {}
        if method == "POST":
            # Same-origin browser POSTs only: Origin must be the
            # exact configured origin (CSRF + confused-deputy).
            if headers.get("origin") != self.owner.cfg.origin:
                return self._json(403, {"error": "BAD_ORIGIN"})
            if "application/json" not in headers.get(
                    "content-type", ""):
                return self._json(400, {"error": "BAD_CONTENT_TYPE"})
            try:
                doc = json.loads(body) if body else {}
                if not isinstance(doc, dict):
                    raise ValueError
            except ValueError:
                return self._json(400, {"error": "BAD_JSON"})
        cookie = headers.get("cookie", "")
        sid, session = self.owner.session(cookie)
        try:
            return self._dispatch(method, path, doc, headers, peer,
                                  sid, session)
        except WebAuthnError as e:
            self.owner.failures += 1
            if self.owner.failures % 10 == 0:
                try:
                    self.gw.audit.append("auth_failure", {
                        "count": self.owner.failures,
                        "surface": "owner"})
                except Exception:
                    pass
            return self._json(401, {"error": "UNAUTHORIZED",
                                    "detail": str(e)[:120]})
        except PolicyError as e:
            return self._json(403, {"error": "POLICY_DENIED",
                                    "detail": str(e)[:200]})
        except HostError as e:
            return self._json(e.status, {"error": e.code})
        except OSError:
            # Audit append / credential persist disk failure:
            # framed refusal, nothing granted on that path.
            return self._json(503, {"error": "STORAGE_UNAVAILABLE"})

    def _require_session(self, session):
        if session is None:
            raise WebAuthnError("page session required")

    def _require_csrf(self, headers, session):
        self._require_session(session)
        csrf = headers.get("x-csrf-token", "")
        if not csrf or not hmac.compare_digest(csrf, session["csrf"]):
            raise PolicyError("CSRF token required")

    def _dispatch(self, method, path, doc, headers, peer, sid,
                  session):
        owner = self.owner
        if path == "/owner/enroll/options" and method == "POST":
            if not self._auth_rls["enroll"].allow(peer):
                return self._json(429, {"error": "RATE_LIMITED"})
            return self._json(200, owner.enroll_options(
                doc.get("code", "")))
        if path == "/owner/enroll" and method == "POST":
            if not self._auth_rls["enroll"].allow(peer):
                return self._json(429, {"error": "RATE_LIMITED"})
            new_sid, csrf = owner.enroll(doc.get("credential"))
            return self._json(200, {"ok": True, "csrf": csrf}, {
                "Set-Cookie": owner.cookie_header(new_sid)})
        if path == "/owner/login/options" and method == "POST":
            if not self._auth_rls["login"].allow(peer):
                return self._json(429, {"error": "RATE_LIMITED"})
            return self._json(200, owner.login_options())
        if path == "/owner/login" and method == "POST":
            if not self._auth_rls["login"].allow(peer):
                return self._json(429, {"error": "RATE_LIMITED"})
            new_sid, csrf = owner.login(doc.get("credential"))
            return self._json(200, {"ok": True, "csrf": csrf}, {
                "Set-Cookie": owner.cookie_header(new_sid)})
        if path == "/owner/status" and method == "GET":
            self._require_session(session)
            host = self.gw.host
            return self._json(200, {
                "enrolled": owner.enrolled,
                "csrf": session["csrf"],
                "pending": self.gw.pending_request(),
                "host": host.status() if host is not None
                        else {"enabled": False}})
        if path == "/owner/frame" and method == "GET":
            self._require_session(session)
            if not self._frame_rl.allow(peer):
                return self._json(429, {"error": "RATE_LIMITED"})
            if self.gw.host is None:
                return self._json(409, {"error": "NO_ACTIVE_SESSION"})
            jpeg = self.gw.host.live_frame()
            return 200, "image/jpeg", jpeg, {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff"}
        if path == "/owner/arm/options" and method == "POST":
            self._require_csrf(headers, session)
            if not self._auth_rls["arm"].allow(peer):
                return self._json(429, {"error": "RATE_LIMITED"})
            return self._json(200, owner.arm_options(
                sid, doc.get("mode"), doc.get("minutes"),
                doc.get("reason", "")))
        if path == "/owner/arm" and method == "POST":
            self._require_csrf(headers, session)
            if not self._auth_rls["arm"].allow(peer):
                return self._json(429, {"error": "RATE_LIMITED"})
            lease = owner.arm(sid, doc)
            return self._json(200, {
                "ok": True, "lease_id": lease["lease_id"],
                "mode": lease.get("mode"),
                "expires": lease["expires"]})
        if path == "/owner/stop" and method == "POST":
            self._require_csrf(headers, session)
            stopped = self.gw.stop_host(source="owner_page")
            return self._json(200, {"ok": True, "stopped": stopped})
        if path == "/owner/logout" and method == "POST":
            self._require_csrf(headers, session)
            owner.logout(headers.get("cookie", ""))
            return self._json(200, {"ok": True})
        return self._json(404, {"error": "UNKNOWN_OP"})


_OWNER_PAGE = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>deskgw owner</title></head><body>
<h1>deskgw host session</h1>
<div id=enrollbox>
<p>First time: run <code>deskgwctl owner-enroll</code> on the Pi,
enter the one-time code, register this phone's passkey.</p>
<input id=code placeholder="enroll code" autocomplete=one-time-code>
<button id=enroll>Register passkey</button></div>
<div id=loginbox><button id=login>Log in with passkey</button></div>
<div id=main hidden>
<img id=frame alt="live view" style="max-width:100%">
<p id=st></p><p id=pending></p>
<label>Mode <select id=mode><option>view</option>
<option>control</option></select></label>
<label>Minutes <input id=minutes type=number value=30 min=1 max=480>
</label>
<label>Reason <input id=reason></label>
<button id=arm>Arm with passkey</button>
<button id=stop style="font-size:2em">STOP</button></div>
<script>
let csrf="",lastPending="",armEdited=false;
const b64uToBuf=s=>{s=s.replace(/-/g,"+").replace(/_/g,"/");
 while(s.length%4)s+="=";const b=atob(s),u=new Uint8Array(b.length);
 for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u.buffer};
const bufToB64u=b=>{const u=new Uint8Array(b);let s="";
 for(const c of u)s+=String.fromCharCode(c);
 return btoa(s).replace(/\\+/g,"-").replace(/\\//g,"_")
  .replace(/=+$/,"")};
async function post(path,body,headers={}){
 const r=await fetch(path,{method:"POST",
  headers:{"Content-Type":"application/json",...headers},
  body:JSON.stringify(body)});
 const data=await r.json().catch(()=>({}));
 if(!r.ok)throw new Error(data.error||r.status);
 return data}
function credJSON(cred){
 const r=cred.response,out={id:cred.id,rawId:bufToB64u(cred.rawId),
  type:cred.type,response:{clientDataJSON:
   bufToB64u(r.clientDataJSON)}};
 if(r.attestationObject)out.response.attestationObject=
  bufToB64u(r.attestationObject);
 if(r.authenticatorData)out.response.authenticatorData=
  bufToB64u(r.authenticatorData);
 if(r.signature)out.response.signature=bufToB64u(r.signature);
 if(r.userHandle)out.response.userHandle=bufToB64u(r.userHandle);
 return out}
function showMain(){document.getElementById("enrollbox").hidden=true;
 document.getElementById("loginbox").hidden=true;
 document.getElementById("main").hidden=false;tick();
 setInterval(tick,1000)}
document.getElementById("enroll").onclick=async()=>{
 try{
  const opts=await post("/owner/enroll/options",
   {code:document.getElementById("code").value.trim()});
  opts.challenge=b64uToBuf(opts.challenge);
  opts.user.id=b64uToBuf(opts.user.id);
  const cred=await navigator.credentials.create({publicKey:opts});
  csrf=(await post("/owner/enroll",
   {credential:credJSON(cred)})).csrf;
  showMain();
 }catch(e){alert("enroll failed: "+e.message)}};
async function assertWith(opts){
 opts.challenge=b64uToBuf(opts.challenge);
 for(const c of opts.allowCredentials||[])c.id=b64uToBuf(c.id);
 const cred=await navigator.credentials.get({publicKey:opts});
 return credJSON(cred)}
document.getElementById("login").onclick=async()=>{
 try{
  const opts=await post("/owner/login/options",{});
  csrf=(await post("/owner/login",
   {credential:await assertWith(opts)})).csrf;
  showMain();
 }catch(e){alert("login failed: "+e.message)}};
async function tick(){
 const r=await fetch("/owner/frame");
 if(r.ok)document.getElementById("frame").src=
  URL.createObjectURL(await r.blob());
 const s=await fetch("/owner/status");
 if(s.ok){const d=await s.json();csrf=d.csrf;
  document.getElementById("st").textContent=
   JSON.stringify(d.host);
  const p=d.pending;
  document.getElementById("pending").textContent=p?
   "Pending request: "+p.mode+" "+p.minutes+"m "+p.reason:"";
  const key=p?JSON.stringify([p.mode,p.minutes,p.reason]):"";
  // A (changed) pending request prefills only fields the owner
  // has not edited; it never overwrites their values. The
  // pending text above still shows what the agent asked for.
  if(p&&key!==lastPending&&!armEdited){
   document.getElementById("mode").value=p.mode;
   document.getElementById("minutes").value=p.minutes;
   document.getElementById("reason").value=p.reason}
  lastPending=key}}
for(const id of ["mode","minutes","reason"])
 document.getElementById(id).addEventListener("input",
  ()=>{armEdited=true});
document.getElementById("arm").onclick=async()=>{
 try{
  const body={mode:document.getElementById("mode").value,
   minutes:Number(document.getElementById("minutes").value),
   reason:document.getElementById("reason").value};
  // Confirm the exact values before the passkey prompt, so UV
  // is never a blind approval of changed/pending values.
  if(!confirm("Arm "+body.mode+" for "+body.minutes+
   " minutes?\nReason: "+(body.reason||"(none)")))return;
  const opts=await post("/owner/arm/options",body,
   {"X-CSRF-Token":csrf});
  await post("/owner/arm",
   {...body,credential:await assertWith(opts)},
   {"X-CSRF-Token":csrf});
  armEdited=false;tick();
 }catch(e){alert("arm failed: "+e.message)}};
document.getElementById("stop").onclick=async()=>{
 try{
  const r=await post("/owner/stop",{},{"X-CSRF-Token":csrf});
  if(!r.stopped)document.getElementById("st").textContent=
   "STOP: nothing was active";
 }catch(e){
  // STOP failure must be visible, never a silent rejection:
  // the session may still be live.
  document.getElementById("st").textContent=
   "STOP FAILED: "+e.message+" (session may still be active)";
  alert("STOP failed: "+e.message+
   " -- session may still be active");}
 tick()};
</script></body></html>"""
