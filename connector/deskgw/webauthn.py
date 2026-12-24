"""WebAuthn passkey verification (U11): ES256 only, no attestation.

Registration (fmt "none") and assertion verification for the
owner phone page. Checks, all fail-closed: clientData type,
exact challenge, exact origin, crossOrigin not true, RP id hash,
user-presence AND user-verification flags, credential id match,
COSE key is EC2/P-256/ES256 with an on-curve point, and the
ECDSA-SHA256 signature over authData || SHA256(clientDataJSON)
verified with python3-cryptography when available (the Pi
deployment installs it; see ansible apt list). A pure-Python
P-256 verify is the fallback where cryptography is absent
(public-key verification only; r/s range and on-curve checks are
identical), so the test suite exercises the same rules on the
Muse VM, which has no cryptography package.

CBOR decoding is a strict subset: definite lengths only, no
duplicate map keys, no trailing bytes, bounded sizes/depth.
Anything outside it is refused, never best-effort parsed.
"""
import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass

# NIST P-256 domain parameters.
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

MAX_CLIENT_DATA = 8192
MAX_AUTH_DATA = 8192
MAX_ATTESTATION = 65536
MAX_SIGNATURE = 512
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")


class WebAuthnError(Exception):
    """Verification failure. Message is a fixed reason, never
    attacker-controlled text."""


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text, max_len=MAX_ATTESTATION):
    if not isinstance(text, str) or not text \
            or len(text) > max_len * 2 or not _B64URL_RE.match(text):
        raise WebAuthnError("bad base64url")
    try:
        raw = base64.urlsafe_b64decode(
            text + "=" * (-len(text) % 4))
    except Exception:
        raise WebAuthnError("bad base64url") from None
    if len(raw) > max_len or b64url_encode(raw) != text.rstrip("="):
        raise WebAuthnError("bad base64url")
    return raw


@dataclass(frozen=True)
class Credential:
    credential_id: bytes
    x: bytes
    y: bytes
    sign_count: int = 0

    def public_dict(self):
        return {"credential_id": b64url_encode(self.credential_id),
                "x": b64url_encode(self.x),
                "y": b64url_encode(self.y),
                "sign_count": self.sign_count}

    @classmethod
    def from_dict(cls, doc):
        if not isinstance(doc, dict) \
                or set(doc) != {"credential_id", "x", "y", "sign_count"}:
            raise WebAuthnError("bad credential record")
        cred = cls(b64url_decode(doc["credential_id"], 1024),
                   b64url_decode(doc["x"], 64),
                   b64url_decode(doc["y"], 64),
                   doc["sign_count"])
        if not isinstance(cred.sign_count, int) \
                or isinstance(cred.sign_count, bool) \
                or not 0 <= cred.sign_count <= 0xFFFFFFFF \
                or not 1 <= len(cred.credential_id) <= 1024 \
                or len(cred.x) != 32 or len(cred.y) != 32:
            raise WebAuthnError("bad credential record")
        _check_point(cred.x, cred.y)
        return cred


def _check_point(x_bytes, y_bytes):
    x, y = int.from_bytes(x_bytes, "big"), int.from_bytes(y_bytes, "big")
    if not (1 <= x < _P and 1 <= y < _P) \
            or (y * y - (x * x * x + _A * x + _B)) % _P != 0:
        raise WebAuthnError("public key point not on P-256")
    return x, y


# -- strict CBOR subset ---------------------------------------------------

def _cbor_decode(data, pos=0, depth=0):
    if depth > 8 or pos >= len(data):
        raise WebAuthnError("bad CBOR")
    initial = data[pos]
    pos += 1
    major, info = initial >> 5, initial & 0x1F
    if info < 24:
        value = info
    elif info == 24:
        if pos >= len(data):
            raise WebAuthnError("bad CBOR")
        value = data[pos]
        pos += 1
        if value < 24:
            raise WebAuthnError("non-canonical CBOR")
    elif info == 25:
        if major == 7:  # float16: not in our subset
            raise WebAuthnError("bad CBOR")
        if pos + 2 > len(data):
            raise WebAuthnError("bad CBOR")
        value = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
    elif info == 26:
        if major == 7:
            raise WebAuthnError("bad CBOR")
        if pos + 4 > len(data):
            raise WebAuthnError("bad CBOR")
        value = int.from_bytes(data[pos:pos + 4], "big")
        pos += 4
    elif info == 27:
        if major == 7:
            raise WebAuthnError("bad CBOR")
        if pos + 8 > len(data):
            raise WebAuthnError("bad CBOR")
        value = int.from_bytes(data[pos:pos + 8], "big")
        pos += 8
    else:  # 28-30 reserved, 31 indefinite: refused
        raise WebAuthnError("bad CBOR")
    if major == 0:
        return value, pos
    if major == 1:
        return -1 - value, pos
    if major in (2, 3):
        if value > len(data) - pos:
            raise WebAuthnError("bad CBOR")
        raw = data[pos:pos + value]
        pos += value
        if major == 2:
            return raw, pos
        try:
            return raw.decode("utf-8"), pos
        except UnicodeDecodeError:
            raise WebAuthnError("bad CBOR") from None
    if major == 4:
        if value > 64:
            raise WebAuthnError("bad CBOR")
        out = []
        for _ in range(value):
            item, pos = _cbor_decode(data, pos, depth + 1)
            out.append(item)
        return out, pos
    if major == 5:
        if value > 64:
            raise WebAuthnError("bad CBOR")
        out = {}
        for _ in range(value):
            key, pos = _cbor_decode(data, pos, depth + 1)
            if not isinstance(key, (str, int)) or isinstance(key, bool) \
                    or key in out:
                raise WebAuthnError("bad CBOR map key")
            item, pos = _cbor_decode(data, pos, depth + 1)
            out[key] = item
        return out, pos
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info == 22:
            return None, pos
        raise WebAuthnError("bad CBOR")
    raise WebAuthnError("bad CBOR")  # major 6 tags: refused


def cbor_decode_exact(data):
    value, pos = _cbor_decode(data)
    if pos != len(data):
        raise WebAuthnError("trailing CBOR bytes")
    return value


# -- clientData / authData --------------------------------------------------

def _check_client_data(raw, expected_type, challenge, origin):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_CLIENT_DATA:
        raise WebAuthnError("bad clientDataJSON")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception:
        raise WebAuthnError("bad clientDataJSON") from None
    if not isinstance(doc, dict):
        raise WebAuthnError("bad clientDataJSON")
    if doc.get("type") != expected_type:
        raise WebAuthnError("wrong clientData type")
    presented = doc.get("challenge")
    if not isinstance(presented, str) or not hmac.compare_digest(
            presented, b64url_encode(challenge)):
        raise WebAuthnError("challenge mismatch")
    if doc.get("origin") != origin:
        raise WebAuthnError("origin mismatch")
    if doc.get("crossOrigin") not in (False, None):
        raise WebAuthnError("crossOrigin refused")
    return doc


def _parse_auth_data(raw, rp_id, require_attested=False):
    """(flags, sign_count, attested_credential_or_None, rest_offset).
    RP hash, UP and UV are verified here for both ceremonies."""
    if not isinstance(raw, bytes) \
            or not 37 <= len(raw) <= MAX_AUTH_DATA:
        raise WebAuthnError("bad authenticatorData")
    if not hmac.compare_digest(
            raw[:32], hashlib.sha256(rp_id.encode()).digest()):
        raise WebAuthnError("RP id hash mismatch")
    flags = raw[32]
    if not flags & 0x01:
        raise WebAuthnError("user presence flag missing")
    if not flags & 0x04:
        raise WebAuthnError("user verification flag missing")
    sign_count = int.from_bytes(raw[33:37], "big")
    pos = 37
    attested = None
    if flags & 0x40:  # AT: attested credential data
        if pos + 18 > len(raw):
            raise WebAuthnError("bad attested credential data")
        pos += 16  # aaguid
        cred_len = int.from_bytes(raw[pos:pos + 2], "big")
        pos += 2
        if not 1 <= cred_len <= 1024 or pos + cred_len > len(raw):
            raise WebAuthnError("bad attested credential data")
        cred_id = raw[pos:pos + cred_len]
        pos += cred_len
        cose, pos = _cbor_decode(raw, pos)
        attested = (cred_id, cose)
    elif require_attested:
        raise WebAuthnError("attested credential data missing")
    if flags & 0x80:  # ED: extensions CBOR must parse exactly
        _ext, pos = _cbor_decode(raw, pos)
    if pos != len(raw):
        raise WebAuthnError("trailing authenticatorData bytes")
    return flags, sign_count, attested


def _credential_from_cose(cred_id, cose, sign_count):
    if not isinstance(cose, dict):
        raise WebAuthnError("bad COSE key")
    # COSE_Key: 1=kty(2 EC2), 3=alg(-7 ES256), -1=crv(1 P-256),
    # -2=x, -3=y. No other algorithm/curve is accepted, ever.
    if cose.get(1) != 2 or cose.get(3) != -7 or cose.get(-1) != 1:
        raise WebAuthnError("COSE key is not ES256/P-256")
    x, y = cose.get(-2), cose.get(-3)
    if not isinstance(x, bytes) or not isinstance(y, bytes) \
            or len(x) != 32 or len(y) != 32:
        raise WebAuthnError("bad COSE coordinates")
    _check_point(x, y)
    return Credential(cred_id, x, y, sign_count)


def verify_registration(*, credential_id, client_data_json,
                        attestation_object, challenge, origin, rp_id):
    """fmt=none registration -> Credential. The one-time enroll
    code gate lives in owner_http; this verifies the ceremony."""
    _check_client_data(client_data_json, "webauthn.create",
                       challenge, origin)
    if not isinstance(attestation_object, bytes) \
            or not 1 <= len(attestation_object) <= MAX_ATTESTATION:
        raise WebAuthnError("bad attestationObject")
    doc = cbor_decode_exact(attestation_object)
    if not isinstance(doc, dict) \
            or set(doc) != {"fmt", "attStmt", "authData"}:
        raise WebAuthnError("bad attestationObject")
    if doc["fmt"] != "none" or doc["attStmt"] != {}:
        raise WebAuthnError("attestation must be none")
    _flags, sign_count, attested = _parse_auth_data(
        doc["authData"], rp_id, require_attested=True)
    cred_id, cose = attested
    if not hmac.compare_digest(cred_id, credential_id):
        raise WebAuthnError("credential id mismatch")
    return _credential_from_cose(cred_id, cose, sign_count)


# -- ES256 signature verification --------------------------------------------

def _der_int(raw, pos):
    if pos + 2 > len(raw) or raw[pos] != 0x02:
        raise WebAuthnError("bad signature encoding")
    length = raw[pos + 1]
    pos += 2
    if length == 0 or length & 0x80 or pos + length > len(raw):
        raise WebAuthnError("bad signature encoding")
    chunk = raw[pos:pos + length]
    if chunk[0] & 0x80 or (length > 1 and chunk[0] == 0
                           and not chunk[1] & 0x80):
        raise WebAuthnError("bad signature encoding")
    return int.from_bytes(chunk, "big"), pos + length


def _parse_der_signature(sig):
    if not isinstance(sig, bytes) or not 8 <= len(sig) <= MAX_SIGNATURE \
            or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise WebAuthnError("bad signature encoding")
    r, pos = _der_int(sig, 2)
    s, pos = _der_int(sig, pos)
    if pos != len(sig) or not (1 <= r < _N and 1 <= s < _N):
        raise WebAuthnError("bad signature values")
    return r, s


def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + _A) * pow(2 * y1, -1, _P) % _P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (slope * slope - x1 - x2) % _P
    return x3, (slope * (x1 - x3) - y1) % _P


def _ec_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return result


def _verify_es256_pure(x_bytes, y_bytes, signature, data):
    r, s = _parse_der_signature(signature)
    x, y = _check_point(x_bytes, y_bytes)
    z = int.from_bytes(hashlib.sha256(data).digest(), "big")
    w = pow(s, -1, _N)
    point = _ec_add(_ec_mul(z * w % _N, (_GX, _GY)),
                    _ec_mul(r * w % _N, (x, y)))
    if point is None or point[0] % _N != r:
        raise WebAuthnError("signature verification failed")


def cryptography_available():
    try:
        import cryptography  # noqa: F401
        return True
    except ImportError:
        return False


def verify_es256(x_bytes, y_bytes, signature, data):
    """ES256 verify via python3-cryptography when present (the
    deployed Pi), pure-Python P-256 otherwise. Both paths check
    the point and signature ranges first."""
    _check_point(x_bytes, y_bytes)
    _parse_der_signature(signature)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import (
            Prehashed)
    except ImportError:
        _verify_es256_pure(x_bytes, y_bytes, signature, data)
        return
    public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(x_bytes, "big"),
        int.from_bytes(y_bytes, "big"), ec.SECP256R1()).public_key()
    try:
        # data is authData||SHA256(clientData); ES256 signs its
        # SHA256, so verify the digest as prehashed.
        public.verify(signature, hashlib.sha256(data).digest(),
                      ec.ECDSA(Prehashed(hashes.SHA256())))
    except InvalidSignature:
        raise WebAuthnError(
            "signature verification failed") from None
    except Exception:
        raise WebAuthnError("signature verification failed") from None


def verify_assertion(*, credential, credential_id, client_data_json,
                     authenticator_data, signature, challenge,
                     origin, rp_id):
    """Assertion -> new sign_count. Caller enforces sign-count
    monotonicity and challenge single-use/binding."""
    _check_client_data(client_data_json, "webauthn.get",
                       challenge, origin)
    if not hmac.compare_digest(credential_id,
                               credential.credential_id):
        raise WebAuthnError("credential id mismatch")
    _flags, sign_count, attested = _parse_auth_data(
        authenticator_data, rp_id)
    if attested is not None:
        raise WebAuthnError("attested data in assertion refused")
    verify_es256(
        credential.x, credential.y, signature,
        authenticator_data
        + hashlib.sha256(client_data_json).digest())
    return sign_count
