"""U11 owner passkey page: enrollment, login, per-arm assertion
bound to mode/minutes/reason, live view, STOP. Adversarial:
replay, expiry, wrong origin/RP, missing UP/UV, changed arm
values, wrong credential, bad signature, sign-count rollback,
session-alone arm, agent bearer on the owner listener, pending
request granting nothing, STOP during CONNECTING/batch."""
import hashlib
import json
import os
import secrets
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from deskgw import PolicyError
from deskgw.ctl import CtlServer
from deskgw.http_api import LrApi, RateLimiter
from deskgw.owner_http import OwnerApi, OwnerConfig, OwnerService
from deskgw.tests.test_host import AUTH, HASH, arm_open, make
from deskgw import webauthn
from deskgw.webauthn import b64url_encode

ORIGIN = "https://phone.tail123.ts.net:8444"
RP_ID = "phone.tail123.ts.net"

# P-256 parameters for the fake authenticator (test-only signer).
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
      0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    slope = ((3 * x1 * x1 + _A) * pow(2 * y1, -1, _P) if p1 == p2
             else (y2 - y1) * pow(x2 - x1, -1, _P)) % _P
    x3 = (slope * slope - x1 - x2) % _P
    return x3, (slope * (x1 - x3) - y1) % _P


def _mul(k, point):
    result = None
    while k:
        if k & 1:
            result = _add(result, point)
        point = _add(point, point)
        k >>= 1
    return result


def _cbor(value):
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, dict):
        out = _cbor_head(5, len(value))
        for k, v in value.items():
            out += _cbor(k) + _cbor(v)
        return out
    raise TypeError(value)


def _cbor_head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 256:
        return bytes([(major << 5) | 24, value])
    return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")


def _der_int(value):
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
    return b"\x02" + bytes([len(raw)]) + raw


class FakeAuthenticator:
    def __init__(self, cred_id=b"phone-credential-1"):
        self.d = int.from_bytes(secrets.token_bytes(32), "big") % (_N - 1) + 1
        self.x, self.y = _mul(self.d, _G)
        self.cred_id = cred_id
        self.sign_count = 0

    def _client_data(self, kind, challenge_b64, origin=ORIGIN):
        return json.dumps(
            {"type": kind, "challenge": challenge_b64,
             "origin": origin, "crossOrigin": False},
            separators=(",", ":")).encode()

    def _auth_data(self, flags, rp_id=RP_ID, attested=False,
                   alg=-7):
        data = hashlib.sha256(rp_id.encode()).digest()
        data += bytes([flags])
        data += self.sign_count.to_bytes(4, "big")
        if attested:
            cose = {1: 2, 3: alg, -1: 1,
                    -2: self.x.to_bytes(32, "big"),
                    -3: self.y.to_bytes(32, "big")}
            data += b"\x00" * 16
            data += len(self.cred_id).to_bytes(2, "big")
            data += self.cred_id + _cbor(cose)
        return data

    def register(self, challenge_b64, origin=ORIGIN, rp_id=RP_ID,
                 flags=0x45, fmt="none", alg=-7):
        client = self._client_data(
            "webauthn.create", challenge_b64, origin)
        attestation = _cbor({
            "fmt": fmt, "attStmt": {},
            "authData": self._auth_data(flags, rp_id, True, alg)})
        return {"id": b64url_encode(self.cred_id),
                "rawId": b64url_encode(self.cred_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64url_encode(client),
                    "attestationObject": b64url_encode(attestation)}}

    def assert_(self, challenge_b64, origin=ORIGIN, rp_id=RP_ID,
                flags=0x05, cred_id=None, sign_count=None,
                tamper=False):
        if sign_count is None:
            self.sign_count += 1
            sign_count = self.sign_count
        saved, self.sign_count = self.sign_count, sign_count
        auth = self._auth_data(flags, rp_id)
        self.sign_count = saved
        client = self._client_data(
            "webauthn.get", challenge_b64, origin)
        # ES256 signs SHA256(authData || SHA256(clientDataJSON)).
        digest = hashlib.sha256(
            auth + hashlib.sha256(client).digest()).digest()
        z = int.from_bytes(digest, "big")
        while True:
            k = int.from_bytes(secrets.token_bytes(32), "big") \
                % (_N - 1) + 1
            r = _mul(k, _G)[0] % _N
            if r:
                s = pow(k, -1, _N) * (z + r * self.d) % _N
                if s:
                    break
        if tamper:
            s = s % (_N - 1) + 1
        body = _der_int(r) + _der_int(s)
        signature = b"\x30" + bytes([len(body)]) + body
        cid = cred_id or self.cred_id
        return {"id": b64url_encode(cid),
                "rawId": b64url_encode(cid),
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64url_encode(client),
                    "authenticatorData": b64url_encode(auth),
                    "signature": b64url_encode(signature)}}


@unittest.skipUnless(
    webauthn.cryptography_available(),
    "owner page fail-closed without python3-cryptography; "
    "run owner suite in a cryptography venv")
class OwnerFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.tmp.cleanup)
        self.gw, self.svc, self.adapters, self.clock = make()
        self.cred_file = os.path.join(self.tmp.name, "owner.json")
        cfg = OwnerConfig(enabled=True, origin=ORIGIN, rp_id=RP_ID,
                          credential_file=self.cred_file)
        self.owner = OwnerService(self.gw, cfg, clock=self.clock)
        self.api = OwnerApi(self.gw, self.owner)
        self.auth = FakeAuthenticator()
        self._peer = 0
        self.cookie = None
        self.csrf = None

    def call(self, method, path, doc=None, cookie=None, csrf=None,
             headers=None):
        self._peer += 1
        hdrs = {"Origin": ORIGIN, "Content-Type": "application/json"}
        if cookie:
            hdrs["Cookie"] = cookie
        if csrf:
            hdrs["X-CSRF-Token"] = csrf
        if headers:
            hdrs.update(headers)
        body = json.dumps(doc).encode() if doc is not None else b""
        code, _ctype, data, extra = self.api.handle(
            method, path, hdrs, body, peer=f"phone-{self._peer}")
        parsed = json.loads(data) if data.startswith(b"{") else data
        return code, parsed, extra

    def enroll(self):
        code = self.owner.begin_enroll()
        status, opts, _ = self.call(
            "POST", "/owner/enroll/options", {"code": code})
        self.assertEqual(status, 200, opts)
        self.assertEqual(opts["pubKeyCredParams"],
                         [{"type": "public-key", "alg": -7}])
        self.assertEqual(opts["attestation"], "none")
        self.assertEqual(
            opts["authenticatorSelection"]["userVerification"],
            "required")
        status, out, extra = self.call(
            "POST", "/owner/enroll",
            {"credential": self.auth.register(opts["challenge"])})
        self.assertEqual(status, 200, out)
        self.cookie = extra["Set-Cookie"].split(";")[0]
        self.csrf = out["csrf"]
        self.assertIn("HttpOnly", extra["Set-Cookie"])
        self.assertIn("Secure", extra["Set-Cookie"])
        self.assertIn("SameSite=Strict", extra["Set-Cookie"])
        return out

    def login(self):
        status, opts, _ = self.call("POST", "/owner/login/options", {})
        self.assertEqual(status, 200, opts)
        status, out, extra = self.call(
            "POST", "/owner/login",
            {"credential": self.auth.assert_(opts["challenge"])})
        self.assertEqual(status, 200, out)
        self.cookie = extra["Set-Cookie"].split(";")[0]
        self.csrf = out["csrf"]
        return out

    def arm(self, mode="control", minutes=15, reason="edits",
            submit=None, authenticator=None, cookie=None, csrf=None):
        body = {"mode": mode, "minutes": minutes, "reason": reason}
        status, opts, _ = self.call(
            "POST", "/owner/arm/options", body,
            cookie=cookie or self.cookie, csrf=csrf or self.csrf)
        self.assertEqual(status, 200, opts)
        assertion = (authenticator or self.auth).assert_(
            opts["challenge"])
        return self.call(
            "POST", "/owner/arm",
            {**(submit or body), "credential": assertion},
            cookie=cookie or self.cookie, csrf=csrf or self.csrf)


class TestEnrollLogin(OwnerFixture):
    def test_enroll_login_status_frame_stop(self):
        self.enroll()
        self.assertTrue(os.path.exists(self.cred_file))
        self.assertEqual(
            os.stat(self.cred_file).st_mode & 0o777, 0o600)
        status, out, _ = self.call(
            "GET", "/owner/status", cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertTrue(out["enrolled"])
        # Login again with a fresh assertion (new session).
        self.login()
        arm_open(self.gw, self.svc, mode="control")
        status, frame, _ = self.call(
            "GET", "/owner/frame", cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertTrue(frame.startswith(b"\xff\xd8"))
        # STOP: session alone is not enough, CSRF required.
        status, _, _ = self.call(
            "POST", "/owner/stop", {}, cookie=self.cookie)
        self.assertEqual(status, 403)
        self.assertTrue(self.gw.leases.active("host"))
        status, out, _ = self.call(
            "POST", "/owner/stop", {}, cookie=self.cookie,
            csrf=self.csrf)
        self.assertEqual((status, out["stopped"]), (200, True))
        self.assertFalse(self.gw.leases.active("host"))
        # Session idle expiry.
        self.clock.t += 901
        status, _, _ = self.call(
            "GET", "/owner/status", cookie=self.cookie)
        self.assertEqual(status, 401)

    def test_enroll_code_gates(self):
        # Wrong code, then expired code, then attempt cap.
        status, _, _ = self.call(
            "POST", "/owner/enroll/options", {"code": "wrong"})
        self.assertEqual(status, 401)
        code = self.owner.begin_enroll()
        self.clock.t += 601
        status, _, _ = self.call(
            "POST", "/owner/enroll/options", {"code": code})
        self.assertEqual(status, 401)
        self.clock.t -= 601
        code = self.owner.begin_enroll()
        for _ in range(6):
            self.call("POST", "/owner/enroll/options",
                      {"code": "wrong"})
        status, _, _ = self.call(
            "POST", "/owner/enroll/options", {"code": code})
        self.assertEqual(status, 401)  # burned by attempts
        self.assertFalse(self.owner.enrolled)

    def test_registration_adversarial(self):
        cases = [
            {"origin": "https://evil.example.com"},
            {"rp_id": "evil.example.com"},
            {"flags": 0x41},   # UP+AT, no UV
            {"flags": 0x44},   # UV+AT, no UP
            {"fmt": "packed"},
            {"alg": -257},
        ]
        for kw in cases:
            code = self.owner.begin_enroll()
            status, opts, _ = self.call(
                "POST", "/owner/enroll/options", {"code": code})
            self.assertEqual(status, 200)
            status, out, _ = self.call(
                "POST", "/owner/enroll",
                {"credential": self.auth.register(
                    opts["challenge"], **kw)})
            self.assertEqual(status, 401, (kw, out))
            self.assertFalse(self.owner.enrolled, kw)
        # Challenge bound to its code: issuing a new code kills a
        # ceremony started under the old one.
        code = self.owner.begin_enroll()
        status, opts, _ = self.call(
            "POST", "/owner/enroll/options", {"code": code})
        self.assertEqual(status, 200)
        self.owner.begin_enroll()
        status, _, _ = self.call(
            "POST", "/owner/enroll",
            {"credential": self.auth.register(opts["challenge"])})
        self.assertEqual(status, 401)
        self.assertFalse(self.owner.enrolled)
        # Replay: a used enroll challenge cannot register again.
        self.enroll()
        code = self.owner.begin_enroll()
        status, opts, _ = self.call(
            "POST", "/owner/enroll/options", {"code": code})
        cred = self.auth.register(opts["challenge"])
        status, _, _ = self.call(
            "POST", "/owner/enroll", {"credential": cred})
        self.assertEqual(status, 200)
        status, _, _ = self.call(
            "POST", "/owner/enroll", {"credential": cred})
        self.assertEqual(status, 401)

    def test_credential_persistence_and_corruption(self):
        self.enroll()
        cfg = OwnerConfig(enabled=True, origin=ORIGIN, rp_id=RP_ID,
                          credential_file=self.cred_file)
        gw2, svc2, _, clock2 = make()
        owner2 = OwnerService(gw2, cfg, clock=clock2)
        self.assertTrue(owner2.enrolled)
        os.chmod(self.cred_file, 0o644)
        with self.assertRaises(PolicyError):
            OwnerService(gw2, cfg, clock=clock2)
        os.chmod(self.cred_file, 0o600)
        with open(self.cred_file, "w") as f:
            f.write("{}")
        os.chmod(self.cred_file, 0o600)
        with self.assertRaises(PolicyError):
            OwnerService(gw2, cfg, clock=clock2)

    def test_bearer_invalid_and_origin_gate(self):
        self.enroll()
        # Agent bearer on the owner listener: refused outright,
        # even with a valid page session cookie alongside.
        status, out, _ = self.call(
            "GET", "/owner/status", cookie=self.cookie,
            headers=dict(AUTH))
        self.assertEqual((status, out["error"]),
                         (401, "BEARER_NOT_ACCEPTED"))
        status, _, _ = self.call(
            "POST", "/owner/stop", {}, cookie=self.cookie,
            csrf=self.csrf, headers=dict(AUTH))
        self.assertEqual(status, 401)
        # Wrong/missing HTTP Origin on POSTs.
        status, _, _ = self.call(
            "POST", "/owner/stop", {}, cookie=self.cookie,
            csrf=self.csrf,
            headers={"Origin": "https://evil.example.com"})
        self.assertEqual(status, 403)


class TestArm(OwnerFixture):
    def test_pending_request_grants_nothing_then_arm(self):
        self.enroll()
        agent = LrApi(self.gw, HASH,
                      lambda op, body, grant: (200, {"ok": True}),
                      rate_limiter=RateLimiter(rate=1000, burst=1000),
                      host=self.svc)
        code, _, body, _ = agent.handle(
            "POST", "/v1/session/request", AUTH,
            json.dumps({"mode": "control", "minutes": 15,
                        "reason": "edits"}).encode())
        self.assertEqual(code, 202)
        self.assertIsNone(self.gw.leases.get("host"))
        self.assertEqual(self.gw.sessions.get("host")["state"],
                         "CLOSED")
        # ctl pending + page status both show it.
        ctl = CtlServer(self.gw, "/tmp/unused.sock", [os.getuid()])
        pending = ctl.dispatch({"cmd": "pending"})["pending"]
        self.assertEqual(
            (pending["mode"], pending["minutes"], pending["reason"]),
            ("control", 15, "edits"))
        status, out, _ = self.call(
            "GET", "/owner/status", cookie=self.cookie)
        self.assertEqual(out["pending"]["reason"], "edits")
        # Arm exactly the pending values with a passkey assertion.
        status, out, _ = self.arm()
        self.assertEqual(status, 200, out)
        lease = self.gw.leases.get("host")
        self.assertEqual(lease["mode"], "control")
        self.assertEqual(lease["source"], "owner_page")
        self.assertIsNone(self.gw.pending_request())
        # Session alone cannot arm again / extend.
        status, _, _ = self.call(
            "POST", "/owner/arm",
            {"mode": "control", "minutes": 15, "reason": "edits"},
            cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 401)

    def test_arm_binding_adversarial(self):
        self.enroll()
        # Changed minutes/reason/mode vs the challenged triple.
        for submit in ({"mode": "control", "minutes": 60,
                        "reason": "edits"},
                       {"mode": "control", "minutes": 15,
                        "reason": "other"},
                       {"mode": "view", "minutes": 15,
                        "reason": "edits"}):
            status, out, _ = self.arm(submit=submit)
            self.assertEqual(status, 401, (submit, out))
            self.assertIsNone(self.gw.leases.get("host"))
        # Replay of a successful arm assertion.
        body = {"mode": "view", "minutes": 10, "reason": ""}
        status, opts, _ = self.call(
            "POST", "/owner/arm/options", body,
            cookie=self.cookie, csrf=self.csrf)
        assertion = self.auth.assert_(opts["challenge"])
        status, _, _ = self.call(
            "POST", "/owner/arm",
            {**body, "credential": assertion},
            cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 200)
        self.gw.stop_host(source="ctl")
        status, _, _ = self.call(
            "POST", "/owner/arm",
            {**body, "credential": assertion},
            cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 401)
        self.assertIsNone(self.gw.leases.get("host"))
        # Expired challenge.
        status, opts, _ = self.call(
            "POST", "/owner/arm/options", body,
            cookie=self.cookie, csrf=self.csrf)
        assertion = self.auth.assert_(opts["challenge"])
        self.clock.t += 121
        status, _, _ = self.call(
            "POST", "/owner/arm",
            {**body, "credential": assertion},
            cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 401)
        self.clock.t -= 121

    def test_assertion_adversarial(self):
        self.enroll()
        body = {"mode": "view", "minutes": 10, "reason": ""}
        other = FakeAuthenticator(cred_id=b"other-credential")
        cases = [
            {"origin": "https://evil.example.com"},
            {"rp_id": "evil.example.com"},
            {"flags": 0x01},  # UP only, no UV
            {"flags": 0x04},  # UV only, no UP
            {"tamper": True},
            {"cred_id": b"other-credential"},
        ]
        for kw in cases:
            status, opts, _ = self.call(
                "POST", "/owner/arm/options", body,
                cookie=self.cookie, csrf=self.csrf)
            self.assertEqual(status, 200)
            status, out, _ = self.call(
                "POST", "/owner/arm",
                {**body, "credential": self.auth.assert_(
                    opts["challenge"], **kw)},
                cookie=self.cookie, csrf=self.csrf)
            self.assertEqual(status, 401, (kw, out))
            self.assertIsNone(self.gw.leases.get("host"))
        # A different authenticator's key cannot arm.
        status, opts, _ = self.call(
            "POST", "/owner/arm/options", body,
            cookie=self.cookie, csrf=self.csrf)
        status, _, _ = self.call(
            "POST", "/owner/arm",
            {**body, "credential": other.assert_(opts["challenge"])},
            cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 401)
        # Sign-count rollback (cloned authenticator).
        status, out, _ = self.arm(mode="view", minutes=10, reason="")
        self.assertEqual(status, 200, out)
        self.gw.stop_host(source="ctl")
        status, opts, _ = self.call(
            "POST", "/owner/arm/options", body,
            cookie=self.cookie, csrf=self.csrf)
        status, _, _ = self.call(
            "POST", "/owner/arm",
            {**body, "credential": self.auth.assert_(
                opts["challenge"], sign_count=1)},
            cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 401)
        self.assertIsNone(self.gw.leases.get("host"))

    def test_arm_challenge_bound_to_session(self):
        self.enroll()
        first_cookie, first_csrf = self.cookie, self.csrf
        self.login()  # second session
        body = {"mode": "view", "minutes": 10, "reason": ""}
        status, opts, _ = self.call(
            "POST", "/owner/arm/options", body,
            cookie=first_cookie, csrf=first_csrf)
        self.assertEqual(status, 200)
        assertion = self.auth.assert_(opts["challenge"])
        # Same assertion, different page session: refused.
        status, _, _ = self.call(
            "POST", "/owner/arm",
            {**body, "credential": assertion},
            cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 401)
        self.assertIsNone(self.gw.leases.get("host"))

    def test_arm_rules_still_apply(self):
        self.enroll()
        # Control without reason / minutes over max: options refuse.
        for body in ({"mode": "control", "minutes": 15, "reason": ""},
                     {"mode": "view", "minutes": 61, "reason": ""},
                     {"mode": "admin", "minutes": 15, "reason": "x"}):
            status, _, _ = self.call(
                "POST", "/owner/arm/options", body,
                cookie=self.cookie, csrf=self.csrf)
            self.assertEqual(status, 403, body)
        # Already-armed lease: passkey arm cannot renew/upgrade.
        self.gw.leases.arm("host", 30, mode="view")
        status, out, _ = self.arm()
        self.assertEqual(status, 403, out)
        self.assertEqual(self.gw.leases.get("host")["mode"], "view")


class TestStopRaces(OwnerFixture):
    def test_stop_during_batch(self):
        self.enroll()
        arm_open(self.gw, self.svc, mode="control")
        shot = self.svc.screenshot()
        entered, release = threading.Event(), threading.Event()
        orig_click = self.adapters[0].click
        def blocking_click(x, y, button="left", count=1, **kw):
            entered.set()
            release.wait(timeout=5)
            orig_click(x, y, button, count)
        self.adapters[0].click = blocking_click
        result = {}
        def run_batch():
            result["out"] = self.svc.batch({
                "base_shot": shot.shot_id, "settle_ms": 0,
                "ops": [{"op": "click", "x": 5, "y": 5,
                         "button": "left", "count": 1},
                        {"op": "click", "x": 6, "y": 6,
                         "button": "left", "count": 1}]})
        thread = threading.Thread(target=run_batch)
        thread.start()
        self.assertTrue(entered.wait(timeout=5))
        status, out, _ = self.call(
            "POST", "/owner/stop", {}, cookie=self.cookie,
            csrf=self.csrf)
        self.assertEqual((status, out["stopped"]), (200, True))
        release.set()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertIsNone(self.gw.leases.get("host"))
        self.assertIn(result["out"]["error"],
                      ("STOPPED", "LEASE_EXPIRED"))

    def test_stop_during_connecting(self):
        self.enroll()
        self.gw.leases.arm("host", 30, "edits", mode="control")
        entered, release = threading.Event(), threading.Event()
        real_factory = self.svc._factory
        def blocking_factory(mode):
            adapter = real_factory(mode)
            orig_connect = adapter.connect
            def connect():
                entered.set()
                release.wait(timeout=5)
                orig_connect()
            adapter.connect = connect
            return adapter
        self.svc._factory = blocking_factory
        result = {}
        def run_open():
            try:
                result["out"] = self.svc.session_open()
            except Exception as e:
                result["error"] = getattr(e, "code", type(e).__name__)
        thread = threading.Thread(target=run_open)
        thread.start()
        self.assertTrue(entered.wait(timeout=5))
        self.assertEqual(
            self.gw.sessions.get("host")["state"], "CONNECTING")
        status, out, _ = self.call(
            "POST", "/owner/stop", {}, cookie=self.cookie,
            csrf=self.csrf)
        self.assertEqual(status, 200)
        release.set()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result.get("error"), "STOPPED")
        self.assertIsNone(self.gw.leases.get("host"))
        self.assertEqual(
            self.gw.sessions.get("host")["state"], "CLOSED")


class TestU11ReviewFixes(OwnerFixture):
    """U11 review major1-3 medium4-7 regressions."""

    def test_challenge_issued_before_reenroll_dies(self):
        self.enroll()
        status, opts, _ = self.call("POST", "/owner/login/options", {})
        self.assertEqual(status, 200)
        assertion = self.auth.assert_(opts["challenge"])
        # Re-enroll a different credential.
        other = FakeAuthenticator(cred_id=b"phone-credential-2")
        code = self.owner.begin_enroll()
        status, eopts, _ = self.call(
            "POST", "/owner/enroll/options", {"code": code})
        self.assertEqual(status, 200)
        status, _, _ = self.call(
            "POST", "/owner/enroll",
            {"credential": other.register(eopts["challenge"])})
        self.assertEqual(status, 200)
        # Old-credential login challenge/assertion: dead.
        status, _, _ = self.call(
            "POST", "/owner/login", {"credential": assertion})
        self.assertEqual(status, 401)

    def _swap_credential_during_verify(self):
        """Patch verify_assertion to simulate a re-enrollment
        commit landing mid-ceremony, then verify for real."""
        import unittest.mock as mock
        from deskgw import owner_http
        from deskgw.webauthn import Credential
        real = owner_http.verify_assertion
        owner = self.owner

        def swapping(**kw):
            with owner._lock:
                owner._credential = Credential(
                    b"replacement-credential",
                    owner._credential.x, owner._credential.y, 99)
                owner._credential_generation += 1
                owner._sessions.clear()
                owner._challenges.clear()
            return real(**kw)
        return mock.patch.object(
            owner_http, "verify_assertion", swapping)

    def test_generation_recheck_login_mid_ceremony(self):
        self.enroll()
        with open(self.cred_file) as f:
            before = f.read()
        status, opts, _ = self.call("POST", "/owner/login/options", {})
        assertion = self.auth.assert_(opts["challenge"])
        with self._swap_credential_during_verify():
            status, out, extra = self.call(
                "POST", "/owner/login", {"credential": assertion})
        self.assertEqual(status, 401, out)
        self.assertNotIn("Set-Cookie", extra)
        # Sign-count commit did not overwrite the replacement,
        # in memory or on disk.
        self.assertEqual(self.owner._credential.credential_id,
                         b"replacement-credential")
        with open(self.cred_file) as f:
            self.assertEqual(f.read(), before)

    def test_generation_recheck_arm_mid_ceremony(self):
        self.enroll()
        body = {"mode": "view", "minutes": 10, "reason": ""}
        status, opts, _ = self.call(
            "POST", "/owner/arm/options", body,
            cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 200)
        assertion = self.auth.assert_(opts["challenge"])
        with self._swap_credential_during_verify():
            status, out, _ = self.call(
                "POST", "/owner/arm",
                {**body, "credential": assertion},
                cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 401, out)
        self.assertIsNone(self.gw.leases.get("host"))

    def test_page_pending_confirm_and_stop_visible(self):
        status, page, _ = self.call("GET", "/")
        self.assertEqual(status, 200)
        page = page.decode()
        # Pending prefill never overwrites owner-edited fields.
        self.assertIn("armEdited", page)
        self.assertIn("key!==lastPending&&!armEdited", page)
        # Exact-value confirm before the passkey prompt.
        self.assertIn('confirm("Arm "+body.mode', page)
        self.assertIn("Reason: ", page)
        # STOP failure is visible, not a silent rejection.
        self.assertIn("STOP FAILED", page)
        self.assertIn('alert("STOP failed: "', page)

    def test_challenge_pools_are_per_purpose(self):
        self.enroll()
        for _ in range(8):  # fill the login pool
            status, _, _ = self.call(
                "POST", "/owner/login/options", {})
            self.assertEqual(status, 200)
        status, _, _ = self.call("POST", "/owner/login/options", {})
        self.assertEqual(status, 403)  # login pool full
        # Arm and enroll pools are untouched.
        status, _, _ = self.call(
            "POST", "/owner/arm/options",
            {"mode": "view", "minutes": 10, "reason": ""},
            cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 200)
        code = self.owner.begin_enroll()
        status, _, _ = self.call(
            "POST", "/owner/enroll/options", {"code": code})
        self.assertEqual(status, 200)

    def test_rate_buckets_are_per_purpose(self):
        self.enroll()
        hdrs = {"Origin": ORIGIN,
                "Content-Type": "application/json",
                "Cookie": self.cookie, "X-CSRF-Token": self.csrf}
        codes = []
        for _ in range(11):  # same peer: exhaust login bucket
            code, _, _, _ = self.api.handle(
                "POST", "/owner/login/options", hdrs, b"{}",
                peer="phone")
            codes.append(code)
        self.assertEqual(codes[-1], 429)
        # Arm bucket for the same peer still has budget.
        code, _, _, _ = self.api.handle(
            "POST", "/owner/arm/options", hdrs,
            json.dumps({"mode": "view", "minutes": 10,
                        "reason": ""}).encode(), peer="phone")
        self.assertEqual(code, 200)

    def test_sign_count_zero(self):
        self.enroll()  # stored count 0
        # Zero-on-zero (synced passkey) accepted repeatedly.
        for _ in range(2):
            status, opts, _ = self.call(
                "POST", "/owner/login/options", {})
            status, out, _ = self.call(
                "POST", "/owner/login",
                {"credential": self.auth.assert_(
                    opts["challenge"], sign_count=0)})
            self.assertEqual(status, 200, out)
        self.login()  # nonzero count now on record
        stored = self.owner._credential.sign_count
        self.assertGreater(stored, 0)
        # Presented zero after nonzero: regression, refused,
        # stored count not reset.
        status, opts, _ = self.call("POST", "/owner/login/options", {})
        status, out, _ = self.call(
            "POST", "/owner/login",
            {"credential": self.auth.assert_(
                opts["challenge"], sign_count=0)})
        self.assertEqual(status, 401, out)
        self.assertEqual(self.owner._credential.sign_count, stored)
        self.login()  # legitimate rising count still works

    def test_enroll_submission_burns_code(self):
        # Failed ceremony burns the code: a second ceremony
        # issued under it cannot register either.
        code = self.owner.begin_enroll()
        status, opts1, _ = self.call(
            "POST", "/owner/enroll/options", {"code": code})
        status, opts2, _ = self.call(
            "POST", "/owner/enroll/options", {"code": code})
        self.assertEqual((status, bool(opts1), bool(opts2)),
                         (200, True, True))
        status, _, _ = self.call(
            "POST", "/owner/enroll",
            {"credential": self.auth.register(
                opts1["challenge"],
                origin="https://evil.example.com")})
        self.assertEqual(status, 401)
        self.assertFalse(self.owner.enrolled)
        status, _, _ = self.call(
            "POST", "/owner/enroll",
            {"credential": self.auth.register(opts2["challenge"])})
        self.assertEqual(status, 401)
        self.assertFalse(self.owner.enrolled)
        # And the code itself no longer opens options.
        status, _, _ = self.call(
            "POST", "/owner/enroll/options", {"code": code})
        self.assertEqual(status, 401)


class TestOwnerStartupFailClosed(unittest.TestCase):
    """Medium7: enabled-but-unstartable owner page refuses
    startup (helper raises PolicyError; main audits + exits 1),
    including port collision / agent-port equality."""

    def _cfg(self, **owner):
        base = {"enabled": True, "origin": ORIGIN, "rp_id": RP_ID,
                "credential_file": "/tmp/deskgw-owner-startup.json"}
        base.update(owner)
        return {"owner": base}

    def test_enabled_requires_host_and_valid_config(self):
        from deskgw.__main__ import _configured_owner
        gw, _svc, _a, _clock = make()
        with self.assertRaises(PolicyError):
            _configured_owner(gw, self._cfg(), host_enabled=False)
        with self.assertRaises(PolicyError):
            _configured_owner(
                gw, self._cfg(origin="http://phone.tail123.ts.net"),
                host_enabled=True)
        # Disabled owner: no service, no refusal, host or not.
        self.assertIsNone(_configured_owner(
            gw, {"owner": {"enabled": False}}, host_enabled=False))
        self.assertIsNone(_configured_owner(
            gw, {}, host_enabled=True))

    def test_startup_refusal_audits_and_returns_1(self):
        from deskgw.__main__ import _owner_startup_refusal
        gw, _svc, _a, _clock = make()
        self.assertEqual(
            _owner_startup_refusal(gw, PolicyError("boom")), 1)

    @unittest.skipUnless(webauthn.cryptography_available(),
                         "needs cryptography")
    def test_port_collision_and_agent_port_equality(self):
        import socket
        from deskgw.__main__ import _bind_owner_server
        gw, _svc, _a, clock = make()
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            cfg = OwnerConfig(
                enabled=True, origin=ORIGIN, rp_id=RP_ID,
                credential_file=os.path.join(tmp, "owner.json"))
            owner = OwnerService(gw, cfg, clock=clock)
            with self.assertRaises(PolicyError):
                _bind_owner_server(gw, owner, cfg.port)
            squatter = socket.socket()
            squatter.bind(("127.0.0.1", 0))
            squatter.listen(1)
            try:
                owner.cfg = OwnerConfig(
                    enabled=True, origin=ORIGIN, rp_id=RP_ID,
                    port=squatter.getsockname()[1],
                    credential_file=cfg.credential_file)
                with self.assertRaises(PolicyError):
                    _bind_owner_server(gw, owner, 58791)
            finally:
                squatter.close()


if __name__ == "__main__":
    unittest.main()


class TestCryptographyFailClosed(unittest.TestCase):
    """ES256 fail-closed: missing cryptography = owner page off,
    no pure-Python fallback verify."""

    def test_missing_cryptography_refuses_owner_service(self):
        import unittest.mock as mock
        gw, _svc, _adapters, clock = make()
        cfg = OwnerConfig(enabled=True, origin=ORIGIN, rp_id=RP_ID,
                          credential_file="/tmp/deskgw-owner-x.json")
        with mock.patch("deskgw.owner_http.cryptography_available",
                        return_value=False):
            with self.assertRaises(PolicyError):
                OwnerService(gw, cfg, clock=clock)
        self.assertIsNone(getattr(gw, "owner", None))

    def test_verify_es256_raises_without_cryptography(self):
        import builtins
        import unittest.mock as mock
        auth = FakeAuthenticator()
        x = auth.x.to_bytes(32, "big")
        y = auth.y.to_bytes(32, "big")
        # A structurally valid DER signature (r=s=1): range/point
        # checks pass, then the missing library must fail closed.
        sig = b"\x30\x06\x02\x01\x01\x02\x01\x01"
        real_import = builtins.__import__

        def no_crypto(name, *a, **k):
            if name.startswith("cryptography"):
                raise ImportError("blocked for test")
            return real_import(name, *a, **k)
        with mock.patch("builtins.__import__", no_crypto):
            self.assertFalse(webauthn.cryptography_available())
            with self.assertRaises(webauthn.WebAuthnError):
                webauthn.verify_es256(x, y, sig, b"data")
