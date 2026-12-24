"""U3 helper tests against an in-process fake gateway (transport injected).

Covers the chained-base contract: D2 (screen changed after the agent looked
-> STALE_VIEW, zero clicks), click = 2 requests, NO_BASE, failed post-shot
fetch clears base, auto-open once per lease then NEEDS_OPEN, BUSY/429 retry,
batch connection error never retried, aim/stats/trace, Lightroom commands,
install.py, and one regression test per earlier helper review finding
(proxy refusal, host allowlist/redirect refusal, /tmp-only --out, 0600 +
symlink refusal, client-side chord validation, black frame never a base,
region shot never a base).
"""
import contextlib, io, json, os, stat, sys, tempfile, unittest
from pathlib import Path

# Load by path under a private name: `import deskgw` must keep resolving to
# the gateway package, and putting client/ on sys.path would shadow it.
import importlib.util
_spec = importlib.util.spec_from_file_location(
    "deskgw_helper", Path(__file__).resolve().parents[1] / "deskgw.py")
deskgw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(deskgw)
Helper, HelperError = deskgw.Helper, deskgw.HelperError
StateStore, TransportError = deskgw.StateStore, deskgw.TransportError


def png_bytes(shade=200, size=(320, 200)):
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", size, (shade, shade, shade)).save(buf, "PNG")
    return buf.getvalue()


def jpeg_bytes(shade=200, size=(320, 200)):
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", size, (shade, shade, shade)).save(buf, "JPEG",
                                                       quality=70)
    return buf.getvalue()


class FakeGateway:
    """Minimal gateway semantics: shots pin (screen version, epoch); a
    batch whose base version/epoch is not current is STALE_VIEW and no
    input is delivered."""
    def __init__(self):
        self.lease_id = "lease1"
        self.state = "CLOSED"
        self.epoch = 0
        self.version = 1
        self.shots = {}
        self.counter = 0
        self.requests = []
        self.clicks = []
        self.typed = []
        self.opens = 0
        self.batches = 0
        self.busy_batch = 0
        self.rate_screenshot = 0
        self.fail_fetch = 0
        self.black = False
        self.conn_error_batch = False
        self.conn_error_all = False
        self.stale_then_new_lease_closed = False
        self.omit_lease_header = False
        self.api = 1            # set 2 for U6 one-request flow
        self.outcomes = {}      # batch_id -> outcome (api 2)
        self.drop_batch_response = False
        self.last_batch_body = None
        self.captures = 0

    def _shot(self, region=None):
        self.counter += 1
        sid = f"s_host_{self.counter:032x}"
        self.shots[sid] = (self.version, self.epoch)
        shade = 0 if self.black else 150 + (self.version % 8) * 10
        size = (region[2], region[3]) if region else (320, 200)
        return sid, png_bytes(shade, size)

    def _json(self, code, doc):
        return code, {}, json.dumps(doc).encode(), 0.001

    def _api_headers(self):
        return {"x-deskgw-api": "2"} if self.api >= 2 else {}

    def __call__(self, method, path, body=None, timeout=60,
                 headers=None, fresh=False):
        self.requests.append((method, path))
        if self.conn_error_all:
            raise TransportError("ConnectionResetError")
        body = body or {}
        if path == "/v1/session/status":
            return self._json(200, {"leases": {"leases": []}})
        if path == "/v1/host/status":
            doc = {"enabled": True, "state": self.state,
                   "epoch": self.epoch,
                   "lease": {"mode": "control", "lease_id": self.lease_id,
                             "seconds_remaining": 600}}
            if self.api >= 2:
                doc["api"] = 2
            code, _h, raw, dt = self._json(200, doc)
            return code, self._api_headers(), raw, dt
        if path.startswith("/v1/host/batch/") and method == "GET":
            outcome = self.outcomes.get(path.rsplit("/", 1)[1])
            if outcome is None:
                return self._json(404, {"error": "BATCH_NOT_FOUND"})
            return self._json(200, outcome)
        if path == "/v1/host/session":
            if body.get("action") == "open":
                self.opens += 1
                if self.state != "READY":
                    self.epoch += 1
                    self.state = "READY"
                return self._json(200, {"state": "READY",
                                        "epoch": self.epoch,
                                        "lease_id": self.lease_id,
                                        "mode": "control"})
            self.state = "CLOSED"
            return self._json(200, {"state": "CLOSED", "epoch": self.epoch})
        if path == "/v1/host/screenshot" and method == "POST":
            if body.get("of") is not None:
                if self.api < 2:
                    return self._json(400, {"error": "BAD_REQUEST"})
                if body["of"] not in self.shots:
                    return self._json(410, {"error": "SHOT_GONE"})
                sid, data = self._shot(body.get("region"))
                hdrs = {"x-shot-id": sid, "x-shot-sha256": "a" * 64,
                        "x-session-epoch": str(self.epoch),
                        **self._api_headers()}
                if not self.omit_lease_header:
                    hdrs["x-lease-id"] = self.lease_id
                return 200, hdrs, data, 0.001
            if self.rate_screenshot:
                self.rate_screenshot -= 1
                return self._json(429, {"error": "RATE_LIMITED"})
            if self.state != "READY":
                return self._json(409, {"error": "SESSION_NOT_READY"})
            self.captures += 1
            sid, data = self._shot(body.get("region"))
            if self.api >= 2 and not body.get("region") \
                    and (headers or {}).get("Accept") == "image/jpeg":
                shade = 0 if self.black else 150 + (self.version % 8) * 10
                data = jpeg_bytes(shade)
            hdrs = {"x-shot-id": sid, "x-shot-sha256": "a" * 64,
                    "x-session-epoch": str(self.epoch),
                    "server-timing": "total;dur=1.0",
                    **self._api_headers()}
            if not self.omit_lease_header:
                hdrs["x-lease-id"] = self.lease_id
            return 200, hdrs, data, 0.001
        if path.startswith("/v1/host/screenshot/"):
            if self.fail_fetch:
                self.fail_fetch -= 1
                return self._json(404, {"error": "SHOT_NOT_FOUND"})
            sid = path.rsplit("/", 1)[1]
            if sid not in self.shots:
                return self._json(404, {"error": "SHOT_NOT_FOUND"})
            version, epoch = self.shots[sid]
            shade = 0 if self.black else 150 + (version % 8) * 10
            headers = {"x-shot-id": sid, "x-session-epoch": str(epoch)}
            if not self.omit_lease_header:
                headers["x-lease-id"] = self.lease_id
            return 200, headers, png_bytes(shade), 0.001
        if path == "/v1/host/ack":
            self.shots.pop(body.get("shot_id"), None)
            return self._json(200, {"ok": True})
        if path == "/v1/host/batch":
            self.batches += 1
            self.last_batch_body = body
            if self.conn_error_batch:
                raise TransportError("ConnectionResetError")
            if self.busy_batch:
                self.busy_batch -= 1
                return self._json(409, {"error": "BUSY"})
            if self.state != "READY":
                return self._json(409, {"error": "SESSION_NOT_READY"})
            base = self.shots.get(body.get("base_shot"))
            if base != (self.version, self.epoch):
                if self.stale_then_new_lease_closed:
                    # Race: lease ended, a new lease was armed, session
                    # closed -- recovery must not auto-open it.
                    self.lease_id = "lease2"
                    self.state = "CLOSED"
                code, _h, raw, dt = self._json(409, {"error": "STALE_VIEW"})
                return code, {"x-lease-id": "lease1"}, raw, dt
            for op in body["ops"]:
                if op["op"] == "click":
                    self.clicks.append((op["x"], op["y"]))
                if op["op"] == "type":
                    self.typed.append(op["text"])
            self.version += 1
            sid, _data = self._shot()
            if self.api >= 2:
                batch_id = body.get("batch_id")
                if not batch_id:
                    return self._json(400, {"error": "BAD_BATCH"})
                if batch_id in self.outcomes:
                    return self._json(409, {
                        "error": "DUPLICATE_BATCH",
                        "outcome": self.outcomes[batch_id]})
                result = {"completed_ops": len(body["ops"]),
                          "error": None, "shot_id": sid,
                          "shot_sha256": "a" * 64, "epoch": self.epoch,
                          "op_index": None,
                          "op_ms": [1] * len(body["ops"]),
                          "batch_id": batch_id}
                self.outcomes[batch_id] = {
                    "batch_id": batch_id, "state": "done",
                    "completed_ops": len(body["ops"]), "error": None,
                    "epoch": self.epoch, "op_index": None,
                    "op_ms": [1] * len(body["ops"])}
                if self.drop_batch_response:
                    self.drop_batch_response = False
                    raise TransportError("ConnectionResetError")
                shade = 150 + (self.version % 8) * 10
                hdrs = {"x-deskgw-result": json.dumps(result),
                        "x-shot-id": sid,
                        "x-session-epoch": str(self.epoch),
                        "server-timing": "total;dur=1.0",
                        **self._api_headers()}
                if not self.omit_lease_header:
                    hdrs["x-lease-id"] = self.lease_id
                return 200, hdrs, jpeg_bytes(shade), 0.001
            code, _h, raw, dt = self._json(
                200, {"completed_ops": len(body["ops"]),
                      "error": None, "shot_id": sid})
            hdrs = {} if self.omit_lease_header else \
                {"x-lease-id": self.lease_id}
            return code, hdrs, raw, dt
        if path == "/v1/lr/status":
            return self._json(200, {"ok": True, "catalog": "test"})
        if path == "/v1/lr/search":
            return self._json(200, {"results": [{"id": 7}],
                                    "query": body.get("query")})
        if path.startswith("/v1/lr/preview/"):
            return 200, {"x-shot-id": "s_lr7"}, b"\xff\xd8\xff\xe0jpeg", 0.001
        if path == "/v1/lr/develop-plan":
            return self._json(200, {"plan_id": "plan1", "id": body["id"]})
        if path == "/v1/lr/apply":
            return self._json(200, {"receipt_id": "receipt1"})
        if path == "/v1/lr/restore":
            return self._json(200, {"ok": True})
        if path == "/v1/lr/export":
            return self._json(200, {"exported": body["ids"]})
        return self._json(404, {"error": "UNKNOWN_OP"})


class HelperTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="deskgw-u3-", dir="/tmp")
        self.gw = FakeGateway()
        self.sleeps = []
        self.helper = self.make_helper()

    def make_helper(self, session="default"):
        return Helper(transport=self.gw,
                      state=StateStore(session=session, root=self.root),
                      sleep=self.sleeps.append)

    def run_main(self, argv, helper=None):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = deskgw.main(argv, helper=helper or self.helper)
        return code, json.loads(buf.getvalue())

    def look(self):
        return self.helper.screenshot()

    # -- chained base ------------------------------------------------------
    def test_d2_changed_screen_is_stale_with_zero_clicks(self):
        info = self.look()                     # agent sees version 1
        self.gw.version += 1                   # screen changes completely
        with self.assertRaises(HelperError) as cm:
            self.helper.click(10, 10)
        self.assertEqual(cm.exception.error, "STALE_VIEW")
        self.assertEqual(self.gw.clicks, [])   # zero input delivered
        self.assertEqual(self.gw.batches, 1)   # never resent
        # New shot returned with the error and stored as the next base.
        self.assertTrue(cm.exception.extra["path"])
        self.assertEqual(self.helper.state.load()["shot_id"],
                         cm.exception.extra["shot_id"])
        self.assertNotEqual(cm.exception.extra["shot_id"], info["shot_id"])
        # Re-planned click on the recovered base succeeds and chains.
        out = self.helper.click(10, 10)
        self.assertEqual(self.gw.clicks, [(10, 10)])
        self.assertEqual(self.helper.state.load()["shot_id"], out["shot_id"])

    def test_click_makes_two_requests_not_four(self):
        self.look()
        before = len(self.gw.requests)
        self.helper.click(5, 5)
        self.assertEqual(len(self.gw.requests) - before, 2)  # batch+fetch
        paths = [p for _m, p in self.gw.requests[before:]]
        self.assertEqual(paths[0], "/v1/host/batch")
        self.assertTrue(paths[1].startswith("/v1/host/screenshot/"))
        # Chained: a second click needs no screenshot either.
        before = len(self.gw.requests)
        self.helper.key("ctrl+l")
        self.assertEqual(len(self.gw.requests) - before, 2)

    def test_no_base_refuses_with_zero_requests(self):
        code, doc = self.run_main(["click", "1", "2"])
        self.assertEqual(code, 1)
        self.assertEqual(doc["error"], "NO_BASE")
        self.assertEqual(self.gw.requests, [])
        for argv in (["key", "esc"], ["type", "hi"],
                     ["batch", "--ops", '[{"op":"move","x":1,"y":1}]']):
            code, doc = self.run_main(argv)
            self.assertEqual(doc["error"], "NO_BASE", argv)
        self.assertEqual(self.gw.requests, [])

    def test_explicit_base_shot_still_works_and_chains(self):
        info = self.look()
        other = self.make_helper("other")
        out = other.click(3, 3, base_shot=info["shot_id"])
        self.assertEqual(other.state.load()["shot_id"], out["shot_id"])

    def test_failed_post_shot_fetch_clears_base(self):
        self.look()
        self.gw.fail_fetch = 1
        with self.assertRaises(HelperError) as cm:
            self.helper.click(1, 1)
        self.assertEqual(cm.exception.error, "POST_SHOT_FETCH_FAILED")
        self.assertIsNone(self.helper.state.load()["shot_id"])
        code, doc = self.run_main(["click", "1", "1"])
        self.assertEqual(doc["error"], "NO_BASE")

    def test_sessions_have_separate_bases(self):
        self.look()
        other = self.make_helper("second-agent")
        with self.assertRaises(HelperError) as cm:
            other.click(1, 1)
        self.assertEqual(cm.exception.error, "NO_BASE")

    # -- auto-open once per lease -------------------------------------------
    def test_second_auto_open_in_one_lease_needs_open(self):
        self.look()
        self.assertEqual(self.gw.opens, 1)
        self.helper.close()
        with self.assertRaises(HelperError) as cm:
            self.helper.screenshot()
        self.assertEqual(cm.exception.error, "NEEDS_OPEN")
        self.assertEqual(self.gw.opens, 1)     # did not silently reopen
        self.helper.open()                     # explicit open is the way
        self.assertEqual(self.gw.opens, 2)
        self.look()
        self.helper.close()
        with self.assertRaises(HelperError) as cm:
            self.helper.screenshot()
        self.assertEqual(cm.exception.error, "NEEDS_OPEN")

    def test_new_lease_auto_opens_again(self):
        self.look()
        self.helper.close()
        self.gw.lease_id = "lease2"
        self.look()
        self.assertEqual(self.gw.opens, 2)
        self.assertEqual(self.helper.state.load()["opened_lease"], "lease2")

    def test_batch_never_auto_opens(self):
        self.look()
        self.helper.close()
        # Base was cleared by close; even with an explicit base, a batch
        # against a closed session surfaces the error, opening nothing.
        info_shot = "s_host_" + "0" * 31 + "1"
        with self.assertRaises(HelperError):
            self.helper.click(1, 1, base_shot=info_shot)
        self.assertEqual(self.gw.opens, 1)

    # -- retries / connection errors ------------------------------------------
    def test_busy_batch_never_retried_safe_requests_retried(self):
        # U5/U6 review: generic retry is safe-requests only. A BUSY
        # batch surfaces at once (never replayed); a 429 screenshot
        # (refused before capture) still retries with backoff.
        self.look()
        self.gw.busy_batch = 2
        with self.assertRaises(HelperError) as cm:
            self.helper.click(1, 1)
        self.assertEqual(cm.exception.error, "BUSY")
        self.assertEqual(self.gw.batches, 1)
        self.assertEqual(self.gw.clicks, [])
        self.gw.rate_screenshot = 2
        self.look()
        self.assertTrue(self.sleeps)  # backoff happened

    def test_busy_exhaustion_surfaces_error(self):
        self.look()
        self.gw.rate_screenshot = 10
        with self.assertRaises(HelperError) as cm:
            self.look()
        self.assertEqual(cm.exception.error, "RATE_LIMITED")

    def test_batch_connection_error_never_retried_and_clears_base(self):
        self.look()
        self.gw.conn_error_batch = True
        with self.assertRaises(HelperError) as cm:
            self.helper.click(1, 1)
        self.assertEqual(cm.exception.error, "CONNECTION_ERROR")
        self.assertTrue(cm.exception.extra["outcome_unknown"])
        self.assertEqual(self.gw.batches, 1)
        self.assertIsNone(self.helper.state.load()["shot_id"])

    # -- aim / stats / trace -----------------------------------------------------
    def test_aim_is_local_crop_with_crosshair(self):
        self.look()
        before = len(self.gw.requests)
        out = self.helper.aim(100, 80, size=160)
        self.assertEqual(len(self.gw.requests), before)  # no capture/input
        self.assertEqual(out["dimensions"], [160, 160])
        self.assertEqual(out["origin"], [20, 0])
        self.assertEqual(oct(os.stat(out["path"]).st_mode)[-3:], "600")
        from PIL import Image
        im = Image.open(out["path"]).convert("RGB")
        cx, cy = out["crosshair"]
        self.assertEqual(im.getpixel((cx, cy)), (255, 0, 0))
        # Base unchanged.
        self.assertEqual(self.helper.state.load()["shot_id"], out["shot_id"])

    def test_trace_never_contains_typed_text_or_coords(self):
        self.look()
        code, _doc = self.run_main(["type", "secret-typed-text"])
        self.assertEqual(code, 0)
        trace = Path(self.helper.state.trace_path).read_text()
        self.assertNotIn("secret-typed-text", trace)
        self.assertNotIn("320", trace)
        rec = [json.loads(l) for l in trace.splitlines()][-1]
        self.assertEqual(rec["cmd"], "type")
        self.assertIsNone(rec["error"])
        stats = self.helper.stats()["stats"]
        self.assertEqual(stats["type"]["count"], 1)
        self.assertIn("p50_s", stats["type"])
        self.assertIn("p95_s", stats["type"])

    # -- Lightroom ----------------------------------------------------------------
    def test_lightroom_commands(self):
        self.assertTrue(self.helper.lr("status")["ok"])
        self.assertEqual(self.helper.lr("search", ("beach",))["query"],
                         "beach")
        prev = self.helper.lr("preview", ("7",))
        self.assertTrue(Path(prev["path"]).exists())
        self.assertEqual(oct(os.stat(prev["path"]).st_mode)[-3:], "600")
        settings = Path(self.root) / "settings.json"
        settings.write_text(json.dumps({"Exposure2012": 0.5}))
        plan = self.helper.lr("plan", ("7", str(settings)))
        self.assertEqual(plan["plan_id"], "plan1")
        self.assertEqual(self.helper.lr("apply", ("plan1",))["receipt_id"],
                         "receipt1")
        self.assertTrue(self.helper.lr("restore", ("receipt1",))["ok"])
        self.assertEqual(self.helper.lr("export", ("7", "8"))["exported"],
                         [7, 8])
        before = len(self.gw.requests)
        for cmd, args in (("preview", ("/etc/passwd",)),
                          ("export", tuple(str(i) for i in range(21)))):
            with self.assertRaises(HelperError):
                self.helper.lr(cmd, args)
        self.assertEqual(len(self.gw.requests), before)  # refused locally

    # -- state file hygiene ---------------------------------------------------------
    def test_state_dir_and_file_modes_and_symlink_refusal(self):
        self.look()
        store = self.helper.state
        self.assertEqual(oct(os.stat(store.dir).st_mode)[-3:], "700")
        self.assertEqual(oct(os.stat(store.path).st_mode)[-3:], "600")
        doc = json.loads(Path(store.path).read_text())
        self.assertEqual(set(doc), {"shot_id", "epoch", "image_path",
                                    "opened_lease", "api"})
        os.unlink(store.path)
        os.symlink("/tmp", store.path)
        with self.assertRaises(HelperError) as cm:
            store.load()
        self.assertEqual(cm.exception.error, "STATE_REFUSED")
        with self.assertRaises(HelperError):
            store.save({"shot_id": None})

    def test_ack_of_base_clears_it(self):
        info = self.look()
        self.helper.ack(info["shot_id"])
        self.assertIsNone(self.helper.state.load()["shot_id"])

    def test_bench_does_not_clobber_base(self):
        info = self.look()
        out = self.helper.bench(shots=1)
        self.assertEqual(len(out["bench"]), 3)
        self.assertEqual(self.helper.state.load()["shot_id"], info["shot_id"])
        self.helper.click(2, 2)  # chained base still valid

    # -- regression tests for the 7 earlier review findings -------------------------
    def test_regression_no_proxy_refused(self):
        transport = deskgw.HttpTransport()
        old = {k: os.environ.pop(k, None)
               for k in ("HTTPS_PROXY", "https_proxy")}
        try:
            with self.assertRaises(HelperError) as cm:
                transport("GET", "/v1/session/status")
            self.assertEqual(cm.exception.error, "NO_PROXY")
        finally:
            for k, v in old.items():
                if v is not None:
                    os.environ[k] = v

    def test_regression_host_allowlist_and_redirect_refused(self):
        with self.assertRaises(HelperError) as cm:
            deskgw.HttpTransport(base="https://evil.example.com:8443")
        self.assertEqual(cm.exception.error, "HOST_NOT_ALLOWED")
        with self.assertRaises(RuntimeError):
            deskgw.NoRedirect().redirect_request(None, None, 302, "", {},
                                                 "https://evil.example.com/")

    def test_regression_out_must_be_under_tmp(self):
        with self.assertRaises(HelperError) as cm:
            self.helper.screenshot(out="/home/user/shot.png")
        self.assertEqual(cm.exception.error, "BAD_OUT")
        self.assertEqual(self.gw.requests, [])

    def test_regression_shot_0600_and_symlink_out_refused(self):
        info = self.look()
        self.assertEqual(oct(os.stat(info["path"]).st_mode)[-3:], "600")
        link = os.path.join("/tmp", f"deskgw-link-{os.getpid()}.png")
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink("/tmp/deskgw-target.png", link)
        try:
            with self.assertRaises(HelperError):
                self.helper.screenshot(out=link)
        finally:
            os.unlink(link)

    def test_regression_bad_chord_and_control_text_refused_locally(self):
        self.look()
        before = len(self.gw.requests)
        for argv in (["key", "win+r"], ["key", "foo"], ["key", "ctrl+ctrl"],
                     ["type", "bad\x1btext"]):
            code, doc = self.run_main(argv)
            self.assertEqual(code, 1, argv)
            self.assertIn(doc["error"], ("BAD_CHORD", "BAD_TYPE_TEXT"))
        self.assertEqual(len(self.gw.requests), before)  # nothing sent
        self.assertEqual(self.gw.clicks, [])

    def test_regression_black_frame_never_becomes_base(self):
        self.gw.black = True
        info = self.helper.screenshot()
        self.assertTrue(info["black_frame"])
        self.assertFalse(info["base_stored"])
        self.assertIsNone(self.helper.state.load()["shot_id"])
        code, doc = self.run_main(["click", "1", "1"])
        self.assertEqual(doc["error"], "NO_BASE")

    def test_regression_region_shot_never_replaces_base(self):
        info = self.look()
        region = self.helper.screenshot(region=[0, 0, 80, 50])
        self.assertFalse(region["base_stored"])
        self.assertEqual(self.helper.state.load()["shot_id"], info["shot_id"])
        self.helper.click(4, 4)  # full-shot base still chains


    def test_ctrl_alt_delete_and_unknown_fields_refused_locally(self):
        self.look()
        before = len(self.gw.requests)
        for argv in (["key", "ctrl+alt+delete"],
                     ["batch", "--ops",
                      '[{"op":"click","x":1,"y":1,"shell":true}]'],
                     ["batch", "--ops", '[{"op":"click","x":"1","y":1}]']):
            code, doc = self.run_main(argv)
            self.assertEqual(code, 1, argv)
        self.assertEqual(len(self.gw.requests), before)

    def test_dark_region_is_not_reshot(self):
        self.look()
        self.gw.black = True
        region = self.helper.screenshot(region=[0, 0, 80, 50])
        self.assertEqual(region["attempts"], 1)
        self.assertTrue(region["black_frame"])


class U8VocabTest(unittest.TestCase):
    """U8 helper parity: new keys, alt+f4 refused locally, mods/
    steps/expect normalization, unknown optional fields refused."""
    def test_normalize_u8_ops(self):
        ops = deskgw.normalize_ops([
            {"op": "click", "x": 1, "y": 2, "mods": ["ctrl", "shift"]},
            {"op": "click", "x": 1, "y": 2, "mods": []},
            {"op": "drag", "x": 1, "y": 2, "x2": 3, "y2": 4,
             "mods": ["alt"], "steps": 5},
            {"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10},
            {"op": "key", "chord": "ctrl+f5"},
            {"op": "key", "chord": "insert"},
            {"op": "key", "chord": "shift+semicolon"}])
        self.assertEqual(ops[0]["mods"], ["ctrl", "shift"])
        self.assertNotIn("mods", ops[1])  # empty dropped
        self.assertEqual((ops[2]["mods"], ops[2]["steps"]),
                         (["alt"], 5))
        self.assertEqual((ops[3]["max_diff_pct"], ops[3]["timeout_ms"]),
                         (1, 5000))
    def test_normalize_u8_refusals(self):
        bad = [
            [{"op": "key", "chord": "alt+f4"}],
            [{"op": "key", "chord": "win+r"}],
            [{"op": "click", "x": 1, "y": 1, "mods": ["ctrl", "ctrl"]}],
            [{"op": "click", "x": 1, "y": 1, "mods": ["win"]}],
            [{"op": "click", "x": 1, "y": 1, "foo": 1}],
            [{"op": "drag", "x": 1, "y": 1, "x2": 2, "y2": 2,
              "steps": 51}],
            [{"op": "expect", "x": 1590, "y": 0, "w": 20, "h": 10}],
            [{"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10,
              "max_diff_pct": 101}],
            [{"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10,
              "shot": "nope"}],
            [{"op": "expect", "x": 0, "y": 0, "w": 10, "h": 10,
              "foo": 1}],
        ]
        for ops in bad:
            with self.assertRaises(HelperError, msg=str(ops)):
                deskgw.normalize_ops(ops)


class U3ReviewFixesTest(unittest.TestCase):
    setUp = HelperTest.setUp
    make_helper = HelperTest.make_helper
    run_main = HelperTest.run_main
    look = HelperTest.look
    """Review findings 1-5: pre-open tracking, STALE recovery
    auto_open=False, TransportError JSON everywhere, do-not-resend
    payload, client validation parity."""

    # 1: pre-open tracking
    def test_preopened_session_counts_as_the_once_open(self):
        self.gw.state = "READY"      # opened by owner/another helper
        self.gw.epoch = 1
        self.look()
        self.assertEqual(self.gw.opens, 0)  # we never opened it
        self.assertEqual(self.helper.state.load()["opened_lease"], "lease1")
        self.gw.state = "CLOSED"     # later close (idle/owner)
        with self.assertRaises(HelperError) as cm:
            self.helper.screenshot()
        self.assertEqual(cm.exception.error, "NEEDS_OPEN")
        self.assertEqual(self.gw.opens, 0)  # no silent re-open

    def test_preopen_new_lease_after_old_lease_recorded(self):
        self.look()                  # auto-open lease1, recorded
        self.helper.close()
        self.gw.lease_id = "lease2"
        self.gw.state = "READY"      # pre-opened under the new lease
        self.gw.epoch += 1
        self.look()
        self.assertEqual(self.helper.state.load()["opened_lease"], "lease2")
        self.gw.state = "CLOSED"
        with self.assertRaises(HelperError) as cm:
            self.helper.screenshot()
        self.assertEqual(cm.exception.error, "NEEDS_OPEN")
        self.assertEqual(self.gw.opens, 1)  # only the first auto-open

    def test_preopen_tracking_fallback_without_lease_header(self):
        self.gw.omit_lease_header = True   # older gateway
        self.gw.state = "READY"
        self.gw.epoch = 1
        self.look()                  # one status fetch learns the lease
        self.assertEqual(self.helper.state.load()["opened_lease"], "lease1")
        self.gw.state = "CLOSED"
        with self.assertRaises(HelperError) as cm:
            self.helper.screenshot()
        self.assertEqual(cm.exception.error, "NEEDS_OPEN")

    def test_host_status_ready_records_preopen(self):
        self.gw.state = "READY"
        self.gw.epoch = 1
        self.helper.host_status()
        self.assertEqual(self.helper.state.load()["opened_lease"], "lease1")

    # 2: STALE recovery never auto-opens
    def test_stale_recovery_does_not_auto_open_new_lease(self):
        self.look()
        self.gw.version += 1
        self.gw.stale_then_new_lease_closed = True
        with self.assertRaises(HelperError) as cm:
            self.helper.click(10, 10)
        self.assertEqual(cm.exception.error, "STALE_VIEW")
        self.assertEqual(cm.exception.extra["recovery_error"],
                         "SESSION_NOT_READY")
        self.assertEqual(self.gw.opens, 1)  # recovery opened nothing
        self.assertEqual(self.gw.clicks, [])

    # 3: TransportError JSON everywhere
    def test_transport_error_is_json_on_every_command(self):
        self.gw.conn_error_all = True
        for argv in (["status"], ["host-status"], ["open"], ["close"],
                     ["screenshot"], ["ack", "s_host_" + "0" * 32],
                     ["lr", "status"], ["bench"]):
            code, doc = self.run_main(argv)  # must not raise/traceback
            self.assertEqual(code, 1, argv)
            self.assertEqual(doc["error"], "CONNECTION_ERROR", argv)
        with self.assertRaises(HelperError) as cm:
            self.helper.status()
        self.assertEqual(cm.exception.error, "CONNECTION_ERROR")

    # 4: do-not-resend payload
    def test_do_not_resend_payloads(self):
        self.look()
        self.gw.version += 1
        with self.assertRaises(HelperError) as cm:
            self.helper.click(1, 1)
        self.assertTrue(cm.exception.extra["do_not_resend"])
        self.assertFalse(cm.exception.extra["input_delivered"])
        # Connection error on a batch.
        self.gw.conn_error_batch = True
        with self.assertRaises(HelperError) as cm:
            self.helper.click(1, 1)
        self.assertTrue(cm.exception.extra["do_not_resend"])
        self.assertTrue(cm.exception.extra["outcome_unknown"])
        self.gw.conn_error_batch = False
        # Post-shot fetch failure: input was delivered.
        self.look()
        self.gw.fail_fetch = 1
        with self.assertRaises(HelperError) as cm:
            self.helper.click(1, 1)
        self.assertEqual(cm.exception.error, "POST_SHOT_FETCH_FAILED")
        self.assertTrue(cm.exception.extra["do_not_resend"])

    # 5: client validation parity
    def test_validation_parity_refused_locally_zero_requests(self):
        self.look()
        before = len(self.gw.requests)
        bad = [
            [{"op": "click", "x": 1600, "y": 1}],      # x == width
            [{"op": "click", "x": -1, "y": 1}],
            [{"op": "click", "x": 1, "y": 1000}],      # y == height
            [{"op": "drag", "x": 1, "y": 1, "x2": 1600, "y2": 1}],
            [{"op": "scroll", "x": 1, "y": 1, "dx": 101}],
            [{"op": "scroll", "x": 1, "y": 1, "dy": -101}],
            [{"op": "wait_change", "timeout_ms": 0}],
            [{"op": "wait_change", "timeout_ms": 30001}],
            [{"op": "wait_stable", "quiet_ms": 0, "timeout_ms": 5000}],
            [{"op": "wait_stable", "quiet_ms": 6000, "timeout_ms": 5000}],
            [{"op": "key", "chord": "ctrl+alt+shift+a+b"}],  # 5 parts
            [{"op": "key", "chord": "ctrl+"}],
            [{"op": "key", "chord": 123}],
            [{"op": "click", "x": 1, "y": 1, "count": True}],
            [{"op": "type", "text": "ok\x85"}],       # C1 control
        ]
        for ops in bad:
            with self.assertRaises(HelperError, msg=str(ops)):
                self.helper.batch(ops)
        self.assertEqual(len(self.gw.requests), before)
        self.assertEqual(self.gw.clicks, [])

    def test_validation_parity_boundaries_accepted(self):
        ops = deskgw.normalize_ops([
            {"op": "click", "x": 1599, "y": 999, "count": 2},
            {"op": "scroll", "x": 0, "y": 0, "dx": -100, "dy": 100},
            {"op": "wait_change", "timeout_ms": 30000},
            {"op": "wait_stable", "quiet_ms": 30000, "timeout_ms": 30000},
            {"op": "key", "chord": "ctrl+alt+shift+a"}])
        self.assertEqual(len(ops), 5)
        with self.assertRaises(HelperError):
            deskgw.parse_region("1500,900,200,200")  # past 1600x1000
        self.assertEqual(deskgw.parse_region("1200,900,400,100"),
                         [1200, 900, 400, 100])


class U6OneRequestTest(unittest.TestCase):
    """U6: api>=2 one-request JPEG/batch_id flow, outcome poll on a
    lost response, api 1 fallback, zoom, bench keepalive."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="deskgw-u6-", dir="/tmp")
        self.gw = FakeGateway()
        self.gw.api = 2
        self.sleeps = []
        self.helper = Helper(
            transport=self.gw,
            state=StateStore(session="default", root=self.root),
            sleep=self.sleeps.append)

    def look(self):
        return self.helper.screenshot()

    def test_click_makes_exactly_one_request(self):
        info = self.look()  # JPEG screenshot teaches api=2
        self.assertEqual(info["format"], "jpeg")
        self.assertTrue(info["path"].endswith(".jpg"))
        self.assertEqual(info["dimensions"], [320, 200])
        self.assertEqual(self.helper.state.load()["api"], 2)
        before = len(self.gw.requests)
        out = self.helper.click(5, 5)
        self.assertEqual(len(self.gw.requests) - before, 1)
        self.assertEqual(self.gw.requests[-1][1], "/v1/host/batch")
        self.assertEqual(out["format"], "jpeg")
        self.assertTrue(out["path"].endswith(".jpg"))
        self.assertTrue(out["base_stored"])
        self.assertEqual(len(self.gw.last_batch_body["batch_id"]), 32)
        # Chained base is the inline post-shot: next action 1 request.
        before = len(self.gw.requests)
        self.helper.key("ctrl+l", settle_ms=0)
        self.assertEqual(len(self.gw.requests) - before, 1)
        self.assertEqual(self.gw.last_batch_body["settle_ms"], 0)

    def test_dropped_response_polls_outcome_one_execution(self):
        self.look()
        self.gw.drop_batch_response = True
        with self.assertRaises(HelperError) as cm:
            self.helper.click(5, 5)
        e = cm.exception
        self.assertEqual(e.error, "CONNECTION_ERROR")
        self.assertFalse(e.extra["outcome_unknown"])
        self.assertTrue(e.extra["do_not_resend"])
        self.assertEqual(e.extra["outcome"]["completed_ops"], 1)
        self.assertEqual(e.extra["outcome"]["state"], "done")
        self.assertEqual(self.gw.clicks, [(5, 5)])  # executed once
        self.assertEqual(self.gw.batches, 1)        # never resent
        paths = [p for _m, p in self.gw.requests]
        self.assertTrue(any(p.startswith("/v1/host/batch/")
                            for p in paths))        # outcome polled
        self.assertIsNone(self.helper.state.load()["shot_id"])

    def test_api1_gateway_still_works_two_requests(self):
        self.gw.api = 1
        info = self.look()
        self.assertEqual(info["format"], "png")
        before = len(self.gw.requests)
        out = self.helper.click(5, 5)
        self.assertEqual(len(self.gw.requests) - before, 2)
        self.assertEqual(out["format"], "png")
        self.assertNotIn("batch_id", self.gw.last_batch_body)

    def test_zoom_crops_cached_base_no_capture(self):
        self.look()
        captures = self.gw.captures
        out = self.helper.zoom([10, 10, 40, 30])
        self.assertEqual(out["dimensions"], [40, 30])
        self.assertEqual(out["format"], "png")
        self.assertEqual(self.gw.captures, captures)
        self.assertFalse(out["base_stored"])
        # Base unchanged: click still chains in one request.
        before = len(self.gw.requests)
        self.helper.click(5, 5)
        self.assertEqual(len(self.gw.requests) - before, 1)

    def test_api_unlearns_on_rollback_to_api1(self):
        self.look()
        self.assertEqual(self.helper.state.load()["api"], 2)
        self.gw.api = 1  # gateway rolled back: PNG, no api header
        info = self.look()
        self.assertEqual(info["format"], "png")
        self.assertEqual(self.helper.state.load()["api"], 1)
        before = len(self.gw.requests)
        self.helper.click(5, 5)  # v1 flow again, no batch_id sent
        self.assertEqual(len(self.gw.requests) - before, 2)
        self.assertNotIn("batch_id", self.gw.last_batch_body)

    def test_api_unlearn_needs_positive_signal(self):
        # Review medium1: absence of the api header is not evidence.
        # Proxy 502 HTML, 401, 429, bare 500 INTERNAL and non-host
        # JSON must not downgrade a remembered api=2; only a
        # recognisable host response (status/batch/shot success or
        # a host-dispatch error doc with reason) unlearns.
        self.look()
        self.assertEqual(self.helper.state.load()["api"], 2)
        for status, doc in ((502, {"error": "NON_JSON"}),
                            (401, {"error": "UNAUTHORIZED"}),
                            (429, {"error": "RATE_LIMITED"}),
                            (500, {"error": "INTERNAL"}),
                            (200, {"ok": True}),
                            (409, {"error": "SESSION_NOT_READY"})):
            self.helper._learn_api(
                headers={}, positive=self.helper._api1_positive(
                    status, doc=doc))
            self.assertEqual(self.helper.state.load()["api"], 2,
                             (status, doc))
        # Positive signals do unlearn.
        for status, doc, headers in (
                (200, {"state": "READY", "lease": None, "epoch": 1},
                 {}),
                (200, {"completed_ops": 1, "shot_id": "s_host_x"}, {}),
                (200, None, {"x-shot-id": "s_host_x"}),
                (400, {"error": "BAD_BATCH", "reason": "UNKNOWN"}, {})):
            self.helper.state.update(api=2)
            self.helper._learn_api(
                headers=headers, doc=doc,
                positive=self.helper._api1_positive(
                    status, doc=doc, headers=headers))
            self.assertEqual(self.helper.state.load()["api"], 1,
                             (status, doc))

    def test_api_not_unlearned_by_proxy_screenshot_error(self):
        # End to end: a 502 from an intermediary on screenshot
        # surfaces the error but keeps api=2 for the next batch.
        self.look()
        self.assertEqual(self.helper.state.load()["api"], 2)
        orig = self.gw.__call__

        def proxy502(method, path, body=None, timeout=60,
                     headers=None, fresh=False):
            if path == "/v1/host/screenshot":
                return 502, {}, b"<html>bad gateway</html>", 0.001
            return orig(method, path, body, timeout, headers, fresh)
        self.helper.transport = proxy502
        with self.assertRaises(HelperError):
            self.helper.screenshot(auto_open=False)
        self.assertEqual(self.helper.state.load()["api"], 2)

    def test_png_inline_post_shot_accepted(self):
        # Gateway JPEG transcode fell back to PNG inline with the
        # result header: helper chains it as the base.
        self.look()
        orig = self.gw.__call__

        def png_batch(method, path, body=None, timeout=60,
                      headers=None, fresh=False):
            code, hdrs, raw, dt = orig(method, path, body, timeout,
                                       headers, fresh)
            if path == "/v1/host/batch":
                raw = png_bytes(180)
            return code, hdrs, raw, dt
        self.helper.transport = png_batch
        out = self.helper.click(5, 5)
        self.assertEqual(out["format"], "png")
        self.assertTrue(out["base_stored"])

    def test_poll_deadline_bounds_requests(self):
        # A hung outcome poll must not stretch past its deadline:
        # per-request timeout is capped by the remaining time and
        # there is no BUSY/429 retry loop inside the poll.
        seen = []

        def hung(method, path, body=None, timeout=60, headers=None,
                 fresh=False):
            seen.append(timeout)
            raise TransportError("TimeoutError")
        helper = Helper(transport=hung, state=self.helper.state,
                        sleep=lambda _s: None)
        orig_monotonic = deskgw.time.monotonic
        ticks = iter([0.0, 0.0, 1000.0])
        deskgw.time.monotonic = lambda: next(ticks, 1000.0)
        try:
            self.assertIsNone(helper._poll_batch_outcome("a" * 32, 0))
        finally:
            deskgw.time.monotonic = orig_monotonic
        self.assertEqual(len(seen), 1)
        self.assertLessEqual(seen[0], 5.0)

    def test_poll_total_deadline_anchored_at_batch_start(self):
        # Review medium4: poll deadline is total (batch start +
        # 65 + wait), not a fresh 65+wait after the batch request
        # already consumed up to 60+wait. A deadline already past
        # polls zero times; a near deadline caps the request
        # timeout inside the remaining total.
        seen = []

        def hung(method, path, body=None, timeout=60, headers=None,
                 fresh=False):
            seen.append(timeout)
            raise TransportError("TimeoutError")
        helper = Helper(transport=hung, state=self.helper.state,
                        sleep=deskgw.time.sleep)
        now = deskgw.time.monotonic()
        self.assertIsNone(helper._poll_batch_outcome(
            "a" * 32, 0, deadline=now - 1))
        self.assertEqual(seen, [])
        self.assertIsNone(helper._poll_batch_outcome(
            "a" * 32, 0, deadline=now + 0.2))
        self.assertEqual(len(seen), 1)
        self.assertLessEqual(seen[0], 0.2)

    def test_transport_repeats_only_safe_requests(self):
        transport = deskgw.HttpTransport()
        transport._request_headers = lambda path, headers: {}
        calls = []

        class Conn:
            sock = None
            def close(self):
                pass
        transport._new_connection = lambda timeout: Conn()

        def flaky(conn, method, path, data, headers, timeout):
            calls.append(path)
            if len(calls) % 2 == 1:
                raise ConnectionResetError()
            return 200, {}, b"{}", False
        transport._send = flaky
        # GET and ack repeat once on a fresh connection.
        self.assertEqual(transport("GET", "/v1/host/status")[0], 200)
        self.assertEqual(transport("POST", "/v1/host/ack", {})[0], 200)
        # Screenshot/session/batch never repeat.
        for path in ("/v1/host/screenshot", "/v1/host/session",
                     "/v1/host/batch"):
            calls.clear()
            with self.assertRaises(TransportError):
                transport("POST", path, {})
            self.assertEqual(len(calls), 1, path)

    def test_bench_keepalive_and_server_timings(self):
        self.look()
        out = self.helper.bench(shots=1, keepalive=True)
        rows = {r["bench"]: r for r in out["bench"]}
        self.assertIn("keepalive", rows)
        self.assertEqual(rows["keepalive"]["calls"], 10)
        self.assertIn(rows["keepalive"]["decision"],
                      ("plan_long_lived_process", "drop_warm_connection"))
        self.assertEqual(rows["screenshot-0"]["server_timing"],
                         "total;dur=1.0")

    def test_keepalive_transport_reuses_one_connection(self):
        # Real http.client against a local HTTP/1.1 server: reused
        # calls share one connection, fresh calls each open one, and
        # a batch is never transparently retried.
        import http.client as hc
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        connections = []

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _do(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            do_GET = _do
            do_POST = _do
        server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            transport = deskgw.HttpTransport()
            transport._request_headers = lambda path, headers: {
                "Content-Type": "application/json", **(headers or {})}

            def new_connection(timeout):
                connections.append(1)
                return hc.HTTPConnection("127.0.0.1", port,
                                         timeout=timeout)
            transport._new_connection = new_connection
            for _ in range(3):
                status, _h, raw, _dt = transport(
                    "GET", "/v1/host/status")
                self.assertEqual(status, 200)
            self.assertEqual(len(connections), 1)  # reused
            transport("GET", "/v1/host/status", fresh=True)
            transport("GET", "/v1/host/status", fresh=True)
            self.assertEqual(len(connections), 3)  # fresh each time
            transport.close()
        finally:
            server.shutdown()
            server.server_close()



class InstallTest(unittest.TestCase):
    def test_install_diff_atomic_and_version(self):
        _spec = importlib.util.spec_from_file_location(
            "deskgw_install",
            Path(__file__).resolve().parents[1] / "install.py")
        install = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(install)
        dest = Path(tempfile.mkdtemp(prefix="deskgw-install-", dir="/tmp"))
        out = io.StringIO()
        changed = install.install(dest, commit="a" * 40, out=out)
        self.assertEqual(len(changed), 4)  # + bin/desktop (D4)
        self.assertIn("update", out.getvalue())
        self.assertTrue((dest / "bin/deskgw.py").exists())
        self.assertTrue(os.access(dest / "bin/deskgw.py", os.X_OK))
        self.assertTrue((dest / "CONNECTOR.md").exists())
        wrapper = (dest / "bin/desktop").read_text()
        self.assertIn("--target vm", wrapper)
        self.assertTrue(os.access(dest / "bin/desktop", os.X_OK))
        self.assertEqual((dest / "VERSION").read_text().strip(), "a" * 40)
        self.assertEqual(list(dest.rglob(".install-*")), [])  # no temp left
        # Second run: no changes, no diff.
        out = io.StringIO()
        self.assertEqual(install.install(dest, commit="a" * 40, out=out), [])
        self.assertIn("unchanged", out.getvalue())
        # Dry run after a tamper: diff shown, file untouched.
        (dest / "VERSION").write_text("old\n")
        out = io.StringIO()
        install.install(dest, commit="b" * 40, dry_run=True, out=out)
        self.assertIn("would update", out.getvalue())
        self.assertEqual((dest / "VERSION").read_text(), "old\n")




class D4TargetTest(unittest.TestCase):
    """DESIGN467 D4: targets, ssh transport, lost responses."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="deskgw-d4-", dir="/tmp")
        self.gw = FakeGateway()
        self.gw.api = 2

    def helper(self, target="host", transport=None, suffix=None):
        return Helper(
            transport=transport or self.gw,
            state=StateStore(root=self.root,
                             suffix="@vm" if target == "vm" else ""),
            sleep=lambda s: None, target=deskgw.TARGETS[target])

    def test_state_isolation_between_targets(self):
        host = self.helper("host"); vm = self.helper("vm")
        self.assertNotEqual(host.state.path, vm.state.path)
        self.assertTrue(vm.state.path.endswith("default@vm.json"))
        host.screenshot()
        self.assertIsNotNone(host.state.load()["shot_id"])
        self.assertIsNone(vm.state.load()["shot_id"])

    def test_vm_auto_reopens_after_close_host_does_not(self):
        # Owned vm desktop: idle close must not strand the helper at
        # NEEDS_OPEN (observed live); host keeps the guard.
        vm = self.helper("vm")
        vm.screenshot()
        vm.close()
        info = vm.screenshot()  # auto-opens again, same lease
        self.assertTrue(info["opened_session"])

    def test_lr_on_vm_refused_before_request(self):
        vm = self.helper("vm")
        with self.assertRaises(HelperError) as cm:
            vm.lr("status")
        self.assertEqual(cm.exception.error, "BAD_TARGET")
        self.assertEqual(self.gw.requests, [])

    def test_black_frame_guard_only_on_host(self):
        self.gw.black = True
        vm = self.helper("vm")
        info = vm.screenshot()  # black terminal is a valid vm screen
        self.assertTrue(info["base_stored"])
        host = self.helper("host")
        info = host.screenshot()
        self.assertFalse(info["base_stored"])

    def test_target_in_output(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = deskgw.main(["--target", "vm", "host-status"],
                               helper=self.helper("vm"))
        doc = json.loads(buf.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(doc["target"], "vm")

    # -- ssh transport -------------------------------------------------
    def ssh(self, runner):
        return deskgw.SshTransport(dest="muse-vm",
                                   state_dir="/tmp/deskgw-1",
                                   runner=runner)

    def test_ssh_argv_literal(self):
        seen = {}
        class Proc:
            returncode = 0
            stdout = b"HTTP/1.1 200 OK\r\nContent-Type: " \
                     b"application/json\r\n\r\n{}"
        def runner(argv, input=None, capture_output=None, timeout=None, env=None):
            seen["argv"] = argv; seen["input"] = input; seen["env"] = env
            return Proc()
        status, headers, raw, _dt = self.ssh(runner)(
            "POST", "/v1/host/batch", {"ops": []}, timeout=65,
            headers={"Accept": "image/jpeg"})
        self.assertEqual(status, 200)
        self.assertEqual(seen["argv"][:2], ["ssh", "-T"])
        # -F pinned when ~/.ssh/config exists (Muse VM passwd-home trap)
        import os
        if os.path.exists(os.path.expanduser("~/.ssh/config")):
            self.assertEqual(seen["argv"][2], "-F")
        if seen["env"] and seen["env"].get("HTTPS_PROXY"):
            self.assertTrue(
                seen["env"]["tunnel_proxy"].endswith(":3130"))
        self.assertIn("ControlPath=/tmp/deskgw-1/cm-%C", seen["argv"])
        self.assertEqual(seen["argv"][-2], "muse-vm")
        remote = seen["argv"][-1]
        self.assertIn("--unix-socket "
                      "/run/user/$(id -u)/deskgw/desktop.sock", remote)
        self.assertIn("-X POST", remote)
        self.assertIn("Accept:image/jpeg", remote)
        self.assertTrue(remote.endswith("http://desktop/v1/host/batch"))
        self.assertEqual(json.loads(seen["input"]), {"ops": []})

    def test_ssh_fractional_batch_timeout(self):
        # REVIEW467 B1: batch timeout is 60 + settle (60.8 default);
        # ssh transport must ceil, not reject as BAD_TIMEOUT.
        seen = {}
        class Proc:
            returncode = 0
            stdout = b"HTTP/1.1 200 OK\r\n\r\n{}"
        def runner(argv, input=None, capture_output=None, timeout=None, env=None):
            seen["argv"] = argv
            return Proc()
        status, _h, _r, _dt = self.ssh(runner)(
            "POST", "/v1/host/batch", {"ops": []}, timeout=60.8)
        self.assertEqual(status, 200)
        self.assertIn("--max-time 61", seen["argv"][-1])

    def test_ssh_validation_before_spawn(self):
        def runner(*a, **k):
            raise AssertionError("must not spawn")
        for method, path, headers in [
                ("DELETE", "/v1/host/batch", None),
                ("POST", "/v1/host/batch;rm", None),
                ("POST", "/v1/host/batch", {"X-Evil": "1"}),
                ("POST", "../etc/passwd", None)]:
            with self.assertRaises(HelperError):
                self.ssh(runner)(method, path, {}, headers=headers)

    def test_ssh_exit_codes(self):
        def make(code):
            class Proc:
                returncode = code
                stdout = b""
            return lambda *a, **k: Proc()
        with self.assertRaises(HelperError) as cm:
            self.ssh(make(7))("POST", "/v1/host/batch", {})
        self.assertEqual(cm.exception.error, "DESKTOP_UNAVAILABLE")
        self.assertFalse(cm.exception.extra["input_delivered"])
        for code in (28, 255):
            with self.assertRaises(TransportError):
                self.ssh(make(code))("POST", "/v1/host/batch", {})

    def test_ssh_get_retries_once_batch_never(self):
        calls = []
        class Proc:
            returncode = 255
            stdout = b""
        def runner(*a, **k):
            calls.append(1); return Proc()
        with self.assertRaises(TransportError):
            self.ssh(runner)("GET", "/v1/host/status")
        self.assertEqual(len(calls), 2)
        calls.clear()
        with self.assertRaises(TransportError):
            self.ssh(runner)("POST", "/v1/host/batch", {})
        self.assertEqual(len(calls), 1)

    # -- lost responses --------------------------------------------------
    def batch_with_response(self, status, raw, headers=None):
        """api=2 helper whose batch POST returns (status, raw); the
        outcome poll is served by the fake gateway."""
        helper = self.helper("host")
        helper.screenshot()
        gw = self.gw
        def transport(method, path, body=None, timeout=60,
                      headers=None, fresh=False):
            if path == "/v1/host/batch" and method == "POST":
                gw.batches += 1
                gw.outcomes[body["batch_id"]] = {
                    "batch_id": body["batch_id"], "state": "done",
                    "completed_ops": 1, "error": None}
                return status, headers or {}, raw, 0.001
            return gw(method, path, body, timeout, headers, fresh)
        helper.transport = transport
        return helper

    def test_lost_response_variants_poll_never_resend(self):
        for status, raw in [(502, b"<html>bad gateway</html>"),
                            (504, b"<html>timeout</html>"),
                            (500, b'{"error":"INTERNAL"}'),
                            (200, b"<html>proxy page</html>"),
                            (502, b""), (504, b""),
                            (502, b'{"error":"bad_gateway"}'),
                            (200, b"")]:  # M1 empty/foreign
            self.setUp()
            helper = self.batch_with_response(status, raw)
            with self.assertRaises(HelperError) as cm:
                helper.click(10, 10)
            self.assertEqual(cm.exception.error, "CONNECTION_ERROR",
                             (status, raw))
            self.assertTrue(cm.exception.extra["do_not_resend"])
            self.assertFalse(cm.exception.extra["outcome_unknown"])
            self.assertEqual(self.gw.batches, 1)  # never resent
            self.assertIsNone(helper.state.load()["shot_id"])

    def test_busy_and_plain_401_do_not_poll(self):
        helper = self.batch_with_response(
            409, json.dumps({"error": "BUSY"}).encode())
        base = helper.state.load()["shot_id"]
        with self.assertRaises(HelperError) as cm:
            helper.click(10, 10)
        self.assertEqual(cm.exception.error, "BUSY")
        self.assertEqual(helper.state.load()["shot_id"], base)
        self.setUp()
        helper = self.batch_with_response(401, b"unauthorized\n")
        base = helper.state.load()["shot_id"]
        with self.assertRaises(HelperError) as cm:
            helper.click(10, 10)
        self.assertEqual(cm.exception.error, "UNAUTHORIZED")
        self.assertFalse(cm.exception.extra["input_delivered"])
        self.assertEqual(helper.state.load()["shot_id"], base)

    def test_desktop_unavailable_keeps_base(self):
        helper = self.batch_with_response(
            503, json.dumps({"error": "DESKTOP_UNAVAILABLE"}).encode())
        base = helper.state.load()["shot_id"]
        with self.assertRaises(HelperError) as cm:
            helper.click(10, 10)
        self.assertEqual(cm.exception.error, "DESKTOP_UNAVAILABLE")
        self.assertEqual(helper.state.load()["shot_id"], base)


if __name__ == "__main__":
    unittest.main()
