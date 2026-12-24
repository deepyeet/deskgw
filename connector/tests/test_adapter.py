import hashlib, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from rdp_adapter import (ALLOWED_SUBCOMMANDS, CONNECT_PROPERTIES,
    AdapterError, PolicyError, RdpAdapter, TargetConfig, check_type_text,
    validate_chord)
FAKE=Path(__file__).resolve().parents[1]/"fakes"/"fake_ironrdp_agent.py"
SECRET="SENTINEL-PASSWORD-9f3"
FORBIDDEN=("now","rail","clipboard","rdpdr","gw-forward","trust","remove-trust","untrust","cert","shell","exec","run")
def cfg(**kw):
    base=dict(target_id="juju-pc",host="juju-pc.tailnet",port=3389,username="yiyang",
        cert_fingerprint="a"*64,password_file=Path("/run/deskgw/juju.overlay"))
    base.update(kw); return TargetConfig(**base)

class AllowlistTests(unittest.TestCase):
    def setUp(self): self.a=RdpAdapter(Path("/bin/ironrdp-agent"),cfg())
    def test_forbidden_subcommands_cannot_be_built(self):
        for sub in FORBIDDEN:
            with self.assertRaises(PolicyError,msg=sub): self.a._build_argv(sub)
    def test_no_generic_escape_hatch(self):
        for n in ("run","exec","raw","command","trust_cert","remove_trust","clipboard","rail","now"):
            self.assertFalse(hasattr(self.a,n),n)
    def test_connect_template_fixed_and_safe(self):
        props=dict(cfg().connect_properties())
        self.assertEqual(tuple(props),CONNECT_PROPERTIES)
        self.assertEqual(props["redirectclipboard"],"i:0")
        self.assertEqual(props["drivestoredirect"],"s:")
        self.assertNotIn("ironrdp_password_file",props)
        self.assertNotIn("ironrdp_cert_fingerprint",props)
        self.assertNotIn("ClearTextPassword",props)
        argv=self.a._connect_argv()
        self.assertEqual(argv[1:4],["connect","--no-prompt","--no-auto-start"])
        self.assertNotIn("--target",argv)
        joined=" ".join(argv)
        for bad in (SECRET,"skip-certificate","skip_certificate","redirectclipboard:i:1","--property"):
            self.assertNotIn(bad,joined)
    def test_config_injection_rejected(self):
        cases=[dict(host="h\nredirectclipboard:i:1"),dict(host="h:3389;evil"),
            dict(username="u\nx"),dict(cert_fingerprint=""),dict(cert_fingerprint="skip"),
            dict(password_file=Path("relative")),dict(password_file=Path("/run/a:b")),
            dict(port=0),dict(target_id="../etc"),dict(profile="root")]
        for kw in cases:
            with self.assertRaises(PolicyError,msg=str(kw)): cfg(**kw)
    def test_input_validation(self):
        vm=RdpAdapter(Path("/bin/ironrdp-agent"),cfg(profile="vm"))
        for fn in (lambda:self.a.click(-1,0),lambda:self.a.click(0,99999),
            lambda:self.a.click(0,0,button="x"),lambda:vm.key("win+r"),
            lambda:vm.key("meta"),lambda:vm.key("ctrl+ctrl"),lambda:vm.key(""),
            lambda:self.a.scroll(0,0,0,9999),lambda:vm.type_text("x"*5000)):
            with self.assertRaises(PolicyError): fn()
    # Finding 1: per-subcommand shape, no flag smuggling
    def test_flag_smuggling_rejected(self):
        bad=[("mouse-button","--button","left","--pressed","true","--skip-certificate-check"),
            ("mouse-move","--x","--skip-certificate-check","--y","2"),
            ("screenshot","--format","png"),
            ("screenshot","/tmp/shot-0123456789abcdef.png"),
            ("status","--verbose"),("status","--target","host"),
            ("disconnect","x"),("mouse-move","--x","1"),
            ("mouse-move","--x","+1","--y","2"),("mouse-move","--x","01","--y","2"),
            ("mouse-move","--x","0x10","--y","2"),
            ("key-scancode","--scancode","0x1C","--pressed","true","extra"),
            ("key-scancode","--scancode","0x5B","--pressed","true"),
            ("type-unicode","--text="+"x"*97),("type-unicode","--text=hi"),("type-unicode","hello"),
            ("wait-frame","--after-frame","-1","--timeout-ms","1000"),
            ("wait-frame","--after-frame","0","--timeout-ms","60001"),
            ("wait-frame","1000"),
            ("wheel","--delta","12001"),("wheel","--delta","120","--vertical"),
            ("daemon","start"),("daemon","start","--foreground"),
            ("daemon","start","--overlay","/tmp/overlay-0123456789abcdef.rdp"),
            ("daemon","start","--skip-certificate-check"),
            ("cert","trust","evil:3389","a"*64),
            ("cert","trust","juju-pc.tailnet:3389","b"*64),
            ("cert","list"),("connect","--prop","redirectclipboard:i:1"),
            ("connect","--no-prompt","--prop","redirectclipboard:i:1"),
            ("connect","--skip-certificate-check")]
        for argv in bad:
            with self.assertRaises(PolicyError,msg=str(argv)):
                self.a._build_argv(*argv)
    def test_connect_argv_tamper_rejected(self):
        good=["--no-prompt","--no-auto-start"]
        for k,v in cfg().connect_properties(): good+=["--prop",f"{k}:{v}"]
        self.a._build_argv("connect",*good)
        tampered=list(good); tampered[3]="full address:s:evil:3389"
        with self.assertRaises(PolicyError): self.a._build_argv("connect",*tampered)
        with self.assertRaises(PolicyError): self.a._build_argv("connect",*good[:-2])
        with self.assertRaises(PolicyError): self.a._build_argv("connect",*good[1:])
    # Finding 2: host I5 gating
    def test_host_profile_gating(self):
        for chord in ("enter","esc","tab","space","up","down","left","right","pageup","pagedown"):
            self.a._validate_chord(chord)
        for chord in ("ctrl+s","alt+tab","shift+tab","a","s","backspace","delete","home","ctrl+alt+delete"):
            with self.assertRaises(PolicyError,msg=chord): self.a.key(chord)
        with self.assertRaises(PolicyError): self.a.type_text("hello")
        with self.assertRaises(PolicyError): self.a._build_argv("type-unicode","--text=hi")
    def test_host_allow_type_and_vm_profile(self):
        host=RdpAdapter(Path("/bin/x"),cfg(allow_type=True))
        host._build_argv("type-unicode","--text=hi")
        with self.assertRaises(PolicyError): host.key("ctrl+s")  # allow_type != keys
        vm=RdpAdapter(Path("/bin/x"),cfg(profile="vm"))
        vm._build_argv("type-unicode","--text=hi"); vm._validate_chord("ctrl+s")
    # Finding 5: binary absolute + pin
    def test_binary_absolute_and_pin(self):
        with self.assertRaises(PolicyError): RdpAdapter(Path("ironrdp-agent"),cfg())
        with tempfile.TemporaryDirectory() as td:
            b=Path(td)/"bin"; b.write_bytes(b"fake-binary")
            pin=hashlib.sha256(b"fake-binary").hexdigest()
            RdpAdapter(b,cfg(),binary_sha256=pin)
            with self.assertRaises(PolicyError): RdpAdapter(b,cfg(),binary_sha256="b"*64)
            with self.assertRaises(PolicyError): RdpAdapter(b,cfg(),binary_sha256="xyz")
    # Finding 8: wait_frame timeout alignment (runner captures timeout)
    def test_wait_frame_timeout_aligned(self):
        seen={}
        class P:
            returncode=0
            def __init__(self,out): self.stdout=out; self.stderr=b""
        def runner(argv,stdin,timeout):
            seen.setdefault("argv",[]).append(argv)
            if argv[1]=="status":
                return P(b"state: Connected\ndestination: h:3389\nframe: 6\ncredentials loaded: true\n")
            seen["t"]=timeout
            return P(b"state: Connected\nframe: 7\ncredentials loaded: true\n")
        a=RdpAdapter(Path("/bin/x"),cfg(),timeout_s=1.0,runner=runner)
        self.assertEqual(a.wait_frame(30000),7)
        self.assertGreaterEqual(seen["t"],35.0)
        self.assertEqual(seen["argv"][1][1:],
            ["wait-frame","--after-frame","6","--timeout-ms","30000"])
    # Finding 4: password file checks at connect
    def test_password_file_checks(self):
        with tempfile.TemporaryDirectory() as td:
            td=Path(td); pw=td/"overlay"; pw.write_text(SECRET)
            a=RdpAdapter(FAKE,cfg(password_file=pw),allow_fake_env=True)
            os.chmod(pw,0o644)
            with self.assertRaises(PolicyError): a.connect()
            os.chmod(pw,0o600)
            link=td/"link"; link.symlink_to(pw)
            with self.assertRaises(PolicyError):
                RdpAdapter(FAKE,cfg(password_file=link),allow_fake_env=True).connect()
            with self.assertRaises(AdapterError):
                RdpAdapter(FAKE,cfg(password_file=td/"missing"),allow_fake_env=True).connect()
    # Finding 6: fake env gated; runtime dir containment (DESIGN-RDP s3)
    def test_fake_env_gated_by_default(self):
        os.environ["FAKE_RDP_SCENARIO"]="cert-mismatch"
        try:
            a=RdpAdapter(Path("/bin/x"),cfg())
            self.assertNotIn("FAKE_RDP_SCENARIO",a._child_env())
            b=RdpAdapter(Path("/bin/x"),cfg(),allow_fake_env=True,
                         runtime_dir="/run/deskgw")
            env=b._child_env()
            self.assertEqual(env.get("FAKE_RDP_SCENARIO"),"cert-mismatch")
            self.assertEqual(env.get("HOME"),"/run/deskgw")
            self.assertEqual(env.get("XDG_RUNTIME_DIR"),"/run/deskgw")
            with self.assertRaises(PolicyError):
                RdpAdapter(Path("/bin/x"),cfg(),runtime_dir="relative")
        finally: os.environ.pop("FAKE_RDP_SCENARIO",None)
    # DESIGN-RDP F7: explicit input levels
    def test_input_levels(self):
        none=RdpAdapter(Path("/bin/x"),cfg(input_level="none",allow_type=True))
        for fn in (lambda:none.click(1,1),lambda:none.move(1,1),
                   lambda:none.type_text("x"),lambda:none.key("enter"),
                   lambda:none.scroll(1,1,0,1),lambda:none.drag(1,1,2,2)):
            with self.assertRaises(PolicyError): fn()
        full=RdpAdapter(Path("/bin/x"),cfg(input_level="full"))
        full._build_argv("type-unicode","--text=hi")
        full._validate_chord("ctrl+s"); full._validate_chord("alt+tab")
        full._validate_chord("backspace")
        for chord in ("win+r","meta","super+l","ctrl+win"):
            with self.assertRaises(PolicyError): full.key(chord)
        with self.assertRaises(PolicyError): cfg(input_level="root")
        # defaults unchanged: host limited, vm full
        self.assertEqual(cfg().input_level,"limited")
        self.assertEqual(cfg(profile="vm").input_level,"full")


class SentAndValidationU1Tests(unittest.TestCase):
    """U1: validate_chord/check_type_text are the one rule set;
    RdpAdapter.sent is False at op start, True once an input child
    is spawned, so a refusal before spawn is distinguishable."""
    def _adapter(self):
        calls=[]
        class P:
            returncode=0; stdout=b""; stderr=b""
        def runner(argv,stdin,timeout):
            calls.append(argv[1:])
            return P()
        a=RdpAdapter(Path("/bin/x"),cfg(profile="vm"),runner=runner)
        return a,calls
    def test_refused_ops_spawn_nothing_and_sent_stays_false(self):
        a,calls=self._adapter()
        for fn in (lambda:a.key("escape"),lambda:a.key("f5"),
                   lambda:a.key("foo"),lambda:a.key("ctrl+alt+delete"),
                   lambda:a.type_text("a"*100+"\x1b"),
                   lambda:a.type_text("\ud800"),
                   lambda:a.click(-1,0)):
            with self.assertRaises(PolicyError): fn()
            self.assertFalse(a.sent)
        self.assertEqual(calls,[])  # no partial typing, no input child
    def test_sent_true_once_input_spawned_and_reset_next_op(self):
        a,calls=self._adapter()
        self.assertFalse(a.sent)
        a.key("ctrl+s"); self.assertTrue(a.sent)
        with self.assertRaises(PolicyError): a.key("foo")
        self.assertFalse(a.sent)  # reset at op start
        a.type_text("hello"); self.assertTrue(a.sent)
        a.click(1,1); self.assertTrue(a.sent)
        a.drag(1,1,5,5); self.assertTrue(a.sent)
    def test_validate_chord_and_check_type_text_rules(self):
        self.assertEqual(validate_chord("ctrl+s","full"),["ctrl","s"])
        self.assertEqual(validate_chord("enter","limited"),["enter"])
        for chord,level in (("ctrl+s","limited"),("enter","none"),
                            ("win+r","full"),("ctrl+ctrl","full"),
                            ("","full"),(None,"full"),("ctrl+alt+delete","full")):
            with self.assertRaises(PolicyError,msg=str(chord)):
                validate_chord(chord,level)
        self.assertEqual(check_type_text("a\n\r\tb"),"a\n\r\tb")
        for text in ("",None,"x"*4097,"a\x00b","a\x1bb","\udfff","a\x85b"):
            with self.assertRaises(PolicyError,msg=repr(text)):
                check_type_text(text)



class ReasonU2Tests(unittest.TestCase):
    """U2: AdapterError.reason set where raised; message may carry
    detail, reason is the fixed code HTTP may show."""
    def _runner_adapter(self, fail_sub=None, rc=1, out=b""):
        class P:
            def __init__(self,rc,out=b"",err=b""):
                self.returncode=rc; self.stdout=out; self.stderr=err
        def runner(argv,stdin,timeout):
            if fail_sub and argv[1]==fail_sub:
                return P(rc,err=b"daemon text for SECRETUSER")
            if argv[1]=="status":
                return P(0,out=b"state: Connected\nframe: 3\ncredentials loaded: true\n")
            return P(0,out=out)
        return RdpAdapter(Path("/bin/x"),cfg(profile="vm"),runner=runner)
    def test_binary_and_password_reasons(self):
        with tempfile.TemporaryDirectory() as td:
            b=Path(td)/"bin"; b.write_bytes(b"fake")
            with self.assertRaises(PolicyError) as cm:
                RdpAdapter(b,cfg(),binary_sha256="b"*64)
            self.assertEqual(cm.exception.reason,"BINARY_PIN_MISMATCH")
            with self.assertRaises(AdapterError) as cm:
                RdpAdapter(Path(td)/"missing",cfg(),binary_sha256="b"*64)
            self.assertEqual(cm.exception.reason,"BINARY_UNREADABLE")
            pw=Path(td)/"pw"; pw.write_text("x"); os.chmod(pw,0o644)
            a=RdpAdapter(Path("/bin/x"),cfg(password_file=pw,profile="vm"),
                         runner=lambda *a: None,runtime_dir=td)
            with self.assertRaises(PolicyError) as cm:
                a._read_password()
            self.assertEqual(cm.exception.reason,"PASSWORD_FILE")
    def test_spawn_oserror_reason_binary_unreadable(self):
        # Review: Popen OSError (binary deleted/not executable) had
        # no reason -> UNKNOWN -> counted toward the lease revoke.
        def runner(argv,stdin,timeout):
            raise OSError(13,"Permission denied")
        a=RdpAdapter(Path("/nonexistent/agent"),cfg(profile="vm"),runner=runner)
        with self.assertRaises(AdapterError) as cm: a.status()
        self.assertEqual(cm.exception.reason,"BINARY_UNREADABLE")
        with self.assertRaises(AdapterError) as cm: a.type_text("secret")
        self.assertEqual(cm.exception.reason,"BINARY_UNREADABLE")
        self.assertNotIn("secret",str(cm.exception))
    def test_pin_check_lstats_before_reading(self):
        with tempfile.TemporaryDirectory() as td:
            td=Path(td); b=td/"bin"; b.write_bytes(b"fake")
            pin=hashlib.sha256(b"fake").hexdigest()
            link=td/"link"; link.symlink_to(b)
            with self.assertRaises(AdapterError) as cm:
                RdpAdapter(link,cfg(),binary_sha256=pin)
            self.assertEqual(cm.exception.reason,"BINARY_UNREADABLE")
            fifo=td/"fifo"; os.mkfifo(fifo)
            with self.assertRaises(AdapterError) as cm:
                RdpAdapter(fifo,cfg(),binary_sha256=pin)  # must not hang
            self.assertEqual(cm.exception.reason,"BINARY_UNREADABLE")
    def test_cli_failure_reasons_by_subcommand(self):
        import subprocess as sp
        for sub,want in (("cert","CERT_TRUST"),("connect","CONNECT_REJECTED"),
                         ("screenshot","CLI_ERROR")):
            a=self._runner_adapter(fail_sub=sub)
            with self.assertRaises(AdapterError,msg=sub) as cm:
                a._run(a._build_argv(sub,*(
                    ("trust",a._cfg.endpoint,a._cfg.fingerprint) if sub=="cert"
                    else a._connect_args() if sub=="connect"
                    else (a._generated_path("shot","png"),))))
            self.assertEqual(cm.exception.reason,want,msg=sub)
        # daemon start
        a=self._runner_adapter(fail_sub="daemon")
        overlay=a._generated_path("overlay","rdp")
        with self.assertRaises(AdapterError) as cm:
            a._run(a._build_argv("daemon","start","--overlay",overlay))
        self.assertEqual(cm.exception.reason,"DAEMON_START")
        # timeout: connect counts as CONNECT_TIMEOUT, others CLI_ERROR
        def timeout_runner(argv,stdin,timeout):
            raise sp.TimeoutExpired(argv,timeout)
        a=RdpAdapter(Path("/bin/x"),cfg(profile="vm"),runner=timeout_runner)
        with self.assertRaises(AdapterError) as cm:
            a._run(a._connect_argv())
        self.assertEqual(cm.exception.reason,"CONNECT_TIMEOUT")
        with self.assertRaises(AdapterError) as cm:
            a.move(1,1)
        self.assertEqual(cm.exception.reason,"CLI_ERROR")
        self.assertTrue(a.sent)


class FrameNumberU4Tests(unittest.TestCase):
    """U4: frame_number() -> int|None; wait_frame_after() -> int|None
    on timeout, raises when the session ended (message text is the
    only discriminator)."""
    def _adapter(self, runner):
        return RdpAdapter(Path("/bin/x"),cfg(),timeout_s=1.0,runner=runner)
    def test_frame_number_connected_and_none_cases(self):
        class P:
            returncode=0
            def __init__(self,out=b"",err=b""): self.stdout=out; self.stderr=err
        a=self._adapter(lambda argv,stdin,t: P(
            b"state: Connected\nframe: 42\ncredentials loaded: true\n"))
        self.assertEqual(a.frame_number(),42)
        a=self._adapter(lambda argv,stdin,t: P(b"state: NoSession\n"))
        self.assertIsNone(a.frame_number())
        a=self._adapter(lambda argv,stdin,t: P(b"state: Connected\n"))
        self.assertIsNone(a.frame_number())
        def boom(argv,stdin,t): raise OSError("no daemon")
        self.assertIsNone(self._adapter(boom).frame_number())
    def test_wait_frame_after_newer_timeout_and_ended(self):
        class P:
            def __init__(self,rc=0,out=b"",err=b""):
                self.returncode=rc; self.stdout=out; self.stderr=err
        a=self._adapter(lambda argv,stdin,t: P(
            out=b"state: Connected\nframe: 7\n"))
        self.assertEqual(a.wait_frame_after(6,1000),7)
        self.assertIsNone(a.wait_frame_after(7,1000))  # not newer
        a=self._adapter(lambda argv,stdin,t: P(
            rc=1,err=b"Error: timed out waiting for frame"))
        self.assertIsNone(a.wait_frame_after(6,1000))
        a=self._adapter(lambda argv,stdin,t: P(
            rc=1,err=b"Error: session ended while waiting"))
        with self.assertRaises(AdapterError):
            a.wait_frame_after(6,1000)
        a=self._adapter(lambda argv,stdin,t: P(
            out=b"state: Disconnected\nframe: 7\n"))
        with self.assertRaises(AdapterError):
            a.wait_frame_after(6,1000)
        with self.assertRaises(PolicyError):
            a.wait_frame_after(-1,1000)
        with self.assertRaises(PolicyError):
            a.wait_frame_after(6,60001)
    def test_wait_frame_daemon_hang_slice_plus_grace_raises(self):
        # U4 review 6: proc timeout is slice+grace (not the 30s
        # connect timeout) and exceeding it raises AdapterTimeout
        # instead of returning None as if the daemon had answered
        # "timed out" -- a hung daemon must not read as no-new-frame.
        import subprocess as sp
        from rdp_adapter import AdapterTimeout
        seen={}
        def hang(argv,stdin,timeout):
            seen["t"]=timeout
            raise sp.TimeoutExpired(argv,timeout)
        a=RdpAdapter(Path("/bin/x"),cfg(),timeout_s=30.0,runner=hang)
        with self.assertRaises(AdapterTimeout):
            a.wait_frame_after(6,250)
        self.assertAlmostEqual(seen["t"],5.25)
        # The daemon's own timeout reply still returns None.
        class P:
            returncode=1; stdout=b""
            stderr=b"Error: frame wait timed out at frame 6"
        a=self._adapter(lambda argv,stdin,t: P())
        self.assertIsNone(a.wait_frame_after(6,250))

class FakeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); td=Path(self.tmp.name)
        self.log=td/"log.jsonl"
        os.environ.update(FAKE_RDP_STATE=str(td/"s.json"),FAKE_RDP_LOG=str(self.log),FAKE_RDP_SCENARIO="normal")
        pw=td/"overlay"; pw.write_text(SECRET); os.chmod(pw,0o600)
        self.a=RdpAdapter(FAKE,cfg(password_file=pw,profile="vm"),timeout_s=5,allow_fake_env=True)
    def tearDown(self):
        for k in list(os.environ):
            if k.startswith("FAKE_RDP_"): del os.environ[k]
        self.tmp.cleanup()
    def recorded(self):
        return [json.loads(l)["argv"] for l in self.log.read_text().splitlines()]
    def test_happy_path_and_no_secrets_in_argv(self):
        self.a.connect(); self.assertEqual(self.a.status(),"ready")
        self.assertTrue(self.a.screenshot().startswith(b"\x89PNG"))
        self.a.click(10,10); self.a.key("ctrl+s"); self.a.type_text("hello")
        self.assertGreaterEqual(self.a.wait_frame(1000),0); self.a.disconnect()
        for argv in self.recorded():
            self.assertIn(argv[1],ALLOWED_SUBCOMMANDS)
            self.assertNotIn("--target",argv)
            self.assertNotIn(SECRET," ".join(argv))
            self.assertNotIn("hello"," ".join(argv))  # fake log redacts type text
        subs=[argv[1] for argv in self.recorded()]
        self.assertEqual(subs[:4],["daemon","cert","daemon","status"])
        self.assertIn("connect",subs)
        # generated overlay was unlinked after daemon start
        overlay=[argv[4] for argv in self.recorded()
                 if argv[1]=="daemon" and len(argv)>3 and argv[2]=="start"][0]
        self.assertFalse(os.path.exists(overlay))
    def test_frame_number_rises_on_input_not_screenshot(self):
        self.a.connect()
        n=self.a.frame_number(); self.assertIsNotNone(n)
        self.a.screenshot()
        self.assertEqual(self.a.frame_number(),n)
        self.a.click(10,10)
        self.assertGreater(self.a.frame_number(),n)
        os.environ["FAKE_RDP_SCENARIO"]="wait-timeout"
        self.assertIsNone(self.a.wait_frame_after(self.a.frame_number(),100))
        self.a.disconnect()
        self.assertIsNone(self.a.frame_number())
    def test_drop_surfaces_error(self):
        self.a.connect(); os.environ["FAKE_RDP_SCENARIO"]="drop"
        with self.assertRaises(AdapterError): self.a.screenshot()
    def test_delay_times_out(self):
        self.a.connect(); os.environ["FAKE_RDP_SCENARIO"]="delay"; self.a._timeout=0.3
        with self.assertRaises(AdapterError): self.a.screenshot()
    def test_type_chunking_and_status_shapes(self):
        self.a.connect()
        self.a.type_text("x"*200)  # 96+96+8 chunks, none over the CLI limit
        chunks=[argv for argv in self.recorded() if argv[1]=="type-unicode"]
        self.assertEqual(len(chunks),3)
        os.environ["FAKE_RDP_SCENARIO"]="status-closed"
        self.assertEqual(self.a.status(),"closed")
        self.a.disconnect()
    def test_password_newline_rejected_and_overlay_not_left(self):
        with tempfile.TemporaryDirectory() as td:
            pw=Path(td)/"pw"; pw.write_text("line1\nline2\n"); os.chmod(pw,0o600)
            a=RdpAdapter(FAKE,cfg(password_file=pw,profile="vm"),
                         allow_fake_env=True,runtime_dir=td)
            with self.assertRaises(PolicyError): a.connect()
            self.assertEqual(list(Path(td).glob("overlay-*.rdp")),[])
    def test_hyphen_text_and_scroll_notches(self):
        self.a.connect()
        self.a.type_text("- item --help")
        chunks=[argv for argv in self.recorded() if argv[1]=="type-unicode"]
        self.assertEqual(chunks[-1][2],"--text=<redacted>")  # log redaction
        self.a.scroll(10,10,2,-3)
        wheels=[argv[2:] for argv in self.recorded() if argv[1]=="wheel"]
        # dy=-3 up: three +120; dx=2 right: two +120 --horizontal
        self.assertEqual(wheels,[["--delta","120"]]*3
                         +[["--delta","120","--horizontal"]]*2)
        self.a.disconnect()
    def test_connect_slow_polls_to_ready(self):
        os.environ["FAKE_RDP_SCENARIO"]="connect-slow"
        self.a.connect(); self.assertEqual(self.a.status(),"ready")
        self.a.disconnect()
    def test_failed_connect_stops_daemon(self):
        os.environ["FAKE_RDP_SCENARIO"]="connect-fail"
        with self.assertRaises(AdapterError): self.a.connect()
        state=json.load(open(os.environ["FAKE_RDP_STATE"]))
        self.assertFalse(state.get("daemon"))
        self.assertFalse(state.get("credentials"))
        self.a.disconnect()  # idempotent teardown
    def test_disconnect_fail_still_verified_teardown(self):
        self.a.connect()
        os.environ["FAKE_RDP_SCENARIO"]="disconnect-fail"
        self.a.disconnect()  # session disconnect fails, daemon stop confirms
        state=json.load(open(os.environ["FAKE_RDP_STATE"]))
        self.assertFalse(state.get("daemon"))
    def test_cancel_latches(self):
        self.a.connect()
        self.assertFalse(self.a.cancel_current())  # no child in flight
        with self.assertRaises(AdapterError): self.a.screenshot()
        with self.assertRaises(AdapterError): self.a.connect()
        self.a.disconnect()  # teardown still allowed
    def test_release_after_failed_press(self):
        calls=[]
        class P:
            def __init__(self,rc): self.returncode=rc; self.stdout=b""; self.stderr=b""
        def runner(argv,stdin,timeout):
            calls.append(argv[1:])
            # fail the 's' press (0x1F true), succeed everything else
            if argv[1]=="key-scancode" and "0x1F" in argv and "true" in argv:
                return P(1)
            return P(0)
        a=RdpAdapter(Path("/bin/x"),cfg(profile="vm"),runner=runner)
        with self.assertRaises(AdapterError): a.key("ctrl+s")
        releases=[c for c in calls if c[0]=="key-scancode" and "false" in c]
        self.assertEqual(len(releases),2)  # s and ctrl both released
    def test_daemon_start_failure_stops_daemon(self):
        calls=[]
        class P:
            def __init__(self,rc,out=b"",err=b""):
                self.returncode=rc; self.stdout=out; self.stderr=err
        def runner(argv,stdin,timeout):
            calls.append(argv[1:])
            if argv[1]=="daemon" and argv[2]=="start": return P(1)
            if argv[1]=="daemon" and argv[2]=="stop": return P(0)
            return P(0)
        with tempfile.TemporaryDirectory() as td:
            pw=Path(td)/"pw"; pw.write_text(SECRET); os.chmod(pw,0o600)
            a=RdpAdapter(Path("/bin/x"),cfg(password_file=pw,profile="vm"),
                         runner=runner,runtime_dir=td)
            with self.assertRaises(AdapterError): a.connect()
            self.assertEqual(list(Path(td).glob("overlay-*.rdp")),[])
        stops=[c for c in calls if c[:2]==["daemon","stop"]]
        self.assertGreaterEqual(len(stops),2)  # pre-start + failure cleanup
    def test_cert_mismatch_fails_connect(self):
        os.environ["FAKE_RDP_SCENARIO"]="cert-mismatch"
        with self.assertRaises(AdapterError): self.a.connect()
    # Finding 3: fake itself rejects forbidden argv/properties
    def test_fake_rejects_forbidden(self):
        env=dict(os.environ)
        bad=[["now","run","x"],["clipboard-get"],
            ["screenshot","--target","juju-pc","--format","png"],
            ["mouse-button","--button","left","--pressed","true","extra"],
            ["key-scancode","--scancode","0xZZ","--pressed","true"],
            ["connect","--target","juju-pc","--property","redirectclipboard:i:1"],
            ["connect","--prop","redirectclipboard:i:1"],
            ["daemon","start","--skip-certificate-check"],
            ["status","--target","../etc"]]
        for argv in bad:
            r=subprocess.run([str(FAKE),*argv],capture_output=True,env=env)
            self.assertNotEqual(r.returncode,0,argv)
        # tampered property value in otherwise-complete connect
        props=["--no-prompt","--no-auto-start"]
        for k,v in cfg().connect_properties():
            if k=="redirectclipboard": v="i:1"
            props+=["--prop",f"{k}:{v}"]
        r=subprocess.run([str(FAKE),"connect",*props],capture_output=True,env=env)
        self.assertNotEqual(r.returncode,0)

if __name__=="__main__": unittest.main()
