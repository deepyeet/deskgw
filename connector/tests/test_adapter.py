import hashlib, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from rdp_adapter import (ALLOWED_SUBCOMMANDS, CONNECT_PROPERTIES,
    AdapterError, InputNotSent, PolicyError, RdpAdapter, TargetConfig,
    TypePartial, check_type_text, validate_chord)
from desklib.agent_rpc import (RpcError, RpcTimeout, RpcTransportError,
    StatusInfo)
FAKE=Path(__file__).resolve().parents[1]/"fakes"/"fake_ironrdp_agent.py"
SECRET="SENTINEL-PASSWORD-9f3"
FORBIDDEN=("now","rail","clipboard","rdpdr","gw-forward","trust","remove-trust","untrust","cert","shell","exec","run")
def cfg(**kw):
    base=dict(target_id="juju-pc",host="juju-pc.tailnet",port=3389,username="yiyang",
        cert_fingerprint="a"*64,password_file=Path("/run/deskgw/juju.overlay"))
    base.update(kw); return TargetConfig(**base)

class StubRpc:
    """In-memory AgentRpc stand-in recording calls (U7 seam)."""
    def __init__(self):
        self.calls=[]; self.errors={}
        self.status_info=StatusInfo(
            state="Connected",destination="juju-pc.tailnet:3389",
            width=1600,height=1000,credentials_loaded=True,
            frame_number=42,session_id=1)
        self.wait_info=None
    def _call(self,name,*args,**kw):
        self.calls.append((name,args,kw))
        err=self.errors.get(name)
        if isinstance(err,list):
            err=err.pop(0) if err else None
        if err is not None: raise err
    def status(self,timeout_s=None):
        self._call("status",timeout_s=timeout_s); return self.status_info
    def wait_frame(self,after,timeout_ms,timeout_s=None):
        self._call("wait_frame",after,timeout_ms,timeout_s=timeout_s)
        return self.wait_info or self.status_info
    def screenshot(self,timeout_s=None):
        self._call("screenshot",timeout_s=timeout_s)
        return (1600,1000,b"\x89PNGstub")
    def mouse_move(self,x,y,timeout_s=None): self._call("mouse_move",x,y)
    def mouse_button(self,button,pressed,timeout_s=None):
        self._call("mouse_button",button,pressed)
    def wheel(self,delta,horizontal,timeout_s=None):
        self._call("wheel",delta,horizontal)
    def key_batch(self,events,timeout_s=None):
        self._call("key_batch",list(events))
    def unicode_text(self,text,timeout_s=None):
        self._call("unicode_text",text)
def rpc_adapter(stub=None,runner=None,**cfgkw):
    stub=stub or StubRpc()
    a=RdpAdapter(Path("/bin/x"),cfg(**cfgkw),runner=runner,
        rpc_factory=lambda path,timeout,on_socket: stub)
    return a,stub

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
        host,stub=rpc_adapter(allow_type=True)
        host.type_text("hi")
        self.assertEqual([c[0] for c in stub.calls],["key_batch"])  # ASCII: scancodes, not UnicodeText (Windows drops it)
        with self.assertRaises(PolicyError): host.key("ctrl+s")  # allow_type != keys
        vm,stub=rpc_adapter(profile="vm")
        vm.type_text("hi"); vm._validate_chord("ctrl+s")
        # U7: no CLI typing path exists to fall back to.
        for sub in ("type-unicode","key-scancode","mouse-move",
                    "mouse-button","wheel","screenshot","wait-frame"):
            with self.assertRaises(PolicyError,msg=sub):
                vm._build_argv(sub)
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
        # Socket timeout is slice+grace (U4 review over RPC, U7):
        # a 30s wait gets >=35s before the daemon is called hung.
        a,stub=rpc_adapter()
        stub.status_info=StatusInfo(state="Connected",frame_number=6)
        stub.wait_info=StatusInfo(state="Connected",frame_number=7)
        a._timeout=1.0
        self.assertEqual(a.wait_frame(30000),7)
        name,args,kw=stub.calls[-1]
        self.assertEqual((name,args),("wait_frame",(6,30000)))
        self.assertGreaterEqual(kw["timeout_s"],35.0)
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
        full,stub=rpc_adapter(input_level="full")
        full.type_text("hi")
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
    RdpAdapter.sent is False at op start, True once an input message
    is being sent, so a refusal before sending is distinguishable."""
    def _adapter(self):
        a,stub=rpc_adapter(profile="vm")
        return a,stub.calls
    def test_refused_ops_spawn_nothing_and_sent_stays_false(self):
        a,calls=self._adapter()
        for fn in (lambda:a.key("escape"),lambda:a.key("alt+f4"),
                   lambda:a.key("foo"),lambda:a.key("ctrl+alt+delete"),
                   lambda:a.type_text("a"*100+"\x1b"),
                   lambda:a.type_text("\ud800"),
                   lambda:a.click(-1,0)):
            with self.assertRaises(PolicyError): fn()
            self.assertFalse(a.sent)
        self.assertEqual(calls,[])  # no partial typing, nothing sent
    def test_sent_true_once_input_sent_and_reset_next_op(self):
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
        with self.assertRaises(AdapterError) as cm:
            a._run(a._build_argv("status"))
        self.assertEqual(cm.exception.reason,"BINARY_UNREADABLE")
        # Socket input failure: CLI_ERROR, typed text never in error.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["key_batch"]=RpcTransportError("daemon socket unavailable")
        with self.assertRaises(AdapterError) as cm: a.type_text("secret")
        self.assertEqual(cm.exception.reason,"CLI_ERROR")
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
                         ("disconnect","CLI_ERROR")):
            a=self._runner_adapter(fail_sub=sub)
            with self.assertRaises(AdapterError,msg=sub) as cm:
                a._run(a._build_argv(sub,*(
                    ("trust",a._cfg.endpoint,a._cfg.fingerprint) if sub=="cert"
                    else a._connect_args() if sub=="connect"
                    else ())))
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
        a,stub=rpc_adapter(profile="vm")
        stub.errors["mouse_move"]=RpcTimeout("timed out",sent=True)
        with self.assertRaises(AdapterError) as cm:
            a.move(1,1)
        self.assertEqual(cm.exception.reason,"CLI_ERROR")
        self.assertTrue(a.sent)


class FrameNumberU4Tests(unittest.TestCase):
    """U4/U7: frame_number() -> int|None over RPC status;
    wait_frame_after() -> int|None on the daemon's typed timeout,
    raises when the session ended (message text is the only
    discriminator) and on socket slice+grace expiry (hung daemon)."""
    def test_frame_number_connected_and_none_cases(self):
        a,stub=rpc_adapter()
        self.assertEqual(a.frame_number(),42)
        stub.status_info=StatusInfo(state="NoSession")
        self.assertIsNone(a.frame_number())
        stub.status_info=StatusInfo(state="Connected")  # no frame
        self.assertIsNone(a.frame_number())
        stub.errors["status"]=RpcTransportError("no daemon")
        self.assertIsNone(a.frame_number())
    def test_wait_frame_after_newer_timeout_and_ended(self):
        a,stub=rpc_adapter()
        stub.wait_info=StatusInfo(state="Connected",frame_number=7)
        self.assertEqual(a.wait_frame_after(6,1000),7)
        self.assertIsNone(a.wait_frame_after(7,1000))  # not newer
        stub.errors["wait_frame"]=RpcError(
            "Unavailable","frame wait timed out at frame 6")
        self.assertIsNone(a.wait_frame_after(6,1000))
        stub.errors["wait_frame"]=RpcError(
            "Unavailable","session ended at frame 6")
        with self.assertRaises(AdapterError):
            a.wait_frame_after(6,1000)
        stub.errors["wait_frame"]=RpcError(
            "Unavailable","no active session")
        with self.assertRaises(AdapterError):
            a.wait_frame_after(6,1000)
        del stub.errors["wait_frame"]
        stub.wait_info=StatusInfo(state="Disconnected",frame_number=7)
        with self.assertRaises(AdapterError):
            a.wait_frame_after(6,1000)
        with self.assertRaises(PolicyError):
            a.wait_frame_after(-1,1000)
        with self.assertRaises(PolicyError):
            a.wait_frame_after(6,60001)
    def test_wait_frame_daemon_hang_slice_plus_grace_raises(self):
        # U4 review 6 over RPC (U7): socket timeout is slice+grace
        # (not the 30s connect timeout) and exceeding it raises
        # AdapterTimeout instead of returning None as if the daemon
        # had answered "timed out" -- a hung daemon must not read as
        # no-new-frame.
        from rdp_adapter import AdapterTimeout
        a,stub=rpc_adapter()
        a._timeout=30.0
        stub.errors["wait_frame"]=RpcTimeout("timed out",sent=True)
        with self.assertRaises(AdapterTimeout):
            a.wait_frame_after(6,250)
        self.assertAlmostEqual(stub.calls[-1][2]["timeout_s"],5.25)
        # The daemon's own typed timeout reply still returns None.
        stub.errors["wait_frame"]=RpcError(
            "Unavailable","frame wait timed out at frame 6")
        self.assertIsNone(a.wait_frame_after(6,250))

class InputVocabU8Tests(unittest.TestCase):
    """U8: f1-f12/punctuation/insert keys, alt+f4 refused, click/drag
    mods held and always released, stepped drag, type Enter/Tab."""
    def test_new_keys_scancodes_and_guards(self):
        a,stub=rpc_adapter(profile="vm")
        want={"f1":0x3B,"f5":0x3F,"f10":0x44,"f11":0x57,"f12":0x58,
              "minus":0x0C,"equals":0x0D,"lbracket":0x1A,
              "rbracket":0x1B,"semicolon":0x27,"quote":0x28,
              "backtick":0x29,"backslash":0x2B,"comma":0x33,
              "period":0x34,"slash":0x35,"insert":0xE052}
        for key,code in want.items():
            stub.calls.clear(); a.key(key)
            self.assertEqual(stub.calls[0][1][0],
                [("scancode",code,True),("scancode",code,False)],key)
        stub.calls.clear()
        for chord in ("alt+f4","f4+alt","win+r","meta","super"):
            with self.assertRaises(PolicyError,msg=chord): a.key(chord)
        self.assertEqual(stub.calls,[])  # zero input
        limited,stub=rpc_adapter()  # host limited default
        with self.assertRaises(PolicyError): limited.key("f5")
        with self.assertRaises(PolicyError):
            limited.click(1,1,mods=["ctrl"])
        self.assertEqual(stub.calls,[])
    def test_mods_click_sequence_and_release_after_failure(self):
        a,stub=rpc_adapter(profile="vm")
        a.click(10,20,mods=["ctrl","shift"])
        self.assertEqual([c[0] for c in stub.calls],
            ["mouse_move","key_batch","mouse_button","mouse_button",
             "key_batch"])
        self.assertEqual(stub.calls[1][1][0],
            [("scancode",0x1D,True),("scancode",0x2A,True)])
        self.assertEqual(stub.calls[4][1][0],
            [("scancode",0x2A,False),("scancode",0x1D,False)])
        # Button press fails outcome-unknown: button and mods released.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["mouse_button"]=[
            RpcTransportError("broken",sent=True),None]
        with self.assertRaises(AdapterError):
            a.click(10,20,mods=["ctrl"])
        self.assertEqual([c[0] for c in stub.calls],
            ["mouse_move","key_batch","mouse_button","mouse_button",
             "key_batch"])
        self.assertEqual(stub.calls[-1][1][0],
            [("scancode",0x1D,False)])
        # Typed mod-press refusal: nothing pressed, no release sent.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["key_batch"]=RpcError(
            "Unavailable","session input channel is full")
        with self.assertRaises(InputNotSent):
            a.click(10,20,mods=["ctrl"])
        self.assertEqual([c[0] for c in stub.calls],
                         ["mouse_move","key_batch"])
    def test_mods_released_after_stop(self):
        a,stub=rpc_adapter(profile="vm")
        orig=stub.mouse_button
        def stop_then_fail(button,pressed,timeout_s=None):
            if pressed:
                stub.calls.append(("mouse_button",(button,pressed),{}))
                a.cancel_current()  # STOP lands mid-click
                raise RpcTransportError("socket shut down",sent=True)
            return orig(button,pressed,timeout_s)
        stub.mouse_button=stop_then_fail
        with self.assertRaises(AdapterError):
            a.click(10,20,mods=["alt"])
        # Releases bypass the cancel latch: button up, then alt up.
        self.assertEqual(stub.calls[-2][1],("left",False))
        self.assertEqual(stub.calls[-1][0],"key_batch")
        self.assertEqual(stub.calls[-1][1][0],
            [("scancode",0x38,False)])
    def test_drag_steps_interpolation(self):
        a,stub=rpc_adapter(profile="vm")
        a.drag(0,0,100,50,steps=1)
        moves=[c[1] for c in stub.calls if c[0]=="mouse_move"]
        self.assertEqual(moves,[(0,0),(100,50)])
        a,stub=rpc_adapter(profile="vm")
        a.drag(0,0,100,50)  # default 10 steps
        moves=[c[1] for c in stub.calls if c[0]=="mouse_move"]
        self.assertEqual(len(moves),11)
        self.assertEqual(moves[1],(10,5))
        self.assertEqual(moves[-1],(100,50))
        for bad in (0,51,True,"5"):
            with self.assertRaises(PolicyError): a.drag(0,0,1,1,steps=bad)
        with self.assertRaises(PolicyError):
            a.drag(0,0,1,1,mods=["ctrl","ctrl"])
        with self.assertRaises(PolicyError):
            a.click(1,1,mods=["win"])
    def test_type_enter_tab_segmentation(self):
        a,stub=rpc_adapter(profile="vm")
        a.type_text("a\nb\tc\r\nd\re")
        kinds=[(c[0],c[1]) for c in stub.calls]
        def batch(code):
            return ("key_batch",([("scancode",code,True),
                                   ("scancode",code,False)],))
        self.assertEqual(kinds,[
            batch(0x1E),   # a (ASCII scancode, not UnicodeText)
            batch(0x1C),   # Enter
            batch(0x30),   # b
            batch(0x0F),   # Tab
            batch(0x2E),   # c
            batch(0x1C),   # CRLF: one Enter
            batch(0x20),   # d
            batch(0x1C),   # lone CR: Enter
            batch(0x12)])  # e
        # Partial count spans segments in original characters:
        # "ab" batch accepted, Enter batch refused.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["key_batch"]=[None,RpcError(
            "Unavailable","session input channel is full")]
        with self.assertRaises(TypePartial) as cm:
            a.type_text("ab\ncd")
        self.assertEqual(cm.exception.typed_chars,2)
        a,stub=rpc_adapter(profile="vm")
        stub.errors["key_batch"]=RpcError(
            "Unavailable","session input channel is full")
        with self.assertRaises(InputNotSent):
            a.type_text("\nabc")

    def test_type_ascii_scancodes_shift_and_packing(self):
        # Windows host drops UnicodeText silently; printable ASCII
        # must go as US-layout scancode press/release, shifted chars
        # wrapped in shift (0x2A), packed whole into <=10-event
        # batches (daemon KeyBatch limit), shift never held across
        # a batch boundary.
        a,stub=rpc_adapter(profile="vm")
        a.type_text("Aa1! -_\\|~`\"'")
        self.assertEqual([c[0] for c in stub.calls],["key_batch"]*5)
        batches=[c[1][0] for c in stub.calls]
        self.assertEqual([len(b) for b in batches],[8,8,10,10,2])
        def ev(code,pressed): return ("scancode",code,pressed)
        def tap(code): return [ev(code,True),ev(code,False)]
        def shifted(code): return [ev(0x2A,True)]+tap(code)+[ev(0x2A,False)]
        self.assertEqual([e for b in batches for e in b],
            shifted(0x1E)+tap(0x1E)+tap(0x02)+shifted(0x02)      # Aa1!
            +tap(0x39)+tap(0x0C)+shifted(0x0C)                   # space -_
            +tap(0x2B)+shifted(0x2B)+shifted(0x29)+tap(0x29)     # \|~`
            +shifted(0x28)+tap(0x28))                            # "'
        # Every printable ASCII char: scancodes only, balanced
        # press/release per batch, 47 of 95 need shift.
        import string
        a,stub=rpc_adapter(profile="vm")
        a.type_text(string.printable[:95])
        self.assertEqual({c[0] for c in stub.calls},{"key_batch"})
        batches=[c[1][0] for c in stub.calls]
        self.assertTrue(all(1<=len(b)<=10 for b in batches))
        for b in batches:
            held=set()
            for kind,code,pressed in b:
                self.assertEqual(kind,"scancode")
                if pressed:
                    self.assertNotIn(code,held); held.add(code)
                else:
                    self.assertIn(code,held); held.discard(code)
            self.assertEqual(held,set())  # nothing held across batches
        presses=[code for b in batches for _,code,p in b if p]
        self.assertEqual(len(presses),95+47)
        self.assertEqual(presses.count(0x2A),47)
    def test_type_non_ascii_unicode_fallback_and_mixed(self):
        # Non-ASCII keeps UnicodeText, chunked at 96; ASCII either
        # side stays scancode and order is preserved.
        a,stub=rpc_adapter(profile="vm")
        a.type_text("é"*200)
        self.assertEqual([len(c[1][0]) for c in stub.calls],[96,96,8])
        self.assertEqual({c[0] for c in stub.calls},{"unicode_text"})
        a,stub=rpc_adapter(profile="vm")
        a.type_text("abé漢\nZ")
        self.assertEqual([c[0] for c in stub.calls],
            ["key_batch","unicode_text","key_batch","key_batch"])
        self.assertEqual(stub.calls[1][1],("é漢",))
        # Partial: refused UnicodeText segment after accepted ASCII
        # counts only the accepted prefix; refused first ASCII
        # batch is InputNotSent, later batch TypePartial by chars.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["unicode_text"]=RpcError(
            "Unavailable","session input channel is full")
        with self.assertRaises(TypePartial) as cm:
            a.type_text("abé")
        self.assertEqual((cm.exception.typed_chars,cm.exception.accepted),(2,1))
        a,stub=rpc_adapter(profile="vm")
        stub.errors["key_batch"]=[None,RpcError(
            "Unavailable","session input channel is full")]
        with self.assertRaises(TypePartial) as cm:
            a.type_text("abcdef")  # batches of 5 + 1 unshifted chars
        self.assertEqual((cm.exception.typed_chars,cm.exception.accepted),(5,1))
        a,stub=rpc_adapter(profile="vm")
        stub.errors["key_batch"]=RpcError(
            "Unavailable","session input channel is full")
        with self.assertRaises(InputNotSent):
            a.type_text("Hello!")

    def test_u7u8_review_partial_accounting_and_releases(self):
        # Move accepted, button press typed-refused: OP_PARTIAL,
        # accepted=1, and no release for a press that never landed.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["mouse_button"]=RpcError(
            "Unavailable","session input channel is full")
        with self.assertRaises(InputNotSent) as cm:
            a.click(10,20)
        self.assertEqual((cm.exception.code,cm.exception.accepted),
                         ("OP_PARTIAL",1))
        self.assertEqual([c[0] for c in stub.calls],
                         ["mouse_move","mouse_button"])
        # Scroll: move + one notch accepted, second refused.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["wheel"]=[None,RpcError(
            "Unavailable","session input channel is full")]
        with self.assertRaises(InputNotSent) as cm:
            a.scroll(5,5,0,2)
        self.assertEqual((cm.exception.code,cm.exception.accepted),
                         ("OP_PARTIAL",2))
        # Transport failure before sending anything: not-sent.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["mouse_move"]=RpcTransportError(
            "daemon socket unavailable",sent=False)
        with self.assertRaises(InputNotSent) as cm:
            a.click(10,20)
        self.assertEqual((cm.exception.code,cm.exception.accepted),
                         ("OP_NOT_SENT",0))
        # Daemon vanishing mid-op after the move landed: unknown.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["mouse_button"]=RpcTransportError(
            "daemon socket unavailable",sent=False)
        with self.assertRaises(AdapterError) as cm:
            a.click(10,20)
        self.assertNotIsInstance(cm.exception,InputNotSent)
        # Unconfirmed button release after an accepted press:
        # outcome-unknown, never OP_PARTIAL (button may stay held).
        a,stub=rpc_adapter(profile="vm")
        stub.errors["mouse_button"]=[None,RpcError(
            "Unavailable","session input channel is full")]
        with self.assertRaises(AdapterError) as cm:
            a.click(10,20)
        self.assertNotIsInstance(cm.exception,InputNotSent)
        # Unconfirmed mods release after a completed click: unknown.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["key_batch"]=[None,RpcError(
            "Unavailable","session input channel is full")]
        with self.assertRaises(AdapterError) as cm:
            a.click(10,20,mods=["ctrl"])
        self.assertNotIsInstance(cm.exception,InputNotSent)
        # Unhashable mods element: PolicyError, not TypeError.
        a,stub=rpc_adapter(profile="vm")
        with self.assertRaises(PolicyError):
            a.click(1,1,mods=[["ctrl"]])
        with self.assertRaises(PolicyError):
            a.drag(1,1,2,2,mods=[{"ctrl":1}])
        self.assertEqual(stub.calls,[])


class FakeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); td=Path(self.tmp.name)
        self.log=td/"log.jsonl"
        os.environ.update(FAKE_RDP_STATE=str(td/"s.json"),FAKE_RDP_LOG=str(self.log),FAKE_RDP_SCENARIO="normal")
        pw=td/"overlay"; pw.write_text(SECRET); os.chmod(pw,0o600)
        self.pw=pw
        self.a=RdpAdapter(FAKE,cfg(password_file=pw,profile="vm"),timeout_s=5,allow_fake_env=True)
    def tearDown(self):
        try: self.a.disconnect()  # stops fake daemon + socket server
        except Exception: pass
        for k in list(os.environ):
            if k.startswith("FAKE_RDP_"): del os.environ[k]
        self.tmp.cleanup()
    def entries(self):
        return [json.loads(l) for l in self.log.read_text().splitlines()]
    def recorded(self):
        return [e["argv"] for e in self.entries() if "argv" in e]
    def rpc_recorded(self):
        return [e for e in self.entries() if "rpc" in e]
    def set_scenario(self,name):
        # After connect no CLI child runs to inherit a new env value;
        # the socket server reads scenario from the state file (U7).
        path=Path(os.environ["FAKE_RDP_STATE"])
        state=json.load(open(path)) if path.exists() else {}
        state["scenario"]=name
        tmp=path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state)); os.replace(tmp,path)
    def test_happy_path_and_no_secrets_in_argv(self):
        self.a.connect(); self.assertEqual(self.a.status(),"ready")
        self.assertTrue(self.a.screenshot().startswith(b"\x89PNG"))
        frame=self.a.frame_number()
        self.a.click(10,10); self.a.key("ctrl+s"); self.a.type_text("hello")
        self.assertGreater(self.a.wait_frame_after(frame,1000),frame)
        self.a.disconnect()
        for argv in self.recorded():
            self.assertIn(argv[1],ALLOWED_SUBCOMMANDS)
            self.assertNotIn("--target",argv)
            self.assertNotIn(SECRET," ".join(argv))
        # U7: no input child processes during the batch; input and
        # frames are socket RPC, typed text nowhere in the log.
        self.assertTrue({argv[1] for argv in self.recorded()}
            <= {"daemon","cert","connect","status","disconnect"})
        rpc=[e["rpc"] for e in self.rpc_recorded()]
        for name in ("mouse_move","mouse_button","key_batch",
                     "screenshot","wait_frame"):
            self.assertIn(name,rpc)
        # ASCII typing is scancodes: no UnicodeText (Windows drops it).
        self.assertNotIn("unicode_text",rpc)
        log_text=self.log.read_text()
        self.assertNotIn(SECRET,log_text)
        self.assertNotIn("hello",log_text)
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
        self.set_scenario("wait-timeout")
        self.assertIsNone(self.a.wait_frame_after(self.a.frame_number(),100))
        self.a.disconnect()
        self.assertIsNone(self.a.frame_number())
    def test_drop_surfaces_error(self):
        self.a.connect(); self.set_scenario("drop")
        with self.assertRaises(AdapterError): self.a.screenshot()
    def test_delay_times_out(self):
        self.a.connect(); self.set_scenario("delay"); self.a._timeout=0.3
        with self.assertRaises(AdapterError): self.a.screenshot()
    def test_type_chunking_and_status_shapes(self):
        self.a.connect()
        # ASCII: 200 unshifted chars pack 5 per <=10-event KeyBatch.
        self.a.type_text("x"*200)
        batches=[e["events"] for e in self.rpc_recorded()
                 if e["rpc"]=="key_batch"]
        self.assertEqual([len(b) for b in batches],[10]*40)
        self.assertNotIn("unicode_text",
                         [e["rpc"] for e in self.rpc_recorded()])
        # Non-ASCII: UnicodeText chunks of 96+96+8, none over limit.
        self.a.type_text("é"*200)
        chunks=[e["text_len"] for e in self.rpc_recorded()
                if e["rpc"]=="unicode_text"]
        self.assertEqual(chunks,[96,96,8])
        self.set_scenario("status-closed")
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
        self.a.type_text("- item --help")  # no argv: no flag smuggling
        batches=[e["events"] for e in self.rpc_recorded()
                 if e["rpc"]=="key_batch"]
        self.assertEqual([len(b) for b in batches],[10,10,6])
        self.assertNotIn("unicode_text",
                         [e["rpc"] for e in self.rpc_recorded()])
        self.assertNotIn("--help",self.log.read_text())
        self.a.scroll(10,10,2,-3)
        wheels=[(e["delta"],e["horizontal"]) for e in self.rpc_recorded()
                if e["rpc"]=="wheel"]
        # dy=-3 up: three +120 vertical; dx=2 right: two +120 horizontal
        self.assertEqual(wheels,[(120,False)]*3+[(120,True)]*2)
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
        self.set_scenario("disconnect-fail")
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
        # Button press fails outcome-unknown: release still runs and
        # the original error stays primary. Chord is one atomic
        # KeyBatch: a typed refusal pressed nothing, no releases.
        a,stub=rpc_adapter(profile="vm")
        stub.errors["mouse_button"]=[
            RpcTransportError("broken",sent=True),None]
        with self.assertRaises(AdapterError): a.click(1,1)
        self.assertEqual([c[0] for c in stub.calls],
                         ["mouse_move","mouse_button","mouse_button"])
        self.assertEqual(stub.calls[-1][1],("left",False))
        a,stub=rpc_adapter(profile="vm")
        stub.errors["key_batch"]=RpcError(
            "Unavailable","session input channel is full")
        with self.assertRaises(InputNotSent): a.key("ctrl+s")
        self.assertEqual(len(stub.calls),1)
        self.assertEqual(stub.calls[0][1][0],
            [("scancode",0x1D,True),("scancode",0x1F,True),
             ("scancode",0x1F,False),("scancode",0x1D,False)])
    def test_compat_check_mismatch_down_and_no_frame(self):
        # U7: RPC status must decode and match the CLI's, or connect
        # fails RPC_INCOMPATIBLE with the daemon stopped -- and no
        # fallback to CLI typing.
        for scenario in ("rpc-mismatch","rpc-down","rpc-no-frame"):
            os.environ["FAKE_RDP_SCENARIO"]=scenario
            self.a=RdpAdapter(FAKE,cfg(password_file=self.pw,profile="vm"),
                              timeout_s=5,allow_fake_env=True)
            with self.assertRaises(AdapterError,msg=scenario) as cm:
                self.a.connect()
            self.assertEqual(cm.exception.reason,"RPC_INCOMPATIBLE",scenario)
            state=json.load(open(os.environ["FAKE_RDP_STATE"]))
            self.assertFalse(state.get("daemon"),scenario)
            self.assertFalse(state.get("credentials"),scenario)
            self.a.disconnect()  # idempotent teardown
    def test_input_refused_and_type_partial(self):
        self.a.connect(); self.set_scenario("input-refused")
        with self.assertRaises(InputNotSent): self.a.click(10,10)
        with self.assertRaises(InputNotSent): self.a.type_text("hello")
        self.set_scenario("type-partial")
        with self.assertRaises(TypePartial) as cm:
            self.a.type_text("x"*200)
        self.assertEqual(cm.exception.typed_chars,5)  # first 5-char KeyBatch
        self.a.disconnect()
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
