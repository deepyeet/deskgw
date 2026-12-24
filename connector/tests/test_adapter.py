import hashlib, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from rdp_adapter import (ALLOWED_SUBCOMMANDS, CONNECT_PROPERTIES,
    AdapterError, PolicyError, RdpAdapter, TargetConfig)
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
        self.assertEqual(props["ironrdp_rdpdr"],"i:0")
        argv=" ".join(self.a._connect_argv())
        for bad in (SECRET,"skip-certificate","skip_certificate","clipboard:i:1","rdpdr:i:1"):
            self.assertNotIn(bad,argv)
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
        bad=[("click","1","2","left","1","--skip-certificate-check"),
            ("click","--skip-certificate-check","2","left","1"),
            ("screenshot","--format","png","--output","/tmp/x"),
            ("screenshot","--format","jpeg"),("status","--verbose"),
            ("disconnect","x"),("move","1"),("move","1","2","3"),
            ("move","+1","2"),("move","01","2"),("move","0x10","2"),
            ("key","enter","extra"),("type","--stdin","hello"),
            ("type","hello"),("wait-frame","-1"),("wait-frame","60001"),
            ("wait-frame","1.5"),("scroll","0","0","0","101"),
            ("connect","--property","redirectclipboard:i:1"),
            ("connect","--skip-certificate-check")]
        for argv in bad:
            with self.assertRaises(PolicyError,msg=str(argv)):
                self.a._build_argv(*argv)
    def test_connect_argv_tamper_rejected(self):
        good=[]
        for k,v in cfg().connect_properties(): good+=["--property",f"{k}:{v}"]
        tampered=list(good); tampered[1]="full address:s:evil:3389"
        with self.assertRaises(PolicyError): self.a._build_argv("connect",*tampered)
        with self.assertRaises(PolicyError): self.a._build_argv("connect",*good[:-2])
    # Finding 2: host I5 gating
    def test_host_profile_gating(self):
        for chord in ("enter","esc","tab","space","up","down","left","right","pageup","pagedown"):
            self.a._build_argv("key",chord)
        for chord in ("ctrl+s","alt+tab","shift+tab","a","s","backspace","delete","home","ctrl+alt+delete"):
            with self.assertRaises(PolicyError,msg=chord): self.a.key(chord)
        with self.assertRaises(PolicyError): self.a.type_text("hello")
        with self.assertRaises(PolicyError): self.a._build_argv("type","--stdin")
    def test_host_allow_type_and_vm_profile(self):
        host=RdpAdapter(Path("/bin/x"),cfg(allow_type=True))
        host._build_argv("type","--stdin")
        with self.assertRaises(PolicyError): host.key("ctrl+s")  # allow_type != keys
        vm=RdpAdapter(Path("/bin/x"),cfg(profile="vm"))
        vm._build_argv("type","--stdin"); vm._build_argv("key","ctrl+s")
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
        class P: returncode=0; stdout=b"7"
        def runner(argv,stdin,timeout): seen["t"]=timeout; return P()
        a=RdpAdapter(Path("/bin/x"),cfg(),timeout_s=1.0,runner=runner)
        self.assertEqual(a.wait_frame(30000),7)
        self.assertGreaterEqual(seen["t"],35.0)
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
        full._build_argv("type","--stdin")
        full._build_argv("key","ctrl+s"); full._build_argv("key","alt+tab")
        full._build_argv("key","backspace")
        for chord in ("win+r","meta","super+l","ctrl+win"):
            with self.assertRaises(PolicyError): full.key(chord)
        with self.assertRaises(PolicyError): cfg(input_level="root")
        # defaults unchanged: host limited, vm full
        self.assertEqual(cfg().input_level,"limited")
        self.assertEqual(cfg(profile="vm").input_level,"full")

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
            self.assertNotIn(SECRET," ".join(argv))
    def test_drop_surfaces_error(self):
        self.a.connect(); os.environ["FAKE_RDP_SCENARIO"]="drop"
        with self.assertRaises(AdapterError): self.a.screenshot()
    def test_delay_times_out(self):
        self.a.connect(); os.environ["FAKE_RDP_SCENARIO"]="delay"; self.a._timeout=0.3
        with self.assertRaises(AdapterError): self.a.screenshot()
    def test_cert_mismatch_fails_connect(self):
        os.environ["FAKE_RDP_SCENARIO"]="cert-mismatch"
        with self.assertRaises(AdapterError): self.a.connect()
    # Finding 3: fake itself rejects forbidden argv/properties
    def test_fake_rejects_forbidden(self):
        env=dict(os.environ)
        bad=[["now","--target","juju-pc"],["clipboard","--target","juju-pc"],
            ["screenshot","--target","juju-pc","--format","png","--skip-certificate-check"],
            ["click","--target","juju-pc","1","2","left","1","extra"],
            ["key","--target","juju-pc","win+r"],
            ["connect","--target","juju-pc","--property","redirectclipboard:i:1"],
            ["status","--target","../etc"]]
        for argv in bad:
            r=subprocess.run([str(FAKE),*argv],capture_output=True,env=env)
            self.assertNotEqual(r.returncode,0,argv)
        # tampered property value in otherwise-complete connect
        props=[]
        for k,v in cfg().connect_properties():
            if k=="redirectclipboard": v="i:1"
            props+=["--property",f"{k}:{v}"]
        r=subprocess.run([str(FAKE),"connect","--target","juju-pc",*props],capture_output=True,env=env)
        self.assertNotEqual(r.returncode,0)

if __name__=="__main__": unittest.main()
