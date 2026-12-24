import json,os,sys,tempfile,time,unittest
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
from threading import Thread
os.environ["DESKGW_SHOT_DIR"]=tempfile.mkdtemp(prefix="deskgw-test-",dir="/tmp")
# Load client.py by path: `import client` would resolve to the client/
# package when discovered from connector/ (suite must not silently shrink).
import importlib.util
_spec=importlib.util.spec_from_file_location(
    "deskgw_client",Path(__file__).parents[1]/"client.py")
client=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(client)

PNG=b"\x89PNG\r\n\x1a\nfake"
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def _j(self,obj,code=200):
        b=json.dumps(obj).encode(); self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.headers.get("Authorization")!="Bearer testtoken": return self._j({"error":"auth"},403)
        if self.path.startswith("/v1/host/screenshot/"):
            self.send_response(200); self.send_header("Content-Type","image/png")
            self.send_header("X-Shot-Id",self.path.rsplit("/",1)[1])
            self.send_header("Content-Length",str(len(PNG))); self.end_headers()
            self.wfile.write(PNG)
        elif self.path=="/v1/host/status":
            self._j({"enabled":True,"state":"READY","epoch":1,"lease":None})
        elif "/screenshot" in self.path:
            self.send_response(200); self.send_header("Content-Type","image/png"); self.send_header("X-Shot-Id","s_1"); self.send_header("Content-Length",str(len(PNG))); self.end_headers(); self.wfile.write(PNG)
        elif "/preview/" in self.path:
            b=b"\xff\xd8fake"; self.send_response(200); self.send_header("X-Shot-Id","s_lr7"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
        else: self._j({"ok":True,"path":self.path})
    def do_POST(self):
        body=json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
        if self.path=="/v1/host/screenshot":
            sid="s_host_"+"a"*32
            self.send_response(200); self.send_header("Content-Type","image/png")
            self.send_header("X-Shot-Id",sid); self.send_header("X-Shot-Sha256","b"*64)
            self.send_header("X-Session-Epoch","1")
            self.send_header("Content-Length",str(len(PNG))); self.end_headers()
            self.wfile.write(PNG); return
        if self.path=="/v1/host/batch":
            return self._j({"completed_ops":len(body.get("ops",[])),"error":None,
                            "shot_id":"s_host_"+"c"*32,"shot_sha256":"d"*64})
        if self.path.startswith("/v1/host/"):
            return self._j({"ok":True,"state":"READY","echo":body})
        self._j({"ok":True,"echo":body})

class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv=HTTPServer(("127.0.0.1",0),H); Thread(target=cls.srv.serve_forever,daemon=True).start()
        os.environ["DESKGW_URL"]=f"http://127.0.0.1:{cls.srv.server_port}"
        os.environ["DESKGW_BEARER"]="testtoken"; os.environ["DESKGW_ALLOW_HTTP_LOOPBACK"]="1"
    def test_screenshot_tmpfs_0600_ack(self):
        import hashlib,stat as _st
        td=tempfile.mkdtemp(dir="/tmp"); pw=Path(td)/"pw"; pw.write_text("x"); os.chmod(pw,0o600)
        fake=str(Path(__file__).resolve().parents[2]/"fakes"/"fake_ironrdp_agent.py")
        sshfake=Path(td)/"fake-ssh"; sshfake.write_text(
            "#!/usr/bin/env python3\nimport socket,sys,time\n"
            "port=int([a for a in sys.argv if ':127.0.0.1:' in a][0].split(':')[1])\n"
            "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
            "s.bind(('127.0.0.1',port)); s.listen(1); time.sleep(30)\n")
        os.chmod(sshfake,0o755)
        os.environ.update(DESKLIB_SSH_HOST="juju-vm.tail123.ts.net",DESKLIB_BINARY=fake,
            DESKLIB_SSH_BINARY=str(sshfake),DESKLIB_LOCAL_PORT="14389",
            DESKLIB_USERNAME="muse",DESKLIB_CERT_SHA256="a"*64,DESKLIB_PASSWORD_FILE=str(pw),
            DESKLIB_ALLOW_FAKE_ENV="1",FAKE_RDP_STATE=td+"/s.json",FAKE_RDP_SCENARIO="normal")
        self.assertEqual(client.main(["desktop","screenshot","vm"]),0)
        shots=list(Path(os.environ["DESKGW_SHOT_DIR"]).glob("s_*.png")); self.assertTrue(shots)
        p=shots[0]
        self.assertTrue(p.exists()); self.assertEqual(oct(p.stat().st_mode)[-3:],"600")
        self.assertEqual(oct(p.parent.stat().st_mode)[-3:],"700")
        self.assertNotIn("workspace",str(p))
        self.assertTrue(p.name.startswith("s_vm_"))
        self.assertEqual(client.main(["desktop","ack",p.stem]),0); self.assertFalse(p.exists())
        # region crop + --out (workspace allowed for VM shots)
        outp=str(Path(td)/"crop.png")
        self.assertEqual(client.main(["desktop","screenshot","vm","--region","10,5,30,20","--out",outp]),0)
        sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
        from desklib.imaging import png_size
        self.assertEqual(png_size(Path(outp).read_bytes()),(30,20))
        self.assertEqual(client.main(["desktop","screenshot","vm","--region","1590,990,30,20"]),1)
    def test_reaper_ttl(self):
        p=Path(client.save_image("s_old",PNG)); old=time.time()-601; os.utime(p,(old,old))
        self.assertGreaterEqual(client.reap(),1); self.assertFalse(p.exists())
        # VM shots: 24h retention, survive 601s, reaped after 24h
        v=Path(client.save_image("s_vm_old",PNG)); os.utime(v,(old,old)); client.reap()
        self.assertTrue(v.exists())
        old=time.time()-86401; os.utime(v,(old,old)); client.reap(); self.assertFalse(v.exists())
    def test_batch_validation(self):
        client.validate_batch({"base_shot":"s_1","ops":[{"op":"click","x":1,"y":2}]})
        for bad in [{"base_shot":"s_1","ops":[{"op":"shell"}]},
                    {"base_shot":"s_1","ops":[{"op":"key","chord":"win+r"}]},
                    {"base_shot":"../x","ops":[{"op":"click"}]},
                    {"base_shot":"s_1","ops":[{"op":"click"}]*21}]:
            with self.assertRaises(client.ClientError): client.validate_batch(bad)
    def test_no_session_ops_and_lr(self):
        with self.assertRaises(SystemExit):  # stale session ops removed
            client.main(["session","request","--scope","lr-write"])
        self.assertEqual(client.main(["lr","preview","7"]),0)
        self.assertEqual(client.main(["lr","preview","/etc/passwd"]),1)
        self.assertEqual(client.main(["lr","export","1","2"]),0)
    def test_gateway_url_pin(self):
        os.environ.pop("DESKGW_ALLOW_HTTP_LOOPBACK",None); os.environ.pop("DESKGW_PINNED_HOST",None)
        for ok in ["https://pi.tail123.ts.net","https://100.68.1.2:8443","https://[fd7a:115c:a1e0::1]"]:
            self.assertEqual(client.validate_gateway_url(ok),ok)
        for bad in ["http://pi.tail123.ts.net","https://example.com","https://192.168.1.2",
                    "https://user@pi.tail123.ts.net","https://pi.tail123.ts.net/path",
                    "https://pi.tail123.ts.net.evil.com",""]:
            with self.assertRaises(client.ClientError): client.validate_gateway_url(bad)
        os.environ["DESKGW_PINNED_HOST"]="pi.tail123.ts.net"
        with self.assertRaises(client.ClientError): client.validate_gateway_url("https://other.tail123.ts.net")
        os.environ.pop("DESKGW_PINNED_HOST",None); os.environ["DESKGW_ALLOW_HTTP_LOOPBACK"]="1"
    def test_shot_dir_symlink_and_owner_refused(self):
        real=tempfile.mkdtemp(prefix="deskgw-real-",dir="/tmp")
        link=os.path.join("/tmp",f"deskgw-link-{os.getpid()}")
        try: os.symlink(real,link)
        except FileExistsError: pass
        os.environ["DESKGW_SHOT_DIR"]=link
        with self.assertRaises(client.ClientError): client.shot_dir()
        os.unlink(link)
        os.environ["DESKGW_SHOT_DIR"]=real
        orig=client.os.getuid
        client.os.getuid=lambda: orig()+9999
        try:
            with self.assertRaises(client.ClientError): client.shot_dir()
        finally: client.os.getuid=orig
        os.environ["DESKGW_SHOT_DIR"]=tempfile.mkdtemp(prefix="deskgw-test-",dir="/tmp")
    def test_workspace_shot_dir_refused(self):
        os.environ["DESKGW_SHOT_DIR"]="/home/x/workspace/shots"
        with self.assertRaises(client.ClientError): client.shot_dir()
        os.environ["DESKGW_SHOT_DIR"]=tempfile.mkdtemp(prefix="deskgw-test-",dir="/tmp")

class HostClient(unittest.TestCase):
    setUpClass=classmethod(lambda cls: T.setUpClass())
    def test_host_commands(self):
        self.assertEqual(client.main(["desktop","session","host","status"]),0)
        self.assertEqual(client.main(["desktop","session","host","open"]),0)
        self.assertEqual(client.main(["desktop","screenshot","host"]),0)
        sid="s_host_"+"a"*32
        p=Path(os.environ["DESKGW_SHOT_DIR"])/(sid+".png")
        self.assertTrue(p.exists())
        self.assertEqual(oct(p.stat().st_mode)[-3:],"600")
        # --out refused for host, never workspace
        self.assertEqual(client.main(["desktop","screenshot","host",
                                      "--out","/tmp/x.png"]),1)
        ops=Path(tempfile.mkdtemp(dir="/tmp"))/"ops.json"
        ops.write_text(json.dumps({"base_shot":sid,"ops":[
            {"op":"move","x":1,"y":1}]}))
        self.assertEqual(client.main(["desktop","batch","host",str(ops)]),0)
        self.assertTrue((Path(os.environ["DESKGW_SHOT_DIR"])/
                         ("s_host_"+"c"*32+".png")).exists())
        self.assertEqual(client.main(["desktop","ack","host",sid]),0)
        self.assertFalse(p.exists())
        # close acks remaining host shots locally
        self.assertEqual(client.main(["desktop","session","host","close"]),0)
        self.assertEqual(list(Path(os.environ["DESKGW_SHOT_DIR"]).glob("s_host_*.png")),[])
    def test_host_tmpfs_hard_error(self):
        # non-tmpfs shot dir: hard error for host-class saves, warning only else
        orig=client._is_tmpfs
        client._is_tmpfs=lambda p: False
        try:
            with self.assertRaises(client.ClientError):
                client.save_image("s_host_"+"e"*32,PNG,require_tmpfs=True)
            client.save_image("s_vm_ok",PNG)  # VM path still warns only
        finally:
            client._is_tmpfs=orig

if __name__=="__main__": unittest.main()
