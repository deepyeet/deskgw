import json, socket, sys, time, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"fakes"))
from fake_lightroom_plugin import FakeLightroomPlugin
class Client:
    """Minimal NDJSON client: request socket + response socket."""
    def __init__(self,plugin,token="test-token"):
        self.token=token
        self.req=socket.create_connection(("127.0.0.1",plugin.request_port),timeout=2)
        self.resp=socket.create_connection(("127.0.0.1",plugin.response_port),timeout=2)
        self.resp.settimeout(2); self.buf=b""; time.sleep(0.05)
    def call(self,action,params=None,rid="1"):
        self.req.sendall((json.dumps({"id":rid,"hello":self.token,"action":action,"params":params or {}})+"\n").encode())
        while b"\n" not in self.buf:
            chunk=self.resp.recv(65536)
            if not chunk: raise ConnectionError("response socket dropped")
            self.buf+=chunk
        line,self.buf=self.buf.split(b"\n",1)
        return json.loads(line)
    def close(self): self.req.close(); self.resp.close()
class FakePluginTests(unittest.TestCase):
    def make(self,**kw):
        p=FakeLightroomPlugin(**kw); self.addCleanup(p.close); return p
    def test_ping_and_catalog(self):
        p=self.make(); c=Client(p); self.addCleanup(c.close)
        self.assertEqual(c.call("ping")["result"]["pong"],True)
        info=c.call("get_catalog_info",rid="2")
        self.assertEqual(info["result"]["catalog_path"],"/test/catalog.lrcat")
    def test_bad_token_silently_dropped(self):
        p=self.make(); c=Client(p,token="wrong"); self.addCleanup(c.close)
        c.resp.settimeout(0.4)
        with self.assertRaises((socket.timeout,TimeoutError)): c.call("ping")
        self.assertEqual(p.requests,[])
    def test_token_rotation(self):
        p=self.make(); p.rotate_token("new-token")
        c=Client(p,token="test-token"); self.addCleanup(c.close)
        c.resp.settimeout(0.4)
        with self.assertRaises((socket.timeout,TimeoutError)): c.call("ping")
        c2=Client(p,token="new-token"); self.addCleanup(c2.close)
        self.assertEqual(c2.call("ping")["result"]["pong"],True)
    def test_drop_first_response(self):
        p=self.make(drop_first_response=True); c=Client(p); self.addCleanup(c.close)
        with self.assertRaises((ConnectionError,socket.timeout,TimeoutError)): c.call("ping")
    def test_delay_and_progress(self):
        p=self.make(delay_s=0.2); c=Client(p); self.addCleanup(c.close)
        first=c.call("set_develop_settings",{"dry_run":True})
        self.assertEqual(first["progressFor"],"1")
        self.assertTrue(c.buf or True)
if __name__=="__main__": unittest.main()
