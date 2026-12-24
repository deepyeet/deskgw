import os,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from desklib import PolicyError, SshTunnel, SshTunnelConfig, run_batch, validate_batch
from desklib.imaging import crop_png, diff_fraction, parse_region, png_size, validate_region
PNG=b"\x89PNG\r\n\x1a\n"+b"\x00"*8+(1600).to_bytes(4,"big")+(1000).to_bytes(4,"big")
class FakeAdapter:
    def __init__(self): self.calls=[]; self.shots=[PNG,PNG]
    def screenshot(self): return self.shots.pop(0) if len(self.shots)>1 else self.shots[0]
    def click(self,x,y,b="left",c=1,mods=()): self.calls.append(("click",x,y))
    def type_text(self,t): self.calls.append(("type",t))
    def key(self,ch): self.calls.append(("key",ch))
class T(unittest.TestCase):
    def test_tunnel(self):
        t=SshTunnelConfig("juju-vm.tail123.ts.net")
        argv=t.ssh_argv(); self.assertIn("127.0.0.1:13389:127.0.0.1:3389",argv)
        cfg=t.target_config("muse","a"*64,Path("/tmp/pw"))
        self.assertEqual((cfg.profile,cfg.allow_type,cfg.nla,cfg.host),("vm",True,False,"127.0.0.1"))
        props=dict(cfg.connect_properties()); self.assertEqual(props["enablecredsspsupport"],"i:0")
        with self.assertRaises(PolicyError): SshTunnelConfig("evil;rm")
    def test_batch(self):
        a=FakeAdapter(); r=run_batch(a,{"ops":[{"op":"click","x":1,"y":2},{"op":"type","text":"hi"}]})
        self.assertEqual(r["completed_ops"],2); self.assertIsNone(r["error"])
        with self.assertRaises(PolicyError): validate_batch({"ops":[{"op":"shell"}]})
    def test_imaging(self):
        self.assertEqual(png_size(PNG),(1600,1000)); self.assertEqual(diff_fraction(PNG,PNG),0)
        self.assertEqual(validate_region([0,0,10,10],1600,1000),(0,0,10,10))
        with self.assertRaises(PolicyError): validate_region([1590,0,20,10],1600,1000)
if __name__=="__main__": unittest.main()

class TunnelLifecycle(unittest.TestCase):
    def test_start_stop_and_failure(self):
        import socket, subprocess
        # free port
        sk=socket.socket(); sk.bind(("127.0.0.1",0)); port=sk.getsockname()[1]; sk.close()
        cfg=SshTunnelConfig("vm.tail123.ts.net",local_port=port)
        # fake ssh: binds forwarded port, sleeps; stop must terminate it
        import tempfile,os
        td=tempfile.mkdtemp(dir="/tmp"); fake=os.path.join(td,"ssh")
        open(fake,"w").write("#!/usr/bin/env python3\nimport socket,sys,time\n"
          "p=int([a for a in sys.argv if ':127.0.0.1:' in a][0].split(':')[1])\n"
          "s=socket.socket();s.bind(('127.0.0.1',p));s.listen(1);time.sleep(30)\n")
        os.chmod(fake,0o755)
        with SshTunnel(cfg,ssh_binary=fake,timeout=5) as t:
            self.assertIsNone(t.proc.poll())
            with socket.create_connection(("127.0.0.1",port),timeout=2): pass
        self.assertIsNone(t.proc)  # stopped and cleared
        # failing ssh exits immediately -> PolicyError, no leaked proc
        bad=os.path.join(td,"ssh-bad"); open(bad,"w").write("#!/bin/sh\nexit 7\n"); os.chmod(bad,0o755)
        with self.assertRaises(PolicyError):
            SshTunnel(cfg,ssh_binary=bad,timeout=5).start()
    def test_crop(self):
        from PIL import Image; import io
        b=io.BytesIO(); Image.new("RGB",(64,48)).save(b,format="PNG")
        self.assertEqual(png_size(crop_png(b.getvalue(),parse_region("1,2,10,5"))),(10,5))
        with self.assertRaises(PolicyError): crop_png(b.getvalue(),(60,40,10,10))
        with self.assertRaises(PolicyError): parse_region("1,2,3")
