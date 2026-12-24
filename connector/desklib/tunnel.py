"""SSH-tunnel target config for muse-owned VM: xrdp on VM 127.0.0.1 only,
client tunnels via VM tailnet SSH. No deskgw, no lease, no human loop."""
import os, re, socket, subprocess, time
from dataclasses import dataclass
from pathlib import Path
from .adapter import PolicyError, TargetConfig
_HOST=re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER=re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
@dataclass(frozen=True)
class SshTunnelConfig:
    ssh_host:str; ssh_user:str="muse"; ssh_port:int=22
    local_port:int=13389; remote_port:int=3389; identity_file:Path|None=None
    def __post_init__(self):
        if not _HOST.match(self.ssh_host or ""): raise PolicyError("bad ssh host")
        if not _USER.match(self.ssh_user or ""): raise PolicyError("bad ssh user")
        for p in (self.ssh_port,self.local_port,self.remote_port):
            if isinstance(p,bool) or not isinstance(p,int) or not 1<=p<=65535: raise PolicyError("bad port")
        if self.identity_file is not None and not Path(self.identity_file).is_absolute(): raise PolicyError("identity absolute")
    def ssh_argv(self):
        argv=["ssh","-N","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes",
              "-o","ExitOnForwardFailure=yes","-p",str(self.ssh_port),
              "-L",f"127.0.0.1:{self.local_port}:127.0.0.1:{self.remote_port}"]
        if self.identity_file: argv+=["-i",str(self.identity_file)]
        return argv+[f"{self.ssh_user}@{self.ssh_host}"]
    def target_config(self,username,cert_fingerprint,password_file,width=1600,height=1000):
        """RDP target through tunnel: vm profile, typing allowed, no-NLA xrdp."""
        return TargetConfig(target_id="vm",host="127.0.0.1",port=self.local_port,
            username=username,cert_fingerprint=cert_fingerprint,password_file=password_file,
            width=width,height=height,profile="vm",allow_type=True,nla=False)

class SshTunnel:
    """Owns ssh -N -L process: start, wait for forwarded port, stop always.
    popen injectable for tests. ssh_binary from config env in client."""
    def __init__(self,config,ssh_binary="ssh",popen=subprocess.Popen,timeout=15):
        self.config=config; self.ssh_binary=ssh_binary; self._popen=popen
        self.timeout=timeout; self.proc=None
    def start(self):
        if self.proc is not None: return self
        argv=[self.ssh_binary]+self.config.ssh_argv()[1:]
        try:
            self.proc=self._popen(argv,stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        except OSError as e:
            raise PolicyError(f"ssh tunnel start failed: {type(e).__name__}") from None
        deadline=time.time()+self.timeout
        while time.time()<deadline:
            if self.proc.poll() is not None:
                rc=self.proc.returncode; self.proc=None
                raise PolicyError(f"ssh tunnel exited rc={rc}")
            try:
                with socket.create_connection(("127.0.0.1",self.config.local_port),timeout=0.25):
                    return self
            except OSError:
                time.sleep(0.05)
        self.stop(); raise PolicyError("ssh tunnel timeout waiting for forwarded port")
    def stop(self):
        proc,self.proc=self.proc,None
        if proc is None or proc.poll() is not None: return
        proc.terminate()
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            try: proc.wait(timeout=5)
            except Exception: pass
    __enter__=lambda self: self.start()
    def __exit__(self,*exc): self.stop(); return False
