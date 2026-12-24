#!/usr/bin/env python3
"""Client: VM desktop direct via desklib+SSH tunnel (muse-owned, no lease);
Lightroom + host desktop via deskgw (host lease-gated, owner-armed only).
VM shots TTL 24h, --out may save; LR/host shots tmpfs 0600 TTL 600s, no --out.
Host TTL is enforced by the reaper on next client invocation + ack-on-close;
a viewed screenshot enters the model conversation regardless of file TTL."""
import argparse, ipaddress, json, os, re, stat, sys, time, urllib.parse, urllib.request, urllib.error
from pathlib import Path

TTL=600; VM_TTL=24*3600; MAX_IMG=32*1024*1024
SHOT_RE=re.compile(r"^s_[A-Za-z0-9_-]{1,64}$")

class ClientError(Exception): pass

def _is_tmpfs(path):
    """True iff the longest matching mount for path is tmpfs."""
    try:
        mounts=[]
        for line in Path("/proc/mounts").read_text().splitlines():
            parts=line.split()
            if len(parts)>2: mounts.append((parts[1],parts[2]))
    except Exception:
        return False
    rp=str(Path(os.path.realpath(path)))
    best=None
    for mp,fstype in mounts:
        if rp==mp or rp.startswith(mp.rstrip("/")+"/"):
            if best is None or len(mp)>len(best[0]): best=(mp,fstype)
    return bool(best and best[1]=="tmpfs")

def shot_dir(require_tmpfs=False):
    base=os.environ.get("DESKGW_SHOT_DIR")
    if base:
        p=Path(base)
        if not p.is_absolute(): raise ClientError("shot dir must be absolute")
        if "workspace" in p.parts: raise ClientError("shot dir must not be in workspace")
    else:
        p=Path("/tmp")/f"deskgw-shots-{os.getuid()}"
    try:
        st=p.lstat()
    except FileNotFoundError:
        p.mkdir(mode=0o700)  # parent must exist; no symlink-following parents created
        st=p.lstat()
    # Refuse pre-planted symlink / foreign-owned dir in shared /tmp.
    if stat.S_ISLNK(st.st_mode): raise ClientError("shot dir is a symlink")
    if not stat.S_ISDIR(st.st_mode): raise ClientError("shot dir is not a directory")
    if st.st_uid!=os.getuid(): raise ClientError("shot dir not owned by current user")
    if "workspace" in Path(os.path.realpath(p)).parts: raise ClientError("shot dir must not be in workspace")
    os.chmod(p,0o700)
    st=p.lstat()
    if stat.S_ISLNK(st.st_mode) or st.st_uid!=os.getuid() or (st.st_mode&0o777)!=0o700:
        raise ClientError("shot dir verification failed")
    if not _is_tmpfs(p):
        if require_tmpfs:
            raise ClientError("shot dir is not tmpfs (required for host/LR shots)")
        print("warning: shot dir may not be tmpfs",file=sys.stderr)
    return p

def reap(now=None):
    now=now or time.time(); d=shot_dir(); n=0
    for f in d.iterdir():
        try:
            st=f.lstat()
            ttl=VM_TTL if f.name.startswith("s_vm_") else TTL
            if stat.S_ISREG(st.st_mode) and now-st.st_mtime>ttl: f.unlink(); n+=1
        except FileNotFoundError: pass
    return n

def save_image(shot_id,data,ext="png",out=None,require_tmpfs=False):
    if not SHOT_RE.match(shot_id): raise ClientError("bad shot_id")
    if len(data)>MAX_IMG: raise ClientError("image too large")
    if ext=="png" and not data.startswith(b"\x89PNG"): raise ClientError("not png")
    if ext in ("jpg","jpeg") and not data.startswith(b"\xff\xd8"): raise ClientError("not jpeg")
    reap()
    if out:  # explicit --out: VM shots only caller-side; workspace allowed
        p=Path(out)
        if p.suffix.lower() not in (".png",) or not p.parent.is_dir():
            raise ClientError("--out must be .png in existing dir")
        if p.is_symlink(): raise ClientError("--out symlink refused")
    else:
        p=shot_dir(require_tmpfs=require_tmpfs)/f"{shot_id}.{ext}"
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f: f.write(data)
    os.chmod(p,0o600)
    return str(p)

def ack(shot_id):
    if not SHOT_RE.match(shot_id): raise ClientError("bad shot_id")
    n=0
    for ext in ("png","jpg","jpeg"):
        p=shot_dir()/f"{shot_id}.{ext}"
        if p.exists(): p.unlink(); n+=1
    return n

def validate_batch(doc):
    """Delegate to canonical desklib.validate_batch (no duplicate rules)."""
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    from desklib import PolicyError, validate_batch as _vb
    try: return _vb(doc,require_base_shot=True)
    except PolicyError as e: raise ClientError(str(e)) from None

def validate_gateway_url(base):
    """https + tailnet pin: *.ts.net or Tailscale IP; optional exact DESKGW_PINNED_HOST.
    http loopback only with explicit DESKGW_ALLOW_HTTP_LOOPBACK=1 (tests)."""
    if not base: raise ClientError("DESKGW_URL unset")
    u=urllib.parse.urlsplit(base)
    host=(u.hostname or "").lower()
    if not host or u.username or u.password or u.query or u.fragment or u.path not in ("","/"):
        raise ClientError("bad DESKGW_URL")
    try: _=u.port
    except ValueError: raise ClientError("bad DESKGW_URL port")
    pinned=os.environ.get("DESKGW_PINNED_HOST","").lower()
    if pinned and host!=pinned: raise ClientError("gateway host does not match DESKGW_PINNED_HOST")
    if u.scheme=="http" and os.environ.get("DESKGW_ALLOW_HTTP_LOOPBACK")=="1" and host in ("127.0.0.1","::1","localhost"):
        return base.rstrip("/")
    if u.scheme!="https": raise ClientError("DESKGW_URL must be https")
    if host.endswith(".ts.net"): return base.rstrip("/")
    try:
        ip=ipaddress.ip_address(host)
    except ValueError:
        raise ClientError("gateway host is not a tailnet name/IP")
    if ip in ipaddress.ip_network("100.64.0.0/10") or ip in ipaddress.ip_network("fd7a:115c:a1e0::/48"):
        return base.rstrip("/")
    raise ClientError("gateway host is not a tailnet name/IP")

class Gateway:
    def __init__(self,base=None,token=None,opener=None):
        self.base=validate_gateway_url((base or os.environ.get("DESKGW_URL","")).rstrip("/"))
        # vault surrogate injected via env by connector runtime; never argv/log
        self.token=token if token is not None else os.environ.get("DESKGW_BEARER","")
        self.opener=opener or urllib.request.build_opener(NoRedirect())
    def call(self,method,path,body=None,timeout=30):
        data=json.dumps(body).encode() if body is not None else None
        req=urllib.request.Request(self.base+path,data=data,method=method,
            headers={"Content-Type":"application/json",**( {"Authorization":f"Bearer {self.token}"} if self.token else {})})
        try:
            with self.opener.open(req,timeout=timeout) as r:
                raw=r.read(MAX_IMG+1); ctype=r.headers.get_content_type()
                return r.status,ctype,raw,dict(r.headers)
        except urllib.error.HTTPError as e:
            detail=""
            try:
                detail=json.loads(e.read() or b"{}").get("error","")
            except Exception: pass
            raise ClientError(f"gateway {e.code} {detail}".strip()) from None
        except Exception as e:
            raise ClientError(f"gateway unreachable: {type(e).__name__}") from None
    def json(self,method,path,body=None,timeout=30):
        _,_,raw,_=self.call(method,path,body,timeout=timeout)
        return json.loads(raw or b"{}")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None

def desktop_direct(a):
    """VM desktop direct: client starts/stops SSH tunnel around desklib ops.
    Env: DESKLIB_SSH_HOST/USER/PORT/LOCAL_PORT/IDENTITY_FILE/SSH_BINARY,
    DESKLIB_BINARY/USERNAME/CERT_SHA256/PASSWORD_FILE. Host refused."""
    if a.target!="vm": raise ClientError("desktop target vm only (host deferred)")
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    from desklib import PolicyError, RdpAdapter, SshTunnel, SshTunnelConfig, run_batch
    from desklib.imaging import crop_png, parse_region
    import hashlib
    def env_int(name,default):
        try: return int(os.environ.get(name,default))
        except ValueError: raise ClientError(f"bad {name}") from None
    ident=os.environ.get("DESKLIB_IDENTITY_FILE")
    tun=SshTunnelConfig(os.environ.get("DESKLIB_SSH_HOST",""),
        ssh_user=os.environ.get("DESKLIB_SSH_USER","muse"),
        ssh_port=env_int("DESKLIB_SSH_PORT",22),
        local_port=env_int("DESKLIB_LOCAL_PORT",13389),
        identity_file=Path(ident) if ident else None)
    cfg=tun.target_config(os.environ.get("DESKLIB_USERNAME","muse"),
        os.environ.get("DESKLIB_CERT_SHA256",""),Path(os.environ.get("DESKLIB_PASSWORD_FILE","/tmp/desklib-pw")))
    adapter=RdpAdapter(Path(os.environ.get("DESKLIB_BINARY","/usr/local/bin/ironrdp-agent")),cfg,
        allow_fake_env=os.environ.get("DESKLIB_ALLOW_FAKE_ENV")=="1")
    try:
        with SshTunnel(tun,ssh_binary=os.environ.get("DESKLIB_SSH_BINARY","ssh")):
            adapter.connect()
            try:
                if a.cmd=="screenshot":
                    data=adapter.screenshot()
                    if a.region: data=crop_png(data,parse_region(a.region))
                    sid="s_vm_"+hashlib.sha256(data).hexdigest()[:16]
                    out={"shot_id":sid,"path":save_image(sid,data,out=a.out),
                         "retention":"out" if a.out else "24h"}
                else:
                    doc=validate_batch(json.loads(Path(a.ops).read_text()))
                    r=run_batch(adapter,doc); data=r.pop("screenshot")
                    if getattr(a,"region",None): data=crop_png(data,parse_region(a.region))
                    sid="s_vm_"+hashlib.sha256(data).hexdigest()[:16]
                    out={**r,"shot_id":sid,"path":save_image(sid,data,out=a.out),
                         "retention":"out" if a.out else "24h"}
            finally:
                try: adapter.disconnect()
                except Exception: pass
    except PolicyError as e:
        raise ClientError(str(e)) from None
    print(json.dumps(out)); return 0



def desktop_host(a):
    """Host desktop via deskgw: bearer + owner-armed lease (no arm here).
    --out refused; shots tmpfs-only TTL 600s; close acks all host shots."""
    if getattr(a,"out",None): raise ClientError("--out refused for host shots")
    g=Gateway()
    if a.cmd=="session":
        if a.action=="status": out=g.json("GET","/v1/host/status")
        else: out=g.json("POST","/v1/host/session",{"action":a.action})
        if a.action=="close":
            acked=0
            for f in list(shot_dir(require_tmpfs=True).glob("s_host_*.png")):
                try: g.json("POST","/v1/host/ack",{"shot_id":f.stem})
                except ClientError: pass
                acked+=ack(f.stem)
            out={**out,"acked_local":acked}
        print(json.dumps(out)); return 0
    if a.cmd=="screenshot":
        body={}
        if a.region:
            try: body["region"]=[int(v) for v in a.region.split(",")]
            except ValueError: raise ClientError("bad --region x,y,w,h") from None
            if len(body["region"])!=4: raise ClientError("bad --region x,y,w,h")
        _,_,raw,h=g.call("POST","/v1/host/screenshot",body)
        sid=h.get("X-Shot-Id","")
        out={"shot_id":sid,"path":save_image(sid,raw,require_tmpfs=True),
             "sha256":h.get("X-Shot-Sha256"),"epoch":h.get("X-Session-Epoch"),
             "retention":"600s-tmpfs"}
        print(json.dumps(out)); return 0
    if a.cmd=="batch":
        if getattr(a,"region",None): raise ClientError("--region not supported for host batch")
        doc=json.loads(Path(a.ops).read_text())
        out=g.json("POST","/v1/host/batch",doc,timeout=90)  # batch deadline 60s
        if out.get("shot_id"):
            _,_,raw,h=g.call("GET",f"/v1/host/screenshot/{out['shot_id']}")
            out={**out,"path":save_image(out["shot_id"],raw,require_tmpfs=True),
                 "retention":"600s-tmpfs"}
        print(json.dumps(out)); return 0 if not out.get("error") else 1
    raise ClientError(f"unknown host cmd {a.cmd}")

def main(argv=None):
    ap=argparse.ArgumentParser(prog="client.py"); sub=ap.add_subparsers(dest="group",required=True)
    d=sub.add_parser("desktop"); ds=d.add_subparsers(dest="cmd",required=True)
    p=ds.add_parser("screenshot"); p.add_argument("target"); p.add_argument("--region"); p.add_argument("--out")
    p=ds.add_parser("batch"); p.add_argument("target"); p.add_argument("ops"); p.add_argument("--region"); p.add_argument("--out")
    p=ds.add_parser("ack"); p.add_argument("shot_id",nargs="+")  # SHOT_ID | host SHOT_ID
    p=ds.add_parser("session"); p.add_argument("target"); p.add_argument("action",choices=["open","close","status"])
    lr=sub.add_parser("lr"); ls=lr.add_subparsers(dest="cmd",required=True)
    ls.add_parser("status")
    p=ls.add_parser("search"); p.add_argument("query",nargs="?",default="")
    p=ls.add_parser("preview"); p.add_argument("id")
    p=ls.add_parser("develop-plan"); p.add_argument("id"); p.add_argument("settings")
    p=ls.add_parser("apply"); p.add_argument("plan_id")
    p=ls.add_parser("restore"); p.add_argument("receipt_id")
    p=ls.add_parser("export"); p.add_argument("ids",nargs="+")
    a=ap.parse_args(argv)
    try:
        reap()
        if a.group=="desktop" and a.cmd=="ack":
            # ack SHOT_ID, or ack host SHOT_ID (gateway + local delete)
            sid=a.shot_id[-1]
            if len(a.shot_id)>2 or (len(a.shot_id)==2 and a.shot_id[0]!="host"):
                raise ClientError("usage: ack [host] SHOT_ID")
            gateway_acked=None
            if sid.startswith("s_host_"):
                try: gateway_acked=Gateway().json("POST","/v1/host/ack",{"shot_id":sid})
                except ClientError: gateway_acked={"error":"gateway ack failed"}
            print(json.dumps({"acked":ack(sid),"gateway":gateway_acked})); return 0
        if a.group=="desktop" and a.cmd=="session":
            if a.target!="host": raise ClientError("desktop session target host only")
            return desktop_host(a)
        if a.group=="desktop" and a.target=="host":
            return desktop_host(a)
        if a.group=="desktop":
            return desktop_direct(a)
        g=Gateway()
        # lr only; no session/arm ops (owner deskgwctl, host deferred)
        if a.cmd=="status": out=g.json("GET","/v1/lr/status")
        elif a.cmd=="search": out=g.json("POST","/v1/lr/search",{"query":a.query})
        elif a.cmd=="preview":
            if not a.id.isdigit(): raise ClientError("numeric id only")
            _,_,raw,h=g.call("GET",f"/v1/lr/preview/{a.id}")
            sid=h.get("X-Shot-Id",f"s_lr{a.id}")
            out={"shot_id":sid,"path":save_image(sid,raw,"jpg")}
        elif a.cmd=="develop-plan":
            if not a.id.isdigit(): raise ClientError("numeric id only")
            out=g.json("POST","/v1/lr/develop-plan",{"id":int(a.id),"settings":json.loads(Path(a.settings).read_text())})
        elif a.cmd=="apply": out=g.json("POST","/v1/lr/apply",{"plan_id":a.plan_id})
        elif a.cmd=="restore": out=g.json("POST","/v1/lr/restore",{"receipt_id":a.receipt_id})
        elif a.cmd=="export":
            if not all(i.isdigit() for i in a.ids) or len(a.ids)>20: raise ClientError("numeric ids <=20")
            out=g.json("POST","/v1/lr/export",{"ids":[int(i) for i in a.ids]})
        print(json.dumps(out)); return 0
    except ClientError as e:
        print(json.dumps({"error":str(e)}),file=sys.stderr); return 1

if __name__=="__main__": raise SystemExit(main())
