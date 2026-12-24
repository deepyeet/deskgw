#!/usr/bin/env python3
"""Fake ironrdp-agent CLI (U6). Strictly validates argv/properties, fails
rc=2 on forbidden, mirroring adapter allowlist so flag/property smuggling
regressions fail integration tests.
Env: FAKE_RDP_STATE, FAKE_RDP_LOG,
FAKE_RDP_SCENARIO=normal|drop|delay|cert-mismatch|change|status-closed|
disconnect-fail|connect-fail. Screenshot size follows connect
desktopwidth/height; "change" alters frame colour per screenshot (stale/
wait tests). Typed text (stdin) is read and discarded, never logged.
"""
import json, os, re, sys, time
ALLOWED={"connect","disconnect","status","screenshot","move","click","drag","scroll","type","key","wait-frame"}
FORBIDDEN=("skip-certificate","skip_certificate","clipboard","rdpdr","rail","gw-forward","trust","now")
PROPS={"full address":("s",r"[A-Za-z0-9][A-Za-z0-9._-]*:[0-9]{1,5}"),"username":("s",r"[A-Za-z0-9][A-Za-z0-9._@\\-]*"),"domain":("s",r"[A-Za-z0-9._-]*"),"desktopwidth":("i",r"[0-9]+"),"desktopheight":("i",r"[0-9]+"),"redirectclipboard":("i",r"0"),"ironrdp_rdpdr":("i",r"0"),"enablecredsspsupport":("i",r"[01]"),"ironrdp_cert_fingerprint":("s",r"[0-9a-f]{64}"),"ironrdp_password_file":("s",r"/[^:]*")}
def _png(w=64,h=48,rgb=b"\x40\x80\xc0"):
    import struct,zlib
    def chunk(t,d): return struct.pack(">I",len(d))+t+d+struct.pack(">I",zlib.crc32(t+d)&0xffffffff)
    raw=b"".join(b"\x00"+rgb*w for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",w,h,8,2,0,0,0))
            +chunk(b"IDAT",zlib.compress(raw))+chunk(b"IEND",b""))
PNG=_png()
def fail(m):
    print(f"fake: forbidden/invalid: {m}",file=sys.stderr); return 2
def int_arg(a,lo,hi):
    return bool(re.fullmatch(r"-?(0|[1-9][0-9]*)",a)) and lo<=int(a)<=hi
def validate(sub,args):
    if sub not in ALLOWED: return f"subcommand {sub}"
    for a in args:
        if sub!="connect" and any(t in a.lower() for t in FORBIDDEN): return f"token {a}"
        if a.startswith("-") and a not in ("--format","--stdin","--property"): return f"flag {a}"
    if sub in ("disconnect","status"): return None if not args else f"{sub} args"
    if sub=="connect":
        if len(args)!=2*len(PROPS): return "connect property count"
        seen={}
        for i in range(0,len(args),2):
            if args[i]!="--property": return "connect flag"
            m=re.fullmatch(r"([^:]+):([si]):(.*)",args[i+1])
            if not m: return "property shape"
            name,typ,val=m.groups()
            if name not in PROPS or name in seen: return f"property {name}"
            wt,pat=PROPS[name]
            if typ!=wt or not re.fullmatch(pat,val): return f"property value {name}"
            seen[name]=val
        return None if set(seen)==set(PROPS) else "missing property"
    if sub=="screenshot": return None if args==["--format","png"] else "screenshot args"
    if sub=="move":
        return None if len(args)==2 and int_arg(args[0],0,7679) and int_arg(args[1],0,4319) else "move args"
    if sub=="click":
        return None if len(args)==4 and int_arg(args[0],0,7679) and int_arg(args[1],0,4319) and args[2] in ("left","right","middle") and args[3] in ("1","2") else "click args"
    if sub=="drag":
        return None if len(args)==4 and all(int_arg(a,0,7679) for a in args) else "drag args"
    if sub=="scroll":
        return None if len(args)==4 and int_arg(args[0],0,7679) and int_arg(args[1],0,4319) and int_arg(args[2],-100,100) and int_arg(args[3],-100,100) else "scroll args"
    if sub=="type": return None if args==["--stdin"] else "type args"
    if sub=="key":
        ok=len(args)==1 and bool(re.fullmatch(r"[a-z0-9]+(\+[a-z0-9]+){0,3}",args[0])) and not any(p in ("win","meta","super") for p in args[0].split("+"))
        return None if ok else "key args"
    if sub=="wait-frame":
        return None if len(args)==1 and int_arg(args[0],0,60000) else "wait-frame args"
    return "unreachable"
def main(argv):
    if len(argv)<4 or argv[2]!="--target" or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}",argv[3]):
        return fail("argv head")
    sub,args=argv[1],argv[4:]
    err=validate(sub,args)
    if err: return fail(err)
    log=os.environ.get("FAKE_RDP_LOG")
    if log:
        with open(log,"a") as f: f.write(json.dumps({"argv":argv})+"\n")
    scenario=os.environ.get("FAKE_RDP_SCENARIO","normal")
    state_path=os.environ.get("FAKE_RDP_STATE"); state={}
    if state_path and os.path.exists(state_path): state=json.load(open(state_path))
    if scenario=="delay": time.sleep(2)
    if sub=="connect":
        if scenario=="cert-mismatch": print("cert mismatch",file=sys.stderr); return 3
        if scenario=="connect-fail": print("connect failed",file=sys.stderr); return 3
        props={}
        for i in range(0,len(args),2):
            name,_,val=args[i+1].partition(":"); props[name]=val
        state["connected"]=True
        state["width"]=int(props.get("desktopwidth","i:64").split(":")[-1])
        state["height"]=int(props.get("desktopheight","i:48").split(":")[-1])
        state["shots"]=0
    elif sub=="disconnect":
        if scenario=="disconnect-fail":
            print("disconnect failed",file=sys.stderr); return 3
        state["connected"]=False
    elif not state.get("connected"): print("not connected",file=sys.stderr); return 3
    if scenario=="drop" and sub=="screenshot": print("session dropped",file=sys.stderr); return 3
    if state_path: json.dump(state,open(state_path,"w"))
    if sub=="status":
        print("closed" if scenario=="status-closed" or not state.get("connected") else "ready")
    elif sub=="screenshot":
        state["shots"]=state.get("shots",0)+1
        if state_path: json.dump(state,open(state_path,"w"))
        rgb=b"\xff\xff\xff" if scenario=="change" and state["shots"]>1 else b"\x40\x80\xc0"
        sys.stdout.buffer.write(_png(state.get("width",64),state.get("height",48),rgb))
    elif sub=="type": sys.stdin.buffer.read()
    elif sub=="wait-frame": print("1")
    return 0
if __name__=="__main__": sys.exit(main(sys.argv))
