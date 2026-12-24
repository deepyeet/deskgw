"""Batch/wait execution over an adapter (VM direct or future deskgw host).
Single canonical validate_batch (client imports this; no duplicate).
Stop first failure, never replay."""
import math, re, time
from .adapter import (PolicyError, check_type_text, validate_chord,
                      validate_mods)
from .imaging import diff_fraction
OPS={"move","click","drag","scroll","type","key","wait_change","wait_stable"}
SHOT_RE=re.compile(r"^s_[A-Za-z0-9_-]{1,64}$")
def validate_batch(doc,require_base_shot=False):
    if not isinstance(doc,dict) or set(doc)-{"base_shot","ops","observe"}:
        raise PolicyError("bad batch")
    if require_base_shot or "base_shot" in doc:
        if not SHOT_RE.match(str(doc.get("base_shot",""))): raise PolicyError("bad base_shot")
    ops=doc.get("ops")
    if not isinstance(ops,list) or not (1<=len(ops)<=20): raise PolicyError("ops 1..20")
    for op in ops:
        if not isinstance(op,dict) or not isinstance(op.get("op"),str) or op.get("op") not in OPS: raise PolicyError("bad op")
        for k in ("x","y","x2","y2","dx","dy","timeout_ms","quiet_ms","count"):
            if k in op and (isinstance(op[k],bool) or not isinstance(op[k],int)
                            or not (-10000<=op[k]<=60000)):
                raise PolicyError("bad numeric field")
        if op["op"] in ("move","click","drag","scroll"):
            for k in ("x","y"):
                if k not in op: raise PolicyError(f"{op['op']} needs x,y")
        if op["op"]=="drag" and not ("x2" in op and "y2" in op):
            raise PolicyError("drag needs x2,y2")
        if op["op"]=="type" and not (isinstance(op.get("text"),str) and 1<=len(op["text"])<=4096):
            raise PolicyError("bad type")
        if op["op"]=="key":
            chord=str(op.get("chord",""))
            if not re.match(r"^[a-z0-9+_-]{1,32}$",chord): raise PolicyError("bad chord")
            parts=chord.split("+")
            if any(p in ("win","meta","super","cmd","command") for p in parts):
                raise PolicyError("win/meta chord refused")
            if set(parts)=={"alt","f4"}:
                raise PolicyError("alt+f4 refused (accident guard)")
        if op["op"] in ("click","drag") and "mods" in op:
            validate_mods(op["mods"],"full")
        if op["op"]=="drag" and "steps" in op:
            v=op["steps"]
            if isinstance(v,bool) or not isinstance(v,int) or not 1<=v<=50:
                raise PolicyError("drag steps must be int 1..50")
    return doc
def wait_change(adapter,timeout_ms=5000,poll_ms=200,clock=time.time,sleep=time.sleep):
    base=adapter.screenshot(); start=clock()
    while (clock()-start)*1000<timeout_ms:
        sleep(poll_ms/1000)
        if diff_fraction(base,adapter.screenshot())>0.001: return True
    return False
def wait_stable(adapter,quiet_ms=400,timeout_ms=10000,poll_ms=200,clock=time.time,sleep=time.sleep):
    prev=adapter.screenshot(); stable_since=clock(); start=clock()
    while (clock()-start)*1000<timeout_ms:
        sleep(poll_ms/1000); cur=adapter.screenshot()
        if diff_fraction(prev,cur)>0.001: stable_since=clock()
        prev=cur
        if (clock()-stable_since)*1000>=quiet_ms: return True
    return False
def run_batch(adapter,doc):
    validate_batch(doc); done=0
    try:
        for op in doc["ops"]:
            k=op["op"]
            if k=="move": adapter.move(op["x"],op["y"])
            elif k=="click": adapter.click(op["x"],op["y"],op.get("button","left"),op.get("count",1),mods=op.get("mods",()))
            elif k=="drag": adapter.drag(op["x"],op["y"],op["x2"],op["y2"],mods=op.get("mods",()),steps=op.get("steps",10))
            elif k=="scroll": adapter.scroll(op["x"],op["y"],op.get("dx",0),op.get("dy",0))
            elif k=="type": adapter.type_text(op["text"])
            elif k=="key": adapter.key(op["chord"])
            elif k=="wait_change":
                if not wait_change(adapter,op.get("timeout_ms",5000)): raise PolicyError("WAIT_TIMEOUT")
            elif k=="wait_stable":
                if not wait_stable(adapter,op.get("quiet_ms",400),op.get("timeout_ms",10000)): raise PolicyError("WAIT_TIMEOUT")
            done+=1
    except Exception as e:
        return {"completed_ops":done,"error":str(e)[:200],"screenshot":adapter.screenshot()}
    return {"completed_ops":done,"error":None,"screenshot":adapter.screenshot()}

# --- Host batch schema (DESIGN-RDP s7/F8, U8): required + optional
# field sets, unknown fields refused, coordinates bounded by the
# configured desktop. Gateway-side only; the looser validate_batch
# above remains the VM-direct schema (expect is host-only: it needs
# the gateway shot cache). ---
HOST_OP_REQUIRED={
 "move":{"op","x","y"},
 "click":{"op","x","y","button","count"},
 "drag":{"op","x","y","x2","y2"},
 "scroll":{"op","x","y","dx","dy"},
 "type":{"op","text"},
 "key":{"op","chord"},
 "wait_change":{"op","timeout_ms"},
 "wait_stable":{"op","quiet_ms","timeout_ms"},
 "expect":{"op","x","y","w","h","max_diff_pct","timeout_ms"},
}
HOST_OP_OPTIONAL={
 "click":{"mods"},
 "drag":{"mods","steps"},
 "expect":{"shot"},
}
HOST_OP_FIELDS={kind: required | HOST_OP_OPTIONAL.get(kind,set())
                for kind,required in HOST_OP_REQUIRED.items()}
HOST_SHOT_RE=re.compile(r"^s_host_[0-9a-f]{32}$")

def _host_int(op,k,lo,hi):
    v=op.get(k)
    if isinstance(v,bool) or not isinstance(v,int) or not lo<=v<=hi:
        raise PolicyError(f"bad {k}")
    return v

def validate_host_batch(doc,width,height):
    """Exact host schema. Returns doc unchanged on success. The whole
    batch is validated up front (U1): a bad op at index i refuses the
    batch before ops 0..i-1 send anything. Chord and type-text rules
    are the adapter's own (validate_chord at control/full level,
    check_type_text), so validator and adapter cannot drift. A
    PolicyError for one op carries op_index; top-level failures do not.
    Messages are gateway-written and never echo typed text or chords."""
    if not isinstance(doc,dict) or not {"base_shot","ops"}<=set(doc) \
            or set(doc)-{"base_shot","ops","settle_ms","batch_id"}:
        raise PolicyError("host batch needs base_shot+ops, optional settle_ms/batch_id")
    if "settle_ms" in doc:
        v=doc["settle_ms"]
        if isinstance(v,bool) or not isinstance(v,int) or not 0<=v<=3000:
            raise PolicyError("settle_ms must be int 0..3000")
    if "batch_id" in doc and not re.fullmatch(r"[0-9a-f]{32}",str(doc["batch_id"])):
        raise PolicyError("batch_id must be 32 lowercase hex")
    if not HOST_SHOT_RE.match(str(doc.get("base_shot",""))):
        raise PolicyError("bad base_shot")
    ops=doc.get("ops")
    if not isinstance(ops,list) or not (1<=len(ops)<=20):
        raise PolicyError("ops 1..20")
    for index,op in enumerate(ops):
        try:
            if not isinstance(op,dict) or not isinstance(op.get("op"),str) \
                    or op.get("op") not in HOST_OP_FIELDS:
                raise PolicyError("bad op")
            kind=op["op"]
            if not HOST_OP_REQUIRED[kind]<=set(op) \
                    or set(op)-HOST_OP_FIELDS[kind]:
                raise PolicyError(
                    f"{kind} fields must be {sorted(HOST_OP_REQUIRED[kind])}"
                    f" plus optional {sorted(HOST_OP_OPTIONAL.get(kind,()))}")
            if kind in ("move","click","drag","scroll"):
                _host_int(op,"x",0,width-1); _host_int(op,"y",0,height-1)
            if kind=="click":
                if op["button"] not in ("left","right","middle"):
                    raise PolicyError("bad button")
                _host_int(op,"count",1,2)
                if "mods" in op: validate_mods(op["mods"],"full")
            elif kind=="drag":
                _host_int(op,"x2",0,width-1); _host_int(op,"y2",0,height-1)
                if "mods" in op: validate_mods(op["mods"],"full")
                if "steps" in op: _host_int(op,"steps",1,50)
            elif kind=="scroll":
                _host_int(op,"dx",-100,100); _host_int(op,"dy",-100,100)
            elif kind=="type":
                check_type_text(op["text"])
            elif kind=="key":
                validate_chord(op["chord"],"full")
            elif kind=="wait_change":
                _host_int(op,"timeout_ms",1,30000)
            elif kind=="wait_stable":
                _host_int(op,"quiet_ms",1,30000); _host_int(op,"timeout_ms",1,30000)
                if op["quiet_ms"]>op["timeout_ms"]:
                    raise PolicyError("quiet_ms must be <= timeout_ms")
            elif kind=="expect":
                _host_int(op,"x",0,width-1); _host_int(op,"y",0,height-1)
                _host_int(op,"w",1,width); _host_int(op,"h",1,height)
                if op["x"]+op["w"]>width or op["y"]+op["h"]>height:
                    raise PolicyError("expect region outside desktop")
                v=op["max_diff_pct"]
                if isinstance(v,bool) or not isinstance(v,(int,float)) \
                        or not math.isfinite(v) or not 0<=v<=100:
                    raise PolicyError("max_diff_pct must be 0..100")
                _host_int(op,"timeout_ms",1,30000)
                if "shot" in op and not HOST_SHOT_RE.match(str(op["shot"])):
                    raise PolicyError("bad expect shot")
        except PolicyError as e:
            e.op_index=index
            raise
    return doc

def redacted_batch_summary(doc):
    """Audit-safe summary: op types/coords/chords/type lengths only.
    Typed text and any hash of it are never included (DESIGN-RDP s7)."""
    out=[]
    for op in doc["ops"]:
        item={"op":op["op"]}
        for k in ("x","y","x2","y2","dx","dy","button","count","chord",
                  "timeout_ms","quiet_ms","mods","steps","w","h",
                  "max_diff_pct","shot"):
            if k in op: item[k]=op[k]
        if op["op"]=="type": item["text_len"]=len(op["text"])
        out.append(item)
    return out
