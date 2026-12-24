"""Batch/wait execution over an adapter (VM direct or future deskgw host).
Single canonical validate_batch (client imports this; no duplicate).
Stop first failure, never replay."""
import re, time
from .adapter import PolicyError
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
        if not isinstance(op,dict) or op.get("op") not in OPS: raise PolicyError("bad op")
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
            elif k=="click": adapter.click(op["x"],op["y"],op.get("button","left"),op.get("count",1))
            elif k=="drag": adapter.drag(op["x"],op["y"],op["x2"],op["y2"])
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
