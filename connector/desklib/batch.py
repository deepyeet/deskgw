"""Host batch schema (DESIGN-RDP s7/F8, U8): required + optional
field sets, unknown fields refused, coordinates bounded by the
configured desktop. The looser VM-direct batch schema/runner was
deleted in U13 (tag vm-direct-last); expect is host-only because
it needs the gateway shot cache."""
import math, re
from .adapter import PolicyError, check_type_text, validate_chord, validate_mods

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
