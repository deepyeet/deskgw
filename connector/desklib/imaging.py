"""Imaging skeleton: PNG size/hash/region/scale, byte-diff fraction.
Real pixel crop/diff needs PNG decode (Pillow in gateway later); skeleton
validates geometry and hashes so batch stale/wait logic is testable now."""
import hashlib, struct
from .adapter import PolicyError
def png_size(data):
    if not data.startswith(b"\x89PNG") or len(data)<24: raise PolicyError("not png")
    return struct.unpack(">II", data[16:24])
def shot_hash(data): return hashlib.sha256(data).hexdigest()
def validate_region(region,width,height):
    if not isinstance(region,(list,tuple)) or len(region)!=4: raise PolicyError("region x,y,w,h")
    x,y,w,h=region
    for v in region:
        if isinstance(v,bool) or not isinstance(v,int): raise PolicyError("region ints")
    if x<0 or y<0 or w<=0 or h<=0 or x+w>width or y+h>height: raise PolicyError("region out of bounds")
    return tuple(region)
def scale_point(x,y,scale):
    if not (0<scale<=4): raise PolicyError("bad scale")
    return round(x/scale), round(y/scale)
def diff_fraction(a,b):
    if a==b: return 0.0
    n=max(len(a),len(b),1)
    return sum(1 for i in range(min(len(a),len(b))) if a[i]!=b[i])/n + abs(len(a)-len(b))/n
def parse_region(text):
    """'x,y,w,h' -> tuple, geometry checked against image in crop_png."""
    try:
        parts=[int(v) for v in str(text).split(",")]
    except ValueError:
        raise PolicyError("bad region") from None
    if len(parts)!=4: raise PolicyError("bad region")
    return tuple(parts)
def crop_png(data,region):
    """Crop PNG bytes to region (x,y,w,h); validates bounds vs actual size."""
    w,h=png_size(data); x,y,rw,rh=validate_region(region,w,h)
    try:
        from PIL import Image
    except ImportError:
        raise PolicyError("Pillow required for --region crop") from None
    import io
    try:
        with Image.open(io.BytesIO(data)) as im:
            im.load()
            if im.size!=(w,h): raise PolicyError("png size mismatch")
            out=io.BytesIO(); im.crop((x,y,x+rw,y+rh)).save(out,format="PNG")
            return out.getvalue()
    except PolicyError: raise
    except Exception:
        raise PolicyError("png decode failed") from None
