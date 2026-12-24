"""Imaging: PNG size/hash/region crop, real pixel diff, JPEG transcode.

Pixel diff and crop/transcode need Pillow. Absence raises ImagingUnavailable
so callers fail closed (region/control/live-view refuse; never silently
return a full frame or skip the stale check). diff_fraction remains the old
PNG byte-diff for the VM wait helpers only; host stale/wait logic must use
pixel_diff_fraction (DESIGN-RDP F4).
"""
import hashlib, io, struct
from .adapter import PolicyError


class ImagingUnavailable(PolicyError):
    """Pillow missing or image undecodable: fail closed, do not guess."""


def _pil():
    try:
        from PIL import Image
    except ImportError:
        raise ImagingUnavailable("Pillow required for pixel imaging",
                                 reason="PILLOW_MISSING") from None
    return Image


def png_size(data):
    if not data.startswith(b"\x89PNG") or len(data) < 24:
        raise PolicyError("not png")
    return struct.unpack(">II", data[16:24])


def shot_hash(data):
    return hashlib.sha256(data).hexdigest()


def validate_region(region, width, height):
    if not isinstance(region, (list, tuple)) or len(region) != 4:
        raise PolicyError("region x,y,w,h")
    x, y, w, h = region
    for v in region:
        if isinstance(v, bool) or not isinstance(v, int):
            raise PolicyError("region ints")
    if x < 0 or y < 0 or w <= 0 or h <= 0 or x + w > width or y + h > height:
        raise PolicyError("region out of bounds")
    return tuple(region)


def scale_point(x, y, scale):
    if not (0 < scale <= 4):
        raise PolicyError("bad scale")
    return round(x / scale), round(y / scale)


def diff_fraction(a, b):
    """PNG byte diff (VM wait helpers only; recompression false-fires)."""
    if a == b:
        return 0.0
    n = max(len(a), len(b), 1)
    return sum(1 for i in range(min(len(a), len(b))) if a[i] != b[i]) / n \
        + abs(len(a) - len(b)) / n


def _gray(data, box=None, max_side=256):
    Image = _pil()
    try:
        with Image.open(io.BytesIO(data)) as im:
            im.load()
            g = im.convert("L")
            if box is not None:
                g = g.crop(box)
            if max(g.size) > max_side:
                g.thumbnail((max_side, max_side))
            return g.size, bytes(g.getdata())
    except ImagingUnavailable:
        raise
    except Exception:
        raise ImagingUnavailable("png decode failed") from None


def pixel_diff_fraction(a, b, box_a=None, box_b=None, threshold=16):
    """Fraction of pixels whose grayscale value moved by > threshold.
    Optional crop boxes (x0,y0,x1,y1) per image let a cropped base shot be
    compared against the matching patch of a fresh full frame. Both patches
    are downscaled to <=256px on the long side before comparing; mismatched
    patch sizes are compared on their overlap after resize to a common size.
    Raises ImagingUnavailable if Pillow/decode is unavailable."""
    Image = _pil()
    if a == b and box_a == box_b:
        # Still verify decodability so a corrupt frame cannot pass as stable.
        _gray(a, box_a)
        return 0.0
    size_a, px_a = _gray(a, box_a)
    size_b, px_b = _gray(b, box_b)
    if size_a != size_b:
        # Resize the larger patch down to the smaller geometry.
        def resized(data, box, size):
            try:
                with Image.open(io.BytesIO(data)) as im:
                    im.load()
                    g = im.convert("L")
                    if box is not None:
                        g = g.crop(box)
                    g = g.resize(size)
                    return bytes(g.getdata())
            except Exception:
                raise ImagingUnavailable("png decode failed") from None
        w = min(size_a[0], size_b[0]); h = min(size_a[1], size_b[1])
        px_a = resized(a, box_a, (w, h))
        px_b = resized(b, box_b, (w, h))
    if not px_a:
        raise ImagingUnavailable("empty image patch")
    changed = sum(1 for x, y in zip(px_a, px_b) if abs(x - y) > threshold)
    return changed / len(px_a)


def parse_region(text):
    """'x,y,w,h' -> tuple, geometry checked against image in crop_png."""
    try:
        parts = [int(v) for v in str(text).split(",")]
    except ValueError:
        raise PolicyError("bad region") from None
    if len(parts) != 4:
        raise PolicyError("bad region")
    return tuple(parts)


def crop_png(data, region):
    """Crop PNG bytes to region (x,y,w,h); validates bounds vs actual size.
    Raises ImagingUnavailable without Pillow (never returns the full frame)."""
    w, h = png_size(data)
    x, y, rw, rh = validate_region(region, w, h)
    Image = _pil()
    try:
        with Image.open(io.BytesIO(data)) as im:
            im.load()
            if im.size != (w, h):
                raise PolicyError("png size mismatch")
            out = io.BytesIO()
            im.crop((x, y, x + rw, y + rh)).save(out, format="PNG")
            return out.getvalue()
    except (PolicyError, ImagingUnavailable):
        raise
    except Exception:
        raise ImagingUnavailable("png decode failed") from None


def jpeg_frame(data, max_width=1280, quality=70):
    # max_width=None: full-size transcode (U5 inline JPEG; coordinates
    # stay in the one full-frame space, never downscaled).
    """Transcode PNG frame to JPEG in RAM for owner live view."""
    Image = _pil()
    try:
        with Image.open(io.BytesIO(data)) as im:
            im.load()
            rgb = im.convert("RGB")
            if max_width is not None and rgb.size[0] > max_width:
                h = max(1, round(rgb.size[1] * max_width / rgb.size[0]))
                rgb = rgb.resize((max_width, h))
            out = io.BytesIO()
            rgb.save(out, format="JPEG", quality=quality)
            return out.getvalue()
    except ImagingUnavailable:
        raise
    except Exception:
        raise ImagingUnavailable("png decode failed") from None


def pillow_available():
    try:
        import PIL  # noqa: F401
        return True
    except ImportError:
        return False
