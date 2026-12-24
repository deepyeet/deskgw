"""Frame store (U4): one place captures, keyed on (epoch, frame number).

The daemon numbers frames and equal numbers mean the same picture, so
reusing the stored PNG on an exact (epoch, number) match is equivalent
to a new capture -- never age-based reuse. The number is read BEFORE
capturing: a frame arriving between the number read and the capture
makes the label too old, never too new, so the next call captures again
instead of trusting a stale label.

Stale check, waits, post-shot, screenshots and live view all read from
here. Teardown clears the store under the host state lock, and a
capture is stored only if the caller's generation is still current
(review B2: STOP mid-capture must not repopulate anything).
"""
import hashlib
import io
import threading


def _imaging_unavailable(message="png decode failed"):
    try:
        from desklib.imaging import ImagingUnavailable
        return ImagingUnavailable(message)
    except ImportError:
        return RuntimeError(message)


class Frame:
    """One captured full frame. Grey decode is lazy and cached: the
    stale patch check and wait diffs share it instead of decoding both
    full PNGs per comparison."""

    __slots__ = ("number", "epoch", "png", "sha256", "_grey")

    def __init__(self, number, epoch, png, sha256=None):
        self.number = number        # daemon frame number, or None
        self.epoch = epoch
        self.png = png
        self.sha256 = sha256 or hashlib.sha256(png).hexdigest()
        self._grey = None

    def grey(self):
        if self._grey is None:
            try:
                from PIL import Image
            except ImportError:
                raise _imaging_unavailable(
                    "Pillow required for pixel imaging") from None
            try:
                with Image.open(io.BytesIO(self.png)) as im:
                    im.load()
                    self._grey = im.convert("L")
            except Exception:
                raise _imaging_unavailable() from None
        return self._grey

    def diff_fraction(self, other, box_self=None, box_other=None,
                      threshold=16):
        """Fraction of pixels whose grey value moved by > threshold.
        Optional crop boxes (x0,y0,x1,y1) per frame compare a region
        base against the matching patch of a fresh full frame. Patches
        are downscaled to <=256px on the long side (same semantics as
        desklib.imaging.pixel_diff_fraction); mismatched patch sizes
        compare on their overlap geometry. Raises ImagingUnavailable
        if Pillow/decode is unavailable: fail closed, never guess."""
        # Copies: thumbnail() mutates in place and grey() is cached.
        a = self.grey().copy()
        b = other.grey().copy()
        if box_self is not None:
            a = a.crop(box_self)
        if box_other is not None:
            b = b.crop(box_other)
        if a.size != b.size:
            w = min(a.size[0], b.size[0])
            h = min(a.size[1], b.size[1])
            a = a.resize((w, h))
            b = b.resize((w, h))
        for im in (a, b):
            if max(im.size) > 256:
                im.thumbnail((256, 256))
        if a.size != b.size:  # thumbnail rounding on odd aspect ratios
            w = min(a.size[0], b.size[0])
            h = min(a.size[1], b.size[1])
            a = a.resize((w, h))
            b = b.resize((w, h))
        if a.size[0] == 0 or a.size[1] == 0:
            raise _imaging_unavailable("empty image patch")
        from PIL import ImageChops
        diff = ImageChops.difference(a, b)
        hist = diff.histogram()  # 256 bins of |a-b|
        changed = sum(hist[threshold + 1:])
        return changed / (a.size[0] * a.size[1])


class FrameStore:
    """The last captured frame for the current session epoch."""

    def __init__(self):
        self._frame = None
        self._lock = threading.Lock()

    def peek(self):
        with self._lock:
            return self._frame

    def clear(self):
        with self._lock:
            self._frame = None

    def evict(self, frame):
        """Drop `frame` if it is the stored one (identity): a frame
        that failed to decode must not be served again on its number
        -- the next caller captures fresh instead."""
        with self._lock:
            if self._frame is frame:
                self._frame = None
                return True
            return False

    def store(self, frame):
        with self._lock:
            self._frame = frame
        return frame

    def store_if(self, frame, still_current):
        """Store only if `still_current()` holds, atomically with
        respect to clear() (U4 review): the predicate is evaluated
        under the store lock, so teardown either clears after this
        store (removing the frame) or bumps the generation first
        (making the predicate false). A check-then-store split across
        the lock let a capture racing STOP repopulate the store after
        teardown had cleared it. The predicate must not call back
        into the store or take the host state lock."""
        with self._lock:
            if still_current():
                self._frame = frame
                return True
            return False

    def current(self, adapter, gen, epoch, capture=None,
                still_current=None):
        """Current frame: reuse on exact (epoch, number) match, else
        capture. `gen` is the caller's host generation; `still_current`
        (a zero-arg callable) decides whether a fresh capture may be
        stored -- teardown/STOP bumps the generation, and a capture
        that raced it is returned to its caller (which revalidates and
        drops it) but never stored. Number None (adapter cannot report
        one) always captures."""
        number = None
        frame_number = getattr(adapter, "frame_number", None)
        if frame_number is not None:
            try:
                number = frame_number()
            except Exception:
                number = None  # capture below surfaces the real failure
        if isinstance(number, bool) or not isinstance(number, int):
            number = None
        if number is not None:
            with self._lock:
                stored = self._frame
            if stored is not None and stored.epoch == epoch \
                    and stored.number == number:
                return stored
        png = capture() if capture is not None else adapter.screenshot()
        frame = Frame(number, epoch, png)
        if still_current is None:
            self.store(frame)
        else:
            self.store_if(frame, still_current)
        return frame
