"""Pure-Python Ed25519 signing (RFC 8032), stdlib only.

Signing only; verification lives in lrcrelay (Go). Slow (~ms-scale per
signature on Pi-class hardware is fine: grants are per write op).
Constant-time is NOT guaranteed; key is gateway-local and signatures are
not an oracle exposed to untrusted callers beyond grant issuance under lease.
"""
import hashlib

_B = 256
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _sha512(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _expmod(b, e, m):
    return pow(b, e, m)


def _inv(x):
    return pow(x, _Q - 2, _Q)


def _xrecover(y):
    xx = (y * y - 1) * _inv(_D * y * y + 1)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_By = (4 * _inv(5)) % _Q
_Bx = _xrecover(_By)
_B_POINT = (_Bx % _Q, _By % _Q)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = _inv(1 + _D * x1 * x2 * y1 * y2)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom2 = _inv(1 - _D * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * denom2 % _Q
    return x3, y3


def _scalarmult(P, e):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encode_int(y: int) -> bytes:
    return y.to_bytes(_B // 8, "little")


def _encode_point(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(_B - 1)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(_B // 8))


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def _public_key(seed: bytes) -> bytes:
    h = _sha512(seed)
    a = 2**(_B - 2) + sum(2**i * _bit(h, i) for i in range(3, _B - 2))
    return _encode_point(_scalarmult(_B_POINT, a))


def _hint(m: bytes) -> int:
    h = _sha512(m)
    return sum(2**i * _bit(h, i) for i in range(2 * _B))


class Ed25519Signer:
    """seed: 32 random bytes, gateway-private, never logged."""

    def __init__(self, seed: bytes):
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        self._seed = seed
        self.public_key = _public_key(seed)

    def sign(self, message: bytes) -> bytes:
        h = _sha512(self._seed)
        a = 2**(_B - 2) + sum(2**i * _bit(h, i) for i in range(3, _B - 2))
        r = _hint(h[_B // 8:_B // 4] + message)
        R = _scalarmult(_B_POINT, r)
        S = (r + _hint(_encode_point(R) + self.public_key + message) * a) % _L
        return _encode_point(R) + _encode_int(S)
