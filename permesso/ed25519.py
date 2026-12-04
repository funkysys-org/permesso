"""Pure-stdlib Ed25519 (RFC 8032) signatures for the authorization gate.

Zero dependencies: hashlib.sha512 + integer arithmetic only, so the core
stays stdlib-only. Correctness is pinned in the test suite by the RFC 8032
7.1 vectors AND by cross-checking against OpenSSL (openssl signs, permesso
verifies, and vice versa).

Why: the HMAC gate is symmetric — whoever verifies can also sign, so the
operator can self-issue any authorization. Ed25519 lets a separate consent
authority (e.g. "nullaosta") hold the private key while permesso verifies
with a pinned public key and cannot forge anything.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _recover_x(y: int, sign: int) -> int | None:
    """Recover the x coordinate of a curve point from y and the sign bit."""
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if x & 1 != sign:
        x = _P - x
    return x


_BY = 4 * _inv(5) % _P
_BX = _recover_x(_BY, 0)
_B = (_BX, _BY)  # base point: x positive/even, y = 4/5


def _add(P: tuple[int, int], Q: tuple[int, int]) -> tuple[int, int]:
    """Affine point addition on the twisted Edwards curve (RFC 8032 5.1.4).

    Curve: -x^2 + y^2 = 1 + d*x^2*y^2  (a = -1), hence the +x1*x2 term in
    the y numerator (a naive y1*y2 - x1*x2 belongs to a = +1 curves).
    """
    x1, y1 = P
    x2, y2 = Q
    dx1x2 = _D * x1 % _P * x2 % _P
    y1y2 = y1 * y2 % _P
    t = dx1x2 * y1y2 % _P
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + t) % _P
    y3 = (y1y2 + x1 * x2) * _inv(1 - t) % _P
    return (x3, y3)


def _mult(k: int, P: tuple[int, int]) -> tuple[int, int]:
    """Scalar multiplication via double-and-add; identity is (0, 1)."""
    Q = (0, 1)
    while k:
        if k & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        k >>= 1
    return Q


def _point_encode(P: tuple[int, int]) -> bytes:
    x, y = P
    b = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        b[31] |= 0x80
    return bytes(b)


def _point_decode(b: bytes) -> tuple[int, int] | None:
    if len(b) != 32:
        return None
    v = int.from_bytes(b, "little")
    sign = v >> 255 & 1
    y = v & (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y)


def _clamp(a: int) -> int:
    return (a & (1 << 254) - 8) | (1 << 254)


def generate_seed() -> bytes:
    """A fresh 32-byte private seed."""
    return secrets.token_bytes(32)


def public_key(seed: bytes) -> bytes:
    """Derive the 32-byte public key from a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp(int.from_bytes(h[:32], "little"))
    return _point_encode(_mult(a, _B))


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign a message; returns the 64-byte signature R || S."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp(int.from_bytes(h[:32], "little"))
    prefix = h[32:]
    a_enc = _point_encode(_mult(a, _B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _point_encode(_mult(r, _B))
    k = int.from_bytes(hashlib.sha512(r_enc + a_enc + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a signature. False on any malformed or non-canonical input."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_pt = _point_decode(public_key)
    r_pt = _point_decode(signature[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
    ) % _L
    left = _point_encode(_mult(s, _B))
    right = _point_encode(_add(r_pt, _mult(k, a_pt)))
    return hmac.compare_digest(left, right)


def fingerprint(public_key: bytes) -> str:
    """Short key_id for a public key, in the same style as the HMAC key_id."""
    return hashlib.sha256(public_key).hexdigest()[:12]
