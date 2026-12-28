"""Ed25519 verification (RFC 8032), pure Python, with an optional fast path.

Format-1 control events are signed by owner keys; a long history verifies one
signature per control event, so the pure-Python path uses precomputed tables
(fixed-base windows for B, a 4-bit window for the public key) to keep a verify
around a couple of milliseconds. When the optional ``cryptography`` extra is
installed its OpenSSL-backed verifier is used instead, with identical results,
once it has answered a known signature and a changed copy of it correctly in this
process. A library that fails this check is not used. If it passes and raises an
unexpected exception later, the built-in verifier decides about that signature.
The check runs once: it cannot vouch for every later answer of the library.

Signing is implemented for the test suite (round trips and the conformance
generator do not depend on it).
"""
from __future__ import annotations

import hashlib
import sys

_fast_works: bool | None = None  # None: not tried yet in this process
_fast_broken = False
try:  # optional accelerator
    from cryptography.exceptions import InvalidSignature as _InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _FastPublicKey
except (KeyboardInterrupt, SystemExit):
    raise
except BaseException as error:  # the extra is optional; a broken one can raise its Rust part's PanicException, a BaseException
    _FastPublicKey = None
    _InvalidSignature = Exception
    _fast_broken = getattr(error, "name", None) != "cryptography"

Q = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, -1, Q)) % Q
_SQRT_M1 = pow(2, (Q - 1) // 4, Q)
_BY = 4 * pow(5, -1, Q) % Q


def _recover_x(y: int, sign: int) -> int | None:
    if y >= Q:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, Q) % Q
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (Q + 3) // 8, Q)
    if (x * x - x2) % Q != 0:
        x = x * _SQRT_M1 % Q
    if (x * x - x2) % Q != 0:
        return None
    if (x & 1) != sign:
        x = Q - x
    return x


_BX = _recover_x(_BY, 0)
assert _BX is not None
# Extended coordinates (X, Y, Z, T) with x = X/Z, y = Y/Z, x*y = T/Z.
_B = (_BX, _BY, 1, _BX * _BY % Q)
_IDENTITY = (0, 1, 1, 0)


def _add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % Q
    b = (y1 + x1) * (y2 + x2) % Q
    c = 2 * t1 * t2 * D % Q
    d = 2 * z1 * z2 % Q
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % Q, g * h % Q, f * g % Q, e * h % Q


def _double(p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = p
    a = x1 * x1 % Q
    b = y1 * y1 % Q
    c = 2 * z1 * z1 % Q
    h = a + b
    e = h - (x1 + y1) * (x1 + y1)
    g = a - b
    f = c + g
    return e * f % Q, g * h % Q, f * g % Q, e * h % Q


def _multiply(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    """4-bit fixed-window multiplication (variable-time; verification only)."""
    table = [_IDENTITY, point]
    for i in range(2, 16):
        table.append(_add(table[i - 1], point))
    result = _IDENTITY
    for shift in range(252, -1, -4):
        result = _double(_double(_double(_double(result))))
        window = (scalar >> shift) & 15
        if window:
            result = _add(result, table[window])
    return result


_BASE_TABLE: list[list[tuple[int, int, int, int]]] | None = None


def _base_multiply(scalar: int) -> tuple[int, int, int, int]:
    """Fixed-base multiplication of B with 8-bit windows precomputed once."""
    global _BASE_TABLE
    if _BASE_TABLE is None:
        table = []
        power = _B
        for _ in range(32):
            row = [_IDENTITY, power]
            for i in range(2, 256):
                row.append(_add(row[i - 1], power))
            table.append(row)
            power = row[255]
            power = _add(power, row[1])
        _BASE_TABLE = table
    result = _IDENTITY
    for i in range(32):
        window = (scalar >> (8 * i)) & 255
        if window:
            result = _add(result, _BASE_TABLE[i][window])
    return result


def _encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    inverse = pow(z, -1, Q)
    x = x * inverse % Q
    y = y * inverse % Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return x, y, 1, x * y % Q


def _verify_pure(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64 or len(public_key) != 32:
        return False
    a = _decode(public_key)
    r = _decode(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % L
    left = _base_multiply(s)
    right = _add(r, _multiply(a, k))
    return _encode(left) == _encode(right)


def _verify_fast(public_key: bytes, message: bytes, signature: bytes) -> bool | None:
    """The library's answer; None when it gives none: only InvalidSignature means that the signature is invalid."""
    try:
        _FastPublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except _InvalidSignature:
        return False
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException:  # as at the import above
        return None


# RFC 8032 §7.1, test 1: a signature of the empty message.
_TEST_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
_TEST_SIGNATURE = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")


def _fast_path_works() -> bool:
    """Whether the library decides: it is installed and, tried once per process, accepts ``_TEST_SIGNATURE`` and refuses a changed one."""
    global _fast_works
    if _fast_works is None and (_FastPublicKey is not None or _fast_broken):
        changed = _TEST_SIGNATURE[:32] + bytes([_TEST_SIGNATURE[32] ^ 1]) + _TEST_SIGNATURE[33:]
        _fast_works = _verify_fast(_TEST_KEY, b"", _TEST_SIGNATURE) is True and _verify_fast(_TEST_KEY, b"", changed) is False
        if not _fast_works:
            try:
                sys.stderr.write("irontrellis: the installed cryptography package does not work here; signatures are checked with the built-in verifier (slower, same result)\n")
            except Exception:  # no standard error: the note is lost, the result stays
                pass
    return bool(_fast_works) and _FastPublicKey is not None


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True iff ``signature`` is a valid Ed25519 signature of ``message`` under ``public_key``."""
    answer = _verify_fast(public_key, message, signature) if _fast_path_works() else None
    return _verify_pure(public_key, message, signature) if answer is None else answer


# ---------------------------------------------------------------- signing (tests only)


def public_key_from_seed(seed: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _encode(_base_multiply(scalar))


def sign(seed: bytes, message: bytes) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    public_key = _encode(_base_multiply(scalar))
    r = int.from_bytes(hashlib.sha512(digest[32:] + message).digest(), "little") % L
    r_encoded = _encode(_base_multiply(r))
    k = int.from_bytes(hashlib.sha512(r_encoded + public_key + message).digest(), "little") % L
    s = (r + k * scalar) % L
    return r_encoded + s.to_bytes(32, "little")


# ---------------------------------------------------------------- format 2 (SPEC-IRONTRELLIS-CORE-v2 §3.3, §6.3; A-32)


def _is_identity(point: tuple[int, int, int, int]) -> bool:
    x, y, z, _ = point
    return x % Q == 0 and (y - z) % Q == 0


def _canonical_encoding(data: bytes) -> bool:
    """A-32.1: ``y < p`` and no sign bit for ``x = 0`` (``y`` in {1, p − 1})."""
    if len(data) != 32:
        return False
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= Q:
        return False
    return not (data[31] & 0x80 and y in (1, Q - 1))


_KEY_CHECKS: dict[bytes, str] = {}


def key_check(raw: bytes) -> str:
    """A-32.2: ``OK``, ``NON_CANONICAL``, ``NOT_A_POINT``, ``SMALL_ORDER`` or ``NOT_IN_PRIME_SUBGROUP`` for a declared key."""
    known = _KEY_CHECKS.get(raw)
    if known is not None:
        return known
    if not _canonical_encoding(raw):
        result = "NON_CANONICAL"
    else:
        point = _decode(raw)
        if point is None:
            result = "NOT_A_POINT"
        elif _is_identity(_double(_double(_double(point)))):
            result = "SMALL_ORDER"
        elif not _is_identity(_multiply_any(point, L)):
            result = "NOT_IN_PRIME_SUBGROUP"
        else:
            result = "OK"
    if len(_KEY_CHECKS) >= 8192:
        _KEY_CHECKS.pop(next(iter(_KEY_CHECKS)))
    _KEY_CHECKS[raw] = result
    return result


def _multiply_any(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    """Double-and-add for any scalar width (``_multiply`` reads 256 bits only)."""
    result, addend = _IDENTITY, point
    while scalar > 0:
        if scalar & 1:
            result = _add(result, addend)
        addend = _double(addend)
        scalar >>= 1
    return result


def verify_strict(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """The profile of A-32.1, for signatures in every history format (known issue 9): ``S < L``, canonical ``R`` and
    ``A``, ``A`` not of small order, then the exact cofactorless equation (both verifiers below are cofactorless).
    No input makes it raise."""
    if len(signature) != 64 or len(public_key) != 32:
        return False
    if int.from_bytes(signature[32:], "little") >= L or not _canonical_encoding(signature[:32]) or not _canonical_encoding(public_key):
        return False
    point = _decode(public_key)
    if point is None or _is_identity(_double(_double(_double(point)))):
        return False
    return verify(public_key, message, signature)
