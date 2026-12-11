"""Hash primitives used by the address encoders.

sha256 / sha256d : hashlib (C)
ripemd160        : hashlib -> pycryptodome -> pure Python (always available)
keccak256       : pycryptodome -> pure Python Keccak-f[1600] (Ethereum / EVM / TRON)
tagged_hash     : BIP-340 / BIP-341 style tagged hashes (Taproot)
"""

import hashlib
import struct

_M32 = 0xFFFFFFFF
_M64 = 0xFFFFFFFFFFFFFFFF


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


# ----------------------------------------------------------------------------
# RIPEMD-160
# ----------------------------------------------------------------------------
_RMD_R1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
           7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
           3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
           1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
           4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
_RMD_R2 = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
           6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
           15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
           8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
           12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
_RMD_S1 = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
           7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
           11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
           11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
           9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
_RMD_S2 = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
           9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
           9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
           15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
           8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
_RMD_K1 = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_RMD_K2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]


def _rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M32


def _f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _rmd160_pure(msg: bytes) -> bytes:
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    ml = len(msg)
    buf = msg + b"\x80" + b"\x00" * ((55 - ml) % 64) + struct.pack("<Q", ml * 8)
    r1, r2, s1, s2, k1, k2 = _RMD_R1, _RMD_R2, _RMD_S1, _RMD_S2, _RMD_K1, _RMD_K2
    for off in range(0, len(buf), 64):
        X = list(struct.unpack("<16I", buf[off:off + 64]))
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = (_rol32((al + _f(j, bl, cl, dl) + X[r1[j]] + k1[j >> 4]) & _M32, s1[j]) + el) & _M32
            al, bl, cl, dl, el = el, t, bl, _rol32(cl, 10), dl
            jj = 79 - j
            t = (_rol32((ar + _f(jj, br, cr, dr) + X[r2[j]] + k2[j >> 4]) & _M32, s2[j]) + er) & _M32
            ar, br, cr, dr, er = er, t, br, _rol32(cr, 10), dr
        h = [(h[1] + cl + dr) & _M32,
             (h[2] + dl + er) & _M32,
             (h[3] + el + ar) & _M32,
             (h[4] + al + br) & _M32,
             (h[0] + bl + cr) & _M32]
    return struct.pack("<5I", *h)


_RIPEMD_IMPL = None
try:
    hashlib.new("ripemd160")
    _RIPEMD_IMPL = "hashlib"           # OpenSSL legacy provider: fastest option here
except Exception:
    try:
        from Crypto.Hash import RIPEMD160 as _RMD160  # type: ignore
        _RMD_TPL = _RMD160.new()
        _RIPEMD_IMPL = "pycryptodome"
    except Exception:
        _RIPEMD_IMPL = "pure"


def ripemd160(b: bytes) -> bytes:
    if _RIPEMD_IMPL == "hashlib":
        return hashlib.new("ripemd160", b).digest()
    if _RIPEMD_IMPL == "pycryptodome":
        h = _RMD_TPL.copy()
        h.update(b)
        return h.digest()
    return _rmd160_pure(b)


def hash160(b: bytes) -> bytes:
    """RIPEMD160(SHA256(b)) - the Bitcoin-family public key hash."""
    return ripemd160(hashlib.sha256(b).digest())


# ----------------------------------------------------------------------------
# Keccak-256 (original Keccak padding 0x01, NOT NIST SHA3-256)
# ----------------------------------------------------------------------------
_KC_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
          0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
          0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
          0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
          0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
          0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_KC_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
           [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def _rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _M64


def _keccak_f(a):
    for rc in _KC_RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(5):
                a[x][y] ^= dx
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol64(a[x][y], _KC_ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        a[0][0] ^= rc
    return a


def _keccak256_pure(msg: bytes) -> bytes:
    rate = 136
    a = [[0] * 5 for _ in range(5)]
    padded = msg + b"\x01" + b"\x00" * ((rate - 2 - len(msg)) % rate) + b"\x80"
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


try:
    from Crypto.Hash import keccak as _keccak_mod  # type: ignore
    _KECCAK_IMPL = "pycryptodome"
except Exception:
    _KECCAK_IMPL = "pure"


def keccak256(b: bytes) -> bytes:
    if _KECCAK_IMPL == "pycryptodome":
        h = _keccak_mod.new(digest_bits=256)
        h.update(b)
        return h.digest()
    return _keccak256_pure(b)
