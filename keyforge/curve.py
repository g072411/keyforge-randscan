"""secp256k1 arithmetic with two interchangeable backends.

  * ``CoincurveBackend`` - libsecp256k1 via the ``coincurve`` wheel (C speed).
  * ``PureBackend``      - Python big-int Jacobian arithmetic with Montgomery
                           batch inversion. Always available, ~10-20x slower.

Both expose the same interface:

    pubkey(k)              -> 65-byte uncompressed pubkey of k*G
    add_scalar(pub, s)     -> pub + s*G          (65 bytes)
    iter_range(a, b)       -> yields (k, pubkey65) for every k in [a, b)
    decompress(pub33)      -> 65 bytes

Incremental enumeration (``iter_range``) costs one field addition per key
instead of a full scalar multiplication, which is what makes large-range
searches possible at all.
"""

from __future__ import annotations

from typing import Iterator, Tuple

# --- curve parameters -------------------------------------------------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_ONE = (1).to_bytes(32, "big")
_INF = (0, 0, 0)


def _i32(v: int) -> bytes:
    return v.to_bytes(32, "big")


# ----------------------------------------------------------------------------
# Pure Python core
# ----------------------------------------------------------------------------
def _jac_double(X: int, Y: int, Z: int):
    if Z == 0 or Y == 0:
        return _INF
    A = X * X % P
    B = Y * Y % P
    C = B * B % P
    t = (X + B) * (X + B) % P
    D = 2 * (t - A - C) % P
    E = 3 * A % P
    F = E * E % P
    X3 = (F - 2 * D) % P
    Y3 = (E * (D - X3) - 8 * C) % P
    Z3 = 2 * Y * Z % P
    return (X3, Y3, Z3)


def _jac_add_affine(X: int, Y: int, Z: int, x2: int, y2: int):
    """Mixed addition of Jacobian (X,Y,Z) with affine (x2,y2)."""
    if Z == 0:
        return (x2, y2, 1)
    Z1Z1 = Z * Z % P
    U2 = x2 * Z1Z1 % P
    S2 = y2 * Z % P * Z1Z1 % P
    H = (U2 - X) % P
    R = (S2 - Y) % P
    if H == 0:
        if R == 0:
            return _jac_double(X, Y, Z)
        return _INF
    HH = H * H % P
    HHH = H * HH % P
    V = X * HH % P
    X3 = (R * R - HHH - 2 * V) % P
    Y3 = (R * (V - X3) - Y * HHH) % P
    Z3 = Z * H % P
    return (X3, Y3, Z3)


def _jac_to_affine(pt) -> Tuple[int, int] | None:
    X, Y, Z = pt
    if Z == 0:
        return None
    zinv = pow(Z, P - 2, P)
    z2 = zinv * zinv % P
    return (X * z2 % P, Y * z2 % P * zinv % P)


def batch_invert(vals, mod: int = P):
    """Montgomery's trick: one modular inversion for a whole batch."""
    acc = 1
    prefix = []
    for v in vals:
        prefix.append(acc)
        acc = acc * v % mod
    acc = pow(acc, mod - 2, mod)
    out = [0] * len(vals)
    for i in range(len(vals) - 1, -1, -1):
        out[i] = acc * prefix[i] % mod
        acc = acc * vals[i] % mod
    return out


def scalar_mult(k: int, point: Tuple[int, int] | None = None):
    """k * point (default G). Returns affine (x, y) or None for infinity."""
    k %= N
    if k == 0:
        return None
    ax, ay = point if point is not None else (GX, GY)
    X, Y, Z = _INF
    for bit in bin(k)[2:]:
        X, Y, Z = _jac_double(X, Y, Z)
        if bit == "1":
            X, Y, Z = _jac_add_affine(X, Y, Z, ax, ay)
    return _jac_to_affine((X, Y, Z))


def point_add(p, q):
    """Affine point addition. p or q may be None (infinity)."""
    if p is None:
        return q
    if q is None:
        return p
    r = _jac_to_affine(_jac_add_affine(p[0], p[1], 1, q[0], q[1]))
    return r


def point_negate(p):
    if p is None:
        return None
    return (p[0], (P - p[1]) % P)


def compress(pub65: bytes) -> bytes:
    x, y = pub65[1:33], pub65[33:65]
    return (b"\x03" if y[-1] & 1 else b"\x02") + x


def decompress(pub33: bytes) -> bytes:
    if len(pub33) != 33 or pub33[0] not in (2, 3):
        raise ValueError("not a compressed public key")
    x = int.from_bytes(pub33[1:], "big")
    if x >= P:
        raise ValueError("x coordinate out of field")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if y * y % P != y_sq:
        raise ValueError("point not on curve")
    if (y & 1) != (pub33[0] & 1):
        y = P - y
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def _affine_to_pub65(pt) -> bytes:
    if pt is None:
        raise ValueError("point at infinity")
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def pub65_to_affine(pub65: bytes):
    return (int.from_bytes(pub65[1:33], "big"), int.from_bytes(pub65[33:65], "big"))


def is_valid_pubkey(pub65: bytes) -> bool:
    if len(pub65) != 65 or pub65[0] != 4:
        return False
    x, y = pub65_to_affine(pub65)
    if x >= P or y >= P:
        return False
    return (y * y - (pow(x, 3, P) + 7)) % P == 0


# ----------------------------------------------------------------------------
# Backends
# ----------------------------------------------------------------------------
class PureBackend:
    name = "pure"

    def __init__(self, batch: int = 512):
        self.batch = batch

    def pubkey(self, k: int) -> bytes:
        return _affine_to_pub65(scalar_mult(k))

    def add_scalar(self, pub65: bytes, s: int) -> bytes:
        base = scalar_mult(s)
        return _affine_to_pub65(point_add(pub65_to_affine(pub65), base))

    def decompress(self, pub33: bytes) -> bytes:
        return decompress(pub33)

    def adder(self, init_pub65: bytes, s: int):
        spt = scalar_mult(s)
        state = [pub65_to_affine(init_pub65)]

        def step():
            out = _affine_to_pub65(state[0])
            state[0] = point_add(state[0], spt)
            return out
        return step

    def iter_range(self, start: int, end: int) -> Iterator[Tuple[int, bytes]]:
        if start % N == 0:
            raise ValueError("range start must not be 0 mod n")
        ax, ay = scalar_mult(start)
        X, Y, Z = ax, ay, 1
        k = start
        gx, gy = GX, GY
        batch = self.batch
        while k < end:
            n = min(batch, end - k)
            pts = []
            app = pts.append
            for _ in range(n):
                app((X, Y, Z))
                X, Y, Z = _jac_add_affine(X, Y, Z, gx, gy)
            if any(p[2] == 0 for p in pts):
                raise ValueError("hit point at infinity inside range")
            zinvs = batch_invert([p[2] for p in pts])
            for (Xi, Yi, _), zinv in zip(pts, zinvs):
                z2 = zinv * zinv % P
                x = Xi * z2 % P
                y = Yi * z2 % P * zinv % P
                yield k, b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
                k += 1


class CoincurveBackend:
    name = "coincurve"

    def __init__(self):
        from coincurve import PublicKey  # noqa: WPS433
        self._PK = PublicKey
        self._raw = self._try_raw()

    # -- raw libsecp256k1 fast path -------------------------------------
    def _try_raw(self):
        """secp256k1_ec_pubkey_combine(P, G) is a true point addition (~1us),
        whereas PublicKey.add() performs a full scalar multiplication (~13us).
        combine() zero-initialises its output, so input/output may not alias:
        we ping-pong between two pubkey structs.

        NOTE: every cdata pointer we store must have its owning Python object
        kept alive here, otherwise the GC frees the underlying libsecp256k1
        struct and the pointers dangle."""
        try:
            from coincurve.flags import EC_UNCOMPRESSED
            from coincurve._libsecp256k1 import lib, ffi
            g = self._PK(b"\x04" + GX.to_bytes(32, "big") + GY.to_bytes(32, "big"))
            out = ffi.new("unsigned char[65]")
            outlen = ffi.new("size_t *", 65)
            return {"lib": lib, "ffi": ffi, "FL": EC_UNCOMPRESSED,
                    "_G_owner": g, "G": g.public_key, "ctx": g.context,
                    "out": out, "outlen": outlen, "buf": ffi.buffer(out, 65),
                    "scratch": ffi.new("secp256k1_pubkey *")}
        except Exception:
            return None

    def _raw_mult(self, pub65, s: int) -> bytes:
        """Raw path: pub65 + s*G (pub65=None -> infinity), uncompressed."""
        r = self._raw
        lib, ffi, FL, ctx = r["lib"], r["ffi"], r["FL"], r["ctx"].ctx
        scratch = r["scratch"]
        s %= N
        if s == 0:
            if pub65 is None:
                raise ValueError("scalar must not be 0 mod n")
            return bytes(pub65)          # adding 0*G is a no-op
        sb = _i32(s)
        if pub65 is None:
            ok = lib.secp256k1_ec_pubkey_create(ctx, scratch, sb)
        else:
            sp = ffi.new("unsigned char[65]", pub65)
            if lib.secp256k1_ec_pubkey_parse(ctx, scratch, sp, 65) != 1:
                raise ValueError("invalid public key")
            ok = lib.secp256k1_ec_pubkey_tweak_add(ctx, scratch, sb)
        if ok != 1:
            raise ValueError("resulting public key is invalid (point at infinity?)")
        lib.secp256k1_ec_pubkey_serialize(ctx, r["out"], r["outlen"], scratch, FL)
        return r["buf"][:]

    def _raw_adder(self, init_pub65: bytes, s: int):
        """Successive points R, R+S, R+2S, ... with S = s*G via raw combine().
        Raises ValueError when a step would reach the point at infinity."""
        r = self._raw
        lib, ffi, FL = r["lib"], r["ffi"], r["FL"]
        ctx = r["ctx"].ctx
        keep = [r["_G_owner"], r["ctx"], r["out"], r["outlen"], r["buf"]]   # owners of every pointer
        a = ffi.new("secp256k1_pubkey *")
        sp = ffi.new("unsigned char[65]", init_pub65)
        if lib.secp256k1_ec_pubkey_parse(ctx, a, sp, 65) != 1:
            raise ValueError("invalid public key")
        b = ffi.new("secp256k1_pubkey *")
        s_pk = self._PK.from_valid_secret(_i32(s % N))       # S = s*G
        keep += [a, b, sp, s_pk]
        ins_a = ffi.new("secp256k1_pubkey *[2]", [a, s_pk.public_key])
        ins_b = ffi.new("secp256k1_pubkey *[2]", [b, s_pk.public_key])
        keep += [ins_a, ins_b]
        out, outlen, buf = r["out"], r["outlen"], r["buf"]
        state = 0          # 0: current point lives in `a`, 1: in `b`

        def step():
            nonlocal state
            if state == 0:
                lib.secp256k1_ec_pubkey_serialize(ctx, out, outlen, a, FL)
                pub = buf[:]
                if lib.secp256k1_ec_pubkey_combine(ctx, b, ins_a, 2) != 1:
                    raise ValueError("point at infinity")
                state = 1
            else:
                lib.secp256k1_ec_pubkey_serialize(ctx, out, outlen, b, FL)
                pub = buf[:]
                if lib.secp256k1_ec_pubkey_combine(ctx, a, ins_b, 2) != 1:
                    raise ValueError("point at infinity")
                state = 0
            return pub
        step._keep = keep
        return step

    def pubkey(self, k: int) -> bytes:
        k %= N
        if k == 0:
            raise ValueError("private key must not be 0 mod n")
        if self._raw:
            return self._raw_mult(None, k)
        return self._PK.from_valid_secret(_i32(k)).format(compressed=False)

    def add_scalar(self, pub65: bytes, s: int) -> bytes:
        if self._raw:
            return self._raw_mult(pub65, s)
        pk = self._PK(pub65)
        pk.add(_i32(s % N), update=True)
        return pk.format(compressed=False)

    def decompress(self, pub33: bytes) -> bytes:
        return decompress(pub33)

    def iter_range(self, start: int, end: int) -> Iterator[Tuple[int, bytes]]:
        if start % N == 0:
            raise ValueError("range start must not be 0 mod n")
        k = start
        if self._raw:
            step = self._raw_adder(self.pubkey(start), 1)
            while k < end:
                yield k, step()
                k += 1
            return
        pk = self._PK.from_valid_secret(_i32(start % N))
        one = _ONE
        while k < end:
            yield k, pk.format(compressed=False)
            pk.add(one, update=True)
            k += 1

    def adder(self, init_pub65: bytes, s: int):
        """Closure returning successive points R, R + sG, R + 2sG, ... (65 bytes).
        Raises ValueError when a step would reach the point at infinity."""
        if self._raw:
            return self._raw_adder(init_pub65, s)
        pk = self._PK(init_pub65)
        sb = _i32(s % N)

        def step():
            out = pk.format(compressed=False)
            pk.add(sb, update=True)
            return out
        return step


def have_coincurve() -> bool:
    try:
        import coincurve  # noqa: F401
        return True
    except Exception:
        return False


def make_backend(name: str = "auto"):
    if name == "auto":
        name = "coincurve" if have_coincurve() else "pure"
    if name == "coincurve":
        return CoincurveBackend()
    if name == "pure":
        return PureBackend()
    raise ValueError(f"unknown backend {name!r}")


# ----------------------------------------------------------------------------
# Key helpers
# ----------------------------------------------------------------------------
_SUPERSCRIPTS = str.maketrans("⁰¹²³⁴⁵⁶⁷⁸⁹⁺⁻", "0123456789+-")


def parse_scalar(text: str) -> int:
    """Parse a user-supplied number.

    Accepted forms (case-insensitive, spaces / commas / underscores ignored):
        0x1f               hex
        <64 hex chars>     256-bit hex without prefix
        wif:5Hue...        WIF private key
        12345              decimal
        2**44 / 2^44       power of two, exponent decimal or hex (2^0x2c)
        2⁴⁴                 same, with unicode superscript digits
        n / max            curve order (exclusive upper bound of every key)
        n-1 / -1           the largest valid private key
    """
    if isinstance(text, int):
        return text
    raw = str(text).strip().replace("_", "").replace(",", "").replace(" ", "").replace("\u3000", "")
    if not raw:
        raise ValueError("数值为空")

    # symbolic bounds — "the last number" is n-1, and n is its exclusive end
    _sym = raw.lower()
    if _sym in ("n", "max", "上限", "秩序", "阶"):
        return N
    if _sym in ("n-1", "max-1", "-1", "末", "最后"):
        return N - 1

    # 2⁴⁴ / 2⁺⁴⁴ —— superscripts are typographic, not digits, so map them explicitly
    if len(raw) > 1 and raw[0] == "2" and all(ch in "⁰¹²³⁴⁵⁶⁷⁸⁹" for ch in raw[1:]):
        return 1 << int(raw[1:].translate(_SUPERSCRIPTS))

    t = raw.lower()
    if t.startswith("wif:"):
        from .keys import wif_decode  # local import to avoid a cycle
        return wif_decode(raw[4:])[0]

    for sep in ("**", "^"):
        head, found, tail = t.partition(sep)
        if not found or head != "2":
            continue
        body = tail.strip().strip("()")
        try:
            exp = int(body, 16) if body.startswith("0x") else int(body, 10)
        except ValueError:
            raise ValueError(f"「{text}」里的指数不是整数：{body}")
        if not 0 <= exp <= 512:
            raise ValueError(f"指数超出范围（0..512）：2^{body}")
        return 2 ** exp

    if t.startswith("0x"):
        try:
            return int(t, 16)
        except ValueError:
            raise ValueError(f"「{text}」不是合法十六进制")
    if len(t) == 64 and all(c in "0123456789abcdef" for c in t):
        return int(t, 16)
    try:
        return int(t, 10)
    except ValueError:
        raise ValueError(
            f"无法解析「{text}」：可用 0x… 十六进制 / 十进制 / 64 位 hex / wif:… / 2**44（也可写 2^44、2⁴⁴）")



def pubkey_bytes(k: int, backend=None) -> bytes:
    backend = backend or make_backend()
    return backend.pubkey(k)


__all__ = [
    "P", "N", "GX", "GY", "scalar_mult", "point_add", "point_negate", "compress",
    "decompress", "is_valid_pubkey", "pub65_to_affine", "batch_invert",
    "PureBackend", "CoincurveBackend", "make_backend", "have_coincurve", "parse_scalar",
]
