"""Multi-coin address encoding / decoding.

Supported target formats (all reduce to a 20- or 32-byte "payload" plus a
matcher kind):

  kind  | what it is                                     | chains
  ------+-------------------------------------------------+----------------------------
  h160  | RIPEMD160(SHA256(pubkey))                        | BTC/LTC/DOGE/DASH/BCH/BSV/ZEC(t) P2PKH,
        |                                                  | Bech32 P2WPKH, CashAddr P2PKH
  p2sh  | hash160 of a redeem script - only P2SH-P2WPKH   | 3... / M... style addresses
        | scripts are re-derivable from a key             |
  k20   | keccak256(uncompressed pubkey)[12:]             | ETH + every EVM chain, TRON
  tap   | BIP-341 tweaked x-only output key               | bc1p... (P2TR)
  pk    | raw public key (33 or 65 bytes)                 | BSGS-capable targets

Decoding is strict: checksum failures raise ValueError.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .curve import P, compress, decompress, is_valid_pubkey, make_backend
from .hashes import hash160, keccak256, sha256d, tagged_hash

# ----------------------------------------------------------------------------
# Base58 / Base58Check
# ----------------------------------------------------------------------------
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(B58_ALPHABET)}


def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58_ALPHABET[r] + s
    pad = 0
    for c in b:
        if c == 0:
            pad += 1
        else:
            break
    return "1" * pad + s


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        if c not in _B58_INDEX:
            raise ValueError(f"invalid base58 character {c!r}")
        n = n * 58 + _B58_INDEX[c]
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def b58check_encode(payload: bytes) -> str:
    return b58encode(payload + sha256d(payload)[:4])


def b58check_decode(s: str) -> bytes:
    raw = b58decode(s)
    if len(raw) < 5:
        raise ValueError("base58 payload too short")
    body, checksum = raw[:-4], raw[-4:]
    if sha256d(body)[:4] != checksum:
        raise ValueError("base58 checksum mismatch")
    return body


# ----------------------------------------------------------------------------
# Bech32 / Bech32m (BIP-173 / BIP-350) and CashAddr
# ----------------------------------------------------------------------------
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
CASHADDR_PREFIXES = {"bitcoincash", "bchtest", "bchreg"}


def bech32_polymod(values) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def bech32_hrp_expand(hrp: str):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def convertbits(data, frombits: int, tobits: int, pad: bool = True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise ValueError("invalid value in convertbits")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("invalid padding in convertbits")
    return ret


def bech32_encode(hrp: str, data5, const: int = 1) -> str:
    values = bech32_hrp_expand(hrp) + list(data5)
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in list(data5) + checksum)


def bech32_decode(addr: str) -> Tuple[str, List[int], str]:
    """Returns (hrp, data-without-checksum, 'bech32'|'bech32m')."""
    if any(ord(c) < 33 or ord(c) > 126 for c in addr):
        raise ValueError("bech32: invalid character")
    if addr.lower() != addr and addr.upper() != addr:
        raise ValueError("bech32: mixed case")
    s = addr.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s) or len(s) > 90:
        raise ValueError("bech32: bad separator position")
    hrp = s[:pos]
    if not hrp.isalnum():
        raise ValueError("bech32: bad hrp")
    data = []
    for c in s[pos + 1:]:
        if c not in BECH32_CHARSET:
            raise ValueError("bech32: invalid data character")
        data.append(BECH32_CHARSET.index(c))
    chk = bech32_polymod(bech32_hrp_expand(hrp) + data)
    if chk == 1:
        return hrp, data[:-6], "bech32"
    if chk == BECH32M_CONST:
        return hrp, data[:-6], "bech32m"
    raise ValueError("bech32: checksum mismatch")


def segwit_addr_decode(addr: str) -> Tuple[str, int, bytes]:
    hrp, data, enc = bech32_decode(addr)
    if not data:
        raise ValueError("segwit: empty data")
    witver = data[0]
    program = bytes(convertbits(data[1:], 5, 8, pad=False))
    if witver > 16:
        raise ValueError("segwit: invalid witness version")
    if len(program) < 2 or len(program) > 40:
        raise ValueError("segwit: invalid program length")
    if witver == 0 and len(program) not in (20, 32):
        raise ValueError("segwit: invalid v0 program length")
    if witver == 0 and enc != "bech32":
        raise ValueError("segwit: v0 must use bech32")
    if witver != 0 and enc != "bech32m":
        raise ValueError("segwit: v1+ must use bech32m")
    return hrp, witver, program


def segwit_addr_encode(hrp: str, witver: int, program: bytes) -> str:
    const = 1 if witver == 0 else BECH32M_CONST
    data5 = [witver] + convertbits(list(program), 8, 5, pad=True)
    return bech32_encode(hrp, data5, const)


def cashaddr_decode(addr: str) -> Tuple[str, int, bytes]:
    """Accepts 'bitcoincash:qzp...' or the full 'bitcoincash1qp...' form."""
    low = addr.lower()
    if ":" in addr:
        prefix, _, body = low.partition(":")
        if prefix not in CASHADDR_PREFIXES:
            raise ValueError("cashaddr: unknown prefix")
    else:
        prefix = next((p for p in CASHADDR_PREFIXES if low.startswith(p + "1")), None)
        if prefix is None:
            raise ValueError("cashaddr: unknown prefix")
        body = low[len(prefix) + 1:]
    if not body:
        raise ValueError("cashaddr: bad body")
    _, data, _ = bech32_decode(prefix + "1" + body)
    payload = bytes(convertbits(data, 5, 8, pad=False))
    if len(payload) != 21:
        raise ValueError("cashaddr: bad payload length")
    return prefix, payload[0], payload[1:]


def cashaddr_encode(prefix: str, type_byte: int, payload20: bytes) -> str:
    body = convertbits(list(bytes([type_byte]) + payload20), 8, 5, pad=True)
    return bech32_encode(prefix, body)


# ----------------------------------------------------------------------------
# EVM (EIP-55), TRON, Taproot (BIP-341)
# ----------------------------------------------------------------------------
def evm_address(pub65: bytes) -> bytes:
    return keccak256(pub65[1:])[-20:]


def evm_checksum(addr20: bytes) -> str:
    hexaddr = addr20.hex()
    digest = keccak256(hexaddr.encode()).hex()
    out = []
    for i, ch in enumerate(hexaddr):
        if ch in "0123456789":
            out.append(ch)
        else:
            out.append(ch.upper() if int(digest[i], 16) >= 8 else ch)
    return "0x" + "".join(out)


def tron_address(pub65: bytes) -> str:
    return b58check_encode(b"\x41" + evm_address(pub65))


def taproot_tweak(pub65: bytes) -> int:
    """TapTweak of the x-only internal key."""
    return int.from_bytes(tagged_hash("TapTweak", pub65[1:33]), "big")


def taproot_output_x(pub65: bytes, backend=None) -> bytes:
    """x-only output key for internal key P with an empty script tree."""
    backend = backend or make_backend()
    base = pub65
    if pub65[64] & 1:  # x-only internal key has even y: negate P
        y = int.from_bytes(pub65[33:65], "big")
        base = b"\x04" + pub65[1:33] + (P - y).to_bytes(32, "big")
    return backend.add_scalar(base, taproot_tweak(pub65))[1:33]


# ----------------------------------------------------------------------------
# Chain registry
# ----------------------------------------------------------------------------
@dataclass(frozen=True)
class Chain:
    name: str
    family: str                       # 'btc-like' | 'evm' | 'tron'
    p2pkh_version: bytes = b""        # Base58Check version bytes
    p2sh_version: bytes = b""
    wif_version: bytes = b""
    bech32_hrp: Optional[str] = None  # segwit hrp (None = no native segwit)
    cashaddr_prefix: Optional[str] = None


CHAINS: List[Chain] = [
    Chain("BTC", "btc-like", b"\x00", b"\x05", b"\x80", "bc"),
    Chain("BTC-testnet", "btc-like", b"\x6f", b"\xc4", b"\xef", "tb"),
    Chain("BTC-regtest", "btc-like", b"\x6f", b"\xc4", b"\xef", "bcrt"),
    Chain("LTC", "btc-like", b"\x30", b"\x32", b"\xb0", "ltc"),
    Chain("LTC-testnet", "btc-like", b"\x6f", b"\x3a", b"\xef", "tltc"),
    Chain("DOGE", "btc-like", b"\x1e", b"\x16", b"\x9e", None),
    Chain("DASH", "btc-like", b"\x4c", b"\x10", b"\xcc", None),
    Chain("ZEC", "btc-like", b"\x1c\xb8", b"\x1c\xbd\x57\xc2", b"\x80", None),
    Chain("BCH", "btc-like", b"\x00", b"\x05", b"\x80", None, "bitcoincash"),
    Chain("BSV", "btc-like", b"\x00", b"\x05", b"\x80", None, None),
    Chain("EVM", "evm"),
    Chain("TRON", "tron"),
]
_CHAIN_BY_NAME: Dict[str, Chain] = {c.name.lower(): c for c in CHAINS}


def chain(name: str) -> Chain:
    return _CHAIN_BY_NAME[name.lower()]


# ----------------------------------------------------------------------------
# Address derivation from a public key
# ----------------------------------------------------------------------------
def p2pkh_address(pubkey: bytes, ch: Chain) -> str:
    return b58check_encode(ch.p2pkh_version + hash160(pubkey))


def p2sh_p2wpkh_address(pubkey: bytes, ch: Chain) -> str:
    redeem = b"\x00\x14" + hash160(pubkey)
    return b58check_encode(ch.p2sh_version + hash160(redeem))


def p2wpkh_address(pubkey: bytes, ch: Chain) -> str:
    return segwit_addr_encode(ch.bech32_hrp, 0, hash160(pubkey))


def p2tr_address(pubkey: bytes, ch: Chain = CHAINS[0], backend=None) -> str:
    return segwit_addr_encode(ch.bech32_hrp, 1, taproot_output_x(pubkey, backend))


def derive_addresses(k: int, backend=None) -> Dict[str, List[Tuple[str, str]]]:
    """Every supported address for private key k, grouped by chain."""
    backend = backend or make_backend()
    pub = backend.pubkey(k)
    pubc = compress(pub)
    out: Dict[str, List[Tuple[str, str]]] = {}
    for ch in CHAINS:
        rows: List[Tuple[str, str]] = []
        if ch.family == "evm":
            rows.append(("EVM EIP-55", evm_checksum(evm_address(pub))))
            rows.append(("EVM lowercase", "0x" + evm_address(pub).hex()))
        elif ch.family == "tron":
            rows.append(("TRON base58", tron_address(pub)))
        else:
            rows.append(("P2PKH compressed", p2pkh_address(pubc, ch)))
            rows.append(("P2PKH uncompressed", p2pkh_address(pub, ch)))
            if ch.p2sh_version:
                rows.append(("P2SH-P2WPKH", p2sh_p2wpkh_address(pubc, ch)))
            if ch.bech32_hrp:
                rows.append(("P2WPKH bech32", p2wpkh_address(pubc, ch)))
                if ch.name == "BTC":
                    rows.append(("P2TR taproot", p2tr_address(pub, ch, backend)))
            if ch.cashaddr_prefix:
                rows.append(("CashAddr P2PKH", cashaddr_encode(ch.cashaddr_prefix, 0, hash160(pubc))))
        out[ch.name] = rows
    return out


# ----------------------------------------------------------------------------
# Target classification
# ----------------------------------------------------------------------------
@dataclass(frozen=True)
class Target:
    kind: str          # 'h160' | 'p2sh' | 'k20' | 'tap' | 'pk'
    payload: bytes     # 20 / 32 bytes, or a 33/65-byte pubkey for 'pk'
    chain: str         # human label
    original: str      # as supplied by the user
    parity: int = -1   # for compressed 'pk' targets


def _classify_pubkey_hex(a: str) -> Optional[Target]:
    raw = bytes.fromhex(a)
    if len(raw) == 33 and raw[0] in (2, 3):
        decompress(raw)
        return Target("pk", raw, "secp256k1", a, raw[0] & 1)
    if len(raw) == 65 and raw[0] == 4 and is_valid_pubkey(raw):
        return Target("pk", raw, "secp256k1", a, -1)
    return None


def _classify_base58(a: str) -> Optional[Target]:
    body = b58check_decode(a)
    if len(body) == 21 and body[0] == 0x41:
        return Target("k20", body[1:], "TRON", a)
    if len(body) < 21:
        return None
    for ch in CHAINS:
        if ch.family != "btc-like" or not ch.p2pkh_version:
            continue
        v = ch.p2pkh_version
        if body.startswith(v) and len(body) == len(v) + 20:
            names = [c.name for c in CHAINS
                     if c.family == "btc-like" and c.p2pkh_version == v and c.name != "BTC-regtest"]
            return Target("h160", body[len(v):], "/".join(names), a)
    for ch in CHAINS:
        if ch.family != "btc-like" or not ch.p2sh_version:
            continue
        v = ch.p2sh_version
        if body.startswith(v) and len(body) == len(v) + 20:
            names = [c.name for c in CHAINS
                     if c.family == "btc-like" and c.p2sh_version == v and c.name != "BTC-regtest"]
            return Target("p2sh", body[len(v):], "/".join(names) + " P2SH", a)
    return None


def classify_address(addr: str) -> Optional[Target]:
    """Decode one user-supplied target. Returns None when unrecognised."""
    a = addr.strip()
    low = a.lower()
    if len(a) in (66, 130) and all(c in "0123456789abcdefABCDEF" for c in a):
        return _classify_pubkey_hex(a)
    if low.startswith("0x") and len(a) == 42:
        try:
            return Target("k20", bytes.fromhex(a[2:]), "EVM", a)
        except ValueError:
            return None
    for prefix in CASHADDR_PREFIXES:
        if low.startswith(prefix + ":") or low.startswith(prefix + "1"):
            prefix_, type_byte, payload = cashaddr_decode(a)
            name = "BCH" if prefix_ == "bitcoincash" else f"BCH-{prefix_}"
            if type_byte == 0:
                return Target("h160", payload, name + " CashAddr P2PKH", a)
            if type_byte == 1:
                return Target("p2sh", payload, name + " CashAddr P2SH", a)
            if type_byte == 8:
                return Target("h160", payload, name + " CashAddr P2PK", a)
            return None
    for ch in CHAINS:
        if ch.bech32_hrp and low.startswith(ch.bech32_hrp + "1"):
            hrp, witver, program = segwit_addr_decode(a)   # raises on bad checksum
            if witver == 0 and len(program) == 20:
                return Target("h160", program, f"{ch.name} P2WPKH", a)
            if witver == 0 and len(program) == 32:
                return None   # P2WSH: script unknown, not recoverable from a key
            if witver == 1 and len(program) == 32:
                return Target("tap", program, f"{ch.name} P2TR", a)
            return None
    return _classify_base58(a)


def load_targets(path: str) -> Tuple[List[Target], List[str], List[str]]:
    """Returns (targets, problems, skipped_unrecoverable)."""
    targets: List[Target] = []
    problems: List[str] = []
    skipped: List[str] = []
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                t = classify_address(line)
            except ValueError as exc:
                problems.append(f"line {lineno}: {line} -> {exc}")
                continue
            if t is None:
                low = line.lower()
                if any(low.startswith(c.bech32_hrp + "1") for c in CHAINS if c.bech32_hrp):
                    skipped.append(f"line {lineno}: {line} -> P2WSH/unknown script (not key-recoverable)")
                else:
                    problems.append(f"line {lineno}: {line} -> unrecognised format")
                continue
            targets.append(t)
    return targets, problems, skipped
