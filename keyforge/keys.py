"""Private-key container helpers: hex, WIF (compressed / uncompressed)."""

from __future__ import annotations

from typing import Tuple

from .coins import CHAINS, b58check_decode, b58check_encode, chain
from .curve import N


def scalar_to_bytes(k: int) -> bytes:
    k %= N
    if k == 0:
        raise ValueError("private key must not be 0 mod n")
    return k.to_bytes(32, "big")


def wif_encode(k: int, compressed: bool = True, chain_name: str = "BTC") -> str:
    ch = chain(chain_name)
    payload = ch.wif_version + scalar_to_bytes(k) + (b"\x01" if compressed else b"")
    return b58check_encode(payload)


def wif_decode(wif: str) -> Tuple[int, bool, str]:
    """Returns (scalar, compressed, chain-name)."""
    body = b58check_decode(wif.strip())
    compressed = False
    if body.endswith(b"\x01") and len(body) == 34:
        body = body[:-1]
        compressed = True
    if len(body) != 33:
        raise ValueError("bad WIF length")
    version, raw = body[:1], body[1:]
    names = [c.name for c in CHAINS if c.wif_version == version]
    k = int.from_bytes(raw, "big")
    if not 0 < k < N:
        raise ValueError("WIF scalar out of range")
    return k, compressed, "/".join(names) or "unknown"


def format_found(k: int, hits) -> str:
    """hits: iterable of (original_target, chain_label, variant_label)."""
    lines = [
        "=" * 72,
        f"PRIVATE KEY : {k:064x}",
        f"DECIMAL     : {k}",
        f"WIF (comp.) : {wif_encode(k, True, 'BTC')}",
        f"WIF (uncomp): {wif_encode(k, False, 'BTC')}",
    ]
    for original, chain_label, variant in hits:
        lines.append(f"MATCH       : {original}   [{chain_label}] via {variant}")
    lines.append("=" * 72)
    return "\n".join(lines)
