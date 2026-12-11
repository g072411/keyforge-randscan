"""Matcher: turns a candidate (k, pubkey) into hits against the target set.

All target payloads live in one hash table keyed by raw bytes, so a key is
tested against every loaded address with a handful of hash computations,
independent of how many targets there are.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from .coins import Target, taproot_tweak
from .curve import N, make_backend
from .hashes import hash160, keccak256

Hit = Tuple[Target, str]


class Matcher:
    def __init__(self, targets: List[Target], backend=None, allow_uncompressed: bool = True):
        self.backend = backend or make_backend()
        self.allow_uncompressed = allow_uncompressed
        self.table: Dict[bytes, List[Target]] = {}
        self.pk_by_x: Dict[int, List[Target]] = {}
        self.need_h160 = False
        self.need_p2sh = False
        self.need_k20 = False
        self.need_tap = False
        self.need_pk = False
        self.n_hash_targets = 0
        self.n_pk_targets = 0
        for t in targets:
            if t.kind == "pk":
                self.need_pk = True
                self.n_pk_targets += 1
                self.pk_by_x.setdefault(int.from_bytes(t.payload[1:33], "big"), []).append(t)
                continue
            self.n_hash_targets += 1
            self.table.setdefault(t.payload, []).append(t)
            if t.kind == "h160":
                self.need_h160 = True
            elif t.kind == "p2sh":
                self.need_p2sh = True
            elif t.kind == "k20":
                self.need_k20 = True
            elif t.kind == "tap":
                self.need_tap = True
        self._h160 = hash160
        self._keccak = keccak256
        self._get = self.table.get

    # ------------------------------------------------------------------
    def check(self, k: int, pub65: bytes) -> List[Hit]:
        hits: List[Hit] = []
        x = pub65[1:33]
        y = pub65[33:65]
        if self.need_h160 or self.need_p2sh:
            hc = self._h160((b"\x03" if y[-1] & 1 else b"\x02") + x)
            if self.need_h160:
                found = self._get(hc)
                if found:
                    hits.extend((t, "P2PKH/P2WPKH compressed") for t in found)
                if self.allow_uncompressed:
                    found = self._get(self._h160(pub65))
                    if found:
                        hits.extend((t, "P2PKH uncompressed") for t in found)
            if self.need_p2sh:
                found = self._get(self._h160(b"\x00\x14" + hc))
                if found:
                    hits.extend((t, "P2SH-P2WPKH") for t in found)
        if self.need_k20:
            found = self._get(self._keccak(pub65[1:])[-20:])
            if found:
                hits.extend((t, "keccak256(uncompressed pubkey)") for t in found)
        if self.need_pk:
            found = self.pk_by_x.get(int.from_bytes(x, "big"))
            if found:
                for t in found:
                    if t.parity == -1 or t.parity == (y[-1] & 1):
                        hits.append((t, "public key"))
        if self.need_tap:
            s = (taproot_tweak(pub65) + (k if not (y[-1] & 1) else N - k)) % N
            q = self.backend.pubkey(s)
            found = self._get(q[1:33])
            if found:
                hits.extend((t, "P2TR key-path") for t in found)
        return hits


def describe_targets(targets: List[Target]) -> str:
    kinds: Dict[str, int] = {}
    for t in targets:
        kinds[t.kind] = kinds.get(t.kind, 0) + 1
    return ", ".join(f"{v} {k}" for k, v in sorted(kinds.items()))
