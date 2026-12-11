"""Candidate private-key generators (each yields (scalar, label))."""

from __future__ import annotations

import itertools
import os
from typing import Iterable, Iterator, List, Tuple

from .hashes import keccak256, sha256, sha256d

Candidate = Tuple[int, str]

_HEX = "0123456789abcdef"


# ----------------------------------------------------------------------------
# Template: partially known key, e.g. "0x1a2b????????ffff...????" (? = unknown nibble)
# ----------------------------------------------------------------------------
def template_candidates(pattern: str) -> Iterator[Candidate]:
    pat = pattern.strip().lower().removeprefix("0x")
    if len(pat) > 64:
        raise ValueError("pattern longer than 64 hex digits")
    unknown = [i for i, c in enumerate(pat) if c == "?"]
    if len(unknown) > 20:
        raise ValueError("more than 20 unknown nibbles (16^20 candidates) is not tractable")
    chars = list(pat)
    for i, c in enumerate(chars):
        if i not in unknown and c not in _HEX:
            raise ValueError(f"invalid pattern character {c!r} (hex digits or '?' only)")
    for combo in itertools.product(_HEX, repeat=len(unknown)):
        for pos, ch in zip(unknown, combo):
            chars[pos] = ch
        hexkey = "".join(chars)
        yield int(hexkey, 16), hexkey


def template_count(pattern: str) -> int:
    return 16 ** pattern.count("?")


# ----------------------------------------------------------------------------
# Brainwallet: k = H(passphrase)
# ----------------------------------------------------------------------------
RULES = {
    "sha256": sha256,
    "sha256d": sha256d,
    "keccak256": keccak256,
}


def brain_candidates(phrases: Iterable[str], rule: str = "sha256") -> Iterator[Candidate]:
    fn = RULES[rule]
    for phrase in phrases:
        k = int.from_bytes(fn(phrase.encode("utf-8")), "big")
        yield k, f"{rule}({phrase!r})"


def phrases_from_file(path: str) -> Iterator[str]:
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if line and not line.startswith("#"):
                yield line


def phrases_from_wordlist(words: List[str], min_words: int, max_words: int,
                          sep: str = " ") -> Iterator[str]:
    if not words:
        raise ValueError("empty wordlist")
    for n in range(min_words, max_words + 1):
        for combo in itertools.product(words, repeat=n):
            yield sep.join(combo)


def wordlist_count(words: List[str], min_words: int, max_words: int) -> int:
    return sum(len(words) ** n for n in range(min_words, max_words + 1))


# ----------------------------------------------------------------------------
# Misc
# ----------------------------------------------------------------------------
def read_lines(path: str) -> List[str]:
    return [w.strip() for w in phrases_from_file(path) if w.strip()]


def random_key() -> int:
    while True:
        k = int.from_bytes(os.urandom(32), "big")
        if 0 < k < (1 << 256):
            return k


def write_found(path: str, text: str) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(text + "\n\n")
