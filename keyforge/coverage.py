"""持久化「已排除区间」账本 + 随机窗口抽取。

随机窗口扫描的核心：在 [start, end) 里随机取一段连续密钥送给 BSGS，
扫完就把它记进账本，下次（包含程序重启后）绝不会再被随机到。

账本用 SQLite（标准库），每个目标集合一个 scope：
    scope = sha256(排序后的目标原文)[:16]
    含义：这些区间已经针对该公钥验证过，与该公钥无关。

区间端点用十进制字符串存 —— 私钥可以到 2^256，SQLite 的 INTEGER 只有 64 位。
"""

from __future__ import annotations

import hashlib
import os
import random
import sqlite3
import time
from typing import Iterable, List, Optional, Sequence, Tuple

Interval = Tuple[int, int]


def scope_of(originals: Iterable[str]) -> str:
    h = hashlib.sha256()
    for s in sorted({o.strip() for o in originals if o and o.strip()}):
        h.update(s.encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()[:16]


class Coverage:
    """Durable, append-only record of key ranges that have already been checked."""

    def __init__(self, path: str):
        self.path = path
        d = os.path.dirname(os.path.abspath(path))
        if d:
            os.makedirs(d, exist_ok=True)
        with self._conn() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS covered ("
                " scope TEXT NOT NULL, lo TEXT NOT NULL, hi TEXT NOT NULL, at REAL NOT NULL)"
            )
            c.execute("CREATE INDEX IF NOT EXISTS idx_covered_scope ON covered(scope)")

    # -- plumbing -----------------------------------------------------------
    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=15)

    # -- writes -------------------------------------------------------------
    def add(self, scope: str, lo: int, hi: int) -> None:
        if hi <= lo:
            return
        with self._conn() as c:
            c.execute("INSERT INTO covered (scope, lo, hi, at) VALUES (?,?,?,?)",
                      (scope, str(lo), str(hi), time.time()))

    def clear(self, scope: str) -> int:
        with self._conn() as c:
            cur = c.execute("DELETE FROM covered WHERE scope = ?", (scope,))
            return cur.rowcount or 0

    # -- reads --------------------------------------------------------------
    def rows(self, scope: str) -> List[Interval]:
        with self._conn() as c:
            return [(int(lo), int(hi)) for lo, hi in
                    c.execute("SELECT lo, hi FROM covered WHERE scope = ?", (scope,))]

    def intervals(self, scope: str, lo: int, hi: int) -> List[Interval]:
        """Clipped + merged + sorted covered intervals inside [lo, hi)."""
        raw = [(max(a, lo), min(b, hi)) for a, b in self.rows(scope)]
        raw = sorted(iv for iv in raw if iv[1] > iv[0])
        out: List[Interval] = []
        for a, b in raw:
            if out and a <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], b))
            else:
                out.append((a, b))
        return out

    def gaps(self, scope: str, lo: int, hi: int) -> List[Interval]:
        """Uncovered (free) intervals inside [lo, hi)."""
        out, cur = [], lo
        for a, b in self.intervals(scope, lo, hi):
            if a > cur:
                out.append((cur, a))
            cur = max(cur, b)
        if cur < hi:
            out.append((cur, hi))
        return out

    def covered_len(self, scope: str, lo: int, hi: int) -> int:
        return sum(b - a for a, b in self.intervals(scope, lo, hi))

    def free_len(self, scope: str, lo: int, hi: int) -> int:
        return max(0, (hi - lo) - self.covered_len(scope, lo, hi))

    def stats(self, scope: str, lo: int, hi: int) -> dict:
        span = max(0, hi - lo)
        cov = self.covered_len(scope, lo, hi)
        gaps = self.gaps(scope, lo, hi)
        return {"span": span, "covered": cov, "free": span - cov,
                "free_blocks": len(gaps),
                "largest_free": max((b - a for a, b in gaps), default=0),
                "pct": (cov * 100.0 / span) if span else 0.0,
                "rounds": len(self.rows(scope))}

    # -- window sampling ----------------------------------------------------
    def pick(self, scope: str, lo: int, hi: int, width: int,
             rng: Optional[random.Random] = None) -> Optional[Tuple[int, int, bool]]:
        """Pick a random contiguous window of `width` keys that is entirely free.

        Returns (win_lo, win_hi, exact) or None when nothing is free any more.
        `exact` is False when the free space left is smaller than `width`
        (the largest remaining block is returned instead).
        """
        return pick_in_blocks(self.gaps(scope, lo, hi), width, rng)


def pick_in_blocks(blocks: Sequence[Interval], width: int,
                   rng: Optional[random.Random] = None) -> Optional[Tuple[int, int, bool]]:
    """Weighted random window over an in-memory list of free blocks."""
    rng = rng or random.SystemRandom()
    width = max(1, int(width))
    blocks = [b for b in blocks if b[1] > b[0]]
    if not blocks:
        return None
    eligible = [g for g in blocks if g[1] - g[0] >= width]
    if eligible:
        # uniform over every possible start position of a wide-enough block
        weights = [g[1] - g[0] - width + 1 for g in eligible]
        r = rng.randrange(sum(weights))
        for g, w in zip(eligible, weights):
            if r < w:
                s = g[0] + rng.randrange(w)
                return s, s + width, True
            r -= w
    best = max(blocks, key=lambda g: g[1] - g[0])
    return best[0], best[1], False


def bit_buckets(blocks: Sequence[Interval]) -> dict:
    """把空闲块按 2 的幂切成位段：{bit: [(lo, hi), ...]}，bit 表示 [2^bit, 2^(bit+1))。"""
    out: dict = {}
    for a, b in blocks:
        if b <= a:
            continue
        x = a
        while x < b:
            bit = x.bit_length() - 1
            top = min(b, 1 << (bit + 1))
            out.setdefault(bit, []).append((x, top))
            x = top
    return out


def pick_bit_stratified(blocks: Sequence[Interval], width: int,
                        rng: Optional[random.Random] = None) -> Optional[Tuple[int, int, bool]]:
    """按「比特位段」等权抽样，而不是按数值长度加权。

    为什么需要它：均匀随机取起点时，落点与区间跨度成正比。跨度一旦超过已扫量
    若干个数量级（例如 [2^66, n) 有 190 个比特），低端就永远抽不到 —— 实测
    2000 次抽样 100% 落在最高 16 位内。按位段分层后，每个仍放得下窗口的
    位段被选中的概率相同，低位段扫净后自动退出，高位段轮流被抽到。

    返回 (win_lo, win_hi, exact)；没有任何位段放得下窗口时退回「最大块」策略。
    """
    rng = rng or random.SystemRandom()
    width = max(1, int(width))
    blocks = [b for b in blocks if b[1] > b[0]]
    if not blocks:
        return None

    buckets = bit_buckets(blocks)

    avail = {}
    for bit, segs in buckets.items():
        n = 0
        for a, b in segs:
            if b - a >= width:
                n += (b - a) - width + 1
        if n > 0:
            avail[bit] = n

    if not avail:
        best = max(blocks, key=lambda g: g[1] - g[0])
        return best[0], best[1], False

    bits = sorted(avail)
    bit = bits[rng.randrange(len(bits))]
    segs = [(a, b) for a, b in buckets[bit] if b - a >= width]
    weights = [(b - a) - width + 1 for a, b in segs]
    k = rng.randrange(sum(weights))
    for (a, b), w in zip(segs, weights):
        if k < w:
            s = a + rng.randrange(w)
            return s, s + width, True
        k -= w
    a = segs[-1][0]
    return a, a + width, True


def subtract(blocks: Sequence[Interval], lo: int, hi: int) -> List[Interval]:
    """Remove [lo, hi) from a free-block list (used while planning ahead)."""
    out: List[Interval] = []
    for a, b in blocks:
        if b <= lo or a >= hi:
            out.append((a, b))
            continue
        if a < lo:
            out.append((a, lo))
        if b > hi:
            out.append((hi, b))
    return out


# ----------------------------------------------------------------------------
# helpers shared by CLI / GUI / API
# ----------------------------------------------------------------------------
DEFAULT_STORE = ".keyforge_windows/coverage.sqlite3"
WINDOW_20T = 20 * 10 ** 12

_UNITS = [("万亿", 10 ** 12), ("千亿", 10 ** 11), ("百亿", 10 ** 10), ("十亿", 10 ** 9),
          ("千万", 10 ** 7), ("百万", 10 ** 6), ("亿", 10 ** 8), ("万", 10 ** 4),
          ("千", 10 ** 3), ("t", 10 ** 12), ("b", 10 ** 9), ("m", 10 ** 6), ("k", 10 ** 3)]


def parse_count(text: str) -> int:
    """'20万亿' / '2e13' / '20000000000000' / '20 T' -> int."""
    t = (text or "").strip().lower().replace("_", "").replace(",", "").replace(" ", "")
    if not t:
        raise ValueError("窗口大小不能为空")
    mult, body = 1, t
    for suf, m in _UNITS:
        if t.endswith(suf):
            cand = t[: -len(suf)]
            try:
                float(cand)
            except ValueError:
                continue
            mult, body = m, cand
            break
    try:
        val = float(body)
    except ValueError:
        raise ValueError(f"无法解析「{text}」：可用 20万亿 / 2e13 / 20000000000000") from None
    if val <= 0:
        raise ValueError("窗口大小必须大于 0")
    return int(val * mult)


def human_count(n: float) -> str:
    n = float(n)
    for unit, v in (("万亿", 1e12), ("亿", 1e8), ("万", 1e4)):
        if n >= v:
            return f"{n / v:.4g}{unit}"
    return f"{n:.0f}"


def open_store(root: str) -> Coverage:
    return Coverage(os.path.join(root, DEFAULT_STORE))
