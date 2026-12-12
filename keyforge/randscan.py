"""随机窗口扫描：在区间内反复随机取一段连续密钥做 BSGS，扫过的段永久排除。

语义
----
- 窗口大小 W 默认 20 万亿（2e13）把钥匙，可自行设置。
- 每轮从「尚未排除」的空隙里按长度加权随机取一个起点，取 [s, s+W)，
  因此窗口之间绝不重叠，也不会碰已排除的密钥。
- 每轮扫完立刻写入账本（SQLite），程序重启后照旧生效。
- 剩余空隙不足一个窗口时，本轮扫掉最大的那块空隙，直到没有空隙为止。
- 中途「停止」：未扫完的那一轮不记账（宁可贵一点重复，也不漏）。

性能
----
一轮 20 万亿的 giant step 只要几秒，如果每轮都重建进程池 + 让 8 个进程各自
反序列化 166MB 的 baby 表，开销会和计算量同量级。所以这里「预排 + 成段执行」：
先按账本状态把接下来 SESSION_MAX 轮窗口一次性排好（规划阶段就在内存里扣掉，
保证互不重叠），再交给 engines.bsgs_windows() 用同一个进程池连续跑完。
"""

from __future__ import annotations

import math
import random
import time
from typing import Callable, List, Optional, Sequence, Tuple

from . import engines
from .coverage import Coverage, WINDOW_20T, pick_bit_stratified, pick_in_blocks, subtract

SESSION_MAX = 64          # windows planned per worker-pool session


def auto_m_bits(span: int, cap: int = 24) -> int:
    if span <= 8:
        return 2
    return max(6, min(cap, math.ceil(math.log2(math.sqrt(span / 2)))))


class RandomScanner:
    def __init__(self, coverage: Coverage, scope: str, targets: Sequence, start: int, end: int,
                 width: int = WINDOW_20T, rounds: int = 0, m_bits: int = 0,
                 workers: int = 1, backend: str = "auto", cache_dir: str = ".keyforge_cache",
                 seed: Optional[int] = None, log_mode: bool = False,
                 on_log: Optional[Callable[[str], None]] = None,
                 on_phase: Optional[Callable[[str], None]] = None,
                 on_progress: Optional[Callable] = None,
                 on_found: Optional[Callable] = None,
                 cancel=None):
        self.cov = coverage
        self.scope = scope
        self.targets = list(targets)
        self.start, self.end = int(start), int(end)
        self.width = max(1, int(width))
        self.rounds = max(0, int(rounds or 0))
        self.m_bits = int(m_bits or 0)
        self.workers = max(1, int(workers or 1))
        self.backend = backend or "auto"
        self.cache_dir = cache_dir
        self.seed = seed
        self.rng = random.Random(seed) if seed is not None else random.SystemRandom()
        self.log_mode = bool(log_mode)
        self.on_log = on_log or (lambda s: None)
        self.on_phase = on_phase or (lambda s: None)
        self.on_progress = on_progress or (lambda *a: None)
        self.on_found = on_found or (lambda *a: None)
        self.cancel = cancel

    # -- helpers ------------------------------------------------------------
    def _stopped(self) -> bool:
        return self.cancel is not None and self.cancel.is_set()

    def _log(self, msg: str) -> None:
        self.on_log(msg)

    def plan(self, want: int) -> List[Tuple[int, int, bool]]:
        """Plan up to `want` disjoint windows from the current ledger state."""
        blocks = self.cov.gaps(self.scope, self.start, self.end)
        picker = pick_bit_stratified if self.log_mode else pick_in_blocks
        out: List[Tuple[int, int, bool]] = []
        for _ in range(max(0, want)):
            win = picker(blocks, self.width, self.rng)
            if win is None:
                break
            out.append(win)
            blocks = subtract(blocks, win[0], win[1])
        return out

    # -- main loop ----------------------------------------------------------
    def run(self) -> dict:
        t0 = time.time()
        planned_total = self.cov.free_len(self.scope, self.start, self.end)
        if self.rounds:
            planned_total = min(planned_total, self.rounds * self.width)
        if planned_total <= 0:
            self._log("该区间内的密钥已全部被排除，没有可扫描的剩余空间")
            return {"rounds": 0, "found": 0, "elapsed": 0.0, "covered": 0,
                    "exhausted": True, "stopped": False,
                    "stats": self.cov.stats(self.scope, self.start, self.end)}

        self._log(f"随机窗口扫描：区间 [{self.start:#x}, {self.end:#x})，窗口 {self.width:,} 把钥匙，"
                  + (f"{self.rounds} 轮" if self.rounds else "轮数不限（扫到没得扫为止）")
                  + ("，按位分层抽样" if self.log_mode else ""))
        self._log(f"启动时剩余未排除 {planned_total:,} 把钥匙"
                  f"（约 {planned_total / self.width:.1f} 个窗口的量）")

        rounds_done = 0
        found_base = 0
        covered_total = 0
        base = 0
        exhausted = False

        while True:
            if self._stopped():
                self._log("已停止")
                break
            want = SESSION_MAX if not self.rounds else min(SESSION_MAX, self.rounds - rounds_done)
            if want <= 0:
                break
            win_list = self.plan(want)
            if not win_list:
                self._log("区间内已没有未排除的密钥，结束")
                exhausted = True
                break

            spans = [hi - lo for lo, hi, _ in win_list]
            sess_span = sum(spans)
            m = 1 << (self.m_bits or auto_m_bits(max(spans)))
            self._log(f"本段安排 {len(win_list)} 轮，共 {sess_span:,} 把钥匙"
                      f"（第 {rounds_done + 1} … {rounds_done + len(win_list)} 轮）")
            self.on_phase("window")

            first = rounds_done + 1
            sess_base = base
            sess_found0 = found_base

            def on_done(wid: int, _wins=win_list, _first=first) -> None:
                nonlocal rounds_done, covered_total, base
                lo, hi, exact = _wins[wid]
                self.cov.add(self.scope, lo, hi)          # durable immediately
                rounds_done += 1
                covered_total += hi - lo
                base += hi - lo
                self._log(f"第 {_first + wid} 轮完成：[{lo:#x}, {hi:#x}) = {hi - lo:,} 把钥匙"
                          + ("" if exact else "（剩余不足一个窗口，扫掉剩余全部）"))
                self.on_progress(base, planned_total, time.time() - t0,
                                 found_base)

            def on_prog(d: int, t: int, _e: float, f: int) -> None:
                frac = (d / t) if t else 0.0
                now = max(base, min(sess_base + int(sess_span * frac), planned_total))
                self.on_progress(now, planned_total, time.time() - t0, sess_found0 + f)

            windows = [(lo, hi) for lo, hi, _ in win_list]
            found, _elapsed, finished = engines.bsgs_windows(
                self.targets, windows, m, self.workers, self.backend,
                self.cache_dir, None, on_prog, self.on_found, on_done, self.cancel)
            found_base += found

            if self._stopped():
                self._log(f"已停止：本段完成 {len(finished)}/{len(win_list)} 轮（已完成的轮次已记账）")
                break
            if len(finished) < len(win_list):
                self._log("有窗口未完成，结束本段")
                break

        elapsed = time.time() - t0
        st = self.cov.stats(self.scope, self.start, self.end)
        self._log(f"本次共 {rounds_done} 轮 / {covered_total:,} 把钥匙，命中 {found_base} 个，"
                  f"用时 {_human(elapsed)}；该区间累计已排除 {st['covered']:,}（{st['pct']:.2f}%）")
        return {"rounds": rounds_done, "found": found_base, "elapsed": elapsed,
                "covered": covered_total, "exhausted": exhausted,
                "stopped": self._stopped(), "stats": st}


def _human(seconds: float) -> str:
    if seconds < 90:
        return f"{seconds:.0f} 秒"
    if seconds < 5400:
        return f"{seconds / 60:.1f} 分钟"
    if seconds < 172800:
        return f"{seconds / 3600:.1f} 小时"
    return f"{seconds / 86400:.1f} 天"
