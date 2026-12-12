"""keyforge 进程内 API 层：任务管理 / 目标解析 / 地址派生 / 难度估算。

keyforge_gui.py（PySide6 桌面客户端）与 keyforge_web.py（可选 HTTP 外壳）
共用这一层，保证两条入口的行为完全一致。
"""

from __future__ import annotations

import math
import os
import sys
import threading
import time
import traceback
import uuid
from typing import Dict, List, Optional

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from keyforge import coins, engines, generators  # noqa: E402
from keyforge import coverage as covlib  # noqa: E402
from keyforge import randscan  # noqa: E402
from keyforge.curve import N, compress, make_backend, parse_scalar  # noqa: E402
from keyforge.hashes import _KECCAK_IMPL, _RIPEMD_IMPL  # noqa: E402
from keyforge.keys import wif_decode, wif_encode  # noqa: E402
from keyforge.matcher import Matcher, describe_targets  # noqa: E402

ROOT = _ROOT
MAX_LOG = 500


# ----------------------------------------------------------------------------
# Job manager
# ----------------------------------------------------------------------------
class Job:
    def __init__(self, mode: str, label: str):
        self.id = uuid.uuid4().hex[:12]
        self.mode = mode
        self.label = label
        self.status = "running"          # running | done | cancelled | error
        self.phase = "starting"
        self.done = 0
        self.total = 0
        self.found = 0
        self.t0 = time.time()
        self.elapsed = 0.0
        self.results: List[dict] = []
        self.log: List[str] = []
        self.error = ""
        self.cancel = threading.Event()

    def say(self, msg: str) -> None:
        with LOCK:
            self.log.append(msg)
            del self.log[:-MAX_LOG]

    def progress(self, done: int, total: int, elapsed: float, found: int) -> None:
        with LOCK:
            self.done, self.total, self.found = done, total, found

    def on_found(self, k: int, label: str, hits) -> None:
        rows = [{"target": o, "chain": c, "variant": v} for o, c, v in hits]
        with LOCK:
            self.results.append({
                "private_key": f"{k:064x}",
                "decimal": str(k),
                "wif_compressed": wif_encode(k, True, "BTC"),
                "wif_uncompressed": wif_encode(k, False, "BTC"),
                "source": label or "",
                "matches": rows,
            })

    def snapshot(self) -> dict:
        with LOCK:
            elapsed = self.elapsed if self.status != "running" else time.time() - self.t0
            rate = self.done / elapsed if elapsed > 0 else 0.0
            eta = (self.total - self.done) / rate if rate > 0 and self.total else None
            return {
                "id": self.id, "mode": self.mode, "label": self.label, "status": self.status,
                "phase": self.phase, "done": self.done, "total": self.total,
                "found": self.found, "elapsed": elapsed, "rate": rate, "eta": eta,
                "results": list(self.results), "log": self.log[-MAX_LOG:], "error": self.error,
            }


LOCK = threading.RLock()
JOBS: Dict[str, Job] = {}
CURRENT: Optional[Job] = None


def _set_phase(job: Job, phase: str, total: int = 0) -> None:
    with LOCK:
        job.phase = phase
        job.done = 0
        if total:
            job.total = total


def _check_cancel(job: Job) -> bool:
    return job.cancel.is_set()


def _scan_in_batches(job: Job, matcher: Matcher, cands, total: int, p: dict) -> int:
    """Candidate-stream scan with accumulated progress (one pool per batch)."""
    found_total, done = 0, 0
    batch = 1 << 20
    workers, backend = int(p.get("workers") or os.cpu_count() or 1), (p.get("backend") or "auto")
    out = p.get("out") or None

    def run(chunk: List) -> None:
        nonlocal found_total, done

        def prog(d: int, _t: int, _e: float, f: int) -> None:
            job.progress(done + d, total, time.time() - job.t0, found_total + f)

        found_total += engines.scan_candidates(matcher, chunk, workers, backend, out, 4096,
                                               prog, job.on_found, job.cancel)[0]
        done += len(chunk)
        job.progress(done, total, time.time() - job.t0, found_total)

    chunk: List = []
    for cand in cands:
        if _check_cancel(job):
            break
        chunk.append(cand)
        if len(chunk) >= batch:
            run(chunk)
            chunk = []
    if chunk and not _check_cancel(job):
        run(chunk)
    return found_total


# ----------------------------------------------------------------------------
# Target parsing (same rules as coins.load_targets, but from a text box)
# ----------------------------------------------------------------------------
def parse_targets_text(text: str) -> dict:
    targets, problems, skipped = [], [], []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            t = coins.classify_address(line)
        except ValueError as exc:
            problems.append(f"line {lineno}: {line[:40]} - {exc}")
            continue
        if t is None:
            skipped.append(f"line {lineno}: {line[:40]} - unrecognised")
            continue
        targets.append(t)
    return {
        "targets": [{"original": t.original, "chain": t.chain, "kind": t.kind} for t in targets],
        "problems": problems,
        "skipped": skipped,
        "summary": describe_targets(targets) if targets else "",
    }


MAX_KEY = N - 1          # the largest key that actually exists
MAX_END = N              # exclusive upper bound == "after the last key"


def _resolve_range(start: Optional[str], end: Optional[str], puzzle: Optional[int]):
    """Return (start, end, note). `end` is exclusive and never exceeds n.

    `2**256`, `max` and `n` all mean "past the last key", which is a natural way
    to say "scan to the end of the 256-bit space": they are clamped to n, and
    the returned note is written to the job log so the user sees the clamp.
    """
    if puzzle:
        if not 1 <= int(puzzle) <= 255:
            raise ValueError("puzzle 编号需在 1..255")
        return 1 << (int(puzzle) - 1), 1 << int(puzzle), ""
    if not start or not end:
        raise ValueError("需要填写起止范围或谜题编号")
    s, e = parse_scalar(start), parse_scalar(end)
    note = ""
    if e > MAX_END:
        if s >= MAX_END:
            raise ValueError(
                f"起始值已超过 secp256k1 群阶 n = {MAX_END:#x}，该区间内没有任何私钥")
        note = (f"结束值 {end} 超出曲线群阶 n，已自动夹到 n = {MAX_END:#x}；"
                f"实际最后一把私钥是 n-1 = {MAX_KEY:#x}")
        e = MAX_END
    if not 0 < s < e:
        raise ValueError(
            f"需要 0 < 起始 < 结束 ≤ n，其中 n = {MAX_END:#x}（最大私钥 n-1 = {MAX_KEY:#x}）")
    return s, e, note


def resolve_range(start, end, puzzle=None):
    """Public wrapper: validate/normalise a range before a job is started."""
    return _resolve_range(start, end, puzzle)


def _parse_key(text: str) -> int:
    t = text.strip()
    if len(t) in (51, 52) and t[0] in "5KL":
        return wif_decode(t)[0]
    k = parse_scalar(t)
    if not 0 < k < N:
        raise ValueError("私钥超出范围")
    return k


# ----------------------------------------------------------------------------
# Job bodies
# ----------------------------------------------------------------------------
def _run_scan(job: Job, p: dict) -> None:
    targets = parse_targets_text(p["targets"])["targets"]
    start, end, note = _resolve_range(p.get("start"), p.get("end"), p.get("puzzle"))
    if note:
        job.say(note)
    matcher = Matcher([coins.classify_address(t["original"]) for t in targets],
                      allow_uncompressed=not p.get("compressed_only"))
    if not matcher.n_hash_targets:
        raise ValueError("目标全是裸公钥：请改用「公钥 BSGS」模式（√N 复杂度）")
    if matcher.need_pk and matcher.n_pk_targets:
        job.say("提示：裸公钥目标不参与线性扫描，已忽略")
    span = end - start
    job.say(f"区间扫描 [{start:#x}, {end:#x}) = {span:,} 把钥匙 = 2^{math.log2(span):.1f}")
    _set_phase(job, "scan", span)
    found, elapsed = engines.scan_range(
        matcher, start, end, int(p.get("workers") or os.cpu_count() or 1), (p.get("backend") or "auto"), p.get("out") or None,
        int(p.get("chunk_bits") or 16), job.progress, job.on_found, job.cancel)
    with LOCK:
        job.found = found
        job.elapsed = elapsed
        if job.cancel.is_set():
            job.status = "cancelled"


def _run_bsgs(job: Job, p: dict) -> None:
    targets = [coins.classify_address(t["original"]) for t in parse_targets_text(p["targets"])["targets"]]
    pk = [t for t in targets if t.kind == "pk"]
    if not pk:
        raise ValueError("BSGS 需要至少一个 33/65 字节裸公钥目标；地址是单向哈希，请用「区间扫描」")
    start, end, note = _resolve_range(p.get("start"), p.get("end"), p.get("puzzle"))
    if note:
        job.say(note)
    span = end - start
    m_bits = int(p["m_bits"]) if p.get("m_bits") else max(8, min(24, math.ceil(math.log2(math.sqrt(span / 2)))))
    m = 1 << m_bits
    n_giant = (span + 2 * m - 1) // (2 * m)
    job.say(f"BSGS [{start:#x}, {end:#x}) = 2^{math.log2(span):.1f} 钥匙；"
            f"baby 表 2^{m_bits}，每个目标约 {n_giant:,} 个 giant step（线性需 {span:,}）")
    cache = os.path.join(ROOT, ".keyforge_cache")
    cache_path = os.path.join(cache, f"baby_{m}.pkl")
    if not os.path.exists(cache_path):
        _set_phase(job, "baby", m)
        engines.build_baby_table(m, make_backend((p.get("backend") or "auto")), cache_path, job.progress)
        if _check_cancel(job):
            with LOCK:
                job.status = "cancelled"
            return
    _set_phase(job, "giant", n_giant * len(pk))
    found, elapsed = engines.bsgs(
        pk, start, end, m, int(p.get("workers") or os.cpu_count() or 1), (p.get("backend") or "auto"), p.get("out") or None, cache,
        job.progress, job.on_found, job.cancel)
    with LOCK:
        job.found = found
        job.elapsed = elapsed
        if job.cancel.is_set():
            job.status = "cancelled"


def _run_brain(job: Job, p: dict) -> None:
    targets = [coins.classify_address(t["original"]) for t in parse_targets_text(p["targets"])["targets"]]
    matcher = Matcher(targets, allow_uncompressed=not p.get("compressed_only"))
    rule = p.get("rule") or "sha256"
    if rule not in generators.RULES:
        raise ValueError("未知哈希规则")
    if p.get("phrases", "").strip():
        phrases = [ln.split("#", 1)[0].rstrip() for ln in p["phrases"].splitlines()]
        phrases = [x for x in phrases if x.strip()]
        desc = f"{len(phrases):,} 条口令"
        total = len(phrases)
    elif p.get("words", "").strip():
        words = [w.strip() for w in p["words"].splitlines() if w.strip() and not w.startswith("#")]
        lo, hi = int(p.get("min_words") or 1), int(p.get("max_words") or 3)
        if not 1 <= lo <= hi <= 12 or not words:
            raise ValueError("词数范围需满足 1 <= min <= max <= 12，且词表非空")
        total = generators.wordlist_count(words, lo, hi)
        if total > (1 << 34):
            raise ValueError(f"候选短语 {total:,} 条过多，请缩小词表或词数范围")
        phrases = generators.phrases_from_wordlist(words, lo, hi, p.get("sep") or " ")
        desc = f"{len(words)} 词 x {lo}..{hi} 词 = {total:,} 条短语"
    else:
        raise ValueError("请粘贴口令列表或词表")
    job.say(f"脑钱包 rule={rule}：{desc}")
    _set_phase(job, "brain", total)
    found_total = _scan_in_batches(job, matcher, generators.brain_candidates(phrases, rule), total, p)
    with LOCK:
        job.found = found_total
        job.elapsed = time.time() - job.t0
        if job.cancel.is_set():
            job.status = "cancelled"


def _run_template(job: Job, p: dict) -> None:
    targets = [coins.classify_address(t["original"]) for t in parse_targets_text(p["targets"])["targets"]]
    matcher = Matcher(targets, allow_uncompressed=not p.get("compressed_only"))
    pattern = (p.get("pattern") or "").strip()
    total = generators.template_count(pattern)
    if total == 0 or "?" not in pattern:
        raise ValueError("模板需包含至少一个 ? 通配符")
    if total > (1 << 34):
        raise ValueError(f"候选数 {total:,} 过多（最多 20 个 ?）")
    job.say(f"模板 {pattern}：{total:,} 个候选")
    _set_phase(job, "template", total)
    found_total = _scan_in_batches(job, matcher, generators.template_candidates(pattern), total, p)
    with LOCK:
        job.found = found_total
        job.elapsed = time.time() - job.t0
        if job.cancel.is_set():
            job.status = "cancelled"


RUNNERS: Dict[str, object] = {}
LABELS = {"scan": "区间扫描", "bsgs": "公钥 BSGS", "brain": "脑钱包",
          "template": "模板", "randscan": "随机窗口扫描"}


_COV = None


def _cov():
    global _COV
    if _COV is None:
        _COV = covlib.open_store(ROOT)
    return _COV


def _pk_targets(text: str):
    targets = [coins.classify_address(t["original"]) for t in parse_targets_text(text)["targets"]]
    return targets, [t for t in targets if t.kind == "pk"]


def _run_randscan(job: Job, p: dict) -> None:
    _all, pk = _pk_targets(p["targets"])
    if not pk:
        raise ValueError("随机窗口扫描需要至少一个 33/65 字节裸公钥；地址是单向哈希，请用「区间扫描」")
    start, end, note = _resolve_range(p.get("start"), p.get("end"), p.get("puzzle"))
    if note:
        job.say(note)
    try:
        width = covlib.parse_count(p.get("window") or "20万亿")
    except ValueError as exc:
        raise ValueError(str(exc)) from None
    rounds = max(0, int(p.get("rounds") or 0))
    workers = int(p.get("workers") or os.cpu_count() or 1)
    scope = covlib.scope_of(t.original for t in pk)
    scanner = randscan.RandomScanner(
        _cov(), scope, pk, start, end, width=width, rounds=rounds,
        log_mode=bool(p.get("log_mode")),
        m_bits=int(p.get("m_bits") or 0), workers=workers,
        backend=(p.get("backend") or "auto"),
        cache_dir=os.path.join(ROOT, ".keyforge_cache"),
        seed=int(p["seed"]) if p.get("seed") not in (None, "") else None,
        on_log=job.say, on_phase=lambda ph: _set_phase(job, ph),
        on_progress=job.progress, on_found=job.on_found, cancel=job.cancel)
    res = scanner.run()
    with LOCK:
        job.found = res["found"]
        job.elapsed = res["elapsed"]
        if job.cancel.is_set() or res["stopped"]:
            job.status = "cancelled"


RUNNERS.update({"scan": _run_scan, "bsgs": _run_bsgs, "brain": _run_brain,
                "template": _run_template, "randscan": _run_randscan})


def _log_exception(job: "Job", tb: str) -> None:
    """Persist a full traceback: no console under pythonw, and the GUI only shows one line."""
    try:
        with open(os.path.join(ROOT, "keyforge_errors.log"), "a", encoding="utf-8") as fh:
            fh.write(f"--- {time.strftime('%Y-%m-%d %H:%M:%S')}  job={job.id} mode={job.mode}\n{tb}\n")
    except OSError:
        pass
    try:
        sys.stderr.write(tb)
    except Exception:  # noqa: BLE001
        pass


def start_job(p: dict) -> dict:
    global CURRENT
    mode = p.get("mode")
    if mode not in RUNNERS:
        raise ValueError("未知模式")
    with LOCK:
        if CURRENT is not None and CURRENT.status == "running":
            raise RuntimeError("已有任务在运行，请先停止")
        job = Job(mode, LABELS[mode])
        JOBS[job.id] = job
        CURRENT = job

    def runner():
        try:
            RUNNERS[mode](job, p)
            with LOCK:
                if job.status == "running":
                    job.status = "done"
                    if not job.elapsed:
                        job.elapsed = time.time() - job.t0
        except Exception as exc:  # noqa: BLE001
            tb = traceback.format_exc()
            _log_exception(job, tb)
            with LOCK:
                job.status = "error"
                job.error = str(exc) if isinstance(exc, (ValueError, RuntimeError)) else f"{type(exc).__name__}: {exc}"
                job.log.append(f"出错：{job.error}")
                del job.log[:-MAX_LOG]
        finally:
            with LOCK:
                if job.status == "running":
                    job.status = "done"
                job.elapsed = time.time() - job.t0

    threading.Thread(target=runner, name=f"job-{job.id}", daemon=True).start()
    return {"id": job.id}


def stop_job() -> dict:
    with LOCK:
        job = CURRENT
    if job is None or job.status != "running":
        return {"ok": False, "message": "没有正在运行的任务"}
    job.cancel.set()
    job.say("正在停止…")
    return {"ok": True}


def results_text(results: List[dict]) -> str:
    """Plain-text dump of found keys, used by both the GUI and /api/job/found."""
    text = ""
    for r in results:
        text += "=" * 72 + "\n"
        text += f"PRIVATE KEY : {r['private_key']}\nDECIMAL     : {r['decimal']}\n"
        text += f"WIF (comp.) : {r['wif_compressed']}\nWIF (uncomp): {r['wif_uncompressed']}\n"
        if r["source"]:
            text += f"SOURCE      : {r['source']}\n"
        for m in r["matches"]:
            text += f"MATCH       : {m['target']}   [{m['chain']}] via {m['variant']}\n"
        text += "=" * 72 + "\n\n"
    return text


# ----------------------------------------------------------------------------
# Misc APIs
# ----------------------------------------------------------------------------
def parse_window(text: str) -> int:
    """'20万亿' / '2e13' / '20000000000000' -> int (shared by GUI and CLI)."""
    return covlib.parse_count(text)


def coverage_info(targets_text: str, start=None, end=None, window="20万亿") -> dict:
    """Ledger snapshot for the random-window mode (shown before a run starts)."""
    _all, pk = _pk_targets(targets_text)
    if not pk:
        return {"ok": False, "message": "需要一个裸公钥目标"}
    try:
        w = covlib.parse_count(window)
    except ValueError as exc:
        return {"ok": False, "message": str(exc)}
    scope = covlib.scope_of(t.original for t in pk)
    out = {"ok": True, "scope": scope, "window": w, "rounds": 0, "covered": 0,
           "free": 0, "pct": 0.0, "free_blocks": 0, "largest_free": 0, "span": 0}
    if start and end:
        lo, hi, _note = _resolve_range(start, end, None)
        st = _cov().stats(scope, lo, hi)
        out.update(st, ok=True, window=w)
        out["windows_left"] = st["free"] // w
    out["store"] = os.path.join(ROOT, covlib.DEFAULT_STORE)
    return out


def clear_coverage(targets_text: str) -> dict:
    _all, pk = _pk_targets(targets_text)
    if not pk:
        raise ValueError("需要一个裸公钥目标")
    scope = covlib.scope_of(t.original for t in pk)
    n = _cov().clear(scope)
    return {"cleared": n, "scope": scope}


def derive(key_text: str) -> dict:
    k = _parse_key(key_text)
    backend = make_backend()
    table = coins.derive_addresses(k, backend)
    pub = backend.pubkey(k)
    return {
        "private_key": f"{k:064x}", "decimal": str(k),
        "wif_compressed": wif_encode(k), "wif_uncompressed": wif_encode(k, False),
        "pubkey_uncompressed": pub.hex(), "pubkey_compressed": compress(pub).hex(),
        "addresses": {name: [list(r) for r in rows] for name, rows in table.items()},
    }


def demo() -> dict:
    """Target set + range for a planted key (0x1234abcd), so the UI can be tried end-to-end."""
    d = derive("0x1234abcd")
    picks = []
    for chain_name in ("BTC", "EVM", "TRON", "LTC", "DOGE", "DASH", "BCH"):
        rows = d["addresses"].get(chain_name)
        if rows:
            picks.append(f"{rows[0][1]}   # {chain_name} {rows[0][0]}")
    picks.append(coins.p2tr_address(bytes.fromhex(d["pubkey_uncompressed"]), coins.chain("BTC")))
    pub = bytes.fromhex(d["pubkey_compressed"])
    return {
        "targets": "\n".join(picks), "pubkey": pub.hex(),
        "start": "0x12340000", "end": "0x12400000",
        "bsgs_start": "0x12300000", "bsgs_end": "0x12400000",
        "window_demo_start": "0x12340000",
        "window_demo_end": "0x1261c6c0",      # 3,000,000 keys: 3 rounds of 1e6 covers it exactly
        "window_demo_size": "1000000",
        "brain_targets": "1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T",
        "brain_phrases": "correct horse battery staple\nhello world\npassword\n",
        "template": "000000000000000000000000000000000000000000000000000000001234ab??",
    }


def human_time(seconds: float) -> str:
    if seconds < 1e-9:
        return "瞬时"
    units = [(1e-9, "ns"), (1e-6, "µs"), (1e-3, "ms"), (1, "秒"), (60, "分钟"), (3600, "小时"),
             (86400, "天"), (86400 * 365.25, "年"), (86400 * 365.25 * 1e6, "百万年"),
             (86400 * 365.25 * 1e9, "亿年")]
    for unit, label in units:
        if seconds < unit * 1000:
            return f"{seconds / unit:.3g} {label}"
    return f"{seconds / (86400 * 365.25 * 13.8e9):.3g} x 宇宙年龄"


def estimate(bits: int) -> dict:
    if not 1 <= bits <= 256:
        raise ValueError("bits 需在 1..256")
    keys = 2 ** bits
    rows = []
    for name, rate in [("Python 单核 (本工具)", 5e4), ("Python 8 进程 (本工具)", 5e5),
                       ("C/GPU 单卡", 1e10), ("GPU 集群", 1e12), ("全球算力级", 1e18)]:
        rows.append({"name": name, "linear": human_time(keys / rate),
                     "bsgs": human_time(2 * math.sqrt(keys) / rate)})
    return {"bits": bits, "keys": f"{keys:.3e}", "rows": rows}


def info() -> dict:
    b = make_backend()
    return {"backend": b.name, "ripemd160": _RIPEMD_IMPL, "keccak256": _KECCAK_IMPL,
            "cpus": os.cpu_count() or 1, "chains": [c.name for c in coins.CHAINS],
            "rules": sorted(generators.RULES), "version": "keyforge 1.0 + gui"}
