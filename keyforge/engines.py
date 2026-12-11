"""Search engines.

  * scan_range      - linear enumeration of [start, end) against hash targets
                      (addresses). One EC point addition per key.
  * scan_candidates - arbitrary candidate scalar stream (brainwallet, template).
  * bsgs            - baby-step / giant-step against *public key* targets,
                      O(sqrt(range)) instead of O(range). The only target type
                      that admits a sub-linear attack: the discrete log is
                      exposed directly, with no one-way hash in between.
"""

from __future__ import annotations

import multiprocessing as mp
import os
import pickle
import sys
import threading
import time
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .curve import N, make_backend
from .matcher import Matcher

_BACKEND = None
_MATCHER = None
_BABY: Optional[Dict[int, int]] = None


def _eprint(msg: str) -> None:
    stream = sys.stderr
    if stream is None:          # pythonw / frozen GUI: no console to write to
        return
    try:
        stream.write(msg)
        stream.flush()
    except Exception:           # never let progress output kill a search
        pass


def _fmt_rate(rate: float) -> str:
    if rate >= 1e9:
        return f"{rate / 1e9:.2f} Gkey/s"
    if rate >= 1e6:
        return f"{rate / 1e6:.2f} Mkey/s"
    if rate >= 1e3:
        return f"{rate / 1e3:.1f} kkey/s"
    return f"{rate:.1f} key/s"


def _fmt_eta(seconds: float) -> str:
    if seconds != seconds or seconds in (float("inf"),):
        return "n/a"
    seconds = int(seconds)
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d:
        return f"{d}d {h:02d}h {m:02d}m"
    if h:
        return f"{h}h {m:02d}m {s:02d}s"
    return f"{m:02d}m {s:02d}s"


def _progress(done: int, total: int, t0: float, found: int) -> None:
    elapsed = time.time() - t0
    rate = done / elapsed if elapsed > 0 else 0.0
    eta = (total - done) / rate if rate > 0 else float("inf")
    pct = 100.0 * done / total if total else 100.0
    _eprint(f"\r[*] {done:,}/{total:,} ({pct:6.2f}%)  {_fmt_rate(rate)}  "
            f"elapsed {int(elapsed // 60)}m{int(elapsed % 60):02d}s  ETA {_fmt_eta(eta)}  found {found}   ")


# ----------------------------------------------------------------------------
# Worker setup
# ----------------------------------------------------------------------------
def _init_scan(matcher: Matcher, backend_name: str) -> None:
    global _BACKEND, _MATCHER
    _BACKEND = make_backend(backend_name)
    matcher.backend = _BACKEND
    _MATCHER = matcher


def _scan_chunk(bounds: Tuple[int, int]):
    start, end = bounds
    found = []
    check = _MATCHER.check
    for k, pub in _BACKEND.iter_range(start, end):
        hits = check(k, pub)
        if hits:
            found.append((k, "", pub.hex(),
                          [(t.original, t.chain, v) for t, v in hits]))
    return end - start, found


def _cand_chunk(cands: List[Tuple[int, str]]):
    found = []
    check = _MATCHER.check
    pubkey = _BACKEND.pubkey
    for k, label in cands:
        pub = pubkey(k)
        hits = check(k, pub)
        if hits:
            found.append((k, label, pub.hex(),
                          [(t.original, t.chain, v) for t, v in hits]))
    return len(cands), found


def _report(found_list, out_path: Optional[str], on_found=None) -> int:
    from .keys import format_found
    n = 0
    for k, label, pub_hex, hits in found_list:
        text = format_found(k, hits)
        if label:
            text = f"SOURCE      : {label}\n" + text
        _eprint("\n\n" + text + "\n\n")
        if out_path:
            with open(out_path, "a", encoding="utf-8") as fh:
                fh.write(text + "\n\n")
        if on_found:
            on_found(k, label, hits)
        n += 1
    return n


def _run_pool(init, initargs, worker, jobs: Iterable, total: int, out_path: Optional[str],
              workers: int, on_progress=None, on_found=None,
              cancel: Optional[threading.Event] = None) -> Tuple[int, float]:
    t0 = time.time()
    done = 0
    found_total = 0
    ctx = mp.get_context()
    with ctx.Pool(processes=workers, initializer=init, initargs=initargs) as pool:
        last = 0.0

        def tick(force: bool = False) -> None:
            nonlocal last
            now = time.time()
            if force or now - last >= 1.0:
                _progress(done, total, t0, found_total)
                if on_progress:
                    on_progress(done, total, now - t0, found_total)
                last = now

        it = pool.imap_unordered(worker, jobs, chunksize=1)
        while True:
            if cancel is not None and cancel.is_set():
                pool.terminate()
                tick(True)
                _eprint("\n[*] cancelled\n")
                return found_total, time.time() - t0
            try:
                n, found = it.next(timeout=0.25)
            except StopIteration:
                break
            except mp.TimeoutError:
                tick()
                continue
            done += n
            if found:
                found_total += _report(found, out_path, on_found)
            tick()
    tick(True)
    _eprint("\n")
    elapsed = time.time() - t0
    return found_total, elapsed


# ----------------------------------------------------------------------------
# Linear range scan
# ----------------------------------------------------------------------------
def scan_range(matcher: Matcher, start: int, end: int, workers: int,
               backend_name: str = "auto", out_path: Optional[str] = None,
               chunk_bits: int = 18, on_progress=None, on_found=None,
               cancel: Optional[threading.Event] = None) -> Tuple[int, float]:
    if not (0 < start < end <= N):
        raise ValueError("need 0 < start < end <= n")
    if matcher.need_pk and matcher.n_hash_targets == 0:
        raise ValueError("only public-key targets loaded: use the 'bsgs' command (sqrt-time)")
    span = end - start
    # adaptive chunking: enough chunks to keep every worker busy (>= 16 per
    # worker), but never more pickling overhead than ~1/1000 of the work.
    target = max(4096, span // (workers * 16))
    chunk = 1 << max(4, min(chunk_bits, (target - 1).bit_length()))
    jobs = [(s, min(s + chunk, end)) for s in range(start, end, chunk)]
    matcher.backend = None  # rebuilt inside each worker
    return _run_pool(_init_scan, (matcher, backend_name), _scan_chunk, jobs,
                     end - start, out_path, workers, on_progress, on_found, cancel)


# ----------------------------------------------------------------------------
# Candidate stream scan (brainwallet / template)
# ----------------------------------------------------------------------------
def scan_candidates(matcher: Matcher, candidates: Sequence[Tuple[int, str]], workers: int,
                    backend_name: str = "auto", out_path: Optional[str] = None,
                    chunk_size: int = 4096, on_progress=None, on_found=None,
                    cancel: Optional[threading.Event] = None) -> Tuple[int, float]:
    if not candidates:
        return 0, 0.0
    jobs = [candidates[i:i + chunk_size] for i in range(0, len(candidates), chunk_size)]
    matcher.backend = None
    return _run_pool(_init_scan, (matcher, backend_name), _cand_chunk, jobs,
                     len(candidates), out_path, workers, on_progress, on_found, cancel)


# ----------------------------------------------------------------------------
# Baby-step giant-step (public key targets)
# ----------------------------------------------------------------------------
def build_baby_table(m: int, backend, cache_path: Optional[str] = None,
                     on_progress=None) -> Dict[int, int]:
    if cache_path and os.path.exists(cache_path):
        with open(cache_path, "rb") as fh:
            cached = pickle.load(fh)
        if cached.get("m") == m:
            return cached["table"]
    table: Dict[int, int] = {}
    t0 = time.time()
    for j, (_, pub) in enumerate(backend.iter_range(1, m + 1), start=1):
        # x -> (j << 1) | parity ;  +/- j*G share the same x, sign from y parity
        table[int.from_bytes(pub[1:33], "big")] = (j << 1) | (pub[64] & 1)
        if j % (1 << 20) == 0:
            _eprint(f"\r[*] baby table {j:,}/{m:,}  ({time.time() - t0:.0f}s)")
            if on_progress:
                on_progress(j, m, time.time() - t0, 0)
    _eprint(f"\r[*] baby table built: {m:,} points in {time.time() - t0:.1f}s          \n")
    if cache_path:
        os.makedirs(os.path.dirname(cache_path) or ".", exist_ok=True)
        tmp = cache_path + ".tmp"
        with open(tmp, "wb") as fh:
            pickle.dump({"m": m, "table": table}, fh, protocol=pickle.HIGHEST_PROTOCOL)
        os.replace(tmp, cache_path)
    return table


def _init_bsgs(table_path: str, backend_name: str) -> None:
    global _BABY, _BACKEND
    with open(table_path, "rb") as fh:
        _BABY = pickle.load(fh)["table"]
    _BACKEND = make_backend(backend_name)


def _bsgs_loop(start, m2, baby, backend, i0, i1, targets):
    """Shared giant-step loop for one (range, baby table, chunk) triple."""
    step = (-m2) % N
    found = []
    for original, q65, qp65 in targets:
        r = backend.add_scalar(qp65, (i0 * step) % N)
        adder = backend.adder(r, step)
        get = baby.get
        i = i0
        while i < i1:
            try:
                r = adder()
            except Exception:
                # crossed the point at infinity: candidate k' = i*m2 exactly
                kp = i * m2
                if backend.pubkey((start + kp) % N) == q65:
                    found.append(((start + kp) % N, "", q65.hex(),
                                  [(original, "secp256k1", "public key")]))
                adder = backend.adder(backend.pubkey(step), step)
                i += 1
                continue
            v = get(int.from_bytes(r[1:33], "big"))
            if v is not None:
                j, par = v >> 1, v & 1
                kp = m2 * i + j if (r[64] & 1) == par else m2 * i - j
                k = (start + kp) % N
                if k and backend.pubkey(k) == q65:
                    found.append((k, "", q65.hex(), [(original, "secp256k1", "public key")]))
            i += 1
    return (i1 - i0) * len(targets), found


def _bsgs_chunk(args):
    start, m2, i0, i1, targets = args
    return _bsgs_loop(start, m2, _BABY, _BACKEND, i0, i1, targets)


# -- multi-window session (one pool, one table load per worker) --------------
_BABIES: Dict[int, Dict[int, int]] = {}


def _init_bsgs_multi(initargs):
    cache_dir, backend_name, sizes = initargs
    global _BACKEND, _BABIES
    _BACKEND = make_backend(backend_name)
    _BABIES = {}
    for mm in sizes:
        with open(os.path.join(cache_dir, f"baby_{mm}.pkl"), "rb") as fh:
            _BABIES[mm] = pickle.load(fh)["table"]


def _bsgs_win_chunk(args):
    wid, start, m, m2, i0, i1, targets = args
    n, found = _bsgs_loop(start, m2, _BABIES[m], _BACKEND, i0, i1, targets)
    return wid, n, found


def bsgs_windows(pk_targets, windows, m: int, workers: int, backend_name: str = "auto",
                 cache_dir: str = ".keyforge_cache", out_path: Optional[str] = None,
                 on_progress=None, on_found=None, on_window_done=None,
                 cancel: Optional[threading.Event] = None) -> Tuple[int, float, List[int]]:
    """BSGS over several disjoint windows with ONE worker pool.

    Avoids paying pool startup + baby-table unpickling once per window, which
    dominates when a window is only a few seconds of work (random-window scan).
    `on_window_done(wid)` fires exactly once per fully scanned window.
    """
    from .curve import decompress

    if cancel is not None and cancel.is_set():
        return 0, 0.0, []
    backend = make_backend(backend_name)
    pubs = []
    for t in pk_targets:
        pub = decompress(t.payload) if len(t.payload) == 33 else t.payload
        pubs.append((t.original, pub))

    plan, sizes, total = [], set(), 0
    for wid, (lo, hi) in enumerate(windows):
        span = hi - lo
        if span <= 0:
            continue
        mw = max(2, min(m, span))
        m2w = 2 * mw
        n_giant = (span + m2w - 1) // m2w
        targets = [(orig, pub, backend.add_scalar(pub, (-lo) % N)) for orig, pub in pubs]
        plan.append((wid, lo, mw, m2w, n_giant, targets))
        sizes.add(mw)
        total += n_giant * len(pubs)

    for mm in sorted(sizes):
        cache_path = os.path.join(cache_dir, f"baby_{mm}.pkl")
        if not os.path.exists(cache_path):
            build_baby_table(mm, backend, cache_path, None)

    jobs, counts = [], []
    for (wid, lo, mw, m2w, n_giant, targets) in plan:
        per = max(1, (n_giant + workers * 8 - 1) // (workers * 8))
        c = 0
        for i0 in range(0, n_giant, per):
            jobs.append((wid, lo, mw, m2w, i0, min(i0 + per, n_giant), targets))
            c += 1
        counts.append(c)

    t0 = time.time()
    done, found_total = 0, 0
    remaining = {wid: c for (wid, *_), c in zip(plan, counts)}
    finished: List[int] = []
    last = 0.0

    def tick(force: bool = False) -> None:
        nonlocal last
        now = time.time()
        if force or now - last >= 1.0:
            _progress(done, total, t0, found_total)
            if on_progress:
                on_progress(done, total, now - t0, found_total)
            last = now

    ctx = mp.get_context()
    with ctx.Pool(processes=workers, initializer=_init_bsgs_multi,
                  initargs=((cache_dir, backend_name, sorted(sizes)),)) as pool:
        it = pool.imap_unordered(_bsgs_win_chunk, jobs, chunksize=1)
        while True:
            if cancel is not None and cancel.is_set():
                pool.terminate()
                tick(True)
                _eprint("\n[*] cancelled\n")
                return found_total, time.time() - t0, finished
            try:
                wid, n, found = it.next(timeout=0.25)
            except StopIteration:
                break
            except mp.TimeoutError:
                tick()
                continue
            done += n
            if found:
                found_total += _report(found, out_path, on_found)
            remaining[wid] -= 1
            if remaining[wid] <= 0:
                finished.append(wid)
                if on_window_done:
                    on_window_done(wid)
            tick()
    tick(True)
    _eprint("\n")
    return found_total, time.time() - t0, finished


def bsgs(pk_targets, start: int, end: int, m: int, workers: int,
         backend_name: str = "auto", out_path: Optional[str] = None,
         cache_dir: str = ".keyforge_cache", on_progress=None, on_found=None,
         cancel: Optional[threading.Event] = None) -> Tuple[int, float]:
    if cancel is not None and cancel.is_set():
        return 0, 0.0
    backend = make_backend(backend_name)
    span = end - start
    if span <= 0:
        raise ValueError("empty range")
    # normalise all targets to 65-byte pubkeys
    from .curve import decompress
    targets = []
    for t in pk_targets:
        pub = decompress(t.payload) if len(t.payload) == 33 else t.payload
        # Q' = Q - start*G  so that we solve k' in [0, span) with Q' = k'*G
        if pub == backend.pubkey(start % N):
            return _finish_single(start, t, backend, out_path, on_found)
        qp = backend.add_scalar(pub, (-start) % N)
        targets.append((t.original, pub, qp))
    m = max(2, min(m, span))
    m2 = 2 * m
    n_giant = (span + m2 - 1) // m2
    cache_path = os.path.join(cache_dir, f"baby_{m}.pkl")
    if not os.path.exists(cache_path):
        build_baby_table(m, backend, cache_path, on_progress)
    _eprint(f"[*] BSGS: range {span:,} keys, m = {m:,} baby steps, "
            f"{n_giant:,} giant steps x {len(targets)} target(s), {workers} workers\n")
    per = max(1, (n_giant + workers * 8 - 1) // (workers * 8))
    jobs = [(start, m2, i0, min(i0 + per, n_giant), targets)
            for i0 in range(0, n_giant, per)]
    return _run_pool(_init_bsgs, (cache_path, backend_name), _bsgs_chunk, jobs,
                     n_giant * len(targets), out_path, workers, on_progress, on_found, cancel)


def _finish_single(k: int, t, backend, out_path, on_found=None) -> Tuple[int, float]:
    found = [(k, "", backend.pubkey(k).hex(), [(t.original, "secp256k1", "public key")])]
    return _report(found, out_path, on_found), 0.0
