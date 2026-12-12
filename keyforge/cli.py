"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from typing import List, Optional

from . import coins, engines, generators
from .curve import N, compress, make_backend, parse_scalar
from .hashes import _KECCAK_IMPL, _RIPEMD_IMPL
from .keys import wif_decode, wif_encode
from .matcher import Matcher, describe_targets


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("-t", "--targets", required=True, help="file with addresses / pubkeys, one per line")
    p.add_argument("-o", "--out", default="found.txt", help="append matches here (default found.txt)")
    p.add_argument("-w", "--workers", type=int, default=os.cpu_count() or 1)
    p.add_argument("-b", "--backend", choices=["auto", "coincurve", "pure"], default="auto")
    p.add_argument("--chunk-bits", type=int, default=18, help="scan chunk size = 2^n keys (default 18)")
    p.add_argument("--compressed-only", action="store_true",
                   help="skip uncompressed-key hash160 lookups (~1.5x faster; fine for post-2017 targets)")


def _matcher(targets, a) -> Matcher:
    return Matcher(targets, allow_uncompressed=not getattr(a, "compressed_only", False))


def _add_range(p: argparse.ArgumentParser, start_required: bool = True) -> None:
    p.add_argument("--start", help="range start (hex 0x.. / decimal / wif:...)", required=start_required)
    p.add_argument("--end", help="range end, exclusive", required=start_required)
    p.add_argument("--bits", type=int, help="shortcut: puzzle range [2^(bits-1), 2^bits)")
    p.add_argument("--puzzle", type=int, help="same as --bits (Bitcoin puzzle #N)")


def _resolve_range(a) -> tuple:
    if getattr(a, "bits", None) or getattr(a, "puzzle", None):
        bits = a.bits or a.puzzle
        if not 1 <= bits <= 255:
            raise SystemExit("--bits must be in 1..255")
        return 1 << (bits - 1), 1 << bits
    if not a.start or not a.end:
        raise SystemExit("--start/--end or --bits/--puzzle required")
    s, e = parse_scalar(a.start), parse_scalar(a.end)
    if e > N:
        print(f"[!] end {a.end} is past the curve order; clamped to n = {N:#x} "
              f"(last key = n-1 = {N - 1:#x})", file=sys.stderr)
        e = N
    if not 0 < s < e:
        raise SystemExit(f"need 0 < start < end <= n ({N:#x}); last key = {N - 1:#x}")
    return s, e


def _load(path: str):
    targets, problems, skipped = coins.load_targets(path)
    for line in problems:
        print("[!] " + line, file=sys.stderr)
    for line in skipped:
        print("[-] " + line, file=sys.stderr)
    if not targets:
        raise SystemExit("no usable targets")
    print(f"[*] loaded {len(targets)} target(s): {describe_targets(targets)}", file=sys.stderr)
    return targets


def _summary(found: int, elapsed: float, done: int) -> None:
    rate = done / elapsed if elapsed else 0
    print(f"[*] done: {done:,} keys in {elapsed:.1f}s ({engines._fmt_rate(rate)}), {found} match(es)",
          file=sys.stderr)


# ----------------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------------
def cmd_scan(a) -> int:
    start, end = _resolve_range(a)
    if not 0 < start < end <= N:
        raise SystemExit("need 0 < start < end <= n")
    targets = _load(a.targets)
    matcher = _matcher(targets, a)
    if matcher.n_pk_targets and not matcher.n_hash_targets:
        raise SystemExit("targets are bare public keys: use `bsgs` (sqrt-time) instead of `scan`")
    span = end - start
    print(f"[*] scan [{start:#x}, {end:#x}) = {span:,} keys = 2^{math.log2(span):.1f}", file=sys.stderr)
    found, elapsed = engines.scan_range(matcher, start, end, a.workers, a.backend, a.out, a.chunk_bits)
    _summary(found, elapsed, span)
    return 0 if found else 1


def cmd_bsgs(a) -> int:
    start, end = _resolve_range(a)
    if not 0 < start < end <= N:
        raise SystemExit("need 0 < start < end <= n")
    targets = _load(a.targets)
    pk = [t for t in targets if t.kind == "pk"]
    others = len(targets) - len(pk)
    if not pk:
        raise SystemExit("bsgs needs at least one raw public key target (33/65-byte hex). "
                         "Addresses are one-way hashes -> use `scan`.")
    if others:
        print(f"[!] {others} address target(s) ignored by bsgs (hash targets cannot use BSGS)", file=sys.stderr)
    span = end - start
    if a.m_bits is None:
        m_bits = max(8, min(24, math.ceil(math.log2(math.sqrt(span / 2)))))
    else:
        m_bits = a.m_bits
    m = 1 << m_bits
    n_giant = (span + 2 * m - 1) // (2 * m)
    print(f"[*] bsgs [{start:#x}, {end:#x}) = 2^{math.log2(span):.1f} keys; "
          f"m=2^{m_bits} baby steps, ~{n_giant:,} giant steps per target "
          f"(vs {span:,} for linear)", file=sys.stderr)
    found, elapsed = engines.bsgs(pk, start, end, m, a.workers, a.backend, a.out, a.cache_dir)
    _summary(found, elapsed, n_giant * len(pk))
    return 0 if found else 1


def cmd_brain(a) -> int:
    targets = _load(a.targets)
    matcher = _matcher(targets, a)
    if a.phrases:
        phrases = list(generators.phrases_from_file(a.phrases))
        desc = f"{len(phrases):,} passphrases from {a.phrases}"
    elif a.words:
        words = generators.read_lines(a.words)
        count = generators.wordlist_count(words, a.min_words, a.max_words)
        if count > a.max_candidates:
            raise SystemExit(f"{count:,} candidate phrases exceeds --max-candidates ({a.max_candidates:,}); "
                             "narrow the wordlist or word counts")
        phrases = generators.phrases_from_wordlist(words, a.min_words, a.max_words, a.sep)
        desc = f"{len(words)} words x {a.min_words}..{a.max_words} words = {count:,} phrases"
    else:
        raise SystemExit("need --phrases FILE or --words FILE")
    print(f"[*] brainwallet rule={a.rule}: {desc}", file=sys.stderr)
    t0 = time.time()
    found_total = 0
    done = 0
    batch = 1 << 22
    chunk: list = []
    for cand in generators.brain_candidates(phrases, a.rule):
        chunk.append(cand)
        if len(chunk) >= batch:
            f, el = engines.scan_candidates(matcher, chunk, a.workers, a.backend, a.out)
            found_total += f
            done += len(chunk)
            chunk = []
    if chunk:
        f, el = engines.scan_candidates(matcher, chunk, a.workers, a.backend, a.out)
        found_total += f
        done += len(chunk)
    _summary(found_total, time.time() - t0, done)
    return 0 if found_total else 1


def cmd_template(a) -> int:
    targets = _load(a.targets)
    matcher = _matcher(targets, a)
    count = generators.template_count(a.pattern)
    print(f"[*] template {a.pattern}: {count:,} candidates", file=sys.stderr)
    t0 = time.time()
    found_total = 0
    chunk: list = []
    for cand in generators.template_candidates(a.pattern):
        chunk.append(cand)
        if len(chunk) >= (1 << 22):
            f, _ = engines.scan_candidates(matcher, chunk, a.workers, a.backend, a.out)
            found_total += f
            chunk = []
    if chunk:
        f, _ = engines.scan_candidates(matcher, chunk, a.workers, a.backend, a.out)
        found_total += f
    _summary(found_total, time.time() - t0, count)
    return 0 if found_total else 1


def cmd_randscan(a) -> int:
    from . import coverage as covlib
    from .randscan import RandomScanner

    start, end = _resolve_range(a)
    if not 0 < start < end <= N:
        raise SystemExit("need 0 < start < end <= n")
    targets = _load(a.targets)
    pk = [t for t in targets if t.kind == "pk"]
    if not pk:
        raise SystemExit("randscan needs at least one raw public key target (33/65-byte hex); "
                         "addresses are one-way hashes -> use `scan`")
    try:
        width = covlib.parse_count(a.window)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    store = covlib.Coverage(a.store)
    scope = covlib.scope_of(t.original for t in pk)
    if a.reset:
        n = store.clear(scope)
        print(f"[*] cleared {n} covered range(s) for scope {scope}", file=sys.stderr)
    st = store.stats(scope, start, end)
    print(f"[*] ledger {a.store}  scope={scope}  covered={st['covered']:,} "
          f"({st['pct']:.2f}%)  free={st['free']:,}  rounds_done={st['rounds']}", file=sys.stderr)
    if a.dry_run:
        picker = (covlib.pick_bit_stratified if getattr(a, 'log_mode', False)
                  else covlib.pick_in_blocks)
        win = picker(store.gaps(scope, start, end), width, __import__("random").SystemRandom())
        print(f"[*] next window would be {win}"
              + ("  [bit-stratified]" if getattr(a, 'log_mode', False) else ""),
              file=sys.stderr)
        return 0
    def _dump_found(k: int, label, hits) -> None:
        """命中立刻落盘：云端批次结束后 actions 才能把文件当 artifact 收走。"""
        from .keys import format_found
        text = format_found(k, hits)
        if label:
            text = f"SOURCE      : {label}\n" + text
        with open(a.out, "a", encoding="utf-8") as fh:
            fh.write(text + "\n\n")
            fh.flush()

    sc = RandomScanner(store, scope, pk, start, end, width=width, rounds=a.rounds,
                       log_mode=getattr(a, 'log_mode', False),
                       m_bits=a.m_bits or 0, workers=a.workers, backend=a.backend,
                       cache_dir=a.cache_dir, seed=a.seed,
                       on_log=lambda s: print("[*] " + s, file=sys.stderr, flush=True),
                       on_phase=lambda ph: None,
                       on_progress=lambda d, t, e, f: None,
                       on_found=_dump_found, cancel=None)
    res = sc.run()
    print(f"[*] done: {res['rounds']} round(s), {res['covered']:,} keys in "
          f"{res['elapsed']:.1f}s, {res['found']} match(es)", file=sys.stderr)
    return 0 if res["found"] else 1


def cmd_derive(a) -> int:
    if a.random:
        k = generators.random_key()
    elif a.wif:
        k, comp, ch = wif_decode(a.wif)
    else:
        k = parse_scalar(a.key)
    if not 0 < k < N:
        raise SystemExit("key out of range")
    backend = make_backend(a.backend)
    table = coins.derive_addresses(k, backend)
    pub = backend.pubkey(k)
    pubc = compress(pub)
    if a.json:
        print(json.dumps({"private_key": f"{k:064x}", "wif_compressed": wif_encode(k),
                          "wif_uncompressed": wif_encode(k, False),
                          "public_key_uncompressed": pub.hex(),
                          "public_key_compressed": pubc.hex(),
                          "addresses": table}, indent=2))
        return 0
    print(f"private key : {k:064x}")
    print(f"WIF (comp.) : {wif_encode(k)}")
    print(f"WIF (uncomp): {wif_encode(k, False)}")
    print(f"pubkey (u)  : {pub.hex()}")
    print(f"pubkey (c)  : {pubc.hex()}")
    for chain_name, rows in table.items():
        print(f"\n[{chain_name}]")
        for kind, addr in rows:
            print(f"  {kind:20s} {addr}")
    return 0


def cmd_check(a) -> int:
    k = parse_scalar(a.key)
    targets = coins.load_targets(a.targets)[0]
    matcher = _matcher(targets, a)
    backend = make_backend(a.backend)
    matcher.backend = backend
    hits = matcher.check(k, backend.pubkey(k))
    if not hits:
        print("no match")
        return 1
    from .keys import format_found
    print(format_found(k, [(t.original, t.chain, v) for t, v in hits]))
    return 0


def cmd_estimate(a) -> int:
    bits = a.bits
    keys = 2 ** bits
    print(f"keyspace 2^{bits} = {keys:.3e} keys\n")
    print(f"{'throughput':>14} | {'linear scan (address target)':>30} | {'BSGS (public key target)':>28}")
    print("-" * 82)
    for name, rate in [("100 Mkey/s CPU", 1e8), ("10 Gkey/s 1 GPU", 1e10),
                       ("1 Tkey/s GPU rig", 1e12), ("1 Pkey/s farm", 1e15), ("1 Zkey/s", 1e21)]:
        lin = keys / rate
        bsgs = 2 * math.sqrt(keys) / rate
        print(f"{name:>14} | {_human_time(lin):>30} | {_human_time(bsgs):>28}")
    print("\nLandauer bound at 300 K for 2^256 keys: ~2^256 * kT ln2 ~= 3e62 J "
          "(sun's output ~3.8e26 W; ~10^28 years of total solar output).")
    return 0


def _human_time(seconds: float) -> str:
    if seconds < 1e-9:
        return "instant"
    units = [(1e-9, "ns"), (1e-6, "us"), (1e-3, "ms"), (1, "s"), (60, "min"), (3600, "h"),
             (86400, "days"), (86400 * 365.25, "years"), (86400 * 365.25 * 1e6, "Myr"),
             (86400 * 365.25 * 1e9, "Gyr")]
    for unit, label in units:
        if seconds < unit * 1000:
            return f"{seconds / unit:.3g} {label}"
    age = seconds / (86400 * 365.25 * 13.8e9)
    return f"{age:.3g} x age of universe"


def cmd_bench(a) -> int:
    backend = make_backend(a.backend)
    print(f"backend={backend.name}  ripemd160={_RIPEMD_IMPL}  keccak256={_KECCAK_IMPL}  "
          f"workers={a.workers}")
    # linear scan speed with a representative target mix
    k_secret = 0x123456789ABCDEF123456789ABCDEF123456789ABCDEF123456789ABCDEF
    pub = backend.pubkey(k_secret)
    sample = [coins.Target("k20", coins.evm_address(pub), "EVM", "x"),
              coins.Target("h160", coins.hash160(coins.compress(pub)), "BTC", "y"),
              coins.Target("p2sh", b"\x00" * 20, "BTC", "z")]
    matcher = Matcher(sample, backend)
    n = 1 << 16
    t0 = time.perf_counter()
    for k, p in backend.iter_range(1, 1 + n):
        matcher.check(k, p)
    dt = time.perf_counter() - t0
    print(f"scan  (h160+p2sh+k20 matchers, 1 core): {n / dt / 1e3:8.1f} kkey/s")
    # BSGS giant-step speed
    m = 1 << 12
    table = engines.build_baby_table(m, backend, None)
    step = (-2 * m) % N
    q = backend.pubkey(123456789)
    adder = backend.adder(q, step)
    get = table.get
    n2 = 1 << 16
    t0 = time.perf_counter()
    for _ in range(n2):
        r = adder()
        get(int.from_bytes(r[1:33], "big"))
    dt = time.perf_counter() - t0
    print(f"bsgs  (giant steps, 1 core)          : {n2 / dt / 1e3:8.1f} kstep/s")
    # baby table build speed
    t0 = time.perf_counter()
    for _ in backend.iter_range(1, 1 + (1 << 14)):
        pass
    dt = time.perf_counter() - t0
    print(f"bsgs  (baby steps, 1 core)           : {(1 << 14) / dt / 1e3:8.1f} kstep/s")
    return 0


def cmd_selftest(a) -> int:
    from .selftest import run
    return run(quiet=a.quiet)


# ----------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="keyforge",
        description="Multi-coin key search / recovery research tool (secp256k1 family). "
                    "Offline only: it never contacts any network.")
    p.add_argument("--version", action="version", version="keyforge 1.0")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="linear range search against addresses (one EC addition per key)")
    _add_common(s)
    _add_range(s, start_required=False)
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("bsgs", help="baby-step giant-step against raw public keys (sqrt time)")
    _add_common(s)
    _add_range(s, start_required=False)
    s.add_argument("--m-bits", type=int, help="baby table size 2^n (default: ~sqrt(range/2), capped 2^24)")
    s.add_argument("--cache-dir", default=".keyforge_cache")
    s.set_defaults(fn=cmd_bsgs)

    s = sub.add_parser("brain", help="brainwallet / passphrase search")
    _add_common(s)
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--phrases", help="file: one passphrase per line")
    g.add_argument("--words", help="file: wordlist; all combinations of --min-words..--max-words")
    s.add_argument("--min-words", type=int, default=1)
    s.add_argument("--max-words", type=int, default=3)
    s.add_argument("--sep", default=" ")
    s.add_argument("--rule", choices=sorted(generators.RULES), default="sha256")
    s.add_argument("--max-candidates", type=int, default=1 << 32)
    s.set_defaults(fn=cmd_brain)

    s = sub.add_parser("template", help="partially known key with '?' wildcards")
    _add_common(s)
    s.add_argument("--pattern", required=True, help='hex key template, e.g. "001122????...eeff" (? = unknown nibble)')
    s.set_defaults(fn=cmd_template)

    s = sub.add_parser("randscan",
                       help="random non-overlapping windows over a range (public keys, BSGS per window)")
    _add_common(s)
    _add_range(s, start_required=False)
    s.add_argument("--window", default="20万亿",
                   help="window size per round (20万亿 / 2e13 / 20000000000000), default 20万亿")
    s.add_argument("--rounds", type=int, default=0, help="how many rounds (0 = until the range is used up)")
    s.add_argument("--m-bits", type=int, help="baby table size 2^n (default: auto per window)")
    s.add_argument("--cache-dir", default=".keyforge_cache")
    s.add_argument("--store", default=".keyforge_windows/coverage.sqlite3",
                   help="ledger of already-checked ranges (survives restarts)")
    s.add_argument("--seed", type=int, help="fixed RNG seed (reproducible window order)")
    s.add_argument("--log-mode", action="store_true",
                   help="stratify windows by bit-length so the whole range gets sampled, "
                        "not just its top bits (use for huge ranges like 2^47..n)")
    s.add_argument("--reset", action="store_true", help="forget the ledger for this target first")
    s.add_argument("--dry-run", action="store_true", help="print the next window and exit")
    s.set_defaults(fn=cmd_randscan)

    s = sub.add_parser("derive", help="show every address for a private key")
    s.add_argument("--key", help="hex / decimal private key")
    s.add_argument("--wif", help="WIF encoded key")
    s.add_argument("--random", action="store_true")
    s.add_argument("--json", action="store_true")
    s.add_argument("-b", "--backend", choices=["auto", "coincurve", "pure"], default="auto")
    s.set_defaults(fn=cmd_derive)

    s = sub.add_parser("check", help="does this key match any target?")
    s.add_argument("--key", required=True)
    s.add_argument("-t", "--targets", required=True)
    s.add_argument("-b", "--backend", choices=["auto", "coincurve", "pure"], default="auto")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("estimate", help="brute-force time table for a keyspace")
    s.add_argument("--bits", type=int, required=True)
    s.set_defaults(fn=cmd_estimate)

    s = sub.add_parser("bench", help="measure single-core throughput")
    s.add_argument("-b", "--backend", choices=["auto", "coincurve", "pure"], default="auto")
    s.add_argument("-w", "--workers", type=int, default=os.cpu_count() or 1)
    s.set_defaults(fn=cmd_bench)

    s = sub.add_parser("selftest", help="run built-in test vectors")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(fn=cmd_selftest)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    a = parser.parse_args(argv)
    return a.fn(a)
