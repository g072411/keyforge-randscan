"""Built-in test vectors: run with `python kf.py selftest` (or `python -m pytest tests`)."""

from __future__ import annotations

import os
import sys
import tempfile
from typing import List

from . import coins, engines, generators
from .coins import b58check_decode, b58check_encode, cashaddr_encode, evm_checksum, segwit_addr_encode
from .curve import N, GX, GY, compress, make_backend, point_add
from .hashes import _rmd160_pure, _keccak256_pure, hash160, keccak256, ripemd160
from .matcher import Matcher


def run(quiet: bool = False) -> int:
    log = (lambda *a: None) if quiet else print
    failures: List[str] = []

    def check(name: str, got, want) -> None:
        ok = got == want
        log(f"  [{'ok' if ok else 'FAIL'}] {name}" + ("" if ok else f"\n        got  {got}\n        want {want}"))
        if not ok:
            failures.append(name)

    backends = [make_backend("pure")]
    try:
        backends.append(make_backend("coincurve"))
    except Exception:
        pass

    log("== hash primitives ==")
    check("ripemd160('')", ripemd160(b"").hex(), "9c1185a5c5e9fc54612808977ee8f548b2258d31")
    check("ripemd160('abc')", ripemd160(b"abc").hex(), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
    check("ripemd160('message digest')", ripemd160(b"message digest").hex(),
          "5d0689ef49d2fae572b881b123a85ffa21595f36")
    check("pure ripemd160('abc')", _rmd160_pure(b"abc").hex(), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
    check("keccak256('')", keccak256(b"").hex(),
          "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    check("keccak256('abc')", keccak256(b"abc").hex(),
          "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
    check("pure keccak256('testing')", _keccak256_pure(b"testing").hex(),
          keccak256(b"testing").hex())
    check("pure keccak256(200 bytes)", _keccak256_pure(b"x" * 200).hex(), keccak256(b"x" * 200).hex())
    check("pure ripemd160(1000 bytes)", _rmd160_pure(b"y" * 1000).hex(), ripemd160(b"y" * 1000).hex())

    log("== encoders ==")
    check("base58check(0x00||751e..)", b58check_encode(bytes.fromhex("00751e76e8199196d454941c45d1b3a323f1433bd6")),
          "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")
    check("p2wpkh(G)", segwit_addr_encode("bc", 0, bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")),
          "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    prog = bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    p2tr_vec = segwit_addr_encode("bc", 1, prog)
    check("bech32m P2TR length 62 / decodes back", (len(p2tr_vec), coins.segwit_addr_decode(p2tr_vec)),
          (62, ("bc", 1, prog)))
    check("EIP-55 vector", evm_checksum(bytes.fromhex("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")),
          "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")

    for backend in backends:
        tag = backend.name
        log(f"== curve backend: {tag} ==")
        g = backend.pubkey(1)
        check(f"[{tag}] 1*G", g.hex(), "04" + f"{GX:064x}" + f"{GY:064x}")
        check(f"[{tag}] pubkey(3) == G+G+G", backend.pubkey(3), _pub(g, g, g))
        check(f"[{tag}] pubkey(n-1).x == G.x", backend.pubkey(N - 1)[1:33], g[1:33])
        seq = [p for _, p in backend.iter_range(7, 12)]
        check(f"[{tag}] iter_range(7..11)", seq, [backend.pubkey(k) for k in range(7, 12)])
        # drift test over a longer span, with garbage collection in between (dangling-pointer guard)
        import gc
        drift = []
        for k, p in backend.iter_range(1000, 4000):
            gc.collect()
            if k % 97 == 0 and p != backend.pubkey(k):
                drift.append(k)
        check(f"[{tag}] iter_range(1000..3999) no drift", drift, [])
        step = backend.adder(backend.pubkey(100), 5)
        check(f"[{tag}] adder", [step() for _ in range(3)], [backend.pubkey(k) for k in (100, 105, 110)])
        check(f"[{tag}] add_scalar", backend.add_scalar(backend.pubkey(100), 7), backend.pubkey(107))

        log(f"== known addresses for k=1 ({tag}) ==")
        d = coins.derive_addresses(1, backend)
        rows = {k: v for k, v in d["BTC"]}
        check(f"[{tag}] BTC P2PKH(k=1)", rows["P2PKH compressed"], "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")
        check(f"[{tag}] BTC P2WPKH(k=1)", rows["P2WPKH bech32"], "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        check(f"[{tag}] BTC P2SH-P2WPKH(k=1) payload", coins.classify_address(rows["P2SH-P2WPKH"]).payload.hex(),
              hash160(b"\x00\x14" + hash160(compress(g))).hex())
        check(f"[{tag}] ETH(k=1)", dict(d["EVM"])["EVM EIP-55"], "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf")
        check(f"[{tag}] TRON(k=1) == 0x41||ETH(k=1)", b58check_decode(d["TRON"][0][1]),
              b"\x41" + bytes.fromhex("7e5f4552091a69125d5dfcb7b8c2659029395bdf"))

        log(f"== classification round-trip ({tag}) ==")
        pub1337 = backend.pubkey(1337)
        for ch in coins.CHAINS:
            if ch.family == "btc-like":
                addr = coins.p2pkh_address(compress(pub1337), ch)
                t = coins.classify_address(addr)
                check(f"[{tag}] {ch.name} P2PKH -> h160", (t.kind, t.payload.hex()) if t else None,
                      ("h160", hash160(compress(pub1337)).hex()))
        addr = coins.p2sh_p2wpkh_address(compress(pub1337), coins.CHAINS[0])
        check(f"[{tag}] P2SH-P2WPKH -> p2sh", coins.classify_address(addr).kind, "p2sh")
        ca = cashaddr_encode("bitcoincash", 0, hash160(compress(pub1337)))
        check(f"[{tag}] cashaddr -> h160", coins.classify_address(ca).payload.hex(),
              hash160(compress(pub1337)).hex())
        p2tr = coins.p2tr_address(pub1337, coins.CHAINS[0], backend)
        check(f"[{tag}] p2tr -> tap", coins.classify_address(p2tr).kind, "tap")
        eth = evm_checksum(coins.evm_address(pub1337))
        check(f"[{tag}] eth -> k20", coins.classify_address(eth).kind, "k20")
        check(f"[{tag}] compressed pubkey -> pk", coins.classify_address(compress(pub1337).hex()).kind, "pk")
        try:
            coins.classify_address("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMX")
            bad = "accepted"
        except ValueError as exc:
            bad = str(exc)
        check(f"[{tag}] bad checksum rejected", bad, "base58 checksum mismatch")

        log(f"== matcher ({tag}) ==")
        targets = [
            coins.classify_address(coins.p2pkh_address(compress(pub1337), coins.CHAINS[0])),
            coins.classify_address(coins.p2pkh_address(backend.pubkey(2000), coins.CHAINS[0])),   # uncompressed
            coins.classify_address(coins.p2wpkh_address(compress(backend.pubkey(3000)), coins.CHAINS[0])),
            coins.classify_address(coins.p2sh_p2wpkh_address(compress(backend.pubkey(4000)), coins.CHAINS[0])),
            coins.classify_address(coins.p2tr_address(backend.pubkey(5000), coins.CHAINS[0], backend)),
            coins.classify_address(evm_checksum(coins.evm_address(backend.pubkey(6000)))),
            coins.classify_address(coins.p2pkh_address(compress(backend.pubkey(7000)), coins.chain("DOGE"))),
            coins.classify_address(coins.p2pkh_address(compress(backend.pubkey(8000)), coins.chain("LTC"))),
            coins.classify_address(coins.tron_address(backend.pubkey(9000))),
        ]
        matcher = Matcher(targets, backend)
        hits = {}
        for k, p in backend.iter_range(1, 10001):
            h = matcher.check(k, p)
            if h:
                hits[k] = h
        check(f"[{tag}] range 1..10000 hits exactly the planted keys",
              sorted(hits), [1337, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 9000])

    backend = backends[-1]
    log("== brainwallet ==")
    k = next(generators.brain_candidates(["correct horse battery staple"]))[0]
    check("brainwallet vector (uncompressed P2PKH)",
          coins.p2pkh_address(backend.pubkey(k), coins.CHAINS[0]),
          "1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T")

    log("== template ==")
    secret = 0xdeadbeefcafe
    pat = f"{secret:016x}"[:5] + "?" * 6 + f"{secret:016x}"[11:]
    found = [k for k, _ in generators.template_candidates(pat)
             if k == secret]
    check("template finds key", found, [secret])
    check("template count", generators.template_count(pat), 16 ** 6)

    log("== engines (multiprocessing) ==")
    with tempfile.TemporaryDirectory() as td:
        secret2 = 0x123456789ABCDEF
        addr = coins.p2pkh_address(compress(backend.pubkey(secret2)), coins.CHAINS[0])
        with open(os.path.join(td, "t.txt"), "w") as fh:
            fh.write(addr + "\n")
        targets, problems, _ = coins.load_targets(os.path.join(td, "t.txt"))
        out = os.path.join(td, "found.txt")
        found, _ = engines.scan_range(Matcher(targets), 0x123456789ABCDE0, 0x123456789ABDF00, 2,
                                      backend.name, out, chunk_bits=4)
        check("scan_range multiprocessing", found, 1)
        check("found.txt written", "PRIVATE KEY : 0000000000000000000000000000000000000000000000000123456789abcdef" in open(out).read(),
              True)

        log("== bsgs (multiprocessing) ==")
        pub = backend.pubkey(0x1234567)
        with open(os.path.join(td, "pk.txt"), "w") as fh:
            fh.write(compress(pub).hex() + "\n")
        pk_targets, _, _ = coins.load_targets(os.path.join(td, "pk.txt"))
        found, _ = engines.bsgs(pk_targets, 0x1000000, 0x2000000, 1 << 10, 2, backend.name,
                                os.path.join(td, "f2.txt"), cache_dir=os.path.join(td, "cache"))
        check("bsgs finds key in [2^24, 2^25)", found, 1)
        with open(os.path.join(td, "f2.txt")) as fh:
            check("bsgs key value", "PRIVATE KEY : 0000000000000000000000000000000000000000000000000000000001234567" in fh.read(), True)

    log("")
    if failures:
        log(f"FAILED: {len(failures)} check(s): {failures}")
        return 1
    log("ALL TESTS PASSED")
    return 0


def _pub(*pubs: bytes) -> bytes:
    pt = None
    for p in pubs:
        x = int.from_bytes(p[1:33], "big")
        y = int.from_bytes(p[33:65], "big")
        pt = point_add(pt, (x, y))
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


if __name__ == "__main__":
    sys.exit(run())
