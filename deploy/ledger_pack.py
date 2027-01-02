#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""账本压缩打包：sqlite 账本 ↔ 紧凑二进制（.bin），用于 ledgers 分支存储。

为什么需要
----------
原先把 Coverage 的 sqlite 直接提交进 ledgers 分支。它每行把 lo/hi 存成 78 位
十进制文本，还建了两个重复索引，320k 行就 100 MiB+。GitHub 单文件硬上限
100.00 MB，超了就被 pre-receive hook 拒绝（GH001），于是 2026-12-26 起
shard1/2/3 的账本再也没有进过仓库——每轮都在重扫同一批窗口，进度全丢。
同样内容用紧凑二进制只要 ~9 MiB，比上限低一个数量级。

格式（整段 payload 做 zlib，确定性输出：同一份数据 → 字节完全一致）
--------------------------------------------------------------------
    magic    b"KFLP"
    version  u8 = 1
    zlib(payload)

payload（varint 均为无符号 LEB128）::

    n_scopes                      varint
    n_scopes 次（scope 按字典序）:
        len(scope)                varint
        scope                     utf-8
        n_intervals               varint
        n_intervals 次（按 lo 升序、已合并相邻/重叠）:
            lo - prev_lo          varint   # prev_lo 从 0 起、每个 scope 重置
            hi - lo               varint

用法::
    python deploy/ledger_pack.py pack   coverage-shard0.sqlite3 coverage-shard0.bin
    python deploy/ledger_pack.py unpack coverage-shard0.bin      coverage-shard0.sqlite3
    python deploy/ledger_pack.py info   coverage-shard0.bin
"""

from __future__ import annotations

import os
import sqlite3
import sys
import time
import zlib

MAGIC = b"KFLP"
VERSION = 1

DDL = ("CREATE TABLE IF NOT EXISTS covered ("
       " scope TEXT NOT NULL, lo TEXT NOT NULL, hi TEXT NOT NULL, at REAL NOT NULL)")


# --------------------------------------------------------------------------- varint


def put_varint(out: bytearray, n: int) -> None:
    if n < 0:
        raise ValueError("varint 不能为负")
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return


def get_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 2048:
            raise ValueError("varint 过长，文件损坏")


# --------------------------------------------------------------------------- 编码 / 解码


def _merge(intervals) -> list[tuple[int, int]]:
    iv = sorted((int(a), int(b)) for a, b in intervals if int(b) > int(a))
    out: list[tuple[int, int]] = []
    for a, b in iv:
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def encode(scopes: dict[str, list[tuple[int, int]]]) -> bytes:
    """{scope: [(lo, hi), ...]} -> .bin 字节。"""
    payload = bytearray()
    keys = sorted(scopes)
    put_varint(payload, len(keys))
    for scope in keys:
        sb = scope.encode("utf-8")
        put_varint(payload, len(sb))
        payload += sb
        iv = _merge(scopes[scope])
        put_varint(payload, len(iv))
        prev = 0
        for lo, hi in iv:
            put_varint(payload, lo - prev)
            put_varint(payload, hi - lo)
            prev = lo
    return MAGIC + bytes([VERSION]) + zlib.compress(bytes(payload), 9)


def decode(blob: bytes) -> dict[str, list[tuple[int, int]]]:
    if not blob.startswith(MAGIC):
        raise ValueError("不是 KFLP 账本文件（magic 不匹配）")
    ver = blob[4]
    if ver != VERSION:
        raise ValueError("不支持的账本版本 %d" % ver)
    buf = zlib.decompress(blob[5:])
    pos = 0
    n_scopes, pos = get_varint(buf, pos)
    out: dict[str, list[tuple[int, int]]] = {}
    for _ in range(n_scopes):
        slen, pos = get_varint(buf, pos)
        scope = buf[pos:pos + slen].decode("utf-8")
        pos += slen
        n, pos = get_varint(buf, pos)
        iv: list[tuple[int, int]] = []
        prev = 0
        for _ in range(n):
            d, pos = get_varint(buf, pos)
            w, pos = get_varint(buf, pos)
            lo = prev + d
            iv.append((lo, lo + w))
            prev = lo
        out[scope] = iv
    return out


# --------------------------------------------------------------------------- sqlite 互转


def read_sqlite(path: str) -> dict[str, list[tuple[int, int]]]:
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return {}
    con = sqlite3.connect(path, timeout=30)
    try:
        has = con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='covered'").fetchone()
        if not has:
            return {}
        out: dict[str, list[tuple[int, int]]] = {}
        for scope, lo, hi in con.execute("SELECT scope, lo, hi FROM covered"):
            out.setdefault(str(scope), []).append((int(lo), int(hi)))
        return out
    finally:
        con.close()


def write_sqlite(scopes: dict[str, list[tuple[int, int]]], path: str) -> int:
    d = os.path.dirname(os.path.abspath(path))
    if d:
        os.makedirs(d, exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path, timeout=30)
    try:
        con.execute(DDL)
        now = time.time()
        total = 0
        for scope, iv in scopes.items():
            rows = [(scope, str(a), str(b), now) for a, b in _merge(iv)]
            con.executemany("INSERT INTO covered (scope, lo, hi, at) VALUES (?,?,?,?)", rows)
            total += len(rows)
        con.execute("CREATE INDEX IF NOT EXISTS idx_covered_scope ON covered(scope)")
        con.commit()
        return total
    finally:
        con.close()


def pack_sqlite(sqlite_path: str) -> bytes:
    return encode(read_sqlite(sqlite_path))


def unpack_to_sqlite(blob: bytes, sqlite_path: str) -> int:
    return write_sqlite(decode(blob), sqlite_path)


# --------------------------------------------------------------------------- CLI


def _cmd_pack(a: list[str]) -> int:
    src, dst = a[0], a[1]
    scopes = read_sqlite(src)
    blob = encode(scopes)
    tmp = dst + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(blob)
    os.replace(tmp, dst)
    n = sum(len(v) for v in scopes.values())
    src_sz = os.path.getsize(src) if os.path.exists(src) else 0
    print("[pack] %s (%d 行, %.1f MB) -> %s (%.2f MB, 压缩到 %.1f%%)"
          % (src, n, src_sz / 1e6, dst, len(blob) / 1e6, 100.0 * len(blob) / max(1, src_sz)))
    return 0


def _cmd_unpack(a: list[str]) -> int:
    src, dst = a[0], a[1]
    with open(src, "rb") as fh:
        blob = fh.read()
    n = unpack_to_sqlite(blob, dst)
    print("[unpack] %s (%.2f MB) -> %s (%d 行)" % (src, len(blob) / 1e6, dst, n))
    return 0


def _cmd_info(a: list[str]) -> int:
    with open(a[0], "rb") as fh:
        blob = fh.read()
    scopes = decode(blob)
    print("[info] %s  %.2f MB" % (a[0], len(blob) / 1e6))
    for scope in sorted(scopes):
        iv = scopes[scope]
        cov = sum(b - a for a, b in iv)
        print("  scope=%s  intervals=%d  covered=%.3e (%.1f bits)"
              % (scope, len(iv), cov, cov.bit_length() if cov else 0))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 2 or argv[0] not in ("pack", "unpack", "info"):
        print(__doc__)
        return 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "pack":
        return _cmd_pack(rest)
    if cmd == "unpack":
        return _cmd_unpack(rest)
    return _cmd_info(rest)


if __name__ == "__main__":
    sys.exit(main())
