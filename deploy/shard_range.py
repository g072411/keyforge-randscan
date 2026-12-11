"""算出本分片负责的区间，供 CI 的 bash 调用。

环境变量:
  KF_LO_BITS     起始 2^N（默认 47）
  KF_HI_BITS     上界 2^N（默认 256，超过群阶 n 会夹到 n）
  SHARD_BOUNDS   4 个分片的低边界位（默认 "47,58,62,66"）
  SHARD          当前分片号 0..3

输出（空格分隔，一行）:
  A B FB FB_LO HI
    A,B      本片区间 [A, B)
    FB       1 表示 B < HI，即本片是低段、扫净后可以转入兜底区间
    FB_LO    兜底区间的起点（最高一段的起点）
    HI        真实上界（min(2^HI_BITS, n)）

加 --describe 则输出一行人类可读描述。
"""

from __future__ import annotations

import os
import sys

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def bounds_from_env():
    lo_bits = int(os.environ.get("KF_LO_BITS", "47"))
    hi_bits = int(os.environ.get("KF_HI_BITS", "256"))
    raw = os.environ.get("SHARD_BOUNDS", "47,58,62,66")
    bounds = [int(x) for x in raw.replace(" ", "").split(",") if x]
    if len(bounds) != 4:
        raise SystemExit("SHARD_BOUNDS 必须是 4 个位数值，例如 47,58,62,66")
    if bounds != sorted(bounds):
        raise SystemExit("SHARD_BOUNDS 必须递增")
    if bounds[0] < lo_bits:
        raise SystemExit(f"SHARD_BOUNDS 首值 {bounds[0]} 小于起始位 {lo_bits}")
    return lo_bits, hi_bits, bounds


def shard_range(lo_bits: int, hi_bits: int, bounds: list, shard: int):
    lo = 1 << lo_bits
    hi = min(1 << hi_bits, N)
    a = max(lo, 1 << bounds[shard])
    b = (1 << bounds[shard + 1]) if shard + 1 < len(bounds) else hi
    b = min(b, hi)
    fb = 1 if b < hi else 0
    fb_lo = 1 << bounds[-1]
    return a, b, fb, fb_lo, hi


def _pow(x: int) -> str:
    return "0" if x <= 0 else "2^%.2f" % (x.bit_length() - 1)


def main(argv) -> int:
    lo_bits, hi_bits, bounds = bounds_from_env()
    shard = int(os.environ.get("SHARD", "0"))
    if not 0 <= shard <= 3:
        raise SystemExit("SHARD 必须是 0..3")
    a, b, fb, fb_lo, hi = shard_range(lo_bits, hi_bits, bounds, shard)
    if a >= b:
        if "--describe" in argv:
            print("shard%d 在当前上界 %s 之外，本片无事可做" % (shard, _pow(hi)))
            print("A=0 B=0 FB=0 FB_LO=0 HI=%d" % hi)
        else:
            print(0, 0, 0, 0, hi)
        return 0
    if "--describe" in argv:
        print(
            "shard%d 区间 [%s, %s)  宽 %s | 兜底 [%s, %s) | 真实上界 n=%s"
            % (shard, _pow(a), _pow(b), _pow(b - a), _pow(fb_lo), _pow(hi), _pow(hi))
        )
        print("A=%d B=%d FB=%d FB_LO=%d HI=%d" % (a, b, fb, fb_lo, hi))
    else:
        print(a, b, fb, fb_lo, hi)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
