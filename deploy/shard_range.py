"""算出本分片负责的区间，供 CI 的 bash 调用。

环境变量:
  KF_LO_BITS     起始 2^N（默认 47）
  KF_HI_BITS     上界 2^N（默认 62，超过群阶 n 会夹到 n）
  SHARD_BOUNDS   5 个边界的位值（默认 "47,60,61,61.585,62"，支持小数）
  SHARD          当前分片号 0..3

输出（空格分隔，一行）:
  A B FB FB_LO HI
    A,B      本片区间 [A, B)
    FB       1 表示 B < HI，即本片是低段、扫净后可以转入兜底区间
    FB_LO    兜底区间的起点（最高一段的起点）
    HI        真实上界（min(2^HI_BITS, n)）

为什么边界允许小数：
  均匀随机抽样在 [A, B) 内的落点与 B-A 成正比，所以各片必须**空间等分**
  才公平。而 2^47..2^62 总空间除以 4 得到的边界不是 2 的整数次幂
  （例如 2^61.585），用整数位只能粗分，会让某一片先扫净后空转。

加 --describe 则输出一行人类可读描述。
"""

from __future__ import annotations

import os
import sys
from decimal import Decimal, ROUND_FLOOR, localcontext

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

DEFAULT_BOUNDS = "47,60,61,61.585,62"


def edge(bits) -> int:
    """把位值转成整数端点。整数位走位移（精确），小数位走 Decimal（不丢精度）。"""
    d = Decimal(str(bits))
    if d == d.to_integral_value():
        return 1 << int(d)
    with localcontext() as ctx:
        ctx.prec = 80
        return int((Decimal(2) ** d).to_integral_value(rounding=ROUND_FLOOR))


def bounds_from_env():
    lo_bits = int(os.environ.get("KF_LO_BITS", "47"))
    hi_bits = int(os.environ.get("KF_HI_BITS", "62"))
    raw = os.environ.get("SHARD_BOUNDS", DEFAULT_BOUNDS)
    bounds = [x for x in raw.replace(" ", "").split(",") if x]
    if len(bounds) != 5:
        raise SystemExit("SHARD_BOUNDS 必须是 5 个边界值（4 个分片），例如 " + DEFAULT_BOUNDS)
    vals = [Decimal(str(x)) for x in bounds]
    if vals != sorted(vals):
        raise SystemExit("SHARD_BOUNDS 必须递增")
    if vals[0] < lo_bits:
        raise SystemExit("SHARD_BOUNDS 首值 %s 小于起始位 %d" % (bounds[0], lo_bits))
    return lo_bits, hi_bits, bounds


def shard_range(lo_bits: int, hi_bits: int, bounds: list, shard: int):
    lo = 1 << lo_bits
    hi = min(1 << hi_bits, N)
    a = max(lo, edge(bounds[shard]))
    b = edge(bounds[shard + 1]) if shard + 1 < len(bounds) else hi
    b = min(b, hi)
    fb_lo = min(edge(bounds[-1]), hi)
    fb = 1 if (b < hi and fb_lo < hi) else 0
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
            "shard%d 区间 [%s, %s)  宽 %s (%s) | 兜底 [%s, %s) | 真实上界 n=%s"
            % (shard, _pow(a), _pow(b), _pow(b - a), format(b - a, ","),
               _pow(fb_lo), _pow(hi), _pow(hi))
        )
        print("A=%d B=%d FB=%d FB_LO=%d HI=%d" % (a, b, fb, fb_lo, hi))
    else:
        print(a, b, fb, fb_lo, hi)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
