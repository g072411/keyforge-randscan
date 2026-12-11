"""把一份账本的全部区间并进 4 个分片账本（去重 + 合并重叠/相邻）。

用法：python deploy/ledger_merge.py [源账本路径]
默认源 .keyforge_windows/coverage.sqlite3，目标为 coverage-shard0..3.sqlite3。
"""

import sqlite3
import sys
import time

SRC = sys.argv[1] if len(sys.argv) > 1 else ".keyforge_windows/coverage.sqlite3"
DSTS = [".keyforge_windows/coverage-shard%d.sqlite3" % i for i in range(4)]


def load(path):
    con = sqlite3.connect(path)
    con.execute(
        "create table if not exists covered ("
        "scope text not null, lo text not null, hi text not null, at real)"
    )
    con.execute("create index if not exists idx_covered on covered(scope, lo)")
    rows = [(s, int(a), int(b)) for s, a, b in con.execute("select scope,lo,hi from covered")]
    return con, rows


def merge(rows):
    out = []
    for sc in {r[0] for r in rows}:
        seg = sorted((a, b) for s, a, b in rows if s == sc)
        cur = None
        for a, b in seg:
            if cur and a <= cur[1]:
                cur[1] = max(cur[1], b)
            else:
                if cur:
                    out.append((sc, cur[0], cur[1]))
                cur = [a, b]
        if cur:
            out.append((sc, cur[0], cur[1]))
    return out


_, src_rows = load(SRC)
print("源账本区间数:", len(src_rows))

for path in DSTS:
    con, dst_rows = load(path)
    before = len(dst_rows)
    merged = merge(dst_rows + src_rows)
    con.execute("delete from covered")
    now = time.time()
    con.executemany(
        "insert into covered(scope,lo,hi,at) values(?,?,?,?)",
        [(sc, str(a), str(b), now) for sc, a, b in merged],
    )
    con.commit()
    con.execute("vacuum")
    con.close()
    print("%s: %d -> %d 条（合并后）" % (path.split("/")[-1], before, len(merged)))
