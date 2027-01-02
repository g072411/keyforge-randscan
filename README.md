# keyforge — secp256k1 多币种私钥搜索 / 恢复工具

一个**离线、纯数学**的研究与恢复工具：给定一组目标（地址或公钥）和一个候选私钥空间，
用对该目标类型而言**已知最优复杂度**的算法找出匹配的私钥。

> 先说清楚它能做什么、不能做什么：现代钱包用 256 bit 熵生成的私钥，在物理上不可暴力破解
> （见 `estimate`）。现实中被"破解"的私钥全部来自**密钥空间被削弱**：弱熵 / 小整数 /
> 脑钱包口令 / 部分已知 / 比特币谜题交易区间 / 公钥已暴露。本工具就是针对这些场景，
> 把每种场景对应的最优算法做到了工程可用。

---

## 1. 算法选择（为什么是"最优"）

| 目标类型 | 数学结构 | 最优已知攻击 | 复杂度 | 本工具 |
|---|---|---|---|---|
| **地址**（P2PKH / P2WPKH / P2SH-P2WPKH / P2TR / ETH / TRON…） | `hash160(k·G)` 或 `keccak(k·G)[12:]`，单向哈希隔断了离散对数结构 | 线性枚举 + 增量点加（每把钥匙 1 次域加 + 几次哈希） | **O(N)**，N = 候选区间大小 | `scan` / `brain` / `template` |
| **公钥**（33 / 65 字节） | 直接给出 `Q = k·G`，无哈希 | **Baby-Step Giant-Step**（`Pollard rho` 同阶，常数更差；BSGS 在 CPU + 大内存下最优） | **O(√N)** 时间，O(√N) 内存 | `bsgs` |
| 候选来自口令 / 模板 | 任意 | 直接对候选做单次标量乘 | O(候选数) | `brain` / `template` |

关键事实：**哈希目标是不能用 BSGS 的** —— `hash160` 不可逆，无法把 `Q - i·2m·G` 与任何
预计算的 baby step 做匹配。所以地址只能线性扫，公钥却能开平方。两者差距：

```
keyspace 2^64 = 1.845e19 keys

    throughput |   linear scan (address target) |     BSGS (public key target)
----------------------------------------------------------------------------------
100 Mkey/s CPU |                    0.00585 Myr |                       85.9 s
10 Gkey/s 1 GPU |                     58.5 years |                       859 ms
1 Tkey/s GPU rig |                       214 days |                      8.59 ms
```

工程层面的"最优"实现：

- **增量椭圆曲线枚举**：不用每把钥匙做一次标量乘（~50 µs），而是 `P += G` 的真正点加
  （libsecp256k1 `ec_pubkey_combine` 底层调用，~1 µs；`coincurve.PublicKey.add()` 实际上
  是一次完整标量乘，~13 µs，这里绕开了它）。纯 Python 后端用 Jacobian 坐标 + Montgomery
  批量求逆（一批 1 次求逆），无依赖也可用。
- **一次哈希表查询匹配所有币种**：所有目标归一化为 20/32 字节 payload 放进一张 dict，
  每把钥匙只算它需要的那几种哈希（按目标类型惰性开关），与目标数量无关。
- **BSGS 对称技巧**：`±j·G` 共享 x 坐标，baby table 存 `x → (j, y奇偶)`，`m` 条 baby step
  覆盖 `2m` 区间；表按 `m` 缓存到磁盘，多进程共享加载。
- **多进程**：按 chunk 切分自适应并行；Windows (spawn) / Linux (fork) 均可。

## 2. 支持的链与地址类型

| 家族 | 链 | 地址类型 | 匹配方式 |
|---|---|---|---|
| Base58Check P2PKH | BTC / LTC / DOGE / DASH / ZEC(t) / BCH / BSV（+ testnet） | `1…` `L…` `D…` `X…` `t1…` | `hash160(pubkey)`，压缩与非压缩两种形式都查 |
| Bech32 P2WPKH | BTC / LTC（+ testnet） | `bc1q…` `ltc1…` | `hash160(压缩 pubkey)` |
| P2SH-P2WPKH | BTC / LTC / DOGE / DASH / ZEC / BCH / BSV | `3…` `M…`… | `hash160(0x0014 ‖ hash160(pub))` —— 只有这种 P2SH 脚本可由私钥反推 |
| Bech32m P2TR (Taproot) | BTC | `bc1p…` | BIP-341 key-path tweak：`x( xonly(P) + TapTweak(P)·G )` |
| CashAddr | BCH | `bitcoincash:q…` | 同 hash160 |
| EVM | ETH / ETC / BNB / POL / AVAX-C / ARB / OP / BASE… 任意 EVM 链 | `0x…`（EIP-55 可选） | `keccak256(未压缩 pubkey)[12:]` |
| TRON | TRX | `T…` | 同 EVM payload，`0x41` 前缀 Base58Check |
| 裸公钥 | 任意 secp256k1 链 | 33 / 65 字节 hex | 直接匹配 x 坐标 + 奇偶 → 走 BSGS |

不在范围（曲线或派生不同，不能共用本工具的 secp256k1 引擎）：Solana / Cardano / Stellar /
Polkadot（Ed25519 / sr25519）、Monero（多层密钥 + key image）。P2WSH 与含脚本树的 P2TR
因为脚本未知，任何工具都无法从私钥反推，`load_targets` 会提示跳过。

## 3. 安装

```bash
pip install -r requirements.txt      # PySide6(界面) + coincurve + pycryptodome；后两者可选，缺了自动降级纯 Python
python kf.py selftest                # 全部内置测试向量
```

无依赖时也能跑（纯 Python secp256k1 / RIPEMD-160 / Keccak），只是慢 5–10 倍。

## 3.1 桌面客户端（推荐）

```bash
python keyforge_gui.py            # 原生窗口，无需浏览器
```

Windows 下也可直接双击 `启动客户端.bat`。依赖 PySide6（`pip install PySide6-Essentials`），
界面在本机进程内直接调用引擎，**不开端口、不起 HTTP、不联网**。

三个页签：

| 页签 | 功能 |
|---|---|
| **密钥搜索** | 五种模式：区间扫描（地址）/ 公钥 BSGS（裸公钥）/ 脑钱包（口令列表或词表组合）/ 模板（部分已知私钥）/ 随机窗口扫描（裸公钥，20 万亿一段，不重复）。粘贴目标后实时显示识别结果（每条属于哪条链、哪种类型）；进度条 + 速度 + 剩余时间 + 命中表；可随时「停止」；结果可复制或导出 .txt；`Ctrl+Enter` 开始 |
| **地址派生** | 输入私钥（hex / 十进制 / WIF），列出 BTC/LTC/DOGE/DASH/ZEC/BCH/BSV/EVM/TRON 全部地址，可复制或存 txt |
| **难度估算** | 调整 bits，对比不同算力下线性扫描与 BSGS 的耗时 |

「填入示例」会按当前模式填好一套可命中的样本（预埋私钥 `0x1234abcd` / `0x1234ab07`），
五种模式都能立刻看到命中结果，用于验证链路是否正常。

### 3.1.1 随机窗口扫描（裸公钥，不重复）

在给定区间内反复「随机取一段连续密钥 → 用 BSGS 整段扫掉 → 记账排除」，适合
长时间挂着跑、又不想每次都从头线性扫的场景。

| 参数 | 含义 |
|---|---|
| **窗口大小** | 每轮取多少把连续钥匙，默认 `20万亿`（2×10¹³）。也认 `2e13` / `20000000000000` / `20T` |
| **轮数** | 跑几轮；`不限` = 一直跑到区间里没有未扫过的空隙 |

- 窗口从「未排除的空隙」里按长度加权随机抽，**窗口之间绝不重叠**，已扫过的密钥不会被再抽到。
- 每轮扫完立即写入账本 `.keyforge_windows/coverage.sqlite3`（SQLite，按公钥指纹分账），
  **关掉程序、重启电脑都不会丢**，下次接着从没扫过的地方抽。
- 中途「停止」时，没扫完的那一轮不记账（宁可贵一点重复，也不留漏空洞）。
- 界面上「账本」一行显示已排除比例和剩余量，悬停看详情；「清空」按钮可让该公钥从头再来。

一轮 20 万亿 = 2.38 万个 giant step，8 核约 6 秒。等价命令：

```bash
python kf.py randscan -t pk.txt --start 1 --end '2**52' --window '20万亿' --rounds 10 -w 8
python kf.py randscan -t pk.txt --start 1 --end '2**52'            # 轮数不限，扫到没得扫
python kf.py randscan -t pk.txt --start 1 --end '2**52' --dry-run  # 只看下一段窗口在哪
python kf.py randscan -t pk.txt --start 1 --end '2**52' --reset    # 清空账本重来
```

`--store` 可换账本路径，`--seed` 固定随机序列（可复现窗口顺序）。

### 3.2 可选：Web UI（浏览器版）

如果更习惯浏览器，旧入口仍然保留，业务逻辑与桌面端共用 `keyforge/api.py`：

```bash
python keyforge_web.py            # 自动打开浏览器 → http://127.0.0.1:8765
python keyforge_web.py --port 9000 --no-browser
```

仅用标准库，只监听本机回环地址。

## 4. 用法

目标文件：每行一个地址或公钥 hex，`#` 后为注释。所有币种可以混在一个文件里。

```text
# examples/targets.txt —— 全部是同一把私钥 0x1234abcd 的不同地址
1998uGLt1sTy7nHJ1dzVH8bu5pSx8abd7Z
bc1qt99wmun60992y25pxfgv2zs5vuc9578rfthjz4
0x7d3fF2AE427647D93738b10693704DAE44E82984
TMPU5DksfHBqNbeQN1U2V6WTUCeo8oHt2L
bitcoincash1qpv54m0j0fu54g32sye9p3g2z3nnqkncuvx3vt8c
```

### 4.0 起止范围怎么写

`--start` / `--end` 接受任意组合，结束是**开区间**（`end` 本身不被扫描）：

| 写法 | 含义 |
|---|---|
| `0x10000000000` | 十六进制 |
| `17592186044416` | 十进制（`,`、空格、`_` 会被忽略） |
| `2**44` / `2^44` / `2⁴⁴` | 2 的幂，指数支持十进制或 `0x` 十六进制 |
| `max` / `n` | 曲线群阶 n，即“扫到 256 位空间的底” |
| `n-1` / `-1` | 最后一把真实存在的私钥 |

`2**256` 也接受：它比群阶 n 大 4.3×10³⁸，会被**自动夹到 n**，并在运行日志里写一行
“结束值 2**256 超出曲线群阶 n，已自动夹到 n = 0xffff…4141；实际最后一把私钥是 n-1 = 0xffff…4140”。
整个可用空间只有 `[1, n)`，`n` 以上不存在任何私钥，所以夹取不丢任何东西。

```text
n   = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
n-1 = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140
n   = 115792089237316195423570985008687907852837564279074904382605163141518161494337
```

### 4.1 区间扫描（地址目标，线性）

```bash
# 区间 [start, end)：hex / 十进制 / wif:... 均可
python kf.py scan -t targets.txt --start 0x1 --end 0x100000000 -w 8

# 比特币谜题交易 #N：私钥落在 [2^(N-1), 2^N)
python kf.py scan -t targets.txt --puzzle 51
python kf.py scan -t targets.txt --bits 40 --compressed-only     # 2017 年后生成的地址可跳过非压缩查询，提速 ~1.5x
```

### 4.2 BSGS（公钥目标，O(√N)）

```bash
# 目标是 33/65 字节公钥（例如已花费的 P2PK 输出、或谜题里公开的公钥）
python kf.py bsgs -t pubkeys.txt --puzzle 65
python kf.py bsgs -t examples/pubkeys.txt --start 0xab0000000000 --end 0xac0000000000 --m-bits 20
#   -> 2^40 区间，1,048,576 baby steps + 524,288 giant steps，本机 3.5 s 命中（线性扫描需 1.1e12 步）
```

`m` 默认自动取 `sqrt(N/2)`（上限 2^24 ≈ 1.6 GB/进程）。表缓存在 `.keyforge_cache/`。

### 4.3 脑钱包 / 口令

```bash
python kf.py brain -t targets.txt --phrases passphrases.txt            # 每行一个口令
python kf.py brain -t targets.txt --words words.txt --min-words 1 --max-words 4 --sep " "
python kf.py brain -t targets.txt --phrases p.txt --rule keccak256      # sha256 (默认) | sha256d | keccak256
```

### 4.4 部分已知私钥（模板）

```bash
# '?' = 未知的 16 进制位；最多 20 个（16^20 候选以上不切实际，会直接拒绝）
python kf.py template -t targets.txt --pattern "00112233445566778899aabbccddeeff????????????????????????????????"
```

### 4.5 辅助命令

```bash
python kf.py derive --key 0x1234abcd        # 列出该私钥在所有链上的全部地址
python kf.py derive --wif L...              # WIF 导入
python kf.py check --key 0x1234abcd -t targets.txt    # 验证某把钥匙是否命中
python kf.py estimate --bits 64             # 不同算力下线性 vs BSGS 的时间表
python kf.py bench                           # 本机单核吞吐
```

命中结果同时打印到 stderr 并追加到 `--out`（默认 `found.txt`）：

```
========================================================================
PRIVATE KEY : 000000000000000000000000000000000000000000000000000000001234abcd
DECIMAL     : 305441741
WIF (comp.) : KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M85h2TDUz54sTk
WIF (uncomp): 5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kHvUWxSWkaXm
MATCH       : 1998uGLt1sTy7nHJ1dzVH8bu5pSx8abd7Z   [BTC/BCH/BSV] via P2PKH/P2WPKH compressed
MATCH       : 0x7d3fF2AE427647D93738b10693704DAE44E82984   [EVM] via keccak256(uncompressed pubkey)
========================================================================
```

## 5. 本机实测（8 逻辑核 / 4 物理核，Python 驱动，单核 best-of-5）

| 模式（目标集） | 单核 |
|---|---|
| 仅 EC 增量步（无哈希） | 168 kkey/s |
| `scan`，仅 h160 目标 + `--compressed-only`（BTC 家族） | 73 kkey/s |
| `scan`，仅 EVM/TRON 目标 | 63 kkey/s |
| `scan`，h160 + P2SH，两种形式（BTC 家族全量） | 39 kkey/s |
| `scan`，h160 + P2SH + keccak 全开 | 25 kkey/s |
| 上一行 + P2TR 目标 | 13 kkey/s（每把钥匙多一次标量乘） |
| `bsgs` giant step（coincurve） | 53 kstep/s |
| `bsgs` giant step（pure） | 3.6 kstep/s |

多进程：8 进程实测 ~52 kkey/s（全开目标集）——该机只有 4 个物理核，加上 Python 进程
启动与内存带宽，实际线性度约 2–3x。每把钥匙 ≈ 6 µs 点加 + 8–60 µs 哈希，解释器开销
决定了上限。要上 Gkey/s 量级必须换 GPU 引擎（见第 7 节）；本工具的定位是**正确性参考
实现 + CPU 恢复/研究引擎**，所有编码与匹配逻辑都经测试向量验证，适合做 GPU 版本的对照验证器。

## 6. 项目结构

```
kf.py                 入口（python kf.py ... 等价于 python -m keyforge）
keyforge_gui.py       桌面客户端（PySide6 原生窗口，推荐入口）
keyforge/api.py       共享业务层：任务管理 / 目标解析 / 派生 / 估算
keyforge/randscan.py  随机窗口扫描（会话内预排窗口 + 单进程池连续跑）
keyforge/coverage.py  已排除区间账本（SQLite，跨重启持久）+ 窗口随机抽样
keyforge_web.py       可选 Web 界面服务（标准库 http.server，127.0.0.1:8765）
keyforge_web.html     界面页面（单文件，原生 JS，自动适配浅色/深色）
keyforge/
  hashes.py           sha256/sha256d, RIPEMD-160, Keccak-256（Ethereum）, BIP-340 tagged hash；均带纯 Python 回退
  curve.py            secp256k1：CoincurveBackend（libsecp256k1 原始 combine 点加）/ PureBackend（Jacobian + 批量求逆）
  coins.py            Base58Check / Bech32 / Bech32m / CashAddr / EIP-55 / TRON / Taproot 编解码；链注册表；目标分类
  keys.py             WIF 编解码、结果格式化
  matcher.py          目标哈希表 + 惰性哈希开关；一把钥匙一次 dict 查询匹配全部链
  generators.py       区间 / 模板 / 脑钱包候选生成
  engines.py          线性扫描、候选流扫描、BSGS（多进程、baby table 磁盘缓存）；可选钩子 on_progress / on_found / cancel 供界面层使用
  cli.py selftest.py  命令行与测试向量
examples/              示例目标文件 / 口令 / 词表
```

## 7. 设计边界与扩展

- **完全离线**：不查询余额、不广播、不连接任何节点。它只回答纯数学问题
  "候选空间里哪把钥匙对应给定目标"，用于钱包恢复、谜题研究、熵审计、编码验证。
- **扩展链**：在 `coins.CHAINS` 加一行 `Chain(name, "btc-like", p2pkh_version, p2sh_version, wif_version, bech32_hrp)`
  即可支持新的 Base58Check/Bech32 币种；非 secp256k1 曲线需要新增 backend 与地址编码。
- **GPU**：把 `engines._scan_chunk` 的内层循环（点加 → 序列化 → hash160/keccak → 查表）移植到
  CUDA 即可，匹配表的构建（`Matcher`）与目标分类可直接复用。

## 8. 云端跑（已配好，零操作）

仓库：`https://github.com/g072411/keyforge-randscan`（public，Actions 分钟数不限）

| 项 | 值 |
| --- | --- |
| 定时 | 每天 UTC 00:07 / 08:07 / 16:07（北京 08:07 / 16:07 / 00:07） |
| 每批 | 4 个分片并行 × 5.5 小时 = 88 vCPU-小时 ≈ 8×10^17 把（间隔 8h 留 2.5h 吸收 schedule 延迟） |
| 并发锁 | `randscan-shardN` **按分片隔离**；写成同一个 group 会让 4 个分片串行排队，pending 的会被下一个 run 取消（12-13~12-15 就是这么只跑 1~2 个分片的） |
| 分段预算 | `FB=1` 才留 1/4 给兜底段；log 模式下 `FB=0`，整段 5.5h 全给主扫描 |
| 扫描范围 | `2^47` ~ `n`（上界可改 `hi_bits`；最大私钥是 n-1，填 `2^256` 会被夹到 n） |
| 四分片 | 按**位段**切：shard0 47~100 · shard1 100~152 · shard2 152~204 · shard3 204~256 |
| 抽样 | **按位分层**（`--log-mode`，默认开）：每个 2 的幂位段等概率被选中 |
| 窗口 | 20 万亿把 / 轮，`--m-bits 23` |
| 账本 | 每分片一条 `ledger-N` 分支，存 `.keyforge_windows/coverage-shardN.bin`（紧凑二进制，~9MB），历史恒 1 个提交 |
| 检查点 | 主扫描每 `chunk_seconds`（默认 1800s）切子段，每段结束推一次账本 → runner 掉线最多丢一个子段 |
| 窗口规划 | `coverage.plan_windows` 一次预处理位段索引 + 前缀和，64 个窗口规划从 27s 降到 0.4s（账本 32 万行实测） |
| 命中 | 落在 `found-shardN.txt`，同时作为 artifact 上传 30 天，日志里标红 `ERROR` |

> 2027-01-02 修的坑：旧账本是 100MB+ 的 sqlite，直接 `git push` 进 `ledgers` 分支。
> GitHub 单文件硬上限 100MB（GH001 "pre-receive hook declined"），shard1/2/3 从
> 2026-12-26/27/30 起一直推不上去，每轮都在重扫同一批窗口。现在 `ledger_pack.py`
> 把账本压到 ~9MB，`ledger_push.py` 用 Git Data API 以无父提交 force 覆盖 `ledger-N`
> 分支（仓库不再随运行次数膨胀）；推送失败会让 job 变红，不再静默丢进度。
> 旧 `ledgers` 分支仅作迁移来源，保留只读。

想手动起一批：仓库 → Actions → randscan → Run workflow，只填需要的输入，其余留空。
想停：Actions 页右上角 `Disable workflow`。

账本 scope 按目标公钥哈希计算，与扫描区间无关 —— 换区间不会丢已排除的记录。
`deploy/ledger_merge.py` 可以把本地账本并进四分片（去重 + 合并重叠），换机器或多端并行时用。

### 8.1 为什么必须按位分层，而不是按空间均分

均匀随机在 `[A, B)` 内取起点，落点与 `B-A` 成正比。跨度一旦超过已扫量若干数量级，
低端就永远抽不到。两次实测：

**按空间均分**（每片跨度 ≈ 2^254）：

```
shard0 [2^47, 2^253)   抽样 3000 次 → 最低 240 位，中位 252 位
shard1 [2^253, 2^254)  → 全部锁在 254 位
shard2 [2^254, 2^255)  → 全部锁在 255 位
shard3 [2^255, n)      → 全部锁在 255 位
```

shard0 从 2^47 到 2^253 有 206 个比特，前面 193 个仍然是零覆盖 —— 均分空间等于把无效区间复制 4 份。

**按长度加权 / 均匀随机**，在 `[2^66, n)`（190 比特跨度）上抽样 2000 次，100% 落在 2^240 以上：

```
P(x < 2^240) = 2^240 / 2^256 = 2^-16 = 0.0015%
```

**按位分层**（`--log-mode`）：把区间按 2 的幂切成位段，每个仍放得下窗口的位段**等概率**被选中，
段内再均匀取起点。实测 `[2^47, n)` 抽 3000 次：

```
覆盖位段数 209 / 209    最低位 47    最高位 255    每个 32 位带 181~314 次
```

低位段扫净后自动退出，高位段轮流被抽到。这就是"抽签"的正确实现。

### 8.2 抽签模式的时间表

| 区间 | 空间 | 按 8×10^17/天 | 说明 |
| --- | --- | --- | --- |
| [2^47, 2^62) | 4.6×10^18 | 约 6 天 | 能真正扫完 |
| [2^62, 2^66) | 6.9×10^19 | 约 86 天 | 能扫完，很慢 |
| [2^66, 2^80) | 1.2×10^24 | 约 4100 年 | 抽签 |
| [2^80, n) | ≈2^256 | 等同彩票 | 抽签 |

按位分层保证**每个位段都有份额**，但高位段的空间是天文数字，单批只推进 2×10^17，
覆盖率永远是 0.000…%。这是物理限制，不是实现问题。

如果私钥位数已知（例如 2013 年的钱包熵可能只有 50~60 位），改 `hi_bits` 把范围收窄，
效率会高几个数量级 —— 收窄 10 个比特就是快 1000 倍。

### 8.3 命中通知（免续期设计）

通知链条一共三层，**前两层不需要任何会过期的凭据**，所以不存在"授权码过期要重配"这件事。

| 层 | 通道 | 凭据 | 会过期吗 | 需要配置 |
| --- | --- | --- | --- | --- |
| 1 | GitHub 自带失败邮件 + bot 建 issue | 无 | 不会 | 零配置，已生效 |
| 2 | ntfy 手机推送 / Bark | 无（随机 topic / 设备 Key） | 不会 | 一个 secret |
| 3 | Resend 邮件（https API） | API Key | 不会（除非手动撤销） | 两个 secret |
| 备 | QQ/163/Gmail SMTP | 授权码 | **会**，仅作兜底 | 四个 secret |

**为什么淘汰 SMTP 授权码**

授权码本质是一个独立密码。改邮箱登录密码、开启二次验证、平台风控、连续 180 天未登录，
任何一条都可能让旧授权码静默失效——而失效当天你并不知道，只能等真命中时才发现没收到信。
换成 API Key / webhook 之后，凭据不会自然过期，只有你主动撤销才失效。

**第一层：GitHub 自带（零配置，已在跑）**

`命中通知` 步骤一旦发现 `found-shardN.txt` 非空，会打印 `::error::` 并 `exit 1`，
job 变红 → GitHub 给仓库所有者发「workflow run failed」邮件。同一个步骤还会用 bot 身份
建一个 issue，GitHub 对「新 issue」同样发邮件。两条都不依赖任何 secret。

这封失败邮件只说明"失败了"，正文里没有私钥；issue 里也**不写私钥原文**（公开仓库贴私钥等于送人）。
私钥原文只去两处取：邮箱通知（未打码）、本次运行的 artifact（30 天）。

**第二层：ntfy 手机推送（最推荐，零注册零 token）**

1. 手机应用商店装 **ntfy**（iOS / Android 都有）
2. 生成一个别人猜不到的 topic：
   ```bash
   python -c "import secrets;print('kf-'+secrets.token_hex(16))"
   ```
3. 手机 App → `Subscribe to topic` → 填这个串
4. 仓库 secret 里加 `NTFY_TOPIC` = 同一个串

公共服务器 `ntfy.sh` 上，topic 名就是全部凭据，所以务必用上面 32 位随机串，不要用 `keyforge` 之类。
想私有化可以自建（Docker 一行），把地址填进 `NTFY_URL`。

**第三层：Resend 邮件（要"真邮件"就用它）**

1. 注册 <https://resend.com/api-keys>，创建 Key（免费 100 封/天）
2. secret 加 `RESEND_API_KEY` = `re_xxx`，`MAIL_TO` = 你注册时那个邮箱
3. 免费版只能发给注册邮箱本身，正好就是"发给自己"

没有域名也能用，发件人留空走 `onboarding@resend.dev`。Key 不过期。

**第四层（可选）：IM 机器人**

| 平台 | `WEBHOOK_URL` 形态 |
| --- | --- |
| Server酱 | `https://sctapi.ftqq.com/<SendKey>.send` |
| PushPlus | `https://www.pushplus.plus/send/<token>` |
| 企业微信机器人 | `https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=<key>` |
| 钉钉机器人 | `https://oapi.dingtalk.com/robot/send?access_token=<token>` |
| Telegram | `https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>` |

**公网通道自动打码**：ntfy / Bark / 企微 / 钉钉 / Telegram 都可能被别人看到，因此
`notify.py` 给它们发的正文会把 64/66 位十六进制私钥和 51~52 位 WIF 替换成
`前6…后4（长度，已打码）`，并附上 artifact 取件路径。邮箱通道发全文。

**一次性写入所有 secret（不用在网页点十几次）**

```bash
# 1) 复制模板填值
cp deploy/notify.env.sample notify.env
#    编辑 notify.env，至少填 NTFY_TOPIC 和 MAIL_TO + RESEND_API_KEY
#    notify.env 已在 .gitignore，不会提交

# 2) 本机先验一遍通道（不联网写 secret）
python deploy/notify.py --list --env-file notify.env
python deploy/notify.py --test --env-file notify.env

# 3) 批量加密写入 GitHub（NaCl SealedBox）
export GITHUB_TOKEN=ghp_xxx        # classic 勾 repo；fine-grained 给 Secrets 读写
python deploy/set_secrets.py --from-file notify.env

# 4) 看仓库到底有哪些 secret
python deploy/set_secrets.py --check
```

`set_secrets.py` 带白名单（只允许 `NTFY_* / MAIL_* / SMTP_* / RESEND_* / BARK_URL / WEBHOOK_URL`），
写错名字的项会被跳过并提示，不会把无关内容传上去。

**验证配置（不用等命中）**

仓库 → Actions → `randscan` → `Run workflow` → `notify_test` 填 `1` → 运行。
它会单独跑 `notify-selftest` job，对**每个已配置通道**各发一条，然后结束，不启动扫描。
填 `2` 则额外让 bot 建一个测试 issue，验证 GitHub 自带邮件那条链路。

| `notify_test` | 行为 |
| --- | --- |
| `0` | 正常扫描（默认） |
| `1` | 只发测试通知，不扫描 |
| `2` | `1` + bot 建测试 issue |

**关于留档：公开仓库不放密钥**

`ledgers` 分支只写 `HIT-shardN.txt` 标记（时间 + run id），私钥原文绝不入库。
拿到密钥后第一件事：`Actions → Disable workflow`，然后删掉 artifact 和那个 issue。

