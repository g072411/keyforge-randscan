#!/usr/bin/env bash
# Oracle Cloud Always Free (A1 Flex, 4 OCPU / 24 GB, ARM64) 一键部署 randscan
#
# 用法（在实例上以 root 执行，先把项目 rsync 到 /opt/keyforge）：
#   rsync -avz --exclude __pycache__ --exclude .keyforge_cache --exclude .keyforge_windows \
#         ./ root@TARGET_IP:/opt/keyforge/
#   ssh root@TARGET_IP 'bash /opt/keyforge/deploy/oracle_setup.sh'
#
# 环境变量：
#   KF_DIR      项目目录          默认 /opt/keyforge
#   KF_WORKERS  进程数            默认 $(nproc)（A1 的 OCPU 是物理核，无超线程）
#   KF_MBITS    baby 表 2^n       默认 23（24 GB 内存 / 4 worker 的安全值）
#   KF_WINDOW   每轮窗口大小       默认 20万亿
#   KF_START    区间起点          默认 1
#   KF_END      区间终点          默认 2**256（= 扫到群阶 n）
set -euo pipefail

KF_DIR="${KF_DIR:-/opt/keyforge}"
KF_WORKERS="${KF_WORKERS:-$(nproc)}"
KF_MBITS="${KF_MBITS:-23}"
KF_WINDOW="${KF_WINDOW:-20万亿}"
KF_START="${KF_START:-1}"
KF_END="${KF_END:-2**256}"

echo "==> 1/6 系统依赖"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip tmux htop rsync sqlite3 \
                       build-essential pkg-config libsecp256k1-dev

echo "==> 2/6 Python 虚拟环境"
cd "$KF_DIR"
[ -d .venv ] || python3 -m venv .venv
# shellcheck disable=SC1091
. .venv/bin/activate
pip install -q -U pip
# aarch64 有 coincurve / pycryptodome 的预编译 wheel；装不上再回退到源码编译
pip install -q coincurve pycryptodome || {
  echo "    wheel 不可用，尝试源码编译 coincurve"
  pip install -q --no-binary coincurve coincurve pycryptodome
}
echo -n "    后端："; python -c "from keyforge.curve import make_backend; print(type(make_backend()).__name__)"

echo "==> 3/6 自检与基准"
python kf.py selftest | tail -3
python kf.py bench 2>&1 | tail -6

echo "==> 4/6 目录与账本"
mkdir -p .keyforge_cache .keyforge_windows /var/log
# baby 表必须在本地盘：网络盘会让每个 worker 的启动时间翻十倍
[ -f pk.txt ] || { echo "错误：请先把裸公钥写进 $KF_DIR/pk.txt"; exit 1; }
cp -n pk.txt pk.txt.bak 2>/dev/null || true
python kf.py randscan -t pk.txt --start "$KF_START" --end "$KF_END" \
       --window "$KF_WINDOW" --dry-run

echo "==> 5/6 systemd 服务"
cat > /etc/systemd/system/keyforge-randscan.service <<UNIT
[Unit]
Description=keyforge random-window scan
After=network.target

[Service]
Type=simple
WorkingDirectory=$KF_DIR
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONIOENCODING=utf-8
ExecStart=$KF_DIR/.venv/bin/python $KF_DIR/kf.py randscan \\
  -t $KF_DIR/pk.txt --start "$KF_START" --end "$KF_END" \\
  --window "$KF_WINDOW" --rounds 0 \\
  -w $KF_WORKERS --m-bits $KF_MBITS \\
  --store $KF_DIR/.keyforge_windows/coverage.sqlite3 \\
  --cache-dir $KF_DIR/.keyforge_cache \\
  --out $KF_DIR/found.txt
Restart=always
RestartSec=15
KillSignal=SIGINT
TimeoutStopSec=60
StandardOutput=append:/var/log/keyforge.log
StandardError=append:/var/log/keyforge.log

[Install]
WantedBy=multi-user.target
UNIT

# 关掉 systemd 的 OOM 优先杀：跑满内存时先杀 worker 而不是主进程
mkdir -p /etc/systemd/system/keyforge-randscan.service.d
cat > /etc/systemd/system/keyforge-randscan.service.d/oom.conf <<'CONF'
[Service]
OOMScoreAdjust=-500
CONF

systemctl daemon-reload
systemctl enable keyforge-randscan.service

echo "==> 6/6 完成"
cat <<'TIP'

下一步：
  systemctl start keyforge-randscan      # 开始跑
  journalctl -u keyforge-randscan -f     # 或 tail -f /var/log/keyforge.log
  sqlite3 /opt/keyforge/.keyforge_windows/coverage.sqlite3 \
          "select scope, count(*), sum(hi-lo) from covered group by scope;"
  systemctl stop keyforge-randscan       # 停止（未完成的那一轮不记账，重启后自动跳过已扫段）

内存守则：每 worker 的 baby 表约 0.45 GB × 4^(m_bits-22)
  m=22 → ~0.5 GB   m=23 → ~2 GB   m=24 → ~7 GB   m=25 → ~29 GB
24 GB / 4 worker 用 m=23 最稳；启动后 `ps -o rss= -C python | awk '{s+=$1} END{print s/1048576" GB"}'` 复核。
TIP
