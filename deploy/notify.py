#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""命中通知：把 found-shardN.txt 推到手机 / 邮箱 / IM。

只用标准库，云端（GitHub Actions）和本机都能跑。

设计原则
--------
1. **凭据永不过期优先**。SMTP 授权码本质是密码，改密码 / 平台策略变更就失效，
   属于最容易半夜挂掉的通道，因此只当"备用"，主通道用长期 token。
2. **公网通道不发明文**。ntfy / Bark / 企微 / 钉钉 / Telegram 都可能被别人看到，
   发给它们的正文默认把 64 位十六进制私钥打码，只留首尾 6 位 + artifact 取件路径。
   邮箱通道（Resend / SMTP）是你自己的收件箱，发全文。
3. **多通道并行**。任意一个成功就算通知成功，单个通道报错不影响其它通道。

通道一览（全是环境变量，缺哪个跳过哪个）
----------------------------------------
    RESEND_API_KEY   Resend 邮箱 API Key（https 发信，没有授权码的概念）
                     https://resend.com/api-keys   免费 100 封/天
    MAIL_TO          收件人，逗号分隔。Resend 免费版只能发到你注册时的邮箱
    MAIL_FROM        发件人。Resend 留空用 onboarding@resend.dev

    NTFY_TOPIC       ntfy 主题名（手机装 ntfy App 订阅同名 topic，免注册免 token）
    NTFY_URL         默认 https://ntfy.sh

    BARK_URL         https://api.day.app/你的KEY   （iPhone 用）

    WEBHOOK_URL      Server酱 / PushPlus / 企业微信机器人 / 钉钉机器人 / Telegram / 通用 JSON

    SMTP_HOST        备用：smtp.qq.com / smtp.163.com / smtp.gmail.com
    SMTP_PORT        465(SSL) / 587(STARTTLS)，留空自动判断
    SMTP_USER        登录账号
    SMTP_PASS        授权码（会过期，只当兜底）

用法::

    python deploy/notify.py --list                     # 看哪些通道已配置
    python deploy/notify.py --test                     # 每个已配置通道发一条
    python deploy/notify.py --file found-shard0.txt --shard 0
    python deploy/notify.py --test --env-file notify.env

退出码：0 = 至少一个通道成功，或压根没配置；1 = 配了但全部失败。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.parse
import urllib.request
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate

SMTP_KEYS = ("SMTP_HOST", "SMTP_USER", "SMTP_PASS", "MAIL_TO")
RESEND_KEYS = ("RESEND_API_KEY", "MAIL_TO")

# 64/66 位十六进制串 = 私钥；51~52 位以 5/K/L 开头的 base58 = WIF 私钥。公网通道一律打码
_HEX_SECRET = re.compile(r"\b(?:0x)?([0-9a-fA-F]{64}|[0-9a-fA-F]{66})\b")
_WIF_SECRET = re.compile(r"\b([5KL][1-9A-HJ-NP-Za-km-z]{50,51})\b")


def _log(msg: str) -> None:
    print("[notify] " + msg, file=sys.stderr, flush=True)


def load_env_file(path: str) -> None:
    """把 KEY=VALUE 文件灌进 os.environ（已存在的真实环境变量优先）。"""
    if not path or not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v
    _log("已读取环境文件 %s" % path)


# --------------------------------------------------------------------------- 打码


def redact(text: str) -> str:
    """把十六进制私钥 / WIF 替换成 前6…后4（长度），公网通道用这个版本。"""

    def _sub(m: re.Match) -> str:
        raw = m.group(0).replace("0x", "")
        return "%s…%s（%d位，已打码）" % (raw[:6], raw[-4:], len(raw))

    return _WIF_SECRET.sub(_sub, _HEX_SECRET.sub(_sub, text))


def artifact_hint(shard: str, repo: str, run_id: str, run_url: str) -> str:
    lines = ["", "取原文：", "- 邮箱通知（未打码）"]
    if repo:
        lines.append("- Actions → 本次运行 → Artifacts → found-%s-%s"
                     % (shard or "N", run_id or "<run_id>"))
    if run_url:
        lines.append("- 直链：%s" % run_url)
    return "\n".join(lines)


# --------------------------------------------------------------------------- 邮件正文


def build_subject(shard: str, run_url: str = "") -> str:
    tag = "shard" + shard if shard not in ("", "-1") else "本地"
    return "【keyforge 命中】%s 找到匹配私钥" % tag


def build_body(text: str, shard: str, repo: str, run_url: str) -> str:
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    return "\n".join([
        "扫描命中，以下是找到的私钥：",
        "",
        text.strip(),
        "",
        "-" * 52,
        "分片      : %s" % (shard if shard not in ("", "-1") else "本地运行"),
        "仓库      : %s" % (repo or "-"),
        "运行链接  : %s" % (run_url or "-"),
        "时间(UTC) : %s" % time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
        "",
        "拿到私钥后请立刻导入钱包并转移资产。",
        "如果是云端跑出来的，记得去 Actions 页 Disable workflow 停掉后续批次。",
    ])


def short_body(text: str, shard: str, repo: str, run_url: str, limit: int = 1200) -> str:
    """公网通道用：打码 + 加取件路径 + 截断。"""
    body = "命中！私钥已打码，原文去 artifact 或邮箱取。\n\n" + redact(text.strip())
    body += artifact_hint(shard, repo, os.environ.get("GITHUB_RUN_ID", ""), run_url)
    return body if len(body) <= limit else body[:limit] + "\n...(已截断)"


# --------------------------------------------------------------------------- 通道: Resend


def resend_configured() -> bool:
    return all(os.environ.get(k) for k in RESEND_KEYS)


def send_resend(subject: str, body: str, api_key: str | None = None,
                to_list: list[str] | None = None, sender: str | None = None) -> tuple[bool, str]:
    key = api_key or os.environ.get("RESEND_API_KEY", "").strip()
    to = to_list or [x.strip() for x in os.environ.get("MAIL_TO", "").replace(";", ",").split(",") if x.strip()]
    frm = sender or (os.environ.get("MAIL_FROM") or "").strip() or "keyforge <onboarding@resend.dev>"
    if " <" not in frm:
        frm = "keyforge <%s>" % frm
    if not key or not to:
        return False, "未配置"
    payload = {"from": frm, "to": to, "subject": subject, "text": body}
    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=json.dumps(payload).encode(),
        headers={"Authorization": "Bearer " + key,
                 "Content-Type": "application/json",
                 "User-Agent": "keyforge-notify"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read(400).decode("utf-8", "replace")
        _log("resend 返回 %s %s" % (resp.status, raw[:160].replace("\n", " ")))
        return 200 <= resp.status < 300, "HTTP %s %s" % (resp.status, raw[:160])
    except Exception as exc:  # noqa: BLE001
        detail = ""
        if hasattr(exc, "read"):
            try:
                detail = exc.read(300).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                pass
        _log("resend 失败: %s: %s %s" % (type(exc).__name__, exc, detail))
        return False, "%s: %s %s" % (type(exc).__name__, exc, detail[:160])


# --------------------------------------------------------------------------- 通道: SMTP


def smtp_configured() -> bool:
    return all(os.environ.get(k) for k in SMTP_KEYS)


def send_mail(subject: str, body: str) -> tuple[bool, str]:
    if not smtp_configured():
        missing = [k for k in SMTP_KEYS if not os.environ.get(k)]
        return False, "未配置（缺 %s）" % ", ".join(missing)

    host = os.environ["SMTP_HOST"].strip()
    port_raw = os.environ.get("SMTP_PORT", "").strip()
    port = int(port_raw) if port_raw.isdigit() else (465 if "gmail" not in host else 587)
    user = os.environ["SMTP_USER"].strip()
    password = os.environ["SMTP_PASS"]
    sender = (os.environ.get("MAIL_FROM") or user).strip()
    to_list = [x.strip() for x in os.environ["MAIL_TO"].replace(";", ",").split(",") if x.strip()]

    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = Header(subject, "utf-8")
    msg["From"] = formataddr((str(Header("keyforge", "utf-8")), sender))
    msg["To"] = ", ".join(to_list)
    msg["Date"] = formatdate(localtime=True)

    use_ssl = port == 465
    _log("smtp %s:%s -> %s (%s)" % (host, port, ",".join(to_list), "SSL" if use_ssl else "STARTTLS"))
    try:
        if use_ssl:
            ctx = ssl.create_default_context()
            with smtplib.SMTP_SSL(host, port, timeout=30, context=ctx) as srv:
                srv.login(user, password)
                srv.sendmail(sender, to_list, msg.as_string())
        else:
            with smtplib.SMTP(host, port, timeout=30) as srv:
                srv.ehlo()
                srv.starttls(context=ssl.create_default_context())
                srv.login(user, password)
                srv.sendmail(sender, to_list, msg.as_string())
        return True, "已发出"
    except Exception as exc:  # noqa: BLE001 - 通知失败不该掩盖主结果
        _log("smtp 失败: %s: %s" % (type(exc).__name__, exc))
        return False, "%s: %s" % (type(exc).__name__, exc)


# --------------------------------------------------------------------------- 通道: ntfy


def ntfy_configured() -> bool:
    return bool((os.environ.get("NTFY_TOPIC") or "").strip())


def send_ntfy(title: str, body: str) -> tuple[bool, str]:
    topic = (os.environ.get("NTFY_TOPIC") or "").strip()
    if not topic:
        return False, "未配置"
    base = (os.environ.get("NTFY_URL") or "https://ntfy.sh").strip().rstrip("/")
    url = "%s/%s?priority=5&tags=rotating_light" % (base, urllib.parse.quote(topic))
    # ntfy 的 Title 头只接受 ASCII，中文标题丢正文首行
    ascii_title = re.sub(r"[^\x20-\x7E]", "", title) or "KEYFORGE HIT"
    data = (ascii_title + "\n\n" + body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={
        "Content-Type": "text/plain; charset=utf-8",
        "User-Agent": "keyforge-notify"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read(300).decode("utf-8", "replace")
        _log("ntfy 返回 %s %s" % (resp.status, raw[:120].replace("\n", " ")))
        return 200 <= resp.status < 300, "HTTP %s" % resp.status
    except Exception as exc:  # noqa: BLE001
        _log("ntfy 失败: %s: %s" % (type(exc).__name__, exc))
        return False, "%s: %s" % (type(exc).__name__, exc)


# --------------------------------------------------------------------------- 通道: Bark


def bark_configured() -> bool:
    return bool((os.environ.get("BARK_URL") or "").strip())


def send_bark(title: str, body: str) -> tuple[bool, str]:
    base = (os.environ.get("BARK_URL") or "").strip().rstrip("/")
    if not base:
        return False, "未配置"
    payload = {"title": title, "body": body, "level": "timeSensitive",
               "group": "keyforge", "icon": "https://api.day.app/icon.png"}
    req = urllib.request.Request(base, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "keyforge-notify"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read(300).decode("utf-8", "replace")
        _log("bark 返回 %s %s" % (resp.status, raw[:120].replace("\n", " ")))
        return 200 <= resp.status < 300, "HTTP %s" % resp.status
    except Exception as exc:  # noqa: BLE001
        _log("bark 失败: %s: %s" % (type(exc).__name__, exc))
        return False, "%s: %s" % (type(exc).__name__, exc)


# --------------------------------------------------------------------------- 通道: 通用 webhook


def build_webhook_request(url: str, subject: str, body: str) -> tuple[str, bytes, dict]:
    """按 URL 指纹挑 payload 格式，返回 (url, data, headers)。"""
    if "sctapi.ftqq.com" in url or "sc.ftqq.com" in url:
        data = urllib.parse.urlencode({"title": subject, "desp": body[:30000]}).encode()
        return url, data, {"Content-Type": "application/x-www-form-urlencoded"}

    if "pushplus.plus" in url:
        token = url.rstrip("/").rsplit("/", 1)[-1]
        payload = {"token": token, "title": subject, "content": body, "template": "txt"}
        return url.rsplit("/", 1)[0] + "/send", json.dumps(payload).encode(), {
            "Content-Type": "application/json"}

    if "qyapi.weixin.qq.com" in url:
        payload = {"msgtype": "text", "text": {"content": "%s\n\n%s" % (subject, body)}}
        return url, json.dumps(payload).encode(), {"Content-Type": "application/json"}

    if "oapi.dingtalk.com" in url:
        payload = {"msgtype": "markdown",
                   "markdown": {"title": subject, "text": "### %s\n\n%s\n" % (subject, body)}}
        return url, json.dumps(payload).encode(), {"Content-Type": "application/json"}

    if "api.telegram.org" in url:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        chat_id = q.get("chat_id", [""])[0]
        base = url.split("?")[0]
        payload = {"chat_id": chat_id, "text": "%s\n\n%s" % (subject, body)}
        return base, json.dumps(payload).encode(), {"Content-Type": "application/json"}

    payload = {"title": subject, "text": body, "type": "keyforge.hit"}
    return url, json.dumps(payload).encode(), {"Content-Type": "application/json"}


def webhook_configured() -> bool:
    return bool((os.environ.get("WEBHOOK_URL") or "").strip())


def send_webhook(subject: str, body: str) -> tuple[bool, str]:
    url = (os.environ.get("WEBHOOK_URL") or "").strip()
    if not url:
        return False, "未配置"
    target, data, headers = build_webhook_request(url, subject, body)
    headers.setdefault("User-Agent", "keyforge-notify")
    req = urllib.request.Request(target, data=data, headers=headers, method="POST")
    _log("webhook %s" % target.split("?")[0])
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read(400).decode("utf-8", "replace")
        ok = 200 <= resp.status < 300
        _log("webhook 返回 %s %s" % (resp.status, raw.replace("\n", " ")[:160]))
        return ok, "HTTP %s %s" % (resp.status, raw[:120])
    except Exception as exc:  # noqa: BLE001
        _log("webhook 失败: %s: %s" % (type(exc).__name__, exc))
        return False, "%s: %s" % (type(exc).__name__, exc)


# --------------------------------------------------------------------------- 编排


CHANNELS = [
    # (显示名, 配置函数, 发送函数, 是否发全文)
    ("resend-email", resend_configured, lambda s, b: send_resend(s, b), True),
    ("smtp-email", smtp_configured, send_mail, True),
    ("ntfy", ntfy_configured, send_ntfy, False),
    ("bark", bark_configured, send_bark, False),
    ("webhook", webhook_configured, send_webhook, False),
]

FOREVER_HINT = {
    "resend-email": "API Key，不过期",
    "smtp-email": "授权码，可能会过期（备用）",
    "ntfy": "无凭据，不过期",
    "bark": "设备 Key，不过期",
    "webhook": "机器人 webhook，不过期（群被删才失效）",
}


def config_status() -> list[tuple[str, bool, str]]:
    return [(name, cfg(), FOREVER_HINT.get(name, "")) for name, cfg, _, _ in CHANNELS]


def print_status() -> int:
    rows = config_status()
    print("通道配置状态")
    print("-" * 62)
    for name, ok, hint in rows:
        print("  %-14s %-6s %s" % (name, "已配" if ok else "未配", hint))
    print("-" * 62)
    active = [n for n, ok, _ in rows if ok]
    if not active:
        print("一个通道都没配。最快的一条：ntfy（手机装 App，订阅一个随机 topic，把 topic 填进 NTFY_TOPIC）")
    else:
        print("生效通道：%s" % ", ".join(active))
        if "smtp-email" in active and len(active) == 1:
            print("提示：目前只有 SMTP 一条，授权码一过期就断。建议再加 ntfy 或 resend。")
    return 0


def dispatch(subject: str, full_body: str, pub_body: str, quiet: bool = False) -> int:
    results: list[tuple[str, bool, str]] = []
    for name, is_cfg, sender, wants_full in CHANNELS:
        if not is_cfg():
            continue
        body = full_body if wants_full else pub_body
        try:
            ok, detail = sender(subject, body)
        except Exception as exc:  # noqa: BLE001
            ok, detail = False, "%s: %s" % (type(exc).__name__, exc)
        results.append((name, ok, detail))

    if not results:
        _log("没有任何通知通道配置（python deploy/notify.py --list 看怎么配）")
        return 0

    if not quiet:
        _log("发送结果：")
        for name, ok, detail in results:
            _log("  %-14s %s   %s" % (name, "OK  " if ok else "FAIL", detail))

    if any(ok for _, ok, _ in results):
        return 0
    _log("配置了通道但全部发送失败")
    return 1


def write_step_summary(results_text: str, body: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(["### 命中通知", "", results_text, "",
                                "```", body[:3000], "```", ""]))
    except Exception as exc:  # noqa: BLE001
        _log("写 step summary 失败: %s" % exc)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="命中通知（邮件 / 手机推送 / IM）")
    ap.add_argument("--file", help="found-shardN.txt，命中内容")
    ap.add_argument("--shard", default="", help="分片号")
    ap.add_argument("--test", action="store_true", help="每个已配置通道发一条测试通知")
    ap.add_argument("--list", action="store_true", help="只列出通道配置状态")
    ap.add_argument("--env-file", default="", help="KEY=VALUE 文件，可选")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)

    load_env_file(a.env_file)

    if a.list:
        return print_status()

    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    run_url = "https://github.com/%s/actions/runs/%s" % (repo, run_id) if run_id and repo else ""
    shard = a.shard or os.environ.get("SHARD", "")

    if a.test:
        subject = "【keyforge 测试】通知通道可用"
        full = ("这是一条测试通知。\n\n"
                "收到说明配置正确，真正命中时会用同样通道通知你。\n"
                "本通道发送全文；ntfy / Bark / webhook 类通道在真实命中时只发打码摘要。\n\n"
                "仓库      : %s\n时间(UTC) : %s\n"
                % (repo or "-", time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())))
        pub = ("测试通知：通道可用。\n\n真实命中时此处只显示打码摘要 + artifact 取件路径。\n\n"
               "仓库: %s\n时间(UTC): %s"
               % (repo or "-", time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())))
    else:
        text = ""
        if a.file and os.path.exists(a.file):
            with open(a.file, encoding="utf-8", errors="replace") as fh:
                text = fh.read().strip()
        if not text:
            _log("没有命中内容，不发送")
            return 0
        subject = build_subject(shard, run_url)
        full = build_body(text, shard, repo, run_url)
        pub = short_body(text, shard, repo, run_url)

    if not a.quiet:
        _log("标题: " + subject)

    code = dispatch(subject, full, pub, a.quiet)
    if not a.test:
        write_step_summary("各通道结果见上方 Run 日志中的 `[notify]` 行。", full)
    return code


if __name__ == "__main__":
    sys.exit(main())
