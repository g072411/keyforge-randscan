#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""命中通知：把 found-shardN.txt 的内容推到邮箱 / IM。

只用标准库，云端（GitHub Actions）和本机都能跑。

用法::

    python deploy/notify.py --file found-shard0.txt --shard 0
    python deploy/notify.py --test            # 只验证配置能否发出
    python deploy/notify.py --test --env-file notify.env

环境变量（缺哪个就跳过哪个通道，全部缺失时只打印提示，不算失败）::

    邮箱（SMTP）
        MAIL_TO      收件人，多个用逗号分隔
        SMTP_HOST    如 smtp.qq.com / smtp.163.com / smtp.gmail.com
        SMTP_PORT    465(SSL) / 587(STARTTLS)，留空按 465 处理
        SMTP_USER    登录账号（通常等于发件邮箱）
        SMTP_PASS    授权码 / 应用专用密码（不是登录密码）
        MAIL_FROM    发件人，留空则用 SMTP_USER

    IM 推送（任选其一，命中时一起发）
        WEBHOOK_URL  Server酱 / PushPlus / 企业微信机器人 / 钉钉机器人 / Telegram / 通用 JSON

退出码：0 = 通知已发或无需发送；1 = 配置了但发送失败。
"""

from __future__ import annotations

import argparse
import json
import os
import smtplib
import ssl
import sys
import time
import urllib.parse
import urllib.request
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate

MAIL_KEYS = ("MAIL_TO", "SMTP_HOST", "SMTP_USER", "SMTP_PASS")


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


def build_subject(shard: str, run_url: str) -> str:
    tag = "shard" + shard if shard not in ("", "-1") else "本地"
    return "【keyforge 命中】%s 找到匹配私钥" % tag


def build_body(text: str, shard: str, run_url: str, repo: str) -> str:
    lines = [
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
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------- 邮件


def smtp_configured() -> bool:
    return all(os.environ.get(k) for k in MAIL_KEYS)


def send_mail(subject: str, body: str) -> bool:
    if not smtp_configured():
        missing = [k for k in MAIL_KEYS if not os.environ.get(k)]
        _log("邮件未配置，跳过（缺 %s）" % ", ".join(missing))
        return False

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
    _log("发邮件 %s:%s -> %s (%s)" % (host, port, ",".join(to_list), "SSL" if use_ssl else "STARTTLS"))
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
        _log("邮件已发出")
        return True
    except Exception as exc:  # noqa: BLE001 - 通知失败不该掩盖主结果
        _log("邮件发送失败: %s: %s" % (type(exc).__name__, exc))
        return False


# --------------------------------------------------------------------------- IM 推送


def build_webhook_request(url: str, subject: str, body: str) -> tuple[str, bytes, dict]:
    """按 URL 指纹挑 payload 格式，返回 (url, data, headers)。"""
    short = body if len(body) <= 900 else body[:900] + "\n...(已截断)"

    if "sctapi.ftqq.com" in url or "sc.ftqq.com" in url:
        data = urllib.parse.urlencode({"title": subject, "desp": body[:30000]}).encode()
        return url, data, {"Content-Type": "application/x-www-form-urlencoded"}

    if "pushplus.plus" in url:
        token = url.rstrip("/").rsplit("/", 1)[-1]
        payload = {"token": token, "title": subject, "content": body, "template": "txt"}
        return url.rsplit("/", 1)[0] + "/send", json.dumps(payload).encode(), {
            "Content-Type": "application/json"}

    if "qyapi.weixin.qq.com" in url:
        payload = {"msgtype": "markdown", "markdown": {"content": "**%s**\n\n%s" % (subject, short)}}
        return url, json.dumps(payload).encode(), {"Content-Type": "application/json"}

    if "oapi.dingtalk.com" in url:
        payload = {"msgtype": "markdown", "markdown": {"title": subject, "text": "### %s\n\n%s\n" % (subject, short)}}
        return url, json.dumps(payload).encode(), {"Content-Type": "application/json"}

    if "api.telegram.org" in url:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        chat_id = q.get("chat_id", [""])[0]
        base = url.split("?")[0]
        payload = {"chat_id": chat_id, "text": "%s\n\n%s" % (subject, short)}
        return base, json.dumps(payload).encode(), {"Content-Type": "application/json"}

    payload = {"title": subject, "text": body, "type": "keyforge.hit"}
    return url, json.dumps(payload).encode(), {"Content-Type": "application/json"}


def send_webhook(subject: str, body: str) -> bool:
    url = (os.environ.get("WEBHOOK_URL") or "").strip()
    if not url:
        _log("WEBHOOK_URL 未配置，跳过")
        return False
    target, data, headers = build_webhook_request(url, subject, body)
    headers.setdefault("User-Agent", "keyforge-notify")
    req = urllib.request.Request(target, data=data, headers=headers, method="POST")
    _log("推送 webhook %s" % target.split("?")[0])
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read(400).decode("utf-8", "replace")
        _log("webhook 返回 %s %s" % (resp.status, raw.replace("\n", " ")[:200]))
        return 200 <= resp.status < 300
    except Exception as exc:  # noqa: BLE001
        _log("webhook 失败: %s: %s" % (type(exc).__name__, exc))
        return False


# --------------------------------------------------------------------------- 主流程


def write_step_summary(text: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text)
    except Exception as exc:  # noqa: BLE001
        _log("写 step summary 失败: %s" % exc)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="命中通知（邮件 / webhook）")
    ap.add_argument("--file", help="found-shardN.txt，命中内容")
    ap.add_argument("--shard", default="", help="分片号")
    ap.add_argument("--test", action="store_true", help="发一条测试通知验证配置")
    ap.add_argument("--env-file", default="", help="KEY=VALUE 文件，可选")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)

    load_env_file(a.env_file)

    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run_url = ""
    if os.environ.get("GITHUB_RUN_ID") and repo:
        run_url = "https://github.com/%s/actions/runs/%s" % (repo, os.environ["GITHUB_RUN_ID"])
    shard = a.shard or os.environ.get("SHARD", "")

    if a.test:
        subject = "【keyforge 测试】通知通道可用"
        body = ("这是一条测试通知。\n\n"
                "收到说明配置正确，真正命中时会用同样通道通知你。\n\n"
                "仓库      : %s\n时间(UTC) : %s\n" % (repo or "-",
                                                time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())))
    else:
        text = ""
        if a.file and os.path.exists(a.file):
            with open(a.file, encoding="utf-8", errors="replace") as fh:
                text = fh.read().strip()
        if not text:
            _log("没有命中内容，不发送")
            return 0
        subject = build_subject(shard, run_url)
        body = build_body(text, shard, run_url, repo)

    if not a.quiet:
        _log("标题: " + subject)
        if a.test:
            _log("内容长度 %d 字节" % len(body))

    mail_ok = send_mail(subject, body)
    hook_ok = send_webhook(subject, body)

    if not (mail_ok or hook_ok):
        if not smtp_configured() and not (os.environ.get("WEBHOOK_URL") or "").strip():
            _log("没有任何通知通道配置（见文件头注释），本次只打印到日志")
            if not a.test:
                print("\n" + "=" * 60)
                print(subject)
                print("=" * 60)
                print(body)
                print("=" * 60 + "\n")
            return 0
        _log("配置了通道但全部发送失败")
        return 1

    summary = ["### 命中通知", "", "- 邮件: %s" % ("已发" if mail_ok else "未发"),
               "- webhook: %s" % ("已发" if hook_ok else "未发"), "",
               "```", body[:3000], "```", ""]
    write_step_summary("\n".join(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
