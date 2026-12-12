#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一次性把通知通道的凭据写进 GitHub Actions Secrets。

为什么需要它：网页上一个个点 "New repository secret" 十几次，还要手动加密粘贴，
小白最容易在这一步放弃。这个脚本读本地 KEY=VALUE 文件，用仓库公钥做 NaCl
SealedBox 加密后批量 PUT，一次搞定，重复执行会覆盖同名 secret。

依赖：pip install pynacl    （只有本脚本需要，云端 notify.py 纯标准库）

用法::

    # 1) 先看要写哪些（不联网，检查文件格式）
    python deploy/set_secrets.py --from-file notify.env --dry-run

    # 2) 真正写入（令牌从环境变量读，别写进文件）
    export GITHUB_TOKEN=ghp_xxx
    python deploy/set_secrets.py --from-file notify.env

    # 3) 看仓库现有哪些 secret 名字（不含值）
    python deploy/set_secrets.py --check

令牌权限：classic token 勾 repo；fine-grained token 给
Repository secrets: Read and write。

退出码：0 成功；1 有失败项。
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"

# 允许写入的 secret 白名单：防止手滑把私钥之类的东西当 secret 传上去
ALLOWED = {
    "RESEND_API_KEY", "MAIL_TO", "MAIL_FROM",
    "NTFY_TOPIC", "NTFY_URL", "BARK_URL",
    "WEBHOOK_URL",
    "SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS",
}


def log(msg: str) -> None:
    print("[secrets] " + msg, flush=True)


def api(method: str, path: str, token: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        API + path, data=data, method=method,
        headers={"Authorization": "Bearer " + token,
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28",
                 "User-Agent": "keyforge-secrets",
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:  # noqa: BLE001
            body = {"message": raw[:300]}
        return e.code, body


def parse_file(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if not k:
                continue
            if k not in ALLOWED:
                log("跳过第 %d 行：%s 不在白名单（避免误传不该传的东西）" % (lineno, k))
                continue
            if not v:
                continue
            out[k] = v
    return out


def get_repo_key(repo: str, token: str) -> str:
    status, body = api("GET", "/repos/%s/actions/secrets/public-key" % repo, token)
    if status != 200:
        raise SystemExit("[secrets] 取仓库公钥失败 %s: %s" % (status, body.get("message")))
    return body["key"], body["key_id"]


def encrypt(public_key: str, value: str) -> str:
    from nacl import encoding, public  # 延迟导入，--dry-run 不需要
    pk = public.PublicKey(public_key.encode(), encoding.Base64Encoder())
    sealed = public.SealedBox(pk).encrypt(value.encode("utf-8"))
    return base64.b64encode(sealed).decode("ascii")


def wait_visible(repo: str, token: str, expect: dict[str, str], timeout: float = 30.0) -> list[str]:
    """PUT 之后立即 GET 可能还是旧快照（GitHub 有缓存），轮询直到全部可见。"""
    import time
    deadline = time.time() + timeout
    seen: set[str] = set()
    while time.time() < deadline:
        status, body = api("GET", "/repos/%s/actions/secrets?per_page=100" % repo, token)
        if status == 200:
            seen = {s["name"] for s in body.get("secrets", [])}
            if set(expect) <= seen:
                return []
        time.sleep(2)
    return sorted(set(expect) - seen)


def resolve_repo(arg: str | None) -> str:
    if arg:
        return arg
    if os.environ.get("GITHUB_REPOSITORY"):
        return os.environ["GITHUB_REPOSITORY"]
    try:
        import subprocess
        url = subprocess.check_output(["git", "remote", "get-url", "origin"],
                                      text=True, stderr=subprocess.DEVNULL).strip()
        if url.startswith("git@"):
            return url.split(":", 1)[1].rsplit(".git", 1)[0]
        return url.split("github.com/", 1)[1].rsplit(".git", 1)[0]
    except Exception:  # noqa: BLE001
        raise SystemExit("[secrets] 认不出仓库，请加 --repo owner/name")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="批量写入 GitHub Actions Secrets")
    ap.add_argument("--from-file", default="notify.env", help="KEY=VALUE 文件")
    ap.add_argument("--repo", default="", help="owner/name，默认取 origin")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--check", action="store_true", help="只列出仓库已有 secret 名字")
    a = ap.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    repo = resolve_repo(a.repo or None)

    if a.check:
        if not token:
            raise SystemExit("[secrets] 需要 GITHUB_TOKEN")
        status, body = api("GET", "/repos/%s/actions/secrets?per_page=100" % repo, token)
        if status != 200:
            raise SystemExit("[secrets] %s: %s" % (status, body.get("message")))
        names = sorted(s["name"] for s in body.get("secrets", []))
        log("%s 现有 %d 个 secret:" % (repo, len(names)))
        for n in names:
            print("  - " + n)
        return 0

    if not os.path.exists(a.from_file):
        raise SystemExit("[secrets] 找不到 %s（可从 deploy/notify.env.sample 复制）" % a.from_file)
    values = parse_file(a.from_file)
    if not values:
        raise SystemExit("[secrets] %s 里没有可写入的项" % a.from_file)

    log("仓库 %s，待写入 %d 项：%s" % (repo, len(values), ", ".join(sorted(values))))
    if a.dry_run:
        for k, v in sorted(values.items()):
            masked = v[:3] + "*" * max(1, len(v) - 5) + v[-2:] if len(v) > 8 else "***"
            print("  %-14s = %s" % (k, masked))
        log("dry-run 结束，没有联网写入")
        return 0

    if not token:
        raise SystemExit("[secrets] 需要环境变量 GITHUB_TOKEN（classic 勾 repo / fine-grained 给 Secrets 读写）")

    key, key_id = get_repo_key(repo, token)
    failed: list[str] = []
    for k, v in sorted(values.items()):
        status, body = api("PUT", "/repos/%s/actions/secrets/%s" % (repo, k), token,
                           {"encrypted_value": encrypt(key, v), "key_id": key_id})
        if status in (201, 204):
            log("  写入 %-14s OK" % k)
        else:
            log("  写入 %-14s 失败 %s: %s" % (k, status, body.get("message")))
            failed.append(k)

    if failed:
        log("失败项：%s" % ", ".join(failed))
        return 1

    missing = wait_visible(repo, token, values)
    if missing:
        log("已提交但暂未在列表可见（GitHub 缓存，通常几分钟内出现）：%s" % ", ".join(missing))
    else:
        log("全部 %d 项已生效" % len(values))
        log("下一步：Actions → randscan → Run workflow → notify_test=1，验证每个通道都收到")
    return 0


if __name__ == "__main__":
    sys.exit(main())
