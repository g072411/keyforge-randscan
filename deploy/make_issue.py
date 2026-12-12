#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""命中时开一个 issue 当兜底提醒。

为什么要它：GitHub 对「workflow 失败 / 新 issue」都会给仓库所有者发通知邮件，
这条路径**不需要任何 SMTP 配置**，所以即使邮箱 secret 忘了填，也不会漏掉命中。

安全约束：issue 在公开仓库里对所有人可见，因此**绝不写入私钥原文**，
只写分片号、运行链接，以及"去哪里取密钥"。

用法::

    GITHUB_TOKEN=xxx GITHUB_REPOSITORY=owner/repo \\
        python deploy/make_issue.py --shard 2
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request


def build_body(shard: str) -> str:
    repo = os.environ.get("GITHUB_REPOSITORY", "owner/repo")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    run_url = "https://github.com/%s/actions/runs/%s" % (repo, run_id) if run_id else "-"
    return "\n".join([
        "分片 **shard%s** 找到匹配私钥。" % shard,
        "",
        "- 运行：%s" % run_url,
        "- artifact：本次运行的 `found-%s-%s`" % (shard, run_id),
        "",
        "**私钥原文不在本 issue，也不在仓库任何分支里。** 公开仓库里贴出私钥等于直接送人。",
        "原文只在两处：",
        "",
        "1. 你配置的邮箱 / IM 通知（`MAIL_TO` / `WEBHOOK_URL`）",
        "2. 本批次 artifact，30 天后自动删除",
        "",
        "拿到之后：立刻 `Actions → Disable workflow`，然后删掉 artifact 和这个 issue。",
    ])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="命中时创建提醒 issue（不含私钥）")
    ap.add_argument("--shard", default="")
    ap.add_argument("--title", default="")
    ap.add_argument("--dry-run", action="store_true", help="只打印将提交的内容")
    a = ap.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    title = a.title or "命中：shard%s 找到匹配私钥（内容不在此处）" % (a.shard or "?")
    body = build_body(a.shard or "?")

    if a.dry_run or not token or not repo:
        missing = [k for k, v in (("GITHUB_TOKEN", token), ("GITHUB_REPOSITORY", repo)) if not v]
        print("[issue] 跳过（%s）" % ("dry-run" if a.dry_run else "缺 " + ", ".join(missing)))
        print("  标题:", title)
        print("  正文首行:", body.splitlines()[0])
        return 0

    req = urllib.request.Request(
        "https://api.github.com/repos/%s/issues" % repo,
        data=json.dumps({"title": title, "body": body}).encode(),
        headers={"Authorization": "Bearer " + token,
                 "Accept": "application/vnd.github+json",
                 "User-Agent": "keyforge",
                 "Content-Type": "application/json"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            print("[issue] 已创建 %s" % json.loads(r.read().decode()).get("html_url"))
        return 0
    except Exception as exc:  # noqa: BLE001
        print("[issue] 创建失败: %s: %s" % (type(exc).__name__, exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
