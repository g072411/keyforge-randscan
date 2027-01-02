#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把本分片账本推成 ledger-N 分支的"单提交"快照（force 覆盖，历史恒为 1 个提交）。

为什么不用 git push 整条 ledgers 分支
------------------------------------
1. 旧做法每轮在 ledgers 分支上追加一个含 4×100MB sqlite 的提交；现在 sqlite 超过
   GitHub 单文件 100 MB 上限，push 直接被 pre-receive hook 拒（GH001）。换成
   ledger_pack 的 ~9MB 紧凑格式后，从根上解决上限问题。
2. 就算体积小了，每班追加 400MB blob 也会让仓库无界膨胀。改成每分片一条分支、
   每次用 Git Data API 造一个 **无父提交** 的 commit 然后 PATCH ref 强制指过去：
   分支永远只有 1 个提交、4 个文件，仓库体积不随运行次数增长。
3. 每条分支只有对应的 shard 作业会写（workflow 里 concurrency 按分片隔离），
   不存在跨分片互相覆盖。

用法::

    # 扫描中途的 checkpoint（失败只告警，不算错）
    python deploy/ledger_push.py --store .keyforge_windows/coverage-shard0.sqlite3 --shard 0

    # 收尾提交（必须成功；命中时顺带写入不含私钥的 HIT 标记）
    python deploy/ledger_push.py --store ... --shard 0 --hit-file found-shard0.txt --strict

    python deploy/ledger_push.py --store ... --shard 0 --dry-run   # 只打包不发网络

需要环境变量：GITHUB_TOKEN、GITHUB_REPOSITORY（Actions 自带）。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ledger_pack  # noqa: E402

API = "https://api.github.com"
BIN_DIR = ".keyforge_windows"


def log(msg: str) -> None:
    print("[ledger_push] " + msg, flush=True)


def git_blob_sha(data: bytes) -> str:
    h = hashlib.sha1()
    h.update(b"blob %d\0" % len(data))
    h.update(data)
    return h.hexdigest()


class GitHub:
    def __init__(self, token: str, repo: str):
        self.token = token
        self.repo = repo

    def call(self, method: str, path: str, payload: dict | None = None,
             ok: tuple[int, ...] = (200, 201)) -> tuple[int, dict]:
        url = API + path
        data = json.dumps(payload).encode() if payload is not None else None
        last_err: Exception | None = None
        for attempt in range(4):
            req = urllib.request.Request(url, data=data, method=method, headers={
                "Authorization": "Bearer " + self.token,
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "keyforge-ledger-push",
                "Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=90) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                    status = resp.status
                    return status, (json.loads(raw) if raw.strip() else {})
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8", "replace")
                try:
                    body = json.loads(raw)
                except Exception:  # noqa: BLE001
                    body = {"message": raw[:300]}
                if exc.code >= 500 or exc.code == 429:
                    last_err = RuntimeError("HTTP %s %s" % (exc.code, body.get("message")))
                    time.sleep(2 + 2 * attempt)
                    continue
                return exc.code, body
            except Exception as exc:  # noqa: BLE001 - 网络抖动重试
                last_err = exc
                time.sleep(2 + 2 * attempt)
        raise RuntimeError("API 不可用：%s" % last_err)

    # -- 便捷封装 ----------------------------------------------------------
    def ref_sha(self, branch: str) -> str | None:
        st, body = self.call("GET", "/repos/%s/git/ref/heads/%s" % (self.repo, branch),
                             ok=(200,))
        if st == 200:
            return body.get("object", {}).get("sha")
        if st == 404:
            return None
        raise RuntimeError("取分支 %s 失败: %s %s" % (branch, st, body.get("message")))

    def content_sha(self, branch: str, path: str) -> str | None:
        q = urllib.parse.quote(path)
        st, body = self.call("GET", "/repos/%s/contents/%s?ref=%s"
                             % (self.repo, q, urllib.parse.quote(branch)), ok=(200,))
        if st == 200 and isinstance(body, dict):
            return body.get("sha")
        return None

    def create_blob(self, data: bytes) -> str:
        st, body = self.call("POST", "/repos/%s/git/blobs" % self.repo,
                             {"content": base64.b64encode(data).decode("ascii"),
                              "encoding": "base64"})
        if st not in (200, 201) or "sha" not in body:
            raise RuntimeError("建 blob 失败: %s %s" % (st, body.get("message")))
        return body["sha"]

    def create_tree(self, entries: list[dict]) -> str:
        st, body = self.call("POST", "/repos/%s/git/trees" % self.repo, {"tree": entries})
        if st not in (200, 201) or "sha" not in body:
            raise RuntimeError("建 tree 失败: %s %s" % (st, body.get("message")))
        return body["sha"]

    def create_commit(self, message: str, tree_sha: str) -> str:
        st, body = self.call("POST", "/repos/%s/git/commits" % self.repo,
                             {"message": message, "tree": tree_sha, "parents": []})
        if st not in (200, 201) or "sha" not in body:
            raise RuntimeError("建 commit 失败: %s %s" % (st, body.get("message")))
        return body["sha"]

    def force_ref(self, branch: str, commit_sha: str, exists: bool) -> None:
        if exists:
            st, body = self.call("PATCH", "/repos/%s/git/refs/heads/%s"
                                 % (self.repo, branch), {"sha": commit_sha, "force": True})
            if st != 200:
                raise RuntimeError("更新分支 %s 失败: %s %s" % (branch, st, body.get("message")))
        else:
            st, body = self.call("POST", "/repos/%s/git/refs" % self.repo,
                                 {"ref": "refs/heads/" + branch, "sha": commit_sha})
            if st not in (200, 201):
                raise RuntimeError("创建分支 %s 失败: %s %s" % (branch, st, body.get("message")))


def build_hit_marker(shard: str) -> str:
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    return ("hit at %s  run=%s  shard=%s\n私钥原文不写入仓库，见邮件通知与 artifact\n"
            % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), run_id, shard))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="把账本快照推到 ledger-N 分支")
    ap.add_argument("--store", required=True, help="本地 sqlite 账本路径")
    ap.add_argument("--shard", required=True, help="分片号")
    ap.add_argument("--hit-file", default="", help="命中文件，非空时写入不含私钥的 HIT 标记")
    ap.add_argument("--strict", action="store_true", help="失败时返回非 0（收尾提交用）")
    ap.add_argument("--dry-run", action="store_true", help="只打包打印，不联网")
    ap.add_argument("--chunk-seconds", type=int, default=0, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)

    shard = str(a.shard)
    branch = "ledger-%s" % shard
    bin_path = "%s/coverage-shard%s.bin" % (BIN_DIR, shard)
    hit_name = "HIT-shard%s.txt" % shard

    if not os.path.exists(a.store) or os.path.getsize(a.store) == 0:
        log("账本不存在或为空，跳过（%s）" % a.store)
        return 0

    blob = ledger_pack.pack_sqlite(a.store)
    files: list[tuple[str, bytes]] = [(bin_path, blob)]
    if a.hit_file and os.path.exists(a.hit_file) and os.path.getsize(a.hit_file) > 0:
        files.append((hit_name, build_hit_marker(shard).encode("utf-8")))

    log("打包完成：%d 行数据 -> %.2f MB 紧凑账本" %
        (sum(len(v) for v in ledger_pack.read_sqlite(a.store).values()), len(blob) / 1e6))

    if a.dry_run:
        for path, data in files:
            log("  [dry-run] %s  %.2f MB  blob=%s" % (path, len(data) / 1e6, git_blob_sha(data)[:12]))
        return 0

    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not token or not repo:
        msg = "缺 GITHUB_TOKEN / GITHUB_REPOSITORY，无法推送"
        log(msg)
        return 1 if a.strict else 0

    try:
        gh = GitHub(token, repo)
        exists = gh.ref_sha(branch) is not None

        remote_sha = {path: gh.content_sha(branch, path) for path, _ in files}
        if all(remote_sha[path] == git_blob_sha(data) for path, data in files):
            log("分支 %s 已是最新，跳过推送" % branch)
            return 0

        # 建 blob（内容 sha 相同的不必重传）→ 目录 tree → 根 tree → 无父 commit
        blob_shas: list[tuple[str, str]] = []
        for path, data in files:
            sha = remote_sha.get(path)
            if sha != git_blob_sha(data):
                sha = gh.create_blob(data)
            blob_shas.append((path, sha))

        root_entries: list[dict] = []
        dir_entries: dict[str, list[dict]] = {}
        for path, sha in blob_shas:
            d, _, name = path.rpartition("/")
            entry = {"path": name, "mode": "100644", "type": "blob", "sha": sha}
            if d:
                dir_entries.setdefault(d, []).append(entry)
            else:
                root_entries.append(entry)
        for d, entries in dir_entries.items():
            dir_sha = gh.create_tree(entries)
            root_entries.append({"path": d, "mode": "040000", "type": "tree", "sha": dir_sha})
        root_sha = gh.create_tree(root_entries)

        run_id = os.environ.get("GITHUB_RUN_ID", "")
        head = "ledger shard%s %s" % (shard, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        if a.hit_file and any(p == hit_name for p, _ in files):
            head = "HIT shard%s %s" % (shard, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        msg = "%s run=%s" % (head, run_id) if run_id else head
        commit_sha = gh.create_commit(msg, root_sha)
        gh.force_ref(branch, commit_sha, exists)
        log("已推送 %s @ %s（%.2f MB, 单提交孤儿，历史恒为 1）"
            % (branch, commit_sha[:10], len(blob) / 1e6))
        return 0
    except Exception as exc:  # noqa: BLE001
        log("推送失败：%s: %s" % (type(exc).__name__, exc))
        return 1 if a.strict else 0


if __name__ == "__main__":
    sys.exit(main())
