#!/usr/bin/env python3
"""収集が古いときだけ daily-pipeline.yml を workflow_dispatch で補う（フェイルソフト）。

背景: GitHub の schedule 実行は間引かれる（2026-12-02〜15 の実測で設計 12 回/日に対し
1〜4 回/日）。schedule だけに頼ると証跡が欠け、予報が出せない日が生じる。

先見性（M5）との関係: ここで行うのは『予報を発行する前の』収集であり、取得時刻は
発行時刻より前に残る。予報時刻に取り直して過去の証跡を置き換えることはしない
（workflow は追記のみ・既存の取得証跡は書き換わらない）。

終了コードは常に 0。失敗しても日次パイプラインは続行し、理由を標準出力へ残す。
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
from datetime import datetime, timezone

WORKFLOW = "daily-pipeline.yml"
COLLECT_PREFIX = "collect:"


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120)


def latest_collect_epoch(ref: str) -> int | None:
    """ref 上で最新の収集コミット時刻（epoch 秒）。無ければ None。"""
    out = run(["git", "log", ref, "-1", "--format=%ct", f"--grep=^{COLLECT_PREFIX}"])
    text = out.stdout.strip()
    return int(text) if out.returncode == 0 and text.isdigit() else None


def is_stale(last_epoch: int | None, now_epoch: float, max_age_hours: float) -> bool:
    """最終収集が無い、または max_age_hours より古ければ True。"""
    if last_epoch is None:
        return True
    return (now_epoch - last_epoch) > max_age_hours * 3600


def dispatch_and_wait(repo: str, ref: str, timeout_s: int) -> str:
    before = {r for r in _run_ids(repo)}
    res = run(["gh", "api", "-X", "POST",
               f"repos/{repo}/actions/workflows/{WORKFLOW}/dispatches", "-f", f"ref={ref}"])
    if res.returncode != 0:
        return f"dispatch_failed: {res.stderr.strip()[:200]}"
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        time.sleep(15)
        new = [r for r in _run_ids(repo, with_state=True) if r[0] not in before]
        for run_id, status, conclusion in new:
            if status == "completed":
                return f"completed:{conclusion}"
    return "timeout"


def _run_ids(repo: str, with_state: bool = False):
    out = run(["gh", "api",
               f"repos/{repo}/actions/workflows/{WORKFLOW}/runs?event=workflow_dispatch&per_page=5",
               "--jq", '.workflow_runs[]|[.id,.status,.conclusion]|@tsv'])
    for line in out.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            yield (parts[0], parts[1], parts[2]) if with_state else parts[0]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default="01rabbit/pythia")
    ap.add_argument("--ref", default="main")
    ap.add_argument("--max-age-hours", type=float, default=6.0)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--check-only", action="store_true", help="判定だけ行い dispatch しない")
    args = ap.parse_args()

    fetch = run(["git", "fetch", "-q", "origin", args.ref])
    if fetch.returncode != 0:
        print(f"[ensure_collection] fetch_failed: {fetch.stderr.strip()[:200]}（続行）")
        return 0
    last = latest_collect_epoch(f"origin/{args.ref}")
    stale = is_stale(last, datetime.now(timezone.utc).timestamp(), args.max_age_hours)
    age = "none" if last is None else f"{(time.time() - last) / 3600:.1f}h"
    print(f"[ensure_collection] last_collect_age={age} stale={stale}")
    if not stale or args.check_only:
        return 0
    result = dispatch_and_wait(args.repo, args.ref, args.timeout)
    print(f"[ensure_collection] dispatch={result}")
    if result.startswith("completed:success"):
        run(["git", "pull", "-q", "--ff-only", "origin", args.ref])
    return 0


if __name__ == "__main__":
    sys.exit(main())
