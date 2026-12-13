#!/usr/bin/env python3
"""E4 バスケット予報の shadow 台帳（Issue #284 提案1）。発行はしない・主指標に算入しない。

予報単位: 『発行日 D 時点で KEV 収載から 7 日以内かつ PoC 未公開の CVE の集合（バスケット）』。
的中条件（事前固定・緩和しない）: バスケットのうち 1 件以上で、初出 PoC（Exploit-DB / PoC-in-GitHub / Metasploit）の
日付が (D, D+7] に入る。バスケットは発行時点で凍結し台帳にハッシュで残す。発行済み台帳は書き換えない（同日再発行は拒否）。

  issue --date D   : 台帳 forecaster/candidates/e4-basket/D.json を作る
  score            : D+14 以降（PoC ソースの反映遅れ 7 日を見込む）の台帳を採点し集計を表示（台帳は書き換えない）

★poc-hazard-stats.json の値は p_channel に自動代入しない。ここでの集計は shadow の前向き標本を作るためのもの。
"""
import argparse, glob, gzip, hashlib, json, os, sys, datetime as dt
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_poc_hazard_stats as P  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTDIR = os.path.join(ROOT, "forecaster", "candidates", "e4-basket")
HORIZON, RECENCY, SCORE_LAG = 7, 7, 14


def latest_kev():
    best = None
    for p in glob.glob(os.path.join(ROOT, "forecaster/evidence/snapshots/kev/**/*.json.gz"), recursive=True):
        d = json.load(gzip.open(p))
        if best is None or d.get("dateReleased", "") > best[0]:
            best = (d.get("dateReleased", ""), d)
    return best[1]


def first_poc(cves, cache):
    edb = P.parse_exploitdb(P._fetch_bytes(P.EXPLOITDB_CSV_URL, cache, "files_exploits.csv").decode("utf-8", "replace"))
    gh_index = P.parse_poc_github_index(P._fetch_bytes(P.POC_GITHUB_INDEX_URL, cache, "poc-in-github-README.md").decode("utf-8", "replace"))
    msf = P.parse_metasploit(json.loads(P._fetch_bytes(P.METASPLOIT_META_URL, cache, "modules_metadata_base.json")))

    def one(c):
        y = P._cve_year(c)
        if not y or c not in gh_index:
            return c, None
        try:
            blob = P._fetch_bytes(P.POC_GITHUB_CVE_URL.format(year=y, cve=c), cache, os.path.join("poc-in-github", f"{c}.json"), timeout=60)
            return c, P.parse_poc_github_cve(blob.decode("utf-8", "replace"))
        except Exception:
            return c, None
    with ThreadPoolExecutor(max_workers=8) as ex:
        gh = {c: d for c, d in ex.map(one, sorted(cves)) if d}
    return {c: v for c, v in P.combine_first_poc(edb, gh, msf, include_msf=True).items() if c in cves}


def digest(doc):
    body = {k: v for k, v in doc.items() if k != "ledger_sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def cmd_issue(a):
    D = dt.date.fromisoformat(a.date)
    path = os.path.join(OUTDIR, f"{D}.json")
    if os.path.exists(path):
        raise SystemExit(f"発行済みの台帳は書き換えない: {path}")
    kev = latest_kev()
    added = P.kev_first_added(kev)
    pool = {c for c, d in added.items() if D - dt.timedelta(days=RECENCY) <= dt.date.fromisoformat(d) <= D}
    poc = first_poc(pool, a.cache_dir)
    basket, existing = [], 0
    for c in sorted(pool):
        if c in poc and dt.date.fromisoformat(poc[c]["date"]) <= D:
            existing += 1
            continue
        basket.append({"cve_id": c, "kev_date_added": added[c]})
    doc = {"_schema_version": "1.0", "mode": "shadow", "forecast_date": str(D),
           "issued_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "kev_catalog_date_released": kev.get("dateReleased"),
           "hit_criteria": f"basket のうち 1 件以上で初出 PoC（Exploit-DB/PoC-in-GitHub/Metasploit）の日付が {D + dt.timedelta(days=1)}〜{D + dt.timedelta(days=HORIZON)} に入る。事前固定・緩和しない（原則D）。",
           "horizon_days": HORIZON, "score_not_before": str(D + dt.timedelta(days=SCORE_LAG)),
           "excluded_poc_already_public": existing, "basket_size": len(basket), "basket": basket,
           "counts_toward_primary_metrics": False}
    doc["ledger_sha256"] = digest(doc)
    os.makedirs(OUTDIR, exist_ok=True)
    json.dump(doc, open(path, "w"), ensure_ascii=False, indent=2)
    open(path, "a").write("\n")
    print(f"発行(shadow): {path} basket={len(basket)} 除外(PoC既存)={existing}")


def cmd_score(a):
    today = dt.date.today()
    rows = []
    for p in sorted(glob.glob(os.path.join(OUTDIR, "*.json"))):
        doc = json.load(open(p))
        if digest(doc) != doc["ledger_sha256"]:
            print(f"[E] ハッシュ不一致: {p}"); continue
        D = dt.date.fromisoformat(doc["forecast_date"])
        if today < dt.date.fromisoformat(doc["score_not_before"]):
            rows.append((str(D), "pending", None)); continue
        poc = first_poc({b["cve_id"] for b in doc["basket"]}, a.cache_dir)
        n = sum(1 for c, v in poc.items() if D < dt.date.fromisoformat(v["date"]) <= D + dt.timedelta(days=HORIZON))
        rows.append((str(D), "hit" if n else "miss", n))
    for r in rows:
        print(r)
    done = [r for r in rows if r[1] in ("hit", "miss")]
    print(f"採点済み {len(done)} / hit {sum(r[1]=='hit' for r in done)}（窓は重なるため独立標本は ÷{HORIZON}）")


ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("cmd", choices=["issue", "score"])
ap.add_argument("--date")
ap.add_argument("--cache-dir")
a = ap.parse_args()
cmd_issue(a) if a.cmd == "issue" else cmd_score(a)
