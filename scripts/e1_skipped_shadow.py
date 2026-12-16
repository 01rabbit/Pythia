#!/usr/bin/env python3
"""見送った E1 候補の shadow 台帳（Issue #319 提案1）。発行しない・主指標に算入しない。

候補: 観測日 D の observations で exploitation_stage が active_exploitation / limited_exploitation、
D 時点で KEV 未収載、かつ当日の予報サイドカー（forecasts/daily/D.json）で E1 予報として発行されていない CVE。
的中条件（事前固定・緩和しない）: KEV の dateAdded が (D, D+3]（fast_72h）または (D, D+7]（slow_7d）に入る。
台帳は発行時点で凍結しハッシュを付ける。発行済みは書き換えない。

  issue --date D : forecaster/candidates/e1-skipped/D.json を作る（KEV は D 時点で取得済みの最新スナップショット）
  score          : 窓が満了した台帳を最新 KEV スナップショットで採点し集計を表示（台帳は書き換えない）

見送った候補の事後的中率が発行済み予報より高ければ、発行条件が保守的すぎる証拠になる（発行済みと同じ母集団として
扱わない・見送り理由のばらつきがあるため単純比較は不可）。
"""
import argparse, glob, gzip, hashlib, json, os, datetime as dt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "forecaster", "candidates", "e1-skipped")
STAGES = ("active_exploitation", "limited_exploitation")
WINDOWS = {"fast_72h": 3, "slow_7d": 7}


def kev_added():
    best = None
    for p in glob.glob(os.path.join(ROOT, "forecaster/evidence/snapshots/kev/**/*.json.gz"), recursive=True):
        d = json.load(gzip.open(p))
        if best is None or d.get("dateReleased", "") > best[0]:
            best = (d.get("dateReleased", ""), d)
    rel, d = best
    out = {}
    for e in d["vulnerabilities"]:
        c, x = e["cveID"], e["dateAdded"][:10]
        if c not in out or x < out[c]:
            out[c] = x
    return rel[:10], out


def kev_last_retrieved():
    """KEV を最後に取得（または再確認）した時刻。台帳の『発行時点で未収載』の前提を支える鮮度の根拠。

    スナップショットの dateReleased は CISA の更新日で、取得が止まっていても古いまま残る。
    収集停止で古い版を参照すると、実際は収載済みの CVE を未収載として台帳に載せてしまう（2026-12-16）。
    """
    best = None
    for p in glob.glob(os.path.join(ROOT, "forecaster/evidence/manifests/**/*.json"), recursive=True):
        try:
            doc = json.load(open(p))
        except ValueError:
            continue
        for e in doc.get("evidence", []):
            if e.get("source_type") != "cisa_kev":
                continue
            stamps = [e.get("retrieved_at_utc")]
            re_ = (e.get("extract") or {}).get("reconfirmed_at_utc")
            stamps += re_ if isinstance(re_, list) else [re_]
            for t in stamps:
                if t and (best is None or t > best):
                    best = t
    return best


def digest(doc):
    body = {k: v for k, v in doc.items() if k != "ledger_sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def issued_cves(day):
    p = os.path.join(ROOT, "forecaster/forecasts/daily", f"{day}.json")
    if not os.path.exists(p):
        return set()
    txt = json.dumps(json.load(open(p)).get("forecasts", []), ensure_ascii=False)
    import re
    return set(re.findall(r"CVE-\d{4}-\d+", txt))


def cmd_issue(a):
    day = a.date
    path = os.path.join(OUT, f"{day}.json")
    if os.path.exists(path):
        raise SystemExit(f"発行済みの台帳は書き換えない: {path}")
    obs_path = glob.glob(os.path.join(ROOT, "forecaster/observations", day[:4], day[5:7], f"{day}.json"))
    if not obs_path:
        raise SystemExit("観測ファイルが無い")
    obs = json.load(open(obs_path[0]))["observations"]
    asof, added = kev_added()
    retrieved = kev_last_retrieved()
    now = dt.datetime.now(dt.timezone.utc)
    if retrieved is None or now - dt.datetime.fromisoformat(retrieved.replace("Z", "+00:00")) > dt.timedelta(hours=a.max_kev_age_hours):
        raise SystemExit(f"KEV の最終取得が {retrieved}（{a.max_kev_age_hours} 時間より古い／記録なし）のため台帳を発行しない。"
                         "古い KEV 版では『発行時点で未収載』を保証できない。日次サマリーに記録すること（遡及発行はしない）")
    D = dt.date.fromisoformat(day)
    skip_issued = issued_cves(day)
    cands = []
    for o in obs:
        if o.get("exploitation_stage") not in STAGES:
            continue
        for c in o.get("cve") or []:
            if c in skip_issued or any(x["cve_id"] == c for x in cands):
                continue
            if c in added and dt.date.fromisoformat(added[c]) <= D:
                continue
            if "KEV" in (o.get("source", {}).get("name") or "").upper():
                continue  # 観測自体が KEV 収載を根拠にしている。取得済みスナップショットより後の収載を拾う（2026-12-16）
            cands.append({"cve_id": c, "exploitation_stage": o["exploitation_stage"], "observation_id": o["observation_id"],
                          "source": o.get("source", {}).get("name")})
    doc = {"_schema_version": "1.0", "mode": "shadow", "forecast_date": day,
           "issued_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "kev_snapshot_date_released": asof,
           "kev_last_retrieved_at_utc": retrieved,
           "hit_criteria": f"候補 CVE の KEV dateAdded が {D + dt.timedelta(days=1)}〜{D + dt.timedelta(days=3)}（fast_72h）または〜{D + dt.timedelta(days=7)}（slow_7d）に入る。事前固定・緩和しない（原則D）。",
           "windows_days": WINDOWS, "candidates": cands, "counts_toward_primary_metrics": False}
    doc["ledger_sha256"] = digest(doc)
    os.makedirs(OUT, exist_ok=True)
    json.dump(doc, open(path, "w"), ensure_ascii=False, indent=2)
    open(path, "a").write("\n")
    print(f"発行(shadow): {path} 候補={len(cands)}")


def cmd_score(a):
    asof, added = kev_added()
    asof_d = dt.date.fromisoformat(asof)
    tot = {k: [0, 0] for k in WINDOWS}
    for p in sorted(glob.glob(os.path.join(OUT, "*.json"))):
        doc = json.load(open(p))
        if digest(doc) != doc["ledger_sha256"]:
            print(f"[E] ハッシュ不一致 {p}"); continue
        D = dt.date.fromisoformat(doc["forecast_date"])
        for c in doc["candidates"]:
            for w, k in WINDOWS.items():
                if D + dt.timedelta(days=k) > asof_d:
                    continue
                tot[w][0] += 1
                ad = added.get(c["cve_id"])
                if ad and D < dt.date.fromisoformat(ad) <= D + dt.timedelta(days=k):
                    tot[w][1] += 1
    for w, (n, h) in tot.items():
        print(f"{w}: 採点 {n} / 的中 {h}" + (f" ({h/n:.2f})" if n else ""))


ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("cmd", choices=["issue", "score"])
ap.add_argument("--date")
ap.add_argument("--max-kev-age-hours", type=float, default=36.0)
a = ap.parse_args()
cmd_issue(a) if a.cmd == "issue" else cmd_score(a)
