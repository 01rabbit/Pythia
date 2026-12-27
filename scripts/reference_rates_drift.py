#!/usr/bin/env python3
"""reference-rates.json のドリフトのうち、レビューに値する変化だけを報告する（#373）。

観測は日次で増えるため、生成日・観測終端・標本数は必ず変わる。それらでは通知せず、
次のいずれかを「意味のある変化」とする。
  - セルの追加・削除
  - status または pooled_from の変化（推定値の有無の変化を含む）
  - 事後平均の絶対変化が MIN_MEAN_CHANGE 以上

MIN_MEAN_CHANGE は通知量を抑えるための運用値であり、統計的有意性の基準ではない。
読み取り専用。reference-rates.json は書き換えない。
"""
import argparse
import json
import os
from pathlib import Path

MIN_MEAN_CHANGE = 0.02


def _mean(cell):
    estimate = cell["estimate"]
    return None if estimate is None else estimate["posterior_mean"]


def material_changes(before, after, min_change=MIN_MEAN_CHANGE):
    """必須キーの欠落は KeyError で落とす（壊れた入力を「変化なし」にしない）。"""
    old, new = before["reference_rates"], after["reference_rates"]
    if not old or not new:
        raise ValueError("reference_rates is empty")
    lines = []
    for key in sorted(old.keys() | new.keys()):
        if key not in new:
            lines.append(f"- {key}: removed")
            continue
        if key not in old:
            lines.append(f"+ {key}: added")
            continue
        a, b = old[key], new[key]
        reasons = [f"{field} {a[field]} -> {b[field]}"
                   for field in ("status", "pooled_from") if a[field] != b[field]]
        x, y = _mean(a), _mean(b)
        if (x is None) != (y is None):
            reasons.append(f"posterior_mean {x} -> {y}")
        elif x is not None and round(abs(y - x), 6) >= min_change:
            reasons.append(f"posterior_mean {x:.4f} -> {y:.4f} "
                           f"(n {a['observed']['n']} -> {b['observed']['n']})")
        if reasons:
            lines.append(f"! {key}: " + "; ".join(reasons))
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    before, after = (json.loads(p.read_text(encoding="utf-8")) for p in (args.before, args.after))
    lines = material_changes(before, after)
    args.report.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    print("\n".join(lines) or "no material drift")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            print("drift=" + str(bool(lines)).lower(), file=out)


if __name__ == "__main__":
    main()
