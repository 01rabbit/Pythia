---
name: daily-security-intel
description: 毎日定時に実行するセキュリティインテリジェンス収集・重みづけ・レポート生成・予報生成タスク
schedule: daily
---

# 日次セキュリティインテリジェンス パイプライン（Pythia 観測〜予報）

> このパイプラインの目的は Pythia の予報生成である。
> Step 1〜3 の情報収集は、Step 3.5 の予報に投入する観測データを供給する作業である。

## 実行前に必ず読むファイル
1. `reported-cves.md` — 既報CVEリスト（重複除外に使用）
2. `reported-apts.md` — 既報APT活動リスト（重複除外に使用）
3. `reported-ai-attacks.md` — 既報AI攻撃リスト（重複除外に使用）
4. `pipeline-1-cve.md` — Step 1 CVE調査ルール（トラックA/B排他的決定木含む・製品リストなし）
5. `pipeline-1b-apt.md` — Step 1b APT活動調査ルール
6. `pipeline-2-trends.md` — Step 2 動向収集ルール
7. `pipeline-3-weighting.md` — Step 3 重みづけ・出力ルール
8. `pipeline-soc-recommend.md` — Step 2b SOC推奨情報収集ルール
9. `pipeline-output-schema.md` — JSONスキーマ定義
10. `pipeline-forecast-verification.md` — 攻撃予報の品質ルール（Step 3 / 3.5 で参照）
11. `pipeline-neighbor.md` — Step 2c 周辺諸国動向（Section 5）の収集・記録ルール
12. `pipeline-infrastructure.md` — Step 3.1 攻撃基盤プロファイル（Section 6）の規則

> 情報収集の完全性は Step 0.7 の網羅スイープと Step 3.9 の突合ゲートで機械的に担保する。
> Step 5 の日次サマリーには、突合結果（候補件数 / 未処理件数）とトークン使用量も含める。

## レポート区分（6区分）

本パイプラインは以下の6区分でレポートを構成する:

```
Section 1: AI攻撃動向
  → pipeline-ai-1.md で収集・分類（カテゴリA/B/C）
  → pipeline-ai-2.md で重みづけ・出力

Section 2: ゼロデイ・セキュリティトレンド
  → ゼロデイ特報（CISA KEV・実悪用確認・ゼロデイ報道）
  → APT活動（pipeline-1b-apt.md / pipeline-2-trends.md）
  → 攻撃トレンド（BleepingComputer / THN / SecurityWeek 等）
  → 注目CVE（リスト外製品 — トラック B CVE: CVSS9.0以上・KEV・ゼロデイ等）

Section 3: 製品別CVE
  → pipeline-1-cve.md のトラックA/B排他的決定木（D2）でトラックAに帰属したCVEを対象
  → 製品ごとにCVEを収集・優先度評価
  → 本編 / 参考A（国内）/ 参考B（国際先行）/ 除外サマリー

Section 4: SOC推奨情報
  → pipeline-soc-recommend.md で収集・分類
  → Section 1〜3 に採用されなかったが SOC 運用上把握すべき情報
  → 優先度タグ（高 / 中 / 低）で分類

Section 5: 周辺諸国動向（★報告専用・予報の入力に使わない）
  → pipeline-neighbor.md で収集・記録（Step 0.9 の走査 → Step 2c）
  → 周辺諸国（config.yml neighbor_states）のサイバー関連の活動・政策・組織・企業と、
    それを理解するための非サイバー情勢（国家戦略・政治動向・国家心理・軍と組織）
  → 観測・ベースライン・base_rate・予報には入れない（検証器が機械的に確認する）

Section 6: 攻撃基盤プロファイル（★報告専用・予報の入力に使わない・スクリプトが機械的に生成）
  → pipeline-infrastructure.md（Step 3.1: scripts/enrich_infrastructure.py）
  → レポートに載った IoC（IP・ドメイン・URL のホスト）を公開データベースへの受動照会だけで補強
    （国・ASN・保有者・開放ポート・CPE・登録情報・ホスティング先の履歴）。IoC の指す先へは接続しない
  → LLM が書かない。要約は応答の記録から検証器が再計算して照合する
```

---

## 実行手順

### Step 0: 時刻確認・期間確定
- 現在時刻（JST）を取得する。**実行環境のシステム時計は UTC である**ため、
  必ず `TZ='Asia/Tokyo' date '+%Y-%m-%d %H:%M'` を実行して JST を得ること
- **レポート日付（実施日）= 上記コマンドが返す JST の日付**とする。
  日次 Routine は 22:30 UTC 台（= 翌日 07:30 JST）に発火するため、UTC の日付を
  そのまま使うと**前日日付の重複レポートを生成する事故になる**（2026-07-21 発生・Issue #81）
- 既に `outputs/<レポート日付>/` が main に存在する場合は重複実行である。
  上書き生成せず、その旨を報告して停止する
- 調査対象期間: 実施日前日 07:00 JST 〜 実施日 07:00 JST（固定ウィンドウ）

### Step 0.5: 機械収集データの読み込み（一次入力）
- `security-intel-collector/data/raw/` の当日・前日分 JSON（`news-YYYY-MM-DD.json` / `cves-YYYY-MM-DD.json`、
  無ければ `news-latest.json` / `cves-latest.json`）を読み込み、`items[]` を Step 1〜2 の調査起点とする
- **注意: raw ファイル名の日付は UTC 日付である**（collector が `utc_today_str()` で命名）。
  収集は 18:17 UTC（前日・03:17 JST）に走るため、JST 実施日 D の当日収集分は
  `news-(D-1).json` / `cves-(D-1).json` に入っている。迷ったら `news-latest.json` /
  `cves-latest.json`（最新収集分）を使うこと
- GitHub Actions（`daily-pipeline.yml`）が **2 時間おき（毎時 47 分）**に収集し、03:17 JST の締めの回で
  被覆記録まで固定するため（GitHub の schedule 遅延を見込んだ時刻）、当日 07:30 JST 時点で当日分が蓄積されている。
  raw の日付ファイルは同一 UTC 日付の各回の **union**（`items[]` は id で重複排除・`run_ids[]` に回数が残る）であり、
  `*-latest.json` だけが最終回単独の内容である。窓内判定は従来どおり `published_at` で行う
- Web 検索は data/raw に無い情報の補完としてのみ使用する（再現性確保のため）
- data/raw が取得できない・空の場合はその旨をレポート meta に記録し、Web 検索へフォールバックする

### Step 0.4: 収集の鮮度確認（フェイルソフト・2026-12-16 追加）

GitHub の schedule 実行は間引かれる（2026-12-02〜15 の実測で 1〜4 回/日・設計 12 回）。
最終収集が 6 時間より古い場合に限り、`daily-pipeline.yml` を `workflow_dispatch` で 1 回補う。
これは**予報発行の前**に行う収集であり、取得時刻は発行時刻より前に残るため M5 を損なわない
（既存の取得証跡は書き換わらない）。失敗しても終了コードは 0 で、Step 0.5 以降は従来どおり進む
（証跡が無ければ新規予報は出さない）。

```bash
python3 scripts/ensure_fresh_collection.py --max-age-hours 6
```

### Step 0.5: 証拠のスナップショット（必須・すべての収集の前）

判定に使う一次ソースを、**取得時刻と内容ハッシュ付き**で Evidence Ledger へ固定する。

**取得は行わない。** 証跡と被覆記録は 03:17 JST 起動の `daily-pipeline.yml` が固定済みで、
ここではその存在と整合を検証するだけである。予報時刻に取り直すと、**予報後に取得した
証拠を予報が使った**ことになり先見性の主張が崩れる。

```bash
# 朝に固定された証跡の整合を検証する（取得はしない）
python3 scripts/snapshot_sources.py --date "${TODAY}" --verify-only

python3 scripts/run_manifest.py --date "${TODAY}" --step snapshot_sources --status ok \
  --output "forecaster/evidence/manifests/${TODAY:0:4}/${TODAY:5:2}/${TODAY}.json" \
  --version "snapshot_sources/1.0"
```

**なぜ最初に置くか**: 予報の先見性は「発行時刻より前に取得した証拠だけを使った」ことで
初めて立証できる。収集を始めた後に取得した KEV を後から参照すると、
結果を見てから予報を作ったのか区別できなくなる。Step 3.5 の予報は
`evidence_ids` でここに載った証拠だけを参照し、`cutoff_at_utc` より後に取得された
証拠は使えない（`validate_temporal_integrity.py` が機械的に落とす）。

KEV スナップショットは内容ハッシュ名で重複排除されるため、CISA が更新した回数分しか
増えない。**「その時点でこの CVE は KEV 未収載だった」という負の事実**を後から
再検証できることが目的であり、URL だけの記録では代替できない。

### Step 3.6: 戦術予報 TF-1（shadow・第1段階）

Step 3.5 の正規化が終わった後に実行する。**第1段階では発行しない**（全件 shadow）。

```bash
python3 scripts/stamp_observation_availability.py --date "${TODAY}"
python3 scripts/build_event_store.py --date "${TODAY}"
TACTICAL_CUTOFF_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 scripts/build_tactical_state.py --date "${TODAY}" \
  --cutoff-at-utc "${TACTICAL_CUTOFF_UTC}"
TACTICAL_ISSUED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 scripts/generate_tactical_candidates.py --date "${TODAY}" \
  --issued-at-utc "${TACTICAL_ISSUED_UTC}"
python3 scripts/validate_tactical_integrity.py --date "${TODAY}" # fail-closed
python3 scripts/validate_transition_claims.py --date "${TODAY}"   # fail-closed

# 被覆記録は 03:17 JST 起動の daily-pipeline.yml が固定済み。ここでは作らない。

# ★採点が実際に成立しているかを監視する（沈黙を正常と区別する）
mkdir -p ".cache/daily-security-intel/${TODAY}"
python3 scripts/verify_tactical_forecasts.py --all --json \
  > ".cache/daily-security-intel/${TODAY}/tactical-verification.json"
python3 scripts/check_verification_health.py \
  --from-json ".cache/daily-security-intel/${TODAY}/tactical-verification.json"

python3 scripts/render_tactical_forecast_section.py --date "${TODAY}" \
  --inject-report "outputs/${TODAY}/${TODAY}-security-report.json"
```

被覆は**取得証跡から導出する**（`--from-evidence`）。Evidence Ledger に取得記録が無い
チャネルは自動的に `error` になり、被覆を主張しない。証跡は Step 0.5 の
`collect_channel_evidence.py` が `forecaster/knowledge/channel-feeds.json` の
宣言フィードを取得して作る。導出元の `evidence_id` は
`derived_from` に残るので、「監視できていた」という主張は後から検証できる。
手で `--source-status` を打つのは証跡が取れない例外時のみで、その記録は
`derivation: "manual"` として区別される。

成功と記録した区間だけが窓を覆ったとみなされ、覆えた場合にのみ未確認を miss にできる。
成否を記録しない限り miss は永久に0件のままで、
**「予報が当たっている」と「miss を記録できない」が区別できなくなる**。
被覆記録が1件も無い間は `validate_model_promotion.py` がモデル昇格も拒否する。

**被覆が証明するのは「宣言したフィードを取得できた」ことだけ**で、
「そのチャネルの全発信者を監視できた」ことではない。現在 vendor は3フィード、
telemetry_provider は1フィードにすぎず、miss は「宣言したフィードに載らなかった」
という意味である（真の非発生ではない）。フィードの増減は `channel-feeds.json` で行い、
検証記録から遡って「その時点で何を監視していたか」を再現できるようにする。

初回取得の窓は長さ0なので、**被覆の連鎖は2日目から成立する**。

集約ニュース経由の一次原典は、将来の**自動collectorが取得証跡を残した場合だけ**
`source.primary_reference` に記録できる。手動のURL取得入口は設けない。証跡が無ければ
`primary_reference` は書かない（書いても `primary_reference_unverified` として昇格しない）。

`check_verification_health.py` は、窓が満了した候補があるのに hit も miss も0件のとき、
および not_observed が resolved の大半を占めるときに落ちる。
`blocked_by_channel`（事象は起きたが宣言チャネルで確認できなかった件数）も警告する。

**なぜ shadow から始めるか**: TF-1 が予報したい状態遷移は、コーパス全体で
**バックフィル除外・episode統合後の前進遷移は13件しか観測されていない**（2026-08-29時点）。
`exploitation_stage` を持つ観測件数は、独立した遷移件数を
意味しない。参照率を内部実績だけから点推定できる段階ではないため、
shadow 運用の目的は**この母集団を前向きに作ること**である。

**棄権も全件保存する**。当たりそうな候補だけを残すと precision はいくらでも作れる。
`_coverage` に shadow / 棄権 / 発行 の件数と棄権理由の内訳を必ず残す。

`validate_transition_claims.py` は placeholder 遷移（`technique-chains.json` の
`transition_matrix` は初期推定値のまま）・許可外遷移・後退遷移・established でない
actor への actor 固有予報を拒否する。1件でもあれば戦術予報を出さない。

### Step 3.7: NX-1 国別 nexus 活動の確認予報（shadow・docs/nexus-forecaster.md）

Step 3.6 の後（`stamp_observation_availability.py` で当日の観測の利用可能時刻が固定された後）に実行する。
TF-1 とは**別 family・別 matching rule・別評価母集団**で、TF-1 の数字を流用しない。

```bash
NEXUS_CUTOFF_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
NEXUS_ISSUED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 scripts/generate_nexus_candidates.py --date "${TODAY}" \
  --cutoff-at-utc "${NEXUS_CUTOFF_UTC}" --issued-at-utc "${NEXUS_ISSUED_UTC}"
python3 scripts/validate_nexus_integrity.py --date "${TODAY}"   # fail-closed・観測から再計算して照合
```

- **順序固定（Issue #343）**: 観測の `stamp_observation_availability.py` と観測ファイルの書き直しは、
  すべて Step 3.7 の台帳発行**より前**に終える。台帳発行後に観測ファイルを書き直す・stamp を再実行すると、
  `available_at_utc` が cutoff より後に付け直され、台帳の `inputs` を観測から再現できなくなる
  （2026-11-13 に発生）。台帳発行後に観測を直す必要が出た場合は、台帳を書き換えず、その旨を日次サマリーに
  記録して `validate_nexus_integrity.py --date` の結果を確認する。Step 4 のコミット直前に同検証を必ず再実行する。
- 予報するのは『発行から 3 日・7 日以内に、国別 nexus（中国・ロシア・北朝鮮）の観測が**記録されるか**』。
  攻撃の発生確率ではない（TF-1 と同じ公開確認確率）
- **確率はコードが観測の履歴から計算する。LLM は書かない・編集しない。** 台帳は発行時にハッシュで凍結し、
  発行済みの台帳は書き換えない（同日の再実行は拒否される）。履歴が足りなければ棄権し理由を残す
- 現在は **shadow**（公開しない）。レポート JSON・テキストには個別の確率を載せない。昇格は
  `forecaster/models/nexus-registry.json` の変更を PR と人間レビューで行い、全ゲートの通過を要する
- **Section 5（周辺諸国動向）・Section 6（攻撃基盤プロファイル）は入力にしない。**
  `inputs.context_inputs` は空で、検証器が確認する。取り込みは
  `forecaster/config/nexus-context-preregistration.json` の事前登録の手続きを経てからに限る
- `validate_nexus_integrity.py` が落ちた場合は NX-1 の台帳を**コミットしない**（TF-1 の成果物や
  レポートのコミットは止めない）。台帳を手で直して通さない
- 現在の影の確率の確認: `python3 scripts/generate_nexus_candidates.py --print`（台帳には書かない）

### Step 3.8: E4 バスケット予報の shadow 台帳（Issue #284・発行しない・主指標に算入しない）

```bash
python3 scripts/e4_basket_shadow.py issue --date "${TODAY}" --cache-dir ".cache/poc-cache"
```

- 『KEV 収載 7 日以内かつ PoC 未公開の CVE の集合』を発行時点で凍結し、7 日以内に 1 件以上で PoC 初出があれば hit
  とする事前固定の台帳（`forecaster/candidates/e4-basket/`）。レポート・予報には載せない。
- 発行済みの台帳は書き換えない（同日再発行は拒否される）。取得失敗時は黙って落とさず日次サマリーに記録する
  （フェイルソフト・他の成果物のコミットは止めない）。採点は `score`（D+14 以降）。
- 採用（p_channel への代入・公開）は人間判断。`poc-hazard-stats.json` の値を自動代入しない。

### Step 3.8b: 見送った E1 候補の shadow 台帳（Issue #319・発行しない・主指標に算入しない）

```bash
python3 scripts/e1_skipped_shadow.py issue --date "${TODAY}"
```

- 当日の観測で悪用が明記され、発行時点で KEV 未収載、かつ予報として発行しなかった CVE を台帳に凍結する
  （`forecaster/candidates/e1-skipped/`）。事後採点で見送り判断の妥当性を検証する材料にする。
- 遡及発行はしない（発行時刻が事後になるため。過去日の台帳を作らない）。同日再発行は拒否される。
- 予報の発行後（Step 3.5 の後）に実行する。取得失敗は日次サマリーに記録しコミットは止めない。

### Step 0.7: 網羅スイープ（必須・Step 1 の前）

Step 1 の収集を始める**前に**、調査窓内のCVE母集団を機械列挙で確定させる。
報道系ソース（RSS 収集記事）には GHSA / VulnCheck / MITRE 起点の OSS 系CVEが載らないため、
これを省くと**観測が情報源クラスに偏り、ベースラインと base_rate が系統的に歪む**
（→ 予報の確度が歪んだ分布の上に乗り、検証で予報ロジックの誤りと区別できなくなる）。

```bash
python3 scripts/nvd_window_sweep.py \
  --window-start "${WINDOW_START}" --window-end "${WINDOW_END}" \
  --output ".cache/daily-security-intel/${TODAY}/step1-sweep.json"
```

- `WINDOW_START` / `WINDOW_END` は Step 0 で確定した調査窓（JST・`"2026-08-18 07:00"` 形式）
- 保存先を `SWEEP_FILE` として保持し、Step 1 の調査へ渡す。
  標準出力の Markdown 表はそのまま Step 1 の指示文に貼ってよい
- 窓内の CVSS 9.0以上（v3.1/v4.0/v3.0 の最大値で判定）と **CISA KEV 窓内追加を全件**列挙する。
  KEV 窓内追加は予報の観測出口チャネル E1 の母集団そのものであり、Step 3.5 の予報・
  週次検証の前提になる
- あわせて **EUVD（ENISA EU Vulnerability Database）を独立ソースとして全量列挙**する
  （収集原則: ソース独立・全量収集 → 突合で精査。EUVD は EUVD として窓内該当分を
  全量記録し、NVD/KEV との重なりは行の注記で保持する。差分だけを残す方式はとらない）。
  母集団は全ソースの和集合であり、同一CVEは突合で1回に正規化される。
  `euvd_only`（NVD/KEV 側に無い層: NVD 反映遅れ・窓内新規公開の GHSA 勧告・CVE未採番）は
  他ソースに現れないため個別判断必須（CVE未採番は EUVD ID で記録・突合）。
  EUVD の取得失敗は**スイープ全体を失敗扱いにしない**（`euvd.status: failed` が記録され
  NVD+KEV のみで続行する。その旨を meta.sweep.euvd と Step 5 サマリーに反映する）
- 実行に失敗した場合は `SWEEP_FILE` に `取得失敗` を記録し、**スイープ未実行であることを
  Step 1 の指示文とレポート meta に明記する**（黙って報道系ソースだけで進めない）
- **このスイープを省略・他ソースで代替してはならない。** 仕様上の注意
  （NVD の severity フィルタを使わない理由・`lastModStartDate` を既定で使わない理由・
  アグリゲータCNA をバッチ集約してはならない理由）は `pipeline-1-cve.md`「網羅スイープ」節に記載
- **ウォッチリスト（`config.yml` の `watchlist:`）** を既定で読み、該当 CVE を CVSS 閾値に
  関係なく母集団へ加える（`watchlist_in_window`・Markdown 表「ウォッチリスト該当」）。
  該当は**採用条件 A〜H を満たさなくても採用**し（除外するなら理由付きで除外サマリーへ）、
  優先度は Step 3 で評価する。突合ではバッチ集約されない。
  watchlist が空なら何も加えない（`watchlist.status: disabled`・機構は常時有効）

### Step 0.8: ウォッチリスト走査（必須・Step 1b / 2 の前）

`config.yml` の `watchlist:`（cves / products / actors / topics）で RSS 機械収集 raw を走査し、
Step 1b（APT）・Step 2（動向）・Step 1（CVE 言及）へ渡す**無条件採用候補**を確定させる。
官側・運用者が指定した監視対象（特定の脆弱性・アクター・トピック）を、採用条件の
解釈に依存せず機械的に拾うための層であり、Step 0.7 の CVE 側ウォッチリストと対をなす。

```bash
python3 scripts/watchlist_scan.py --date "${TODAY}" \
  --window-start "${WINDOW_START}" --window-end "${WINDOW_END}" \
  --output ".cache/daily-security-intel/${TODAY}/watchlist-scan.json"
```

- 走査対象は Step 0.5 の `news-(D-1).json` / `news-(D).json`（無ければ `news-latest.json`）だけ。
  Web 検索結果は走査しない（再現性）。読んだファイル名は出力 `files` に残る
- 標準出力の Markdown 表はそのまま Step 1b / Step 2 の指示文に貼る。
  **該当記事は採用条件（P〜W / α〜η）を満たさなくても採用候補とし、「採用」または
  「除外（理由付き）」のいずれかに必ず割り当てる**（窓外該当は継続フォローとして扱う）
- ウォッチリスト該当は Technique・帰属付与の根拠にならない（行動原則1・3 はそのまま適用）
- `scope.priority_groups`（Phase フォーカスグループ）は actors に自動的に含まれる
- 出力は `.cache/` のみ。`forecaster/knowledge/` も `config.yml` も書き換えない

### Step 0.9: 周辺諸国候補の走査（必須・Step 2c の前）

`config.yml` の `neighbor_states`（有効な国）と `neighbor/states.json`（語彙）で RSS 機械収集 raw を
国別に走査し、Section 5 の候補とゲート対象を確定させる。

```bash
python3 scripts/neighbor_scan.py --date "${TODAY}" \
  --window-start "${WINDOW_START}" --window-end "${WINDOW_END}" \
  --output ".cache/daily-security-intel/${TODAY}/neighbor-scan.json"
```

- 走査対象は Step 0.5 と同じ raw（`news-(D-1).json` / `news-(D).json`）だけ。Web 検索結果は走査しない
- **ゲート対象**（関連度が `gate_min_relevance` 以上・調査窓内・重複除く）は Step 2c で必ず
  『採用』または『除外（理由付き）』に割り当てる。標準出力の Markdown 表をそのまま Step 2c の指示文に貼る
- 国への該当は『記事がその国に言及している』ことを示すだけで、帰属ではない。
  `アクター名のみ`（表で国コードに `*`）は国名の言及が無いので、国との関係を主張しない（行動原則3）
- **この走査結果から観測・予報を作らない**。Section 5 は報告専用で、Step 3.5 の入力に含めない
- 走査が失敗した場合は `neighbor_context.scan.status: "failed"` を記録し、Step 5 の
  サマリーに明記する（黙って Section 5 を空にしない）
- 出力は `.cache/` のみ。`forecaster/knowledge/` も `config.yml` も書き換えない

### Step 1: CVE調査（pipeline-1-cve.md に従う）
- 一次入力: Step 0.7 の `SWEEP_FILE`（NVD/KEV 機械列挙による母集団・**全件を処理対象とする**）
  および Step 0.5 の `cves-*.json`（RSS 収集記事から機械抽出した CVE 言及。CVSS/EPSS 等の詳細は NVD/Web 照会で補完する）
- **スイープ母集団の各CVEは「採用」「除外サマリーへ理由付き記録」「バッチ集約」のいずれかに必ず割り当てる**
  （記載免除規定は設けない。Step 3.9 で機械突合する）
- トラックA/B の定義・帰属判定は pipeline-1-cve.md の「トラックA/B 排他的決定木」に従う
  （本ファイルでは重複定義しない）
- 期間内に採用条件 A〜H の変化が確認できるCVEを収集。`reported-cves.md` と照合し既報除外
- トラックBに帰属した事象には `section_route: trends` タグを付けて Step 2 へ渡す
- 除外基準はフラグ付け（足切りしない）

### Step 1b: APT活動調査（pipeline-1b-apt.md に従う）※Step 1 と並行実行
- 一次入力: Step 0.5 の `news-*.json`（MSTIC / CrowdStrike / Talos / SentinelLabs / ESET /
  Securelist（EN・RU）/ AhnLab ASEC（KO）/ NSFOCUS・XLab（ZH）/ NCSC / CERT-FR を含む機械収集済み）
  と Step 0.8 の `watchlist-scan.json`（該当は無条件採用候補）。Web 検索は補完のみ
- Mandiant / MSTIC / CrowdStrike / Unit 42 / CISA合同勧告等を横断検索
- 日英以外の言語の記事（`language` が `zh` / `ko` / `ru` / `fr`）は原文のまま読み、
  要約は日本語で書く。参照 URL は原文を残し `language` を記録する（翻訳文の URL で置き換えない）
- 期間内に P〜W の変化が確認できる活動のみ収集（→ Section 2 へ）
- `reported-apts.md` と照合し、既報かつ変化なしは除外
- Europol / FBI IC3 などの法執行・摘発チェックは日次では行わない（週次検証へ移管）
- 除外基準はフラグ付け（足切りしない）

### Step 1c: AI攻撃調査（pipeline-ai-1.md に従う）※Step 1 / 1b と並行実行
- MITRE ATLAS / OWASP GenAI / arXiv cs.CR / AI Incident Database / HiddenLayer 等を横断検索
  （AI攻撃カテゴリ A: AI武器化 / B: AI攻撃対象 / C: AIインフラ）（→ Section 1 へ）
- `reported-ai-attacks.md` と照合し既報除外
- Temporal Burst Filtering（48時間以内に3件以上の独立ソース）を適用（3件未満 → 低優先度）

### Step 2: 動向収集（pipeline-2-trends.md に従う）
- 一次入力: Step 0.5 の `news-*.json`（RSS 機械収集済み・feeds.json 収録42フィード・各記事に `language`）
  と Step 0.8 の `watchlist-scan.json`（該当は無条件採用候補）。Web 検索は補完のみ
- 英語ソース: BleepingComputer / The Hacker News / SecurityWeek / Mandiant 等
- 日本語ソース（必須）: Security NEXT / JPCERT/CC 注意喚起 / IPA重要情報 / ScanNetSecurity
- APT補完ソース: MSTIC / CrowdStrike / Unit 42 / NISC / 警察庁サイバー警察局
- Step 1 トラック B から渡された `section_route: trends` CVEを受け取り Section 2 へ統合
- 24時間窓内の記事・更新のみ対象、件数制限なし（全件ストック）

### Step 2b: SOC推奨情報収集（pipeline-soc-recommend.md に従う）※Step 2 と並行実行
- 各Stepの調査中にストックした「Section 1〜3 に収まらないが注目すべき情報」を精査
- 採用条件 α〜η を適用し、期間内の変化が確認できるもののみ採用
- JPCERT/CC / IPA / 警察庁 / SANS ISC / Krebs 等を補完確認
- 優先度タグ（高 / 中 / 低）を付与して Step 3 へ渡す

### Step 2c: 周辺諸国動向（pipeline-neighbor.md に従う）※Step 2 / 2b と並行実行
- 一次入力: Step 0.9 の `neighbor-scan.json`。ゲート対象は全件を `neighbor_context.dispositions` に
  『採用』または『除外（理由付き）』で記録する（無記録の除外は許されない・Step 4 の検証器が落とす）
- 採用したものを `neighbor_context.entries` に書く。区分は activity / policy / organization /
  company / geopolitical。**事実は出典番号付きで、推測は『（推測）』と確度を付けて別欄に書く**
- 国家との関係は**情報源が明示した場合のみ** `state_attributed_by_source` とし、情報源名と原文の
  言い回しを `attribution` に引用する。TTP の類似・アクター名の一致・国名の言及だけでは書かない
- 非サイバー情勢（国家戦略・政治動向・国家心理・軍と組織）は、サイバーとの関連を示す形で
  `non_cyber_linkage` に記録する。補完の Web 検索は URL と注意書きを必ず残す
- 国営メディアは『その国の政府が何を述べたか』の記録にのみ使い、事実の裏付けにしない
  （`source_assessment.state_affiliated=true` と `caveat` が必須）
- 日本語以外の記事は原題と言語を残し、要約は日本語で書く。参照 URL は原文
- **Section 5 から観測・予報・Technique・`actor_group` を作らない**。APT の技術的詳細は
  Section 2 が正で、Section 5 では `related_apt_campaign_ids` で参照するだけにする

### Step 3: 重みづけ・JSON生成・テキスト変換（pipeline-3-weighting.md・pipeline-ai-2.md に従う）
- **Step 3 実行前に `pipeline-forecast-verification.md` を読むこと**
- Section 3 CVE: 軸1（技術深刻度）× 軸2（実環境影響）で評価、製品単位で集計
- Section 2 CVE（トラック B）: 同上の重みづけを適用しゼロデイ特報・本編・参考A/B へ振り分け
- APT: 軸P（信頼性・活動深刻度）× 軸Q（キャンペーン規模・影響範囲）で評価
- Section 1 AI攻撃: pipeline-ai-2.md の軸X（実証・悪用深刻度）× 軸Y（影響範囲・実害）で評価
- 日本語ソースが確認できたCVEは参考A昇格トリガーを自動適用
- 出力セクション構成:
    [Section 1] AI攻撃動向-本編 / 参考B / 参考A / 週次サマリー / 除外
    [Section 2] ゼロデイ特報 / APT活動-本編 / APT活動-注目動向 / 注目CVE（リスト外） / 攻撃予報 / 除外
    [Section 3] 製品別CVE-本編 / 参考A（国内）/ 参考B（国際先行）/ 除外サマリー
    [Section 4] SOC推奨情報（高優先度 → 中 → 低）
    [Section 5] 周辺諸国動向（国別: primary → regional・報告専用）

**JSON-first出力手順**:
1. `pipeline-output-schema.md` のスキーマに従い `security-report.json` を生成する
2. JSONの内容を pipeline-3-weighting.md・pipeline-report-modes.md・pipeline-ai-2.md・pipeline-soc-recommend.md のテンプレートに従い5種のプレーンテキストファイルに変換する（Step 4 のファイル一覧参照）
3. Section 5 は手で書き起こさず、スクリプトで JSON から生成する（JSON とテキストの乖離を構造的に避ける）:
   `python3 scripts/render_neighbor_section.py --date "${TODAY}" --append-to-full`
   （`security-report-neighbor.txt` を作り、`security-report.txt` の末尾へも追記する。冪等）

### Step 3.1: 攻撃基盤プロファイル（pipeline-infrastructure.md に従う・必須）

Section 1〜5 を含むレポート JSON が確定した後、**Step 3.5 の前**に実行する。レポートに載った IoC を
公開データベースへの**受動照会だけ**で補強し、`infrastructure_context` を JSON へ注入する。

```bash
python3 scripts/enrich_infrastructure.py --date "${TODAY}"
python3 scripts/render_infrastructure_section.py --date "${TODAY}" --append-to-full
```

- **プロファイルを手で書かない・編集しない。** スクリプトが API 応答から機械的に作り、
  Step 4 の検証器が応答の記録から要約を再計算して照合する。エージェントの役割は、Step 1〜3 で
  IoC を `ioc` へ正確に書くことと、このスクリプトを実行することだけである
- IoC の指す IP・ドメイン自体へは接続しない（名前解決もしない）。問い合わせ先は ripestat /
  internetdb / rdap / urlscan / mnemonic の公開データベースだけ（実行環境のネットワーク許可が必要）
- ソースの取得失敗はフェイルソフト（記録して続行）。実行状態が `partial` / `failed` でもコミットは
  止めないが、Step 5 の日次サマリーに影響とあわせて1行で明記する。IoC が無い日は `no_indicators`
- **インフラの類似・共有だけで帰属しない（行動原則3）。** 共有基盤（Cloudflare・大手クラウド等）上の
  IP は注意書きが付く。Section 6 の属性を APT エントリの帰属や Section 5 の `attribution` の根拠にしない
- **Section 6 から観測・予報・Technique・`actor_group` を作らない。** Step 3.5 の入力に含めない
- 出力は当日のレポート JSON への注入だけ。`forecaster/knowledge/` も `config.yml` も書き換えない

### Step 3.5: 予報士システム — 正規化・ベースライン更新・予報生成（forecaster 統合）

> この Step が Pythia の中核である。Step 3 の出力 JSON が確定してから実行する。
> 既存 collect ロジックには一切手を加えない。
> ★knowledge/ 生成系スクリプト（scripts/build_*.py・scripts/backfill_*.py）は日次ルーチンから
> 実行しない。knowledge/ は自動書き換え禁止であり、これらの再生成は PR 提案+人間レビュー
> 経由のみ。入力ファイルが存在しない場合は参照をスキップし、生成で「修復」しないこと。
> ★この4ステージは2026-06-28に初稼働（observations非空化・ベースライン暫定算出済み）。以後は日次で自動更新する。

1. **正規化（01-normalize.md）**:
   `forecaster/prompts/01-normalize.md` を読み、当日レポート JSON から observation データを生成する。
   出力先: `forecaster/observations/YYYY/MM/YYYY-MM-DD.json`
   現在のモード: **`source_explicit_all`**（phase1-config.json）。情報源が明示する全観測（CVE/APT/AI）に
   techniques/actor_group を付与（R3/R4 の evidence-based 原則を厳守・推測付与禁止）。

2. **ベースライン更新（02-baseline.md）**:
   `forecaster/prompts/02-baseline.md` を読み、observations 全履歴から technique-freq / group-activity を更新する。
   `_baseline_period_days` を記録し有効性フラグ（<14: 警告 / 14-30: 注意 / 30-90: 有効 / ≥90: 安定）を報告する。
   14日未満（暫定値）でも処理は継続するが、定量スコアは予報の根拠に使わない（下記3参照）。

3. **予報生成（03-forecast.md）**:
   `forecaster/prompts/03-forecast.md` を読み、定量的根拠に基づいた予報を生成する。
   出力先: `forecaster/forecasts/daily/YYYY-MM-DD.md`
   ★予報は M1〜M4 ルール（pipeline-forecast-verification.md）に準拠すること:
   - M1 観測可能性ゲート: 的中条件を観測出口クラス E1〜E4（KEV初回追加/新規IOC/CERT勧告/PoC公開）に限定
   - M3 EPSS+SSVC 確度アンカー: 確度=高は KEV AND EPSS%ile≥0.95 AND SSVC=Act/Attend（Step 1 で取得した EPSS を使用）
   - M2 検証窓: 外部報道依存の主題は `forecast_class: slow_7d`（7日窓）へ分離（`incident-visibility-timelines.json` 参照）
   - M4 KEVスナップショット: 発行時KEV状態を記録（検証時の再登録判別用）
   - T3足切り: T3予報候補は `poc-exploitation-criteria.json` の難易度基準（無認証・単一ステップ・ASLR回避不要）を全て満たす場合のみ採用
   ※ベースライン期間が14日未満の場合は定量逸脱スコアを根拠として使用せず、
     `pipeline-forecast-verification.md` のルール（M1〜M4 含む）のみで予報を作成する。

コミット対象に以下を追加する（Step 4 と合わせてコミット）:
- `forecaster/observations/YYYY/MM/YYYY-MM-DD.json`
- `forecaster/baseline/technique-freq.json`
- `forecaster/baseline/group-activity.json`
- `forecaster/forecasts/daily/YYYY-MM-DD.md`
- `forecaster/forecasts/daily/YYYY-MM-DD.json`（予報サイドカー・03-forecast.md 参照）

### Step 3.9: 網羅スイープ突合（必須・Step 4 の前）

Step 0.7 のスイープ母集団が、生成した `security-report.json` ですべて処理されているかを
機械的に確認する。

```bash
python3 scripts/nvd_window_sweep.py \
  --from-json ".cache/daily-security-intel/${TODAY}/step1-sweep.json" \
  --reconcile "outputs/${TODAY}/${TODAY}-security-report.json"
```

- **未処理0件（終了コード0）を確認してから Step 4 へ進む。未処理を残したまま進んではならない**
- 未処理が出た場合は、その一覧について採用または除外サマリーへの追記を行い、
  `security-report.json`（およびテキスト変換ファイル）を更新してから再実行する
- 単一ベンダーPSIRT の一括公開バッチは代表1件が記録されていれば足りる。
  スクリプトは残りも未処理として挙げるので、除外サマリーの当該エントリに
  `cve_id` を「代表CVE ほかN件」の形で列挙して突合を通す
- **除外には必ず理由を書く。** 突合は「レポート JSON 全文にCVE IDが現れるか」だけを見るため、
  理由なしでID を並べても通ってしまう（突合通過は完全性の必要条件であって十分条件ではない）
- 突合結果（候補件数 / 未処理件数 / KEV窓内追加件数 / ウォッチリスト該当件数）を `meta.sweep` に記録する
  （pipeline-output-schema.md「meta.sweep」節）。Step 0.7 が失敗した場合は
  `meta.sweep.status: "failed"` を記録する
- ウォッチリスト該当（★印）はバッチ集約されず必ず個別に挙がる。未処理に残っていれば
  採用または「ウォッチリスト該当・変化なし」等の理由付き除外を追記してから再実行する
- Step 3.9 は Step 3.5（予報生成）の後で構わないが、**Step 4 のコミットより前**に通すこと

この突合は、姉妹リポジトリで9件のCVEがレポート本体にも除外サマリーにも現れないまま
失われた事故（`pipeline-1-cve.md`「記録義務を課す理由」参照）の再発防止であり、
Pythia では加えて**観測母集団の偏りがベースライン・base_rate を歪めることを防ぐ**ためにある。

### Step 4: ファイル更新・保存・コミット
- 本日報告したCVE IDは `reported-cves.md` の該当行を更新する
  フォーマット: `CVE-ID` をキーに `exploitation_stage` / `最終更新日` / `継続監視` / `備考` を更新し、新規のみ追加
- 本日報告したAPT活動は `reported-apts.md` の該当行を更新する
  フォーマット: `活動ID / キャンペーン名` をキーに `最終状態` / `最終更新日` / `継続監視` / `備考` を更新し、新規のみ追加
- 本日報告したAI攻撃は `reported-ai-attacks.md` の該当行を更新する
  フォーマット: `インシデント名 / CVE等` をキーに `最終状態` / `最終更新日` / `継続監視` / `備考` を更新し、新規のみ追加
- 出力先ディレクトリ `outputs/YYYY-MM-DD/` を作成し、以下6ファイルを保存する:
  1. `YYYY-MM-DD-security-report.json` — Section 1〜4 全データ（必須・基本形式）
  2. `YYYY-MM-DD-security-report.txt` — 全セクション完全版（Section 1〜4）
  3. `YYYY-MM-DD-security-report-cve.txt` — Section 3: 製品別CVE
  4. `YYYY-MM-DD-security-report-zeroday-trends.txt` — Section 2: ゼロデイ・トレンド
  5. `YYYY-MM-DD-security-report-ai.txt` — Section 1: AI攻撃動向
  6. `YYYY-MM-DD-security-report-soc.txt` — Section 4: SOC推奨情報
  7. `YYYY-MM-DD-security-report-neighbor.txt` — Section 5: 周辺諸国動向（`render_neighbor_section.py` が生成）
  8. `YYYY-MM-DD-security-report-infra.txt` — Section 6: 攻撃基盤プロファイル（`render_infrastructure_section.py` が生成）
  9. `YYYY-MM-DD-token-usage.json` — 実行トークン量・料金概算（運用メタ情報・下記で生成）
- **トークン使用量・料金概算を計測する（毎回必須・commit 前に1回だけ実行する）**:

  ```bash
  python3 scripts/token_usage_report.py --label "daily report ${TODAY}" \
    --output "outputs/${TODAY}/${TODAY}-token-usage.json"
  ```

  - 集計元は Claude Code のセッショントランスクリプト。Step 1〜3 で並列起動した
    サブエージェントの消費分（`<session-id>/subagents/agent-*.jsonl`）も合算される
  - 内訳はキャッシュ書き込み（5m=1.25倍 / 1h=2.0倍）・読み出し（0.1倍）を分けて算出する。
    長時間の日次実行ではキャッシュ分が支配的になる
  - **料金は公開単価に基づく概算**であり、定額プラン利用時の実請求額とは一致しない
  - 保存済み JSON から同じ数値を再描画できる（PR本文・チャット報告で数値を一致させる）:
    `python3 scripts/token_usage_report.py --from-json "outputs/${TODAY}/${TODAY}-token-usage.json" --format markdown`
  - 単価改定・新モデル追加時は `scripts/token_usage_report.py` の `PRICES_USD_PER_MTOK` を更新する
- コミット直前に `python3 scripts/check_reported.py`・`python3 scripts/validate_observations.py`・
  `python3 scripts/validate_forecasts.py`・`python3 scripts/check_knowledge_untouched.py`・
  `python3 scripts/check_report_consistency.py --date ${TODAY}`・
  `python3 scripts/check_forecast_consistency.py --date ${TODAY}`・
  `python3 scripts/validate_temporal_integrity.py --date ${TODAY}`・
  `python3 scripts/run_manifest.py --date ${TODAY} --verify` を
  実行し、違反があれば修正してからコミットする
  （validate_temporal_integrity は「結果より前に予報を固定した」ことを反証可能にする
  fail-closed ゲート。証拠の取得時刻が cutoff より後／発行時点で既に KEV 収載済み／
  検証窓が発行時刻より前に始まる／予報本文のハッシュ不一致 のいずれかがあれば
  **予報を公開しない**。詳細は pipeline-forecast-verification.md「M5 時刻順序ゲート」。
  ★戦況・観測の成果物は予報ゲートが落ちても生成・コミットしてよい）
  （check_forecast_consistency は当日発行分の予報について、hit_criteria の日付範囲が
  `[forecast_date, deadline_date]` と一致するか〔M4-b・Issue #162〕、E3 の的中条件が
  固定一次ソースを名指ししているか〔Issue #132 所見1〕、`related_observation_ids` が
  実在かつ主題と一致する観測を指しているか〔同 所見2〕を機械検査する。読み取り専用。
  **`--date` を付けずに全履歴を検査すると発行済み予報の既知違反で非ゼロ終了する**
  — 発行済み予報は当時の記録であり修正しない〔原則D〕ため、日次では必ず `--date` を付ける）
  （validate_neighbor_context は Section 5 の fail-closed ゲート。事実への『（推測）』混在・
  根拠の無い帰属・国営メディアの注意書き欠落・ゲート対象の未処理・観測や予報への
  nbr- ID の混入のいずれかがあればコミットしてはならない。日次では必ず
  `python3 scripts/validate_neighbor_context.py --date ${TODAY} --scan ".cache/daily-security-intel/${TODAY}/neighbor-scan.json" --require`
  を実行する。読み取り専用）
  （validate_infrastructure_context は Section 6 の fail-closed ゲート。レポートの IoC を落とした／
  存在しない指標を足した、summary が照会記録からの再計算と食い違う、非公開アドレスや IoC 自身へ
  照会している、取得証跡が不正、観測や予報に inf- ID が混入しているのいずれかがあればコミットしてはならない。
  日次では必ず `python3 scripts/validate_infrastructure_context.py --date ${TODAY} --require` を実行する。読み取り専用）
  （validate_nexus_integrity は NX-1（Step 3.7）の fail-closed ゲート。台帳・候補のハッシュ、時刻、
  shadow の間は公開しない、予報の根拠に Section 5・6 を入れていない、観測を cutoff 時点で読み直して
  同じ候補が再現できる、のいずれかが破れたら `forecaster/candidates/nexus/` を**コミットしてはならない**
  （レポートや TF-1 の成果物は止めない）。日次では必ず `python3 scripts/validate_nexus_integrity.py --date ${TODAY}`
  を実行する。読み取り専用）
  （check_report_consistency は JSON と派生テキスト5種〔neighbor_context / infrastructure_context を持つ日は追加のテキストも〕の食い違いを機械検査する。
  **テキストにあって JSON に無い CVE ID** はエラーになる — テキスト側だけに書かれた情報は
  観測へ取り込まれず、人が読む記録と機械が学習する記録が乖離するため、
  JSON へ反映するかテキストから除いてから再実行すること）
  （check_knowledge_untouched は knowledge/ の無変更を機械的に確認する。失敗した場合は
  knowledge/ の変更を revert してからコミットし、意図した補正は Issue/PR として提案する）
- 変更ファイル（reported-*.md / outputs/YYYY-MM-DD/ / forecaster/ の Step 3.5 成果物、
  および `forecaster/candidates/nexus/`〔NX-1・`validate_nexus_integrity.py` が通ったときだけ〕）を
  git add → git commit → git push する。コミットメッセージ: `daily report: YYYY-MM-DD`
- **main への反映経路は 1 つに固定する（2026-12-21 user-decision (01rabbit)・12-18 欠測の再発防止）。**
  実行環境が「claude/… ブランチで開発せよ」と案内していても、それは main への push が
  **拒否される**ことを意味しない（2026-12-20 に `git push origin HEAD:main` が成功している）。
  「拒否された」と判断してよいのは、実際に push コマンドが非ゼロで終了したときだけである。
  1. 必ず最初に main へ直接 push する（セッションブランチへの push は任意・併用可）:
     `git push origin HEAD:main`
  2. 1 が成功したら PR は作らない。日次サマリーに「main 直接反映（コミット SHA）」と記す
  3. 1 が**実際に拒否された場合のみ**、同一ランの中で次を最後まで行う:
     a. push 先ブランチから main への PR を作成する（draft で可）
     b. 直ちに ready for review へ変更する（`pulls/{n}/ccr/ready_for_review`）
     c. 直ちにマージする。auto-merge はリポジトリ設定で無効（"Auto-merge is not enabled"）の
        ため、`pulls/{n}/merge`（マージ方式: merge）を直接呼ぶ
     d. c も失敗した場合（必須レビュー・失敗中のチェック等）のみ、日次サマリーに
        「PR #n マージ不可・理由」を 1 行記録し、PushNotification で通知する
  - 反映は必ずランの中で完結させる。draft PR を残したまま終了しない。
    2026-12-18 は draft PR #387 を残して終了したため成果物が main に入らず、
    翌日のランと衝突して欠測日になった
  - 健全性チェック（daily-healthcheck.yml）は未マージ PR に成果物があるとアラートを抑止するため、
    draft 放置は「未実行」としても検知されにくい（2026-12-21 に抑止へ経過時間の上限を追加）
  （2026-08-18 user-decision (01rabbit): 日次レポートPRは今後自動的にmainへマージする方針）
- 保存完了後、`security-report.txt`（全セクション完全版）の全文をチャットに表示する
- 続けて Step 5 の日次サマリー（日本語）を生成し、チャットの最終メッセージとして表示する

### Step 5: 日次サマリー表示（日本語・毎回必須）

パイプライン完了の都度、実行結果の要点を日本語サマリーとしてチャットの**最終メッセージ**で
表示する（Routine 実行では最終メッセージが実行結果として利用者に通知されるため、
`security-report.txt` 全文表示より**後**、一番最後に出力すること）。

サマリーには以下を順に含める（全項目必須。該当なしの項目は「なし」と明記する）:

1. **実行日・対象期間**: レポート日付と調査対象期間（JST）
2. **セクション別件数**:
   - Section 1（AI攻撃動向）: 本編 / 参考A / 参考B
   - Section 2（ゼロデイ・トレンド）: ゼロデイ特報 / APT本編 / 注目CVE
   - Section 3（製品別CVE）: 本編 / 参考A / 参考B / 除外
   - Section 4（SOC推奨情報）: 高 / 中 / 低
3. **本日のハイライト**: 最重要トピック最大3件を各1〜2文で
   （ゼロデイ特報 → KEV追加 → 高優先度SOC情報 → その他 の順で優先）
4. **発行予報**: 予報ID・主題・確度・outcome_channel・deadline。
   発行なしの場合は「本日の新規予報なし」とその理由を1行で
5. **観測・ベースライン**: 正規化した観測件数・techniques 付与件数・
   ベースライン期間（`_baseline_period_days`）と有効性フラグ
6. **網羅スイープ**: スイープ候補件数 / 未処理件数 / KEV窓内追加件数 /
   EUVD窓内全量件数（うち NVD/KEV 未収載件数）
   （Step 0.7 が失敗した場合は「スイープ未実行」を、EUVD のみ失敗した場合は
   「EUVD列挙なし（NVD+KEVのみ）」を、それぞれ影響とあわせて1行で明記する）
7. **トークン使用量・料金概算**: 合計トークン数と USD 概算（Step 4 で保存した
   `token-usage.json` の数値をそのまま使う。概算である旨を併記する）
8. **実行状態**: Step 4 の各バリデーションの結果、Step 3.9 突合の合否、
   コミット/push 先ブランチ名、PR を作成した場合はその番号
9. **周辺諸国動向（Section 5）**: 走査候補件数 / ゲート対象件数 / 採用 / 除外 / 未処理件数と、
   国別の採用件数（走査が失敗した場合は『周辺諸国走査なし』とその影響を1行で明記する）。
   Section 5 は報告専用で予報には使っていない旨は書かなくてよい（検証器が確認済み）
10. **攻撃基盤プロファイル（Section 6）**: 実行状態（ok / partial / failed / no_indicators）、
    指標数（補強 / スキップ / 解析不能）、照会数（成功 / データなし / 失敗）。
    `partial` / `failed` の場合は取得できなかったソースと影響を1行で明記する
11. **NX-1（国別 nexus 活動の確認予報・shadow）**: 発行 / 棄権の件数と、検証器の合否。
    shadow のため**個別の確率は書かない**（公開しない）。棄権があれば理由を1行で

表示形式:
- 日本語プレーンテキスト（チャット表示用のため、レポート本文と同様に装飾記法へ依存しない）
- 全体で30行以内を目安に要点のみ記載する（詳細はレポートファイルへの参照で足りる）
- 事実（観測）と推測を区別し、推測には「（推測）」を明記する（行動原則2）

push 先がセッションブランチとなり PR を作成する場合は、同じサマリーを PR 本文にも含めること。

## 出力先
- `outputs/YYYY-MM-DD/YYYY-MM-DD-security-report.json`（基本形式・全セクション）
- `outputs/YYYY-MM-DD/YYYY-MM-DD-security-report.txt`（全セクション完全版）
- `outputs/YYYY-MM-DD/YYYY-MM-DD-security-report-cve.txt`（Section 3: 製品別CVE）
- `outputs/YYYY-MM-DD/YYYY-MM-DD-security-report-zeroday-trends.txt`（Section 2: ゼロデイ・トレンド）
- `outputs/YYYY-MM-DD/YYYY-MM-DD-security-report-ai.txt`（Section 1: AI攻撃動向）
- `outputs/YYYY-MM-DD/YYYY-MM-DD-security-report-soc.txt`（Section 4: SOC推奨情報）
- `outputs/YYYY-MM-DD/YYYY-MM-DD-security-report-neighbor.txt`（Section 5: 周辺諸国動向）
- `outputs/YYYY-MM-DD/YYYY-MM-DD-security-report-infra.txt`（Section 6: 攻撃基盤プロファイル）
- `outputs/YYYY-MM-DD/YYYY-MM-DD-token-usage.json`（トークン量・料金概算・運用メタ情報）
- `reported-cves.md` / `reported-apts.md` / `reported-ai-attacks.md`（追記）
- `forecaster/observations/` `forecaster/baseline/` `forecaster/forecasts/daily/`（Step 3.5）
- `forecaster/candidates/nexus/YYYY-MM-DD.json`（NX-1 の台帳・shadow・Step 3.7）

## 出力形式の原則
- Markdownコードブロック・見出し記号・テーブル記法を使わない
- プレーンテキスト
- 詳細は pipeline-3-weighting.md の「出力形式」セクションを参照
