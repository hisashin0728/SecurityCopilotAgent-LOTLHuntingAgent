# LOTL 攻撃兆候調査エージェント (LOTLHunting)

> Microsoft Defender XDR の Advanced Hunting を使用して、Living off the Land（LOTL / 環境寄生型）攻撃の兆候を定期的に調査し、日本語 Markdown レポートを生成する Security Copilot カスタムエージェント。

---

## 概要

| 項目 | 内容 |
|---|---|
| プラグイン種別 | Agent（スケジュール / 手動トリガー） |
| モデル | gpt-4.1 |
| トリガー | PowerAutomate 連携（手動 / スケジュール） |
| データソース | Defender XDR Advanced Hunting（DeviceProcessEvents / DeviceNetworkEvents / DeviceFileEvents） |
| 出力形式 | Markdown レポート |

---

## 検出カバレッジ

本エージェントは以下の LOTL 攻撃テクニックを包括的に検出します。

| カテゴリ | 検出対象 | MITRE ATT&CK |
|---|---|---|
| LOLBin 実行 | wmic, psexec, certutil, bitsadmin, mshta, regsvr32, rundll32, msbuild, installutil, cmstp, cscript, wscript 等 24 種 | T1218, T1047, T1569 |
| PowerShell 悪用 | エンコードコマンド、ダウンロードクレードル、IEX、Base64 デコード、リフレクション、実行ポリシーバイパス、Defender 無効化 | T1059.001, T1562.001 |
| 不審なプロセスチェーン | Office アプリ → cmd/powershell/wscript 等（マクロ攻撃の兆候） | T1204.002, T1566.001 |
| LOLBin 外部通信 | certutil, bitsadmin, mshta 等によるパブリック IP への接続（C2 / ダウンロード） | T1105, T1071 |
| ファイルステージング | LOLBin による .exe/.dll/.ps1/.bat/.vbs 等の作成・配置 | T1105, T1036 |
| 永続化 | WMI リモート実行、schtasks タスク作成、sc.exe サービス登録、reg.exe Run キー登録、シャドウコピー削除 | T1053, T1543, T1547, T1490 |

---

## 調査ワークフロー

```
Phase 1: GetLOLBinProcessExecution
        DeviceProcessEvents — LOLBin 実行の集計（種類別実行回数・影響デバイス・コマンドライン）
        ↓
Phase 2: GetSuspiciousPowerShellActivity
        DeviceProcessEvents — 不審な PowerShell パターンの検出
        ↓
Phase 3: GetSuspiciousProcessChains
        DeviceProcessEvents — Office → Shell の親子プロセスチェーン検出
        ↓
Phase 4: GetLOLBinNetworkConnections
        DeviceNetworkEvents — LOLBin によるパブリック IP 接続の集計
        ↓
Phase 5: GetSuspiciousFileStagingByLOLBin
        DeviceFileEvents — LOLBin によるファイル作成・配置の検出
        ↓
Phase 6: GetWMIAndPersistenceAbuse
        DeviceProcessEvents — WMI/schtasks/sc/reg による永続化の検出
        ↓
Markdown レポートを生成（9セクション構成）
```

---

## レポート構成

生成されるレポートは以下のセクションで構成されます。

| セクション | 内容 |
|---|---|
| 1. エグゼクティブサマリー | カテゴリ別検知件数とリスク評価（🔴/🟡/🟢）、総合リスクレベル |
| 2. LOLBin 実行検知 | LOLBin 種類別の実行回数・影響デバイス・ユーザー・コマンドラインサンプル |
| 3. PowerShell 悪用検知 | パターン別（エンコード/ダウンロード/バイパス等）のグループ化された検知結果 |
| 4. 不審な親子プロセスチェーン | Office アプリからのシェル起動一覧（マクロ攻撃の兆候） |
| 5. LOLBin 外部通信 | LOLBin 種類別の接続回数・ユニーク外部 IP 数・接続先サンプル |
| 6. ファイルステージング | LOLBin によるファイル作成一覧（ファイル名・パス・サイズ） |
| 7. WMI / スケジュールタスク / 永続化 | 永続化手法の分類付き一覧（リモート実行/永続化/痕跡隠滅/サービス改ざん） |
| 8. 総合分析 | 相関分析、攻撃キルチェーン観点の分析、MITRE ATT&CK マッピング |
| 9. 推奨対策 | 優先度付きアクション（即時対応/調査強化/予防的対策） |

---

## 含まれるファイル

| ファイル | 説明 |
|---------|------|
| `LOTLHunting.yaml` | Security Copilot Agent マニフェスト（YAML） |
| `LOTLHunting_card.html` | プラグインカード（ビジュアル概要） |

---

## 前提条件

### Microsoft Security Copilot
- カスタムプラグインのアップロード権限

### Microsoft Defender XDR
- **Advanced Hunting** の実行権限
- 以下のテーブルへのアクセス権限:
  - `DeviceProcessEvents` — プロセス実行ログ
  - `DeviceNetworkEvents` — ネットワーク接続ログ
  - `DeviceFileEvents` — ファイル操作ログ
- **Microsoft Defender for Endpoint** がデバイスにオンボード済みであること

---

## セットアップ

### 1. プラグインのアップロード

1. [Microsoft Security Copilot](https://securitycopilot.microsoft.com) にサインインします。
2. **設定** → **カスタムプラグインの管理** → **プラグインの追加** を選択します。
3. `LOTLHunting.yaml` をアップロードします。
4. プラグインを有効化します。

### 2. 手動実行

Security Copilot の **Agents** 画面から `LOTLHuntingAgent` を選択し、手動で実行できます。

### 3. Power Automate による定期実行（推奨）

Power Automate フローを作成して定期的にエージェントをトリガーします。

```
┌─────────────────┐     Security Copilot     ┌────────────────────┐
│  Power Automate  │ ───── コネクタ ────────▶ │  LOTLHuntingAgent  │
│  (Recurrence)    │ ◀──── Markdown ──────── │  (Defender KQL)    │
└─────────────────┘                           └────────────────────┘
        │
        ▼
  メール送信 / Teams 投稿 / SharePoint 保存
```

**フロー設定例:**

| ステップ | アクション | 設定 |
|---|---|---|
| 1 | Recurrence | 毎週月曜 09:00 |
| 2 | Submit a Security Copilot prompt | Direct Skill: `LOTLHunting.OrchestrateLOTLHunting` |
| 3 | Send an email (V2) / Post message in a chat or channel | 本文にレポートを挿入 |

---

## スキル一覧

| スキル名 | 形式 | 説明 |
|---------|------|------|
| `OrchestrateLOTLHunting` | Agent | メインオーケストレーター — 6つの KQL スキルを順次実行し Markdown レポートを生成 |
| `GetLOLBinProcessExecution` | KQL (Defender) | LOLBin 24 種の実行状況を集計（実行回数・影響デバイス・コマンドライン） |
| `GetSuspiciousPowerShellActivity` | KQL (Defender) | エンコードコマンド・ダウンロードクレードル等の不審な PowerShell 実行を検出 |
| `GetSuspiciousProcessChains` | KQL (Defender) | Office アプリ→シェルの不審な親子プロセスチェーンを検出 |
| `GetLOLBinNetworkConnections` | KQL (Defender) | LOLBin によるパブリック IP への外部接続を集計 |
| `GetSuspiciousFileStagingByLOLBin` | KQL (Defender) | LOLBin による実行ファイル・スクリプトの作成・配置を検出 |
| `GetWMIAndPersistenceAbuse` | KQL (Defender) | WMI リモート実行・タスクスケジューラ・サービス登録・レジストリ永続化を検出 |

---

## トラブルシューティング

| 症状 | 原因 | 対処法 |
|------|------|--------|
| KQL スキルがデータを返さない | Defender for Endpoint が未オンボード | 対象デバイスが MDE にオンボードされているか確認 |
| LOLBin 検知が大量すぎる | 正規利用の LOLBin が多い環境 | レポートの「正規利用と攻撃利用の判別ポイント」を参考に False Positive をフィルタ |
| PowerShell 検知が多い | IT 管理スクリプトの正規利用 | 管理者アカウント・管理デバイスを把握し、レポートと照合 |
| レポートが英語で出力される | Agent Instructions の言語設定 | YAML の Instructions 先頭に日本語出力ルールが記載されていることを確認 |
| Power Automate でタイムアウト | エージェント処理時間超過 | Security Copilot コネクタのタイムアウト設定を延長 |

---

## ライセンス

MIT
