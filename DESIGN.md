# DESIGN.md — PC Black Box の画面の決まり

画面を変えるときの正典です。色・文字・スタイルの実際の値は [App.xaml](App.xaml) にあり、ここには**何のための値か**と**使い方**を書きます。値を変えるときは、必ず同じコミットで両方と自己テスト（[ProductSelfTest.Ui.cs](ProductSelfTest.Ui.cs)）を更新してください。

## 1. 基準体系と方針

Windows 11 向けのオフライン・フォレンジック検査ツールとして、次の基準を組み合わせています。

- **主基準 — [Microsoft Fluent 2](https://fluent2.microsoft.design/):** Windows 11 ネイティブのタイポグラフィ、4px 余白リズム、操作の反応、`WindowChrome` と DWM の自然なウィンドウ枠、アクセシビリティ設計。
- **補助基準 — [IBM Carbon Design System](https://carbondesignsystem.com/):** 高密度データテーブル（ファイル一覧）、5 観点テレメトリ、単一行の数値整列（Tabular numerals）と情報優先度設計。
- **安全・読みやすさ基準 — [WCAG 2.2](https://www.w3.org/TR/WCAG22/):** 通常テキスト 4.5:1 以上（SC 1.4.3）、操作部品の境界 3.0:1 以上（SC 1.4.11）、色だけに頼らない記号併用（SC 1.4.1）、キーボードフォーカス可視化（SC 2.4.7 / 2.4.11）。
- **依存の制約:** 外部 UI パッケージ・カスタムフォント・WebView2 は一切入れず、純 WPF と OS 付属フォントだけで実装します（`DisableNonSystemFonts`・`NoChildProcessCreation` を維持）。
- **見送った案:** Apple HIG（macOS/iOS 向け構造）、Material 3（Android/タッチ中心の余白と表現）、Primer / Ant Design（Web アプリ前提で WPF に写す利点が薄い）。

文章は独自に書いたもので、各ガイドラインの本文は転載していません。

## 2. 色（Single-Responsibility Color）

色には 1 つずつ明確な役目を割り当て、**主ボタン・現在地・危険度**を混ぜません。

| 役割 | キー | 値 | 使う場所 |
| --- | --- | --- | --- |
| サーフェス | `WindowBrush` / `ChromeBrush` / `PanelBrush` / `PanelAltBrush` | `#0D1015` / `#12161D` / `#161B23` / `#1E2530` | 奥から手前の順。影やグラデーションは使わない |
| 選択・幕 | `SelectedBrush` / `ScrimBrush` | `#283344` / `#CC0D1015` | 選択行・選択絞り込み / ドラッグ受け入れ時の静かなオーバーレイ |
| 状態ティント | `DangerTintBrush` / `WarnTintBrush` / `GoodTintBrush` / `InfoTintBrush` | `#2A161C` / `#2A2012` / `#13251F` / `#132234` | 判定ヒーロー、所見チップ、重要通知バナーの背景だけ |
| 線 | `BorderSubtleBrush` / `BorderBrush` / `BorderStrongBrush` | `#2B3442` / `#697689` / `#8593A8` | 装飾区切り / 操作部品の枠・スクロールつまみ（>= 3.34:1） / ホバー強調 |
| 文字 | `TextBrush` / `MutedBrush` | `#F2F4F8` / `#9EA9B8` | 本文・値 / ラベル・補足 |
| 主ボタン（物理キートップ） | `PrimaryKeyBrush`（文字は `OnPrimaryBrush`） | `#F2F4F8`（`#0D1015`） | 1 画面に最大 1 つ。完了後は `GhostButton` へ降格 |
| ブランド・現在地・フォーカス | `AccentBrush`（文字は `OnAccentBrush`） | `#FACD00`（`#0D1015`） | ブランドマーク、アクティブタブ下線、選択絞り込み枠、キーボードフォーカス枠、進捗バー |
| 操作の反応 | `HoverBrush` / `PressedBrush` | `#FFFFFF` / `#000000` | 半透明オーバーレイ（ホバー 6〜10%、押下 22%） |
| 状態前景色 | `GoodBrush` / `WarnBrush` / `DangerBrush` / `InfoBrush` | `#5AD1A4` / `#F5A13B` / `#FF7584` / `#6CB8FF` | 検査結果・完全性・セキュリティ基準だけ。飾りには使わない |

- XAML やコードに色の値を直接書かず、必ず `App.xaml` のキーを参照します。
- 状態は色だけに頼らず、必ず記号と文字を併用します（`▲` 危険/HIGH、`◆` 注意/REVIEW、`●` 情報/LOW、`✓` 良好/CLEAR、`△` 未完了）。

### WCAG 2.2 コントラスト比（計算値・自己テストで毎回検証）

| トークン | `Window` | `Chrome` | `Panel` | `PanelAlt` | `Selected` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `TextBrush` (`#F2F4F8`) | 17.31 | 16.47 | 15.69 | 14.00 | 11.58 |
| `MutedBrush` (`#9EA9B8`) | 8.00 | 7.62 | 7.26 | 6.47 | 5.36 |
| `GoodBrush` (`#5AD1A4`) | 10.06 | 9.58 | 9.13 | 8.14 | 6.73 |
| `WarnBrush` (`#F5A13B`) | 9.11 | 8.67 | 8.27 | 7.37 | 6.10 |
| `DangerBrush` (`#FF7584`) | 7.38 | 7.02 | 6.69 | 5.97 | 4.94 |
| `InfoBrush` (`#6CB8FF`) | 9.02 | 8.58 | 8.18 | 7.29 | 6.03 |
| `AccentBrush` (`#FACD00`) | 12.52 | 11.91 | 11.35 | 10.13 | 8.38 |
| `BorderBrush` (`#697689`) | 4.13 | 3.93 | 3.75 | 3.34 | —（選択時は `BorderStrong` / `Accent`） |
| `BorderStrongBrush` (`#8593A8`) | 6.11 | 5.82 | 5.54 | 4.94 | 4.09 |

- 主ボタン・強調: `OnPrimaryBrush` / `PrimaryKeyBrush` = **17.31:1**、`OnAccentBrush` / `AccentBrush` = **12.52:1**。
- ティント面: `DangerTint`（Text 15.51 / Danger 6.61）、`WarnTint`（Text 14.52 / Warn 7.64）、`GoodTint`（Text 14.53 / Good 8.45）、`InfoTint`（Text 14.60 / Info 7.61）。
- すべての文字・状態トークンは `SelectedBrush` 上を含め 4.5:1 以上、操作枠は 3.0:1 以上を満たし、`ProductSelfTest.Ui.cs` が毎回自動検証します。

## 3. 文字

| 段階 | キー | 標準 | 小（既定） | 最小 | 用途 |
| --- | --- | ---: | ---: | ---: | --- |
| 題名 | `TitleSize`、`PageTitle` | 20 | 18 | 16 | 判定バッジ、ページ見出し、待機見出し |
| 本文 | `BodySize`、`BodyText`、`SectionTitle` | 14 | 13 | 12 | 判定文、所見本文、区画見出し、ナビゲーション |
| 補足 | `CaptionSize`、`CaptionText`、`MonoCaption` | 12 | 11 | 10 | ラベル、表、チップ、ボタン、ステータスバー |
| 行の高さ | `WrappedLineHeight` | 20 | 18 | 16 | 折り返す説明文 |

- すべての文字サイズは `{DynamicResource ...}` で参照し、XAML・コードのどちらにも数値を直書きしません。
- Fluent 2 の最小 12px は「標準」で満たします。起動時の既定を「小」としているのは所有者の明示判断で、タイトルバーの「文字: 小」からいつでも標準・最小へ切り替えられます。
- 書体はシステム付属の `Segoe UI Variable Text, Segoe UI, Yu Gothic UI`、ハッシュ・相対パス・数値・レポートは `Consolas` を使用します。
- キーなしの暗黙 `TextBlock` スタイルは作りません（ボタン内の文字色を上書きする事故を防ぐため）。

## 4. 余白・形・ウィンドウ枠

- 余白は 4 の倍数を基本とし、区画内 12〜16px、部品間 4〜8px、画面外枠 16×12px を基準にします。
- 角の丸みは `Corner`（4px）と `ChipCorner`（3px）の 2 種類だけです。影・グラデーション・発光・左 4px アクセント線は使いません。
- タイトルバーは `WindowChrome`（高さ 38px）で構成し、`WindowChromeHelper` が DWM ダーク枠と Windows 11 角丸を安全に適用します（非対応の Windows 10 環境では例外を出さず標準枠へフォールバック）。
- `app.manifest` で `PerMonitorV2` を宣言し、複数モニターや高 DPI 環境でのスケーリング滲みを防ぎます。

## 5. 部品・情報設計・用語統一

- **主ボタンは 1 画面最大 1 つ:** `UiSessionState.GetPrimaryAction()` が管理します。待機画面は「ファイルを選ぶ」、対象選択後は「調査開始」、完了後の概要・ファイル画面では結果が主役となるため全ボタンを `GhostButton` へ降格し、レポート画面ではプレビュー中の形式に合わせて「Markdown を保存」または「JSON を保存」だけを主ボタンにします。
- **待機時のボタン重複排除:** 待機・ブロック画面ではコマンドバーの対象選択ボタン群を隠し、中央ドロップ領域のボタンだけを提示します。
- **5 観点完全性メーター:** 探索 / ハッシュ / 内容 / 署名 / 構造の 5 観点を、狭幅では 5 スロット・ストリップ、1200px 以上では右ペインの詳細テレメトリとして表示します。
- **1 ファイル即時証拠バー:** 対象が 1 ファイルのときは、概要画面からページ移動せずに SHA-256 の選択・コピー・照会 URL コピーを行えます。
- **常駐セキュリティ基準バーと開閉ドロワー:** 下部 32px のステータスバー右端に防御状態（例: `完全オフライン · 防御 16/16 +3 · v0.15.0`）を常駐させ、クリックでどのページからでも基準・調査範囲ドロワーを開閉できます。
- **重要通知バナー:** VirusTotal 照会 URL コピー時の外部開示・クリップボード履歴の注意、保存失敗、調査エラーなどを見逃せない通知は全幅折り返しバナー（`AutomationProperties.LiveSetting="Assertive"`）で表示します。
- **キーボード操作:** `Ctrl+O`（ファイル）、`Ctrl+Shift+O`（フォルダー）、`F5` / `Ctrl+Enter`（調査開始）、`Ctrl+1/2/3`（画面切替）、`Ctrl+F`（ファイル画面・概要ではファイル検索、レポート画面ではレポート内検索）、`Alt+L`（言語切替）、`Esc`（調査停止 → ドロワー閉 → レポート検索閉 → ファイル検索クリアの階層動作）。フォーカス枠はすべて `#FACD00` の `FocusRing` / `FocusRingInside` で統一し、消しません。

### 日英の用語統一

| 概念 | 日本語 | English |
| --- | --- | --- |
| 言語切替ボタン | `English`（英語へ切替） | `日本語`（日本語へ切替） |
| 重大度チップ | `危険` / `注意` / `良好` / `情報` | `Danger` / `Watch` / `Clear` / `Info` |
| リスク絞り込み | `すべて` / `高` / `確認` / `低` / `所見なし` / `未完了` | `All` / `High` / `Review` / `Low` / `Clear` / `Incomplete` |
| 署名表示 | `✓ 有効` / `未署名` / `対象外` / `信頼なし` / `改ざん疑い` / `失効` / `期限切れ` / `確認失敗` / `判定不能` | `✓ Valid` / `Not signed` / `Not checked` / `Not trusted` / `Hash mismatch` / `Revoked` / `Expired` / `Check failed` / `Indeterminate` |
| レポート見出し | `調査レポート（環境パス除外済み）`（「匿名化」は使わない） | `Inspection report (local paths excluded)` |
| 照会 URL 開示 | VirusTotal へのハッシュ送信と Windows クリップボード履歴を明示 | Discloses VirusTotal hash transmission and Windows clipboard history |

## 6. 窓の大きさとレスポンシブ

最小 **900×620**、既定 **980×690**、広幅ワークベンチ切替 **1200px 以上**（検証は 900×620 / 980×690 / 1400×900 の 3 サイズ × 日英 × 3 文字サイズ = 72 組み合わせ + 境界状態）。

- **< 1200px:** 概要は縦 1 列（判定ヒーロー＋5 スロット＋主な所見）、ファイル画面は上下分割（`GridSplitter` 付き、インスペクターのメタデータは 2 列、`SHA-256` 列は非表示でインスペクターに表示）。
- **>= 1200px:** 概要は左（判定ヒーロー＋主な所見）・右（5 観点詳細テレメトリ＋最優先確認ファイルカード）の 2 ペイン（セキュリティ基準は下部常駐バーから開閉）。ファイル画面は左（一覧＋`SHA-256` 列自動表示）・右（インスペクター、メタデータ 1 列）の左右分割。
- 調査対象の葉名（`TargetPillText` / `IdleTargetLeafText`）にはフルパス漏えいを防ぐため意図的に `ToolTip = null` を維持します。

## 7. 決まりから外れている箇所

| 箇所 | 内容 |
| --- | --- |
| `ToolTip` と OS ファイル選択ダイアログ | Windows 標準の描画・文字サイズを使うため、アプリ内の文字サイズ切替やダーク配色には連動しない場合があります（実機未確認） |
| Windows ハイコントラストテーマ | `SystemParameters.HighContrast` 検出時はウィンドウ外枠を 2px の強調枠へ切り替えますが、全トークンのシステムカラー辞書置換までは未実装です（実機未確認） |

## 参考にした一次資料

- [Fluent 2: Color](https://fluent2.microsoft.design/color) / [Typography](https://fluent2.microsoft.design/typography) / [Layout](https://fluent2.microsoft.design/layout) / [Shapes](https://fluent2.microsoft.design/shapes)
- [IBM Carbon Design System: Data table / Color / Spacing](https://carbondesignsystem.com/)
- [WCAG 2.2](https://www.w3.org/TR/WCAG22/)
- [WPF Desktop Guide: High DPI & WindowChrome](https://learn.microsoft.com/en-us/dotnet/desktop/wpf/)
