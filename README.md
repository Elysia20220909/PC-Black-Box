# StillLens

ファイルを動かさず、手掛かりを見る。

Inspect files without running or uploading them.

[English](README.en.md) / [公開済みプレビュー](https://github.com/Elysia20220909/PC-Black-Box/releases/tag/v0.15.0-preview.1) / [利用・配布条件](docs/distribution-status.md) / [セキュリティ方針](SECURITY.md)

StillLensは、PC Black Boxからの名称移行を準備しているWindows向けファイル検査ツールです。ダウンロードしたファイルを実行・アップロードせず、署名、入手元、実際の形式、注意すべき特徴をローカルで整理します。安全を断定するのではなく、判断の根拠と調べ切れなかった範囲を示します。

> 現在公開されているアプリ名はPC Black Boxです。リポジトリURL、EXE名、設定保存先はまだ変更していません。本体のソースは[MITライセンス](LICENSE)で公開しています。第三者コンポーネントは各自の条件に従います。公開済みZIPには梱包時の利用条件が同梱されたままで、Microsoft SDKコンポーネントの受領者同意も未解決です。ダウンロードできることを、一般配布の条件が整ったこととは扱いません。[現在の確認状況](docs/distribution-status.md)を先に確認してください。

## こんなときに

- ダウンロードしたファイルの署名と入手元を、開く前に確認したい。
- 拡張子と実際の形式が合っているか、ショートカットがどこを指しているか調べたい。
- ZIPの内容について、確認できた根拠と未調査の範囲を分けて読みたい。

ウイルス対策ソフト、動的サンドボックス、クラウド評価サービスの代替ではありません。`CLEAR`は安全保証ではなく、`COMPLETE`も対象が安全という意味ではありません。対象の実行、削除、隔離、修復は行いません。

## 公開済み版を確認する

[PC Black Box v0.15.0-preview.1](https://github.com/Elysia20220909/PC-Black-Box/releases/tag/v0.15.0-preview.1)に、次のファイルがあります。

- `PC-Black-Box-v0.15.0-preview.1-win-x64.zip`
- `PC-Black-Box-v0.15.0-preview.1-win-x64.zip.sha256`

公開済みプレビューを実行する手順です。ZIPには[MITライセンス](LICENSE)と第三者コンポーネントの通知を同梱しています。

### 必要な環境

- [.NET 10がサポートするWindows](https://learn.microsoft.com/ja-jp/dotnet/core/install/windows#supported-versions)のx64環境。Windows 10は対象のLTSC / Enterprise版に限られます。
- [x64版 .NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0) の10.0.16以降を使用してください。公開済みの `v0.15.0-preview.1` は、選ばれた .NET が 10.0.16 未満または別のメジャー版なら、ファイルの検査前に終了します。起動前に x64 版の `dotnet --list-runtimes` で `Microsoft.WindowsDesktop.App` の 10.0.16 以降の 10.0.x があることを確認してください。ZIPにはランタイムを含みません。実行だけならSDKは不要です。
- アプリは通常権限で使用します。管理者としての起動は拒否されます。

### 確認してから起動する

- ZIPとSHA-256ファイルを取得し、ZIPのハッシュを照合します。ファイル名を付け替えていない場合は、保存先で次のコマンドを使えます。

  ~~~powershell
  Get-FileHash -LiteralPath '.\PC-Black-Box-v0.15.0-preview.1-win-x64.zip' -Algorithm SHA256
  Get-Content -LiteralPath '.\PC-Black-Box-v0.15.0-preview.1-win-x64.zip.sha256'
  ~~~

- ZIP全体を展開し、EXEとDLL、説明書、ライセンス文書を一緒に保ちます。EXEだけを取り出さないでください。
- 同梱READMEと第三者ライセンス文書を確認し、`PC Black Box.exe`を通常権限で起動します。

この版のEXEとDLLにはAuthenticode署名がありません。SmartScreenの警告が表示されます。ハッシュ一致は検証対象と同じファイルであることを確認するもので、安全性や発行者の信頼を保証しません。警告を消すためだけにWindowsの保護機能を無効にしないでください。

## 基本操作

- ファイルまたはフォルダーを選び、`調査開始`（`F5`）を押します。
- `概要`で判定・5 観点の完全性・主な所見を確認し、`ファイル`で検索や`すべて`・`高`・`確認`・`低`・`所見なし`・`未完了`の絞り込みから根拠を読みます。
- 必要に応じて`レポート`で Markdown / JSON を切り替えて確認・画面内検索（`Ctrl+F`）し、ローカルへ保存します。`Esc`で実行中の調査の停止やドロワー・検索バーを閉じられます。

タイトルバー右上の`文字: 小`で文字の大きさ（標準 / 小 / 最小）、`English` / `日本語`（`Alt+L`）で表示言語を切り替えられます（公開済みの `v0.15.0-preview.1` は旧画面構成で、文字サイズ切替・`未完了`絞り込み・レポート検索を含みません）。設定保存先は引き続き`%LOCALAPPDATA%\PCBlackBox\settings.json`です。過去の 0.12.0 基準の記述は[技術リファレンス](docs/reference-main.md#基本操作)を参照してください。

対象やレポートを自動送信しません。ただし、レポートにはファイル名、入手元ホスト、ハッシュ、対象内の文字列が含まれます。共有前に内容を確認してください。照会URLを別途ブラウザーで開けば、ハッシュが外部サービスへ送られます。クリップボード履歴や同期もWindowsの設定に従います。

## ソースとプレビューの違い

このソースからビルドした版も、公開済みの `v0.15.0-preview.1` と同じく、起動時に選ばれた .NET が 10.0.16 未満または別のメジャー版なら、ファイルの検査前に終了します。

バッチの保存先は全入力対象の外にしてください。検査に失敗した対象も含め、対象そのものや配下への保存は、出力・一時ファイルを作る前に拒否します。存在しない対象でも親から保存境界を検証できれば外への保存は可能ですが、曖昧なパスや境界を検証できない対象がある場合は保存全体を停止します。

現在のバッチJSONは `pc-black-box-batch-report-v4` です。各ファイルの項目と対象ごとの調査範囲の集計は、単一対象のJSONと同じ内容です。`summary.overallRisk` を廃止し、完了状況を含む `overallAssessment`、`overallCompleteness`、`incompleteTargets` に置き換えました。終了コードは、0が全対象の完了、1がレポート未保存、2がレポートを保存したものの未完了の対象ありです。`--file-list` と `--output` は各1回だけ指定できます。`--file-list` はローカルドライブ上の1MiB・1,000件までで、UNCパスとreparse pointは拒否します。v1で対象の絶対パスを出力していた `targets[].path` は、v2で削除済みです。`targets[].target` は表示名、`targets[].result.files[].path` は対象内の相対パスです。同名対象は入力順で対応付け、空の名前やドライブルートは `target` と表示します。v1の `path` を読む外部ツールは更新が必要です。対象内の証拠文字列に含まれるパスや個人情報は残るため、レポート全体を匿名化する機能ではありません。

この作業版では、現行mainのバッチCLI・シャドウスタック診断とGUIなし検証を維持し、プレビューのOLE内部解析を選択して移植しています。OpenMcdfは修正版3.4.0に固定しています。VBA本体やMSIテーブルの意味は解読せず、該当する構造は未完了と表示します。以下は過去の版の対応表です。現在の制限は[脅威モデル](THREAT_MODEL.md)、依存の出所は[第三者コンポーネント](THIRD-PARTY-NOTICES.md)を参照してください。

2026-09-10に確認した対応です。0.14.0-preview.1の行は2026-11-15、0.15.0-preview.1の行は2026-12-26に追加しました。今後の更新時には、タグとコミットを確認してください。

| 対象 | 基になるコミット | 注意点 |
|---|---|---|
| この文書変更のベースとなるmain 0.12.0 | `2278b0f` | OLE内部のストレージ木は解析しません。[技術リファレンス](docs/reference-main.md)はこの版の説明です |
| PC Black Box 0.13.0-preview.1 | `831eb7f` | PR #19のコミットから作成。mainへは未マージです。[この版のソース](https://github.com/Elysia20220909/PC-Black-Box/tree/831eb7fba4e2c7eb0a434d5e3a2240a0ee3a0c97)を参照してください |
| PC Black Box 0.14.0-preview.1 | `d20a384` | mainから作成した以前のプレビュー。MITライセンス、署名なし。GitHub Actionsでビルドしています |
| PC Black Box 0.15.0-preview.1 | `313fc76` | mainから作成した現在の公開プレビュー。MITライセンス、署名なし。GitHub Actionsでビルドしています |

0.13.0-preview.1の作成時には、展開後DLLの自己テスト111件、必須保護16/16、実行時境界9件を確認しました。0.14.0-preview.1は、ビルドしたGitHub Actionsの実行環境で自己テスト144件、必須保護16/16、実行時境界9件を確認しました。0.15.0-preview.1も、ビルドした実行環境で自己テスト191件、必須保護16/16、実行時境界9件を確認しました。いずれも当該の版と環境での結果であり、別PCの合格を示すものではありません。GUI操作と別PCでの起動は未確認です。

## 開発する人へ

本体の利用・変更条件を確認したうえで、ソースと依存関係をレビューしてからビルドしてください。必要なのは[Git](https://git-scm.com/downloads)と[.NET 11 SDK](https://dotnet.microsoft.com/download/dotnet/11.0)です（`global.json` で11.0.101以降のパッチを指定）。次はmainを取得する手順で、公開済みプレビューを再現する手順ではありません。

~~~powershell
git clone --branch main https://github.com/Elysia20220909/PC-Black-Box.git
cd PC-Black-Box
dotnet restore .\Destiny2BlackBox.csproj
dotnet build .\Destiny2BlackBox.csproj -c Release --no-restore
~~~

リポジトリは公開されているため、取得にGitHubの認証は不要です。`dotnet restore`は依存関係の取得と脆弱性情報の確認に通信します。アプリによる対象ファイルのアップロードとは別です。

検証とCLIレポート生成は、[変更提案の手順](CONTRIBUTING.md)と[開発・検証リファレンス](docs/reference-main.md#開発と検証)にまとめています。リファレンスは記載された過去のコミットに対応するため、現在の検証手順と境界は変更提案の手順を確認してください。ローカルビルドは配布物やインストール済みアプリを置き換えません。

一括検証のJSON（schema 2）は、ビルド用SDKと、セキュリティ確認・自己テスト・境界テストの製品プロセスが実際に使ったCLRの数値版・プロセスアーキテクチャを分けて記録します。取得できない値を導入済み一覧から推定せず、出力の不正や工程間の不一致は失敗として扱います。取得範囲と回帰テストは[検証手順](CONTRIBUTING.md#verification--検証)を参照してください。

## フィードバックと資料

試用・一般の不具合の連絡先: [ChloeFlora23047120947120@protonmail.com](mailto:ChloeFlora23047120947120@protonmail.com)。初回はバージョン、Windowsの版、症状と再現手順だけを送り、実際の調査対象、未編集のレポート、認証情報、個人パスは添付しないでください。メールの到達性は未確認で、返信時期は保証しません。

2026-11-29の再確認時点では、[Discussions](https://github.com/Elysia20220909/PC-Black-Box/discussions)とGitHubの非公開脆弱性報告機能が有効で、Issuesは無効です。Discussionsは使い方などの一般的な質問に利用できます。脆弱性や機密情報はDiscussionsを含む公開の場所へ投稿せず、[SECURITY.md](SECURITY.md)に従い、[Report a vulnerability](https://github.com/Elysia20220909/PC-Black-Box/security/advisories/new)から非公開で報告してください。

- [行動規範](CODE_OF_CONDUCT.md) / [相談と報告](SUPPORT.md)
- [利用・配布条件の確認状況](docs/distribution-status.md)
- [操作・検査範囲・上限のリファレンス](docs/reference-main.md)
- [変更履歴](CHANGELOG.md) / [脅威モデル](THREAT_MODEL.md)
- [変更提案](CONTRIBUTING.md) / [共同作業ルール](AGENTS.md)

名称移行だけで、既存の検査能力・安全境界・利用許諾は変わりません。ソースのコミットには実行ファイル、配布ZIP、署名鍵、個人設定、生成レポートを含めません。
