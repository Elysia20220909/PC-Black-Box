# DESIGN.md — PC Black Box の画面の決まり

画面を変えるときの正典です。色と文字の実際の値は [App.xaml](App.xaml) にあり、ここには
**何のための値か**と**使い方**を書きます。値を変えるときは、両方を同じコミットで直してください。

## 1. 土台は Fluent 2

Microsoft の [Fluent 2](https://fluent2.microsoft.design/) を手本にします。Windows だけで動く WPF アプリなので、
利用者がふだん触れている Windows の文字の大きさ・余白・操作の反応にそろえるのが自然だからです。

- 部品のライブラリは入れません。依存関係を増やさず、考え方と数値だけを `App.xaml` のスタイルで表します。
- 暗い背景と黄色はこのアプリの色として残します。Fluent の既定の青には置き換えません。
- 見送った案: Apple HIG（macOS / iOS 向け）、Material 3（Android 向けの部品と動き）、
  Primer・Ant Design・Carbon（Web の業務画面向けで、WPF に写す手間に見合わない）。

文章は独自に書いたもので、各ガイドラインの本文は写していません。

## 2. 色

| 役割 | キー | 使う場所 |
| --- | --- | --- |
| 背景 | `WindowBrush` `ChromeBrush` `PanelBrush` `PanelAltBrush` | 奥から手前の順。手前ほど明るい |
| 選択中 | `SelectedBrush` | 選んだ行と絞り込み。上に置く文字は `TextBrush` だけ |
| 線 | `BorderBrush` / `BorderStrongBrush` | 区切り、ボタンと入力欄の枠 / ファイルを落とす枠、カーソルを載せた入力欄、スクロールバー |
| 文字 | `TextBrush` / `MutedBrush` | 本文と値 / 見出しラベルと補足 |
| 強調 | `AccentBrush`（文字は `OnAccentBrush`） | 主ボタン、今いるページ、進捗 |
| 操作の反応 | `HoverBrush` / `PressedBrush` | カーソルを載せた / 押した部品に薄く重ねる |
| 状態 | `GoodBrush` `WarnBrush` `DangerBrush` `InfoBrush` | 検査や保護の結果だけ。飾りには使わない |

- XAML に色の値を直接書かず、必ずキーで参照します。
- 文字は背景との明るさの差を 4.5:1 以上にします。いまの値は次のとおりです（計算値、WCAG の式）。

| 文字 | `WindowBrush` | `PanelBrush` | `PanelAltBrush` | `SelectedBrush` |
| --- | --- | --- | --- | --- |
| `TextBrush` | 17.20 | 15.97 | 14.59 | 9.91 |
| `MutedBrush` | 7.12 | 6.61 | 6.04 | **4.10（使わない）** |
| `GoodBrush` | 10.20 | 9.47 | 8.65 | 5.88 |
| `WarnBrush` | 10.55 | 9.80 | 8.95 | 6.08 |
| `DangerBrush` | 6.59 | 6.12 | 5.59 | **3.80（使わない）** |
| `InfoBrush` | 8.68 | 8.06 | 7.36 | 5.00 |

`AccentBrush` の上の `OnAccentBrush` は 12.21 です。黄色の上に白い文字は置きません。
状態は色だけに頼らず、`LOW 10` のように必ず文字でも示します。

## 3. 文字

| 段階 | キー | 標準 | 小（最初の値） | 最小 | 用途 |
| --- | --- | --- | --- | --- | --- |
| 題名 | `TitleSize`、`PageTitle` | 20 | 18 | 16 | ページの題名、集計の値 |
| 本文 | `BodySize`、見出しは `SectionTitle` | 14 | 13 | 12 | 本文、ボタン、区画の見出し |
| 補足 | `CaptionSize`、`CaptionText` | 12 | 11 | 10 | ラベル、表、ヒント、フッター |
| 行の高さ | `WrappedLineHeight` | 20 | 18 | 16 | 折り返す文章 |

- 使う大きさは題名・本文・補足の 3 つだけです。`App.xaml` の値が「標準」で、「小」と「最小」は `MainWindow` の
  `ApplyTextSize` がそこから引いて作ります。必ず `DynamicResource` で参照し、数字を直接書きません。
- Fluent 2 の下限は 12 で、守っているのは「標準」だけです。「小」を最初の値にしたのは所有者の判断で、
  右上のボタンでいつでも標準へ戻せます。
- 書体は `Segoe UI`、日本語は `Yu Gothic UI`。ハッシュ値やレポートは `Consolas` です。
- 折り返す文章には行の高さ `WrappedLineHeight` を指定します。
- `TextBlock` 全体に効くスタイル（キーなし）を作りません。ボタンの中の文字まで上書きし、
  黄色いボタンの文字が白くなる不具合が実際に起きていました。

## 4. 余白と形

- 余白は 4 の倍数から選びます。部品の中 4・8、部品どうし 8・12、区画の内側と区画どうし 16。
- 角の丸みは `Corner`（4）。影、グラデーション、発光は使いません。区画は背景の明るさと 1px の線で分けます。
- ボタンと入力欄の高さは 32 以上です。表の行は、一度に多く見渡せるように 24 まで詰めます。

## 5. 部品

- **`ActionButton`（黄色）は 1 ページに 1 つ。** ほかの操作は `GhostButton` です。
- 絞り込みは `FilterButton`、ページ切り替えは `NavButton`。選択中は `Tag="active"` で示します。
- 集計の値は `MetricValueBox` に入れます。長い値は切れずに縮みます。
- 記号だけのボタン（`×` など）には `AutomationProperties.Name` を付けます。

操作の反応は、カーソルを載せると明るく、押すと暗く、使えないときは薄くします。
キーボードで選んだ部品には白い枠を出します。ボタンは `FocusRing`、隣とくっついている部品（ページ切り替え、
表のマス）は `FocusRingInside` です。入力欄と所見カードは、枠の色が黄色に変わります。どれも消してはいけません。

## 6. 窓の大きさ

最小 900×620、既定 980×690 です。画面を変えたら、最小・既定・1400×900 の 3 つを日本語と英語の両方で見ます。

- 文字の大きさは 3 段階とも見ます。
- 文字が途中で切れないこと。長くなりうるのは `REVIEW+INCOMPLETE 100` のようなリスクの値と、英語の説明文です。
- 入りきらない説明文はスクロールさせます。1 行で見せるファイル名や進み具合は末尾を「…」で省きます。
  進み具合は `ToolTip` で全文を出しますが、調査対象の名前には、コードが意図して `ToolTip` を付けていません。

## 7. 決まりから外れている箇所

いまの画面に残っている例外です。直したら、この表から消してください。

| 箇所 | 内容 |
| --- | --- |
| `MainWindow.xaml.cs` の `CreateFindingCard` | 所見カードの色・丸み・余白を、コードに直接書いている |
| 英語の表示文字列 | 見出しやボタンがすべて大文字。Fluent は文頭だけ大文字にする |
| `ToolTip` の文字 | Windows の大きさで出るため、文字の大きさの設定には連動しない見込み（未確認） |
| 記号だけのボタンの読み上げ名 | 日本語の表示でも英語（`Minimize`、`Close`、`Clear search`）。直すには `MainWindow.xaml.cs` の変更が要る |
| リスクの値 | もっとも長い値では、縮んで補足より小さくなる。同じ値を「主な所見」の見出しに本文の大きさで出している |

## 参考にしたページ

- [Fluent 2: Color](https://fluent2.microsoft.design/color)
- [Fluent 2: Typography](https://fluent2.microsoft.design/typography)
- [Fluent 2: Layout](https://fluent2.microsoft.design/layout)
- [Fluent 2: Shapes](https://fluent2.microsoft.design/shapes)
- [WCAG 2.2](https://www.w3.org/TR/WCAG22/)
