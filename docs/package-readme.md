# PC Black Box {{VERSION}}

[日本語](#日本語) / [English](#english)

## 日本語

このファイルは `PC-Black-Box-v{{VERSION}}-win-x64.zip` に同梱する説明書です。リポジトリのREADMEは公開済みの版を案内するため、ZIPにはこの版専用の説明書を入れています。使い方の詳細は[リポジトリのREADME](https://github.com/Elysia20220909/PC-Black-Box/blob/main/README.md)を参照してください。

### 同梱物

- `PC Black Box.exe` と実行に必要なDLL、`PC Black Box.deps.json`、`PC Black Box.runtimeconfig.json`
- `LICENSE`（本体のMITライセンス）、`THIRD-PARTY-NOTICES.md`（第三者コンポーネントの通知）、`CHANGELOG.md`、この `README.md`

### 必要な環境

- [.NET 10がサポートするWindows](https://learn.microsoft.com/ja-jp/dotnet/core/install/windows#supported-versions)のx64環境。Windows 10は対象のLTSC / Enterprise版に限られます。
- [x64版 .NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0) の10.0.15以降の10.0.x。ZIPにはランタイムを含みません。この版は、選ばれた .NET が10.0.15未満または別のメジャー版なら、ファイルの検査前に終了します。
- 通常権限で起動します。管理者としての起動は拒否されます。

### 起動の前に

- ZIPと一緒に公開された `PC-Black-Box-v{{VERSION}}-win-x64.zip.sha256` と、ZIPのSHA-256を照合してください（`Get-FileHash -LiteralPath '.\PC-Black-Box-v{{VERSION}}-win-x64.zip' -Algorithm SHA256`）。
- ZIP全体を展開し、EXEとDLL、説明書、ライセンス文書を一緒に保ちます。EXEだけを取り出さないでください。

この版のEXEとDLLにはAuthenticode署名がありません。SmartScreenの警告が表示されます。ハッシュ一致は同じファイルであることの確認で、安全性や発行者の信頼を保証しません。警告を消すためだけにWindowsの保護機能を無効にしないでください。

一般配布の条件は確定していません。同梱するMicrosoft SDKコンポーネントの扱いを含め、[利用・配布条件の確認状況](https://github.com/Elysia20220909/PC-Black-Box/blob/main/docs/distribution-status.md)を確認してください。脆弱性の報告は[セキュリティ方針](https://github.com/Elysia20220909/PC-Black-Box/blob/main/SECURITY.md)に従ってください。

## English

This file is the readme bundled in `PC-Black-Box-v{{VERSION}}-win-x64.zip`. The repository READMEs describe the published preview, so the ZIP carries this readme for its own version instead. See the [repository README](https://github.com/Elysia20220909/PC-Black-Box/blob/main/README.en.md) for full usage.

### Contents

- `PC Black Box.exe` with the DLLs it needs, `PC Black Box.deps.json`, and `PC Black Box.runtimeconfig.json`
- `LICENSE` (MIT License for the application), `THIRD-PARTY-NOTICES.md` (third-party notices), `CHANGELOG.md`, and this `README.md`

### Requirements

- An x64 edition of [Windows supported by .NET 10](https://learn.microsoft.com/en-us/dotnet/core/install/windows#supported-versions). Windows 10 support is limited to the listed LTSC / Enterprise releases.
- The [x64 .NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0), version 10.0.15 or later in the 10.0.x series. The ZIP does not include the runtime. This version exits before inspecting any files if the selected .NET runtime is below 10.0.15 or belongs to another major version.
- Run the application as a standard user. Elevated startup is refused.

### Before starting

- Compare the ZIP's SHA-256 with `PC-Black-Box-v{{VERSION}}-win-x64.zip.sha256`, published next to it (`Get-FileHash -LiteralPath '.\PC-Black-Box-v{{VERSION}}-win-x64.zip' -Algorithm SHA256`).
- Extract the entire ZIP and keep the EXE, DLLs, readme, and license documents together. Do not copy the EXE on its own.

The EXE and DLLs in this build carry no Authenticode signature, so SmartScreen shows a warning. A matching hash establishes correspondence with the checked file, not software safety or a trusted publisher. Do not disable Windows protection simply to suppress a warning.

Distribution terms are not settled. Check the [usage and distribution status](https://github.com/Elysia20220909/PC-Black-Box/blob/main/docs/distribution-status.md), including how the bundled Microsoft SDK components are handled. Report vulnerabilities as described in the [security policy](https://github.com/Elysia20220909/PC-Black-Box/blob/main/SECURITY.md).
