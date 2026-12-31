# Usage and distribution status / 利用・配布条件の確認状況

[日本語README](../README.md) / [English README](../README.en.md)

確認日: 2026-09-10。これは確認状況の整理であり、ライセンス契約、法的助言、一般配布の適法性を保証する文書ではありません。所有者が選択した本体の条件を記録し、第三者がそれぞれのライセンスから得る権利を制限しません。

Checked on 2026-09-10. This is a status record, not a license agreement, legal advice, or a blanket redistribution clearance. It records the owner's selected application terms without restricting rights granted under third-party licenses.

## 公開状態と名称 / Visibility and naming

| 項目 / Item | 確認した状態 / Verified status |
|---|---|
| Repository | `Elysia20220909/PC-Black-Box` is public |
| Published release | `v0.15.0-preview.1` is the only published prerelease. `v0.14.0-preview.1` and `v0.13.0-preview.1` are no longer published: their ZIP and SHA-256 files were withdrawn from GitHub Releases on 2026-12-27, and their release pages were deleted on 2026-12-31. Their tags remain |
| Release source | `v0.15.0-preview.1`: `313fc7624661a6711f4c007e5bbb30b6a25bfc1f` on main, built by the release workflow, unsigned. `v0.14.0-preview.1`: `d20a384ededc2703e6c3d9620c5408ddb43317c9` on main, built by the release workflow, unsigned. `v0.13.0-preview.1`: `831eb7fba4e2c7eb0a434d5e3a2240a0ee3a0c97` from PR #19; not merged into main |
| Documentation base | main 0.12.0, `6e37910e15d646b9590832da3a2ba37fc9008a4c`; application code unchanged since `2278b0feeed7aad47a80624b9f7813c4a61c439f` |
| Planned name | StillLens; the repository URL, EXE/DLL names, and settings location are unchanged |
| Application license | MIT License on main. It replaced the custom noncommercial terms from PR #20. The `v0.13.0-preview.1` ZIP bundled the terms it was packaged with; it was withdrawn from GitHub Releases on 2026-12-27 |
| Reporting channels | Rechecked on 2026-11-22: Discussions is enabled for non-sensitive general questions and GitHub private vulnerability reporting is enabled. Issues remains disabled; the general contact below has unverified delivery. Public channels are not for vulnerabilities or sensitive information |

`v0.13.0-preview.1` のZIPはPC Black Box名義の所有者確認用プレビューとして梱包されたものです。その後リポジトリがPublicになりましたが、ZIP内の説明や利用条件を更新したわけではありません。ダウンロード可能という事実と、一般配布の条件が確定したかどうかは区別します。このZIPは2026-12-27にGitHub Releasesから取り下げました。

The `v0.13.0-preview.1` ZIP was packaged as a PC Black Box owner-review preview before the repository became public. Making the repository public did not update its bundled text or settle its distribution terms. The existing ZIP has not been renamed, rebuilt, or repackaged for StillLens. The `v0.13.0-preview.1` ZIP was withdrawn from GitHub Releases on 2026-12-27.

2026-09-12、所有者の承認を得て `v0.13.0-preview.1` の公開リリース本文（2026-12-31にページごと削除）の文書リンクを訂正しました。利用・配布条件の確認状況とセキュリティ方針は、訂正済みのmainを参照します。利用条件は、旧リンク先と内容が同一であることを確認した公開済みコミット `adee10d92a481516d271cb06261eec20582aa448` に固定しました。本文のリンク先説明も更新していますが、利用条件そのものや既存ZIPへの適用判断は変更していません。

On 2026-09-12, the owner authorized corrections to the document links in the published release notes of `v0.13.0-preview.1`, which were deleted with their page on 2026-12-31. The usage/distribution status and security policy now link to the corrected main branch. The application terms are pinned to published commit `adee10d92a481516d271cb06261eec20582aa448`, after confirming that their content matches the previous target. The description of the linked status document was also updated; neither the terms themselves nor the decision about their application to the existing ZIP changed.

ZIPとSHA-256ファイルは変更していません。GitHub APIで更新前後の添付ファイルID、名前、サイズ、記録されたSHA-256の一致を確認しました。ZIPの再ダウンロード、再梱包、アプリの再テストは行っていません。この更新記録はリリース本文のリンク訂正に限り、ほかの項目の確認日は上記のままです。

The ZIP and SHA-256 file are unchanged. Before/after GitHub API results matched for asset IDs, names, sizes, and recorded SHA-256 digests. The ZIP was not downloaded again or repackaged, and the application was not retested. This update records only the release-note link correction; the other items retain the check date above.

2026-12-27、所有者の指示で `v0.13.0-preview.1` と `v0.14.0-preview.1` のZIPとSHA-256ファイル（計4ファイル）をGitHub Releasesから取り下げました。リリースページ、タグ、リリース本文は残し、両方の本文の冒頭に取り下げの追記を加えました。削除前に、4ファイルのサイズとSHA-256がGitHub APIの記録と一致することを確認し、写しを所有者が保管しています。`v0.15.0-preview.1` の添付ファイルは、ID、サイズ、SHA-256とも削除の前後で変わっていません。この記録は添付ファイルの取り下げに限り、ほかの項目の確認日は上記のままです。

On 2026-12-27, at the owner's direction, the ZIP and SHA-256 files of `v0.13.0-preview.1` and `v0.14.0-preview.1` (four files in total) were withdrawn from GitHub Releases. Their release pages, tags, and release notes remain, and a withdrawal note was added to the top of both release notes. Before deletion, the four files' sizes and SHA-256 digests were confirmed to match the GitHub API records, and the owner keeps copies. The `v0.15.0-preview.1` assets were unchanged in ID, size, and SHA-256 before and after the deletion. This update records only the asset withdrawal; the other items retain the check date above.

2026-12-31、所有者の指示で `v0.13.0-preview.1` と `v0.14.0-preview.1` のリリースページを、リリース本文ごとGitHub Releasesから削除しました。タグと、タグが指すソースは残しています。削除前のリリース本文は、取り下げた4ファイルの写しと一緒に所有者が保管しています。`v0.15.0-preview.1` のリリース本文と添付ファイルは変更していません。この記録はリリースページの削除に限り、ほかの項目の確認日は上記のままです。

On 2026-12-31, at the owner's direction, the release pages of `v0.13.0-preview.1` and `v0.14.0-preview.1` were deleted from GitHub Releases together with their release notes. Their tags, and the source those tags point to, remain. The owner keeps the deleted release notes with the copies of the four withdrawn files. The release notes and assets of `v0.15.0-preview.1` were not changed. This update records only the deletion of the release pages; the other items retain the check date above.

## 本体の条件 / Application terms

本体のソースは[MITライセンス](../LICENSE)で公開しています。商用利用、改変、再配布を含めて、著作権表示と許諾表示を保持する限り許可します。第三者コンポーネントには各自のライセンスが適用され、MITに置き換わるものではありません。

The application source is released under the [MIT License](../LICENSE), which permits use, modification, and redistribution, including commercial use, provided the copyright and permission notices are retained. Third-party components keep their own licenses; MIT does not replace them.

`v0.13.0-preview.1` のZIPは、梱包時の独自条件を同梱したまま、2026-12-27に公開を終了しました。その独自条件を説明していたリリース本文も、2026-12-31にリリースページごと削除しました。外部からの貢献は[CONTRIBUTING.md](../CONTRIBUTING.md)のとおり、MITライセンスで受け付けます。

The `v0.13.0-preview.1` ZIP was withdrawn on 2026-12-27 while still bundling the custom terms it was packaged with. The release notes that described those terms were deleted with the release page on 2026-12-31. External contributions are accepted under the MIT License as described in [CONTRIBUTING.md](../CONTRIBUTING.md).

## 試用・一般の不具合の連絡先 / Trial and general bug contact

[ChloeFlora23047120947120@protonmail.com](mailto:ChloeFlora23047120947120@protonmail.com)

所有者が指定した連絡先で、[SUPPORT.md](../SUPPORT.md)と両方のREADMEに掲載してmainへ公開済みです。初回はアプリとWindowsの版、症状、再現手順だけを送り、実際の調査対象、未編集のレポート、認証情報、個人パスは添付しないでください。脆弱性の可能性がある場合は、[SECURITY.md](../SECURITY.md)に従って詳細を送る前に安全な受け渡し方法を確認してください。到達性は未確認で、返信時期は保証しません。

This owner-provided address is published on main in [SUPPORT.md](../SUPPORT.md) and both READMEs. Initially send only application and Windows versions, symptoms, and reproduction steps, without inspected files, raw reports, credentials, or personal paths. For suspected vulnerabilities, follow [SECURITY.md](../SECURITY.md) and confirm a secure transfer method before sending details. Delivery has not been verified, and no response time is guaranteed. Providing a contact address does not establish SDK recipient agreement.

## 同梱コンポーネント / Included components

この表は0.13.0-preview.1（ZIPは2026-12-27に公開を終了）に対応します。mainの依存関係表ではありません。全文はそのZIP内の `licenses/` と `THIRD-PARTY-NOTICES.txt` にあります。

This table describes 0.13.0-preview.1 (ZIP withdrawn on 2026-12-27), not main's dependency set. Its full texts are in the ZIP's `licenses/` directory and `THIRD-PARTY-NOTICES.txt`.

2026-11-29に確認した0.14.0-preview.1のZIP（2026-12-27に公開を終了）は、OpenMcdf 3.4.0と、Microsoft.Windows.SDK.NET.Ref 10.0.17763.57由来の上表と同じ2つのSDK DLLを同梱しています。そのZIPの `THIRD-PARTY-NOTICES.md` はOpenMcdfだけを記載し、`licenses/` ディレクトリはありません。apphostの元パッケージの版は未確認です。現在のmainの記載は[THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)を参照してください。

Checked on 2026-11-29: the 0.14.0-preview.1 ZIP (withdrawn on 2026-12-27) bundles OpenMcdf 3.4.0 and the same two SDK DLLs as the table, from Microsoft.Windows.SDK.NET.Ref 10.0.17763.57. Its `THIRD-PARTY-NOTICES.md` lists only OpenMcdf, and it has no `licenses/` directory. The apphost's source package version has not been verified. See [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md) for main.

2026-12-26に確認した公開済み0.15.0-preview.1のZIPは、OpenMcdf 3.4.0と、Microsoft.Windows.SDK.NET.Ref 10.0.17763.87由来の `Microsoft.Windows.SDK.NET.dll` と `WinRT.Runtime.dll` を同梱しています。この3つのDLLは、各パッケージ内のファイルとバイト単位で一致しました。`PC Black Box.exe` は、Microsoft.NETCore.App.Host.win-x64 10.0.16のapphostに本体のDLL名とWindowsリソースを書き込んだものです。そのZIPの `THIRD-PARTY-NOTICES.md` は、これらをすべて記載しています。SDK DLLの受領者同意は未解決のままです。

Checked on 2026-12-26: the published 0.15.0-preview.1 ZIP bundles OpenMcdf 3.4.0, and `Microsoft.Windows.SDK.NET.dll` and `WinRT.Runtime.dll` from Microsoft.Windows.SDK.NET.Ref 10.0.17763.87. These three DLLs match the files in those packages byte for byte. `PC Black Box.exe` is the apphost from Microsoft.NETCore.App.Host.win-x64 10.0.16 with the application's DLL name and Windows resources written into it. The ZIP's `THIRD-PARTY-NOTICES.md` lists all of them. Recipient agreement for the SDK DLLs remains unresolved.

| Component | 確認した由来・条件 / Verified origin and terms | Evidence |
|---|---|---|
| OpenMcdf.dll | OpenMcdf 3.3.0, MPL-2.0. Unmodified DLL; the notice identifies the corresponding build-commit source | [Exact source and license](https://github.com/openmcdf/openmcdf/tree/11b5d876cdebb472f1845dfa55e9e9b953aed65f) |
| Microsoft.Windows.SDK.NET.dll | Microsoft.Windows.SDK.NET.Ref 10.0.17763.57, DLL version 10.0.17763.55; Windows SDK license, not labeled MIT | [Package metadata](https://api.nuget.org/v3-flatcontainer/microsoft.windows.sdk.net.ref/10.0.17763.57/microsoft.windows.sdk.net.ref.nuspec), [SDK terms](https://aka.ms/WinSDKLicenseURL), [REDIST list](https://learn.microsoft.com/en-us/legal/windows-sdk/redist#microsoftwindowssdknetref) |
| WinRT.Runtime.dll | DLL version 2.2.0.48161, shipped through the same SDK package. The notice also preserves the corresponding C#/WinRT MIT source license; it does not discard the SDK package's terms | [Exact C#/WinRT license](https://github.com/microsoft/CsWinRT/blob/8649ee3eeb2445ca2a36d80d878ef60b96a6c65d/LICENSE) |
| .NET apphost in PC Black Box.exe | Microsoft.NETCore.App.Host.win-x64 10.0.8 declares MIT. The application-specific apphost is not the entire .NET Desktop Runtime | [Package metadata](https://api.nuget.org/v3-flatcontainer/microsoft.netcore.app.host.win-x64/10.0.8/microsoft.netcore.app.host.win-x64.nuspec), [Exact runtime license](https://github.com/dotnet/dotnet/blob/94ea82652cdd4e0f8046b5bd5becbd11461482ca/src/runtime/LICENSE.TXT) |

OpenMcdfのバイナリ配布では、対応するソースを入手可能にし、その入手方法を受領者へ案内する必要があります。ライセンス全文の同梱だけで、この条件を満たしたとは扱いません。[MPL 2.0 §3.2(a)](https://www.mozilla.org/en-US/MPL/2.0/)

Distribution of the OpenMcdf binary requires making the corresponding source available and informing recipients how to obtain it. Including the license text alone does not establish fulfillment of that requirement.

各ライセンスは各コンポーネントに適用され、本体へ自動的に同じライセンスを割り当てるものではありません。.NETの上流第三者通知も同梱されていますが、列挙された全コンポーネントがapphostに含まれるという意味ではありません。

Each component retains its own terms; these do not automatically license the application. The included upstream .NET third-party notices do not mean every listed component is present in the apphost.

## 未解決の利用・配布条件 / Unresolved usage and distribution conditions

MicrosoftのREDIST一覧は、WinRT APIの呼び出しを可能にするWindowsアプリの一部として、SDK由来の2つのDLLを未改変で配布する対象に挙げています。ただし、一覧掲載だけでSDKライセンスの条件がすべて満たされたとは言えません。配布者・外部エンドユーザーの同意など、適用される条件を実際の配布方法に合わせて確認する必要があります。全文の同梱だけを同意の証拠とはしません。

Microsoft's REDIST list names the two SDK DLLs for unmodified inclusion in a Windows application to enable WinRT API calls. Listing is not proof that every SDK license condition is satisfied. Applicable distributor and external-end-user agreement requirements must be checked against the actual distribution arrangement; including the license text is not evidence of agreement.

- [x] 本体のライセンスを所有者が選び、mainへ公開する。 / Owner selects the application license (MIT); published to main.
- [ ] SDKの適用条件と受領者同意の方法を確認する。 / Confirm applicable SDK requirements and the recipient-agreement mechanism.
- [ ] 選択した本体の条件と第三者ライセンスが両立するか確認する。 / Check compatibility with the chosen application terms.
- [ ] 既存プレビューの扱いと、必要な文書・配布手順の更新を所有者が承認する。 / Owner decides how to handle the existing preview and approves any required document or distribution changes.
- [x] 試用・一般の不具合の連絡先をmainへ掲載する。 / Publish the owner-provided general contact on main.
- [ ] 外部試用の前に、対象版の使用許諾、メールの到達性、安全な報告手順を確認する。 / Confirm version-specific tester permission, contact delivery, and secure reporting before organized external testing.

これらが未確定のまま「既存ZIPを含めて一般配布の確認はすべて完了した」とは案内しません。既存リリースの非公開化・削除・差し替えも、この文書では実行しません。

Until resolved, do not claim complete distribution clearance for the existing ZIP or other binary distributions. This document does not unpublish, delete, or replace the existing release.

## 名称移行と検証の境界 / Rename and verification boundaries

StillLensへの移行は文書上の準備段階です。正式なリポジトリ名、EXE名、署名、設定移行、新しい配布物は別の変更として扱います。名前の簡易検索は、商標やドメインの利用可能性を保証しません。

The StillLens transition is documentation preparation only. Repository and executable renaming, signing, settings migration, and new release artifacts are separate changes. A preliminary name search is not trademark or domain clearance.

自己署名の信頼、SmartScreen、別PCやGUIでの動作は、ライセンスとは別の検証事項です。過去のCLIテスト合格を、その代わりにはしません。

Certificate trust, SmartScreen, other-PC behavior, and GUI operation are separate verification questions. Earlier CLI test results do not answer them.
