# StillLens

Inspect files without running or uploading them.

ファイルを動かさず、手掛かりを見る。

[日本語](README.md) / [Published preview](https://github.com/Elysia20220909/PC-Black-Box/releases/tag/v0.15.0-preview.1) / [Usage and distribution status](docs/distribution-status.md) / [Security policy](SECURITY.md)

StillLens is the planned new name for PC Black Box, a Windows file inspection tool. It organizes signatures, origin metadata, actual file formats, and attention-worthy features locally without executing or uploading the target. It shows evidence and unexamined scope rather than certifying safety.

> The published application is still named PC Black Box. The repository URL, executable names, and settings location have not changed. The application source is released under the [MIT License](LICENSE). Third-party components retain their own terms. The published ZIP still bundles the terms it was packaged with, and recipient agreement for Microsoft SDK components remains unresolved. Availability for download does not establish that all general-distribution conditions have been met. Read the [current status](docs/distribution-status.md) first.

## When it helps

- Check the signature and origin of a downloaded file before opening it.
- Examine an extension mismatch or a shortcut's target without launching it.
- Distinguish evidence found inside a ZIP from content that could not be examined.

It does not replace antivirus software, a dynamic sandbox, or a cloud reputation service. Neither `CLEAR` nor `COMPLETE` proves that a file is safe. The tool does not execute, delete, quarantine, or repair the target.

## Find the published build

[PC Black Box v0.15.0-preview.1](https://github.com/Elysia20220909/PC-Black-Box/releases/tag/v0.15.0-preview.1) contains:

- `PC-Black-Box-v0.15.0-preview.1-win-x64.zip`
- `PC-Black-Box-v0.15.0-preview.1-win-x64.zip.sha256`

These instructions describe how to run the published preview. The ZIP bundles the [MIT License](LICENSE) and third-party notices.

### Requirements

- An x64 edition of [Windows supported by .NET 10](https://learn.microsoft.com/en-us/dotnet/core/install/windows#supported-versions). Windows 10 support is limited to the listed LTSC / Enterprise releases.
- Use the [x64 .NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0), version 10.0.16 or later in the 10.0.x series. The published `v0.15.0-preview.1` exits before inspecting any files if the selected .NET runtime is below 10.0.16 or belongs to another major version. Before starting it, run the x64 `dotnet --list-runtimes` and check the installed version of `Microsoft.WindowsDesktop.App`. The ZIP does not include the runtime. Running the application does not require the SDK.
- Run the application as a standard user. Elevated startup is refused.

### Verify before starting

- Download the ZIP and SHA-256 file, then compare the ZIP's hash. If the downloaded names are unchanged, run these commands in their directory:

  ~~~powershell
  Get-FileHash -LiteralPath '.\PC-Black-Box-v0.15.0-preview.1-win-x64.zip' -Algorithm SHA256
  Get-Content -LiteralPath '.\PC-Black-Box-v0.15.0-preview.1-win-x64.zip.sha256'
  ~~~

- Extract the entire ZIP and keep the EXE, DLLs, readme, and license documents together. Do not copy the EXE on its own.
- Review the included README and third-party notices, then start `PC Black Box.exe` as a standard user.

The EXE and DLLs in this build carry no Authenticode signature, so SmartScreen shows a warning. A matching hash establishes correspondence with the checked file, not software safety or a trusted publisher. Do not disable Windows protection simply to suppress a warning.

## Basic use

- Select a file or folder and choose `Inspect` (`F5`).
- Read the verdict, 5-aspect completeness meter, and key findings in `Overview`, then search or filter (`All`, `High`, `Review`, `Low`, `Clear`, `Incomplete`) to examine evidence in `Files`.
- Switch between Markdown and JSON previews in `Report`, search in-context (`Ctrl+F`), and save locally if needed. Press `Esc` to cancel a running scan or close drawers/search.

Use `Text: Small` in the title bar to cycle text sizes (Standard / Small / Smallest) and `日本語` / `English` (`Alt+L`) to switch languages. The published `v0.15.0-preview.1` still uses the earlier window layout without the text-size toggle, `Incomplete` filter, or in-report search. Settings remain in `%LOCALAPPDATA%\PCBlackBox\settings.json`. See the [historical 0.12.0 reference](docs/reference-main.en.md#basic-use) for the older baseline.

The target and report are not sent automatically. Reports can nevertheless contain file names, origin hosts, hashes, and strings stored inside the target. Review them before sharing. Opening a copied lookup URL in a browser discloses the hash to the external service; clipboard history and synchronization also depend on Windows settings.

## Source and preview are different versions

Like the published `v0.15.0-preview.1`, a build from this source exits before inspecting any files if the selected .NET runtime is below 10.0.16 or belongs to another major version.

Keep batch output outside every input target. Saving over or inside any target, including a failed inspection, is rejected before an output or temporary file is created. Missing targets can still be reported outside their verifiable boundaries; ambiguous or unverifiable target paths stop the entire save.

Current batch JSON uses `pc-black-box-batch-report-v4`. Each file's fields and each target's coverage totals match a single report's JSON. It replaces `summary.overallRisk` with `overallAssessment`, `overallCompleteness`, and `incompleteTargets`, which include completeness. Exit code 0 means every target finished, 1 means no report was written, and 2 means the report was written but a target is incomplete. `--file-list` and `--output` may each be given once. `--file-list` must be on a local drive and is limited to 1 MiB and 1,000 targets; UNC paths and reparse points are refused. `targets[].path`, which exposed the selected absolute target path, was removed in v2. `targets[].target` is a display name and `targets[].result.files[].path` is relative to that target. Array order matches input order, including duplicate names; empty or drive-root names use `target`. External consumers reading the v1 `path` field must be updated. Paths and personal information in input-held evidence remain; reports are not anonymized.

This working revision selectively ports OLE traversal while preserving the current main's batch CLI, shadow-stack diagnostics, and headless verification. It pins the corrected OpenMcdf 3.4.0. VBA bodies and Installer table semantics are not decoded and retain incomplete structure. The table below records historical versions; consult the [threat model](THREAT_MODEL.md) for current limits and [third-party notices](THIRD-PARTY-NOTICES.md) for dependency provenance.

This mapping was checked on 2026-09-10; the 0.14.0-preview.1 row was added on 2026-11-15 and the 0.15.0-preview.1 row on 2026-12-26. Recheck tags and commits for later updates.

| Scope | Source commit | Important distinction |
|---|---|---|
| main 0.12.0, the base for this documentation change | `2278b0f` | Does not parse OLE storage trees. The [technical reference](docs/reference-main.en.md) describes this version |
| PC Black Box 0.13.0-preview.1 | `831eb7f` | Built from PR #19, not merged into main. Refer to [that version's source](https://github.com/Elysia20220909/PC-Black-Box/tree/831eb7fba4e2c7eb0a434d5e3a2240a0ee3a0c97) |
| PC Black Box 0.14.0-preview.1 | `d20a384` | An earlier preview, built from main by GitHub Actions. MIT License, unsigned |
| PC Black Box 0.15.0-preview.1 | `313fc76` | The current published preview, built from main by GitHub Actions. MIT License, unsigned |

During preparation of 0.13.0-preview.1, the extracted DLL passed 111 self-tests, 16/16 required controls, and nine runtime-boundary checks. 0.14.0-preview.1 passed 144 self-tests, 16/16 required controls, and nine runtime-boundary checks on the GitHub Actions runner that built it. 0.15.0-preview.1 passed 191 self-tests, 16/16 required controls, and nine runtime-boundary checks on the runner that built it. Each result belongs to that version and host, not to another computer. Interactive GUI use and startup on another PC remain unverified.

## For developers

Confirm the applicable usage and modification terms, then review the source and dependencies before building. Development requires [Git](https://git-scm.com/downloads) and the [.NET 11 SDK](https://dotnet.microsoft.com/download/dotnet/11.0) (`global.json` selects 11.0.101 or a later patch). These commands obtain main; they are not instructions for reproducing the published preview.

~~~powershell
git clone --branch main https://github.com/Elysia20220909/PC-Black-Box.git
cd PC-Black-Box
dotnet restore .\Destiny2BlackBox.csproj
dotnet build .\Destiny2BlackBox.csproj -c Release --no-restore
~~~

The repository is public, so cloning it does not require GitHub authentication. `dotnet restore` uses the network for dependencies and vulnerability information; this is separate from the application's no-upload handling of inspected files.

See [contribution guidance](CONTRIBUTING.md) for current verification and CLI reports. The [development reference](docs/reference-main.en.md#development-and-verification) describes the historical revision and its older GUI-based boundary test. The current boundary test is headless. A local build does not replace a published artifact or an installed application.

The one-command verification JSON (schema 2) separates the build SDK from the numeric CLR version and process architecture actually used by the security, self-test, and boundary product processes. Missing values are never inferred from installed runtimes; invalid output or disagreement between stages fails verification. See [verification guidance](CONTRIBUTING.md#verification--検証) for scope and regression commands.

## Feedback and documentation

Contact for trials and general bugs: [ChloeFlora23047120947120@protonmail.com](mailto:ChloeFlora23047120947120@protonmail.com). In the first message, send only the application version, Windows version, symptoms, and reproduction steps. Do not attach inspected files, raw reports, credentials, or personal paths. Mailbox delivery has not been verified, and no response time is guaranteed.

Rechecked on 2026-11-29: [Discussions](https://github.com/Elysia20220909/PC-Black-Box/discussions) and GitHub private vulnerability reporting are enabled; Issues remains disabled. Discussions is for general usage questions. Do not post vulnerabilities or sensitive information in public channels, including Discussions. Follow [SECURITY.md](SECURITY.md) and report privately through [Report a vulnerability](https://github.com/Elysia20220909/PC-Black-Box/security/advisories/new).

- [Code of conduct](CODE_OF_CONDUCT.md) / [Support and reporting](SUPPORT.md)
- [Usage and distribution status](docs/distribution-status.md)
- [Controls, inspection scope, and limits](docs/reference-main.en.md)
- [Changelog](CHANGELOG.md) / [Threat model](THREAT_MODEL.md)
- [Contributing](CONTRIBUTING.md) / [Collaboration rules](AGENTS.md)

A name transition does not change inspection capabilities, safety boundaries, or license permissions. Executables, distribution ZIPs, signing keys, personal settings, and generated reports must not be committed with the source.
