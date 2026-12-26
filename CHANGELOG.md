# Changelog

## Unreleased

- Redesigned the WPF window from the ground up as a Fluent 2 + Carbon forensic workbench while preserving the offline, read-only, zero-added-dependency security boundary:
  - Replaced the color palette with a single-responsibility scheme (`PrimaryKeyBrush` for at most one primary button per view, `#FACD00` reserved for brand mark, active tab needle, focus rings, and scan progress) where every text/status token exceeds WCAG 2.2 4.5:1 on all surfaces (including selected rows) and interactive borders exceed 3.0:1, verified automatically by the self-test.
  - Added a 5-aspect inspection completeness meter (walk, digest, content, signature, structure), a single-file fast-path SHA-256 action bar on Overview, an adaptive `>= 1200px` 2-pane workbench (right telemetry + highest-risk spotlight card on Overview; side-by-side table with `SHA-256` column + resizable `GridSplitter` inspector on Files), and a global status bar with a clickable security-posture drawer.
  - Added an `INCOMPLETE` file filter, localized Japanese signature and severity labels (all 9 signature states searchable in both languages), persistent multi-column `DataGrid` sorting, an assertive full-width disclosure banner for VirusTotal lookup-URL and error notices, and a Report Markdown/JSON preview toggle with word-wrap and highlighted in-context `Ctrl+F` search.
  - Adopted `WindowChrome` with safe DWM dark-frame/rounded-corner styling (Windows 10 fallback) and `PerMonitorV2` DPI awareness in `app.manifest`.
  - Extracted explicit `UiSessionState` / shortcut resolution (`Alt+L` fixed via `Key.System`, hierarchical `Esc`, language-switch state preservation), replaced misleading `"匿名化"` report heading copy with `"環境パス除外済み"`, and expanded the headless self-test with 9 UI contract checks.
- Added a text-size button beside the language switcher with three steps: standard, small, and smallest. It starts at small, applies at once, and is kept in `settings.json` with the language. A missing or unknown value falls back to small.

## 0.15.0-preview.1 — 2026-12-03

- Prepared 0.15.0-preview.1. It is the first preview that enforces the .NET 10.0.16 runtime floor, and the first built by the release workflow with the lock, pack, runtime-metadata, and reproducible-build gates. The build stays unsigned and framework-dependent.
- Packaged a readme written for the packaged version. The release ZIP copied the repository READMEs, which point at the published 0.14.0-preview.1 until a newer preview is published, so a 0.15 ZIP told its reader to download 0.14. The release workflow now fills `docs/package-readme.md` with the version and ships it as the ZIP's `README.md`, and fails if the version is not filled in. `README.en.md` is no longer bundled; the bundled readme carries both languages.
- Refused to start on a .NET runtime below 10.0.16 or outside the .NET 10 line. The runtimeconfig still names 10.0.0, so an unserviced runtime could otherwise run the parser without its published security fixes. The window shows the found and required versions, and the command-line modes print `PC_BLACK_BOX_RUNTIME_FLOOR version=<found> minimum=10.0.16 refusing=true` and exit with 1.
- Read ZIP entry bodies up to their real end. The .NET runtime stops at the declared size without an error, for stored entries since 10.0.16 and for deflated entries in every supported version, so a declaration that was too small left the rest of the body uninspected. Deflate64 entries, which only the runtime can decode, are still inspected but are now reported as incomplete.
- Compared the two descriptions that a ZIP keeps of each entry: its central-directory record and the header beside its data. `archive-local-header-mismatch` reports a disagreement that could make another tool extract something other than the inspected content, and `archive-unlisted-data` reports data that belongs to no entry. Both keep the result `INCOMPLETE`, which now includes packages that place data in front of the directory, such as signed APKs. Alternate entry names go through the same path and disguise checks as the listed ones.
- Kept an inspection going past a ZIP entry that declares an impossible size. The entry reports `archive-entry-read-error`, and the other files of a folder keep their results.
- Corrected the README and CONTRIBUTING to the .NET 11 SDK that `global.json` requires.
- Corrected documentation that no longer matched the repository: the README no longer calls the public repository private or private vulnerability reporting disabled, and the Japanese README now says `targets[].path` was removed in v2. SECURITY.md names batch JSON v4, the threat model states which lock-file changes locked restore rejects, the third-party notice now covers the bundled Windows SDK projection DLLs, the distribution status records what the published 0.14.0-preview.1 ZIP bundles, and the boundary test names the SDK that `global.json` requires.
- Added CodeQL code scanning for the C# source and the workflow files on pull requests, pushes to `main`, and a weekly schedule. C# is extracted from the same locked restore and Release build as the source checks, and every action is pinned to a commit SHA.
- Added supply-chain gates to the Windows CI. Locked restore accepted a lock file whose `resolved` version alone was edited; `tests/Test-LockIntegrity.ps1` now fails when a lock entry disagrees with the restored assets in version or content hash, or resolves outside its requested range. `tests/Test-PackIntegrity.ps1` pins the targeting and apphost packs, which the lock file does not cover, to `tests/pack-manifest.json`. `tests/Test-ReproducibleBuild.ps1` builds HEAD twice at different paths with `-p:DebugType=none` and requires an identical `PC Black Box.dll`. CI now also runs `tests/Test-VerificationRuntime.ps1`.
- Made the release workflow run the gates it was missing. It built the shipped ZIP without the lock, pack, runtime-metadata, and reproducible-build checks that Windows CI runs. `tests/Test-WorkflowGates.ps1` now fails when the release workflow invokes fewer gate scripts than the source checks or packages before the last one.
- Added the .NET application host to the third-party notice. `PC Black Box.exe` comes from Microsoft.NETCore.App.Host.win-x64 10.0.16 (MIT), and the notice now carries its copyright and license text.

## 0.14.0-preview.1 — 2026-11-15

- Relicensed the application source under the MIT License. Third-party components keep their own terms.
- Added a manual release workflow that builds `main`, runs the same gates as the source checks, and attaches an unsigned framework-dependent ZIP and its SHA-256 to a draft prerelease. The build carries no Authenticode signature.
- The version skips 0.13.0, which was used by a preview built from an unmerged branch.
- Recorded work already on `main`: `--batch --file-list <list> --output <report.json>` for inspecting several targets, and bounded traversal of OLE storage trees through OpenMcdf 3.4.0.
- A command line that is not recognized now exits with 1 and prints `PC_BLACK_BOX_USAGE invalid-arguments` instead of opening a window. `--report` takes exactly a target and an output, and `--batch` rejects unknown options.
- Reported an unreadable or oversized `Zone.Identifier` as an incomplete inspection (`zone-metadata-unread`) instead of treating the file as having no mark.
- Stopped passing inspected PE files to `FileVersionInfo`. Its product and company fields were never displayed or reported, so the parser exposure served nothing.
- Made report sizes, entropy, durations, timestamps, and suggested report names independent of the regional format.
- Moved the 60 and 25 risk thresholds to `RiskBands` so that codes, counts, verdicts, and colors cannot disagree.

- Stopped the batch summary from reporting `LOW` when targets failed or nothing was found. `summary.overallRisk` is replaced by `overallAssessment` (the vocabulary of a single report, for example `CLEAR`, `INCOMPLETE` or `HIGH+INCOMPLETE`), `overallCompleteness` and `incompleteTargets`. The batch JSON schema is now v3.
- `--batch` now exits with 2 when the report was written but any target is incomplete. Exit code 0 means every target finished, and 1 still means no report was written.
- Brought `--file-list` inside the input boundary: UNC, device and alternate-stream paths and reparse points are refused, and a list is limited to 1 MiB and 1,000 targets.
- Made the file-list risk filter follow the displayed risk code. A file whose only indicator scores 0, such as the Internet Zone mark, shows as `LOW` and is now found under LOW rather than under CLEAR.
- Stopped the batch JSON from reporting less than a single report. Each file now comes from the same code in both reports, so a batch gains the archive prefix, ZIP-content denominator, budget-tail, and nested-archive fields, and each `targets[].result` gains the coverage totals of a single report's `result`. New fields only; the batch JSON schema is now v4, and the single-report schema stays v7.
- `--batch` now refuses a repeated `--file-list` or `--output` instead of letting the last one win.

## 0.12.0 — 2026-08-24

- Promoted an exhausted ZIP-body budget from a prose-only warning to structured tail inventory. The window, Markdown, and JSON now retain the entry bodies left after that budget and the subsets whose names declare active content or another container.
- Kept the classification deliberately name-based: it preserves actionable metadata without claiming that an unread body was identified or safe. Aggregate and per-file evidence are both emitted, and the JSON schema is now v7.
- Extended the production byte-boundary fixture so one extreme-ratio container-named body and one active-content-named body remain after the 256-MiB budget. The regression keeps budget exhaustion ahead of skip policies, then verifies both counts through the model, warning, Markdown, and JSON surfaces.

## 0.11.0 — 2026-08-24

- Split incomplete coverage into traversal, digest, capability-content, signature, and structure aspects in the window, Markdown, JSON, and per-file inventory. A limit and its operator-facing reason are now recorded together.
- Kept traversal independent from a file that was reached but could not be read, so the report names the missing file aspects without falsely claiming that folder discovery failed.
- Preserved evidence when archive-content budgets run out by reporting the number of entry bodies left unread and the container-named entries among them, instead of silently dropping the tail of that ZIP layer.
- Reserved the hidden-executable-body finding for a PE body whose entry name does not already declare active content, while retaining ordinary active-entry counting for honestly named executables.
- Kept a validly signed self-extracting PE at informational polyglot weight even when it carries the normal Internet Zone mark of a download; another danger-level indicator is required to escalate it.
- Documented the native .NET decompression component that receives untrusted deflate data and retained the bounded-read, fail-closed parser boundary. The JSON schema is now v6.

## 0.10.0 — 2026-08-23

- Added bounded recursive inspection for valid ZIP and ZIP-based package entries. Nested archives are held only in memory, never extracted or launched, and are recognized from either a ZIP-family name or a validated local-header/end-record pair.
- Shared one fail-closed budget across the full archive tree: depth 3, 32 nested archives, 20,000 recursive entries, 32 MiB per nested archive, 128 MiB of nested buffers, 256 MiB of entry bodies and 30 seconds per top-level archive. Existing 1-GiB/120-second inspection-wide limits remain in force.
- Kept unsupported, malformed, unreadable and over-limit nested content honest. RAR, 7-Zip, GZip, Cabinet, OLE and ISO interiors remain unopened; any unexamined interior preserves `INCOMPLETE` and an unknown archive-body denominator. A valid prefixed nested ZIP is still inspected, while its prefix is reported as unparsed.
- Carried logical evidence paths such as `payload.dat!payload.ps1` through capability findings and added nested archive count, inner-entry count, maximum depth and inspected nested bytes to the window, Markdown and JSON reports. The JSON schema is now v5.
- Replaced the old “nested ZIP is always unopened” fixture with target-free checks for disguised, misnamed and prefixed valid nested ZIPs, cross-level active-content accounting, depth, count and byte boundaries, malformed nested data, full recursive coverage, and the continued absence of extracted files. The product self-test now contains 88 checks.

## 0.9.0 — 2026-08-22

- Stopped treating bytes before a ZIP payload as a type-evasion win. For ordinary ZIP and bounded ZIP64 terminal records, including records with extensible data, the physical record position and its relative offset recover the payload start; bounded preflight and the standard parser then operate through a read-only offset view. The archive body is still inspected, while the prefix itself is reported as unparsed and keeps the result `INCOMPLETE`. No entry is extracted or launched.
- Kept the primary format and ZIP structure separate. PDF, PE, script, OLE, or another recognized format with a valid trailing ZIP now has both surfaces inspected and reports `archive-polyglot`; a ZIP-like terminal record that cannot be validated reports `invalid-embedded-archive` instead of falling back to a complete ordinary file.
- Extended archive-name inspection to catch document-looking double extensions such as `invoice.pdf.ps1`, including names whose executable extension is followed by Windows-trimmed spaces or dots.
- Added bounded streaming over every direct ZIP entry body, including entries whose central directory declares zero bytes or names them as directories. Actual EOF is observed independently of the declaration; a mismatch reports `archive-entry-size-mismatch` and `INCOMPLETE`. Active content is inspected first, and chunk overlap preserves capability terms across reads.
- Capability findings retain the strongest matching context across entries, so a low-weight marker in a decoy PDF or binary cannot suppress the same capability in a later script.
- The body budgets are 64 MiB per entry, 256 MiB per ZIP, and 1 GiB per inspection, plus at most one sentinel byte when a capped entry must be proven to continue. Compressed input reads are capped at 64 KiB and guarded by the 30-second/ZIP and 120-second/inspection clocks before and after each source read; one already-running local OS read or inflater step remains non-preemptible. Extreme declared expansion ratios are not opened.
- Made nested containers honest, even when their extension is removed or inert bytes precede their signature. Nested ZIP/RAR/7-Zip/GZip/Cabinet/OLE/ISO and disguised PE bodies stay `INCOMPLETE`; their direct bytes can be scanned, but their own structure is not recursively parsed.
- Stopped mistaking an EOCD-shaped byte sequence inside a nested entry for a second terminal record. Only candidates whose declared comment reaches the actual file end are considered; an appended fake terminal record still fails the central-directory boundary checks.
- Added honest ZIP body coverage, polyglot state, and prefix evidence to the window, Markdown, and JSON, advanced the JSON schema to v4, and report an unknown denominator whenever observed EOF cannot establish the total. Harmless underreported-size, PDF+ZIP, malformed-tail, fixed and extensible-data prefixed-ZIP64, disguised nested-container, Windows-name-normalization, and chunk-boundary self-tests lock the new paths.

## 0.8.1 — 2026-08-22

- Stopped rewarding an attacker for breaking the shortcut parser. A LinkInfo block larger than the extraction cap is legal and trivial to pad, and it made the walk abandon every field that follows — so a shortcut running an encoded command scored lower than one that parsed cleanly. The walk now steps over an oversized block and keeps reading, the header-derived flags are recorded even when the command line cannot be recovered, and a failed parse of active content is scored at review weight instead of the floor.
- Applied the same rule to every container this product can name but cannot open. `RAR`, `7-Zip` and `GZip` were named and then silently skipped, so shipping a payload as `.7z` instead of `.zip` erased every archive finding and still reported `CLEAR` and complete. Those formats now report `container-unopened` and `INCOMPLETE`, and ISO 9660 and Cabinet images are recognized rather than passing as `Binary / unknown` — an ISO matters because Mark-of-the-Web does not reach the files inside it.

- Said what the clipboard actually is. The copy action leaves the process, but Windows clipboard history retains copied text and can sync it to a Microsoft account, and this product cannot read that setting reliably — so the confirmation and the README name it instead of implying the string stops at the clipboard.
- Ignored generated reports wherever they are saved, not only under `reports/`. A report lists inspected file names, source hosts, and digests, so it identifies more than any single hash; only the directory was covered before.

- Read Windows shortcuts instead of naming them. A `.lnk` was never opened: it sat outside the capability gate, so a shortcut wearing a document name and running `powershell -w hidden -enc <payload>` was reported as `LOW` and, worse, as a complete inspection. The command line is now recovered from the shortcut structure and judged like the script it is. The measured fixture moved from `LOW 18` to `HIGH 100`.
- Reserved the danger-level shortcut finding for a command line that also carries another signal — an encoded command, a hidden window, a download, a double extension, or a Mark-of-the-Web. Measured against the 72 shortcuts in this machine’s system Start Menu, the first rule called 6 legitimate developer tools dangerous; the corroborated rule calls none of them dangerous while the malicious-shaped fixture stays at `HIGH 100`.
- Added `encoded-command` and `hidden-window` capability patterns, so PowerShell’s abbreviated switches (`-e`, `-enc`, `-encodedcommand`) and hidden-window launches are matched wherever they appear, not only in shortcuts.
- Extended the double-extension check to `.lnk`, `.url`, `.msi`, `.iso`, `.img`, `.pif`, `.cpl` and the remaining script extensions; `invoice.pdf.lnk` previously passed it untouched.
- Recognized OLE compound files (MSI, MSP, legacy Office) by content rather than leaving them as `Binary / unknown`. Their strings are now scanned, and because their storage tree is not parsed they are reported `INCOMPLETE` instead of `CLEAR`. A 655 MB installer previously came back `CLEAR (0/100)` and `complete` after being read only to compute its digest.
- Reported what a shortcut would run in the window, the Markdown report, and the JSON, so the finding carries its evidence.
- Corrected the privacy statement: the report omits this machine’s paths and identifiers, while strings found inside the target are shown as evidence.

## 0.8.0 — 2026-08-21

- Replaced the first-8-MiB capability sample with bounded streaming for scripts, Windows PE files, and PDFs. Chunk overlap preserves indicators that cross a read boundary, while explicit 1-GiB/file, 4-GiB/inspection, 60-second/file, and 180-second/inspection budgets fail closed as `INCOMPLETE`; SHA-256 remains a separate whole-file pass. The byte budgets govern coverage at a measured ~50 MiB/s, so an ordinary folder of installers is inspected in full instead of exhausting the budget partway.
- Made any per-file inspection limit promote the overall result to `INCOMPLETE`; an incomplete traversal can no longer present itself as `CLEAR` in the window, Markdown, or JSON report.
- Added explicit report evidence for SHA-256 bytes read and capability-pattern bytes scanned, plus a self-test fixture whose indicator appears beyond the former 8-MiB boundary.
- Advanced the JSON report schema to v3 with separate `risk`, `completeness`, and combined `assessment` fields, so a known `HIGH` cannot be hidden by `INCOMPLETE`.
- Added a `COPY LOOKUP URL` action beside `COPY SHA-256`, built only from a revalidated SHA-256, so an operator can carry a digest to an external service without the product itself gaining any network path. The message states what opening the URL would disclose.
- Replaced the stale hard-coded window version with the executing assembly version and documented that entropy remains an 8-MiB sample while archive entry bodies remain outside the static parser.

## 0.7.3 — 2026-08-15

- Named the required controls that failed in the startup dialog, in the operator's own language, instead of reporting only that "the baseline" could not be verified. The previous wording sent the reader looking for a fault in their machine rather than at the single control that was missing.
- Added a self-test that proves the process-owner comparison distinguishes the token's default owner from the user SID. Under an ordinary token the two are the same value, so nothing in a normal run could tell the corrected comparison from the mistaken one.
- Locked the failure and refusal wording to fixed control identifiers in both languages, so a dialog shown at startup can never carry inspected data.

## 0.7.2 — 2026-08-15

- Refused an elevated launch outright, with its own message instead of a generic baseline failure. Inspecting untrusted bytes never needs a token that can rewrite the machine, so startup, the command-line modes, and the direct scanner entry each decline before reading anything.
- Compared the process object's read-back owner against the token's own default owner rather than the user SID. An elevated token names the Administrators group, which previously reported a correctly applied DACL as unenforced and stopped the application through the wrong door.
- Extended the target-free self-test to certify that the process it is running in is not elevated.

## 0.7.1 — 2026-08-12

- Extended the target-free self-test to cover the inspection path itself: digest fidelity on an ordinary text file, script-capability findings, archive traversal and active content reported without extraction, and an already-canceled inspection that reads nothing. Each check builds and removes its own temporary fixture.
- Locked the documented score bands and clamp, the active-content extension match, and the report guarantees that keep absolute paths out and sanitize table cells.
- Recorded why these checks run inside the hardened product process: a standard test host reaches its runner over a socket, so the managed-transport control cannot be enforced there and the inspection path refuses to run.

## 0.7.0 — 2026-08-11

- Replaced the 13-control baseline with `SECURITY-BASELINE-2`: sixteen required controls that gate inspection and four platform reinforcements that are applied where the OS and CPU allow and reported as unavailable where they do not.
- Locked down newly requested same-user process access to memory, thread creation, and handle duplication; an `OWNER RIGHTS` entry removes the implicit owner right that could rewrite the DACL. Pre-existing handles remain an explicit Windows boundary.
- Made the standard .NET network-transport surface a checked property: listed transport assemblies may not be loaded, while documentation now distinguishes this guard from OS-level AppContainer or WFP isolation.
- Enabled heap termination on corruption, redirection trust, security-domain isolation, page-combining disable, and speculative-store-bypass disable, and reported hardware shadow-stack state.
- Disabled the hot reload metadata-update path and the EventSource tracing surface in the shipped runtime configuration.
- Enabled all .NET security analyzer rules as build errors and made any dependency advisory, at any severity, fail the build.
- Extended `--security-status` to distinguish unsupported reinforcements from failed enforcement, and the self-test to verify the exact process DACL, combined side-channel flags, live managed-transport absence, and the transport list in both directions.
- Added a source-only external runtime-boundary test for same-user process access, combined side-channel flags, and the managed network guard's FailFast path.
- Documented the mitigations that were considered and deliberately rejected, with the reason each would break the running product.

## 0.6.0 — 2026-08-08

- Reject oversized, malformed, split, or ambiguous ZIP central directories before constructing the standard archive parser.
- Bound ZIP metadata to 10,000 entries, 64 MiB of central-directory data, and 4,096 bytes per central entry name.
- Bound folder traversal by directory count, depth, total enumerated entries, and retained path metadata in addition to file count and bytes.
- Snapshot every enumerated directory and mark the result partial if folder contents change before inspection completes.
- Extend the target-free self-test with ZIP, ZIP64, fake-end-record, entry-flood, directory, enumeration, and path-budget boundaries.

## 0.5.1 — 2026-08-04

- Verify that every opened file and directory handle resolves to the exact requested local path.
- Hold no-delete directory guards while enumerating targets and writing settings or reports.
- Enforce the 12 GB folder limit against stable, handle-observed file sizes instead of relying only on enumeration metadata.
- Extend the target-free self-test with cumulative-size boundaries and guarded report-replacement checks.

## 0.5.0 — 2026-08-03

- Added instant file search across names, types, signatures, signers, sources, and findings.
- Added `HIGH`, `REVIEW`, `LOW`, and `CLEAR` filters with visible result counts.
- Made finding cards open the matching file evidence directly by pointer or keyboard.
- Added discoverable keyboard shortcuts and visible keyboard-focus states.
- Localized file-detail labels and made clipboard failures non-fatal.
- Improved pixel alignment and empty-filter states without changing the offline security boundary.
- Added a target-free product self-test for query, sanitization, reporting, and enforced security controls.

## 0.4.0 — 2026-08-02

- Added a fail-closed 13-control process security baseline with OS and runtime verification.
- Added strict handle checks, legacy extension-point blocking, non-system-font blocking, and hardened DLL discovery.
- Required DEP, high-entropy ASLR, Control Flow Guard, and SEHOP before any target can be inspected.
- Added a safe security-status command and embedded the verified posture in Markdown and JSON reports.
- Added a written threat model and made strict analyzer, overflow, and deterministic build settings project defaults.
- Embedded a project-owned multi-resolution Windows icon in the executable and WPF window.

## 0.1.0 — 2026-07-31

- Initial Windows WPF release.
- Added file and bounded folder inspection without target execution.
- Added SHA-256, Authenticode, Mark-of-the-Web, magic-byte, entropy, PE, script-capability, PDF, and ZIP/Office checks.
- Added transparent risk evidence, sanitized Markdown/JSON reports, and explicit hash-only reputation lookup.
- Added Japanese and English UI and documentation.
