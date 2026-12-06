using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;

namespace DestinyBlackBox;

public static class ReportBuilder
{
    private static readonly JsonSerializerOptions IndentedJsonOptions = new() { WriteIndented = true };

    public static string Build(ScanResult result, string language)
    {
        bool ja = !language.Equals("en", StringComparison.OrdinalIgnoreCase);
        var builder = new StringBuilder();
        builder.AppendLine("# PC Black Box — Download Inspection Report");
        builder.AppendLine();
        builder.AppendLine($"- {(ja ? "対象" : "Target")}: `{Escape(ReportTargetName(result.TargetName))}`");
        builder.AppendLine(CultureInfo.InvariantCulture, $"- {(ja ? "開始" : "Started")}: {result.StartedAt:yyyy-MM-dd HH:mm:ss}");
        builder.AppendLine(CultureInfo.InvariantCulture, $"- {(ja ? "所要時間" : "Duration")}: {result.Duration.TotalSeconds:F1} s");
        builder.AppendLine($"- {(ja ? "セキュリティ基準" : "Security baseline")}: {EscapeMarkdownText(result.SecurityProfile)} — {result.SecurityControlsEnforced}/{result.SecurityControlsRequired} {(ja ? "強制確認済み" : "controls enforced")}");
        builder.AppendLine($"- {(ja ? "追加防御" : "Platform reinforcements")}: {result.SecurityReinforcementsEnforced}/{result.SecurityReinforcementsAvailable} {(ja ? "この環境で有効" : "active on this system")}");
        builder.AppendLine($"- {(ja ? "判定" : "Assessment")}: **{result.AssessmentCode} ({result.RiskScore}/100)**");
        builder.AppendLine($"- {(ja ? "ファイル数" : "Files")}: {result.Files.Count}");
        builder.AppendLine($"- {(ja ? "合計サイズ" : "Total size")}: {FileAnalysis.FormatSize(result.TotalBytes)}");
        builder.AppendLine($"- {(ja ? "SHA-256全読取" : "SHA-256 bytes read")}: {FileAnalysis.FormatSize(result.TotalBytes)}");
        if (result.CapabilityEligibleBytes > 0)
        {
            builder.AppendLine($"- {(ja ? "能力語の内容走査" : "Capability content scan")}: {FileAnalysis.FormatSize(result.CapabilityScannedBytes)} / {FileAnalysis.FormatSize(result.CapabilityEligibleBytes)}");
        }
        if (result.ArchiveContentScanApplicable)
        {
            string archiveCoverage = result.ArchiveContentTotalKnown
                ? $"{FileAnalysis.FormatSize(result.ArchiveContentScannedBytes)} / {FileAnalysis.FormatSize(result.ArchiveContentEligibleBytes)}"
                : ja
                    ? $"{FileAnalysis.FormatSize(result.ArchiveContentScannedBytes)} 走査 / 合計不明"
                    : $"{FileAnalysis.FormatSize(result.ArchiveContentScannedBytes)} scanned / total unknown";
            builder.AppendLine($"- {(ja ? "ZIP内部本文の走査" : "ZIP entry-content scan")}: {archiveCoverage}");
        }
        if (result.ArchiveBudgetTailEntryBodies > 0)
        {
            builder.AppendLine(ja
                ? $"- ZIP予算後の未確認本文: {result.ArchiveBudgetTailEntryBodies}項目（アクティブコンテンツ名: {result.ArchiveBudgetTailActiveEntries} / 書庫・イメージ名: {result.ArchiveBudgetTailContainerEntries}）"
                : $"- ZIP entry bodies left after the budget: {result.ArchiveBudgetTailEntryBodies} (active-content-named: {result.ArchiveBudgetTailActiveEntries}; container-named: {result.ArchiveBudgetTailContainerEntries})");
        }
        if (result.NestedArchivesInspected > 0)
        {
            builder.AppendLine($"- {(ja ? "入れ子ZIPの再帰調査" : "Nested ZIP recursion")}: " +
                (ja
                    ? $"{result.NestedArchivesInspected}件 / 内部{result.NestedArchiveEntriesInspected}項目 / 最大深さ{result.ArchiveMaxDepthInspected} / {FileAnalysis.FormatSize(result.NestedArchiveBytesInspected)}"
                    : $"{result.NestedArchivesInspected} archive(s) / {result.NestedArchiveEntriesInspected} inner entries / depth {result.ArchiveMaxDepthInspected} / {FileAnalysis.FormatSize(result.NestedArchiveBytesInspected)}"));
        }
        builder.AppendLine($"- {(ja ? "有効な署名" : "Valid signatures")}: {result.SignedCount}");
        builder.AppendLine($"- {(ja ? "アクティブコンテンツ" : "Active-content files")}: {result.ActiveContentCount}");
        if (result.IsPartial)
        {
            builder.AppendLine($"- {(ja ? "範囲" : "Scope")}: **INCOMPLETE** — {EscapeMarkdownText(result.PartialReason)}");
            builder.AppendLine($"- {(ja ? "側面ごとの到達点" : "Coverage by aspect")}: {DescribeCoverage(result, ja)}");
        }
        builder.AppendLine();

        builder.AppendLine(ja ? "## 主な所見" : "## Key findings");
        builder.AppendLine();
        List<(FileAnalysis File, Indicator Indicator)> findings = result.Files
            .SelectMany(file => file.Indicators.Select(indicator => (file, indicator)))
            .OrderByDescending(item => item.indicator.Score)
            .ThenBy(item => item.file.RelativePath, StringComparer.OrdinalIgnoreCase)
            .Take(100)
            .Select(item => (item.file, item.indicator))
            .ToList();

        if (result.IsPartial && findings.Count == 0)
        {
            builder.AppendLine(ja
                ? "調査範囲が不完全なため、安全性を評価できません。"
                : "The inspection is incomplete, so safety cannot be assessed.");
        }
        else if (findings.Count == 0)
        {
            builder.AppendLine(ja
                ? "明白な危険指標は見つかりませんでした。ただし、安全性を保証する結果ではありません。"
                : "No obvious risk indicator was found. This result is not a guarantee of safety.");
        }
        else
        {
            foreach ((FileAnalysis file, Indicator indicator) in findings)
            {
                string message = ja ? indicator.Japanese : indicator.English;
                builder.AppendLine($"- **{indicator.Severity.ToUpperInvariant()}** `{Escape(file.RelativePath)}` — {EscapeMarkdownText(message)} (+{indicator.Score})");
            }
        }
        builder.AppendLine();

        List<FileAnalysis> shortcuts = result.Files
            .Where(file => file.FileType.Equals(FileInspector.ShortcutType, StringComparison.Ordinal))
            .Where(file => file.ShortcutTarget != "—" || file.ShortcutArguments != "—")
            .OrderByDescending(file => file.RiskScore)
            .Take(50)
            .ToList();
        if (shortcuts.Count > 0)
        {
            builder.AppendLine(ja ? "## ショートカットが起動するもの" : "## What the shortcuts would run");
            builder.AppendLine();
            builder.AppendLine(ja
                ? "| リスク | ファイル | 起動先 | 引数 |"
                : "| Risk | File | Target | Arguments |");
            builder.AppendLine("|---:|---|---|---|");
            foreach (FileAnalysis shortcut in shortcuts)
            {
                builder.AppendLine($"| {shortcut.RiskScore} | `{Escape(shortcut.RelativePath)}` | `{Escape(shortcut.ShortcutTarget)}` | `{Escape(shortcut.ShortcutArguments)}` |");
            }
            builder.AppendLine();
        }

        builder.AppendLine(ja ? "## ファイル一覧" : "## File inventory");
        builder.AppendLine();
        builder.AppendLine("| Risk | File | Size | Type | Signature | SHA-256 | Inspection | Source host |");
        builder.AppendLine("|---:|---|---:|---|---|---|---|---|");
        foreach (FileAnalysis file in result.Files.OrderByDescending(x => x.RiskScore).ThenBy(x => x.RelativePath, StringComparer.OrdinalIgnoreCase).Take(500))
        {
            string coverage = DescribeFileCoverage(file);
            builder.AppendLine($"| {file.RiskScore} | `{Escape(file.RelativePath)}` | {file.SizeText} | {EscapeMarkdownText(file.FileType)} | {EscapeMarkdownText(file.SignatureStatus)} | `{file.Sha256}` | {coverage} | {EscapeMarkdownText(file.SourceHost)} |");
        }
        if (result.Files.Count > 500)
        {
            builder.AppendLine();
            builder.AppendLine(ja ? $"一覧は500件で省略しました（全{result.Files.Count}件）。" : $"The inventory is truncated to 500 of {result.Files.Count} files.");
        }
        builder.AppendLine();

        builder.AppendLine(ja ? "## 判定の読み方" : "## How to read this result");
        builder.AppendLine();
        builder.AppendLine(ja
            ? "この点数は、署名、Internet Zone、拡張子偽装、スクリプト能力、圧縮ファイル構造などの静的な兆候を合算した優先順位です。マルウェア判定ではありません。正規の管理ツールやインストーラーも警告される場合があります。"
            : "The score prioritizes static indicators such as signatures, Internet Zone metadata, extension mismatches, script capabilities, and archive structure. It is not a malware verdict; legitimate administration tools and installers can also trigger warnings.");
        builder.AppendLine();

        builder.AppendLine(ja ? "## プライバシーと制約" : "## Privacy and limitations");
        builder.AppendLine();
        builder.AppendLine(ja
            ? "対象は実行していません。ファイルのアップロード、外部サイト照会、ネットワーク通信、プロセス注入、メモリ読み取りは行いません。選択した対象の絶対パスは対象情報として付加しません。対象の表示名、対象内の相対パス、ショートカットの起動先や引数などの証拠文字列は残ります。これらに個人情報やパスが含まれる場合があるため、共有前に確認してください。"
            : "The target was not executed. No file upload, external lookup, network request, process injection, or memory read is performed. The selected target's absolute path is not added as target metadata. Display names, relative paths within the target, and evidence strings such as a shortcut's command line remain. They can contain personal information or paths; review the report before sharing.");
        return builder.ToString();
    }

    /// <summary>
    /// States each aspect separately so the reader can tell "we hashed and read everything but never opened
    /// the archive" from "we ran out of budget before the payload". One INCOMPLETE over both says neither.
    /// </summary>
    private static string DescribeCoverage(ScanResult result, bool ja)
    {
        string traversal = result.TraversalComplete
            ? $"{(ja ? "探索" : "traversal")}: {(ja ? "完全" : "complete")}"
            : $"**{(ja ? "探索" : "traversal")}: {(ja ? "未完了" : "incomplete")}**";

        IEnumerable<string> parts = InspectionAspects.All.Select(aspect =>
        {
            string name = InspectionAspects.Describe(aspect, ja);
            int limited = result.LimitedFileCount(aspect);
            if (limited == 0) return $"{name}: {(ja ? "完全" : "complete")}";
            return ja ? $"**{name}: 未確認 {limited}件**" : $"**{name}: incomplete on {limited} file(s)**";
        });

        return String.Join(ja ? " / " : "; ", parts.Prepend(traversal));
    }

    /// <summary>Names the aspects a file did not receive, because "INCOMPLETE" alone never said which.</summary>
    private static string DescribeFileCoverage(FileAnalysis file) =>
        file.Limits == InspectionLimit.None
            ? "complete"
            : String.Join("+", InspectionAspects.All.Where(aspect => (file.Limits & aspect) != 0).Select(InspectionAspects.Code));

    public static string BuildJson(ScanResult result, string language)
    {
        bool ja = !language.Equals("en", StringComparison.OrdinalIgnoreCase);
        var payload = new
        {
            schema = "pc-black-box-report-v7",
            generatedAt = DateTimeOffset.UtcNow,
            target = ReportTargetName(result.TargetName),
            security = new
            {
                profile = Clean(result.SecurityProfile),
                enforced = result.SecurityControlsEnforced == result.SecurityControlsRequired && result.SecurityControlsRequired > 0,
                controlsEnforced = result.SecurityControlsEnforced,
                controlsRequired = result.SecurityControlsRequired,
                reinforcementsEnforced = result.SecurityReinforcementsEnforced,
                reinforcementsAvailable = result.SecurityReinforcementsAvailable
            },
            result = new
            {
                risk = result.RiskCode,
                completeness = result.CompletenessCode,
                assessment = result.AssessmentCode,
                score = result.RiskScore,
                result.Files.Count,
                totalBytes = result.TotalBytes,
                result.HighCount,
                result.ReviewCount,
                result.SignedCount,
                result.ActiveContentCount,
                result.IsPartial,
                partialReason = Clean(result.PartialReason),
                sha256BytesRead = result.TotalBytes,
                result.TraversalComplete,
                unexamined = InspectionAspects.All.ToDictionary(InspectionAspects.Code, result.LimitedFileCount),
                capabilityEligibleBytes = result.CapabilityEligibleBytes,
                capabilityScannedBytes = result.CapabilityScannedBytes,
                archiveContentScanApplicable = result.ArchiveContentScanApplicable,
                archiveContentTotalKnown = result.ArchiveContentTotalKnown,
                archiveContentEligibleBytes = result.ArchiveContentTotalKnown ? result.ArchiveContentEligibleBytes : (long?)null,
                archiveContentScannedBytes = result.ArchiveContentScannedBytes,
                archiveBudgetTailEntryBodies = result.ArchiveBudgetTailEntryBodies,
                archiveBudgetTailActiveEntries = result.ArchiveBudgetTailActiveEntries,
                archiveBudgetTailContainerEntries = result.ArchiveBudgetTailContainerEntries,
                nestedArchivesInspected = result.NestedArchivesInspected,
                nestedArchiveEntriesInspected = result.NestedArchiveEntriesInspected,
                archiveMaxDepthInspected = result.ArchiveMaxDepthInspected,
                nestedArchiveBytesInspected = result.NestedArchiveBytesInspected,
                durationSeconds = Math.Round(result.Duration.TotalSeconds, 3)
            },
            files = result.Files.Select(file => BuildFileEntry(file, ja))
        };
        return JsonSerializer.Serialize(payload, IndentedJsonOptions);
    }

    /// <summary>
    /// One file's JSON entry, shared by the single and batch reports. Coverage evidence added here reaches
    /// both, so a batch can never claim less about a file than a single report of the same file.
    /// </summary>
    private static object BuildFileEntry(FileAnalysis file, bool ja) => new
    {
        path = Clean(file.RelativePath),
        file.Size,
        fileType = Clean(file.FileType),
        architecture = Clean(file.Architecture),
        file.Sha256,
        file.Entropy,
        signatureStatus = Clean(file.SignatureStatus),
        signer = Clean(file.Signer),
        file.InternetZone,
        sourceHost = file.SourceHost == "—" ? null : Clean(file.SourceHost),
        archiveEntries = file.ArchiveEntries,
        embeddedZipPayload = file.EmbeddedZipPayload,
        archiveHasPrefix = file.ArchiveHasPrefix,
        archivePrefixBytes = file.ArchivePrefixBytes,
        archiveContentScanApplicable = file.ArchiveContentScanApplicable,
        archiveContentTotalKnown = file.ArchiveContentTotalKnown,
        archiveContentEligibleBytes = file.ArchiveContentTotalKnown ? file.ArchiveContentEligibleBytes : (long?)null,
        archiveContentScannedBytes = file.ArchiveContentScannedBytes,
        archiveBudgetTailEntryBodies = file.ArchiveBudgetTailEntryBodies,
        archiveBudgetTailActiveEntries = file.ArchiveBudgetTailActiveEntries,
        archiveBudgetTailContainerEntries = file.ArchiveBudgetTailContainerEntries,
        nestedArchivesInspected = file.NestedArchivesInspected,
        nestedArchiveEntriesInspected = file.NestedArchiveEntriesInspected,
        archiveMaxDepthInspected = file.ArchiveMaxDepthInspected,
        nestedArchiveBytesInspected = file.NestedArchiveBytesInspected,
        shortcutTarget = file.ShortcutTarget == "—" ? null : Clean(file.ShortcutTarget),
        shortcutArguments = file.ShortcutArguments == "—" ? null : Clean(file.ShortcutArguments),
        file.InspectionLimited,
        unexamined = InspectionAspects.All.Where(aspect => (file.Limits & aspect) != 0).Select(InspectionAspects.Code).ToArray(),
        file.CapabilityScanApplicable,
        file.CapabilityScannedBytes,
        riskScore = file.RiskScore,
        risk = file.RiskCode,
        indicators = file.Indicators.Select(indicator => new
        {
            severity = Clean(indicator.Severity),
            code = Clean(indicator.Code),
            score = indicator.Score,
            message = Clean(ja ? indicator.Japanese : indicator.English)
        })
    };

    public static string BuildBatchJson(IReadOnlyList<ScanResult> results, string language)
    {
        bool ja = !language.Equals("en", StringComparison.OrdinalIgnoreCase);
        var payload = new
        {
            schema = "pc-black-box-batch-report-v4",
            generatedAt = DateTimeOffset.UtcNow,
            targetCount = results.Count,
            targets = results.Select(r => new
            {
                target = ReportTargetName(r.TargetName),
                security = new
                {
                    profile = Clean(r.SecurityProfile),
                    enforced = r.SecurityControlsEnforced == r.SecurityControlsRequired && r.SecurityControlsRequired > 0,
                    controlsEnforced = r.SecurityControlsEnforced,
                    controlsRequired = r.SecurityControlsRequired,
                    reinforcementsEnforced = r.SecurityReinforcementsEnforced,
                    reinforcementsAvailable = r.SecurityReinforcementsAvailable
                },
                result = new
                {
                    risk = r.RiskCode,
                    completeness = r.CompletenessCode,
                    assessment = r.AssessmentCode,
                    score = r.RiskScore,
                    fileCount = r.Files.Count,
                    totalBytes = r.TotalBytes,
                    highCount = r.HighCount,
                    reviewCount = r.ReviewCount,
                    signedCount = r.SignedCount,
                    activeContentCount = r.ActiveContentCount,
                    isPartial = r.IsPartial,
                    partialReason = Clean(r.PartialReason),
                    sha256BytesRead = r.TotalBytes,
                    traversalComplete = r.TraversalComplete,
                    unexamined = InspectionAspects.All.ToDictionary(InspectionAspects.Code, r.LimitedFileCount),
                    capabilityEligibleBytes = r.CapabilityEligibleBytes,
                    capabilityScannedBytes = r.CapabilityScannedBytes,
                    archiveContentScanApplicable = r.ArchiveContentScanApplicable,
                    archiveContentTotalKnown = r.ArchiveContentTotalKnown,
                    archiveContentEligibleBytes = r.ArchiveContentTotalKnown ? r.ArchiveContentEligibleBytes : (long?)null,
                    archiveContentScannedBytes = r.ArchiveContentScannedBytes,
                    archiveBudgetTailEntryBodies = r.ArchiveBudgetTailEntryBodies,
                    archiveBudgetTailActiveEntries = r.ArchiveBudgetTailActiveEntries,
                    archiveBudgetTailContainerEntries = r.ArchiveBudgetTailContainerEntries,
                    nestedArchivesInspected = r.NestedArchivesInspected,
                    nestedArchiveEntriesInspected = r.NestedArchiveEntriesInspected,
                    archiveMaxDepthInspected = r.ArchiveMaxDepthInspected,
                    nestedArchiveBytesInspected = r.NestedArchiveBytesInspected,
                    durationSeconds = Math.Round(r.Duration.TotalSeconds, 3),
                    files = r.Files.Select(file => BuildFileEntry(file, ja))
                }
            }).ToList(),
            summary = new
            {
                totalFiles = results.Sum(r => r.Files.Count),
                totalBytes = results.Sum(r => r.TotalBytes),
                totalHigh = results.Sum(r => r.HighCount),
                totalReview = results.Sum(r => r.ReviewCount),
                overallCompleteness = BatchIsIncomplete(results) ? "INCOMPLETE" : "COMPLETE",
                overallAssessment = BuildBatchAssessment(results),
                incompleteTargets = results.Count(r => r.IsPartial),
                skippedTargets = results.Count(r => r.IsPartial && r.Files.Count == 0)
            }
        };
        return JsonSerializer.Serialize(payload, IndentedJsonOptions);
    }

    private static bool BatchIsIncomplete(IReadOnlyList<ScanResult> results) =>
        results.Count == 0 || results.Any(r => r.IsPartial);

    /// <summary>
    /// Uses the vocabulary of <see cref="ScanResult.AssessmentCode"/>. A target that was not inspected has
    /// no risk to report, so a batch with nothing worse than that says INCOMPLETE rather than a risk level.
    /// </summary>
    private static string BuildBatchAssessment(IReadOnlyList<ScanResult> results)
    {
        string risk = results.Any(r => r.RiskCode == "HIGH") ? "HIGH"
            : results.Any(r => r.RiskCode == "REVIEW") ? "REVIEW"
            : results.Any(r => r.RiskCode == "LOW") ? "LOW"
            : "CLEAR";
        if (!BatchIsIncomplete(results)) return risk;
        return risk == "CLEAR" ? "INCOMPLETE" : $"{risk}+INCOMPLETE";
    }

    // DirectoryInfo.Name returns an absolute path for a drive root. A report label must stay
    // local to the target, including failed targets with an empty display name.
    private static string ReportTargetName(string? name)
    {
        string leaf = Path.GetFileName(name?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) ?? String.Empty);
        return String.IsNullOrWhiteSpace(leaf) ? "target" : Clean(leaf);
    }

    private static string Clean(string value) => SecurityPolicy.SanitizeText(value, 2048).Trim();

    private static string Escape(string value) => Clean(value).Replace("|", "/").Replace("`", "'");

    /// <summary>
    /// Escapes Markdown structural, link, image, and raw-HTML syntax in untrusted text rendered
    /// outside code spans (such as indicator messages that include ZIP or OLE entry names).
    /// </summary>
    private static string EscapeMarkdownText(string value)
    {
        string cleaned = Clean(value);
        var builder = new StringBuilder(cleaned.Length + 16);
        foreach (char character in cleaned)
        {
            switch (character)
            {
                case '|':
                    builder.Append('/');
                    break;
                case '`':
                    builder.Append('\'');
                    break;
                case '\\':
                case '[':
                case ']':
                case '(':
                case ')':
                case '<':
                case '>':
                case '!':
                case '*':
                case '_':
                case '~':
                    builder.Append('\\');
                    builder.Append(character);
                    break;
                default:
                    builder.Append(character);
                    break;
            }
        }
        return builder.ToString();
    }
}
