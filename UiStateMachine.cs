using System.Globalization;
using System.Windows.Input;

namespace DestinyBlackBox;

internal enum UiPhase
{
    Idle,
    Blocked,
    Ready,
    Scanning,
    Cancelling,
    Cancelled,
    Error,
    Completed
}

internal enum UiPage
{
    Overview,
    Files,
    Report
}

internal enum ReportFormat
{
    Markdown,
    Json
}

internal enum UiPrimaryAction
{
    None,
    SelectFile,
    Inspect,
    SaveMarkdown,
    SaveJson
}

internal enum NoticeKind
{
    None,
    LookupDisclosure,
    BlockedTarget,
    SaveFailed,
    ClipboardUnavailable,
    MultipleDrop,
    ScanError
}

internal enum UiShortcutAction
{
    None,
    OpenFile,
    OpenFolder,
    FocusFileSearch,
    ToggleReportSearch,
    StartInspect,
    CancelScan,
    ClosePostureDrawer,
    CloseReportSearch,
    ClearFileSearch,
    ShowOverview,
    ShowFiles,
    ShowReport,
    ToggleLanguage
}

internal sealed class UiSessionState
{
    public UiPhase Phase { get; private set; } = UiPhase.Idle;
    public UiPage ActivePage { get; private set; } = UiPage.Overview;
    public ReportFormat ReportFormat { get; private set; } = ReportFormat.Markdown;
    public string Language { get; private set; } = "ja";
    public TextSize TextSize { get; private set; } = TextSize.Small;
    public string FileRiskFilter { get; private set; } = "ALL";
    public string FileSearchText { get; private set; } = String.Empty;
    public string? SelectedTargetPath { get; private set; }
    public bool HasResult { get; private set; }

    public bool IsBusy => Phase is UiPhase.Scanning or UiPhase.Cancelling;
    public bool IsJapanese => Language == "ja";
    public bool CanAcceptDrop => !IsBusy;
    public bool CanInspect => !IsBusy && SelectedTargetPath is not null;

    public void Initialize(string language, TextSize textSize)
    {
        Language = String.Equals(language, "en", StringComparison.OrdinalIgnoreCase) ? "en" : "ja";
        TextSize = textSize;
    }

    public void SetPage(UiPage page) => ActivePage = page;
    public void SetReportFormat(ReportFormat format) => ReportFormat = format;
    public void SetFileFilter(string filter) => FileRiskFilter = filter;
    public void SetFileSearch(string? text) => FileSearchText = text ?? String.Empty;

    public void ToggleLanguage()
    {
        Language = IsJapanese ? "en" : "ja";
    }

    public void CycleTextSize()
    {
        TextSize = TextSize == TextSize.Smallest ? TextSize.Standard : TextSize + 1;
    }

    public void MarkBlocked()
    {
        SelectedTargetPath = null;
        HasResult = false;
        Phase = UiPhase.Blocked;
    }

    public void MarkReady(string validatedPath)
    {
        SelectedTargetPath = validatedPath;
        HasResult = false;
        FileRiskFilter = "ALL";
        FileSearchText = String.Empty;
        Phase = UiPhase.Ready;
    }

    public void ResetToIdle()
    {
        SelectedTargetPath = null;
        HasResult = false;
        FileRiskFilter = "ALL";
        FileSearchText = String.Empty;
        Phase = UiPhase.Idle;
    }

    public void BeginScan()
    {
        HasResult = false;
        FileRiskFilter = "ALL";
        FileSearchText = String.Empty;
        Phase = UiPhase.Scanning;
    }

    public void RequestCancel()
    {
        if (Phase == UiPhase.Scanning)
        {
            Phase = UiPhase.Cancelling;
        }
    }

    public void MarkCancelled()
    {
        HasResult = false;
        Phase = UiPhase.Cancelled;
    }

    public void MarkError()
    {
        HasResult = false;
        Phase = UiPhase.Error;
    }

    public void MarkCompleted()
    {
        HasResult = true;
        Phase = UiPhase.Completed;
    }

    /// <summary>
    /// Enforces at most one physical-key primary action per view, demoting Inspect
    /// to a secondary button once an inspection result is already displayed.
    /// </summary>
    public UiPrimaryAction GetPrimaryAction()
    {
        if (IsBusy) return UiPrimaryAction.None;
        if (ActivePage == UiPage.Report)
        {
            if (!HasResult) return UiPrimaryAction.None;
            return ReportFormat == ReportFormat.Json ? UiPrimaryAction.SaveJson : UiPrimaryAction.SaveMarkdown;
        }

        if (HasResult) return UiPrimaryAction.None;
        if (SelectedTargetPath is not null) return UiPrimaryAction.Inspect;
        return ActivePage == UiPage.Overview ? UiPrimaryAction.SelectFile : UiPrimaryAction.None;
    }

    public static UiShortcutAction ResolveShortcut(
        Key key,
        Key systemKey,
        ModifierKeys modifiers,
        bool isBusy,
        bool canInspect,
        UiPage activePage,
        bool postureDrawerOpen,
        bool reportSearchOpen,
        bool fileSearchFocusedAndNonEmpty)
    {
        Key effectiveKey = key == Key.System ? systemKey : key;
        bool control = (modifiers & ModifierKeys.Control) != 0;
        bool shift = (modifiers & ModifierKeys.Shift) != 0;
        bool alt = (modifiers & ModifierKeys.Alt) != 0;

        if (control && !alt && effectiveKey == Key.O && !isBusy)
        {
            return shift ? UiShortcutAction.OpenFolder : UiShortcutAction.OpenFile;
        }

        if (control && !alt && !shift && effectiveKey == Key.F)
        {
            return activePage == UiPage.Report
                ? UiShortcutAction.ToggleReportSearch
                : UiShortcutAction.FocusFileSearch;
        }

        if (((modifiers == ModifierKeys.None && effectiveKey == Key.F5) ||
             (control && !alt && !shift && effectiveKey == Key.Enter)) && canInspect)
        {
            return UiShortcutAction.StartInspect;
        }

        if (modifiers == ModifierKeys.None && effectiveKey == Key.Escape)
        {
            if (isBusy) return UiShortcutAction.CancelScan;
            if (postureDrawerOpen) return UiShortcutAction.ClosePostureDrawer;
            if (activePage == UiPage.Report && reportSearchOpen) return UiShortcutAction.CloseReportSearch;
            if (activePage == UiPage.Files && fileSearchFocusedAndNonEmpty) return UiShortcutAction.ClearFileSearch;
            return UiShortcutAction.None;
        }

        if (control && !alt && !shift && (effectiveKey == Key.D1 || effectiveKey == Key.NumPad1)) return UiShortcutAction.ShowOverview;
        if (control && !alt && !shift && (effectiveKey == Key.D2 || effectiveKey == Key.NumPad2)) return UiShortcutAction.ShowFiles;
        if (control && !alt && !shift && (effectiveKey == Key.D3 || effectiveKey == Key.NumPad3)) return UiShortcutAction.ShowReport;
        if (alt && !control && !shift && effectiveKey == Key.L) return UiShortcutAction.ToggleLanguage;

        return UiShortcutAction.None;
    }
}

internal static class UiFormatters
{
    public static string ReportHeading(bool japanese) =>
        japanese ? "調査レポート（環境パス除外済み）" : "Inspection report (local paths excluded)";

    public static string LookupUrlCopiedDisclosure(bool japanese) =>
        japanese
            ? "照会 URL をコピーしました — 開くとハッシュが VirusTotal に渡ります。クリップボード履歴が有効なら Windows 側にも残ります"
            : "Lookup URL copied — opening it discloses the hash to VirusTotal, and Windows keeps a copy if clipboard history is on";

    public static string LocalizeSignatureStatus(string raw, bool japanese)
    {
        if (!japanese)
        {
            return raw switch
            {
                "Valid" => "✓ Valid",
                "NotSigned" => "Not signed",
                "Not checked" => "Not checked",
                "HashMismatch" => "Hash mismatch",
                "NotTrusted" => "Not trusted",
                "NotTimeValid" => "Expired",
                "Revoked" => "Revoked",
                "UnknownError" or "Error" => "Check failed",
                "Indeterminate" => "Indeterminate",
                _ => raw
            };
        }

        return raw switch
        {
            "Valid" => "✓ 有効",
            "NotSigned" => "未署名",
            "Not checked" => "対象外",
            "HashMismatch" => "改ざん疑い",
            "NotTrusted" => "信頼なし",
            "NotTimeValid" => "期限切れ",
            "Revoked" => "失効",
            "UnknownError" or "Error" => "確認失敗",
            "Indeterminate" => "判定不能",
            _ => raw
        };
    }

    public static bool IsSignatureWarning(string raw) => raw is
        "HashMismatch" or "NotTrusted" or "NotTimeValid" or "Revoked" or "UnknownError" or "Error" or "Indeterminate";

    public static string LocalizeSeverityLabel(string severity, bool japanese) => severity switch
    {
        "danger" => japanese ? "危険" : "Danger",
        "watch" => japanese ? "注意" : "Watch",
        "good" => japanese ? "良好" : "Clear",
        _ => japanese ? "情報" : "Info"
    };

    public static List<FileAnalysis> SortFiles(IEnumerable<FileAnalysis> files, string sortMember, bool descending, bool japanese = false)
    {
        IOrderedEnumerable<FileAnalysis> ordered = sortMember switch
        {
            nameof(FileAnalysis.RiskScore) => descending
                ? files.OrderByDescending(f => f.RiskScore).ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase)
                : files.OrderBy(f => f.RiskScore).ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase),
            nameof(FileAnalysis.Size) => descending
                ? files.OrderByDescending(f => f.Size).ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase)
                : files.OrderBy(f => f.Size).ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase),
            nameof(FileAnalysis.FileType) => descending
                ? files.OrderByDescending(f => f.FileType, StringComparer.OrdinalIgnoreCase).ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase)
                : files.OrderBy(f => f.FileType, StringComparer.OrdinalIgnoreCase).ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase),
            nameof(FileRowItem.LocalizedSignature) or nameof(FileAnalysis.SignatureStatus) => descending
                ? files.OrderByDescending(f => LocalizeSignatureStatus(f.SignatureStatus, japanese), StringComparer.OrdinalIgnoreCase).ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase)
                : files.OrderBy(f => LocalizeSignatureStatus(f.SignatureStatus, japanese), StringComparer.OrdinalIgnoreCase).ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase),
            nameof(FileAnalysis.Sha256) => descending
                ? files.OrderByDescending(f => f.Sha256, StringComparer.OrdinalIgnoreCase).ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase)
                : files.OrderBy(f => f.Sha256, StringComparer.OrdinalIgnoreCase).ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase),
            _ => descending
                ? files.OrderByDescending(f => f.RelativePath, StringComparer.OrdinalIgnoreCase)
                : files.OrderBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase)
        };
        return ordered.ToList();
    }

    public static List<int> FindReportMatchIndices(string content, string? query)
    {
        List<int> indices = [];
        if (String.IsNullOrEmpty(content) || String.IsNullOrEmpty(query)) return indices;
        int start = 0;
        while (start < content.Length)
        {
            int found = content.IndexOf(query, start, StringComparison.OrdinalIgnoreCase);
            if (found < 0) break;
            indices.Add(found);
            start = found + query.Length;
        }
        return indices;
    }

    /// <summary>WCAG 2.2 relative luminance contrast ratio between two RGB colors.</summary>
    public static double ComputeContrastRatio(byte r1, byte g1, byte b1, byte r2, byte g2, byte b2)
    {
        double l1 = RelativeLuminance(r1, g1, b1);
        double l2 = RelativeLuminance(r2, g2, b2);
        double lighter = Math.Max(l1, l2);
        double darker = Math.Min(l1, l2);
        return (lighter + 0.05) / (darker + 0.05);
    }

    private static double RelativeLuminance(byte r, byte g, byte b) =>
        (0.2126 * LinearizeChannel(r)) +
        (0.7152 * LinearizeChannel(g)) +
        (0.0722 * LinearizeChannel(b));

    private static double LinearizeChannel(byte channel)
    {
        double s = channel / 255.0;
        return s <= 0.04045 ? s / 12.92 : Math.Pow((s + 0.055) / 1.055, 2.4);
    }

    public static string FormatInvariantCount(int value) => value.ToString(CultureInfo.InvariantCulture);
}
