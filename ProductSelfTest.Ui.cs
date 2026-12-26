using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace DestinyBlackBox;

internal static partial class ProductSelfTest
{
    private static readonly string[] RequiredUiBrushKeys =
    [
        "WindowBrush",
        "ChromeBrush",
        "PanelBrush",
        "PanelAltBrush",
        "SelectedBrush",
        "ScrimBrush",
        "DangerTintBrush",
        "WarnTintBrush",
        "GoodTintBrush",
        "InfoTintBrush",
        "BorderSubtleBrush",
        "BorderBrush",
        "BorderStrongBrush",
        "TextBrush",
        "MutedBrush",
        "PrimaryKeyBrush",
        "OnPrimaryBrush",
        "AccentBrush",
        "OnAccentBrush",
        "HoverBrush",
        "PressedBrush",
        "GoodBrush",
        "WarnBrush",
        "DangerBrush",
        "InfoBrush"
    ];

    private static readonly string[] RequiredUiScalarAndStyleKeys =
    [
        "CaptionSize",
        "BodySize",
        "TitleSize",
        "WrappedLineHeight",
        "Corner",
        "ChipCorner",
        "CaptionText",
        "BodyText",
        "SectionTitle",
        "PageTitle",
        "MonoCaption",
        "Panel",
        "GhostButton",
        "PrimaryKeyButton",
        "ToolbarGhostButton",
        "ToolbarPrimaryButton",
        "ChromeUtilityButton",
        "ChromeCloseButton",
        "NavTabRadio",
        "FilterRadio",
        "TogglePillButton",
        "FindingRowButton",
        "FilterTextBox",
        "SelectableFieldTextBox",
        "WorkbenchSplitter",
        "FocusRing",
        "FocusRingInside"
    ];

    private static void CheckUiContracts(ref int checks)
    {
        Require(TestFileViewQueryIncompleteFilter(), ref checks);
        Require(TestAppResourcesContainEveryUiToken(), ref checks);
        Require(TestAppPaletteMeetsWcagContrast(), ref checks);
        Require(TestUiStateMachineTransitionsAndLanguagePreservation(), ref checks);
        Require(TestUiShortcutResolverCoversAltLAndContextFind(), ref checks);
        Require(TestUiFileNumericSorting(), ref checks);
        Require(TestUiCopyAndLocalizationContracts(), ref checks);
        Require(TestReportSearchFindsAllMatches(), ref checks);
        Require(TestWindowChromeHelperZeroHandleSafety(), ref checks);
    }

    private static bool TestFileViewQueryIncompleteFilter()
    {
        var complete = CreateFile("clean.txt", "Text", "Not checked", "—", "—");
        var limited = CreateFile("packed.zip", "ZIP Archive", "Not checked", "—", "—",
            new("watch", "zip-tail", "未確認項目あり", "Unexamined entries", 30));
        limited.Limits = InspectionLimit.Structure;

        FileAnalysis[] files = [complete, limited];
        var unsignedExe = CreateFile("tool.exe", "Windows PE", "NotSigned", "—", "—");
        var untrustedExe = CreateFile("untrusted.exe", "Windows PE", "NotTrusted", "—", "—");
        FileAnalysis[] localizedSearchPool = [complete, unsignedExe, untrustedExe];
        return FileViewQuery.Apply(files, "INCOMPLETE", null).SequenceEqual([limited]) &&
               FileViewQuery.Apply(files, "INCOMPLETE", "packed").SequenceEqual([limited]) &&
               FileViewQuery.Apply(files, "INCOMPLETE", "clean").Count == 0 &&
               FileViewQuery.Apply(localizedSearchPool, "ALL", "未署名").SequenceEqual([unsignedExe]) &&
               FileViewQuery.Apply(localizedSearchPool, "ALL", "信頼なし").SequenceEqual([untrustedExe]) &&
               FileViewQuery.Apply(localizedSearchPool, "ALL", "Not signed").SequenceEqual([unsignedExe]);
    }

    private static bool TestAppResourcesContainEveryUiToken()
    {
        Application? app = Application.Current;
        if (app is null) return false;

        foreach (string key in RequiredUiBrushKeys)
        {
            if (app.TryFindResource(key) is not SolidColorBrush) return false;
        }
        foreach (string key in RequiredUiScalarAndStyleKeys)
        {
            if (app.TryFindResource(key) is null) return false;
        }
        return true;
    }

    private static bool TestAppPaletteMeetsWcagContrast()
    {
        Application? app = Application.Current;
        if (app is null) return false;

        Color GetColor(string key) => ((SolidColorBrush)app.FindResource(key)).Color;

        double Ratio(string fgKey, string bgKey)
        {
            Color fg = GetColor(fgKey);
            Color bg = GetColor(bgKey);
            return UiFormatters.ComputeContrastRatio(fg.R, fg.G, fg.B, bg.R, bg.G, bg.B);
        }

        string[] surfaces = ["WindowBrush", "ChromeBrush", "PanelBrush", "PanelAltBrush", "SelectedBrush"];
        string[] textTokens = ["TextBrush", "MutedBrush", "GoodBrush", "WarnBrush", "DangerBrush", "InfoBrush", "AccentBrush"];

        // WCAG 2.2 SC 1.4.3: every text/status token >= 4.5:1 on every surface including SelectedBrush.
        foreach (string fg in textTokens)
        {
            foreach (string bg in surfaces)
            {
                if (Ratio(fg, bg) < 4.5) return false;
            }
        }

        // Physical-key primary CTA & brand needle contrast.
        if (Ratio("OnPrimaryBrush", "PrimaryKeyBrush") < 4.5) return false;
        if (Ratio("OnAccentBrush", "AccentBrush") < 4.5) return false;

        // WCAG 2.2 SC 1.4.11: interactive control border >= 3.0:1 against all resting surfaces,
        // and BorderStrongBrush >= 3.0:1 against SelectedBrush too.
        foreach (string bg in new[] { "WindowBrush", "ChromeBrush", "PanelBrush", "PanelAltBrush" })
        {
            if (Ratio("BorderBrush", bg) < 3.0) return false;
        }
        if (Ratio("BorderStrongBrush", "SelectedBrush") < 3.0) return false;

        // Semantic tinted surfaces keep primary text & semantic foreground >= 4.5:1.
        if (Ratio("TextBrush", "DangerTintBrush") < 4.5 || Ratio("DangerBrush", "DangerTintBrush") < 4.5) return false;
        if (Ratio("TextBrush", "WarnTintBrush") < 4.5 || Ratio("WarnBrush", "WarnTintBrush") < 4.5) return false;
        if (Ratio("TextBrush", "GoodTintBrush") < 4.5 || Ratio("GoodBrush", "GoodTintBrush") < 4.5) return false;
        if (Ratio("TextBrush", "InfoTintBrush") < 4.5 || Ratio("InfoBrush", "InfoTintBrush") < 4.5) return false;

        return true;
    }

    private static bool TestUiStateMachineTransitionsAndLanguagePreservation()
    {
        var state = new UiSessionState();
        state.Initialize("ja", TextSize.Small);
        if (state.Phase != UiPhase.Idle || state.GetPrimaryAction() != UiPrimaryAction.SelectFile) return false;

        state.MarkBlocked();
        if (state.Phase != UiPhase.Blocked || state.CanInspect) return false;
        state.ToggleLanguage();
        if (state.Phase != UiPhase.Blocked || state.Language != "en") return false;

        state.MarkReady("sample.exe");
        if (state.Phase != UiPhase.Ready || !state.CanInspect || state.GetPrimaryAction() != UiPrimaryAction.Inspect) return false;

        state.BeginScan();
        if (!state.IsBusy || state.CanAcceptDrop || state.GetPrimaryAction() != UiPrimaryAction.None) return false;

        state.RequestCancel();
        if (state.Phase != UiPhase.Cancelling || state.CanAcceptDrop) return false;

        state.MarkCancelled();
        if (state.Phase != UiPhase.Cancelled || state.IsBusy || state.HasResult) return false;

        state.BeginScan();
        state.MarkError();
        if (state.Phase != UiPhase.Error || state.HasResult) return false;

        state.BeginScan();
        state.MarkCompleted();
        state.SetPage(UiPage.Files);
        state.SetFileFilter("INCOMPLETE");
        state.SetFileSearch("launcher");
        if (state.GetPrimaryAction() != UiPrimaryAction.None) return false;

        // Language switch must never wipe active page, filter, search, or result phase.
        state.ToggleLanguage();
        if (state.Language != "ja" || state.Phase != UiPhase.Completed || state.ActivePage != UiPage.Files ||
            state.FileRiskFilter != "INCOMPLETE" || state.FileSearchText != "launcher")
        {
            return false;
        }

        state.SetPage(UiPage.Report);
        if (state.GetPrimaryAction() != UiPrimaryAction.SaveMarkdown) return false;
        state.SetReportFormat(ReportFormat.Json);
        return state.GetPrimaryAction() == UiPrimaryAction.SaveJson;
    }

    private static bool TestUiShortcutResolverCoversAltLAndContextFind()
    {
        // Alt+L arrives via Key.System + SystemKey=Key.L in WPF.
        if (UiSessionState.ResolveShortcut(Key.System, Key.L, ModifierKeys.Alt, false, false, UiPage.Overview, false, false, false) != UiShortcutAction.ToggleLanguage)
        {
            return false;
        }
        // Ctrl+F stays in-context on Report page instead of jumping to Files.
        if (UiSessionState.ResolveShortcut(Key.F, Key.None, ModifierKeys.Control, false, false, UiPage.Report, false, false, false) != UiShortcutAction.ToggleReportSearch)
        {
            return false;
        }
        if (UiSessionState.ResolveShortcut(Key.F, Key.None, ModifierKeys.Control, false, false, UiPage.Overview, false, false, false) != UiShortcutAction.FocusFileSearch)
        {
            return false;
        }
        // Ctrl+O / Ctrl+Shift+O disabled while scanning.
        if (UiSessionState.ResolveShortcut(Key.O, Key.None, ModifierKeys.Control, true, false, UiPage.Overview, false, false, false) != UiShortcutAction.None)
        {
            return false;
        }
        if (UiSessionState.ResolveShortcut(Key.O, Key.None, ModifierKeys.Control | ModifierKeys.Shift, false, false, UiPage.Overview, false, false, false) != UiShortcutAction.OpenFolder)
        {
            return false;
        }
        // Ctrl+F5 / Alt+F5 / Shift+F5 must not accidentally trigger StartInspect; Ctrl+Shift+1 must not switch pages.
        if (UiSessionState.ResolveShortcut(Key.F5, Key.None, ModifierKeys.Control, false, true, UiPage.Overview, false, false, false) != UiShortcutAction.None ||
            UiSessionState.ResolveShortcut(Key.D1, Key.None, ModifierKeys.Control | ModifierKeys.Shift, false, false, UiPage.Files, false, false, false) != UiShortcutAction.None ||
            UiSessionState.ResolveShortcut(Key.Escape, Key.None, ModifierKeys.Shift, true, false, UiPage.Files, true, true, true) != UiShortcutAction.None)
        {
            return false;
        }
        // Hierarchical Esc: scan cancel -> posture drawer -> report search -> file search clear.
        return UiSessionState.ResolveShortcut(Key.Escape, Key.None, ModifierKeys.None, true, false, UiPage.Files, true, true, true) == UiShortcutAction.CancelScan &&
               UiSessionState.ResolveShortcut(Key.Escape, Key.None, ModifierKeys.None, false, false, UiPage.Files, true, true, true) == UiShortcutAction.ClosePostureDrawer &&
               UiSessionState.ResolveShortcut(Key.Escape, Key.None, ModifierKeys.None, false, false, UiPage.Report, false, true, false) == UiShortcutAction.CloseReportSearch &&
               UiSessionState.ResolveShortcut(Key.Escape, Key.None, ModifierKeys.None, false, false, UiPage.Files, false, false, true) == UiShortcutAction.ClearFileSearch;
    }

    private static bool TestUiFileNumericSorting()
    {
        var smallHigh = new FileAnalysis { RelativePath = "a.exe", Size = 10 };
        smallHigh.Indicators.Add(new Indicator("danger", "hi", "高", "High", 100));
        var bigClear = new FileAnalysis { RelativePath = "b.txt", Size = 2048 };
        var midReview = new FileAnalysis { RelativePath = "c.ps1", Size = 512 };
        midReview.Indicators.Add(new Indicator("watch", "mid", "中", "Review", 30));

        FileAnalysis[] input = [bigClear, midReview, smallHigh];
        List<FileAnalysis> byRiskDesc = UiFormatters.SortFiles(input, nameof(FileAnalysis.RiskScore), descending: true);
        List<FileAnalysis> bySizeAsc = UiFormatters.SortFiles(input, nameof(FileAnalysis.Size), descending: false);

        return byRiskDesc.SequenceEqual([smallHigh, midReview, bigClear]) &&
               bySizeAsc.SequenceEqual([smallHigh, midReview, bigClear]);
    }

    private static bool TestUiCopyAndLocalizationContracts()
    {
        string jaReportHeading = UiFormatters.ReportHeading(japanese: true);
        string jaVt = UiFormatters.LookupUrlCopiedDisclosure(japanese: true);
        string enVt = UiFormatters.LookupUrlCopiedDisclosure(japanese: false);

        return !jaReportHeading.Contains("匿名化", StringComparison.Ordinal) &&
               jaVt.Contains("VirusTotal", StringComparison.Ordinal) &&
               jaVt.Contains("クリップボード履歴", StringComparison.Ordinal) &&
               enVt.Contains("VirusTotal", StringComparison.Ordinal) &&
               enVt.Contains("clipboard history", StringComparison.OrdinalIgnoreCase) &&
               UiFormatters.LocalizeSignatureStatus("Valid", japanese: true) == "✓ 有効" &&
               UiFormatters.LocalizeSignatureStatus("NotSigned", japanese: true) == "未署名" &&
               UiFormatters.LocalizeSignatureStatus("Not checked", japanese: true) == "対象外" &&
               UiFormatters.LocalizeSignatureStatus("HashMismatch", japanese: true) == "改ざん疑い" &&
               UiFormatters.LocalizeSignatureStatus("NotTrusted", japanese: true) == "信頼なし" &&
               UiFormatters.LocalizeSignatureStatus("NotTimeValid", japanese: true) == "期限切れ" &&
               UiFormatters.LocalizeSignatureStatus("Revoked", japanese: true) == "失効" &&
               UiFormatters.LocalizeSignatureStatus("UnknownError", japanese: true) == "確認失敗" &&
               UiFormatters.LocalizeSignatureStatus("Indeterminate", japanese: true) == "判定不能" &&
               UiFormatters.LocalizeSignatureStatus("NotTrusted", japanese: false) == "Not trusted" &&
               UiFormatters.LocalizeSignatureStatus("NotTimeValid", japanese: false) == "Expired" &&
               UiFormatters.IsSignatureWarning("NotTrusted") &&
               UiFormatters.IsSignatureWarning("NotTimeValid") &&
               UiFormatters.IsSignatureWarning("Indeterminate") &&
               !UiFormatters.IsSignatureWarning("Valid") &&
               !UiFormatters.IsSignatureWarning("NotSigned") &&
               UiFormatters.LocalizeSeverityLabel("danger", japanese: true) == "危険" &&
               UiFormatters.LocalizeSeverityLabel("watch", japanese: true) == "注意";
    }

    private static bool TestReportSearchFindsAllMatches()
    {
        List<int> hits = UiFormatters.FindReportMatchIndices("Alpha beta ALPHA gamma alpha", "alpha");
        return hits.SequenceEqual([0, 11, 23]) &&
               UiFormatters.FindReportMatchIndices("Alpha", "").Count == 0;
    }

    private static bool TestWindowChromeHelperZeroHandleSafety() =>
        !WindowChromeHelper.TryApplyDarkFrame(IntPtr.Zero, 0x0042342B);
}
