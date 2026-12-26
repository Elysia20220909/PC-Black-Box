using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace DestinyBlackBox;

public partial class MainWindow : Window
{
    private const double WideWorkbenchBreakpoint = 1200.0;
    private static readonly FontFamily UiFont = new("Segoe UI Variable Text, Segoe UI, Yu Gothic UI");
    private static readonly FontFamily MonoFont = new("Consolas");
    private static readonly Geometry FileIconGeometry = Geometry.Parse("M3,1 L10,1 L13,4 L13,15 L3,15 Z M9.5,2.2 L9.5,4.8 L12.1,4.8");
    private static readonly Geometry FolderIconGeometry = Geometry.Parse("M2,3 L7,3 L8.5,5 L14,5 L14,13 L2,13 Z");
    private static readonly Geometry MaximizeIconGeometry = Geometry.Parse("M0.5,0.5 L9.5,0.5 L9.5,9.5 L0.5,9.5 Z");
    private static readonly Geometry RestoreIconGeometry = Geometry.Parse("M0.5,2.5 L7.5,2.5 L7.5,9.5 L0.5,9.5 Z M2.5,2.5 L2.5,0.5 L9.5,0.5 L9.5,7.5 L7.5,7.5");
    private static readonly (string Key, int StepDelta)[] TextSizeKeys =
    [
        ("CaptionSize", 1),
        ("BodySize", 1),
        ("TitleSize", 2),
        ("WrappedLineHeight", 2)
    ];

    private readonly FileInspector _inspector = new();
    private readonly UiSessionState _state = new();
    private ScanResult? _result;
    private FileAnalysis? _spotlightFile;
    private CancellationTokenSource? _scanCancellation;
    private List<FileAnalysis> _fileRows = [];
    private List<FileRowItem> _allFileRowItems = [];
    private string _sortMember = nameof(FileAnalysis.RiskScore);
    private ListSortDirection _sortDirection = ListSortDirection.Descending;
    private List<int> _reportMatches = [];
    private int _reportMatchIndex = -1;
    private bool _isWideMode;
    private bool _hasResponsiveApplied;
    private bool _isClosed;
    private NoticeKind _activeNoticeKind = NoticeKind.None;
    private readonly bool[] _pageLayoutDirty = new bool[3];

    private bool IsJapanese => _state.IsJapanese;

    public MainWindow()
    {
        InitializeComponent();
        (string language, TextSize textSize) = SettingsStore.Load();
        _state.Initialize(language, textSize);
        SystemParameters.StaticPropertyChanged += SystemParameters_StaticPropertyChanged;
        ApplyHighContrastCue();
        ApplyTextSize();
        ApplyLanguage();
        ApplyFileFilter();
        ShowPage(UiPage.Overview);
        UpdateResponsiveLayout(Width);
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Color border = ((SolidColorBrush)FindResource("BorderSubtleBrush")).Color;
        uint borderBgr = (uint)(border.R | (border.G << 8) | (border.B << 16));
        _ = WindowChromeHelper.TryApplyDarkFrame(hwnd, borderBgr);
    }

    protected override void OnClosed(EventArgs e)
    {
        _isClosed = true;
        SystemParameters.StaticPropertyChanged -= SystemParameters_StaticPropertyChanged;
        try
        {
            _scanCancellation?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        base.OnClosed(e);
    }

    private void SystemParameters_StaticPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!_isClosed && e.PropertyName == nameof(SystemParameters.HighContrast))
        {
            _ = Dispatcher.BeginInvoke(ApplyHighContrastCue);
        }
    }

    private void ApplyHighContrastCue()
    {
        if (WindowChromeBorder is null) return;
        WindowChromeBorder.BorderThickness = SystemParameters.HighContrast ? new Thickness(2) : new Thickness(1);
        WindowChromeBorder.BorderBrush = GetBrush(SystemParameters.HighContrast ? "AccentBrush" : "BorderSubtleBrush");
    }

    private void Window_SizeChanged(object sender, SizeChangedEventArgs e) =>
        UpdateResponsiveLayout(e.NewSize.Width);

    private void Window_StateChanged(object? sender, EventArgs e)
    {
        bool maximized = WindowState == WindowState.Maximized;
        // Derive WindowChrome maximize overscan padding dynamically from current system border metrics.
        Thickness resize = SystemParameters.WindowResizeBorderThickness;
        double padX = resize.Left + SystemParameters.FixedFrameVerticalBorderWidth;
        double padY = resize.Top + SystemParameters.FixedFrameHorizontalBorderHeight;
        WindowChromeBorder.Padding = maximized ? new Thickness(padX, padY, padX, padY) : new Thickness(0);
        MaximizeIconPath.Data = maximized ? RestoreIconGeometry : MaximizeIconGeometry;
        UpdateWindowControlAutomationNames();
    }

    private void UpdateResponsiveLayout(double width)
    {
        bool wide = width >= WideWorkbenchBreakpoint;
        if (_hasResponsiveApplied && wide == _isWideMode) return;
        _hasResponsiveApplied = true;
        _isWideMode = wide;

        if (wide)
        {
            OverviewLeftCol.Width = new GridLength(1.2, GridUnitType.Star);
            OverviewGapCol.Width = new GridLength(16);
            OverviewRightCol.Width = new GridLength(0.8, GridUnitType.Star);
            OverviewWideWorkbench.Visibility = Visibility.Visible;
            CompactCompletenessSection.Visibility = Visibility.Collapsed;
            CompactSingleFileBar.Visibility = Visibility.Collapsed;

            FilesRow0.Height = new GridLength(1, GridUnitType.Star);
            FilesRow0.MinHeight = 0;
            FilesRowSplitter.Height = new GridLength(0);
            FilesRow2.Height = new GridLength(0);
            FilesRow2.MinHeight = 0;

            FilesCol0.Width = new GridLength(1.26, GridUnitType.Star);
            FilesCol0.MinWidth = 460;
            FilesColSplitter.Width = new GridLength(10);
            FilesCol2.Width = new GridLength(0.74, GridUnitType.Star);
            FilesCol2.MinWidth = 360;

            Grid.SetRow(FilesSplitter, 0);
            Grid.SetColumn(FilesSplitter, 1);
            FilesSplitter.ResizeDirection = GridResizeDirection.Columns;

            Grid.SetRow(FileInspectorPanel, 0);
            Grid.SetColumn(FileInspectorPanel, 2);

            Sha256Column.Visibility = Visibility.Visible;
            InspectorFieldsColRight.Width = new GridLength(0);
            InspectorFieldsRight.Visibility = Visibility.Collapsed;
        }
        else
        {
            OverviewLeftCol.Width = new GridLength(1, GridUnitType.Star);
            OverviewGapCol.Width = new GridLength(0);
            OverviewRightCol.Width = new GridLength(0);
            OverviewWideWorkbench.Visibility = Visibility.Collapsed;
            CompactCompletenessSection.Visibility = Visibility.Visible;
            CompactSingleFileBar.Visibility = _result is not null && _result.Files.Count == 1
                ? Visibility.Visible
                : Visibility.Collapsed;

            FilesCol0.Width = new GridLength(1, GridUnitType.Star);
            FilesCol0.MinWidth = 0;
            FilesColSplitter.Width = new GridLength(0);
            FilesCol2.Width = new GridLength(0);
            FilesCol2.MinWidth = 0;

            FilesRow0.Height = new GridLength(0.92, GridUnitType.Star);
            FilesRow0.MinHeight = 135;
            FilesRowSplitter.Height = new GridLength(8);
            FilesRow2.Height = new GridLength(1.08, GridUnitType.Star);
            FilesRow2.MinHeight = 185;

            Grid.SetRow(FilesSplitter, 1);
            Grid.SetColumn(FilesSplitter, 0);
            FilesSplitter.ResizeDirection = GridResizeDirection.Rows;

            Grid.SetRow(FileInspectorPanel, 2);
            Grid.SetColumn(FileInspectorPanel, 0);

            Sha256Column.Visibility = Visibility.Collapsed;
            InspectorFieldsColRight.Width = new GridLength(1, GridUnitType.Star);
            InspectorFieldsRight.Visibility = Visibility.Visible;
        }

        if (FileGrid.SelectedItem is FileRowItem selectedRow)
        {
            UpdateFileInspector(selectedRow.File);
        }
    }

    private void SelectFile_Click(object sender, RoutedEventArgs e)
    {
        if (_state.IsBusy) return;
        var dialog = new OpenFileDialog
        {
            Title = IsJapanese ? "調査するファイルを選択" : "Select a file to inspect",
            CheckFileExists = true,
            Multiselect = false,
            Filter = "All files (*.*)|*.*"
        };
        if (dialog.ShowDialog(this) == true)
        {
            SelectTarget(dialog.FileName);
        }
    }

    private void SelectFolder_Click(object sender, RoutedEventArgs e)
    {
        if (_state.IsBusy) return;
        var dialog = new OpenFolderDialog
        {
            Title = IsJapanese ? "調査するフォルダーを選択" : "Select a folder to inspect",
            Multiselect = false
        };
        if (dialog.ShowDialog(this) == true)
        {
            SelectTarget(dialog.FolderName);
        }
    }

    private void SelectTarget(string path)
    {
        if (!_state.CanAcceptDrop) return;
        DismissImportantNotice();

        try
        {
            string validated = SecurityPolicy.ValidateTargetPath(path);
            ResetResultForNewTarget();
            _state.MarkReady(validated);
            RenderPhasePresentation();
            UpdatePrimaryButtonHierarchy();
        }
        catch
        {
            ResetResultForNewTarget();
            _state.MarkBlocked();
            RenderPhasePresentation();
            if (_state.ActivePage != UiPage.Overview)
            {
                ShowNotice(NoticeKind.BlockedTarget);
            }
            UpdatePrimaryButtonHierarchy();
        }
    }

    private void ResetResultForNewTarget()
    {
        _result = null;
        _spotlightFile = null;
        _fileRows = [];
        _allFileRowItems = [];
        FindingsList.ItemsSource = null;
        CompactAspectSlots.ItemsSource = null;
        TelemetryAspectList.ItemsSource = null;
        FilesNavCountBadge.Visibility = Visibility.Collapsed;
        OverviewResultView.Visibility = Visibility.Collapsed;
        OverviewIdleView.Visibility = Visibility.Visible;
        CompactSingleFileBar.Visibility = Visibility.Collapsed;
        ScanProgressBar.IsIndeterminate = false;
        ScanProgressBar.Value = 0;
        ScanProgressBar.Visibility = Visibility.Hidden;

        ResetFileFilters();
        ClearInspector();
        ClearReportPreview();
    }

    private async void Inspect_Click(object sender, RoutedEventArgs e)
    {
        if (_state.IsBusy || _isClosed) return;
        string? targetPath = _state.SelectedTargetPath;
        if (targetPath is null || (!File.Exists(targetPath) && !Directory.Exists(targetPath)))
        {
            SetStatusNotification(
                IsJapanese ? "対象が見つかりません。選び直してください。" : "The target no longer exists. Select it again.",
                "WarnBrush");
            return;
        }

        DismissImportantNotice();
        ResetResultForNewTarget();
        _state.BeginScan();
        var cts = new CancellationTokenSource();
        _scanCancellation = cts;
        UpdateBusyControls();
        ScanProgressBar.IsIndeterminate = SystemParameters.ClientAreaAnimation;
        ScanProgressBar.Value = 0;
        ScanProgressBar.Visibility = Visibility.Visible;
        RenderPhasePresentation();

        var progress = new Progress<ScanProgress>(value =>
        {
            if (_isClosed) return;
            if (value.Total == 0)
            {
                ScanProgressBar.IsIndeterminate = SystemParameters.ClientAreaAnimation;
                SetStatusNotification(
                    IsJapanese ? "対象を整理しています…" : "Enumerating the target…",
                    "TextBrush");
            }
            else
            {
                ScanProgressBar.IsIndeterminate = false;
                ScanProgressBar.Value = value.Completed / (double)value.Total * 100d;
                string safeFile = SecurityPolicy.SanitizeText(value.CurrentFile, 256);
                SetStatusNotification(
                    $"{value.Completed.ToString(CultureInfo.InvariantCulture)}/{value.Total.ToString(CultureInfo.InvariantCulture)}  {safeFile}",
                    "TextBrush");
            }
        });

        try
        {
            ScanResult result = await _inspector.ScanAsync(targetPath, progress, cts.Token);
            if (_isClosed) return;
            _result = result;
            _state.MarkCompleted();
            ShowResult(_result, resetFilters: true);
        }
        catch (OperationCanceledException)
        {
            if (_isClosed) return;
            _result = null;
            _state.MarkCancelled();
            ScanProgressBar.IsIndeterminate = false;
            ScanProgressBar.Value = 0;
            ScanProgressBar.Visibility = Visibility.Hidden;
            RenderPhasePresentation();
        }
        catch (Exception)
        {
            if (_isClosed) return;
            _result = null;
            _state.MarkError();
            ScanProgressBar.IsIndeterminate = false;
            ScanProgressBar.Value = 0;
            ScanProgressBar.Visibility = Visibility.Hidden;
            RenderPhasePresentation();
            if (_state.ActivePage != UiPage.Overview)
            {
                ShowNotice(NoticeKind.ScanError);
            }
        }
        finally
        {
            if (ReferenceEquals(_scanCancellation, cts))
            {
                _scanCancellation = null;
            }
            cts.Dispose();
            if (!_isClosed)
            {
                UpdateBusyControls();
                UpdatePrimaryButtonHierarchy();
            }
        }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        if (!_state.IsBusy) return;
        _state.RequestCancel();
        CancelButton.IsEnabled = false;
        CancelButton.Content = IsJapanese ? "停止中…" : "Cancelling…";
        SetStatusNotification(
            IsJapanese ? "調査を停止しています…" : "Cancelling inspection…",
            "WarnBrush");
        _scanCancellation?.Cancel();
    }

    private void UpdateBusyControls()
    {
        bool busy = _state.IsBusy;
        SelectFileButton.IsEnabled = !busy;
        SelectFolderButton.IsEnabled = !busy;
        IdleSelectFileButton.IsEnabled = !busy;
        IdleSelectFolderButton.IsEnabled = !busy;
        IdleSelectFileButton.Visibility = busy ? Visibility.Collapsed : Visibility.Visible;
        IdleSelectFolderButton.Visibility = busy ? Visibility.Collapsed : Visibility.Visible;
        IdleInspectButton.IsEnabled = !busy && _state.SelectedTargetPath is not null;
        CancelButton.IsEnabled = _state.Phase == UiPhase.Scanning;
        CancelButton.Content = _state.Phase == UiPhase.Cancelling
            ? (IsJapanese ? "停止中…" : "Cancelling…")
            : (IsJapanese ? "停止" : "Cancel");
        CancelButton.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        InspectButton.Visibility = busy ? Visibility.Collapsed : Visibility.Visible;
    }

    private void UpdatePrimaryButtonHierarchy()
    {
        UiPrimaryAction primary = _state.GetPrimaryAction();
        bool hasResult = _state.HasResult && _result is not null;
        bool inOverviewPreResult = _state.ActivePage == UiPage.Overview && !hasResult && !_state.IsBusy;

        // Avoid duplicate target/inspect buttons (and ensure strictly <= 1 primary button on screen).
        ToolbarTargetActions.Visibility = inOverviewPreResult ? Visibility.Collapsed : Visibility.Visible;

        InspectButton.IsEnabled = _state.CanInspect;
        InspectButton.Content = hasResult
            ? (IsJapanese ? "再調査" : "Re-inspect")
            : (IsJapanese ? "調査開始" : "Inspect");
        InspectButton.Style = (Style)FindResource(!inOverviewPreResult && primary == UiPrimaryAction.Inspect
            ? "ToolbarPrimaryButton"
            : "ToolbarGhostButton");

        IdleSelectFileButton.Style = (Style)FindResource(primary == UiPrimaryAction.SelectFile ? "PrimaryKeyButton" : "GhostButton");
        IdleInspectButton.Visibility = _state.Phase is UiPhase.Ready or UiPhase.Cancelled or UiPhase.Error
            ? Visibility.Visible
            : Visibility.Collapsed;
        IdleInspectButton.IsEnabled = _state.CanInspect;
        IdleInspectButton.Style = (Style)FindResource(inOverviewPreResult && primary == UiPrimaryAction.Inspect
            ? "PrimaryKeyButton"
            : "GhostButton");

        SaveMarkdownButton.Style = (Style)FindResource(primary == UiPrimaryAction.SaveMarkdown ? "ToolbarPrimaryButton" : "ToolbarGhostButton");
        SaveJsonButton.Style = (Style)FindResource(primary == UiPrimaryAction.SaveJson ? "ToolbarPrimaryButton" : "ToolbarGhostButton");
    }

    private void ShowResult(ScanResult result, bool resetFilters)
    {
        OverviewIdleView.Visibility = Visibility.Collapsed;
        OverviewResultView.Visibility = Visibility.Visible;
        ScanProgressBar.IsIndeterminate = false;
        ScanProgressBar.Value = 100;
        ScanProgressBar.Visibility = Visibility.Hidden;

        UpdateTargetPresentation();
        FilesNavCountText.Text = result.Files.Count.ToString(CultureInfo.InvariantCulture);
        FilesNavCountBadge.Visibility = Visibility.Visible;

        (string verdictGlyph, string fgKey, string bgKey) = ClassifyAssessment(result);
        VerdictHeroBorder.Background = GetBrush(bgKey);
        VerdictBadgeText.Text = $"{verdictGlyph} {result.AssessmentCode} {result.RiskScore.ToString(CultureInfo.InvariantCulture)}";
        VerdictBadgeText.Foreground = GetBrush(fgKey);
        VerdictText.Text = BuildVerdict(result);

        string durationText = result.Duration.TotalSeconds.ToString("F1", CultureInfo.InvariantCulture) + "s";
        InlineMetricsText.Text = IsJapanese
            ? $"ファイル {result.Files.Count.ToString(CultureInfo.InvariantCulture)} · 実行要素 {result.ActiveContentCount.ToString(CultureInfo.InvariantCulture)} · 署名有効 {result.SignedCount.ToString(CultureInfo.InvariantCulture)} · {durationText}"
            : $"{result.Files.Count.ToString(CultureInfo.InvariantCulture)} files · {result.ActiveContentCount.ToString(CultureInfo.InvariantCulture)} active · {result.SignedCount.ToString(CultureInfo.InvariantCulture)} signed · {durationText}";

        List<AspectTelemetryItem> aspects = BuildAspectTelemetry(result);
        CompactAspectSlots.ItemsSource = aspects;
        TelemetryAspectList.ItemsSource = aspects;

        if (result.IsPartial && !String.IsNullOrWhiteSpace(result.PartialReason))
        {
            CompactPartialReasonText.Text = $"{DescribeScope(result)} — {result.PartialReason}";
            CompactPartialReasonText.Visibility = Visibility.Visible;
        }
        else if (result.IsPartial)
        {
            CompactPartialReasonText.Text = DescribeScope(result);
            CompactPartialReasonText.Visibility = Visibility.Visible;
        }
        else
        {
            CompactPartialReasonText.Visibility = Visibility.Collapsed;
        }

        TelemetryStatusBadge.Background = GetBrush(result.IsPartial ? "WarnTintBrush" : "GoodTintBrush");
        TelemetryStatusText.Foreground = GetBrush(result.IsPartial ? "WarnBrush" : "GoodBrush");
        TelemetryStatusText.Text = result.IsPartial
            ? (IsJapanese ? "△ 未完了" : "△ Incomplete")
            : (IsJapanese ? "✓ 完了" : "✓ Complete");

        TelemetryReasonBorder.Background = GetBrush(result.IsPartial ? "WarnTintBrush" : "GoodTintBrush");
        TelemetryReasonText.Text = result.IsPartial
            ? (String.IsNullOrWhiteSpace(result.PartialReason)
                ? DescribeScope(result)
                : $"{DescribeScope(result)}\n{result.PartialReason}")
            : (IsJapanese ? "5 つの観点すべてを上限内で確認しました。" : "All 5 inspection aspects finished within safety budgets.");

        List<FindingRowItem> findings = BuildFindingRows(result, out int totalFindingCount);
        FindingsList.ItemsSource = findings;
        FindingsHintText.Visibility = totalFindingCount > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (totalFindingCount > 25)
        {
            FindingsCountText.Text = IsJapanese
                ? $"上位 25 件を表示（全 {totalFindingCount.ToString(CultureInfo.InvariantCulture)} 件 — ファイル一覧で全件確認）"
                : $"Showing top 25 of {totalFindingCount.ToString(CultureInfo.InvariantCulture)} — view all in Files";
        }
        else
        {
            FindingsCountText.Text = IsJapanese
                ? $"{totalFindingCount.ToString(CultureInfo.InvariantCulture)} 件"
                : $"{totalFindingCount.ToString(CultureInfo.InvariantCulture)} total";
        }

        _fileRows = UiFormatters.SortFiles(result.Files, nameof(FileAnalysis.RiskScore), descending: true, IsJapanese);
        if (resetFilters)
        {
            _sortMember = nameof(FileAnalysis.RiskScore);
            _sortDirection = ListSortDirection.Descending;
        }
        RebuildFileRowItemCache();
        PopulateSpotlightCard(result);
        UpdateSecurityPostureDisplays();

        if (_activeNoticeKind != NoticeKind.LookupDisclosure)
        {
            if (result.IsPartial)
            {
                string reasonSuffix = String.IsNullOrWhiteSpace(result.PartialReason) ? String.Empty : $" — {result.PartialReason}";
                SetStatusNotification(
                    IsJapanese
                        ? $"未完了: {DescribeScope(result)}{reasonSuffix}"
                        : $"Incomplete: {DescribeScope(result)}{reasonSuffix}",
                    "WarnBrush");
            }
            else
            {
                SetStatusNotification(
                    IsJapanese ? "調査完了 — ファイルは実行・変更されていません" : "Inspection complete — no file was executed or modified",
                    "TextBrush");
            }
        }

        if (resetFilters)
        {
            ResetFileFilters();
        }
        else
        {
            ApplyFileFilter();
        }

        UpdateReportPreviewText();
        CopyReportButton.IsEnabled = true;
        SaveMarkdownButton.IsEnabled = true;
        SaveJsonButton.IsEnabled = true;
        UpdatePrimaryButtonHierarchy();
    }

    private void PopulateSpotlightCard(ScanResult result)
    {
        _spotlightFile = _fileRows.FirstOrDefault();
        if (_spotlightFile is null)
        {
            SpotlightCard.Visibility = Visibility.Collapsed;
            CompactSingleFileBar.Visibility = Visibility.Collapsed;
            return;
        }

        SpotlightCard.Visibility = Visibility.Visible;
        FileAnalysis file = _spotlightFile;
        bool singleFile = result.Files.Count == 1;
        SpotlightHeadingText.Text = singleFile
            ? (IsJapanese ? "対象ファイルの証拠" : "Target file evidence")
            : (IsJapanese ? "最優先確認ファイル" : "Highest-risk file");

        (string glyph, string fgKey, string bgKey) = ClassifyFileRisk(file);
        SpotlightRiskBadge.Background = GetBrush(bgKey);
        SpotlightRiskText.Foreground = GetBrush(fgKey);
        SpotlightRiskText.Text = $"{glyph} {file.RiskCode} {file.RiskScore.ToString(CultureInfo.InvariantCulture)}";

        SpotlightFilePathBox.Text = file.RelativePath;
        string localizedSig = UiFormatters.LocalizeSignatureStatus(file.SignatureStatus, IsJapanese);
        string sigPart = file.Signer != "—" ? $"{localizedSig} ({file.Signer})" : localizedSig;
        SpotlightMetaText.Text = IsJapanese
            ? $"{file.FileType} · {file.Architecture} · {file.SizeText} · 署名 {sigPart} · エントロピー {file.EntropyText}"
            : $"{file.FileType} · {file.Architecture} · {file.SizeText} · Signature: {sigPart} · Entropy {file.EntropyText}";

        List<string> originParts = [];
        if (file.InternetZone.HasValue)
        {
            originParts.Add($"Zone {file.InternetZone.Value.ToString(CultureInfo.InvariantCulture)}");
        }
        if (file.SourceHost != "—")
        {
            originParts.Add(file.SourceHost);
        }
        if (file.CapabilityScanApplicable)
        {
            originParts.Add(IsJapanese
                ? $"走査 {FileAnalysis.FormatSize(file.CapabilityScannedBytes)} / {file.SizeText}"
                : $"Scanned {FileAnalysis.FormatSize(file.CapabilityScannedBytes)} / {file.SizeText}");
        }
        if (originParts.Count > 0)
        {
            SpotlightOriginText.Text = String.Join(" · ", originParts);
            SpotlightOriginText.Visibility = Visibility.Visible;
        }
        else
        {
            SpotlightOriginText.Visibility = Visibility.Collapsed;
        }

        string shaDisplay = String.IsNullOrWhiteSpace(file.Sha256) ? "—" : file.Sha256;
        bool hasSha = !String.IsNullOrWhiteSpace(file.Sha256);
        bool hasLookup = SecurityPolicy.TryBuildHashLookupUrl(file.Sha256, out _);

        SpotlightSha256Box.Text = shaDisplay;
        SpotlightCopyHashButton.IsEnabled = hasSha;
        SpotlightCopyUrlButton.IsEnabled = hasLookup;

        CompactSingleFileSha256Box.Text = shaDisplay;
        CompactCopyHashButton.IsEnabled = hasSha;
        CompactCopyUrlButton.IsEnabled = hasLookup;
        CompactSingleFileBar.Visibility = singleFile && !_isWideMode ? Visibility.Visible : Visibility.Collapsed;
    }

    private List<AspectTelemetryItem> BuildAspectTelemetry(ScanResult result)
    {
        bool ja = IsJapanese;
        int total = result.Files.Count;
        var items = new List<AspectTelemetryItem>(5);

        bool walkOk = result.TraversalComplete;
        items.Add(new AspectTelemetryItem(
            walkOk ? "✓" : "△",
            ja ? "探索" : "Walk",
            ja ? "フォルダー探索" : "Directory walk",
            walkOk ? (ja ? "済" : "OK") : (ja ? "未完" : "Partial"),
            walkOk ? (ja ? "全項目を到達" : "All entries reached") : (ja ? "上限で中断" : "Stopped at limit"),
            GetBrush(walkOk ? "GoodBrush" : "WarnBrush"),
            GetBrush(walkOk ? "PanelBrush" : "WarnTintBrush")));

        AddAspectSlot(items, result, InspectionLimit.Digest, total,
            ja ? "ハッシュ" : "Digest",
            ja ? "SHA-256 算出" : "SHA-256 digest");
        AddAspectSlot(items, result, InspectionLimit.Content, total,
            ja ? "内容" : "Content",
            ja ? "能力語の内容走査" : "Capability content");
        AddAspectSlot(items, result, InspectionLimit.Signature, total,
            ja ? "署名" : "Signature",
            ja ? "オフライン署名確認" : "Offline signature");
        AddAspectSlot(items, result, InspectionLimit.Structure, total,
            ja ? "構造" : "Structure",
            ja ? "書庫・構造解析" : "Archive & structure");

        return items;
    }

    private void AddAspectSlot(
        List<AspectTelemetryItem> list,
        ScanResult result,
        InspectionLimit aspect,
        int totalFiles,
        string shortLabel,
        string fullLabel)
    {
        bool ja = IsJapanese;
        int limited = result.LimitedFileCount(aspect);
        int okCount = Math.Max(0, totalFiles - limited);
        bool ok = limited == 0;

        string shortCount = ok
            ? (ja ? "済" : "OK")
            : $"{okCount.ToString(CultureInfo.InvariantCulture)}/{totalFiles.ToString(CultureInfo.InvariantCulture)}";
        string detailStatus = ok
            ? (ja
                ? $"{totalFiles.ToString(CultureInfo.InvariantCulture)}/{totalFiles.ToString(CultureInfo.InvariantCulture)} 確認済"
                : $"{totalFiles.ToString(CultureInfo.InvariantCulture)}/{totalFiles.ToString(CultureInfo.InvariantCulture)} verified")
            : (ja
                ? $"{okCount.ToString(CultureInfo.InvariantCulture)}/{totalFiles.ToString(CultureInfo.InvariantCulture)} · 未完了 {limited.ToString(CultureInfo.InvariantCulture)}"
                : $"{okCount.ToString(CultureInfo.InvariantCulture)}/{totalFiles.ToString(CultureInfo.InvariantCulture)} · {limited.ToString(CultureInfo.InvariantCulture)} incomplete");

        list.Add(new AspectTelemetryItem(
            ok ? "✓" : "△",
            shortLabel,
            fullLabel,
            shortCount,
            detailStatus,
            GetBrush(ok ? "GoodBrush" : "WarnBrush"),
            GetBrush(ok ? "PanelBrush" : "WarnTintBrush")));
    }

    private List<FindingRowItem> BuildFindingRows(ScanResult result, out int totalFindingCount)
    {
        List<(FileAnalysis File, Indicator Indicator)> allOrdered = result.Files
            .SelectMany(file => file.Indicators.Select(indicator => (file, indicator)))
            .OrderByDescending(item => item.indicator.Score)
            .ThenBy(item => item.file.RelativePath, StringComparer.OrdinalIgnoreCase)
            .ToList();

        totalFindingCount = allOrdered.Count;
        if (allOrdered.Count == 0)
        {
            if (result.IsPartial)
            {
                return
                [
                    new FindingRowItem(
                        IsJapanese ? "◆ 未完了" : "◆ Partial",
                        IsJapanese ? "未確認の範囲が残っているため、安全性を評価できません。" : "Some content remains unchecked, so safety cannot be assessed.",
                        String.Empty,
                        GetBrush("WarnTintBrush"),
                        GetBrush("BorderSubtleBrush"),
                        GetBrush("WarnBrush"),
                        null,
                        IsJapanese ? "未完了の通知" : "Incomplete notice")
                ];
            }

            return
            [
                new FindingRowItem(
                    IsJapanese ? "✓ 所見なし" : "✓ Clear",
                    IsJapanese ? "静的調査の範囲では、優先警告はありません。" : "No priority warning was found within the static inspection scope.",
                    String.Empty,
                    GetBrush("GoodTintBrush"),
                    GetBrush("BorderSubtleBrush"),
                    GetBrush("GoodBrush"),
                    null,
                    IsJapanese ? "明白な指標なし" : "No obvious indicator")
            ];
        }

        List<(FileAnalysis File, Indicator Indicator)> top = allOrdered.Take(25).ToList();
        var rows = new List<FindingRowItem>(top.Count);
        foreach ((FileAnalysis file, Indicator indicator) in top)
        {
            string message = IsJapanese ? indicator.Japanese : indicator.English;
            (string chipText, string bgKey, string fgKey) = BuildIndicatorChip(indicator);
            rows.Add(new FindingRowItem(
                chipText,
                message,
                file.RelativePath,
                GetBrush(bgKey),
                GetBrush("BorderSubtleBrush"),
                GetBrush(fgKey),
                file,
                $"{chipText} {message} ({file.RelativePath})"));
        }
        return rows;
    }

    private (string ChipText, string BgKey, string FgKey) BuildIndicatorChip(Indicator indicator)
    {
        string score = "+" + indicator.Score.ToString(CultureInfo.InvariantCulture);
        string label = UiFormatters.LocalizeSeverityLabel(indicator.Severity, IsJapanese);
        return indicator.Severity switch
        {
            "danger" => ($"▲ {label} {score}", "DangerTintBrush", "DangerBrush"),
            "watch" => ($"◆ {label} {score}", "WarnTintBrush", "WarnBrush"),
            "good" => ($"✓ {label} {score}", "GoodTintBrush", "GoodBrush"),
            _ => ($"● {label} {score}", "InfoTintBrush", "InfoBrush")
        };
    }

    private void FindingRow_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: FileAnalysis file })
        {
            OpenFileInFilesPage(file);
        }
    }

    private void SpotlightOpenFile_Click(object sender, RoutedEventArgs e)
    {
        if (_spotlightFile is not null)
        {
            OpenFileInFilesPage(_spotlightFile);
        }
    }

    private void OpenFileInFilesPage(FileAnalysis file)
    {
        _state.SetFileFilter("ALL");
        AllFilterRadio.IsChecked = true;
        FileSearchBox.Clear();
        _state.SetFileSearch(String.Empty);
        ApplyFileFilter();
        ShowPage(UiPage.Files);

        if (FileGrid.ItemsSource is IEnumerable<FileRowItem> rows)
        {
            FileRowItem? match = rows.FirstOrDefault(r => ReferenceEquals(r.File, file));
            if (match is not null)
            {
                FileGrid.SelectedItem = match;
                FileGrid.CurrentCell = new DataGridCellInfo(match, FileGrid.Columns[0]);
                FileGrid.ScrollIntoView(match);
                FileGrid.UpdateLayout();
                if (FileGrid.ItemContainerGenerator.ContainerFromItem(match) is DataGridRow rowContainer)
                {
                    rowContainer.Focus();
                }
                else
                {
                    FileGrid.Focus();
                }
            }
        }
    }

    private void FileGrid_Sorting(object sender, DataGridSortingEventArgs e)
    {
        e.Handled = true;
        string member = String.IsNullOrWhiteSpace(e.Column.SortMemberPath)
            ? nameof(FileAnalysis.RiskScore)
            : e.Column.SortMemberPath;

        if (String.Equals(_sortMember, member, StringComparison.Ordinal))
        {
            _sortDirection = _sortDirection == ListSortDirection.Ascending
                ? ListSortDirection.Descending
                : ListSortDirection.Ascending;
        }
        else
        {
            _sortMember = member;
            _sortDirection = member is nameof(FileAnalysis.RiskScore) or nameof(FileAnalysis.Size)
                ? ListSortDirection.Descending
                : ListSortDirection.Ascending;
        }

        ApplyFileFilter();
    }

    private void RebuildFileRowItemCache()
    {
        Brush goodBrush = GetBrush("GoodBrush");
        Brush warnBrush = GetBrush("WarnBrush");
        Brush dangerBrush = GetBrush("DangerBrush");
        Brush infoBrush = GetBrush("InfoBrush");
        Brush mutedBrush = GetBrush("MutedBrush");
        bool ja = IsJapanese;

        var items = new List<FileRowItem>(_fileRows.Count);
        foreach (FileAnalysis file in _fileRows)
        {
            (string glyph, string fgKey, _) = ClassifyFileRisk(file);
            Brush riskBrush = fgKey switch
            {
                "DangerBrush" => dangerBrush,
                "WarnBrush" => warnBrush,
                "InfoBrush" => infoBrush,
                _ => goodBrush
            };
            string localizedSig = UiFormatters.LocalizeSignatureStatus(file.SignatureStatus, ja);
            Brush sigBrush = file.SignatureStatus.Equals("Valid", StringComparison.OrdinalIgnoreCase)
                ? goodBrush
                : UiFormatters.IsSignatureWarning(file.SignatureStatus)
                    ? dangerBrush
                    : mutedBrush;
            string incompleteTip = file.InspectionLimited
                ? (ja ? $"未完了: {DescribeLimits(file.Limits)}" : $"Incomplete: {DescribeLimits(file.Limits)}")
                : String.Empty;
            items.Add(new FileRowItem(file, $"{glyph} {file.RiskDisplay}", riskBrush, localizedSig, sigBrush, incompleteTip));
        }

        _allFileRowItems = items;
    }

    private void FileSearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        _state.SetFileSearch(FileSearchBox.Text);
        ApplyFileFilter();
    }

    private void ClearSearch_Click(object sender, RoutedEventArgs e)
    {
        FileSearchBox.Clear();
        FileSearchBox.Focus();
    }

    private void FileFilter_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not RadioButton { CommandParameter: string filter }) return;
        _state.SetFileFilter(filter);
        ApplyFileFilter();
    }

    private void ResetFileFilters()
    {
        _state.SetFileFilter("ALL");
        _state.SetFileSearch(String.Empty);
        if (AllFilterRadio is not null) AllFilterRadio.IsChecked = true;
        if (FileSearchBox is not null && !String.IsNullOrEmpty(FileSearchBox.Text))
        {
            FileSearchBox.Clear();
        }
        else
        {
            ApplyFileFilter();
        }
    }

    private void ApplyFileFilter()
    {
        if (FileSearchBox is null || FileGrid is null || FileFilterCountText is null ||
            FileSearchHintText is null || ClearSearchButton is null) return;

        FileAnalysis? selectedFile = (FileGrid.SelectedItem as FileRowItem)?.File;
        List<FileAnalysis> matched = FileViewQuery.Apply(_fileRows, _state.FileRiskFilter, _state.FileSearchText);
        List<FileAnalysis> sorted = UiFormatters.SortFiles(matched, _sortMember, _sortDirection == ListSortDirection.Descending, IsJapanese);

        Dictionary<FileAnalysis, FileRowItem> rowLookup = _allFileRowItems.ToDictionary(item => item.File);
        List<FileRowItem> rowItems = new(sorted.Count);
        foreach (FileAnalysis file in sorted)
        {
            if (rowLookup.TryGetValue(file, out FileRowItem? cached))
            {
                rowItems.Add(cached);
            }
        }

        FileGrid.ItemsSource = rowItems;
        foreach (DataGridColumn col in FileGrid.Columns)
        {
            col.SortDirection = String.Equals(col.SortMemberPath, _sortMember, StringComparison.Ordinal)
                ? _sortDirection
                : null;
        }

        FileFilterCountText.Text = $"{rowItems.Count.ToString(CultureInfo.InvariantCulture)} / {_fileRows.Count.ToString(CultureInfo.InvariantCulture)}";
        FileSearchHintText.Visibility = String.IsNullOrEmpty(FileSearchBox.Text) ? Visibility.Visible : Visibility.Collapsed;
        ClearSearchButton.IsEnabled = !String.IsNullOrEmpty(FileSearchBox.Text);

        FileRowItem? nextSelection = selectedFile is not null
            ? rowItems.FirstOrDefault(item => ReferenceEquals(item.File, selectedFile))
            : null;
        if (nextSelection is not null)
        {
            FileGrid.SelectedItem = nextSelection;
        }
        else if (rowItems.Count > 0)
        {
            FileGrid.SelectedIndex = 0;
        }
        else
        {
            ClearInspector(
                _fileRows.Count == 0
                    ? (IsJapanese ? "ファイルを選択すると根拠と詳細を表示します。" : "Select a file to view evidence and details.")
                    : (IsJapanese ? "条件に一致するファイルはありません。" : "No file matches the current filters."));
        }
    }

    private void FileGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (FileGrid.SelectedItem is not FileRowItem row)
        {
            CopyHashButton.IsEnabled = false;
            CopyLookupUrlButton.IsEnabled = false;
            return;
        }

        UpdateFileInspector(row.File);
        CopyHashButton.IsEnabled = !String.IsNullOrWhiteSpace(row.File.Sha256);
        CopyLookupUrlButton.IsEnabled = SecurityPolicy.TryBuildHashLookupUrl(row.File.Sha256, out _);
    }

    private void ClearInspector(string? emptyMessage = null)
    {
        InspectorFilePathBox.Text = String.Empty;
        InspectorIncompleteBadge.Visibility = Visibility.Collapsed;
        InspectorDetailContent.Visibility = Visibility.Collapsed;
        InspectorEmptyText.Visibility = Visibility.Visible;
        InspectorEmptyText.Text = emptyMessage ?? (IsJapanese
            ? "ファイルを選択すると根拠と詳細を表示します。"
            : "Select a file to view evidence and details.");
        InspectorEvidenceList.ItemsSource = null;
        InspectorFieldsLeft.ItemsSource = null;
        InspectorFieldsRight.ItemsSource = null;
        InspectorSha256Box.Text = String.Empty;
        CopyHashButton.IsEnabled = false;
        CopyLookupUrlButton.IsEnabled = false;
    }

    private void UpdateFileInspector(FileAnalysis file)
    {
        bool ja = IsJapanese;
        InspectorEmptyText.Visibility = Visibility.Collapsed;
        InspectorDetailContent.Visibility = Visibility.Visible;
        InspectorFilePathBox.Text = file.RelativePath;

        if (file.InspectionLimited)
        {
            InspectorIncompleteText.Text = ja ? $"△ 未完了: {DescribeLimits(file.Limits)}" : $"△ Incomplete: {DescribeLimits(file.Limits)}";
            InspectorIncompleteBadge.Visibility = Visibility.Visible;
        }
        else
        {
            InspectorIncompleteBadge.Visibility = Visibility.Collapsed;
        }

        List<EvidenceChipItem> evidence = [];
        if (file.Indicators.Count > 0)
        {
            foreach (Indicator indicator in file.Indicators.OrderByDescending(i => i.Score))
            {
                (string chipText, string bgKey, string fgKey) = BuildIndicatorChip(indicator);
                evidence.Add(new EvidenceChipItem(
                    chipText,
                    ja ? indicator.Japanese : indicator.English,
                    GetBrush(bgKey),
                    GetBrush("BorderSubtleBrush"),
                    GetBrush(fgKey)));
            }
        }
        else
        {
            evidence.Add(new EvidenceChipItem(
                ja ? "✓ 所見なし" : "✓ Clear",
                ja ? "静的調査の範囲では特記すべき指標はありません。" : "No notable indicator within static inspection scope.",
                GetBrush("GoodTintBrush"),
                GetBrush("BorderSubtleBrush"),
                GetBrush("GoodBrush")));
        }
        InspectorEvidenceList.ItemsSource = evidence;
        InspectorSha256Box.Text = String.IsNullOrWhiteSpace(file.Sha256) ? "—" : file.Sha256;

        Brush textBrush = GetBrush("TextBrush");
        Brush warnBrush = GetBrush("WarnBrush");
        string sigText = UiFormatters.LocalizeSignatureStatus(file.SignatureStatus, ja);
        if (file.Signer != "—") sigText = $"{sigText} · {file.Signer}";

        string typeText = file.Architecture != "—" ? $"{file.FileType} ({file.Architecture})" : file.FileType;
        string sizeEntropyText = $"{file.SizeText} · {(ja ? "エントロピー" : "Entropy")} {file.EntropyText}";
        string originText = file.InternetZone.HasValue
            ? $"Zone {file.InternetZone.Value.ToString(CultureInfo.InvariantCulture)} · {file.SourceHost}"
            : file.SourceHost;

        var fields = new List<InspectorFieldItem>
        {
            new(ja ? "種類" : "Type", typeText, UiFont, textBrush),
            new(ja ? "サイズ" : "Size", sizeEntropyText, MonoFont, textBrush),
            new(ja ? "署名" : "Signature", sigText, UiFont, textBrush),
            new(ja ? "入手元" : "Origin", originText, MonoFont, textBrush)
        };

        if (file.CapabilityScanApplicable)
        {
            fields.Add(new InspectorFieldItem(
                ja ? "走査範囲" : "Coverage",
                $"{FileAnalysis.FormatSize(file.CapabilityScannedBytes)} / {file.SizeText}",
                MonoFont,
                textBrush));
        }
        if (file.ArchiveEntries > 0)
        {
            fields.Add(new InspectorFieldItem(
                ja ? "書庫項目" : "Archive",
                ja ? $"{file.ArchiveEntries.ToString(CultureInfo.InvariantCulture)} 項目" : $"{file.ArchiveEntries.ToString(CultureInfo.InvariantCulture)} entries",
                MonoFont,
                textBrush));
        }
        if (file.ArchiveContentScanApplicable)
        {
            string coverage = file.ArchiveContentTotalKnown
                ? $"{FileAnalysis.FormatSize(file.ArchiveContentScannedBytes)} / {FileAnalysis.FormatSize(file.ArchiveContentEligibleBytes)}"
                : ja
                    ? $"{FileAnalysis.FormatSize(file.ArchiveContentScannedBytes)} 走査 / 合計不明"
                    : $"{FileAnalysis.FormatSize(file.ArchiveContentScannedBytes)} scanned / total unknown";
            fields.Add(new InspectorFieldItem(ja ? "ZIP 本文" : "ZIP body", coverage, MonoFont, textBrush));
        }
        if (file.ArchiveBudgetTailEntryBodies > 0)
        {
            string tail = ja
                ? $"未確認 {file.ArchiveBudgetTailEntryBodies.ToString(CultureInfo.InvariantCulture)} 件（実行要素名 {file.ArchiveBudgetTailActiveEntries.ToString(CultureInfo.InvariantCulture)} / 書庫名 {file.ArchiveBudgetTailContainerEntries.ToString(CultureInfo.InvariantCulture)}）"
                : $"{file.ArchiveBudgetTailEntryBodies.ToString(CultureInfo.InvariantCulture)} unexamined (active {file.ArchiveBudgetTailActiveEntries.ToString(CultureInfo.InvariantCulture)} / container {file.ArchiveBudgetTailContainerEntries.ToString(CultureInfo.InvariantCulture)})";
            fields.Add(new InspectorFieldItem(ja ? "ZIP 予算後" : "ZIP tail", tail, UiFont, warnBrush));
        }
        if (file.NestedArchivesInspected > 0)
        {
            string nested = ja
                ? $"{file.NestedArchivesInspected.ToString(CultureInfo.InvariantCulture)} 件 / {file.NestedArchiveEntriesInspected.ToString(CultureInfo.InvariantCulture)} 項目 / 深さ {file.ArchiveMaxDepthInspected.ToString(CultureInfo.InvariantCulture)}"
                : $"{file.NestedArchivesInspected.ToString(CultureInfo.InvariantCulture)} archive(s) / {file.NestedArchiveEntriesInspected.ToString(CultureInfo.InvariantCulture)} entries / depth {file.ArchiveMaxDepthInspected.ToString(CultureInfo.InvariantCulture)}";
            fields.Add(new InspectorFieldItem(ja ? "入れ子 ZIP" : "Nested ZIP", nested, MonoFont, textBrush));
        }
        if (file.ArchiveHasPrefix)
        {
            string prefix = file.ArchivePrefixBytes > 0 ? FileAnalysis.FormatSize(file.ArchivePrefixBytes) : (ja ? "あり" : "present");
            fields.Add(new InspectorFieldItem(ja ? "前置き" : "Prefix", prefix, MonoFont, warnBrush));
        }
        if (file.ShortcutTarget != "—")
        {
            fields.Add(new InspectorFieldItem(ja ? "起動先" : "Target", file.ShortcutTarget, MonoFont, textBrush));
        }
        if (file.ShortcutArguments != "—")
        {
            fields.Add(new InspectorFieldItem(ja ? "引数" : "Arguments", file.ShortcutArguments, MonoFont, warnBrush));
        }

        if (_isWideMode)
        {
            InspectorFieldsLeft.ItemsSource = fields;
            InspectorFieldsRight.ItemsSource = null;
        }
        else
        {
            List<InspectorFieldItem> left = [];
            List<InspectorFieldItem> right = [];
            for (int i = 0; i < fields.Count; i++)
            {
                if (i % 2 == 0) left.Add(fields[i]);
                else right.Add(fields[i]);
            }
            InspectorFieldsLeft.ItemsSource = left;
            InspectorFieldsRight.ItemsSource = right;
        }
    }

    private void CopyHash_Click(object sender, RoutedEventArgs e)
    {
        if (FileGrid.SelectedItem is FileRowItem row) CopyFileHash(row.File);
    }

    private void CopyLookupUrl_Click(object sender, RoutedEventArgs e)
    {
        if (FileGrid.SelectedItem is FileRowItem row) CopyFileLookupUrl(row.File);
    }

    private void SpotlightCopyHash_Click(object sender, RoutedEventArgs e)
    {
        if (_spotlightFile is not null) CopyFileHash(_spotlightFile);
    }

    private void SpotlightCopyUrl_Click(object sender, RoutedEventArgs e)
    {
        if (_spotlightFile is not null) CopyFileLookupUrl(_spotlightFile);
    }

    private void CopyFileHash(FileAnalysis file)
    {
        if (String.IsNullOrWhiteSpace(file.Sha256)) return;
        CopyTextSafely(
            file.Sha256,
            IsJapanese ? "SHA-256 をコピーしました" : "SHA-256 copied",
            "TextBrush",
            NoticeKind.None);
    }

    private void CopyFileLookupUrl(FileAnalysis file)
    {
        if (!SecurityPolicy.TryBuildHashLookupUrl(file.Sha256, out string url)) return;
        CopyTextSafely(
            url,
            IsJapanese ? "照会 URL をコピーしました（上の注意を確認）" : "Lookup URL copied — see disclosure above",
            "WarnBrush",
            NoticeKind.LookupDisclosure);
    }

    private void CopyReport_Click(object sender, RoutedEventArgs e)
    {
        if (_result is null) return;
        string content = _state.ReportFormat == ReportFormat.Json
            ? ReportBuilder.BuildJson(_result, _state.Language)
            : ReportBuilder.Build(_result, _state.Language);
        CopyTextSafely(
            content,
            IsJapanese ? "レポートをコピーしました" : "Report copied",
            "TextBrush",
            NoticeKind.None);
    }

    private void CopyTextSafely(string value, string statusMessage, string brushKey, NoticeKind noticeKind)
    {
        try
        {
            Clipboard.SetText(value);
            SetStatusNotification(statusMessage, brushKey);
            if (noticeKind != NoticeKind.None)
            {
                ShowNotice(noticeKind);
            }
            else
            {
                DismissImportantNotice();
            }
        }
        catch (ExternalException)
        {
            SetStatusNotification(
                IsJapanese ? "クリップボードを使用できませんでした" : "The clipboard is currently unavailable",
                "WarnBrush");
            ShowNotice(NoticeKind.ClipboardUnavailable);
        }
    }

    private void SaveMarkdown_Click(object sender, RoutedEventArgs e)
    {
        if (_result is null) return;
        var dialog = new SaveFileDialog
        {
            Title = IsJapanese ? "Markdown レポートを保存" : "Save Markdown report",
            Filter = "Markdown (*.md)|*.md",
            FileName = $"pc-black-box-{DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}.md",
            AddExtension = true
        };
        if (dialog.ShowDialog(this) == true)
        {
            try
            {
                SafeReportWriter.Write(dialog.FileName, ReportBuilder.Build(_result, _state.Language), _result, ".md", allowOverwrite: true);
                DismissImportantNotice();
                SetStatusNotification(
                    IsJapanese ? "Markdown レポートを保存しました" : "Markdown report saved",
                    "GoodBrush");
            }
            catch
            {
                SetStatusNotification(
                    IsJapanese ? "安全上の理由で保存できませんでした" : "The report could not be saved safely",
                    "DangerBrush");
                ShowNotice(NoticeKind.SaveFailed);
            }
        }
    }

    private void SaveJson_Click(object sender, RoutedEventArgs e)
    {
        if (_result is null) return;
        var dialog = new SaveFileDialog
        {
            Title = IsJapanese ? "JSON レポートを保存" : "Save JSON report",
            Filter = "JSON (*.json)|*.json",
            FileName = $"pc-black-box-{DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}.json",
            AddExtension = true
        };
        if (dialog.ShowDialog(this) == true)
        {
            try
            {
                SafeReportWriter.Write(dialog.FileName, ReportBuilder.BuildJson(_result, _state.Language), _result, ".json", allowOverwrite: true);
                DismissImportantNotice();
                SetStatusNotification(
                    IsJapanese ? "JSON レポートを保存しました" : "JSON report saved",
                    "GoodBrush");
            }
            catch
            {
                SetStatusNotification(
                    IsJapanese ? "安全上の理由で保存できませんでした" : "The report could not be saved safely",
                    "DangerBrush");
                ShowNotice(NoticeKind.SaveFailed);
            }
        }
    }

    private void ReportFormat_Click(object sender, RoutedEventArgs e)
    {
        _state.SetReportFormat(ReportJsonRadio.IsChecked == true ? ReportFormat.Json : ReportFormat.Markdown);
        UpdateReportPreviewText();
        UpdatePrimaryButtonHierarchy();
    }

    private void ReportWrap_Click(object sender, RoutedEventArgs e)
    {
        bool wrap = ReportWrapToggle.IsChecked == true;
        ReportPreviewText.TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap;
        ReportPreviewText.HorizontalScrollBarVisibility = wrap ? ScrollBarVisibility.Disabled : ScrollBarVisibility.Auto;
        UpdateReportMatchHighlightOverlay();
    }

    private void ReportPreviewText_ScrollChanged(object sender, ScrollChangedEventArgs e) =>
        UpdateReportMatchHighlightOverlay();

    private void ReportPreviewText_SizeChanged(object sender, SizeChangedEventArgs e) =>
        UpdateReportMatchHighlightOverlay();

    private void ReportFindToggle_Click(object sender, RoutedEventArgs e)
    {
        SetReportSearchOpen(ReportFindToggle.IsChecked == true);
    }

    private void SetReportSearchOpen(bool open)
    {
        bool wasOpen = ReportSearchBar.Visibility == Visibility.Visible;
        ReportSearchBar.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
        ReportFindToggle.IsChecked = open;
        if (open)
        {
            ReportSearchBox.Focus();
            ReportSearchBox.SelectAll();
            RefreshReportSearchMatches(jumpToFirst: false);
        }
        else if (wasOpen)
        {
            ReportMatchHighlight.Visibility = Visibility.Collapsed;
            ReportFindToggle.Focus();
        }
        else
        {
            ReportMatchHighlight.Visibility = Visibility.Collapsed;
        }
    }

    private void ReportSearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        ReportSearchHintText.Visibility = String.IsNullOrEmpty(ReportSearchBox.Text) ? Visibility.Visible : Visibility.Collapsed;
        RefreshReportSearchMatches(jumpToFirst: true);
    }

    private void ReportSearchBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            bool reverse = (Keyboard.Modifiers & ModifierKeys.Shift) != 0;
            StepReportMatch(reverse ? -1 : 1);
            e.Handled = true;
        }
    }

    private void ReportFindPrev_Click(object sender, RoutedEventArgs e) => StepReportMatch(-1);
    private void ReportFindNext_Click(object sender, RoutedEventArgs e) => StepReportMatch(1);
    private void ReportFindClose_Click(object sender, RoutedEventArgs e) => SetReportSearchOpen(false);

    private void RefreshReportSearchMatches(bool jumpToFirst)
    {
        _reportMatches = UiFormatters.FindReportMatchIndices(ReportPreviewText.Text, ReportSearchBox.Text);
        if (_reportMatches.Count == 0)
        {
            _reportMatchIndex = -1;
            ReportSearchCountText.Text = "0 / 0";
            ReportMatchHighlight.Visibility = Visibility.Collapsed;
            return;
        }

        if (jumpToFirst || _reportMatchIndex < 0 || _reportMatchIndex >= _reportMatches.Count)
        {
            _reportMatchIndex = 0;
        }

        HighlightCurrentReportMatch();
    }

    private void StepReportMatch(int delta)
    {
        if (_reportMatches.Count == 0) return;
        _reportMatchIndex = (_reportMatchIndex + delta + _reportMatches.Count) % _reportMatches.Count;
        HighlightCurrentReportMatch();
    }

    private void HighlightCurrentReportMatch()
    {
        if (_reportMatchIndex < 0 || _reportMatchIndex >= _reportMatches.Count) return;
        int offset = _reportMatches[_reportMatchIndex];
        int length = ReportSearchBox.Text.Length;
        ReportSearchCountText.Text = $"{(_reportMatchIndex + 1).ToString(CultureInfo.InvariantCulture)} / {_reportMatches.Count.ToString(CultureInfo.InvariantCulture)}";
        int line = ReportPreviewText.GetLineIndexFromCharacterIndex(offset);
        if (line >= 0) ReportPreviewText.ScrollToLine(line);
        ReportPreviewText.Select(offset, length);

        Rect matchRect = ReportPreviewText.GetRectFromCharacterIndex(offset);
        if (!matchRect.IsEmpty && ReportPreviewText.ViewportWidth > 0)
        {
            double targetX = ReportPreviewText.HorizontalOffset + matchRect.Left;
            if (matchRect.Left < 0 || matchRect.Right > ReportPreviewText.ViewportWidth)
            {
                ReportPreviewText.ScrollToHorizontalOffset(Math.Max(0, targetX - 32));
            }
        }
        UpdateReportMatchHighlightOverlay();
    }

    private void UpdateReportMatchHighlightOverlay()
    {
        if (ReportMatchHighlight is null ||
            ReportSearchBar.Visibility != Visibility.Visible ||
            _reportMatchIndex < 0 ||
            _reportMatchIndex >= _reportMatches.Count ||
            String.IsNullOrEmpty(ReportSearchBox.Text))
        {
            if (ReportMatchHighlight is not null) ReportMatchHighlight.Visibility = Visibility.Collapsed;
            return;
        }

        int offset = _reportMatches[_reportMatchIndex];
        int length = ReportSearchBox.Text.Length;
        if (offset < 0 || offset + length > ReportPreviewText.Text.Length)
        {
            ReportMatchHighlight.Visibility = Visibility.Collapsed;
            return;
        }

        Rect startRect = ReportPreviewText.GetRectFromCharacterIndex(offset);
        Rect endRect = ReportPreviewText.GetRectFromCharacterIndex(offset + length, trailingEdge: false);
        if (startRect.IsEmpty || endRect.IsEmpty || startRect.Height <= 0)
        {
            ReportMatchHighlight.Visibility = Visibility.Collapsed;
            return;
        }

        double width = Math.Max(8, endRect.Right - startRect.Left);
        Canvas.SetLeft(ReportMatchHighlight, startRect.Left - 1);
        Canvas.SetTop(ReportMatchHighlight, startRect.Top - 1);
        ReportMatchHighlight.Width = width + 2;
        ReportMatchHighlight.Height = startRect.Height + 2;
        ReportMatchHighlight.Visibility = Visibility.Visible;
    }

    private void UpdateReportPreviewText()
    {
        if (_result is null)
        {
            ClearReportPreview();
            return;
        }

        ReportPreviewText.Text = _state.ReportFormat == ReportFormat.Json
            ? ReportBuilder.BuildJson(_result, _state.Language)
            : ReportBuilder.Build(_result, _state.Language);
        if (ReportSearchBar.Visibility == Visibility.Visible)
        {
            RefreshReportSearchMatches(jumpToFirst: false);
        }
    }

    private void ClearReportPreview()
    {
        ReportPreviewText.Text = IsJapanese
            ? "調査完了後にレポートが表示されます。"
            : "The report will appear after inspection.";
        CopyReportButton.IsEnabled = false;
        SaveMarkdownButton.IsEnabled = false;
        SaveJsonButton.IsEnabled = false;
        _reportMatches = [];
        _reportMatchIndex = -1;
        ReportSearchCountText.Text = "0 / 0";
        if (ReportMatchHighlight is not null) ReportMatchHighlight.Visibility = Visibility.Collapsed;
    }

    private void Window_DragEnter(object sender, DragEventArgs e)
    {
        if (!_state.CanAcceptDrop || !e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            e.Effects = DragDropEffects.None;
            DropOverlay.Visibility = Visibility.Collapsed;
            if (!_state.CanAcceptDrop)
            {
                SetStatusNotification(
                    IsJapanese ? "調査中は対象を変更できません。停止してから選び直してください。" : "Cannot switch targets while inspecting. Cancel first.",
                    "WarnBrush");
            }
        }
        else
        {
            e.Effects = DragDropEffects.Copy;
            DropOverlay.Visibility = Visibility.Visible;
        }
        e.Handled = true;
    }

    private void Window_DragOver(object sender, DragEventArgs e)
    {
        bool allowed = _state.CanAcceptDrop && e.Data.GetDataPresent(DataFormats.FileDrop);
        e.Effects = allowed ? DragDropEffects.Copy : DragDropEffects.None;
        DropOverlay.Visibility = allowed ? Visibility.Visible : Visibility.Collapsed;
        e.Handled = true;
    }

    private void Window_DragLeave(object sender, DragEventArgs e)
    {
        DropOverlay.Visibility = Visibility.Collapsed;
    }

    private void Window_Drop(object sender, DragEventArgs e)
    {
        DropOverlay.Visibility = Visibility.Collapsed;
        if (!_state.CanAcceptDrop)
        {
            SetStatusNotification(
                IsJapanese ? "調査中は対象を変更できません。停止してから選び直してください。" : "Cannot switch targets while inspecting. Cancel first.",
                "WarnBrush");
            return;
        }

        if (e.Data.GetData(DataFormats.FileDrop) is string[] paths && paths.Length == 1)
        {
            SelectTarget(paths[0]);
            ShowPage(UiPage.Overview);
        }
        else
        {
            SetStatusNotification(
                IsJapanese ? "一度に選べる対象は 1 つだけです。" : "Select exactly one target at a time.",
                "WarnBrush");
            ShowNotice(NoticeKind.MultipleDrop);
        }
    }

    private void OverviewNav_Click(object sender, RoutedEventArgs e) => ShowPage(UiPage.Overview);
    private void FilesNav_Click(object sender, RoutedEventArgs e) => ShowPage(UiPage.Files);
    private void ReportNav_Click(object sender, RoutedEventArgs e) => ShowPage(UiPage.Report);

    private void ShowPage(UiPage page)
    {
        _state.SetPage(page);
        OverviewPage.Visibility = page == UiPage.Overview ? Visibility.Visible : Visibility.Collapsed;
        FilesPage.Visibility = page == UiPage.Files ? Visibility.Visible : Visibility.Collapsed;
        ReportPage.Visibility = page == UiPage.Report ? Visibility.Visible : Visibility.Collapsed;

        OverviewNav.IsChecked = page == UiPage.Overview;
        FilesNav.IsChecked = page == UiPage.Files;
        ReportNav.IsChecked = page == UiPage.Report;

        int pageIndex = (int)page;
        if (_pageLayoutDirty[pageIndex])
        {
            _pageLayoutDirty[pageIndex] = false;
            UIElement activeRoot = page switch
            {
                UiPage.Files => FilesPage,
                UiPage.Report => ReportPage,
                _ => OverviewPage
            };
            InvalidateVisualSubtree(activeRoot);
        }
        UpdatePrimaryButtonHierarchy();
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.ImeProcessed) return;

        UiShortcutAction action = UiSessionState.ResolveShortcut(
            e.Key,
            e.SystemKey,
            Keyboard.Modifiers,
            _state.IsBusy,
            _state.CanInspect,
            _state.ActivePage,
            PostureDrawer.Visibility == Visibility.Visible,
            ReportSearchBar.Visibility == Visibility.Visible,
            FileSearchBox.IsKeyboardFocusWithin && !String.IsNullOrEmpty(FileSearchBox.Text));

        if (action == UiShortcutAction.None) return;

        switch (action)
        {
            case UiShortcutAction.OpenFile:
                SelectFile_Click(this, new RoutedEventArgs());
                break;
            case UiShortcutAction.OpenFolder:
                SelectFolder_Click(this, new RoutedEventArgs());
                break;
            case UiShortcutAction.FocusFileSearch:
                ShowPage(UiPage.Files);
                FileSearchBox.Focus();
                FileSearchBox.SelectAll();
                break;
            case UiShortcutAction.ToggleReportSearch:
                SetReportSearchOpen(true);
                break;
            case UiShortcutAction.StartInspect:
                Inspect_Click(this, new RoutedEventArgs());
                break;
            case UiShortcutAction.CancelScan:
                Cancel_Click(this, new RoutedEventArgs());
                break;
            case UiShortcutAction.ClosePostureDrawer:
                ClosePostureDrawer();
                break;
            case UiShortcutAction.CloseReportSearch:
                SetReportSearchOpen(false);
                break;
            case UiShortcutAction.ClearFileSearch:
                FileSearchBox.Clear();
                break;
            case UiShortcutAction.ShowOverview:
                ShowPage(UiPage.Overview);
                break;
            case UiShortcutAction.ShowFiles:
                ShowPage(UiPage.Files);
                break;
            case UiShortcutAction.ShowReport:
                ShowPage(UiPage.Report);
                break;
            case UiShortcutAction.ToggleLanguage:
                Language_Click(this, new RoutedEventArgs());
                break;
        }
        e.Handled = true;
    }

    private void Language_Click(object sender, RoutedEventArgs e)
    {
        _state.ToggleLanguage();
        SettingsStore.Save(new AppSettings(_state.Language, _state.TextSize));
        ApplyLanguage();
        if (_result is not null)
        {
            // Preserve current Files search, risk filter, sort order, and selected file across language switch.
            ShowResult(_result, resetFilters: false);
            if (_activeNoticeKind == NoticeKind.LookupDisclosure)
            {
                SetStatusNotification(
                    IsJapanese ? "照会 URL をコピーしました（上の注意を確認）" : "Lookup URL copied — see disclosure above",
                    "WarnBrush");
            }
        }
        else
        {
            RenderPhasePresentation();
        }
    }

    private void TextSize_Click(object sender, RoutedEventArgs e)
    {
        _state.CycleTextSize();
        SettingsStore.Save(new AppSettings(_state.Language, _state.TextSize));
        ApplyTextSize();
        UpdateTextSizeButton();
    }

    private void ApplyTextSize()
    {
        int step = (int)_state.TextSize;
        foreach ((string key, int delta) in TextSizeKeys)
        {
            Resources[key] = (double)Application.Current.FindResource(key) - (step * delta);
        }
        MarkAllPagesLayoutDirty();
    }

    private void MarkAllPagesLayoutDirty()
    {
        _pageLayoutDirty[0] = true;
        _pageLayoutDirty[1] = true;
        _pageLayoutDirty[2] = true;
        if (FileFilterPanel is not null)
        {
            InvalidateVisualSubtree(FileFilterPanel);
        }
    }

    private static void InvalidateVisualSubtree(DependencyObject root)
    {
        if (root is UIElement element)
        {
            element.InvalidateMeasure();
        }
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            InvalidateVisualSubtree(VisualTreeHelper.GetChild(root, i));
        }
    }

    private void UpdateTextSizeButton()
    {
        bool ja = IsJapanese;
        TextSizeButton.Content = _state.TextSize switch
        {
            TextSize.Standard => ja ? "文字: 標準" : "Text: Standard",
            TextSize.Small => ja ? "文字: 小" : "Text: Small",
            _ => ja ? "文字: 最小" : "Text: Smallest"
        };
        string tip = ja ? "文字の大きさを切り替え（標準 / 小 / 最小）" : "Cycle text size (Standard / Small / Smallest)";
        TextSizeButton.ToolTip = tip;
        AutomationProperties.SetName(TextSizeButton, tip);
    }

    private void ApplyLanguage()
    {
        bool ja = IsJapanese;
        UpdateTextSizeButton();
        UpdateWindowControlAutomationNames();

        ReadOnlyBadgeText.Text = ja ? "読み取り専用" : "Read-only";
        LanguageButton.Content = ja ? "English" : "日本語";
        string langLabel = ja ? "表示言語を英語へ切り替え (Alt+L)" : "Switch language to Japanese (Alt+L)";
        LanguageButton.ToolTip = langLabel;
        AutomationProperties.SetName(LanguageButton, langLabel);

        OverviewNavLabel.Text = ja ? "概要" : "Overview";
        FilesNavLabel.Text = ja ? "ファイル" : "Files";
        ReportNavLabel.Text = ja ? "レポート" : "Report";
        AutomationProperties.SetName(OverviewNav, ja ? "概要 (Ctrl+1)" : "Overview (Ctrl+1)");
        AutomationProperties.SetName(FilesNav, ja ? "ファイル一覧 (Ctrl+2)" : "Files (Ctrl+2)");
        AutomationProperties.SetName(ReportNav, ja ? "レポート (Ctrl+3)" : "Report (Ctrl+3)");

        SelectFileButton.Content = ja ? "ファイル" : "File";
        SelectFolderButton.Content = ja ? "フォルダー" : "Folder";
        AutomationProperties.SetName(SelectFileButton, ja ? "調査するファイルを選択 (Ctrl+O)" : "Select a file to inspect (Ctrl+O)");
        AutomationProperties.SetName(SelectFolderButton, ja ? "調査するフォルダーを選択 (Ctrl+Shift+O)" : "Select a folder to inspect (Ctrl+Shift+O)");

        IdleSelectFileButton.Content = ja ? "ファイルを選ぶ" : "Select file";
        IdleSelectFolderButton.Content = ja ? "フォルダーを選ぶ" : "Select folder";
        IdleInspectButton.Content = ja ? "調査開始" : "Inspect";
        ScopeInspectTitleText.Text = ja ? "調査するもの" : "What is inspected";
        ScopeNeverTitleText.Text = ja ? "しないこと・防御境界" : "What is never done";
        PopulateIdleScopeCards();

        DropOverlayTitleText.Text = ja ? "離すと対象を切り替えます" : "Release to select target";
        DropOverlaySubText.Text = ja ? "対象ファイルは実行・変更・外部送信されません。" : "Targets are never executed, modified, or uploaded.";

        FindingsTitleText.Text = ja ? "主な所見" : "Key findings";
        FindingsHintText.Text = ja ? "項目を選んでファイル詳細へ" : "Select a finding to inspect file";
        TelemetryTitleText.Text = ja ? "調査の完全性（5 観点）" : "Inspection completeness (5 aspects)";
        SpotlightCopyHashButton.Content = ja ? "SHA-256 をコピー" : "Copy SHA-256";
        SpotlightCopyUrlButton.Content = ja ? "照会 URL をコピー" : "Copy lookup URL";
        SpotlightOpenFileButton.Content = ja ? "ファイル詳細へ" : "Inspect in Files";
        SpotlightLookupHintText.Text = ja
            ? "照会 URL を開くとハッシュが VirusTotal に渡ります（クリップボード履歴にも残り得ます）。"
            : "Opening the lookup URL discloses the hash to VirusTotal (and Windows clipboard history if enabled).";
        CompactCopyHashButton.Content = ja ? "SHA-256 をコピー" : "Copy SHA-256";
        CompactCopyUrlButton.Content = ja ? "照会 URL をコピー" : "Copy lookup URL";

        AllFilterLabel.Text = ja ? "すべて" : "All";
        HighFilterLabel.Text = ja ? "高" : "High";
        ReviewFilterLabel.Text = ja ? "確認" : "Review";
        LowFilterLabel.Text = ja ? "低" : "Low";
        ClearFilterLabel.Text = ja ? "所見なし" : "Clear";
        IncompleteFilterLabel.Text = ja ? "未完了" : "Incomplete";
        MarkAllPagesLayoutDirty();

        AutomationProperties.SetName(FileGrid, ja ? "調査ファイル一覧" : "Inspected files table");
        AutomationProperties.SetName(FilesSplitter, ja ? "ファイル一覧と詳細の境界を調整" : "Resize files list and inspector");
        AutomationProperties.SetName(InspectorFilePathBox, ja ? "選択ファイルの相対パス" : "Selected file relative path");
        AutomationProperties.SetName(InspectorSha256Box, ja ? "選択ファイルの SHA-256 ハッシュ" : "Selected file SHA-256 digest");
        AutomationProperties.SetName(SpotlightFilePathBox, ja ? "最優先確認ファイルの相対パス" : "Spotlight file relative path");
        AutomationProperties.SetName(SpotlightSha256Box, ja ? "最優先確認ファイルの SHA-256 ハッシュ" : "Spotlight file SHA-256 digest");
        AutomationProperties.SetName(CompactSingleFileSha256Box, ja ? "対象ファイルの SHA-256 ハッシュ" : "Target file SHA-256 digest");
        AutomationProperties.SetName(ReportPreviewText, ja ? "調査レポート本文" : "Inspection report preview");

        FileSearchHintText.Text = ja ? "ファイル名・種類・署名を検索" : "Search file, type, signature, or finding";
        string searchTip = ja ? "ファイル名、種類、署名、署名者、所見を検索" : "Search file name, type, signature, signer, or finding";
        FileSearchBox.ToolTip = searchTip;
        AutomationProperties.SetName(FileSearchBox, searchTip);

        string clearTip = ja ? "検索をクリア" : "Clear search";
        ClearSearchButton.ToolTip = clearTip;
        AutomationProperties.SetName(ClearSearchButton, clearTip);

        RiskColumn.Header = ja ? "リスク" : "Risk";
        FileColumn.Header = ja ? "ファイル" : "File";
        SizeColumn.Header = ja ? "サイズ" : "Size";
        TypeColumn.Header = ja ? "種類" : "Type";
        SignatureColumn.Header = ja ? "署名" : "Signature";
        Sha256Column.Header = "SHA-256";

        CopyHashButton.Content = ja ? "SHA-256 をコピー" : "Copy SHA-256";
        CopyLookupUrlButton.Content = ja ? "照会 URL をコピー" : "Copy lookup URL";
        string lookupTip = ja
            ? "開くとハッシュが VirusTotal に渡ります（クリップボード履歴にも残り得ます）"
            : "Opening the URL discloses the hash to VirusTotal (and Windows clipboard history if enabled)";
        CopyLookupUrlButton.ToolTip = lookupTip;
        SpotlightCopyUrlButton.ToolTip = lookupTip;
        CompactCopyUrlButton.ToolTip = lookupTip;

        ReportTitleText.Text = UiFormatters.ReportHeading(ja);
        ReportWrapToggle.Content = ja ? "折り返し" : "Wrap";
        ReportFindToggle.Content = ja ? "検索" : "Find";
        ReportSearchHintText.Text = ja ? "レポート内を検索 (Enter で次へ)" : "Find in report (Enter for next)";
        AutomationProperties.SetName(ReportSearchBox, ja ? "レポート内を検索" : "Find in report");
        AutomationProperties.SetName(ReportFindPrevButton, ja ? "前の一致へ" : "Previous match");
        AutomationProperties.SetName(ReportFindNextButton, ja ? "次の一致へ" : "Next match");
        AutomationProperties.SetName(ReportFindCloseButton, ja ? "検索バーを閉じる" : "Close search bar");
        CopyReportButton.Content = ja ? "コピー" : "Copy";
        SaveMarkdownButton.Content = ja ? "Markdown を保存" : "Save Markdown";
        SaveJsonButton.Content = ja ? "JSON を保存" : "Save JSON";

        AutomationProperties.SetName(DismissNoticeButton, ja ? "通知を閉じる" : "Dismiss notice");
        AutomationProperties.SetName(ClosePostureDrawerButton, ja ? "セキュリティ基準パネルを閉じる" : "Close security posture panel");

        UpdateBusyControls();
        UpdateTargetPresentation();
        UpdateSecurityPostureDisplays();
        UpdatePrimaryButtonHierarchy();

        if (_activeNoticeKind != NoticeKind.None)
        {
            ShowNotice(_activeNoticeKind);
        }

        if (_result is null)
        {
            ClearReportPreview();
            ClearInspector();
        }
    }

    private void RenderPhasePresentation()
    {
        bool ja = IsJapanese;
        bool targetPresent = UpdateTargetPresentation();

        switch (_state.Phase)
        {
            case UiPhase.Idle:
                IdleHeaderText.Foreground = GetBrush("TextBrush");
                IdleHeaderText.Text = ja ? "調査するファイルやフォルダーをここへドロップ" : "Drop a file or folder to inspect";
                IdleTargetLeafText.Visibility = Visibility.Collapsed;
                IdleSubText.Text = ja
                    ? "対象は実行・変更せず、完全オフラインで静的に解析します。"
                    : "Static offline inspection without executing or modifying the target.";
                SetStatusNotification(
                    ja ? "待機中 · Ctrl+O ファイル · Ctrl+Shift+O フォルダー · F5 調査"
                       : "Idle · Ctrl+O File · Ctrl+Shift+O Folder · F5 Inspect",
                    "MutedBrush");
                break;

            case UiPhase.Blocked:
                IdleHeaderText.Foreground = GetBrush("WarnBrush");
                IdleHeaderText.Text = ja ? "安全なローカル対象が必要です" : "A safe local target is required";
                IdleTargetLeafText.Visibility = Visibility.Collapsed;
                IdleSubText.Text = ja
                    ? "ネットワーク経路、リンク、代替データストリームは対象にできません。"
                    : "Network, link, and alternate-stream paths cannot be inspected.";
                SetStatusNotification(
                    ja ? "安全上の理由で、この場所は調査できません。" : "This location cannot be inspected safely.",
                    "WarnBrush");
                break;

            case UiPhase.Ready:
                if (!targetPresent)
                {
                    IdleHeaderText.Foreground = GetBrush("WarnBrush");
                    IdleInspectButton.IsEnabled = false;
                    InspectButton.IsEnabled = false;
                    SetStatusNotification(
                        ja ? "対象が見つかりません。選び直してください。" : "The target no longer exists. Select it again.",
                        "WarnBrush");
                }
                else
                {
                    IdleHeaderText.Foreground = GetBrush("TextBrush");
                    SetStatusNotification(
                        ja ? "準備完了 — 対象は実行しません（F5 で調査開始）" : "Ready — target will not be executed (F5 to inspect)",
                        "MutedBrush");
                }
                break;

            case UiPhase.Scanning:
                IdleHeaderText.Foreground = GetBrush("TextBrush");
                IdleHeaderText.Text = ja ? "調査を実行しています…" : "Inspecting target…";
                IdleSubText.Text = ja
                    ? "実行せずに読み取り調査中です。Esc または停止ボタンでいつでも中止できます。"
                    : "Reading without executing. Press Esc or Cancel at any time.";
                SetStatusNotification(
                    ja ? "実行せずに読み取り調査中です…" : "Reading the target without executing it…",
                    "TextBrush");
                break;

            case UiPhase.Cancelling:
                IdleHeaderText.Foreground = GetBrush("WarnBrush");
                IdleHeaderText.Text = ja ? "調査を停止しています…" : "Cancelling inspection…";
                IdleSubText.Text = ja
                    ? "実行中の読み取りが完了し次第、対象を変更せず安全に停止します。"
                    : "Stopping safely without modifying the target as soon as the current read finishes.";
                SetStatusNotification(
                    ja ? "調査を停止しています…" : "Cancelling inspection…",
                    "WarnBrush");
                break;

            case UiPhase.Cancelled:
                IdleHeaderText.Foreground = GetBrush("WarnBrush");
                IdleHeaderText.Text = ja ? "調査を停止しました" : "Inspection cancelled";
                IdleSubText.Text = ja
                    ? "対象に変更は加えていません。途中結果は保持していません。"
                    : "No changes were made to the target. Partial results were discarded.";
                SetStatusNotification(
                    ja ? "調査を停止しました。変更は行っていません。" : "Inspection cancelled. No changes were made.",
                    "WarnBrush");
                break;

            case UiPhase.Error:
                IdleHeaderText.Foreground = GetBrush("DangerBrush");
                IdleHeaderText.Text = ja ? "調査を完了できませんでした" : "Inspection could not be completed";
                IdleSubText.Text = ja
                    ? "入力を変更せず停止しました。対象の状態を確認して選び直してください。"
                    : "Stopped without modifying the target. Check the target and select it again.";
                SetStatusNotification(
                    ja ? "調査を完了できませんでした。入力を変更せず停止しました。" : "Inspection stopped without modifying the target.",
                    "DangerBrush");
                break;
        }
    }

    private void UpdateWindowControlAutomationNames()
    {
        bool ja = IsJapanese;
        bool maximized = WindowState == WindowState.Maximized;
        AutomationProperties.SetName(MinimizeButton, ja ? "最小化" : "Minimize");
        MinimizeButton.ToolTip = ja ? "最小化" : "Minimize";
        string maxLabel = maximized
            ? (ja ? "元のサイズに戻す" : "Restore")
            : (ja ? "最大化" : "Maximize");
        AutomationProperties.SetName(MaximizeButton, maxLabel);
        MaximizeButton.ToolTip = maxLabel;
        AutomationProperties.SetName(CloseButton, ja ? "閉じる" : "Close");
        CloseButton.ToolTip = ja ? "閉じる" : "Close";
    }

    private bool UpdateTargetPresentation()
    {
        bool ja = IsJapanese;
        if (_result is not null)
        {
            string displayName = String.IsNullOrWhiteSpace(_result.TargetName) ? "target" : _result.TargetName;
            TargetPillIcon.Data = _result.TargetWasDirectory ? FolderIconGeometry : FileIconGeometry;
            TargetPillText.Text = SecurityPolicy.SanitizeText(displayName, 256);
            TargetPillText.Foreground = GetBrush("TextBrush");
            TargetPillText.ToolTip = null;
            return true;
        }

        string? selected = _state.SelectedTargetPath;
        if (selected is null)
        {
            TargetPillIcon.Data = FolderIconGeometry;
            TargetPillText.Text = _state.Phase == UiPhase.Blocked
                ? (ja ? "対象ブロック" : "Target blocked")
                : (ja ? "対象未選択" : "No target");
            TargetPillText.Foreground = GetBrush(_state.Phase == UiPhase.Blocked ? "WarnBrush" : "MutedBrush");
            TargetPillText.ToolTip = null;
            return false;
        }

        bool isFile = File.Exists(selected);
        bool isDirectory = Directory.Exists(selected);
        if (!isFile && !isDirectory)
        {
            TargetPillText.Text = ja ? "対象なし" : "Missing target";
            TargetPillText.Foreground = GetBrush("WarnBrush");
            TargetPillText.ToolTip = null;
            IdleHeaderText.Text = ja ? "対象が見つかりません" : "Target not found";
            IdleTargetLeafText.Visibility = Visibility.Collapsed;
            IdleSubText.Text = ja ? "ファイルまたはフォルダーを選び直してください。" : "Select the file or folder again.";
            return false;
        }

        string trimmed = Path.TrimEndingDirectorySeparator(selected);
        string rawLeaf = Path.GetFileName(trimmed);
        if (String.IsNullOrWhiteSpace(rawLeaf)) rawLeaf = "target";
        string leaf = SecurityPolicy.SanitizeText(rawLeaf, 256);

        TargetPillIcon.Data = isFile ? FileIconGeometry : FolderIconGeometry;
        TargetPillText.Text = leaf;
        TargetPillText.Foreground = GetBrush("TextBrush");
        TargetPillText.ToolTip = null;

        if (_state.Phase == UiPhase.Ready)
        {
            IdleHeaderText.Text = isFile
                ? (ja ? "ファイルの調査準備ができました" : "File ready for inspection")
                : (ja ? "フォルダーの調査準備ができました" : "Folder ready for inspection");
            IdleTargetLeafText.Text = leaf;
            IdleTargetLeafText.ToolTip = null;
            IdleTargetLeafText.Visibility = Visibility.Visible;
            IdleSubText.Text = ja
                ? "「調査開始」または F5 で静的調査を始めます。結果は安全保証ではなく確認優先度を示します。"
                : "Choose Inspect or press F5 to run static inspection. Results prioritize review rather than guaranteeing safety.";
        }
        return true;
    }

    private void PopulateIdleScopeCards()
    {
        bool ja = IsJapanese;
        (int enforced, int required, int reinfEnforced, int reinfTotal) = GetPostureCounts();

        IdleInspectScopeList.ItemsSource = new ScopeRowItem[]
        {
            new(
                ja ? "ハッシュ・形式・エントロピー" : "Digest, true format, and entropy",
                ja ? "ファイル全体の SHA-256、実ファイル形式、拡張子偽装、先頭 8 MiB のエントロピーを計測します。"
                   : "Whole-file SHA-256, true format detection, extension mismatch, and first-8-MiB entropy."),
            new(
                ja ? "上限付きの能力語走査" : "Bounded capability scanning",
                ja ? "スクリプト・Windows PE・PDF 内の外部取得やプロセス操作などの能力語を上限内で抽出します。"
                   : "Extracts script, Windows PE, and PDF capability patterns within strict byte budgets."),
            new(
                ja ? "オフライン署名と入手元" : "Offline signature and origin",
                ja ? "Authenticode 署名のローカル検証、Zone.Identifier、入手元ホストを記録します。"
                   : "Verifies Authenticode signatures offline and reads Zone.Identifier and source host metadata."),
            new(
                ja ? "書庫・OLE・ショートカット構造" : "Archive, OLE, and shortcut structure",
                ja ? "ZIP 内部・入れ子書庫・OLE 複合ファイル（MSI / 旧 Office）・LNK の起動先と引数を解析します。"
                   : "Inspects ZIP/nested archives, OLE compound files (MSI/legacy Office), and LNK targets/arguments.")
        };

        string baselineText = ja
            ? $"必須防御 {enforced.ToString(CultureInfo.InvariantCulture)}/{required.ToString(CultureInfo.InvariantCulture)}、追加防御 {reinfEnforced.ToString(CultureInfo.InvariantCulture)}/{reinfTotal.ToString(CultureInfo.InvariantCulture)} を OS とランタイムから検証済みです。"
            : $"{enforced.ToString(CultureInfo.InvariantCulture)}/{required.ToString(CultureInfo.InvariantCulture)} required controls and {reinfEnforced.ToString(CultureInfo.InvariantCulture)}/{reinfTotal.ToString(CultureInfo.InvariantCulture)} platform reinforcements verified at launch.";

        IdleBoundaryList.ItemsSource = new ScopeRowItem[]
        {
            new(
                ja ? "対象の実行・変更は一切なし" : "Never executes or modifies targets",
                ja ? "読み取り専用ハンドルで開くだけで、実行・展開・隔離・自動削除を行いません。"
                   : "Opens targets read-only without executing, extracting, quarantining, or deleting files."),
            new(
                ja ? "完全オフライン・送信なし" : "Fully offline with zero upload",
                ja ? "マネージド通信層を持たず、ファイルやハッシュの外部送信・自動照会を行いません。"
                   : "Managed network transport is absent; no file or hash is ever uploaded or queried automatically."),
            new(
                ja ? "パケット取得・メモリ読取なし" : "No packet capture or memory reads",
                ja ? "通信監視や他プロセスへのアクセスは行わず、選択した静的ファイルのみを扱います。"
                   : "Does not inspect network traffic or other processes; scope is limited to selected files."),
            new(
                ja ? "プロセス防御境界" : "Verified process hardening",
                baselineText)
        };
    }

    private void UpdateSecurityPostureDisplays()
    {
        bool ja = IsJapanese;
        (int enforced, int required, int reinfEnforced, int reinfTotal) = GetPostureCounts();
        string shortCount = $"{enforced.ToString(CultureInfo.InvariantCulture)}/{required.ToString(CultureInfo.InvariantCulture)} +{reinfEnforced.ToString(CultureInfo.InvariantCulture)}";

        string profile = _result is not null && !String.IsNullOrWhiteSpace(_result.SecurityProfile)
            ? _result.SecurityProfile
            : SecurityPosture.ProfileId;
        string postureDetail = ja
            ? $"必須防御 {enforced.ToString(CultureInfo.InvariantCulture)}/{required.ToString(CultureInfo.InvariantCulture)} · OS 追加防御 {reinfEnforced.ToString(CultureInfo.InvariantCulture)}/{reinfTotal.ToString(CultureInfo.InvariantCulture)}（{profile}）\n非実行・完全オフライン・外部通信なしで動作しています。"
            : $"Required controls {enforced.ToString(CultureInfo.InvariantCulture)}/{required.ToString(CultureInfo.InvariantCulture)} · OS reinforcements {reinfEnforced.ToString(CultureInfo.InvariantCulture)}/{reinfTotal.ToString(CultureInfo.InvariantCulture)} ({profile})\nOperating read-only and fully offline without network transport.";

        DrawerPostureTitleText.Text = ja ? $"セキュリティ基準（{profile}）" : $"Security baseline ({profile})";
        DrawerPostureBodyText.Text = postureDetail;
        DrawerScopeTitleText.Text = ja ? "調査するもの・しないこと" : "Scope and boundaries";
        DrawerScopeBodyText.Text = ja
            ? "調査: SHA-256 / オフライン署名 / Zone・入手元 / 実形式・拡張子偽装 / 先頭 8 MiB エントロピー / 上限付き能力語 / ZIP・OLE 複合ファイル・LNK 構造。\nしないこと: 対象実行・変更・隔離・アップロード・パケット取得・他プロセスメモリ読取。"
            : "Inspects: SHA-256, offline signature, Zone/origin, true format & extension mismatch, first-8-MiB entropy, bounded capabilities, ZIP/OLE/LNK layout.\nNever: execute, modify, quarantine, upload, capture packets, or read other processes.";

        Version version = typeof(MainWindow).Assembly.GetName().Version ?? new Version(0, 15, 0);
        string productVersion = $"{version.Major.ToString(CultureInfo.InvariantCulture)}.{version.Minor.ToString(CultureInfo.InvariantCulture)}.{Math.Max(0, version.Build).ToString(CultureInfo.InvariantCulture)}";
        string chevron = PostureDrawer.Visibility == Visibility.Visible ? "▾" : "▴";
        PostureToggleButton.Content = ja
            ? $"完全オフライン · 防御 {shortCount} · v{productVersion} {chevron}"
            : $"Fully offline · Baseline {shortCount} · v{productVersion} {chevron}";
        string postureTip = ja ? "セキュリティ基準と調査範囲を表示／閉じる" : "Show or hide security baseline and inspection scope";
        PostureToggleButton.ToolTip = postureTip;
        AutomationProperties.SetName(PostureToggleButton, postureTip);
    }

    private (int Enforced, int Required, int ReinforcementsEnforced, int ReinforcementsTotal) GetPostureCounts()
    {
        if (_result is not null && _result.SecurityControlsRequired > 0)
        {
            return (
                _result.SecurityControlsEnforced,
                _result.SecurityControlsRequired,
                _result.SecurityReinforcementsEnforced,
                _result.SecurityReinforcementsAvailable);
        }

        SecurityPosture posture = WindowsProcessHardening.Current;
        if (posture.RequiredCount > 0)
        {
            return (
                posture.EnforcedCount,
                posture.RequiredCount,
                posture.ReinforcementEnforcedCount,
                posture.ReinforcementCount);
        }

        return (0, 0, 0, 0);
    }

    private void PostureToggle_Click(object sender, RoutedEventArgs e)
    {
        if (PostureDrawer.Visibility == Visibility.Visible)
        {
            ClosePostureDrawer();
        }
        else
        {
            PostureDrawer.Visibility = Visibility.Visible;
            UpdateSecurityPostureDisplays();
        }
    }

    private void ClosePostureDrawer_Click(object sender, RoutedEventArgs e) => ClosePostureDrawer();

    private void ClosePostureDrawer()
    {
        PostureDrawer.Visibility = Visibility.Collapsed;
        UpdateSecurityPostureDisplays();
        PostureToggleButton.Focus();
    }

    private void ShowNotice(NoticeKind kind)
    {
        _activeNoticeKind = kind;
        bool ja = IsJapanese;
        (string message, string bgKey, string fgKey) = kind switch
        {
            NoticeKind.LookupDisclosure => (UiFormatters.LookupUrlCopiedDisclosure(ja), "WarnTintBrush", "WarnBrush"),
            NoticeKind.BlockedTarget => (
                ja ? "安全上の理由で、ネットワーク経路・リンク・代替データストリームは対象にできません。"
                   : "For safety, network paths, links, and alternate data streams cannot be inspected.",
                "WarnTintBrush", "WarnBrush"),
            NoticeKind.SaveFailed => (
                ja ? "安全上の理由で保存できませんでした" : "The report could not be saved safely",
                "DangerTintBrush", "DangerBrush"),
            NoticeKind.ClipboardUnavailable => (
                ja ? "クリップボードを使用できませんでした" : "The clipboard is currently unavailable",
                "WarnTintBrush", "WarnBrush"),
            NoticeKind.MultipleDrop => (
                ja ? "一度に選べる対象は 1 つだけです。" : "Select exactly one target at a time.",
                "WarnTintBrush", "WarnBrush"),
            NoticeKind.ScanError => (
                ja ? "調査を完了できませんでした。対象は変更せず停止しました。対象の状態を確認してやり直してください。"
                   : "Inspection could not be completed. Stopped without modifying the target; verify the target and try again.",
                "DangerTintBrush", "DangerBrush"),
            _ => (String.Empty, "WarnTintBrush", "WarnBrush")
        };

        if (String.IsNullOrEmpty(message))
        {
            DismissImportantNotice();
            return;
        }

        ImportantNoticeBanner.Background = GetBrush(bgKey);
        ImportantNoticeText.Foreground = GetBrush(fgKey);
        ImportantNoticeText.Text = message;
        ImportantNoticeBanner.Visibility = Visibility.Visible;
        RaiseLiveRegionChanged(ImportantNoticeText);
    }

    private void DismissImportantNotice()
    {
        _activeNoticeKind = NoticeKind.None;
        ImportantNoticeBanner.Visibility = Visibility.Collapsed;
    }

    private void DismissNotice_Click(object sender, RoutedEventArgs e) => DismissImportantNotice();

    private void SetStatusNotification(string message, string brushKey)
    {
        StatusNotificationText.Text = message;
        StatusNotificationText.Foreground = GetBrush(brushKey);
        RaiseLiveRegionChanged(StatusNotificationText);
    }

    private static void RaiseLiveRegionChanged(UIElement element)
    {
        if (AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged))
        {
            UIElementAutomationPeer.FromElement(element)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        }
    }

    private string DescribeScope(ScanResult result)
    {
        string aspects = DescribeLimits(result.Limits);
        if (result.TraversalComplete)
        {
            if (result.Limits == InspectionLimit.None)
            {
                return IsJapanese ? "未確認の範囲があります" : "Some scope remains unexamined";
            }
            return IsJapanese ? $"{aspects}が未確認です" : $"{aspects} not fully examined";
        }

        string traversal = IsJapanese ? "探索が未完了です" : "Directory walk did not reach every file";
        if (result.Limits == InspectionLimit.None) return traversal;
        return IsJapanese ? $"{traversal}。{aspects}も未確認です" : $"{traversal}; {aspects} not fully examined";
    }

    private string DescribeLimits(InspectionLimit limits) => String.Join(
        IsJapanese ? "・" : ", ",
        InspectionAspects.All
            .Where(aspect => (limits & aspect) != 0)
            .Select(aspect => InspectionAspects.Describe(aspect, IsJapanese)));

    private string BuildVerdict(ScanResult result)
    {
        if (result.IsPartial)
        {
            if (result.RiskScore >= RiskBands.High)
            {
                return IsJapanese
                    ? "強い危険指標があり、さらに未確認の範囲も残っています。対象を実行せず、既知の所見と未確認範囲の両方を確認してください。"
                    : "Strong risk indicators were found, and some content remains unchecked. Do not run the target; review both known findings and unchecked scope.";
            }
            if (result.RiskScore >= RiskBands.Review)
            {
                return IsJapanese
                    ? "追加確認が必要な指標があり、さらに未確認の範囲も残っています。安全とは判断できません。"
                    : "Review-level indicators were found, and some content remains unchecked. Safety cannot be assessed.";
            }
            return IsJapanese
                ? "調査範囲が不完全なため、安全性を評価できません。未確認の範囲を残したまま実行しないでください。"
                : "The inspection is incomplete, so safety cannot be assessed. Do not run the target while content remains unchecked.";
        }
        if (result.RiskScore >= RiskBands.High)
        {
            return IsJapanese
                ? "優先して確認すべき強い指標があります。隔離・削除は自動では行っていません。実行せず、所見を確認してください。"
                : "Strong indicators require priority review. Nothing was quarantined or deleted; keep the target closed and review the evidence.";
        }
        if (result.RiskScore >= RiskBands.Review)
        {
            return IsJapanese
                ? "追加確認が必要な指標があります。署名、入手元、処理能力を確認してから実行を判断してください。"
                : "Some indicators need additional review. Check the signature, source, and capabilities before deciding whether to run it.";
        }
        return IsJapanese
            ? "明白な強い指標は見つかりませんでした。ただし、静的調査だけで安全を保証することはできません。"
            : "No obvious strong indicator was found. Static inspection alone cannot guarantee safety.";
    }

    private static (string Glyph, string FgKey, string BgKey) ClassifyAssessment(ScanResult result)
    {
        if (result.RiskScore >= RiskBands.High) return ("▲", "DangerBrush", "DangerTintBrush");
        if (result.RiskScore >= RiskBands.Review || result.IsPartial) return ("◆", "WarnBrush", "WarnTintBrush");
        if (result.Files.Any(f => f.Indicators.Count > 0)) return ("●", "InfoBrush", "InfoTintBrush");
        return ("✓", "GoodBrush", "GoodTintBrush");
    }

    private static (string Glyph, string FgKey, string BgKey) ClassifyFileRisk(FileAnalysis file)
    {
        if (file.RiskScore >= RiskBands.High) return ("▲", "DangerBrush", "DangerTintBrush");
        if (file.RiskScore >= RiskBands.Review) return ("◆", "WarnBrush", "WarnTintBrush");
        if (file.Indicators.Count > 0) return ("●", "InfoBrush", "InfoTintBrush");
        return ("✓", "GoodBrush", "GoodTintBrush");
    }

    private Brush GetBrush(string key) => (Brush)FindResource(key);

    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void Maximize_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
