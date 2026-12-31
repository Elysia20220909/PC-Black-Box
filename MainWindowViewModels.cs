using System.Windows;
using System.Windows.Media;

namespace DestinyBlackBox;

internal sealed record ScopeRowItem(string Heading, string Detail);

internal sealed record AspectTelemetryItem(
    string Glyph,
    string ShortLabel,
    string FullLabel,
    string ShortCount,
    string DetailStatus,
    Brush StatusBrush,
    Brush SlotBackground);

internal sealed record FindingRowItem(
    string ChipText,
    string Message,
    string FilePath,
    Brush ChipBackground,
    Brush ChipBorder,
    Brush ChipForeground,
    FileAnalysis? File,
    string AutomationLabel)
{
    public bool IsClickable => File is not null;
    public Visibility FileMetaVisibility => String.IsNullOrEmpty(FilePath) ? Visibility.Collapsed : Visibility.Visible;
    public Visibility ChevronVisibility => File is not null ? Visibility.Visible : Visibility.Collapsed;
}

internal sealed record EvidenceChipItem(
    string ChipText,
    string Message,
    Brush ChipBackground,
    Brush ChipBorder,
    Brush ChipForeground);

internal sealed record InspectorFieldItem(
    string Label,
    string Value,
    FontFamily ValueFont,
    Brush ValueBrush);

internal sealed class FileRowItem(
    FileAnalysis file,
    string riskDisplay,
    Brush riskBrush,
    string localizedSignature,
    Brush signatureBrush,
    string incompleteTooltip)
{
    public FileAnalysis File { get; } = file;
    public int RiskScore => File.RiskScore;
    public long Size => File.Size;
    public string RelativePath => File.RelativePath;
    public string SizeText => File.SizeText;
    public string FileType => File.FileType;
    public string SignatureStatus => File.SignatureStatus;
    public string LocalizedSignature { get; } = localizedSignature;
    public Brush SignatureBrush { get; } = signatureBrush;
    public string Sha256 => File.Sha256;
    public string Sha256Short => File.Sha256Short;
    public string RiskDisplay { get; } = riskDisplay;
    public Brush RiskBrush { get; } = riskBrush;
    public Visibility IncompleteVisibility => File.InspectionLimited ? Visibility.Visible : Visibility.Collapsed;
    public string IncompleteTooltip { get; } = incompleteTooltip;
}
