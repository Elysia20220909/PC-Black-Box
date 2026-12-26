using System.Buffers;
using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using Microsoft.Win32.SafeHandles;
using System.Reflection.PortableExecutable;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using OpenMcdf;

namespace DestinyBlackBox;

public sealed class FileInspector
{
    private const int MaxFiles = 2500;
    private const int MaxDirectories = 10000;
    private const int MaxDirectoryDepth = 128;
    private const int MaxEnumeratedEntries = 20000;
    private const long MaxRetainedPathCharacters = 8L * 1024 * 1024;
    private const long MaxTotalBytes = SecurityPolicy.MaxTargetBytes;
    private const int MaxArchiveEntries = 10000;
    private const int MaxArchiveEntryNameChars = 2048;
    private const int MaxArchiveEntryNameBytes = 4096;
    private const long MaxArchiveCentralDirectoryBytes = 64L * 1024 * 1024;
    private const int EndOfCentralDirectoryLength = 22;
    private const uint CentralDirectoryHeaderSignature = 0x02014B50;
    private const uint CentralDirectoryDigitalSignature = 0x05054B50;
    private const uint Zip64EndOfCentralDirectorySignature = 0x06064B50;
    private const uint Zip64EndOfCentralDirectoryLocatorSignature = 0x07064B50;
    private const uint EndOfCentralDirectorySignature = 0x06054B50;
    private const int MaxSignatureChecks = 300;
    private const int ShowMinimizedNoActivate = 7;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;
    private const int ErrorInvalidName = 123;
    private const int MaxOrdinaryShortcutArguments = 260;
    private const int SampleBytes = 8 * 1024 * 1024;
    private const int CapabilityChunkBytes = 1024 * 1024;
    private const int CapabilityOverlapBytes = 4096;
    private const int ArchiveContentChunkBytes = 256 * 1024;
    private const int ArchiveContentOverlapBytes = 4096;
    private const int ArchiveCompressedReadChunkBytes = 64 * 1024;
    // The byte budgets decide how much is actually inspected. Time budgets are cooperative;
    // archive source reads are kept small and checked before and after, but a synchronous local
    // OS read or one inflater step already in progress cannot be preempted from managed code.
    // Measured throughput on this class of machine is roughly 50 MiB/s, so the per-inspection
    // byte budget is reached in about 75 seconds — well inside its time budget. Sizing them the
    // other way round would let an ordinary folder of installers exhaust the budget and report
    // INCOMPLETE for content that was never the reason for the limit.
    internal const long MaxCapabilityBytesPerFile = 1024L * 1024 * 1024;
    internal const long MaxCapabilityBytesPerScan = 4096L * 1024 * 1024;
    internal static readonly TimeSpan MaxCapabilityTimePerFile = TimeSpan.FromSeconds(60);
    internal static readonly TimeSpan MaxCapabilityTimePerScan = TimeSpan.FromSeconds(180);
    internal const long MaxArchiveContentBytesPerEntry = 64L * 1024 * 1024;
    internal const long MaxArchiveContentBytesPerFile = 256L * 1024 * 1024;
    internal const long MaxArchiveContentBytesPerScan = 1024L * 1024 * 1024;
    internal const int MaxNestedArchiveDepth = 3;
    internal const int MaxNestedArchivesPerFile = 32;
    internal const int MaxOleStorageDepth = 32;
    internal const int MaxRecursiveArchiveEntriesPerFile = 20000;
    internal const long MaxNestedArchiveBytes = 32L * 1024 * 1024;
    internal const long MaxNestedArchiveBytesPerFile = 128L * 1024 * 1024;
    internal static readonly TimeSpan MaxArchiveContentTimePerFile = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan MaxArchiveContentTimePerScan = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan RegexMatchTimeout = TimeSpan.FromSeconds(1);
    private static readonly Regex ZoneIdPattern = CreatePattern(@"^ZoneId=(?<value>\d+)", RegexOptions.IgnoreCase | RegexOptions.Multiline);
    private static readonly Regex HostUrlPattern = CreatePattern(@"^HostUrl=(?<value>.+)$", RegexOptions.IgnoreCase | RegexOptions.Multiline);
    private static readonly Regex DoubleExtensionPattern = CreatePattern(@"\.(pdf|png|jpe?g|gif|docx?|xlsx?|pptx?|txt)\.(exe|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|url|msi|iso|img|pif|cpl|reg)$", RegexOptions.IgnoreCase);
    private static readonly Regex PdfActivePattern = CreatePattern(@"/(JavaScript|JS|OpenAction|Launch)\b", RegexOptions.IgnoreCase);
    private static readonly Regex ShortcutInterpreterPattern = CreateCapabilityPattern(
        @"(powershell(?:\.exe)?|pwsh(?:\.exe)?|\bcmd\.exe|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|msiexec(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|forfiles(?:\.exe)?|installutil(?:\.exe)?|msbuild(?:\.exe)?|curl\.exe|wget\.exe)");
    private static readonly Regex ArchiveDrivePathPattern = CreatePattern(@"^[A-Za-z]:/", RegexOptions.None);

    private static readonly HashSet<string> ActiveExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".msp", ".ps1", ".psm1", ".psd1",
        ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".reg"
    };

    private static readonly HashSet<string> SignatureExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".msp", ".ps1", ".psm1", ".psd1", ".cat", ".cab"
    };

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".reg"
    };

    private static readonly HashSet<string> ZipPackageExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".zip", ".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlam",
        ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".sldx", ".sldm", ".jar", ".apk",
        ".nupkg", ".vsix", ".odt", ".ods", ".odp", ".epub", ".xpi"
    };

    private static readonly HashSet<string> PeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx"
    };

    private static readonly HashSet<string> TextPriorityExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".xml", ".json", ".config", ".ini", ".yml", ".yaml"
    };

    private static readonly HashSet<string> UnsupportedNestedContainerExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".rar", ".7z", ".gz", ".iso", ".img", ".cab"
    };

    private static readonly SearchValues<string> PdfActiveAnchors = SearchValues.Create(
        ["/JavaScript", "/JS", "/OpenAction", "/Launch"],
        StringComparison.OrdinalIgnoreCase);

    // CultureInvariant case-folding maps U+017F (long s) to 's' and U+212A (Kelvin sign) to 'k'.
    // Checking for either char keeps the ASCII SearchValues prefilter mathematically equivalent to Regex.
    private static readonly SearchValues<char> ExoticCaseFoldChars = SearchValues.Create(['\u017F', '\u212A']);

    private sealed record CapabilityRule(
        string Code,
        Regex Pattern,
        string[] AnchorTexts,
        SearchValues<string> Anchors,
        int Score,
        string Ja,
        string En);

    private static CapabilityRule CreateCapabilityRule(string code, string pattern, string[] anchors, int score, string ja, string en) =>
        new(code, CreateCapabilityPattern(pattern), anchors, SearchValues.Create(anchors, StringComparison.OrdinalIgnoreCase), score, ja, en);

    private static readonly CapabilityRule[] CapabilityPatterns =
    [
        CreateCapabilityRule("defender-change", @"(Add-MpPreference|Set-MpPreference|DisableRealtimeMonitoring|DisableBehaviorMonitoring|ExclusionPath|ExclusionProcess)",
            ["Add-MpPreference", "Set-MpPreference", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "ExclusionPath", "ExclusionProcess"],
            40, "Microsoft Defenderの設定変更能力", "Microsoft Defender configuration capability"),
        CreateCapabilityRule("process-injection", @"(WriteProcessMemory|CreateRemoteThread|VirtualAllocEx|QueueUserAPC|NtCreateThreadEx)",
            ["WriteProcessMemory", "CreateRemoteThread", "VirtualAllocEx", "QueueUserAPC", "NtCreateThreadEx"],
            35, "他プロセスへの注入に関連するAPI", "APIs associated with process injection"),
        CreateCapabilityRule("credential-access", @"(Get-Credential|ConvertTo-SecureString|CredentialManager|mimikatz|lsass|Login Data|Cookies\\b)",
            ["Get-Credential", "ConvertTo-SecureString", "CredentialManager", "mimikatz", "lsass", "Login Data", "Cookies"],
            25, "資格情報アクセスに関連する語句", "Terms associated with credential access"),
        CreateCapabilityRule("persistence", @"(Register-ScheduledTask|New-ScheduledTask|schtasks(?:\.exe)?|New-Service|sc(?:\.exe)?\s{1,256}create|CurrentVersion\\Run|Startup\\)",
            ["Register-ScheduledTask", "New-ScheduledTask", "schtasks", "New-Service", "create", @"CurrentVersion\Run", @"Startup\"],
            22, "永続化に利用できる処理", "Capability that can establish persistence"),
        CreateCapabilityRule("remote-download", @"(Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|Start-BitsTransfer|System\.Net\.WebClient|curl(?:\.exe)?\s{1,256}https?://|wget\s{1,256}https?://)",
            ["Invoke-WebRequest", "Invoke-RestMethod", "DownloadString", "DownloadFile", "Start-BitsTransfer", "System.Net.WebClient", "http://", "https://"],
            18, "外部からファイルやデータを取得する処理", "Capability to download files or data"),
        CreateCapabilityRule("encoded-command", @"[\s""'](?:-|/)e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?\s{1,8}[A-Za-z0-9+/=]{16,}",
            ["-e", "/e"],
            40, "Base64で符号化されたコマンドを実行する指定です", "A switch that runs a Base64-encoded command"),
        CreateCapabilityRule("hidden-window", @"((?:-|/)w(?:indowstyle)?\s{1,8}hidden|CreateNoWindow\s{0,8}=\s{0,8}true|WindowStyle\s{0,8}=\s{0,8}Hidden)",
            ["hidden", "CreateNoWindow"],
            15, "実行中の画面を隠す指定です", "A switch that hides the window while it runs"),
        CreateCapabilityRule("obfuscation", @"(FromBase64String|-EncodedCommand|\bIEX\b|Invoke-Expression|GZipStream|DeflateStream)",
            ["FromBase64String", "-EncodedCommand", "IEX", "Invoke-Expression", "GZipStream", "DeflateStream"],
            17, "難読化または動的実行に使われる処理", "Capability associated with obfuscation or dynamic execution"),
        CreateCapabilityRule("shell-launch", @"(Start-Process|ProcessStartInfo|cmd(?:\.exe)?\s{1,256}/c|powershell(?:\.exe)?\s{1,256}-)",
            ["Start-Process", "ProcessStartInfo", "cmd", "powershell"],
            10, "別プロセスやシェルを起動する処理", "Capability to launch another process or shell"),
        CreateCapabilityRule("destructive-file", @"(Remove-Item|DeleteFile|rmdir\s{1,256}/s|del\s{1,256}/[fq])",
            ["Remove-Item", "DeleteFile", "rmdir", "/f", "/q"],
            9, "ファイル削除能力", "File-deletion capability"),
        CreateCapabilityRule("force-stop", @"(Stop-Process|TerminateProcess|taskkill(?:\.exe)?)",
            ["Stop-Process", "TerminateProcess", "taskkill"],
            6, "プロセスを強制停止する能力", "Capability to terminate processes")
    ];

    // Partition anchors into <=8-needle groups (sorted longest-first so 2-char needles do not
    // degrade longer groups) to stay on .NET's SIMD Teddy SearchValues fast path (>1 GiB/s).
    private static readonly SearchValues<string>[] CapabilityAnchorGroups = CapabilityPatterns
        .SelectMany(rule => rule.AnchorTexts)
        .OrderByDescending(anchor => anchor.Length)
        .Chunk(8)
        .Select(group => SearchValues.Create(group, StringComparison.OrdinalIgnoreCase))
        .ToArray();

    private static bool ContainsAnyCapabilityAnchor(ReadOnlySpan<char> span)
    {
        foreach (SearchValues<string> group in CapabilityAnchorGroups)
        {
            if (span.ContainsAny(group)) return true;
        }
        return false;
    }

    private static Regex CreateCapabilityPattern(string pattern) => new(
        pattern,
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        RegexMatchTimeout);

    private static Regex CreatePattern(string pattern, RegexOptions options) => new(
        pattern,
        options | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        RegexMatchTimeout);

    public static bool IsActiveContentExtension(string? extension) => extension is not null && ActiveExtensions.Contains(extension);

    private readonly TimeProvider _clock;
    private readonly Func<Regex, string, bool>? _customOleCapabilityMatcher;

    public FileInspector() : this(TimeProvider.System, null) { }

    // Instance-scoped seams let self-tests exercise timeouts without weakening production limits
    // or changing global regex state while another inspection is running.
    internal FileInspector(TimeProvider clock, Func<Regex, string, bool>? matchOleCapability)
    {
        _clock = clock;
        _customOleCapabilityMatcher = matchOleCapability;
    }

    public Task<ScanResult> ScanAsync(string targetPath, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        return Task.Run(() => ScanCore(targetPath, progress, cancellationToken), cancellationToken);
    }

    private ScanResult ScanCore(string targetPath, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ProcessObjectLockdown.LockProcessThreads();

        if (ProcessElevation.IsElevated)
        {
            throw new SecurityException("PC Black Box does not inspect files with administrator rights.");
        }

        SecurityPosture posture = WindowsProcessHardening.Current;
        if (!posture.IsEnforced)
        {
            throw new SecurityException("The required process security baseline is not enforced.");
        }

        string fullTarget = SecurityPolicy.ValidateTargetPath(targetPath);
        bool targetIsFile = File.Exists(fullTarget);

        var result = new ScanResult
        {
            TargetPath = fullTarget,
            TargetName = SecurityPolicy.SanitizeText(targetIsFile ? Path.GetFileName(fullTarget) : new DirectoryInfo(fullTarget).Name, 512),
            SecurityProfile = SecurityPosture.ProfileId,
            SecurityControlsEnforced = posture.EnforcedCount,
            SecurityControlsRequired = posture.RequiredCount,
            SecurityReinforcementsEnforced = posture.ReinforcementEnforcedCount,
            SecurityReinforcementsAvailable = posture.ReinforcementCount,
            TargetWasDirectory = !targetIsFile,
            StartedAt = DateTime.Now
        };

        Stopwatch stopwatch = Stopwatch.StartNew();
        CollectedTargets collected = CollectFiles(fullTarget, result, cancellationToken);
        List<string> files = collected.Files;
        string root = targetIsFile ? Path.GetDirectoryName(fullTarget) ?? fullTarget : fullTarget;
        int signatureChecks = 0;
        long inspectedBytes = 0;
        var capabilityBudget = new CapabilityScanBudget();
        var archiveContentBudget = new ArchiveContentScanBudget();

        for (int index = 0; index < files.Count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string file = files[index];
            progress?.Report(new ScanProgress(index, files.Count, Path.GetFileName(file)));
            try
            {
                FileAnalysis analysis = AnalyzeFile(file, root, targetIsFile, inspectedBytes, ref signatureChecks, capabilityBudget, archiveContentBudget, cancellationToken);
                result.Files.Add(analysis);
                inspectedBytes += analysis.Size;
            }
            catch (InspectionSafetyLimitException)
            {
                MarkTraversalPartial(result, $"Safety limit reached ({MaxFiles} files or {FileAnalysis.FormatSize(MaxTotalBytes)}).");
                break;
            }
            catch (Exception exception) when (IsExpectedFileFailure(exception))
            {
                result.Files.Add(CreateUnreadableAnalysis(file, root, targetIsFile));
            }
        }

        ValidateFilesUnchanged(result.Files);
        ValidateDirectoriesUnchanged(collected.Directories, result);
        foreach (FileAnalysis file in result.Files)
        {
            ApplySignatureRisk(file);
        }
        PromoteInspectionLimits(result);

        progress?.Report(new ScanProgress(files.Count, files.Count, String.Empty));
        stopwatch.Stop();
        result.Duration = stopwatch.Elapsed;
        return result;
    }

    private static CollectedTargets CollectFiles(string target, ScanResult result, CancellationToken cancellationToken)
    {
        if (File.Exists(target))
        {
            return new CollectedTargets([target], []);
        }

        var files = new List<string>();
        var observations = new List<DirectoryObservation>();
        var directories = new Stack<PendingDirectory>();
        directories.Push(new PendingDirectory(target, 0));
        int discoveredDirectories = 1;
        int enumeratedEntries = 0;
        long retainedPathCharacters = target.Length;
        long totalBytes = 0;

        while (directories.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            PendingDirectory pending = directories.Pop();
            string directory = pending.Path;
            try
            {
                if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                {
                    MarkTraversalPartial(result, "A directory became a reparse point and was skipped.");
                    continue;
                }
            }
            catch (Exception exception) when (IsExpectedFileFailure(exception))
            {
                MarkTraversalPartial(result, "One or more directories could not be revalidated.");
                continue;
            }

            try
            {
                using SafeFileHandle directoryGuard = SecureFileReader.OpenDirectoryGuard(directory);
                SecureFileSnapshot originalDirectorySnapshot = SecureFileReader.GetSnapshot(directoryGuard);
                using IEnumerator<FileSystemInfo> enumerator = new DirectoryInfo(directory).EnumerateFileSystemInfos().GetEnumerator();
                while (enumerator.MoveNext())
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (WouldExceedEnumerationLimit(enumeratedEntries))
                    {
                        MarkTraversalPartial(result, $"Directory entry safety limit reached ({MaxEnumeratedEntries} entries).");
                        return BuildCollectedTargets(files, observations);
                    }
                    enumeratedEntries++;
                    FileSystemInfo entry = enumerator.Current;
                    FileAttributes attributes;
                    try { attributes = entry.Attributes; }
                    catch (Exception exception) when (IsExpectedFileFailure(exception))
                    {
                        MarkTraversalPartial(result, "One or more entries could not be read.");
                        continue;
                    }

                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        MarkTraversalPartial(result, "Reparse points were skipped.");
                        continue;
                    }

                    if (entry is DirectoryInfo childDirectory)
                    {
                        int childDepth = checked(pending.Depth + 1);
                        if (WouldExceedDirectoryLimits(discoveredDirectories, childDepth))
                        {
                            MarkTraversalPartial(result, $"Directory safety limit reached ({MaxDirectories} directories or depth {MaxDirectoryDepth}).");
                            if (discoveredDirectories >= MaxDirectories)
                            {
                                return BuildCollectedTargets(files, observations);
                            }
                            continue;
                        }

                        if (WouldExceedRetainedPathLimit(retainedPathCharacters, childDirectory.FullName.Length))
                        {
                            MarkTraversalPartial(result, "The retained path-metadata safety limit was reached.");
                            return BuildCollectedTargets(files, observations);
                        }

                        directories.Push(new PendingDirectory(childDirectory.FullName, childDepth));
                        discoveredDirectories++;
                        retainedPathCharacters += childDirectory.FullName.Length;
                        continue;
                    }

                    if (entry is not FileInfo file) continue;

                    long length;
                    try
                    {
                        file.Refresh();
                        length = file.Length;
                    }
                    catch (Exception exception) when (IsExpectedFileFailure(exception))
                    {
                        MarkTraversalPartial(result, "One or more file sizes could not be read.");
                        continue;
                    }

                    if (files.Count >= MaxFiles || length > MaxTotalBytes - totalBytes)
                    {
                        MarkTraversalPartial(result, $"Safety limit reached ({MaxFiles} files or {FileAnalysis.FormatSize(MaxTotalBytes)}).");
                        return BuildCollectedTargets(files, observations);
                    }
                    if (WouldExceedRetainedPathLimit(retainedPathCharacters, file.FullName.Length))
                    {
                        MarkTraversalPartial(result, "The retained path-metadata safety limit was reached.");
                        return BuildCollectedTargets(files, observations);
                    }

                    files.Add(file.FullName);
                    totalBytes += length;
                    retainedPathCharacters += file.FullName.Length;
                }

                SecureFileSnapshot finalDirectorySnapshot = SecureFileReader.GetSnapshot(directoryGuard);
                if (finalDirectorySnapshot != originalDirectorySnapshot)
                {
                    MarkTraversalPartial(result, "A directory changed while it was being enumerated.");
                }
                observations.Add(new DirectoryObservation(directory, finalDirectorySnapshot));
            }
            catch (Exception exception) when (IsExpectedFileFailure(exception))
            {
                MarkTraversalPartial(result, "One or more directories could not be read.");
                continue;
            }
        }

        return BuildCollectedTargets(files, observations);
    }

    private static CollectedTargets BuildCollectedTargets(List<string> files, List<DirectoryObservation> observations) =>
        new(files.OrderBy(path => path, StringComparer.OrdinalIgnoreCase).ToList(), observations);

    internal static bool WouldExceedDirectoryLimits(int discoveredDirectories, int childDepth) =>
        discoveredDirectories >= MaxDirectories || childDepth > MaxDirectoryDepth;

    internal static bool WouldExceedEnumerationLimit(int enumeratedEntries) =>
        enumeratedEntries >= MaxEnumeratedEntries;

    internal static bool WouldExceedRetainedPathLimit(long retainedCharacters, int nextPathCharacters) =>
        SecurityPolicy.WouldExceedCumulativeLimit(retainedCharacters, nextPathCharacters, MaxRetainedPathCharacters);

    internal static string GetInspectionExtension(FileAnalysis analysis)
    {
        string path = String.IsNullOrWhiteSpace(analysis.FullPath) ? analysis.RelativePath : analysis.FullPath;
        try
        {
            return Path.GetExtension(path);
        }
        catch (ArgumentException)
        {
            return String.Empty;
        }
    }

    private FileAnalysis AnalyzeFile(
        string path,
        string root,
        bool singleFile,
        long inspectedBytes,
        ref int signatureChecks,
        CapabilityScanBudget capabilityBudget,
        ArchiveContentScanBudget archiveContentBudget,
        CancellationToken cancellationToken)
    {
        using FileStream secureStream = SecureFileReader.OpenRead(path);
        SecureFileSnapshot originalSnapshot = SecureFileReader.GetSnapshot(secureStream.SafeFileHandle);
        if (SecurityPolicy.WouldExceedCumulativeLimit(inspectedBytes, originalSnapshot.Length, MaxTotalBytes))
        {
            throw new InspectionSafetyLimitException();
        }

        string rawRelativePath = singleFile ? Path.GetFileName(path) : Path.GetRelativePath(root, path);
        var analysis = new FileAnalysis
        {
            FullPath = path,
            RelativePath = SecurityPolicy.SanitizeText(rawRelativePath, 1024),
            Size = originalSnapshot.Length,
            ObservedLength = originalSnapshot.Length,
            ObservedLastWriteFileTime = originalSnapshot.LastWriteFileTime,
            ObservedIdentity = originalSnapshot.Identity
        };

        byte[] sample = ReadSampleAndHash(secureStream, analysis, cancellationToken);
        analysis.FileType = DetectFileType(sample, Path.GetExtension(path));
        DetectAdditionalZipPayload(secureStream, sample, analysis, cancellationToken);
        analysis.Entropy = CalculateEntropy(sample);
        ReadPeArchitecture(secureStream, analysis);
        ReadInternetZone(path, analysis);
        DetectNameAndTypeMismatch(analysis, sample, rawRelativePath);
        if (analysis.FileType == ShortcutType) InspectShortcut(secureStream, analysis);
        DetectCapabilities(secureStream, sample, analysis, capabilityBudget, cancellationToken);
        InspectStructuredFormats(secureStream, analysis, archiveContentBudget, cancellationToken);

        if (ShouldCheckSignature(analysis))
        {
            if (signatureChecks < MaxSignatureChecks)
            {
                signatureChecks++;
                SignatureResult signature = OfflineSignatureVerifier.Verify(path);
                analysis.SignatureStatus = signature.Status;
                analysis.Signer = SecurityPolicy.SanitizeText(signature.Signer, 512);
            }
            else
            {
                LimitInspection(analysis, InspectionLimit.Signature, new("info", "signature-limit", "署名確認の安全上限を超えたため未確認です", "Signature verification was skipped after the safety limit", 2));
            }
        }

        SecureFileSnapshot finalSnapshot = SecureFileReader.GetSnapshot(secureStream.SafeFileHandle);
        if (finalSnapshot != originalSnapshot)
        {
            MarkChangedDuringScan(analysis);
        }

        return analysis;
    }

    private static byte[] ReadSampleAndHash(FileStream stream, FileAnalysis analysis, CancellationToken cancellationToken)
    {
        stream.Position = 0;
        using IncrementalHash hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        int expectedSampleLength = (int)Math.Min(SampleBytes, Math.Max(0, stream.Length));
        byte[] sample = expectedSampleLength > 0 ? new byte[expectedSampleLength] : [];
        int sampleFilled = 0;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(1024 * 1024);
        try
        {
            int read;
            while ((read = stream.Read(buffer, 0, Math.Min(buffer.Length, 1024 * 1024))) > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                hasher.AppendData(buffer, 0, read);
                if (sampleFilled < SampleBytes)
                {
                    int toCopy = Math.Min(read, SampleBytes - sampleFilled);
                    if (sampleFilled + toCopy > sample.Length)
                    {
                        Array.Resize(ref sample, Math.Min(SampleBytes, Math.Max(sampleFilled + toCopy, sample.Length * 2)));
                    }
                    Buffer.BlockCopy(buffer, 0, sample, sampleFilled, toCopy);
                    sampleFilled += toCopy;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        analysis.Sha256 = Convert.ToHexString(hasher.GetHashAndReset());
        if (sampleFilled == sample.Length) return sample;
        Array.Resize(ref sample, sampleFilled);
        return sample;
    }

    private static string DetectFileType(byte[] bytes, string extension)
    {
        ReadOnlySpan<byte> span = bytes;
        if (StartsWith(span, [0x4D, 0x5A])) return WindowsPeType;
        if (StartsWith(span, [0x50, 0x4B, 0x03, 0x04]) || StartsWith(span, [0x50, 0x4B, 0x05, 0x06])) return ZipPackageType;
        if (StartsWith(span, "%PDF"u8)) return "PDF";
        if (StartsWith(span, [0x7F, 0x45, 0x4C, 0x46])) return "ELF binary";
        if (StartsWith(span, [0x52, 0x61, 0x72, 0x21])) return RarType;
        if (StartsWith(span, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])) return SevenZipType;
        if (StartsWith(span, [0x1F, 0x8B])) return GZipType;
        if (StartsWith(span, [0x4D, 0x53, 0x43, 0x46])) return CabinetType;
        if (LooksLikeIsoImage(bytes)) return IsoImageType;
        if (StartsWith(span, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])) return OleCompoundType;
        if (ShortcutInspector.LooksLikeShortcut(bytes)) return ShortcutType;
        if (ZipPackageExtensions.Contains(extension)) return ZipPackageType;
        if (ScriptExtensions.Contains(extension)) return "Script / active text";
        if (LooksLikeText(bytes)) return "Text";
        return "Binary / unknown";
    }

    private static void DetectAdditionalZipPayload(
        FileStream stream,
        byte[] sample,
        FileAnalysis analysis,
        CancellationToken cancellationToken)
    {
        if (analysis.FileType == ZipPackageType)
        {
            return;
        }

        // A valid ZIP always terminates with an EOCD in this bounded tail. Avoid running the full
        // central-directory preflight on every ordinary file when the cheap terminal probe rules it out.
        if (!HasZipLikeTerminalRecord(stream, sample)) return;

        long originalPosition = stream.Position;
        try
        {
            using Stream payload = OpenValidatedZipPayload(stream, cancellationToken, out _);
            if (analysis.FileType is "Text" or "Binary / unknown")
            {
                analysis.FileType = ZipPackageType;
                return;
            }

            analysis.EmbeddedZipPayload = true;
            LimitInspection(analysis, InspectionLimit.Structure, new(
                "info",
                "archive-polyglot",
                "主形式とは別に、有効な末尾ZIP構造も含まれています",
                "The primary format also carries a valid trailing ZIP structure",
                0));
        }
        catch (ArchiveSafetyLimitException)
        {
            if (analysis.FileType is "Text" or "Binary / unknown")
            {
                analysis.FileType = ZipPackageType;
            }
            else
            {
                analysis.EmbeddedZipPayload = true;
                LimitInspection(analysis, InspectionLimit.Structure, new(
                    "info",
                    "archive-polyglot",
                    "主形式とは別に、安全上限を超える末尾ZIP構造も含まれています",
                    "The primary format also carries a trailing ZIP structure beyond the safety limit",
                    0));
            }
        }
        catch (Exception exception) when (exception is InvalidDataException or OverflowException)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new("watch", "invalid-embedded-archive", "ファイル末尾にZIP終端らしい構造がありますが、正常に検証できません", "The file ends with a ZIP-like structure that could not be validated", 20));
        }
        finally
        {
            stream.Position = originalPosition;
        }
    }

    private static bool HasZipLikeTerminalRecord(Stream stream, byte[] sample)
    {
        long streamLength = stream.Length;
        int tailLength = checked((int)Math.Min(streamLength, EndOfCentralDirectoryLength + UInt16.MaxValue));
        if (tailLength < sizeof(uint)) return false;

        if (streamLength == sample.Length)
        {
            ReadOnlySpan<byte> inMemoryTail = sample.AsSpan(sample.Length - tailLength, tailLength);
            return ContainsSignature(inMemoryTail, EndOfCentralDirectorySignature) ||
                   ContainsSignature(inMemoryTail, Zip64EndOfCentralDirectoryLocatorSignature);
        }

        long originalPosition = stream.Position;
        byte[] tail = ArrayPool<byte>.Shared.Rent(tailLength);
        try
        {
            Span<byte> tailSpan = tail.AsSpan(0, tailLength);
            stream.Position = streamLength - tailLength;
            stream.ReadExactly(tailSpan);
            return ContainsSignature(tailSpan, EndOfCentralDirectorySignature) ||
                   ContainsSignature(tailSpan, Zip64EndOfCentralDirectoryLocatorSignature);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(tail);
            stream.Position = originalPosition;
        }
    }

    private static bool ContainsSignature(ReadOnlySpan<byte> bytes, uint signature)
    {
        if (bytes.Length < sizeof(uint)) return false;
        Span<byte> pattern = stackalloc byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32LittleEndian(pattern, signature);
        return bytes.IndexOf(pattern) >= 0;
    }

    internal const string WindowsPeType = "Windows PE";
    internal const string ShortcutType = "Windows shortcut";
    internal const string ZipPackageType = "ZIP / package";
    internal const string OleCompoundType = "OLE compound";
    internal const string RarType = "RAR archive";
    internal const string SevenZipType = "7-Zip archive";
    internal const string GZipType = "GZip archive";
    internal const string CabinetType = "Cabinet archive";
    internal const string IsoImageType = "ISO image";

    /// <summary>
    /// ISO 9660 declares itself at the start of sector 16 rather than at offset zero. Recognizing it matters
    /// because Mark-of-the-Web does not propagate to the files inside a mounted image, which is the reason
    /// this container is chosen for delivery in the first place.
    /// </summary>
    private static bool LooksLikeIsoImage(byte[] bytes) =>
        bytes.Length >= 0x8006 && bytes.AsSpan(0x8001, 5).SequenceEqual("CD001"u8);

    private static bool StartsWith(ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> prefix) =>
        bytes.Length >= prefix.Length && bytes[..prefix.Length].SequenceEqual(prefix);

    private static bool LooksLikeText(byte[] bytes)
    {
        if (bytes.Length == 0) return true;
        int sampleLength = Math.Min(bytes.Length, 4096);
        int controls = 0;
        for (int i = 0; i < sampleLength; i++)
        {
            byte value = bytes[i];
            if (value == 0) return false;
            if (value < 9 || value is > 13 and < 32) controls++;
        }
        return controls == 0 || controls < Math.Max(1, sampleLength / 50);
    }

    private static double CalculateEntropy(byte[] bytes)
    {
        if (bytes.Length == 0) return 0;
        Span<int> counts = stackalloc int[256];
        foreach (byte value in bytes) counts[value]++;
        double entropy = 0;
        foreach (int count in counts)
        {
            if (count == 0) continue;
            double probability = count / (double)bytes.Length;
            entropy -= probability * Math.Log2(probability);
        }
        return entropy;
    }

    private static void ReadPeArchitecture(FileStream stream, FileAnalysis analysis)
    {
        if (analysis.FileType != WindowsPeType) return;
        try
        {
            stream.Position = 0;
            using var pe = new PEReader(stream, PEStreamOptions.LeaveOpen);
            analysis.Architecture = pe.PEHeaders.CoffHeader.Machine.ToString() + (pe.HasMetadata ? " / .NET" : " / native");
        }
        catch { }
    }

    private static void ReadInternetZone(string path, FileAnalysis analysis)
    {
        string zoneText;
        try
        {
            zoneText = ReadBoundedText(path + ":Zone.Identifier", SecurityPolicy.MaxZoneIdentifierBytes);
        }
        catch (IOException exception) when (IsMissingAlternateStream(exception))
        {
            return;
        }
        catch (Exception exception) when (IsExpectedFileFailure(exception))
        {
            ReportZoneMetadataUnread(analysis);
            return;
        }

        try
        {
            Match zone = ZoneIdPattern.Match(zoneText);
            if (zone.Success && Int32.TryParse(zone.Groups["value"].Value, out int zoneId))
            {
                analysis.InternetZone = zoneId;
                if (zoneId >= 3)
                {
                    AddIndicator(analysis, new("info", "internet-origin", "Internet Zone由来のファイルです", "The file carries an Internet Zone mark", 0));
                }
            }

            Match host = HostUrlPattern.Match(zoneText);
            if (host.Success && Uri.TryCreate(host.Groups["value"].Value.Trim(), UriKind.Absolute, out Uri? uri) &&
                uri.Scheme is "http" or "https" && !String.IsNullOrWhiteSpace(uri.IdnHost))
            {
                analysis.SourceHost = SecurityPolicy.SanitizeText(uri.IdnHost, 253);
            }
        }
        catch (RegexMatchTimeoutException)
        {
            ReportZoneMetadataUnread(analysis);
        }
    }

    // No stream, and a file system without streams, both mean "no mark". Anything else means "unknown".
    private static bool IsMissingAlternateStream(IOException exception) =>
        exception.InnerException is Win32Exception { NativeErrorCode: ErrorFileNotFound or ErrorPathNotFound or ErrorInvalidName };

    private static void ReportZoneMetadataUnread(FileAnalysis analysis) =>
        LimitInspection(analysis, InspectionLimit.Structure, new(
            "info",
            "zone-metadata-unread",
            "Internet Zoneの情報を読み取れないため、入手元を確認できません",
            "The Internet Zone metadata could not be read, so the file's origin is unknown",
            0));

    private static string ReadBoundedText(string path, int maxBytes)
    {
        using FileStream stream = SecureFileReader.OpenRead(path, 4096);
        if (stream.Length > maxBytes) throw new IOException("Metadata stream exceeds the safety limit.");
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, 4096, leaveOpen: false);
        char[] buffer = new char[maxBytes];
        int count = reader.ReadBlock(buffer, 0, buffer.Length);
        return new string(buffer, 0, count);
    }

    private static void DetectNameAndTypeMismatch(FileAnalysis analysis, byte[] sample, string rawRelativePath)
    {
        string name = Path.GetFileName(rawRelativePath);
        string extension = Path.GetExtension(name);
        if (SecurityPolicy.ContainsDirectionalOrInvisibleControl(name))
        {
            AddIndicator(analysis, new("danger", "unicode-control", "ファイル名に表示を偽装できる不可視制御文字があります", "The file name contains an invisible control character that can spoof its display", 45));
        }

        if (HasDoubleExtension(name))
        {
            AddIndicator(analysis, new("danger", "double-extension", "文書や画像に見せる二重拡張子です", "A double extension makes active content look like a document or image", 40));
        }

        if (analysis.FileType == WindowsPeType && !PeExtensions.Contains(extension))
        {
            AddIndicator(analysis, new("danger", "pe-extension-mismatch", "拡張子とWindows実行形式が一致しません", "The extension does not match the Windows executable format", 38));
        }
        else if (analysis.FileType == "PDF" && !extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase))
        {
            AddIndicator(analysis, new("watch", "pdf-extension-mismatch", "拡張子とPDF形式が一致しません", "The extension does not match the PDF format", 20));
        }

        if (extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            AddIndicator(analysis, new("watch", "shortcut", "ショートカットです。リンク先は自動実行せず手動確認が必要です", "This is a shortcut; its destination needs review without launching it", 18));
        }
    }

    private static void DetectCapabilities(
        FileStream stream,
        byte[] sample,
        FileAnalysis analysis,
        CapabilityScanBudget budget,
        CancellationToken cancellationToken)
    {
        string extension = GetInspectionExtension(analysis);
        bool script = ScriptExtensions.Contains(extension);
        bool pe = analysis.FileType == WindowsPeType;
        // A shortcut carries a command line and an OLE package carries its strings in the open, so both are
        // read as content. Only formats whose bytes are compressed or unrecognized stay outside this pass.
        bool structured = analysis.FileType is "PDF" or ShortcutType or OleCompoundType;
        if (!script && !pe && !structured) return;

        analysis.CapabilityScanApplicable = true;
        long streamLength = stream.Length;
        if (streamLength == 0) return;

        long remainingScanBytes = Math.Max(0, MaxCapabilityBytesPerScan - budget.BytesScanned);
        long targetBytes = Math.Min(streamLength, Math.Min(MaxCapabilityBytesPerFile, remainingScanBytes));
        if (targetBytes == 0)
        {
            LimitInspection(analysis, InspectionLimit.Content, new("watch", "capability-scan-budget", "能力語の内容走査が1回あたりの上限に達しました", "Capability content scanning reached the per-inspection budget", 8));
            return;
        }

        bool fullWeight = script || analysis.FileType == ShortcutType;
        bool isPdf = analysis.FileType == "PDF";
        var matchedCapabilities = new HashSet<string>(StringComparer.Ordinal);
        bool pdfActiveMatched = false;
        bool useSampleDirectly = streamLength == sample.Length;
        int maxChunkSpan = useSampleDirectly
            ? (int)Math.Min(targetBytes, CapabilityChunkBytes + CapabilityOverlapBytes)
            : CapabilityChunkBytes + CapabilityOverlapBytes;
        byte[]? rentedBuffer = useSampleDirectly ? null : ArrayPool<byte>.Shared.Rent(CapabilityChunkBytes + CapabilityOverlapBytes);
        char[] charBuffer = ArrayPool<char>.Shared.Rent(Math.Max(1, maxChunkSpan));
        Stopwatch timer = Stopwatch.StartNew();

        try
        {
            if (useSampleDirectly)
            {
                int offset = 0;
                int limit = checked((int)targetBytes);
                while (offset < limit)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (timer.Elapsed >= MaxCapabilityTimePerFile || budget.Elapsed + timer.Elapsed >= MaxCapabilityTimePerScan)
                    {
                        LimitInspection(analysis, InspectionLimit.Content, new("watch", "capability-scan-time", "能力語の内容走査が時間上限に達しました", "Capability content scanning reached its time limit", 8));
                        return;
                    }

                    int read = Math.Min(CapabilityChunkBytes, limit - offset);
                    int windowStart = Math.Max(0, offset - CapabilityOverlapBytes);
                    int windowLength = (offset + read) - windowStart;
                    analysis.CapabilityScannedBytes += read;
                    budget.BytesScanned += read;

                    if (!MatchFileCapabilityChunk(
                        sample.AsSpan(windowStart, windowLength),
                        charBuffer,
                        analysis,
                        fullWeight,
                        isPdf,
                        matchedCapabilities,
                        ref pdfActiveMatched))
                    {
                        return;
                    }

                    offset += read;
                }
            }
            else
            {
                stream.Position = 0;
                byte[] buffer = rentedBuffer!;
                int overlap = 0;
                while (analysis.CapabilityScannedBytes < targetBytes)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (timer.Elapsed >= MaxCapabilityTimePerFile || budget.Elapsed + timer.Elapsed >= MaxCapabilityTimePerScan)
                    {
                        LimitInspection(analysis, InspectionLimit.Content, new("watch", "capability-scan-time", "能力語の内容走査が時間上限に達しました", "Capability content scanning reached its time limit", 8));
                        return;
                    }

                    int requested = (int)Math.Min(CapabilityChunkBytes, targetBytes - analysis.CapabilityScannedBytes);
                    int read = stream.Read(buffer, overlap, requested);
                    if (read == 0) break;

                    analysis.CapabilityScannedBytes += read;
                    budget.BytesScanned += read;
                    int available = overlap + read;

                    if (!MatchFileCapabilityChunk(
                        buffer.AsSpan(0, available),
                        charBuffer,
                        analysis,
                        fullWeight,
                        isPdf,
                        matchedCapabilities,
                        ref pdfActiveMatched))
                    {
                        return;
                    }

                    overlap = Math.Min(CapabilityOverlapBytes, available);
                    Buffer.BlockCopy(buffer, available - overlap, buffer, 0, overlap);
                }
            }

            if (analysis.CapabilityScannedBytes < streamLength)
            {
                if (analysis.CapabilityScannedBytes >= MaxCapabilityBytesPerFile)
                {
                    LimitInspection(analysis, InspectionLimit.Content, new("watch", "capability-file-limit", $"能力語の内容走査は1ファイル{FileAnalysis.FormatSize(MaxCapabilityBytesPerFile)}までです", $"Capability content scanning is limited to {FileAnalysis.FormatSize(MaxCapabilityBytesPerFile)} per file", 8));
                }
                else
                {
                    LimitInspection(analysis, InspectionLimit.Content, new("watch", "capability-scan-budget", $"能力語の内容走査は1回{FileAnalysis.FormatSize(MaxCapabilityBytesPerScan)}までです", $"Capability content scanning is limited to {FileAnalysis.FormatSize(MaxCapabilityBytesPerScan)} per inspection", 8));
                }
            }
        }
        finally
        {
            timer.Stop();
            budget.Elapsed += timer.Elapsed;
            ArrayPool<char>.Shared.Return(charBuffer);
            if (rentedBuffer is not null) ArrayPool<byte>.Shared.Return(rentedBuffer);
        }
    }

    private static bool MatchFileCapabilityChunk(
        ReadOnlySpan<byte> chunk,
        char[] charBuffer,
        FileAnalysis analysis,
        bool fullWeight,
        bool isPdf,
        HashSet<string> matchedCapabilities,
        ref bool pdfActiveMatched)
    {
        if (chunk.IsEmpty || (matchedCapabilities.Count == CapabilityPatterns.Length && (!isPdf || pdfActiveMatched)))
        {
            return true;
        }
        if (chunk.IndexOfAnyExcept((byte)0) < 0) return true;

        int asciiLength = Encoding.Latin1.GetChars(chunk, charBuffer);
        ReadOnlySpan<char> ascii = charBuffer.AsSpan(0, asciiLength);

        if (!MatchCapabilitiesOnSpan(ascii, isLatin1: true, analysis, fullWeight, matchedCapabilities))
        {
            return false;
        }

        if (isPdf && !pdfActiveMatched && ascii.ContainsAny(PdfActiveAnchors))
        {
            try
            {
                if (PdfActivePattern.IsMatch(ascii))
                {
                    pdfActiveMatched = true;
                    AddIndicator(analysis, new("watch", "pdf-active-action", "PDFにJavaScriptまたは自動起動アクションの兆候があります", "The PDF contains an indicator of JavaScript or an automatic launch action", 28));
                }
            }
            catch (RegexMatchTimeoutException)
            {
                LimitInspection(analysis, InspectionLimit.Content, new("watch", "regex-time-limit", "PDF能力語の照合が時間上限に達しました", "PDF capability matching reached its time limit", 8));
                return false;
            }
        }

        if (matchedCapabilities.Count == CapabilityPatterns.Length || chunk.IndexOf((byte)0) < 0)
        {
            return true;
        }

        int evenUnicodeBytes = chunk.Length & ~1;
        if (evenUnicodeBytes >= 2)
        {
            int evenLength = Encoding.Unicode.GetChars(chunk[..evenUnicodeBytes], charBuffer);
            if (!MatchCapabilitiesOnSpan(charBuffer.AsSpan(0, evenLength), isLatin1: false, analysis, fullWeight, matchedCapabilities))
            {
                return false;
            }
        }

        if (matchedCapabilities.Count == CapabilityPatterns.Length) return true;

        int oddUnicodeBytes = (chunk.Length - 1) & ~1;
        if (oddUnicodeBytes >= 2)
        {
            int oddLength = Encoding.Unicode.GetChars(chunk.Slice(1, oddUnicodeBytes), charBuffer);
            if (!MatchCapabilitiesOnSpan(charBuffer.AsSpan(0, oddLength), isLatin1: false, analysis, fullWeight, matchedCapabilities))
            {
                return false;
            }
        }

        return true;
    }

    private static bool MatchCapabilitiesOnSpan(
        ReadOnlySpan<char> span,
        bool isLatin1,
        FileAnalysis analysis,
        bool fullWeight,
        HashSet<string> matchedCapabilities)
    {
        bool hasExoticCaseFold = !isLatin1 && span.ContainsAny(ExoticCaseFoldChars);
        if (!hasExoticCaseFold && !ContainsAnyCapabilityAnchor(span)) return true;

        foreach (CapabilityRule capability in CapabilityPatterns)
        {
            if (matchedCapabilities.Contains(capability.Code)) continue;
            if (!hasExoticCaseFold && !span.ContainsAny(capability.Anchors)) continue;

            bool matched;
            try
            {
                matched = capability.Pattern.IsMatch(span);
            }
            catch (RegexMatchTimeoutException)
            {
                LimitInspection(analysis, InspectionLimit.Content, new("watch", "regex-time-limit", "能力語の照合が時間上限に達しました", "Capability matching reached its time limit", 8));
                return false;
            }
            if (!matched) continue;

            matchedCapabilities.Add(capability.Code);
            int score = fullWeight ? capability.Score : Math.Max(4, capability.Score / 2);
            AddIndicator(analysis, new(score >= 30 ? "danger" : "watch", capability.Code, capability.Ja, capability.En, score));
        }

        return true;
    }

    /// <summary>
    /// Turns a shortcut into the only question that matters about one: what would it run, and with what.
    /// The recovered command line is matched with the same capability patterns as a script, because a
    /// command line is what a script is. Nothing here resolves, follows, or launches the target.
    /// </summary>
    private static void InspectShortcut(FileStream stream, FileAnalysis analysis)
    {
        ShortcutDetails details;
        try
        {
            details = ShortcutInspector.Read(stream, analysis.Size);
        }
        catch (Exception exception) when (exception is IOException or ArgumentException or OverflowException)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new("watch", "shortcut-unreadable", "ショートカットの構造を読み取れませんでした", "The shortcut structure could not be read", 25));
            return;
        }

        analysis.ShortcutTarget = FormatShortcutField(details.Target);
        analysis.ShortcutArguments = FormatShortcutField(details.Arguments);

        if (details.Truncated)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new("watch", "shortcut-truncated", "ショートカットの構造が途中で終わっており、全体を読めていません", "The shortcut structure ends early, so it could not be read in full", 25));
        }

        // These three come from the header and the flags, so they survive a command line that could not be
        // recovered. They are checked before the early return for exactly that reason: a shortcut that
        // defeats the string walk must not also shed the evidence the header still carries.
        if (details.ShowCommand == ShowMinimizedNoActivate)
        {
            AddIndicator(analysis, new("watch", "shortcut-hidden-start", "ショートカットは最小化・非アクティブで起動する設定です", "The shortcut is set to start minimized and inactive", 20));
        }

        if (details.RunAsAdministrator)
        {
            AddIndicator(analysis, new("watch", "shortcut-run-as-admin", "ショートカットは昇格して実行するよう指定されています", "The shortcut is marked to run elevated", 10));
        }

        if (details.Arguments.Length > MaxOrdinaryShortcutArguments)
        {
            AddIndicator(analysis, new("watch", "shortcut-long-command", "ショートカットの引数が通常より長く、内容を隠している可能性があります", "The shortcut carries an unusually long command line", 15));
        }

        // The joined surface is prefixed with a space so a command line that begins with a switch still has
        // the leading separator the capability patterns expect.
        string surface = " " + details.CommandSurface;
        if (surface.Length <= 1) return;

        try
        {
            foreach (var capability in CapabilityPatterns)
            {
                if (!capability.Pattern.IsMatch(surface)) continue;
                AddIndicator(analysis, new(capability.Score >= 30 ? "danger" : "watch", capability.Code, capability.Ja, capability.En, capability.Score));
            }

            if (ShortcutInterpreterPattern.IsMatch(surface))
            {
                // Legitimate developer tooling ships shortcuts that open a shell with arguments — measured on
                // this machine, 6 of 72 Start Menu shortcuts do. Pointing at an interpreter is therefore only
                // a starting point; the danger call is reserved for one that also carries another signal.
                bool corroborated =
                    analysis.InternetZone >= 3 ||
                    details.Arguments.Length > MaxOrdinaryShortcutArguments ||
                    analysis.Indicators.Any(existing => existing.Code is
                        "encoded-command" or "hidden-window" or "remote-download" or "obfuscation" or
                        "defender-change" or "persistence" or "process-injection" or "credential-access" or
                        "double-extension" or "unicode-control");

                AddIndicator(analysis, details.Arguments.Length == 0
                    ? new("watch", "shortcut-interpreter", "ショートカットの起動先がスクリプト実行環境です", "The shortcut points at a script interpreter", 12)
                    : corroborated
                        ? new("danger", "shortcut-runs-interpreter", "ショートカットがスクリプト実行環境を起動し、その引数に別の危険指標もあります", "The shortcut launches a script interpreter, and its command line carries other risk indicators too", 45)
                        : new("watch", "shortcut-interpreter-command", "ショートカットがスクリプト実行環境を引数付きで起動します", "The shortcut launches a script interpreter with arguments", 15));
            }
        }
        catch (RegexMatchTimeoutException)
        {
            LimitInspection(analysis, InspectionLimit.Content, new("watch", "regex-time-limit", "能力語の照合が時間上限に達しました", "Capability matching reached its time limit", 8));
        }

    }

    private static string FormatShortcutField(string value) =>
        String.IsNullOrWhiteSpace(value) ? "—" : SecurityPolicy.SanitizeText(value, 512);

    private void InspectStructuredFormats(
        FileStream stream,
        FileAnalysis analysis,
        ArchiveContentScanBudget archiveContentBudget,
        CancellationToken cancellationToken)
    {
        // A container this product can name but cannot open is the same failure the OLE case was: refusing to
        // look is not the same as having looked. Scoring it at the floor would let an attacker pick the
        // wrapper we do not open — the .7z form of a payload must not be cheaper than the .zip form.
        if (analysis.FileType is RarType or SevenZipType or GZipType or CabinetType or IsoImageType)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new("watch", "container-unopened", "この書庫・イメージ形式は中身を開けないため、内部は未確認です", "This archive or image format is not opened, so its contents are unexamined", 15));
            if (!analysis.EmbeddedZipPayload) return;
        }

        if (analysis.FileType != OleCompoundType && analysis.FileType != ZipPackageType &&
            !analysis.EmbeddedZipPayload) return;
        using var fileBudget = new ArchiveFileTimeBudget(archiveContentBudget, _clock);
        if (analysis.FileType == OleCompoundType)
        {
            InspectOleCompound(stream, analysis, archiveContentBudget, fileBudget, cancellationToken);
            if (!analysis.EmbeddedZipPayload) return;
        }

        if (analysis.FileType != ZipPackageType && !analysis.EmbeddedZipPayload) return;
        if (analysis.Size > SecurityPolicy.MaxArchiveInspectionBytes)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new("watch", "archive-size-limit", $"ZIP内部確認は{FileAnalysis.FormatSize(SecurityPolicy.MaxArchiveInspectionBytes)}までです", $"ZIP metadata inspection is limited to {FileAnalysis.FormatSize(SecurityPolicy.MaxArchiveInspectionBytes)}", 12));
            return;
        }

        var context = new ArchiveRecursionContext(analysis, archiveContentBudget, fileBudget, cancellationToken);
        try
        {
            InspectZipPayload(stream, analysis, context, depth: 0, logicalArchivePath: String.Empty, topLevel: true);
        }
        catch (ArchiveContentTimeLimitException)
        {
            context.ReportTimeLimit();
        }
        catch (ArchiveSafetyLimitException)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new("watch", "archive-directory-limit", "ZIP中央ディレクトリが安全上限を超えたため、標準解析へ渡さず停止しました", "The ZIP central directory exceeded the safety boundary and was rejected before standard parsing", 25));
        }
        catch (InvalidDataException)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new("watch", "invalid-archive", "ZIP形式として正常に読み取れませんでした", "The package could not be read as a valid ZIP archive", 20));
        }
        catch (OverflowException)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new("watch", "invalid-archive", "ZIP形式の数値境界が不正です", "The package contains invalid ZIP numeric boundaries", 20));
        }
        catch (IOException)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new("watch", "archive-read-error", "圧縮ファイルの内部確認を完了できませんでした", "Archive content inspection could not be completed", 12));
        }
        finally
        {
            context.Complete();
        }
    }

    /// <summary>
    /// Opens the existing inspection handle read-only and bounds storage traversal and body reads.
    /// </summary>
    private void InspectOleCompound(
        FileStream stream,
        FileAnalysis analysis,
        ArchiveContentScanBudget archiveContentBudget,
        ArchiveFileTimeBudget fileBudget,
        CancellationToken cancellationToken)
    {
        if (analysis.Size > SecurityPolicy.MaxArchiveInspectionBytes)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new(
                "watch",
                "ole-size-limit",
                $"OLE内部確認は{FileAnalysis.FormatSize(SecurityPolicy.MaxArchiveInspectionBytes)}までです",
                $"OLE structure inspection is limited to {FileAnalysis.FormatSize(SecurityPolicy.MaxArchiveInspectionBytes)}",
                12));
            return;
        }

        long originalPosition = stream.Position;
        var context = new OleInspectionContext(analysis, archiveContentBudget, fileBudget, _customOleCapabilityMatcher, cancellationToken);
        try
        {
            stream.Position = 0;
            using var readOnly = new OffsetReadStream(stream, 0);
            readOnly.SetReadGuard(context.ThrowIfTimeExpired, ArchiveCompressedReadChunkBytes);
            using var root = RootStorage.Open(
                readOnly,
                StorageModeFlags.LeaveOpen | StorageModeFlags.StrictValidation);
            WalkOleStorage(root, String.Empty, 0, analysis, context);
            if (context.SawVba)
            {
                LimitInspection(analysis, InspectionLimit.Structure, new(
                    "watch",
                    "ole-vba-unparsed",
                    "VBAプロジェクトのストリームは見つけましたが、マクロ本体は解読していません",
                    "A VBA project stream was found, but the macro body was not decoded",
                    18));
            }
            string extension = GetInspectionExtension(analysis);
            if (context.SawCustomAction || extension.Equals(".msi", StringComparison.OrdinalIgnoreCase) ||
                extension.Equals(".msp", StringComparison.OrdinalIgnoreCase))
            {
                LimitInspection(analysis, InspectionLimit.Structure, new(
                    "watch",
                    "ole-tables-unparsed",
                    "Windows Installerのテーブルと実行内容は解読していません",
                    "Windows Installer tables and their actions were not decoded",
                    18));
            }
        }
        catch (OleContentTimeLimitException)
        {
            context.ReportTimeLimit();
        }
        catch (RegexMatchTimeoutException)
        {
            LimitInspection(analysis, InspectionLimit.Content | InspectionLimit.Structure, new(
                "watch", "ole-regex-time-limit",
                "OLE本文の能力語照合が時間上限に達したため、内部の確認を完了できませんでした",
                "OLE capability matching reached its time limit; internal inspection is incomplete", 12));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is OpenMcdf.FileFormatException or IOException or NotSupportedException or OverflowException
                or ArgumentException or InvalidDataException or FormatException)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new(
                "watch",
                "ole-structure-unparsed",
                "MSIやOfficeなどOLE複合ファイルの内部構造は解析していません",
                "The internal structure of this OLE compound file (installer or Office document) was not parsed",
                10));
        }
        finally
        {
            try
            {
                stream.Position = originalPosition;
            }
            catch (IOException)
            {
            }
        }
    }

    private static void WalkOleStorage(
        Storage storage,
        string logicalPath,
        int depth,
        FileAnalysis analysis,
        OleInspectionContext context)
    {
        context.ThrowIfTimeExpired();
        // Keep enumeration lazy: the entry budget must precede materializing the whole tree.
        // MoveNext failures propagate to the format boundary and become INCOMPLETE there.
        using IEnumerator<EntryInfo> entries = storage.EnumerateEntries().GetEnumerator();
        while (!context.EntryLimitReached)
        {
            context.ThrowIfTimeExpired();
            bool hasEntry = entries.MoveNext();
            context.ThrowIfTimeExpired();
            if (!hasEntry) return;
            if (!context.TryVisitEntry()) return;
            EntryInfo entry = entries.Current;

            string childPath = String.IsNullOrEmpty(logicalPath) ? entry.Name : logicalPath + "/" + entry.Name;
            bool vba = IsOleVbaName(entry.Name);
            bool customAction = IsOleCustomActionName(entry.Name);
            if (vba)
            {
                context.SawVba = true;
                AddIndicator(analysis, new(
                    "watch",
                    "ole-vba-project",
                    "OLE複合ファイル内にVBAプロジェクトがあります",
                    "The OLE compound file contains a VBA project",
                    28));
            }
            if (customAction)
            {
                context.SawCustomAction = true;
                AddIndicator(analysis, new(
                    "watch",
                    "ole-custom-action",
                    "OLE複合ファイル内にMSI CustomActionテーブルがあります",
                    "The OLE compound file contains an MSI CustomAction table",
                    28));
            }

            if (entry.Type == EntryType.Storage)
            {
                if (depth >= MaxOleStorageDepth)
                {
                    LimitInspection(analysis, InspectionLimit.Structure, new(
                        "watch",
                        "ole-depth-limit",
                        $"OLEストレージ木は深さ{MaxOleStorageDepth}まで解析します",
                        $"OLE storage-tree inspection is limited to depth {MaxOleStorageDepth}",
                        12));
                    continue;
                }

                if (!storage.TryOpenStorage(entry.Name, out Storage? child) || child is null)
                {
                    LimitInspection(analysis, InspectionLimit.Structure, new(
                        "watch",
                        "ole-storage-unopened",
                        "OLEストレージの一部を開けませんでした",
                        "Part of the OLE storage tree could not be opened",
                        12));
                    continue;
                }

                WalkOleStorage(child, childPath, depth + 1, analysis, context);
                continue;
            }

            if (entry.Type != EntryType.Stream) continue;
            ScanOleStream(storage, entry, childPath, analysis, context, fullWeight: vba || customAction);
        }
    }

    private static void ScanOleStream(
        Storage storage,
        EntryInfo entry,
        string logicalPath,
        FileAnalysis analysis,
        OleInspectionContext context,
        bool fullWeight)
    {
        if (!storage.TryOpenStream(entry.Name, out CfbStream? oleStream) || oleStream is null)
        {
            LimitInspection(analysis, InspectionLimit.Structure, new(
                "watch",
                "ole-stream-unopened",
                "OLEストリームの一部を開けませんでした",
                "Part of the OLE stream table could not be opened",
                12));
            return;
        }

        using (oleStream)
        {
            long remainingFileBytes = Math.Max(0, MaxArchiveContentBytesPerFile - analysis.StructuredContentScannedBytes);
            long remainingScanBytes = Math.Max(0, MaxArchiveContentBytesPerScan - context.Budget.BytesScanned);
            long entryLimit = Math.Min(MaxArchiveContentBytesPerEntry, Math.Min(remainingFileBytes, remainingScanBytes));
            ScanOleStreamBody(oleStream, entryLimit, analysis, context.ThrowIfTimeExpired,
                (buffer, available, read) =>
                {
                    context.Budget.BytesScanned += read;
                    MatchOleStreamCapabilityChunk(buffer, available, logicalPath, context, analysis, fullWeight);
                });
        }
    }

    // Storage opening stays in ScanOleStream. This bounded reader also accepts synthetic
    // streams in self-tests, so early EOF is tested without relying on a parser's failure mode.
    internal static void ScanOleStreamBody(
        Stream source,
        long byteLimit,
        FileAnalysis analysis,
        Action checkTime,
        Action<byte[], int, int> inspectChunk)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(byteLimit);
        long scanned = 0;
        bool reachedEof = false;
        byte[]? rentedBuffer = byteLimit > 0 ? ArrayPool<byte>.Shared.Rent(ArchiveContentChunkBytes + ArchiveContentOverlapBytes) : null;
        try
        {
            checkTime();
            long declaredLength = source.Length;
            byte[] buffer = rentedBuffer ?? [];
            int overlap = 0;
            while (scanned < byteLimit)
            {
                checkTime();
                int requested = (int)Math.Min(ArchiveContentChunkBytes, byteLimit - scanned);
                int read = source.Read(buffer, overlap, requested);
                if (read == 0)
                {
                    reachedEof = true;
                    break;
                }
                int available = overlap + read;
                scanned += read;
                analysis.OleContentScannedBytes += read;
                inspectChunk(buffer, available, read);
                overlap = Math.Min(ArchiveContentOverlapBytes, available);
                Buffer.BlockCopy(buffer, available - overlap, buffer, 0, overlap);
            }
            checkTime();

            // CfbStream.Length is the logical body length, not the capacity of its sectors.
            // Reading exactly that length is complete even when no extra EOF read fits the budget.
            if (scanned > declaredLength || (reachedEof && scanned != declaredLength))
                LimitInspection(analysis, InspectionLimit.Content | InspectionLimit.Structure, new(
                    "watch", "ole-stream-size-mismatch",
                    "OLEストリームの宣言長と実際に読めた本文の長さが一致しません",
                    "An OLE stream's declared length differs from its observed body length", 12));
            else if (scanned < declaredLength)
                LimitInspection(analysis, InspectionLimit.Content | InspectionLimit.Structure, new(
                    "watch", "ole-stream-budget",
                    "OLEストリーム本文の走査が容量上限に達しました",
                    "OLE stream-body scanning reached its byte budget", 12));
        }
        catch (OleContentTimeLimitException)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or NotSupportedException or OpenMcdf.FileFormatException)
        {
            LimitInspection(analysis, InspectionLimit.Content | InspectionLimit.Structure, new(
                "watch", "ole-stream-read-error",
                "OLEストリーム本文の一部を安全に読み取れませんでした",
                "One or more OLE streams could not be read safely", 12));
        }
        finally
        {
            if (rentedBuffer is not null) ArrayPool<byte>.Shared.Return(rentedBuffer);
        }
    }

    private static void MatchOleStreamCapabilityChunk(
        byte[] buffer,
        int available,
        string logicalPath,
        OleInspectionContext context,
        FileAnalysis analysis,
        bool fullWeight)
    {
        if (available <= 0) return;

        if (context.MatchCapability is not null)
        {
            string ascii = Encoding.Latin1.GetString(buffer, 0, available);
            int evenUnicodeBytes = available & ~1;
            string unicodeEven = evenUnicodeBytes >= 2 ? Encoding.Unicode.GetString(buffer, 0, evenUnicodeBytes) : String.Empty;
            int oddUnicodeBytes = (available - 1) & ~1;
            string unicodeOdd = oddUnicodeBytes >= 2 ? Encoding.Unicode.GetString(buffer, 1, oddUnicodeBytes) : String.Empty;
            string searchable = ascii + "\n" + unicodeEven + "\n" + unicodeOdd;
            string? safeName = null;

            foreach (CapabilityRule capability in CapabilityPatterns)
            {
                context.ThrowIfTimeExpired();
                if (context.MatchedCapabilityScores.TryGetValue(capability.Code, out int previousScore) && previousScore >= capability.Score) continue;
                if (!context.MatchCapability(capability.Pattern, searchable)) continue;
                int score = fullWeight ? capability.Score : Math.Max(4, capability.Score / 2);
                if (previousScore >= score) continue;

                safeName ??= SecurityPolicy.SanitizeText(logicalPath, 512);
                RecordOleCapabilityFinding(context, analysis, capability, score, fullWeight, safeName);
            }
            return;
        }

        ReadOnlySpan<byte> chunk = buffer.AsSpan(0, available);
        if (chunk.IndexOfAnyExcept((byte)0) < 0) return;

        char[] charBuffer = ArrayPool<char>.Shared.Rent(available);
        string? sanitizedPath = null;
        try
        {
            int asciiLength = Encoding.Latin1.GetChars(chunk, charBuffer);
            MatchOleCapabilitiesOnSpan(charBuffer.AsSpan(0, asciiLength), isLatin1: true, logicalPath, context, analysis, fullWeight, ref sanitizedPath);

            if (chunk.IndexOf((byte)0) >= 0)
            {
                int evenUnicodeBytes = available & ~1;
                if (evenUnicodeBytes >= 2)
                {
                    int evenLength = Encoding.Unicode.GetChars(chunk[..evenUnicodeBytes], charBuffer);
                    MatchOleCapabilitiesOnSpan(charBuffer.AsSpan(0, evenLength), isLatin1: false, logicalPath, context, analysis, fullWeight, ref sanitizedPath);
                }

                int oddUnicodeBytes = (available - 1) & ~1;
                if (oddUnicodeBytes >= 2)
                {
                    int oddLength = Encoding.Unicode.GetChars(chunk.Slice(1, oddUnicodeBytes), charBuffer);
                    MatchOleCapabilitiesOnSpan(charBuffer.AsSpan(0, oddLength), isLatin1: false, logicalPath, context, analysis, fullWeight, ref sanitizedPath);
                }
            }
        }
        finally
        {
            ArrayPool<char>.Shared.Return(charBuffer);
        }
    }

    private static void MatchOleCapabilitiesOnSpan(
        ReadOnlySpan<char> span,
        bool isLatin1,
        string logicalPath,
        OleInspectionContext context,
        FileAnalysis analysis,
        bool fullWeight,
        ref string? safeName)
    {
        bool hasExoticCaseFold = !isLatin1 && span.ContainsAny(ExoticCaseFoldChars);
        if (!hasExoticCaseFold && !ContainsAnyCapabilityAnchor(span)) return;

        foreach (CapabilityRule capability in CapabilityPatterns)
        {
            context.ThrowIfTimeExpired();
            int score = fullWeight ? capability.Score : Math.Max(4, capability.Score / 2);
            if (context.MatchedCapabilityScores.TryGetValue(capability.Code, out int previousScore) && previousScore >= score) continue;
            if (!hasExoticCaseFold && !span.ContainsAny(capability.Anchors)) continue;
            if (!capability.Pattern.IsMatch(span)) continue;

            safeName ??= SecurityPolicy.SanitizeText(logicalPath, 512);
            RecordOleCapabilityFinding(context, analysis, capability, score, fullWeight, safeName);
        }
    }

    private static void RecordOleCapabilityFinding(
        OleInspectionContext context,
        FileAnalysis analysis,
        CapabilityRule capability,
        int score,
        bool fullWeight,
        string safeName)
    {
        context.MatchedCapabilityScores[capability.Code] = score;
        string indicatorCode = "ole-stream-" + capability.Code;
        analysis.Indicators.RemoveAll(indicator => indicator.Code.Equals(indicatorCode, StringComparison.OrdinalIgnoreCase));
        AddIndicator(analysis, new(
            score >= 30 ? "danger" : "watch",
            indicatorCode,
            fullWeight
                ? $"OLE内の「{safeName}」: {capability.Ja}"
                : $"OLE内のストリーム「{safeName}」に「{capability.Ja}」と関連する文字列があります",
            fullWeight
                ? $"OLE stream '{safeName}': {capability.En}"
                : $"OLE stream '{safeName}' contains text associated with: {capability.En}",
            score));
    }

    private static bool IsOleVbaName(string name)
    {
        string trimmed = name.Trim().TrimStart('\u0001', '\u0005');
        return trimmed.Equals("VBA", StringComparison.OrdinalIgnoreCase) ||
               trimmed.Equals("Macros", StringComparison.OrdinalIgnoreCase) ||
               trimmed.Equals("_VBA_PROJECT", StringComparison.OrdinalIgnoreCase) ||
               trimmed.Equals("_VBA_PROJECT_CUR", StringComparison.OrdinalIgnoreCase) ||
               trimmed.Equals("VBA_PROJECT", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsOleCustomActionName(string name) =>
        name.Trim().Equals("CustomAction", StringComparison.OrdinalIgnoreCase);

    private static void InspectZipPayload(
        Stream source,
        FileAnalysis analysis,
        ArchiveRecursionContext context,
        int depth,
        string logicalArchivePath,
        bool topLevel)
    {
        context.ThrowIfTimeExpired();
        bool beginsWithZipPayload = BeginsWithZipPayload(source);
        using OffsetReadStream archiveStream = OpenValidatedZipPayload(source, context.CancellationToken, out long prefixBytes);
        bool hasPrefix = prefixBytes > 0 || !beginsWithZipPayload;
        if (topLevel)
        {
            analysis.ArchivePrefixBytes = prefixBytes;
            analysis.ArchiveHasPrefix = hasPrefix;
            if (hasPrefix)
            {
                LimitInspection(analysis, InspectionLimit.Structure, prefixBytes > 0
                    ? new("watch", "archive-prefix", $"ZIP本体の前に{FileAnalysis.FormatSize(prefixBytes)}の未解釈データがあります", $"The ZIP payload has {FileAnalysis.FormatSize(prefixBytes)} of unparsed prefixed data", 22)
                    : new("watch", "archive-prefix", "ZIP項目より前に未解釈データがあります", "Unparsed data appears before the ZIP entries", 22));
            }
        }
        else if (hasPrefix)
        {
            string safePath = SecurityPolicy.SanitizeText(logicalArchivePath, 512);
            LimitInspection(analysis, InspectionLimit.Structure, new(
                "watch",
                "nested-archive-prefix",
                $"入れ子ZIP「{safePath}」の本体より前に未解釈データがあります",
                $"Nested ZIP '{safePath}' contains unparsed data before its ZIP payload",
                18));
        }

        using var archive = new ZipArchive(archiveStream, ZipArchiveMode.Read, leaveOpen: true);
        if (!topLevel)
        {
            context.RecordNestedArchive(depth, source.Length);
        }
        InspectZipEntries(archive, archiveStream, analysis, context, depth, logicalArchivePath, topLevel);
    }

    private static void InspectZipEntries(
        ZipArchive archive,
        OffsetReadStream archiveStream,
        FileAnalysis analysis,
        ArchiveRecursionContext context,
        int depth,
        string logicalArchivePath,
        bool topLevel)
    {
        int activeEntries = 0;
        bool traversal = false;
        bool alternateStream = false;
        bool linkEntry = false;
        bool deceptiveName = false;
        bool doubleExtension = false;
        bool oversizedName = false;
        bool normalizedName = false;
        bool directoryData = false;
        bool macro = false;
        bool extremeRatio = false;
        int count = 0;
        long declaredBytes = 0;
        var contentEntries = new List<ZipArchiveEntry>();

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            context.ThrowIfTimeExpired();
            count++;
            if (count > MaxArchiveEntries)
            {
                context.MarkUnknown();
                LimitInspection(analysis, InspectionLimit.Content | InspectionLimit.Structure, new("watch", "archive-limit", $"1つのZIP内部一覧は{MaxArchiveEntries}件で打ち切ります", $"Each ZIP entry list is limited to {MaxArchiveEntries} entries", 10));
                break;
            }
            if (!context.TryVisitEntry()) break;

            if (depth > 0) analysis.NestedArchiveEntriesInspected++;
            string entryPath = entry.FullName.Replace('\\', '/');
            bool directoryEntry = entryPath.EndsWith("/", StringComparison.Ordinal);
            contentEntries.Add(entry);
            if (directoryEntry && entry.Length > 0) directoryData = true;
            if (entry.Length > SecurityPolicy.MaxArchiveDeclaredBytes - declaredBytes)
            {
                declaredBytes = SecurityPolicy.MaxArchiveDeclaredBytes + 1;
            }
            else
            {
                declaredBytes += entry.Length;
            }
            if (IsExtremeCompressionEntry(entry)) extremeRatio = true;

            if (entryPath.Length > MaxArchiveEntryNameChars)
            {
                oversizedName = true;
                continue;
            }
            string[] segments = entryPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (entryPath.StartsWith('/') || ArchiveDrivePathPattern.IsMatch(entryPath) || segments.Any(segment => segment == "..")) traversal = true;
            if (segments.Any(segment => segment.Contains(':'))) alternateStream = true;
            if (SecurityPolicy.ContainsDirectionalOrInvisibleControl(entryPath)) deceptiveName = true;
            string entryLeaf = Path.GetFileName(entryPath);
            string normalizedLeaf = entryLeaf.TrimEnd(' ', '.');
            if (!entryLeaf.Equals(normalizedLeaf, StringComparison.Ordinal)) normalizedName = true;
            if (HasDoubleExtension(entryLeaf)) doubleExtension = true;
            uint unixType = (unchecked((uint)entry.ExternalAttributes) >> 16) & 0xF000;
            if (unixType == 0xA000 || (((FileAttributes)entry.ExternalAttributes) & FileAttributes.ReparsePoint) != 0) linkEntry = true;
            string entryExtension = Path.GetExtension(normalizedLeaf);
            if (IsActiveContentExtension(entryExtension)) activeEntries++;
            if (entryPath.TrimEnd(' ', '.').EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase)) macro = true;
        }

        if (topLevel) analysis.ArchiveEntries = Math.Min(count, MaxArchiveEntries);
        if (traversal) AddIndicator(analysis, new("danger", "archive-traversal", "圧縮ファイルに展開先を逸脱するパスがあります", "The archive contains a path that can escape the extraction directory", 45));
        if (alternateStream) AddIndicator(analysis, new("danger", "archive-ads", "圧縮ファイル内に代替データストリーム形式の名前があります", "The archive contains a name that can target an alternate data stream", 40));
        if (linkEntry) AddIndicator(analysis, new("danger", "archive-link", "圧縮ファイル内にリンクまたは再解析ポイント形式の項目があります", "The archive contains a link or reparse-point entry", 40));
        if (deceptiveName) AddIndicator(analysis, new("watch", "archive-unicode-control", "圧縮ファイル内の名前に不可視制御文字があります", "An archive entry name contains an invisible control character", 25));
        if (doubleExtension) AddIndicator(analysis, new("danger", "archive-double-extension", "圧縮ファイル内に文書や画像を装う二重拡張子があります", "An archive entry uses a double extension to look like a document or image", 40));
        if (oversizedName) LimitInspection(analysis, InspectionLimit.Structure, new("watch", "archive-name-limit", "安全上限を超える長い項目名があります", "An archive entry name exceeds the safety limit", 15));
        if (normalizedName) AddIndicator(analysis, new("watch", "archive-windows-name-normalization", "Windowsで末尾の空白やドットが除かれる項目名があります", "An archive entry name loses trailing spaces or dots on Windows", 20));
        if (directoryData) AddIndicator(analysis, new("watch", "archive-directory-data", "ディレクトリ名のZIP項目に本文データがあります", "A directory-named ZIP entry contains body data", 20));
        if (extremeRatio || declaredBytes > SecurityPolicy.MaxArchiveDeclaredBytes)
        {
            context.MarkUnknown();
            LimitInspection(analysis, InspectionLimit.Content, new("danger", "archive-ratio", "展開後サイズまたは圧縮率が安全上限を超えています", "The declared expanded size or compression ratio exceeds the safety limit", 40));
        }
        if (macro) AddIndicator(analysis, new("watch", "office-macro", "Officeマクロを含みます", "The package contains an Office macro", 28));
        context.RecordActiveEntries(activeEntries);
        InspectArchiveEntryBodies(contentEntries, archiveStream, analysis, context, depth, logicalArchivePath);
    }

    private static OffsetReadStream OpenValidatedZipPayload(Stream stream, CancellationToken cancellationToken, out long prefixBytes)
    {
        prefixBytes = InferZipPayloadOffset(stream, cancellationToken);
        var payload = new OffsetReadStream(stream, prefixBytes);
        try
        {
            payload.Position = 0;
            ValidateArchiveCentralDirectory(payload, cancellationToken);
            payload.Position = 0;
            return payload;
        }
        catch
        {
            payload.Dispose();
            throw;
        }
    }

    private static bool BeginsWithZipPayload(Stream stream)
    {
        long originalPosition = stream.Position;
        try
        {
            if (stream.Length < sizeof(uint)) return false;
            Span<byte> signatureBytes = stackalloc byte[sizeof(uint)];
            stream.Position = 0;
            stream.ReadExactly(signatureBytes);
            uint signature = BinaryPrimitives.ReadUInt32LittleEndian(signatureBytes);
            return signature is 0x04034B50 or EndOfCentralDirectorySignature or Zip64EndOfCentralDirectorySignature;
        }
        finally
        {
            stream.Position = originalPosition;
        }
    }

    /// <summary>
    /// ZIP offsets are relative to the start of the ZIP payload. If bytes are prepended without rewriting
    /// those offsets, the physical central-directory start reveals the prefix length exactly. Working from
    /// the terminal record avoids a cheap evasion made from a long run of fake local-header signatures.
    /// </summary>
    private static long InferZipPayloadOffset(Stream stream, CancellationToken cancellationToken)
    {
        long originalPosition = stream.Position;
        try
        {
            long length = stream.Length;
            if (length < EndOfCentralDirectoryLength)
            {
                throw new InvalidDataException("The ZIP end record is missing.");
            }

            int tailLength = checked((int)Math.Min(length, EndOfCentralDirectoryLength + UInt16.MaxValue));
            byte[] tail = ArrayPool<byte>.Shared.Rent(tailLength);
            try
            {
                Span<byte> tailSpan = tail.AsSpan(0, tailLength);
                stream.Position = length - tailLength;
                stream.ReadExactly(tailSpan);
                int endIndex = FindUnambiguousEndOfCentralDirectory(tailSpan);
                if (endIndex < 0)
                {
                    throw new InvalidDataException("The ZIP end record is invalid.");
                }

                ReadOnlySpan<byte> endRecord = tailSpan.Slice(endIndex, EndOfCentralDirectoryLength);
                long endOffset = checked(length - tailLength + endIndex);
                ushort diskNumber = BinaryPrimitives.ReadUInt16LittleEndian(endRecord[4..]);
                ushort centralDirectoryDisk = BinaryPrimitives.ReadUInt16LittleEndian(endRecord[6..]);
                ushort entriesOnDisk = BinaryPrimitives.ReadUInt16LittleEndian(endRecord[8..]);
                ushort totalEntries = BinaryPrimitives.ReadUInt16LittleEndian(endRecord[10..]);
                uint centralDirectorySize = BinaryPrimitives.ReadUInt32LittleEndian(endRecord[12..]);
                uint centralDirectoryOffset = BinaryPrimitives.ReadUInt32LittleEndian(endRecord[16..]);

                bool zip64 = RequiresZip64ConsistentWithRuntime(
                    diskNumber,
                    centralDirectoryDisk,
                    entriesOnDisk,
                    totalEntries,
                    centralDirectorySize,
                    centralDirectoryOffset);
                if (zip64) return InferZip64PayloadOffset(stream, endOffset, cancellationToken);

                long physicalCentralStart = checked(endOffset - centralDirectorySize);
                long payloadOffset = checked(physicalCentralStart - centralDirectoryOffset);
                if (physicalCentralStart < 0 || payloadOffset < 0 || payloadOffset > endOffset)
                {
                    throw new InvalidDataException("The ZIP payload offset is inconsistent.");
                }
                return payloadOffset;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(tail);
            }
        }
        finally
        {
            stream.Position = originalPosition;
        }
    }

    private static long InferZip64PayloadOffset(
        Stream stream,
        long endOffset,
        CancellationToken cancellationToken)
    {
        const int locatorLength = 20;
        const int zip64HeaderLength = 12;
        if (endOffset < locatorLength + zip64HeaderLength)
        {
            throw new InvalidDataException("The ZIP64 terminal records are truncated.");
        }

        Span<byte> locator = stackalloc byte[locatorLength];
        long locatorOffset = endOffset - locatorLength;
        stream.Position = locatorOffset;
        stream.ReadExactly(locator);
        if (BinaryPrimitives.ReadUInt32LittleEndian(locator) != Zip64EndOfCentralDirectoryLocatorSignature ||
            BinaryPrimitives.ReadUInt32LittleEndian(locator[4..]) != 0 ||
            BinaryPrimitives.ReadUInt32LittleEndian(locator[16..]) != 1)
        {
            throw new InvalidDataException("Split or malformed ZIP64 archives are not accepted.");
        }

        ulong declaredOffsetValue = BinaryPrimitives.ReadUInt64LittleEndian(locator[8..]);
        if (declaredOffsetValue > Int64.MaxValue)
        {
            throw new InvalidDataException("The ZIP64 end record offset is unsupported.");
        }

        long searchStart = Math.Max(0, checked(locatorOffset - (MaxArchiveCentralDirectoryBytes + zip64HeaderLength)));
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ArchiveContentChunkBytes + zip64HeaderLength - 1);
        long position = searchStart;
        int overlap = 0;
        long physicalOffset = -1;
        try
        {
            while (position < locatorOffset)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int requested = checked((int)Math.Min(ArchiveContentChunkBytes, locatorOffset - position));
                stream.Position = position;
                int read = stream.Read(buffer, overlap, requested);
                if (read == 0)
                {
                    throw new InvalidDataException("The ZIP64 end record could not be read.");
                }

                int available = overlap + read;
                long bufferOffset = position - overlap;
                for (int index = 0; index <= available - zip64HeaderLength; index++)
                {
                    ReadOnlySpan<byte> candidate = buffer.AsSpan(index);
                    if (BinaryPrimitives.ReadUInt32LittleEndian(candidate) != Zip64EndOfCentralDirectorySignature) continue;
                    ulong recordSize = BinaryPrimitives.ReadUInt64LittleEndian(candidate[4..]);
                    if (recordSize < 44 || recordSize > MaxArchiveCentralDirectoryBytes) continue;

                    long candidateOffset = checked(bufferOffset + index);
                    if (checked(candidateOffset + zip64HeaderLength + (long)recordSize) != locatorOffset) continue;
                    if (physicalOffset >= 0)
                    {
                        throw new InvalidDataException("The ZIP64 end-record boundary is ambiguous.");
                    }
                    physicalOffset = candidateOffset;
                }

                overlap = Math.Min(zip64HeaderLength - 1, available);
                Buffer.BlockCopy(buffer, available - overlap, buffer, 0, overlap);
                position += read;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        if (physicalOffset < 0)
        {
            throw new InvalidDataException("The ZIP64 end record is missing or exceeds the safety limit.");
        }

        long payloadOffset = checked(physicalOffset - (long)declaredOffsetValue);
        if (payloadOffset < 0)
        {
            throw new InvalidDataException("The ZIP64 payload offset is inconsistent.");
        }
        return payloadOffset;
    }

    private static void InspectArchiveEntryBodies(
        IReadOnlyCollection<ZipArchiveEntry> entries,
        OffsetReadStream archiveStream,
        FileAnalysis analysis,
        ArchiveRecursionContext context,
        int depth,
        string logicalArchivePath)
    {
        if (entries.Count == 0) return;
        context.MarkEntryBodiesSeen();

        List<ZipArchiveEntry> orderedEntries = entries
            .OrderByDescending(ArchiveEntryPriority)
            .ThenBy(entry => entry.Length)
            .ThenBy(entry => entry.FullName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ArchiveContentChunkBytes + ArchiveContentOverlapBytes);
        char[] charBuffer = ArrayPool<char>.Shared.Rent(ArchiveContentChunkBytes + ArchiveContentOverlapBytes);
        bool readFailed = false;
        bool contentLimited = false;
        archiveStream.SetReadGuard(context.ThrowIfTimeExpired, ArchiveCompressedReadChunkBytes);

        try
        {
            for (int entryIndex = 0; entryIndex < orderedEntries.Count; entryIndex++)
            {
                ZipArchiveEntry entry = orderedEntries[entryIndex];
                context.ThrowIfTimeExpired();

                long remainingFileBytes = Math.Max(0, MaxArchiveContentBytesPerFile - analysis.StructuredContentScannedBytes);
                long remainingScanBytes = Math.Max(0, MaxArchiveContentBytesPerScan - context.Budget.BytesScanned);
                long entryLimit = Math.Min(MaxArchiveContentBytesPerEntry, Math.Min(remainingFileBytes, remainingScanBytes));
                if (entryLimit == 0)
                {
                    ReportUnexaminedArchiveEntries(orderedEntries, entryIndex, logicalArchivePath, analysis, context);
                    contentLimited = true;
                    break;
                }

                if (IsExtremeCompressionEntry(entry))
                {
                    context.MarkUnknown();
                    contentLimited = true;
                    continue;
                }

                long entryScanned = 0;
                int overlap = 0;
                var nestedProbe = new NestedContainerProbe();
                bool reachedEof = false;
                bool entryReadFailed = false;
                string entryExtension = GetArchiveEntryExtension(entry.FullName);
                string logicalEntryPath = BuildArchiveEntryPath(logicalArchivePath, entry.FullName);
                using var nestedCapture = new NestedArchiveCapture(MaxNestedArchiveBytes);
                try
                {
                    using Stream declaredBody = entry.Open();
                    using Stream entryStream = OpenPastDeclaredSize(entry, declaredBody, archiveStream, out bool endIsProven);
                    if (!endIsProven)
                    {
                        context.MarkUnknown();
                        readFailed = true;
                    }
                    while (true)
                    {
                        context.ThrowIfTimeExpired();

                        long entryRemaining = entryLimit - entryScanned;
                        if (entryRemaining <= 0)
                        {
                            long remainingFileProbe = MaxArchiveContentBytesPerFile - analysis.StructuredContentScannedBytes;
                            long remainingScanProbe = MaxArchiveContentBytesPerScan - context.Budget.BytesScanned;
                            if (remainingFileProbe <= 0 || remainingScanProbe <= 0) break;

                            int probe = entryStream.ReadByte();
                            if (probe < 0)
                            {
                                reachedEof = true;
                            }
                            else
                            {
                                buffer[overlap] = (byte)probe;
                                overlap = ProcessArchiveEntryChunk(
                                    buffer,
                                    charBuffer,
                                    overlap,
                                    1,
                                    entryExtension,
                                    logicalEntryPath,
                                    analysis,
                                    context,
                                    nestedCapture,
                                    ref entryScanned,
                                    ref nestedProbe);
                            }
                            break;
                        }

                        int requested = (int)Math.Min(ArchiveContentChunkBytes, entryRemaining);
                        int read = entryStream.Read(buffer, overlap, requested);
                        if (read == 0)
                        {
                            reachedEof = true;
                            break;
                        }

                        overlap = ProcessArchiveEntryChunk(
                            buffer,
                            charBuffer,
                            overlap,
                            read,
                            entryExtension,
                            logicalEntryPath,
                            analysis,
                            context,
                            nestedCapture,
                            ref entryScanned,
                            ref nestedProbe);
                    }
                }
                catch (ArchiveContentTimeLimitException)
                {
                    context.ReportTimeLimit();
                    return;
                }
                catch (Exception exception) when (exception is InvalidDataException or IOException or NotSupportedException)
                {
                    entryReadFailed = true;
                    readFailed = true;
                }

                if (entry.FullName.Replace('\\', '/').EndsWith("/", StringComparison.Ordinal) && entryScanned > 0)
                {
                    AddIndicator(analysis, new("watch", "archive-directory-data", "ディレクトリ名のZIP項目に本文データがあります", "A directory-named ZIP entry contains body data", 20));
                }

                if (entryReadFailed)
                {
                    context.MarkUnknown();
                    contentLimited = true;
                    continue;
                }

                if (entryScanned > entry.Length || (reachedEof && entryScanned != entry.Length))
                {
                    LimitInspection(analysis, InspectionLimit.Structure, new("danger", "archive-entry-size-mismatch", "ZIP項目の実読取サイズが中央ディレクトリの宣言と一致しません", "A ZIP entry's observed body size does not match its central-directory declaration", 35));
                }
                if (!reachedEof)
                {
                    context.MarkUnknown();
                    contentLimited = true;
                    if (ZipPackageExtensions.Contains(entryExtension) || nestedProbe.PotentialZip)
                    {
                        MarkNestedArchiveLimited(analysis, context, "nested-archive-buffer-limit", logicalEntryPath,
                            "入れ子ZIPを完全に読み取れず、内部解析を開始できませんでした",
                            "A nested ZIP could not be read completely, so its internal inspection did not start");
                    }
                    continue;
                }

                bool zipCandidate = ZipPackageExtensions.Contains(entryExtension) || nestedProbe.ZipDetected;
                bool unsupportedContent = nestedProbe.OtherHeaderSeen ||
                    (IsUnsupportedNestedContainerExtension(entryExtension) && !zipCandidate);
                if (unsupportedContent)
                {
                    context.MarkUnknown();
                    LimitInspection(analysis, InspectionLimit.Structure, new("watch", "nested-archive-unopened", "ZIP内部に未対応の書庫・イメージ形式があり、その中身は未確認です", "A ZIP entry contains an unsupported archive or image format whose contents remain unchecked", 15));
                }

                if (zipCandidate)
                {
                    if (nestedCapture.IsTruncated)
                    {
                        MarkNestedArchiveLimited(analysis, context, "nested-archive-buffer-limit", logicalEntryPath,
                            $"入れ子ZIPは1件{FileAnalysis.FormatSize(MaxNestedArchiveBytes)}までメモリ内で解析します",
                            $"A nested ZIP is inspected in memory up to {FileAnalysis.FormatSize(MaxNestedArchiveBytes)}");
                    }
                    else
                    {
                        TryInspectNestedArchive(nestedCapture, analysis, context, depth + 1, logicalEntryPath);
                    }
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            context.MarkUnknown();
            MarkArchiveContentLimited(analysis, "archive-regex-time-limit", "ZIP内部本文の能力語照合が時間上限に達しました", "ZIP entry capability matching reached its time limit");
            return;
        }
        finally
        {
            archiveStream.ClearReadGuard();
            ArrayPool<char>.Shared.Return(charBuffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }

        if (readFailed)
        {
            MarkArchiveContentLimited(analysis, "archive-entry-read-error", "ZIP内部の一部を安全に読み取れませんでした", "One or more ZIP entries could not be read safely");
        }
        if (contentLimited)
        {
            if (context.Budget.BytesScanned >= MaxArchiveContentBytesPerScan)
            {
                MarkArchiveContentLimited(
                    analysis,
                    "archive-content-budget",
                    $"ZIP内部本文の走査は1回{FileAnalysis.FormatSize(MaxArchiveContentBytesPerScan)}までです",
                    $"ZIP entry-content scanning is limited to {FileAnalysis.FormatSize(MaxArchiveContentBytesPerScan)} per inspection");
            }
            else
            {
                MarkArchiveContentLimited(
                    analysis,
                    "archive-content-limit",
                    $"ZIP内部本文は1項目{FileAnalysis.FormatSize(MaxArchiveContentBytesPerEntry)}、1ファイル{FileAnalysis.FormatSize(MaxArchiveContentBytesPerFile)}まで走査します",
                    $"ZIP entry-content scanning is limited to {FileAnalysis.FormatSize(MaxArchiveContentBytesPerEntry)} per entry and {FileAnalysis.FormatSize(MaxArchiveContentBytesPerFile)} per file");
            }
        }
    }

    /// <summary>
    /// Opens a body up to its real end. The runtime stops at the declared size without an error, for deflated
    /// bodies always and for stored ones since 10.0.16, so a declaration that is too small would hide the rest.
    /// Only the runtime can decode Deflate64: its output is still inspected, but the real end stays unproven.
    /// </summary>
    private static Stream OpenPastDeclaredSize(
        ZipArchiveEntry entry,
        Stream declaredBody,
        OffsetReadStream archiveStream,
        out bool endIsProven)
    {
        // Opening an entry leaves the archive at the first byte behind its local header.
        long bodyOffset = archiveStream.Position;
        endIsProven = true;
        if (declaredBody is DeflateStream deflated)
        {
            return new DeflateStream(deflated.BaseStream, CompressionMode.Decompress);
        }

        try
        {
            // A stored body knows its length. A decoder does not.
            _ = declaredBody.Length;
        }
        catch (NotSupportedException)
        {
            endIsProven = false;
            return declaredBody;
        }

        return entry.CompressedLength == entry.Length
            ? declaredBody
            : new OffsetReadStream(archiveStream, bodyOffset, entry.CompressedLength) { Position = 0 };
    }

    /// <summary>
    /// A byte budget can stop before this layer's remaining bodies are opened. Keep that tail visible:
    /// metadata already tells us how many entries remain and which names openly declare active content or
    /// another container, while disguised content is still possible in every unread body.
    /// </summary>
    private static void ReportUnexaminedArchiveEntries(
        IReadOnlyList<ZipArchiveEntry> orderedEntries,
        int firstUnexaminedIndex,
        string logicalArchivePath,
        FileAnalysis analysis,
        ArchiveRecursionContext context)
    {
        int remainingEntries = orderedEntries.Count - firstUnexaminedIndex;
        int namedActiveEntries = 0;
        int namedContainers = 0;
        for (int index = firstUnexaminedIndex; index < orderedEntries.Count; index++)
        {
            string extension = GetArchiveEntryExtension(orderedEntries[index].FullName);
            if (IsActiveContentExtension(extension))
            {
                namedActiveEntries++;
            }
            if (ZipPackageExtensions.Contains(extension) || IsUnsupportedNestedContainerExtension(extension))
            {
                namedContainers++;
            }
        }

        analysis.ArchiveBudgetTailEntryBodies = SaturatingAddCount(analysis.ArchiveBudgetTailEntryBodies, remainingEntries);
        analysis.ArchiveBudgetTailActiveEntries = SaturatingAddCount(analysis.ArchiveBudgetTailActiveEntries, namedActiveEntries);
        analysis.ArchiveBudgetTailContainerEntries = SaturatingAddCount(analysis.ArchiveBudgetTailContainerEntries, namedContainers);

        string safeArchivePath = String.IsNullOrEmpty(logicalArchivePath)
            ? String.Empty
            : SecurityPolicy.SanitizeText(logicalArchivePath, 512);
        string japaneseScope = String.IsNullOrEmpty(safeArchivePath) ? "このZIP層" : $"入れ子ZIP「{safeArchivePath}」";
        string englishScope = String.IsNullOrEmpty(safeArchivePath) ? "this ZIP layer" : $"nested ZIP '{safeArchivePath}'";
        List<string> japaneseKinds = [];
        List<string> englishKinds = [];
        if (namedActiveEntries > 0)
        {
            japaneseKinds.Add($"アクティブコンテンツ名{namedActiveEntries}件");
            englishKinds.Add($"{namedActiveEntries} active-content-named entr{(namedActiveEntries == 1 ? "y" : "ies")}");
        }
        if (namedContainers > 0)
        {
            japaneseKinds.Add($"書庫・イメージ名{namedContainers}件");
            englishKinds.Add($"{namedContainers} container-named entr{(namedContainers == 1 ? "y" : "ies")}");
        }
        string japaneseEvidence = japaneseKinds.Count == 0 ? String.Empty : $"（{String.Join("、", japaneseKinds)}を含む）";
        string englishEvidence = englishKinds.Count == 0 ? String.Empty : $", including {String.Join(" and ", englishKinds)}";

        context.MarkUnknown();
        LimitInspection(analysis, InspectionLimit.Content | InspectionLimit.Structure, new(
            "watch",
            "archive-entry-bodies-unexamined",
            $"本文予算を使い切り、{japaneseScope}の残り{remainingEntries}項目{japaneseEvidence}は未確認です",
            $"The content budget ended before {remainingEntries} remaining entr{(remainingEntries == 1 ? "y" : "ies")} in {englishScope} could be examined{englishEvidence}",
            15));
    }

    private static int SaturatingAddCount(int left, int right) =>
        right > Int32.MaxValue - left ? Int32.MaxValue : left + right;

    private static int ProcessArchiveEntryChunk(
        byte[] buffer,
        char[] charBuffer,
        int overlap,
        int read,
        string entryExtension,
        string logicalEntryPath,
        FileAnalysis analysis,
        ArchiveRecursionContext context,
        NestedArchiveCapture nestedCapture,
        ref long entryScanned,
        ref NestedContainerProbe nestedProbe)
    {
        long chunkStart = Math.Max(0, entryScanned - overlap);
        nestedCapture.Append(buffer.AsSpan(overlap, read));
        entryScanned += read;
        analysis.ArchiveContentScannedBytes += read;
        context.Budget.BytesScanned += read;
        int available = overlap + read;
        UpdateNestedContainerProbe(buffer.AsSpan(0, available), chunkStart, ref nestedProbe);
        if (nestedProbe.ActivePayloadSeen && !IsActiveContentExtension(entryExtension))
        {
            LimitInspection(analysis, InspectionLimit.Structure, new("danger", "archive-entry-active-payload", "ZIP項目名に表れない実行形式の本文がありますが、その構造や署名は解析していません", "A ZIP entry body contains an executable format not revealed by its name; its structure and signature were not parsed", 30));
        }
        MatchArchiveCapabilityChunk(
            buffer.AsSpan(0, available),
            charBuffer,
            logicalEntryPath,
            context,
            analysis,
            entryExtension);
        int nextOverlap = Math.Min(ArchiveContentOverlapBytes, available);
        Buffer.BlockCopy(buffer, available - nextOverlap, buffer, 0, nextOverlap);
        return nextOverlap;
    }

    private static void MatchArchiveCapabilityChunk(
        ReadOnlySpan<byte> chunk,
        char[] charBuffer,
        string logicalEntryPath,
        ArchiveRecursionContext context,
        FileAnalysis analysis,
        string extension)
    {
        if (chunk.IsEmpty || chunk.IndexOfAnyExcept((byte)0) < 0) return;

        bool fullWeight = ScriptExtensions.Contains(extension) || extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase);
        bool checkPdf = !context.PdfActiveMatched && extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase);
        string? safeEntryName = null;

        int asciiLength = Encoding.Latin1.GetChars(chunk, charBuffer);
        ReadOnlySpan<char> ascii = charBuffer.AsSpan(0, asciiLength);
        MatchArchiveCapabilitiesOnSpan(ascii, isLatin1: true, logicalEntryPath, context, analysis, fullWeight, ref safeEntryName);

        if (checkPdf && ascii.ContainsAny(PdfActiveAnchors) && PdfActivePattern.IsMatch(ascii))
        {
            context.PdfActiveMatched = true;
            safeEntryName ??= SecurityPolicy.SanitizeText(logicalEntryPath, 512);
            AddIndicator(analysis, new("watch", "archive-entry-pdf-active-action", $"ZIP内のPDF「{safeEntryName}」にJavaScriptまたは自動起動アクションの兆候があります", $"PDF archive entry '{safeEntryName}' contains an indicator of JavaScript or an automatic launch action", 28));
        }

        if (chunk.IndexOf((byte)0) < 0) return;

        int evenUnicodeBytes = chunk.Length & ~1;
        if (evenUnicodeBytes >= 2)
        {
            int evenLength = Encoding.Unicode.GetChars(chunk[..evenUnicodeBytes], charBuffer);
            MatchArchiveCapabilitiesOnSpan(charBuffer.AsSpan(0, evenLength), isLatin1: false, logicalEntryPath, context, analysis, fullWeight, ref safeEntryName);
        }

        int oddUnicodeBytes = (chunk.Length - 1) & ~1;
        if (oddUnicodeBytes >= 2)
        {
            int oddLength = Encoding.Unicode.GetChars(chunk.Slice(1, oddUnicodeBytes), charBuffer);
            MatchArchiveCapabilitiesOnSpan(charBuffer.AsSpan(0, oddLength), isLatin1: false, logicalEntryPath, context, analysis, fullWeight, ref safeEntryName);
        }
    }

    private static void MatchArchiveCapabilitiesOnSpan(
        ReadOnlySpan<char> span,
        bool isLatin1,
        string logicalEntryPath,
        ArchiveRecursionContext context,
        FileAnalysis analysis,
        bool fullWeight,
        ref string? safeEntryName)
    {
        bool hasExoticCaseFold = !isLatin1 && span.ContainsAny(ExoticCaseFoldChars);
        if (!hasExoticCaseFold && !ContainsAnyCapabilityAnchor(span)) return;

        foreach (CapabilityRule capability in CapabilityPatterns)
        {
            int score = fullWeight ? capability.Score : Math.Max(4, capability.Score / 2);
            if (context.MatchedCapabilityScores.TryGetValue(capability.Code, out int previousScore) && previousScore >= score) continue;
            if (!hasExoticCaseFold && !span.ContainsAny(capability.Anchors)) continue;
            if (!capability.Pattern.IsMatch(span)) continue;

            context.MatchedCapabilityScores[capability.Code] = score;
            safeEntryName ??= SecurityPolicy.SanitizeText(logicalEntryPath, 512);
            string indicatorCode = "archive-entry-" + capability.Code;
            analysis.Indicators.RemoveAll(indicator => indicator.Code.Equals(indicatorCode, StringComparison.OrdinalIgnoreCase));
            AddIndicator(analysis, new(
                score >= 30 ? "danger" : "watch",
                indicatorCode,
                fullWeight
                    ? $"ZIP内の「{safeEntryName}」: {capability.Ja}"
                    : $"ZIP内のバイナリ項目「{safeEntryName}」に「{capability.Ja}」と関連する文字列があります",
                fullWeight
                    ? $"Archive entry '{safeEntryName}': {capability.En}"
                    : $"Binary archive entry '{safeEntryName}' contains text associated with: {capability.En}",
                score));
        }
    }

    private static void TryInspectNestedArchive(
        NestedArchiveCapture capture,
        FileAnalysis analysis,
        ArchiveRecursionContext context,
        int depth,
        string logicalEntryPath)
    {
        if (!context.TryReserveNestedArchive(depth, capture.Length, logicalEntryPath)) return;

        try
        {
            using Stream nestedStream = capture.OpenRead();
            InspectZipPayload(nestedStream, analysis, context, depth, logicalEntryPath, topLevel: false);
        }
        catch (ArchiveContentTimeLimitException)
        {
            context.ReportTimeLimit();
        }
        catch (ArchiveSafetyLimitException)
        {
            MarkNestedArchiveLimited(analysis, context, "nested-archive-directory-limit", logicalEntryPath,
                "入れ子ZIPの中央ディレクトリが安全上限を超えました",
                "A nested ZIP central directory exceeded the safety boundary");
        }
        catch (Exception exception) when (exception is InvalidDataException or OverflowException)
        {
            MarkNestedArchiveLimited(analysis, context, "invalid-nested-archive", logicalEntryPath,
                "入れ子ZIPを正常なZIP形式として読み取れませんでした",
                "A nested ZIP could not be read as a valid ZIP archive");
        }
        catch (Exception exception) when (exception is IOException or NotSupportedException)
        {
            MarkNestedArchiveLimited(analysis, context, "nested-archive-read-error", logicalEntryPath,
                "入れ子ZIPの内部確認を完了できませんでした",
                "Nested ZIP inspection could not be completed");
        }
    }

    private static void MarkNestedArchiveLimited(
        FileAnalysis analysis,
        ArchiveRecursionContext context,
        string code,
        string logicalEntryPath,
        string japanese,
        string english)
    {
        context.MarkUnknown();
        string safePath = SecurityPolicy.SanitizeText(logicalEntryPath, 512);
        LimitInspection(analysis, InspectionLimit.Structure, new("watch", code, $"{japanese}: 「{safePath}」", $"{english}: '{safePath}'", 15));
    }

    private static string BuildArchiveEntryPath(string logicalArchivePath, string entryName)
    {
        string normalizedEntry = entryName.Replace('\\', '/');
        return String.IsNullOrEmpty(logicalArchivePath)
            ? normalizedEntry
            : logicalArchivePath + "!" + normalizedEntry;
    }

    private static int ArchiveEntryPriority(ZipArchiveEntry entry)
    {
        string extension = GetArchiveEntryExtension(entry.FullName);
        if (ZipPackageExtensions.Contains(extension)) return 3;
        if (IsActiveContentExtension(extension) || extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase)) return 2;
        return TextPriorityExtensions.Contains(extension) ? 1 : 0;
    }

    private static bool IsUnsupportedNestedContainerExtension(string extension) =>
        UnsupportedNestedContainerExtensions.Contains(extension);

    private static string GetArchiveEntryExtension(string entryPath) =>
        Path.GetExtension(Path.GetFileName(entryPath.Replace('\\', '/')).TrimEnd(' ', '.'));

    private static bool HasDoubleExtension(string name)
    {
        string leaf = Path.GetFileName(name.Replace('\\', '/'));
        return DoubleExtensionPattern.IsMatch(leaf) || DoubleExtensionPattern.IsMatch(leaf.TrimEnd(' ', '.'));
    }

    private static void UpdateNestedContainerProbe(
        ReadOnlySpan<byte> bytes,
        long chunkStart,
        ref NestedContainerProbe probe)
    {
        if (!probe.ZipHeaderSeen) probe.ZipHeaderSeen = ContainsSignature(bytes, 0x04034B50);
        if (!probe.ZipEndSeen) probe.ZipEndSeen = ContainsSignature(bytes, EndOfCentralDirectorySignature);
        if (!probe.ActivePayloadSeen) probe.ActivePayloadSeen = ContainsSignatureInAbsoluteWindow(bytes, chunkStart, [0x4D, 0x5A], 0, 64);
        if (!probe.OtherHeaderSeen)
        {
            probe.OtherHeaderSeen =
                ContainsSignatureInAbsoluteWindow(bytes, chunkStart, [0x52, 0x61, 0x72, 0x21], 0, 64) ||
                ContainsSignatureInAbsoluteWindow(bytes, chunkStart, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], 0, 64) ||
                ContainsSignatureInAbsoluteWindow(bytes, chunkStart, [0x1F, 0x8B], 0, 64) ||
                ContainsSignatureInAbsoluteWindow(bytes, chunkStart, [0x4D, 0x53, 0x43, 0x46], 0, 64) ||
                ContainsSignatureInAbsoluteWindow(bytes, chunkStart, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], 0, 64) ||
                ContainsSignatureInAbsoluteWindow(bytes, chunkStart, "CD001"u8, 0x8001, 0x8001 + 64);
        }
    }

    private static bool ContainsSignatureInAbsoluteWindow(
        ReadOnlySpan<byte> bytes,
        long chunkStart,
        ReadOnlySpan<byte> signature,
        long minimumOffset,
        long maximumOffset)
    {
        long first = Math.Max(0, minimumOffset - chunkStart);
        long last = Math.Min(bytes.Length - signature.Length, maximumOffset - chunkStart);
        if (first > last) return false;
        for (long index = first; index <= last; index++)
        {
            if (bytes.Slice(checked((int)index), signature.Length).SequenceEqual(signature)) return true;
        }
        return false;
    }

    private static bool IsExtremeCompressionEntry(ZipArchiveEntry entry) =>
        entry.Length > 100L * 1024 * 1024 && entry.Length / Math.Max(1d, entry.CompressedLength) > 1000d;

    private static void MarkArchiveContentLimited(FileAnalysis analysis, string code, string japanese, string english)
    {
        LimitInspection(analysis, InspectionLimit.Content, new("watch", code, japanese, english, 10));
    }

    private static void ValidateArchiveCentralDirectory(Stream stream, CancellationToken cancellationToken)
    {
        if (!stream.CanRead || !stream.CanSeek)
        {
            throw new InvalidDataException("ZIP preflight requires a readable, seekable stream.");
        }

        long originalPosition = stream.Position;
        try
        {
            long length = stream.Length;
            if (length < EndOfCentralDirectoryLength)
            {
                throw new InvalidDataException("The ZIP end record is missing.");
            }

            int tailLength = checked((int)Math.Min(length, EndOfCentralDirectoryLength + UInt16.MaxValue));
            byte[] tail = ArrayPool<byte>.Shared.Rent(tailLength);
            long endOffset;
            ushort diskNumber;
            ushort centralDirectoryDisk;
            ushort entriesOnDisk16;
            ushort totalEntries16;
            uint centralDirectorySize32;
            uint centralDirectoryOffset32;
            try
            {
                Span<byte> tailSpan = tail.AsSpan(0, tailLength);
                stream.Position = length - tailLength;
                stream.ReadExactly(tailSpan);

                int endIndex = FindUnambiguousEndOfCentralDirectory(tailSpan);
                if (endIndex < 0)
                {
                    throw new InvalidDataException("The ZIP end record is invalid.");
                }

                ReadOnlySpan<byte> endRecord = tailSpan.Slice(endIndex, EndOfCentralDirectoryLength);
                endOffset = checked(length - tailLength + endIndex);
                diskNumber = BinaryPrimitives.ReadUInt16LittleEndian(endRecord[4..]);
                centralDirectoryDisk = BinaryPrimitives.ReadUInt16LittleEndian(endRecord[6..]);
                entriesOnDisk16 = BinaryPrimitives.ReadUInt16LittleEndian(endRecord[8..]);
                totalEntries16 = BinaryPrimitives.ReadUInt16LittleEndian(endRecord[10..]);
                centralDirectorySize32 = BinaryPrimitives.ReadUInt32LittleEndian(endRecord[12..]);
                centralDirectoryOffset32 = BinaryPrimitives.ReadUInt32LittleEndian(endRecord[16..]);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(tail);
            }

            bool requiresZip64 = RequiresZip64ConsistentWithRuntime(
                diskNumber,
                centralDirectoryDisk,
                entriesOnDisk16,
                totalEntries16,
                centralDirectorySize32,
                centralDirectoryOffset32);

            ulong entryCount;
            ulong centralDirectorySize;
            ulong centralDirectoryOffset;
            long directoryTerminalOffset = endOffset;
            if (requiresZip64)
            {
                ReadZip64DirectoryMetadata(
                    stream,
                    endOffset,
                    out entryCount,
                    out centralDirectorySize,
                    out centralDirectoryOffset,
                    out directoryTerminalOffset);
            }
            else
            {
                entryCount = totalEntries16;
                centralDirectorySize = centralDirectorySize32;
                centralDirectoryOffset = centralDirectoryOffset32;
            }

            if (entryCount > MaxArchiveEntries || centralDirectorySize > MaxArchiveCentralDirectoryBytes)
            {
                throw new ArchiveSafetyLimitException();
            }
            if (centralDirectoryOffset > Int64.MaxValue || centralDirectorySize > Int64.MaxValue)
            {
                throw new InvalidDataException("The ZIP central directory exceeds supported offsets.");
            }

            long centralStart = checked((long)centralDirectoryOffset);
            long centralEnd = checked(centralStart + (long)centralDirectorySize);
            if (centralStart < 0 || centralEnd != directoryTerminalOffset || (entryCount == 0 && centralStart != 0))
            {
                throw new InvalidDataException("The ZIP central-directory boundary is ambiguous or inconsistent.");
            }

            ValidateCentralDirectoryRecords(stream, centralStart, centralEnd, checked((int)entryCount), cancellationToken);
        }
        finally
        {
            stream.Position = originalPosition;
        }
    }

    private static bool RequiresZip64ConsistentWithRuntime(
        ushort diskNumber,
        ushort centralDirectoryDisk,
        ushort entriesOnDisk,
        ushort totalEntries,
        uint centralDirectorySize,
        uint centralDirectoryOffset)
    {
        if (diskNumber != centralDirectoryDisk || entriesOnDisk != totalEntries)
        {
            throw new InvalidDataException("Split ZIP archives are not accepted.");
        }

        // Match System.IO.Compression.ZipArchive's ZIP64 trigger so preflight and ZipArchive never
        // diverge on whether to consult the ZIP64 end record.
        bool runtimeUsesZip64 =
            diskNumber == UInt16.MaxValue ||
            entriesOnDisk == UInt16.MaxValue ||
            centralDirectoryOffset == UInt32.MaxValue;

        bool anyZip64Sentinel =
            runtimeUsesZip64 ||
            centralDirectoryDisk == UInt16.MaxValue ||
            totalEntries == UInt16.MaxValue ||
            centralDirectorySize == UInt32.MaxValue;

        if (anyZip64Sentinel && !runtimeUsesZip64)
        {
            throw new InvalidDataException("Ambiguous ZIP64 sentinel layout is not accepted.");
        }

        if (diskNumber != 0 && (!runtimeUsesZip64 || diskNumber != UInt16.MaxValue))
        {
            throw new InvalidDataException("Split ZIP archives are not accepted.");
        }

        return runtimeUsesZip64;
    }

    private static int FindUnambiguousEndOfCentralDirectory(ReadOnlySpan<byte> tail)
    {
        int rightmostSignature = -1;
        int match = -1;
        for (int index = tail.Length - EndOfCentralDirectoryLength; index >= 0; index--)
        {
            ReadOnlySpan<byte> candidate = tail[index..];
            if (BinaryPrimitives.ReadUInt32LittleEndian(candidate) != EndOfCentralDirectorySignature) continue;
            if (rightmostSignature < 0)
            {
                rightmostSignature = index;
            }
            ushort commentLength = BinaryPrimitives.ReadUInt16LittleEndian(candidate[20..]);
            if (index + EndOfCentralDirectoryLength + commentLength != tail.Length) continue;
            if (match >= 0) return -1;
            match = index;
        }

        if (match < 0 || rightmostSignature != match) return -1;
        if (ContainsSignature(tail[(match + EndOfCentralDirectoryLength)..], EndOfCentralDirectorySignature))
        {
            return -1;
        }

        return match;
    }

    private static void ReadZip64DirectoryMetadata(
        Stream stream,
        long endOffset,
        out ulong entryCount,
        out ulong centralDirectorySize,
        out ulong centralDirectoryOffset,
        out long zip64EndOffset)
    {
        const int locatorLength = 20;
        const int fixedZip64EndLength = 56;
        if (endOffset < locatorLength)
        {
            throw new InvalidDataException("The ZIP64 locator is missing.");
        }

        Span<byte> locator = stackalloc byte[locatorLength];
        stream.Position = endOffset - locatorLength;
        stream.ReadExactly(locator);
        if (BinaryPrimitives.ReadUInt32LittleEndian(locator) != Zip64EndOfCentralDirectoryLocatorSignature ||
            BinaryPrimitives.ReadUInt32LittleEndian(locator[4..]) != 0 ||
            BinaryPrimitives.ReadUInt32LittleEndian(locator[16..]) != 1)
        {
            throw new InvalidDataException("Split or malformed ZIP64 archives are not accepted.");
        }

        ulong zip64OffsetValue = BinaryPrimitives.ReadUInt64LittleEndian(locator[8..]);
        if (zip64OffsetValue > Int64.MaxValue)
        {
            throw new InvalidDataException("The ZIP64 end record offset is unsupported.");
        }
        zip64EndOffset = checked((long)zip64OffsetValue);
        if (zip64EndOffset < 0 || zip64EndOffset > endOffset - locatorLength - fixedZip64EndLength)
        {
            throw new InvalidDataException("The ZIP64 end record points outside the archive.");
        }

        Span<byte> zip64End = stackalloc byte[fixedZip64EndLength];
        stream.Position = zip64EndOffset;
        stream.ReadExactly(zip64End);
        ulong zip64RecordSize = BinaryPrimitives.ReadUInt64LittleEndian(zip64End[4..]);
        if (BinaryPrimitives.ReadUInt32LittleEndian(zip64End) != Zip64EndOfCentralDirectorySignature ||
            zip64RecordSize < 44 || zip64RecordSize > MaxArchiveCentralDirectoryBytes ||
            checked(zip64EndOffset + 12 + (long)zip64RecordSize) != endOffset - locatorLength ||
            BinaryPrimitives.ReadUInt32LittleEndian(zip64End[16..]) != 0 ||
            BinaryPrimitives.ReadUInt32LittleEndian(zip64End[20..]) != 0)
        {
            throw new InvalidDataException("The ZIP64 end record is malformed or unsupported.");
        }

        ulong entriesOnDisk = BinaryPrimitives.ReadUInt64LittleEndian(zip64End[24..]);
        entryCount = BinaryPrimitives.ReadUInt64LittleEndian(zip64End[32..]);
        if (entriesOnDisk != entryCount)
        {
            throw new InvalidDataException("Split ZIP64 archives are not accepted.");
        }
        centralDirectorySize = BinaryPrimitives.ReadUInt64LittleEndian(zip64End[40..]);
        centralDirectoryOffset = BinaryPrimitives.ReadUInt64LittleEndian(zip64End[48..]);
    }

    private static void ValidateCentralDirectoryRecords(
        Stream stream,
        long centralStart,
        long centralEnd,
        int expectedEntries,
        CancellationToken cancellationToken)
    {
        const int fixedHeaderLength = 46;
        stream.Position = centralStart;
        Span<byte> header = stackalloc byte[fixedHeaderLength];
        for (int entryIndex = 0; entryIndex < expectedEntries; entryIndex++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (centralEnd - stream.Position < fixedHeaderLength)
            {
                throw new InvalidDataException("A ZIP central-directory header is truncated.");
            }

            stream.ReadExactly(header);
            if (BinaryPrimitives.ReadUInt32LittleEndian(header) != CentralDirectoryHeaderSignature)
            {
                throw new InvalidDataException("A ZIP central-directory header signature is invalid.");
            }

            ushort nameLength = BinaryPrimitives.ReadUInt16LittleEndian(header[28..]);
            ushort extraLength = BinaryPrimitives.ReadUInt16LittleEndian(header[30..]);
            ushort commentLength = BinaryPrimitives.ReadUInt16LittleEndian(header[32..]);
            if (nameLength > MaxArchiveEntryNameBytes)
            {
                throw new ArchiveSafetyLimitException();
            }

            long variableLength = checked((long)nameLength + extraLength + commentLength);
            if (variableLength > centralEnd - stream.Position)
            {
                throw new InvalidDataException("A ZIP central-directory entry exceeds its declared boundary.");
            }
            stream.Position = checked(stream.Position + variableLength);
        }

        if (stream.Position < centralEnd)
        {
            const int digitalSignatureHeaderLength = 6;
            if (centralEnd - stream.Position < digitalSignatureHeaderLength)
            {
                throw new InvalidDataException("The ZIP central-directory trailer is invalid.");
            }
            Span<byte> signatureHeader = stackalloc byte[digitalSignatureHeaderLength];
            stream.ReadExactly(signatureHeader);
            ushort signatureLength = BinaryPrimitives.ReadUInt16LittleEndian(signatureHeader[4..]);
            if (BinaryPrimitives.ReadUInt32LittleEndian(signatureHeader) != CentralDirectoryDigitalSignature ||
                signatureLength != centralEnd - stream.Position)
            {
                throw new InvalidDataException("The ZIP central-directory trailer is unsupported.");
            }
            stream.Position = centralEnd;
        }

        if (stream.Position != centralEnd)
        {
            throw new InvalidDataException("The ZIP central-directory size is inconsistent.");
        }
    }

    internal static bool IsArchiveStructureWithinLimits(Stream stream)
    {
        try
        {
            ValidateArchiveCentralDirectory(stream, CancellationToken.None);
            return true;
        }
        catch (Exception exception) when (exception is InvalidDataException or ArchiveSafetyLimitException or OverflowException)
        {
            return false;
        }
    }

    private static void ValidateFilesUnchanged(IEnumerable<FileAnalysis> files)
    {
        foreach (FileAnalysis analysis in files)
        {
            if (analysis.ObservedLength < 0) continue;
            try
            {
                using FileStream stream = SecureFileReader.OpenRead(analysis.FullPath);
                SecureFileSnapshot snapshot = SecureFileReader.GetSnapshot(stream.SafeFileHandle);
                if (snapshot.Length != analysis.ObservedLength ||
                    snapshot.LastWriteFileTime != analysis.ObservedLastWriteFileTime ||
                    snapshot.Identity != analysis.ObservedIdentity)
                {
                    MarkChangedDuringScan(analysis);
                }
            }
            catch (Exception exception) when (IsExpectedFileFailure(exception))
            {
                MarkChangedDuringScan(analysis);
            }
        }
    }

    private static void ValidateDirectoriesUnchanged(IEnumerable<DirectoryObservation> directories, ScanResult result)
    {
        foreach (DirectoryObservation observation in directories)
        {
            try
            {
                using SafeFileHandle handle = SecureFileReader.OpenDirectoryGuard(observation.Path);
                if (SecureFileReader.GetSnapshot(handle) != observation.Snapshot)
                {
                    MarkTraversalPartial(result, "A directory changed after enumeration, so the folder result is incomplete.");
                }
            }
            catch (Exception exception) when (IsExpectedFileFailure(exception))
            {
                MarkTraversalPartial(result, "A directory could not be revalidated after enumeration.");
            }
        }
    }

    private static void MarkChangedDuringScan(FileAnalysis analysis)
    {
        // Everything read before the change describes a file that no longer exists, so no aspect survives it.
        analysis.SignatureStatus = "Indeterminate";
        analysis.Signer = "—";
        LimitInspection(analysis, InspectionLimit.Everything, new("danger", "changed-during-scan", "調査中にファイルが変更されたため、結果を信頼できません", "The file changed during inspection, so the result is not trustworthy", 60));
    }

    private static FileAnalysis CreateUnreadableAnalysis(string path, string root, bool singleFile)
    {
        string rawRelativePath;
        try { rawRelativePath = singleFile ? Path.GetFileName(path) : Path.GetRelativePath(root, path); }
        catch { rawRelativePath = Path.GetFileName(path); }

        var analysis = new FileAnalysis
        {
            FullPath = path,
            RelativePath = SecurityPolicy.SanitizeText(rawRelativePath, 1024),
            Size = 0,
            ObservedLength = -1,
            SignatureStatus = "Indeterminate"
        };
        LimitInspection(analysis, InspectionLimit.Everything, new("watch", "file-read-failed", "ファイルを安全に読み取れなかったため、内容を判定できません", "The file could not be read safely, so its content is indeterminate", 30));
        return analysis;
    }

    private static bool IsExpectedFileFailure(Exception exception) =>
        exception is IOException or UnauthorizedAccessException or SecurityException or NotSupportedException;

    private static void MarkPartial(ScanResult result, string reason)
    {
        result.IsPartial = true;
        if (String.IsNullOrWhiteSpace(result.PartialReason))
        {
            result.PartialReason = reason;
        }
        else if (!result.PartialReason.Contains(reason, StringComparison.Ordinal))
        {
            result.PartialReason = SecurityPolicy.SanitizeText(result.PartialReason + " " + reason, 512);
        }
    }

    private static void MarkTraversalPartial(ScanResult result, string reason)
    {
        result.TraversalComplete = false;
        MarkPartial(result, reason);
    }

    internal static void PromoteInspectionLimits(ScanResult result)
    {
        InspectionLimit limits = result.Limits;
        if (limits == InspectionLimit.None) return;

        string aspects = String.Join(", ", InspectionAspects.All
            .Where(aspect => (limits & aspect) != 0)
            .Select(aspect => InspectionAspects.Describe(aspect, japanese: false)));
        MarkPartial(result, $"Not every file was fully examined ({aspects}).");
    }

    internal static void ApplySignatureRisk(FileAnalysis analysis)
    {
        bool active = IsActiveContentExtension(GetInspectionExtension(analysis));
        bool external = analysis.InternetZone >= 3;
        if (analysis.FileType == WindowsPeType && analysis.SignatureStatus.Equals("Valid", StringComparison.OrdinalIgnoreCase))
        {
            analysis.Indicators.RemoveAll(indicator => indicator.Score <= 5 && indicator.Code is "shell-launch" or "destructive-file" or "force-stop");
        }

        if (analysis.SignatureStatus.Equals("NotSigned", StringComparison.OrdinalIgnoreCase) && active && external)
        {
            AddIndicator(analysis, new("watch", "unsigned-active-download", "インターネット由来の未署名アクティブコンテンツです", "Unsigned active content carrying an Internet Zone mark", 18));
        }
        else if (analysis.SignatureStatus is "HashMismatch" or "NotTrusted" or "NotTimeValid" or "Revoked" or "UnknownError" or "Indeterminate")
        {
            AddIndicator(analysis, new("danger", "signature-invalid", $"署名状態を信頼できません: {analysis.SignatureStatus}", $"The signature is not trusted: {analysis.SignatureStatus}", 42));
        }

        if (analysis.FileType == WindowsPeType && analysis.Entropy >= 7.55 && !analysis.SignatureStatus.Equals("Valid", StringComparison.OrdinalIgnoreCase))
        {
            AddIndicator(analysis, new("watch", "high-entropy-pe", "未署名PEのエントロピーが高く、圧縮・暗号化の可能性があります", "The unsigned PE has high entropy and may be packed or encrypted", 18));
        }

        ApplyEmbeddedArchiveRisk(analysis);
    }

    /// <summary>
    /// A valid trailing ZIP is evidence, not guilt: signed self-extracting installers use the same shape.
    /// The independently recorded archive-prefix finding still keeps every PE+ZIP at watch weight and marks
    /// its structure incomplete. Reserve additional danger weight here for an unsigned/untrusted primary
    /// image or another strong indicator. This mirrors the corroboration rule used for shortcut interpreters.
    /// </summary>
    private static void ApplyEmbeddedArchiveRisk(FileAnalysis analysis)
    {
        if (!analysis.EmbeddedZipPayload) return;

        bool trustedPe = analysis.FileType == WindowsPeType &&
            analysis.SignatureStatus.Equals("Valid", StringComparison.OrdinalIgnoreCase);
        // Internet Zone 3 is normal for a legitimately downloaded installer; it cannot, by itself,
        // turn a validly signed self-extractor back into the false positive this rule is correcting.
        bool stronglyCorroborated = analysis.Indicators.Any(indicator =>
            !indicator.Code.Equals("archive-polyglot", StringComparison.OrdinalIgnoreCase) && indicator.Score >= 30);
        bool danger = !trustedPe || stronglyCorroborated;

        analysis.Indicators.RemoveAll(indicator =>
            indicator.Code.Equals("archive-polyglot", StringComparison.OrdinalIgnoreCase));
        AddIndicator(analysis, danger
            ? new("danger", "archive-polyglot", "末尾ZIP構造に、信頼できる主形式の署名がないか、別の強い危険指標が伴います", "The trailing ZIP structure lacks a trusted primary-image signature or is corroborated by another strong risk indicator", 30)
            : new("info", "archive-polyglot", "署名済み実行形式に末尾ZIP構造があります。自己展開形式の可能性を含め、両方の面を確認しました", "The signed executable carries a trailing ZIP structure; both surfaces were inspected, including the possibility of a self-extracting package", 0));
    }

    private static bool ShouldCheckSignature(FileAnalysis analysis) =>
        analysis.FileType == WindowsPeType || SignatureExtensions.Contains(GetInspectionExtension(analysis));

    /// <summary>
    /// Records that one aspect of a file was not examined, together with the reason the operator will read.
    /// The two happen in one call on purpose: a limit the report never mentions is indistinguishable from a
    /// clean result, and that silence is the failure this product exists to prevent.
    /// </summary>
    private static void LimitInspection(FileAnalysis analysis, InspectionLimit aspect, Indicator reason)
    {
        analysis.Limits |= aspect;
        AddIndicator(analysis, reason);
    }

    private static void AddIndicator(FileAnalysis analysis, Indicator indicator)
    {
        if (analysis.Indicators.All(existing => !existing.Code.Equals(indicator.Code, StringComparison.OrdinalIgnoreCase)))
        {
            analysis.Indicators.Add(indicator);
        }
    }

    private sealed class InspectionSafetyLimitException : IOException
    {
    }

    private sealed class ArchiveSafetyLimitException : IOException
    {
    }

    private sealed class ArchiveContentTimeLimitException : IOException
    {
    }

    private sealed class OleContentTimeLimitException : IOException
    {
    }

    private sealed class CapabilityScanBudget
    {
        public long BytesScanned { get; set; }
        public TimeSpan Elapsed { get; set; }
    }

    private sealed class ArchiveContentScanBudget
    {
        public long BytesScanned { get; set; }
        public TimeSpan Elapsed { get; set; }
    }

    /// <summary>One clock for all structured formats in a file; charged to the scan exactly once.</summary>
    private sealed class ArchiveFileTimeBudget(ArchiveContentScanBudget scanBudget, TimeProvider clock) : IDisposable
    {
        private readonly long _started = clock.GetTimestamp();
        private bool _completed;
        private TimeSpan Elapsed => clock.GetElapsedTime(_started);
        public bool IsExpired => Elapsed >= MaxArchiveContentTimePerFile ||
                                 scanBudget.Elapsed + Elapsed >= MaxArchiveContentTimePerScan;

        public void Dispose()
        {
            if (_completed) return;
            _completed = true;
            scanBudget.Elapsed += Elapsed;
        }
    }

    /// <summary>
    /// Bounds one OLE storage-tree walk and its stream-body reads against the same byte and time
    /// budgets used for ZIP entry bodies, so an OLE+ZIP polyglot cannot spend the limit twice.
    /// </summary>
    private sealed class OleInspectionContext
    {
        private readonly FileAnalysis _analysis;
        private readonly ArchiveFileTimeBudget _fileBudget;
        private int _entriesVisited;

        public OleInspectionContext(
            FileAnalysis analysis,
            ArchiveContentScanBudget budget,
            ArchiveFileTimeBudget fileBudget,
            Func<Regex, string, bool>? matchCapability,
            CancellationToken cancellationToken)
        {
            _analysis = analysis;
            Budget = budget;
            _fileBudget = fileBudget;
            MatchCapability = matchCapability;
            CancellationToken = cancellationToken;
        }

        public ArchiveContentScanBudget Budget { get; }
        public Func<Regex, string, bool>? MatchCapability { get; }
        public CancellationToken CancellationToken { get; }
        public Dictionary<string, int> MatchedCapabilityScores { get; } = new(StringComparer.Ordinal);
        public bool SawVba { get; set; }
        public bool SawCustomAction { get; set; }
        public bool EntryLimitReached { get; private set; }
        public bool TimeLimitReached { get; private set; }

        public void ThrowIfTimeExpired()
        {
            CancellationToken.ThrowIfCancellationRequested();
            if (TimeLimitReached || _fileBudget.IsExpired)
            {
                TimeLimitReached = true;
                throw new OleContentTimeLimitException();
            }
        }

        public bool TryVisitEntry()
        {
            if (_entriesVisited >= MaxArchiveEntries)
            {
                EntryLimitReached = true;
                LimitInspection(_analysis, InspectionLimit.Content | InspectionLimit.Structure, new(
                    "watch",
                    "ole-entry-limit",
                    $"OLE内部一覧は{MaxArchiveEntries}件で打ち切ります",
                    $"OLE entry listing is limited to {MaxArchiveEntries} entries",
                    10));
                return false;
            }

            _entriesVisited++;
            return true;
        }

        public void ReportTimeLimit()
        {
            TimeLimitReached = true;
            LimitInspection(_analysis, InspectionLimit.Content | InspectionLimit.Structure, new(
                "watch",
                "ole-content-time",
                "OLEストレージ木とストリーム本文の走査が時間上限に達しました",
                "OLE storage-tree and stream-body scanning reached its time limit",
                10));
        }
    }

    /// <summary>
    /// Owns the one set of mutable limits and coverage evidence for a top-level ZIP and its descendants.
    /// Keeping these values together prevents each child archive from resetting a budget or claiming its
    /// local EOF as proof that the entire tree was covered.
    /// </summary>
    private sealed class ArchiveRecursionContext
    {
        private readonly FileAnalysis _analysis;
        private readonly ArchiveFileTimeBudget _fileBudget;
        private int _entriesVisited;
        private int _activeEntries;
        private int _nestedArchiveReservations;
        private long _nestedArchiveBytesReserved;
        private bool _completed;

        public ArchiveRecursionContext(
            FileAnalysis analysis,
            ArchiveContentScanBudget budget,
            ArchiveFileTimeBudget fileBudget,
            CancellationToken cancellationToken)
        {
            _analysis = analysis;
            Budget = budget;
            _fileBudget = fileBudget;
            CancellationToken = cancellationToken;
        }

        public ArchiveContentScanBudget Budget { get; }
        public CancellationToken CancellationToken { get; }
        public Dictionary<string, int> MatchedCapabilityScores { get; } = new(StringComparer.Ordinal);
        public bool PdfActiveMatched { get; set; }
        public bool EntryBodiesSeen { get; private set; }
        public bool AllEntryBodiesKnown { get; private set; } = true;
        public bool TimeLimitReached { get; private set; }

        public void ThrowIfTimeExpired()
        {
            CancellationToken.ThrowIfCancellationRequested();
            if (TimeLimitReached || _fileBudget.IsExpired)
            {
                TimeLimitReached = true;
                MarkUnknown();
                throw new ArchiveContentTimeLimitException();
            }
        }

        public bool TryVisitEntry()
        {
            if (_entriesVisited >= MaxRecursiveArchiveEntriesPerFile)
            {
                MarkUnknown();
                LimitInspection(_analysis, InspectionLimit.Content | InspectionLimit.Structure, new(
                    "watch",
                    "nested-archive-entry-limit",
                    $"再帰ZIP調査は1ファイル合計{MaxRecursiveArchiveEntriesPerFile}項目までです",
                    $"Recursive ZIP inspection is limited to {MaxRecursiveArchiveEntriesPerFile} entries per file",
                    12));
                return false;
            }

            _entriesVisited++;
            return true;
        }

        public bool TryReserveNestedArchive(int depth, long bytes, string logicalEntryPath)
        {
            if (depth > MaxNestedArchiveDepth)
            {
                MarkNestedArchiveLimited(_analysis, this, "nested-archive-depth-limit", logicalEntryPath,
                    $"入れ子ZIPは深さ{MaxNestedArchiveDepth}まで解析します",
                    $"Nested ZIP inspection is limited to depth {MaxNestedArchiveDepth}");
                return false;
            }
            if (_nestedArchiveReservations >= MaxNestedArchivesPerFile)
            {
                MarkNestedArchiveLimited(_analysis, this, "nested-archive-count-limit", logicalEntryPath,
                    $"入れ子ZIPは1ファイル{MaxNestedArchivesPerFile}件まで解析します",
                    $"Nested ZIP inspection is limited to {MaxNestedArchivesPerFile} archives per file");
                return false;
            }
            if (bytes > MaxNestedArchiveBytes || bytes > MaxNestedArchiveBytesPerFile - _nestedArchiveBytesReserved)
            {
                MarkNestedArchiveLimited(_analysis, this, "nested-archive-byte-limit", logicalEntryPath,
                    $"入れ子ZIPの保持量は1件{FileAnalysis.FormatSize(MaxNestedArchiveBytes)}、1ファイル合計{FileAnalysis.FormatSize(MaxNestedArchiveBytesPerFile)}までです",
                    $"Nested ZIP buffering is limited to {FileAnalysis.FormatSize(MaxNestedArchiveBytes)} per archive and {FileAnalysis.FormatSize(MaxNestedArchiveBytesPerFile)} per file");
                return false;
            }

            _nestedArchiveReservations++;
            _nestedArchiveBytesReserved += bytes;
            return true;
        }

        public void RecordNestedArchive(int depth, long bytes)
        {
            _analysis.NestedArchivesInspected++;
            _analysis.ArchiveMaxDepthInspected = Math.Max(_analysis.ArchiveMaxDepthInspected, depth);
            _analysis.NestedArchiveBytesInspected = SaturatingAdd(_analysis.NestedArchiveBytesInspected, bytes);
        }

        public void RecordActiveEntries(int count)
        {
            if (count <= 0) return;
            _activeEntries = Math.Min(MaxRecursiveArchiveEntriesPerFile, _activeEntries + count);
            _analysis.Indicators.RemoveAll(indicator => indicator.Code.Equals("archive-active-content", StringComparison.OrdinalIgnoreCase));
            AddIndicator(_analysis, new(
                "watch",
                "archive-active-content",
                $"圧縮ファイル内に実行可能な内容が{_activeEntries}件あります",
                $"The archive contains {_activeEntries} active-content item(s)",
                Math.Min(25, 8 + _activeEntries * 2)));
        }

        public void MarkEntryBodiesSeen() => EntryBodiesSeen = true;

        public void MarkUnknown() => AllEntryBodiesKnown = false;

        public void ReportTimeLimit()
        {
            TimeLimitReached = true;
            MarkUnknown();
            LimitInspection(_analysis, InspectionLimit.Content | InspectionLimit.Structure, new(
                "watch",
                "archive-content-time",
                "再帰ZIP本文と内部構造の走査が時間上限に達しました",
                "Recursive ZIP entry-content and structure scanning reached its time limit",
                10));
        }

        public void Complete()
        {
            if (_completed) return;
            _completed = true;
            _analysis.ArchiveContentScanApplicable = EntryBodiesSeen;
            _analysis.ArchiveContentTotalKnown = EntryBodiesSeen && AllEntryBodiesKnown;
            _analysis.ArchiveContentEligibleBytes = _analysis.ArchiveContentTotalKnown
                ? _analysis.ArchiveContentScannedBytes
                : 0;
        }

        private static long SaturatingAdd(long left, long right) =>
            right > Int64.MaxValue - left ? Int64.MaxValue : left + right;
    }

    /// <summary>Holds at most one bounded entry body in memory long enough to validate it as a child ZIP.</summary>
    private sealed class NestedArchiveCapture(long byteLimit) : IDisposable
    {
        private readonly MemoryStream _buffer = new();

        public long Length => _buffer.Length;
        public bool IsTruncated { get; private set; }

        public void Append(ReadOnlySpan<byte> bytes)
        {
            long remaining = byteLimit - _buffer.Length;
            if (remaining > 0)
            {
                _buffer.Write(bytes[..checked((int)Math.Min(bytes.Length, remaining))]);
            }
            if (bytes.Length > remaining) IsTruncated = true;
        }

        public Stream OpenRead() => new MemoryStream(
            _buffer.GetBuffer(),
            0,
            checked((int)_buffer.Length),
            writable: false,
            publiclyVisible: false);

        public void Dispose() => _buffer.Dispose();
    }

    private struct NestedContainerProbe
    {
        public bool ZipHeaderSeen { get; set; }
        public bool ZipEndSeen { get; set; }
        public bool OtherHeaderSeen { get; set; }
        public bool ActivePayloadSeen { get; set; }
        public readonly bool ZipDetected => ZipHeaderSeen && ZipEndSeen;
        public readonly bool PotentialZip => ZipHeaderSeen || ZipEndSeen;
    }

    private sealed class OffsetReadStream(Stream source, long offset, long? length = null) : Stream
    {
        private readonly Stream _source = source ?? throw new ArgumentNullException(nameof(source));
        private readonly long _offset = offset >= 0 && offset <= source.Length
            ? offset
            : throw new ArgumentOutOfRangeException(nameof(offset));
        private readonly long? _length = length;
        private Action? _readGuard;
        private int _maximumReadBytes = Int32.MaxValue;

        public override bool CanRead => _source.CanRead;
        public override bool CanSeek => _source.CanSeek;
        public override bool CanWrite => false;
        public override long Length => _length ?? _source.Length - _offset;
        public override long Position
        {
            get => _source.Position - _offset;
            set
            {
                if (value < 0 || value > Length) throw new ArgumentOutOfRangeException(nameof(value));
                _source.Position = checked(_offset + value);
            }
        }

        public override void Flush()
        {
        }

        public void SetReadGuard(Action readGuard, int maximumReadBytes)
        {
            _readGuard = readGuard ?? throw new ArgumentNullException(nameof(readGuard));
            _maximumReadBytes = maximumReadBytes > 0 ? maximumReadBytes : throw new ArgumentOutOfRangeException(nameof(maximumReadBytes));
        }

        public void ClearReadGuard()
        {
            _readGuard = null;
            _maximumReadBytes = Int32.MaxValue;
        }

        public override int Read(byte[] buffer, int bufferOffset, int count)
        {
            _readGuard?.Invoke();
            int read = _source.Read(buffer, bufferOffset, LimitRead(count));
            _readGuard?.Invoke();
            return read;
        }

        public override int Read(Span<byte> buffer)
        {
            _readGuard?.Invoke();
            int read = _source.Read(buffer[..LimitRead(buffer.Length)]);
            _readGuard?.Invoke();
            return read;
        }

        private int LimitRead(int count)
        {
            int limited = Math.Min(count, _maximumReadBytes);
            return _length is null ? limited : (int)Math.Min(limited, Length - Position);
        }

        public override long Seek(long seekOffset, SeekOrigin origin)
        {
            long target = origin switch
            {
                SeekOrigin.Begin => seekOffset,
                SeekOrigin.Current => checked(Position + seekOffset),
                SeekOrigin.End => checked(Length + seekOffset),
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };
            Position = target;
            return target;
        }

        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int bufferOffset, int count) => throw new NotSupportedException();
    }

    private readonly record struct PendingDirectory(string Path, int Depth);
    private readonly record struct DirectoryObservation(string Path, SecureFileSnapshot Snapshot);
    private sealed record CollectedTargets(List<string> Files, List<DirectoryObservation> Directories);
}
