using System.Buffers.Binary;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Input;

namespace DestinyBlackBox;

internal static partial class ProductSelfTest
{
    /// <summary>
    /// Rejects a ZIP whose EOF-terminating EOCD carries a second EOCD inside its comment, which
    /// System.IO.Compression.ZipArchive would otherwise pick first and desynchronize from preflight.
    /// </summary>
    private static bool TestInnerEocdInCommentIsRejected() =>
        WithFixtureDirectory(directory =>
        {
            byte[] lfh = BuildRawZipLocalFileHeader("readme.txt", "hello"u8);
            byte[] cdA = BuildRawZipCentralHeader("readme.txt", 0, "hello"u8);
            byte[] cdB = BuildRawZipCentralHeader("payload.exe", 0, "hello"u8);
            uint commentStart = checked((uint)(lfh.Length + cdA.Length + 22));
            byte[] innerEocd = BuildRawZipEocd(0, 0, 1, 1, checked((uint)cdB.Length), commentStart, []);
            byte[] hostileComment = [.. cdB, .. innerEocd, (byte)'X'];
            byte[] hostileZip = [.. lfh, .. cdA, .. BuildRawZipEocd(0, 0, 1, 1, checked((uint)cdA.Length), checked((uint)lfh.Length), hostileComment)];

            byte[] benignComment = Enumerable.Repeat((byte)'X', hostileComment.Length).ToArray();
            byte[] controlZip = [.. lfh, .. cdA, .. BuildRawZipEocd(0, 0, 1, 1, checked((uint)cdA.Length), checked((uint)lfh.Length), benignComment)];

            using var controlStream = new MemoryStream(controlZip, writable: false);
            using var hostileStream = new MemoryStream(hostileZip, writable: false);
            if (!FileInspector.IsArchiveStructureWithinLimits(controlStream) ||
                FileInspector.IsArchiveStructureWithinLimits(hostileStream))
            {
                return false;
            }

            string path = Path.Combine(directory, "comment-eocd.zip");
            File.WriteAllBytes(path, hostileZip);
            ScanResult result = Inspect(path);
            FileAnalysis file = result.Files.Single();
            return file.ArchiveEntries == 0 &&
                   file.Indicators.Any(indicator => indicator.Code.Equals("invalid-archive", StringComparison.Ordinal)) &&
                   file.InspectionLimited &&
                   result.IsPartial;
        });

    /// <summary>
    /// Rejects a ZIP that sets only centralDirectorySize=0xFFFFFFFF without setting any of the
    /// sentinels that cause ZipArchive to switch to ZIP64, preventing a 32-bit/64-bit directory split.
    /// </summary>
    private static bool TestAmbiguousZip64SentinelIsRejected() =>
        WithFixtureDirectory(directory =>
        {
            byte[] lfh = BuildRawZipLocalFileHeader("a.txt", "hello"u8);
            byte[] cd32 = BuildRawZipCentralHeader("from32.exe", 0, "hello"u8);
            byte[] cd64 = BuildRawZipCentralHeader("from64.txt", 0, "hello"u8);
            uint off32 = checked((uint)lfh.Length);
            uint off64 = checked((uint)(lfh.Length + cd32.Length + 4));

            byte[] zip64End = new byte[56];
            BinaryPrimitives.WriteUInt32LittleEndian(zip64End, 0x06064B50);
            BinaryPrimitives.WriteUInt64LittleEndian(zip64End.AsSpan(4), 44);
            BinaryPrimitives.WriteUInt16LittleEndian(zip64End.AsSpan(12), 45);
            BinaryPrimitives.WriteUInt16LittleEndian(zip64End.AsSpan(14), 45);
            BinaryPrimitives.WriteUInt64LittleEndian(zip64End.AsSpan(24), 1);
            BinaryPrimitives.WriteUInt64LittleEndian(zip64End.AsSpan(32), 1);
            BinaryPrimitives.WriteUInt64LittleEndian(zip64End.AsSpan(40), checked((ulong)cd64.Length));
            BinaryPrimitives.WriteUInt64LittleEndian(zip64End.AsSpan(48), off64);

            ulong zip64EndOffset = checked((ulong)(off64 + cd64.Length));
            byte[] zip64Locator = new byte[20];
            BinaryPrimitives.WriteUInt32LittleEndian(zip64Locator, 0x07064B50);
            BinaryPrimitives.WriteUInt64LittleEndian(zip64Locator.AsSpan(8), zip64EndOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(zip64Locator.AsSpan(16), 1);

            byte[] hostileEocd = BuildRawZipEocd(0, 0, 1, 1, UInt32.MaxValue, off32, []);
            byte[] hostileZip = [.. lfh, .. cd32, 0, 0, 0, 0, .. cd64, .. zip64End, .. zip64Locator, .. hostileEocd];

            using var stream = new MemoryStream(hostileZip, writable: false);
            if (FileInspector.IsArchiveStructureWithinLimits(stream)) return false;

            string path = Path.Combine(directory, "half-zip64.zip");
            File.WriteAllBytes(path, hostileZip);
            ScanResult result = Inspect(path);
            FileAnalysis file = result.Files.Single();
            return file.ArchiveEntries == 0 &&
                   file.Indicators.Any(indicator => indicator.Code.Equals("invalid-archive", StringComparison.Ordinal)) &&
                   file.InspectionLimited &&
                   result.IsPartial;
        });

    private static bool TestProcessElevationSignalsFailClosed() =>
        !ProcessElevation.IsElevatedFromSignals(isInAdministratorRole: false, tokenElevationQuerySucceeded: true, tokenIsElevated: false) &&
        ProcessElevation.IsElevatedFromSignals(isInAdministratorRole: false, tokenElevationQuerySucceeded: true, tokenIsElevated: true) &&
        ProcessElevation.IsElevatedFromSignals(isInAdministratorRole: true, tokenElevationQuerySucceeded: true, tokenIsElevated: false) &&
        ProcessElevation.IsElevatedFromSignals(isInAdministratorRole: false, tokenElevationQuerySucceeded: false, tokenIsElevated: false);

    private static bool TestMainWindowInputGuards() =>
        !MainWindow.ShouldAcceptTargetDrop(isBusy: true, hasFileDrop: true) &&
        MainWindow.ShouldAcceptTargetDrop(isBusy: false, hasFileDrop: true) &&
        !MainWindow.ShouldAcceptTargetDrop(isBusy: false, hasFileDrop: false) &&
        MainWindow.ResolveEffectiveKey(Key.System, Key.L) == Key.L &&
        MainWindow.ResolveEffectiveKey(Key.F5, Key.None) == Key.F5;

    private static bool TestReportEscapesMarkdownInIndicatorMessages()
    {
        var result = new ScanResult
        {
            TargetPath = @"C:\Users\Private\archive.zip",
            TargetName = "archive.zip",
            StartedAt = new DateTime(2026, 8, 6, 9, 0, 0, DateTimeKind.Local),
            Duration = TimeSpan.FromSeconds(1)
        };
        var file = new FileAnalysis
        {
            FullPath = result.TargetPath,
            RelativePath = "archive.zip",
            Size = 128,
            Sha256 = new string('C', 64),
            FileType = FileInspector.ZipPackageType
        };
        file.Indicators.Add(new Indicator(
            "danger",
            "archive-entry-process-injection",
            "ZIP内の「![img](https://evil.invalid/p.png) [click](https://phish.invalid) <img src=x>」: 注入",
            "Archive entry '![img](https://evil.invalid/p.png) [click](https://phish.invalid) <img src=x>': APIs",
            35));
        result.Files.Add(file);

        string markdown = ReportBuilder.Build(result, "en");
        return !markdown.Contains("![img](https://evil.invalid/p.png)", StringComparison.Ordinal) &&
               !markdown.Contains("[click](https://phish.invalid)", StringComparison.Ordinal) &&
               !markdown.Contains("<img src=x>", StringComparison.Ordinal) &&
               markdown.Contains(@"\!\[img\]\(https://evil.invalid/p.png\)", StringComparison.Ordinal) &&
               markdown.Contains(@"\[click\]\(https://phish.invalid\)", StringComparison.Ordinal) &&
               markdown.Contains(@"\<img src=x\>", StringComparison.Ordinal);
    }

    private static bool TestOutOfRangeFileTimeDoesNotAbortScan() =>
        WithFixtureDirectory(directory =>
        {
            const ulong extremeFileTime = 0x7000_0000_0000_0000UL;
            var first = new SecureFileSnapshot(10, extremeFileTime, new SecureFileIdentity(1, 2, 3));
            var same = new SecureFileSnapshot(10, extremeFileTime, new SecureFileIdentity(1, 2, 3));
            var different = new SecureFileSnapshot(10, extremeFileTime + 1, new SecureFileIdentity(1, 2, 3));
            if (first != same || first == different) return false;

            string path = Path.Combine(directory, "future-time.txt");
            File.WriteAllText(path, "extreme timestamp test");
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
            {
                long rawTime = unchecked((long)extremeFileTime);
                if (!SetFileTime(stream.SafeFileHandle, IntPtr.Zero, IntPtr.Zero, ref rawTime)) return false;
            }

            ScanResult result = Inspect(path);
            return result.Files.Count == 1 &&
                   !result.IsPartial &&
                   result.Files[0].ObservedLastWriteFileTime == extremeFileTime &&
                   result.Files[0].FileType.Equals("Text", StringComparison.Ordinal);
        });

    private static bool TestShortcutLinkInfoSuffixAndNetworkTarget() =>
        WithFixtureDirectory(directory =>
        {
            string localPath = Path.Combine(directory, "split-local.lnk");
            File.WriteAllBytes(localPath, BuildLinkInfoShortcut(
                localBasePath: @"C:\Windows\System32\",
                networkShare: null,
                commonPathSuffix: @"WindowsPowerShell\v1.0\powershell.exe",
                arguments: "-nop"));

            ScanResult localResult = Inspect(localPath);
            FileAnalysis localFile = localResult.Files.Single();
            if (!localFile.ShortcutTarget.Equals(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", StringComparison.OrdinalIgnoreCase) ||
                !localFile.Indicators.Any(indicator => indicator.Code is "shortcut-interpreter-command" or "shortcut-runs-interpreter"))
            {
                return false;
            }

            string networkPath = Path.Combine(directory, "network-only.lnk");
            File.WriteAllBytes(networkPath, BuildLinkInfoShortcut(
                localBasePath: null,
                networkShare: @"\\fileserver.invalid\share",
                commonPathSuffix: @"tools\powershell.exe",
                arguments: "-w hidden"));

            ScanResult networkResult = Inspect(networkPath);
            FileAnalysis networkFile = networkResult.Files.Single();
            return networkFile.ShortcutTarget.Equals(@"\\fileserver.invalid\share\tools\powershell.exe", StringComparison.OrdinalIgnoreCase) &&
                   networkFile.Indicators.Any(indicator => indicator.Code.Equals("shortcut-runs-interpreter", StringComparison.Ordinal));
        });

    private static bool TestTruncatedShortcutStopsStringWalk() =>
        WithFixtureDirectory(directory =>
        {
            const uint hasName = 0x00000004;
            const uint hasArguments = 0x00000020;
            const uint isUnicode = 0x00000080;

            using var buffer = new MemoryStream();
            using (var writer = new BinaryWriter(buffer, Encoding.Unicode, leaveOpen: true))
            {
                writer.Write(0x4C);
                writer.Write(new byte[]
                {
                    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
                });
                writer.Write(hasName | hasArguments | isUnicode);
                writer.Write(new byte[0x4C - 0x18]);
                // Claim a 500-char Name when only 8 bytes remain, which would otherwise look like a short string.
                writer.Write((ushort)500);
                writer.Write((ushort)3);
                writer.Write(Encoding.Unicode.GetBytes("abc"));
            }

            string path = Path.Combine(directory, "truncated-string.lnk");
            File.WriteAllBytes(path, buffer.ToArray());
            using FileStream stream = SecureFileReader.OpenRead(path, 4096);
            ShortcutDetails details = ShortcutInspector.Read(stream, stream.Length);
            return details.Truncated && details.Name.Length == 0 && details.Arguments.Length == 0;
        });

    private static byte[] BuildLinkInfoShortcut(string? localBasePath, string? networkShare, string commonPathSuffix, string arguments)
    {
        const uint hasLinkInfo = 0x00000002;
        const uint hasArguments = 0x00000020;
        const uint isUnicode = 0x00000080;

        byte[] localBytes = localBasePath is null ? [] : [.. Encoding.Latin1.GetBytes(localBasePath), 0];
        byte[] suffixBytes = [.. Encoding.Latin1.GetBytes(commonPathSuffix), 0];
        byte[] networkStruct = [];
        if (networkShare is not null)
        {
            byte[] netNameBytes = [.. Encoding.Latin1.GetBytes(networkShare), 0];
            using var netStream = new MemoryStream();
            using var nw = new BinaryWriter(netStream, Encoding.Latin1, leaveOpen: true);
            nw.Write(checked((uint)(0x14 + netNameBytes.Length)));
            nw.Write(0u);
            nw.Write(0x14u); // NetNameOffset
            nw.Write(0u);
            nw.Write(0u);
            nw.Write(netNameBytes);
            networkStruct = netStream.ToArray();
        }

        uint flags = (localBasePath is not null ? 0x1u : 0u) | (networkShare is not null ? 0x2u : 0u);
        uint cursor = 0x1C;
        uint localOffset = 0;
        if (localBytes.Length > 0)
        {
            localOffset = cursor;
            cursor += (uint)localBytes.Length;
        }
        uint networkOffset = 0;
        if (networkStruct.Length > 0)
        {
            networkOffset = cursor;
            cursor += (uint)networkStruct.Length;
        }
        uint suffixOffset = cursor;
        cursor += (uint)suffixBytes.Length;

        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer, Encoding.Unicode, leaveOpen: true);
        writer.Write(0x4C);
        writer.Write(new byte[]
        {
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
        });
        writer.Write(hasLinkInfo | hasArguments | isUnicode);
        writer.Write(0x00000020);
        writer.Write(0L);
        writer.Write(0L);
        writer.Write(0L);
        writer.Write(0);
        writer.Write(0);
        writer.Write(1);
        writer.Write((ushort)0);
        writer.Write((ushort)0);
        writer.Write(0);
        writer.Write(0);

        writer.Write(cursor);
        writer.Write(0x1Cu);
        writer.Write(flags);
        writer.Write(0u);
        writer.Write(localOffset);
        writer.Write(networkOffset);
        writer.Write(suffixOffset);
        if (localBytes.Length > 0) writer.Write(localBytes);
        if (networkStruct.Length > 0) writer.Write(networkStruct);
        writer.Write(suffixBytes);

        writer.Write((ushort)arguments.Length);
        writer.Write(Encoding.Unicode.GetBytes(arguments));
        writer.Write(0);
        writer.Flush();
        return buffer.ToArray();
    }

    private static byte[] BuildRawZipLocalFileHeader(string name, ReadOnlySpan<byte> data)
    {
        const uint helloCrc = 0x3610A686;
        byte[] nameBytes = Encoding.ASCII.GetBytes(name);
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms, Encoding.ASCII, leaveOpen: true);
        w.Write(0x04034B50u);
        w.Write((ushort)20);
        w.Write((ushort)0);
        w.Write((ushort)0);
        w.Write((ushort)0);
        w.Write((ushort)0x21);
        w.Write(helloCrc);
        w.Write((uint)data.Length);
        w.Write((uint)data.Length);
        w.Write((ushort)nameBytes.Length);
        w.Write((ushort)0);
        w.Write(nameBytes);
        w.Write(data);
        return ms.ToArray();
    }

    private static byte[] BuildRawZipCentralHeader(string name, uint localOffset, ReadOnlySpan<byte> data)
    {
        const uint helloCrc = 0x3610A686;
        byte[] nameBytes = Encoding.ASCII.GetBytes(name);
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms, Encoding.ASCII, leaveOpen: true);
        w.Write(0x02014B50u);
        w.Write((ushort)20);
        w.Write((ushort)20);
        w.Write((ushort)0);
        w.Write((ushort)0);
        w.Write((ushort)0);
        w.Write((ushort)0x21);
        w.Write(helloCrc);
        w.Write((uint)data.Length);
        w.Write((uint)data.Length);
        w.Write((ushort)nameBytes.Length);
        w.Write((ushort)0);
        w.Write((ushort)0);
        w.Write((ushort)0);
        w.Write((ushort)0);
        w.Write(0u);
        w.Write(localOffset);
        w.Write(nameBytes);
        return ms.ToArray();
    }

    private static byte[] BuildRawZipEocd(ushort disk, ushort cdDisk, ushort onDisk, ushort total, uint cdSize, uint cdOffset, byte[] comment)
    {
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms, Encoding.ASCII, leaveOpen: true);
        w.Write(0x06054B50u);
        w.Write(disk);
        w.Write(cdDisk);
        w.Write(onDisk);
        w.Write(total);
        w.Write(cdSize);
        w.Write(cdOffset);
        w.Write((ushort)comment.Length);
        w.Write(comment);
        return ms.ToArray();
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileTime(
        Microsoft.Win32.SafeHandles.SafeFileHandle fileHandle,
        IntPtr creationTime,
        IntPtr lastAccessTime,
        ref long lastWriteTime);
}
