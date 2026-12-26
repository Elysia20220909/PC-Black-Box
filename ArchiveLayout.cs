using System.Buffers.Binary;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace DestinyBlackBox;

/// <summary>
/// A ZIP describes each entry twice: in the central directory, which .NET follows, and in a local header beside the
/// data, which other tools may follow. This compares both, so that a result can say when a tool might produce
/// something other than the inspected content, and when bytes belong to no listed entry.
/// </summary>
internal sealed class ArchiveLayout
{
    private const int SizesFollowBodyFlag = 8;
    private const int LocalHeaderLength = 30;
    private const int MaxAlternateNameBytes = 4096;
    private readonly List<string> _alternateNames = [];

    private ArchiveLayout()
    {
    }

    public bool HeadersAgree { get; private set; } = true;

    public long UnlistedBytes { get; private set; }

    /// <summary>Names that some tools prefer to the listed ones.</summary>
    public IReadOnlyList<string> AlternateNames => _alternateNames;

    /// <param name="archive">The ZIP payload.</param>
    /// <param name="directory">The bounds of its central directory, whose records are already validated.</param>
    /// <param name="entries">The entries that .NET read from that directory.</param>
    /// <param name="prefixReported">Whether data before the first entry is already part of the result.</param>
    /// <param name="checkTime">Throws when the inspection has run out of time.</param>
    public static ArchiveLayout Read(
        Stream archive,
        (long Start, long End) directory,
        IReadOnlyCollection<ZipArchiveEntry> entries,
        bool prefixReported,
        Action checkTime)
    {
        var layout = new ArchiveLayout();
        List<ListedEntry> listed = layout.ReadDirectory(archive, directory, entries);
        listed.Sort((left, right) => left.Offset.CompareTo(right.Offset));

        long covered = prefixReported && listed.Count > 0 ? Math.Clamp(listed[0].Offset, 0, directory.Start) : 0;
        byte[] buffer = new byte[UInt16.MaxValue];
        foreach (ListedEntry entry in listed)
        {
            checkTime();
            long end = layout.FollowLocalHeader(archive, entry, directory.Start, buffer);
            if (end < 0 || entry.Offset < covered)
            {
                layout.HeadersAgree = false;
                continue;
            }
            layout.UnlistedBytes += entry.Offset - covered;
            covered = end;
        }
        layout.UnlistedBytes += directory.Start - covered;
        return layout;
    }

    private List<ListedEntry> ReadDirectory(
        Stream archive,
        (long Start, long End) directory,
        IReadOnlyCollection<ZipArchiveEntry> entries)
    {
        byte[] records = new byte[checked((int)(directory.End - directory.Start))];
        archive.Position = directory.Start;
        archive.ReadExactly(records);

        var listed = new List<ListedEntry>(entries.Count);
        int position = 0;
        foreach (ZipArchiveEntry entry in entries)
        {
            ReadOnlySpan<byte> record = records.AsSpan(position);
            var name = new ReadOnlyMemory<byte>(records, position + 46, ReadUInt16(record, 28));
            ReadOnlySpan<byte> extra = record.Slice(46 + name.Length, ReadUInt16(record, 30));
            Span<long> values = [ReadUInt32(record, 24), ReadUInt32(record, 20), ReadUInt32(record, 42)];
            HeadersAgree &= TryResolveZip64(extra, values) && AcceptAlternateName(extra, entry.FullName);
            listed.Add(new(entry, name, values[2], ReadUInt16(record, 8), ReadUInt16(record, 10)));
            position += 46 + name.Length + extra.Length + ReadUInt16(record, 32);
        }
        return listed;
    }

    /// <summary>Returns the offset behind the entry's data, or -1 when no local header leads there.</summary>
    private long FollowLocalHeader(Stream archive, ListedEntry listed, long limit, byte[] buffer)
    {
        if (listed.Offset < 0 || listed.Offset > limit - LocalHeaderLength) return -1;
        Span<byte> header = stackalloc byte[LocalHeaderLength];
        archive.Position = listed.Offset;
        archive.ReadExactly(header);
        Span<byte> name = buffer.AsSpan(0, ReadUInt16(header, 26));
        int extraLength = ReadUInt16(header, 28);
        long body = listed.Offset + LocalHeaderLength + name.Length + extraLength;
        long compressed = listed.Entry.CompressedLength;
        if (ReadUInt32(header, 0) != 0x04034B50 || compressed < 0 || compressed > limit - body) return -1;

        int flags = ReadUInt16(header, 6);
        bool sizesFollowBody = (flags & SizesFollowBodyFlag) != 0;
        long crc = ReadUInt32(header, 14);
        archive.ReadExactly(name);
        HeadersAgree &= name.SequenceEqual(listed.Name.Span) &&
                        flags == listed.Flags &&
                        ReadUInt16(header, 8) == listed.Method &&
                        (crc == listed.Entry.Crc32 || (sizesFollowBody && crc == 0));

        Span<byte> extra = buffer.AsSpan(0, extraLength);
        archive.ReadExactly(extra);
        Span<long> sizes = [ReadUInt32(header, 22), ReadUInt32(header, 18)];
        HeadersAgree &= TryResolveZip64(extra, sizes) &&
                        ((sizes[0] == listed.Entry.Length && sizes[1] == compressed) ||
                         (sizesFollowBody && sizes[0] == 0 && sizes[1] == 0));
        HeadersAgree &= AcceptAlternateName(extra, listed.Entry.FullName);

        long end = body + compressed;
        if (!sizesFollowBody) return end;
        int descriptor = MeasureDescriptor(archive, end, limit, listed.Entry);
        HeadersAgree &= descriptor > 0;
        return end + descriptor;
    }

    /// <summary>
    /// Sizes that follow the body start behind the CRC, with or without a signature, and are 64 or 32 bits wide.
    /// Bytes that do not repeat the listed values are no descriptor.
    /// </summary>
    private static int MeasureDescriptor(Stream archive, long offset, long limit, ZipArchiveEntry entry)
    {
        Span<byte> bytes = stackalloc byte[24];
        bytes = bytes[..(int)Math.Min(bytes.Length, limit - offset)];
        archive.Position = offset;
        archive.ReadExactly(bytes);
        bool signed = bytes.Length >= 4 && ReadUInt32(bytes, 0) == 0x08074B50;
        for (int start = signed ? 8 : 4; start >= 4; start -= 4)
        {
            if (bytes.Length < start + 8 || ReadUInt32(bytes, start - 4) != entry.Crc32) continue;
            if (bytes.Length >= start + 16 &&
                BinaryPrimitives.ReadInt64LittleEndian(bytes[start..]) == entry.CompressedLength &&
                BinaryPrimitives.ReadInt64LittleEndian(bytes[(start + 8)..]) == entry.Length) return start + 16;
            if (ReadUInt32(bytes, start) == entry.CompressedLength &&
                ReadUInt32(bytes, start + 4) == entry.Length) return start + 8;
        }
        return 0;
    }

    /// <summary>
    /// Replaces 32-bit placeholders by their 64-bit values. A field that also holds values without a placeholder is
    /// read by position in .NET and in sequence elsewhere, so it is ambiguous once it is long enough for that.
    /// </summary>
    private static bool TryResolveZip64(ReadOnlySpan<byte> extra, Span<long> values)
    {
        int placeholders = values.Count(UInt32.MaxValue);
        if (placeholders == 0) return true;
        if (!TryFindField(extra, 0x0001, out ReadOnlySpan<byte> field) || field.Length < placeholders * sizeof(long) ||
            (field.Length >= 28 && placeholders < values.Length)) return false;
        foreach (ref long value in values)
        {
            if (value != UInt32.MaxValue) continue;
            value = BinaryPrimitives.ReadInt64LittleEndian(field);
            field = field[sizeof(long)..];
        }
        return true;
    }

    /// <summary>An alternate name may spell the listed one in Unicode. It must not turn the file into another type.</summary>
    private bool AcceptAlternateName(ReadOnlySpan<byte> extra, string listedName)
    {
        const int versionAndCrcLength = 5;
        if (!TryFindField(extra, 0x7075, out ReadOnlySpan<byte> field)) return false;
        if (field.Length <= versionAndCrcLength) return true;
        if (field.Length > versionAndCrcLength + MaxAlternateNameBytes) return false;
        string name = Encoding.UTF8.GetString(field[versionAndCrcLength..]);
        if (name == listedName) return true;
        _alternateNames.Add(name);
        return FileInspector.GetArchiveEntryExtension(name)
            .Equals(FileInspector.GetArchiveEntryExtension(listedName), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Finds a field, which is empty when absent. Tools differ on repeated fields, so those fail.</summary>
    private static bool TryFindField(ReadOnlySpan<byte> extra, int tag, out ReadOnlySpan<byte> field)
    {
        field = default;
        bool found = false;
        while (extra.Length >= 4 && ReadUInt16(extra, 2) <= extra.Length - 4)
        {
            int length = ReadUInt16(extra, 2);
            if (ReadUInt16(extra, 0) == tag)
            {
                if (found) return false;
                found = true;
                field = extra.Slice(4, length);
            }
            extra = extra[(4 + length)..];
        }
        return true;
    }

    private static int ReadUInt16(ReadOnlySpan<byte> bytes, int offset) => BinaryPrimitives.ReadUInt16LittleEndian(bytes[offset..]);

    private static long ReadUInt32(ReadOnlySpan<byte> bytes, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(bytes[offset..]);

    private sealed record ListedEntry(ZipArchiveEntry Entry, ReadOnlyMemory<byte> Name, long Offset, int Flags, int Method);
}
