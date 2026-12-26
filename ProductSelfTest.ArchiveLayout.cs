using System.Buffers.Binary;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace DestinyBlackBox;

/// <summary>
/// A ZIP describes each entry twice. These checks prove that common honest layouts stay complete, and that a
/// disagreement or a byte outside the listed entries never does.
/// </summary>
internal static partial class ProductSelfTest
{
    private const string HeaderMismatch = "archive-local-header-mismatch";
    private const string UnlistedData = "archive-unlisted-data";
    private const int LocalFlags = 6;
    private const int LocalMethod = 8;
    private const int LocalCrc = 14;
    private const int LocalSizes = 18;
    private const int LocalName = 30;
    private static readonly byte[] LayoutBody = Encoding.ASCII.GetBytes("harmless body");

    private static void CheckArchiveLayouts(ref int checks)
    {
        byte[] honest = CreateZipBytes("a.txt", LayoutBody);
        int central = FindSignatureOffset(honest, 0x02014B50);
        byte[] Descriptor(int width, bool signed) =>
        [
            .. signed ? Little(0x08074B50, 4) : [], .. honest[LocalCrc..LocalSizes], .. Little(LayoutBody.Length, width), .. Little(LayoutBody.Length, width)
        ];
        byte[] streamed = Patch(honest, (LocalFlags, 8, 2), (LocalCrc, 0, 4), (LocalSizes, 0, 8), (central + 8, 8, 2));

        Require(LayoutIs(honest), ref checks);
        Require(LayoutIs(CreateZipBytes("a.txt", LayoutBody, CompressionLevel.Optimal)), ref checks);
        Require(LayoutIs(InsertIntoZip(streamed, central, Descriptor(4, signed: true))), ref checks);
        Require(LayoutIs(InsertIntoZip(streamed, central, Descriptor(4, signed: false))), ref checks);
        Require(LayoutIs(InsertIntoZip(streamed, central, Descriptor(8, signed: true))), ref checks);
        Require(LayoutIs(InsertIntoZip(streamed, central, Descriptor(8, signed: false))), ref checks);
        byte[] zip64Sizes = ExtraField(0x0001, [.. Little(LayoutBody.Length, 8), .. Little(LayoutBody.Length, 8)]);
        Require(LayoutIs(WithLocalExtra(Patch(honest, (LocalSizes, -1, 8)), zip64Sizes)), ref checks);
        byte[] zip64All = ExtraField(0x0001, [.. Little(LayoutBody.Length, 8), .. Little(LayoutBody.Length, 8), .. Little(0, 8)]);
        Require(LayoutIs(WithCentralExtra(Patch(honest, (central + 20, -1, 8), (central + 42, -1, 4)), zip64All)), ref checks);
        Require(LayoutIs(WithLocalExtra(honest, AlternateName("別名.txt"))), ref checks);
        Require(LayoutIs(Shift(honest, LayoutBody), "archive-prefix"), ref checks);

        Require(LayoutIs(Patch(honest, (central + 20, 5, 4), (central + 24, 5, 4)), HeaderMismatch, UnlistedData), ref checks);
        Require(LayoutIs(Patch(honest, (LocalSizes, 0, 8)), HeaderMismatch), ref checks);
        Require(LayoutIs(Patch(honest, (central + 20, 20, 4), (central + 24, 20, 4), (LocalSizes, 20, 4), (LocalSizes + 4, 20, 4)), HeaderMismatch, UnlistedData), ref checks);
        Require(LayoutIs(Patch(honest, (central + 42, honest.Length, 4)), HeaderMismatch, UnlistedData), ref checks);
        Require(LayoutIs(Patch(honest, (LocalCrc, 0, 4)), HeaderMismatch), ref checks);
        Require(LayoutIs(Patch(honest, (LocalMethod, 8, 2)), HeaderMismatch), ref checks);
        Require(LayoutIs(Patch(honest, (LocalName, 'b', 1)), HeaderMismatch), ref checks);
        Require(LayoutIs(Patch(honest, (LocalFlags, 1, 2)), HeaderMismatch), ref checks);
        Require(LayoutIs(Patch(honest, (LocalFlags, 0x800, 2)), HeaderMismatch), ref checks);
        Require(LayoutIs(Patch(honest, (0, 0x08074B50, 4)), "archive-prefix", HeaderMismatch, UnlistedData), ref checks);
        Require(LayoutIs(ListEntryTwice(honest), HeaderMismatch), ref checks);
        Require(LayoutIs(WithLocalExtra(honest, AlternateName("a.cmd")), HeaderMismatch), ref checks);
        Require(LayoutIs(WithCentralExtra(honest, AlternateName("a.cmd")), HeaderMismatch), ref checks);
        Require(LayoutIs(WithLocalExtra(honest, [.. AlternateName("a.cmd"), .. AlternateName("a.txt")]), HeaderMismatch), ref checks);
        Require(LayoutIs(WithLocalExtra(honest, AlternateName(new string('a', 4096) + ".txt")), HeaderMismatch), ref checks);
        Require(LayoutIs(WithLocalExtra(Patch(honest, (LocalSizes, -1, 8)), zip64Sizes[..^8]), HeaderMismatch), ref checks);
        byte[] ambiguous = ExtraField(0x0001, [.. Little(0, 8), .. Little(0, 8), .. Little(0, 8), .. Little(0, 4)]);
        Require(LayoutIs(WithCentralExtra(Patch(honest, (central + 42, -1, 4)), ambiguous), HeaderMismatch, UnlistedData), ref checks);
        byte[] negative = ExtraField(0x0001, [.. Little(LayoutBody.Length, 8), .. Little(-1000, 8)]);
        Require(LayoutIs(WithCentralExtra(Patch(streamed, (central + 20, -1, 8)), negative), HeaderMismatch, UnlistedData), ref checks);
        Require(LayoutIs(CreateZipBytes("inner.zip", Patch(honest, (LocalName, 'b', 1))), HeaderMismatch), ref checks);
        Require(LayoutIs(WithLocalExtra(honest, AlternateName("../a.txt")), "archive-traversal"), ref checks);

        Require(LayoutIs(InsertIntoZip(honest, central, LayoutBody), UnlistedData), ref checks);
        Require(LayoutIs(InsertIntoZip(honest, central, honest[..central]), UnlistedData), ref checks);
        Require(LayoutIs(Shift(honest, honest[..central]), UnlistedData), ref checks);
        Require(LayoutIs([.. LayoutBody, .. Shift(honest, LayoutBody)], "archive-prefix", UnlistedData), ref checks);
        Require(LayoutIs(InsertIntoZip(streamed, central, [.. Descriptor(4, signed: true), .. LayoutBody]), UnlistedData), ref checks);
        Require(LayoutIs(streamed, HeaderMismatch), ref checks);
        foreach ((int width, int wrongField) in ((int, int)[])[(4, 4), (4, 8), (4, 12), (8, 8), (8, 16)])
        {
            byte[] described = InsertIntoZip(streamed, central, Descriptor(width, signed: true));
            Require(LayoutIs(Patch(described, (central + wrongField, 0, 4)), HeaderMismatch, UnlistedData), ref checks);
        }
        Require(LayoutIs(InsertIntoZip(streamed, central, LayoutBody[..12]), HeaderMismatch, UnlistedData), ref checks);
    }

    /// <summary>Expects exactly these layout findings. All but a traversal leave the result incomplete.</summary>
    private static bool LayoutIs(byte[] archive, params string[] expected) =>
        WithFixtureDirectory(directory =>
        {
            string path = Path.Combine(directory, "layout.zip");
            File.WriteAllBytes(path, archive);
            ScanResult result = Inspect(path);
            string[] findings = [HeaderMismatch, UnlistedData, "archive-prefix", "archive-traversal"];
            return findings.Intersect(result.Files.Single().Indicators.Select(indicator => indicator.Code)).ToHashSet().SetEquals(expected) &&
                   result.IsPartial == expected.Any(code => code != "archive-traversal");
        });

    private static byte[] Little(long value, int length)
    {
        byte[] bytes = new byte[sizeof(long)];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
        return bytes[..length];
    }

    private static byte[] Patch(byte[] archive, params (int Offset, long Value, int Length)[] edits)
    {
        byte[] result = [.. archive];
        foreach ((int offset, long value, int length) in edits) Little(value, length).CopyTo(result, offset);
        return result;
    }

    private static byte[] ExtraField(ushort tag, byte[] data) => [.. Little(tag, 2), .. Little(data.Length, 2), .. data];

    private static byte[] AlternateName(string name) => ExtraField(0x7075, [1, 0, 0, 0, 0, .. Encoding.UTF8.GetBytes(name)]);

    private static byte[] WithLocalExtra(byte[] archive, byte[] extra) =>
        InsertIntoZip(Patch(archive, (28, extra.Length, 2)), LocalName + "a.txt".Length, extra);

    private static byte[] WithCentralExtra(byte[] archive, byte[] extra)
    {
        int central = FindSignatureOffset(archive, 0x02014B50);
        return InsertIntoZip(Patch(archive, (central + 30, extra.Length, 2)), central + 46 + "a.txt".Length, extra);
    }

    /// <summary>Puts bytes in front of the only entry and keeps its listed offset correct.</summary>
    private static byte[] Shift(byte[] archive, byte[] inserted) => InsertIntoZip(
        Patch(archive, (FindSignatureOffset(archive, 0x02014B50) + 42, inserted.Length, 4)), 0, inserted);

    private static byte[] ListEntryTwice(byte[] archive)
    {
        int central = FindSignatureOffset(archive, 0x02014B50);
        int end = archive.Length - 22;
        byte[] result = InsertIntoZip(archive, end, archive[central..end]);
        return Patch(result, (result.Length - 14, 2, 2), (result.Length - 12, 2, 2));
    }

    /// <summary>Inserts bytes and keeps the end record's directory offset, or its size, correct.</summary>
    private static byte[] InsertIntoZip(byte[] archive, int offset, byte[] inserted)
    {
        byte[] result = [.. archive[..offset], .. inserted, .. archive[offset..]];
        int field = result.Length - 22 + (offset <= FindSignatureOffset(archive, 0x02014B50) ? 16 : 12);
        uint value = BinaryPrimitives.ReadUInt32LittleEndian(result.AsSpan(field));
        return Patch(result, (field, value + inserted.Length, 4));
    }
}
