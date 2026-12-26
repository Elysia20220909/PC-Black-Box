using System.IO;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace DestinyBlackBox;

/// <summary>How large the window draws its text. The order is the order the button steps through.</summary>
public enum TextSize { Standard, Small, Smallest }

public sealed record AppSettings(string Language, TextSize TextSize)
{
    public static AppSettings Default { get; } = new("ja", TextSize.Small);
}

public static class SettingsStore
{
    private static readonly string SettingsDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PCBlackBox");

    public static string LoadLanguage() => Load().Language;

    public static AppSettings Load() => Load(SettingsDirectory);

    public static void Save(AppSettings settings) => Save(SettingsDirectory, settings);

    internal static AppSettings Load(string directory)
    {
        try
        {
            string settingsDirectory = SecurityPolicy.ValidateLocalDirectory(directory, mustExist: false);
            if (!Directory.Exists(settingsDirectory)) return AppSettings.Default;
            SecurityPolicy.ValidateLocalDirectory(settingsDirectory, mustExist: true);
            string settingsPath = Path.Combine(settingsDirectory, "settings.json");
            if (!File.Exists(settingsPath)) return AppSettings.Default;
            var info = new FileInfo(settingsPath);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0 || info.Length > 4096) return AppSettings.Default;
            using FileStream stream = SecureFileReader.OpenRead(settingsPath, 4096);
            using JsonDocument document = JsonDocument.Parse(stream, new JsonDocumentOptions { MaxDepth = 4 });
            return new AppSettings(ReadText(document, "language") == "en" ? "en" : "ja", ReadText(document, "textSize") switch
            {
                "standard" => TextSize.Standard,
                "small" => TextSize.Small,
                "smallest" => TextSize.Smallest,
                _ => AppSettings.Default.TextSize
            });
        }
        catch
        {
            return AppSettings.Default;
        }
    }

    private static string? ReadText(JsonDocument document, string name)
    {
        if (!document.RootElement.TryGetProperty(name, out JsonElement value) || value.ValueKind != JsonValueKind.String) return null;
        try { return value.GetString(); }
        catch (InvalidOperationException) { return null; } // An escape that is not valid text.
    }

    /// <summary>Writes every setting, since the file is replaced as a whole. The last window to save wins.</summary>
    internal static void Save(string directory, AppSettings settings)
    {
        string? temporaryPath = null;
        try
        {
            string settingsDirectory = SecurityPolicy.ValidateLocalDirectory(directory, mustExist: false);
            Directory.CreateDirectory(settingsDirectory);
            SecurityPolicy.ValidateLocalDirectory(settingsDirectory, mustExist: true);
            using SafeFileHandle settingsGuard = SecureFileReader.OpenDirectoryGuard(settingsDirectory);
            string settingsPath = Path.Combine(settingsDirectory, "settings.json");
            if (File.Exists(settingsPath) && (File.GetAttributes(settingsPath) & FileAttributes.ReparsePoint) != 0) return;

            temporaryPath = Path.Combine(settingsDirectory, $"settings-{Guid.NewGuid():N}.tmp");
            byte[] data = JsonSerializer.SerializeToUtf8Bytes(new
            {
                language = settings.Language == "en" ? "en" : "ja",
                textSize = settings.TextSize switch { TextSize.Standard => "standard", TextSize.Smallest => "smallest", _ => "small" }
            }, new JsonSerializerOptions { WriteIndented = true });
            using (var stream = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                stream.Write(data);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporaryPath, settingsPath, overwrite: true);
            temporaryPath = null;
        }
        catch { }
        finally
        {
            if (temporaryPath is not null)
            {
                try { File.Delete(temporaryPath); } catch { }
            }
        }
    }
}
