using System.Runtime.InteropServices;

namespace DestinyBlackBox;

/// <summary>
/// Applies optional Windows 10/11 DWM frame attributes (dark mode + rounded corners) to the window handle.
/// Fails silently on unsupported OS builds (including Windows 10 1809 / 17763) without throwing or altering
/// handle ownership, following the repo's AllowUnsafeBlocks=false + System32-only DllImport contract.
/// </summary>
internal static class WindowChromeHelper
{
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaUseImmersiveDarkModeBefore20H1 = 19;
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;
    private const int DwmwcpRound = 2;

    internal static bool TryApplyDarkFrame(IntPtr hwnd, uint borderColorBgr)
    {
        if (hwnd == IntPtr.Zero) return false;

        try
        {
            bool applied = false;
            int enabled = 1;
            int hr = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref enabled, sizeof(int));
            if (hr == 0)
            {
                applied = true;
            }
            else if (DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkModeBefore20H1, ref enabled, sizeof(int)) == 0)
            {
                applied = true;
            }

            int corner = DwmwcpRound;
            if (DwmSetWindowAttribute(hwnd, DwmwaWindowCornerPreference, ref corner, sizeof(int)) == 0)
            {
                applied = true;
            }

            int borderColor = unchecked((int)borderColorBgr);
            if (DwmSetWindowAttribute(hwnd, DwmwaBorderColor, ref borderColor, sizeof(int)) == 0)
            {
                applied = true;
            }

            return applied;
        }
        catch
        {
            return false;
        }
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(
        IntPtr hwnd,
        int dwAttribute,
        ref int pvAttribute,
        int cbAttribute);
}
