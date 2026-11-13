using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;

namespace ScanBlocker;

public static class ThemeManager
{
    private sealed record ThemePreferences(int Theme, bool Dark);
    private static readonly string PreferencesPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ScanBlocker", "appearance.json");
    private static readonly string[] Accents = ["#FF8B3D", "#17B8CB", "#35C985", "#B57AF2", "#4C91F0"];
    public static int ThemeIndex { get; private set; }
    public static bool IsDark { get; private set; } = true;

    public static void Load()
    {
        try
        {
            if (File.Exists(PreferencesPath))
            {
                var saved = JsonSerializer.Deserialize<ThemePreferences>(File.ReadAllText(PreferencesPath));
                if (saved is not null) { ThemeIndex = Math.Clamp(saved.Theme, 0, 4); IsDark = saved.Dark; }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { }
        Apply();
    }

    public static void Set(int theme, bool dark)
    {
        ThemeIndex = Math.Clamp(theme, 0, 4);
        IsDark = dark;
        Apply();
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(PreferencesPath)!);
            File.WriteAllText(PreferencesPath, JsonSerializer.Serialize(new ThemePreferences(ThemeIndex, IsDark)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static void Apply()
    {
        var darkBackgrounds = new[] { "#0B1425", "#0C1B22", "#0D1D19", "#18132A", "#101C30" };
        var darkCards = new[] { "#19283E", "#19313A", "#19342B", "#2C2142", "#1D3552" };
        var darkSidebars = new[] { "#0C1627", "#101E24", "#10231C", "#1C1530", "#172339" };
        var lightBackgrounds = new[] { "#FAF4EE", "#EDF7F8", "#EEF8F2", "#F7F1FC", "#EEF5FF" };
        var lightCards = new[] { "#FFFCF9", "#F9FFFF", "#FAFFFB", "#FFFBFF", "#FFFFFF" };
        var lightSidebars = new[] { "#263244", "#253B43", "#223E34", "#382C48", "#263951" };
        SetBrush("PageBrush", IsDark ? darkBackgrounds[ThemeIndex] : lightBackgrounds[ThemeIndex]);
        SetBrush("CardBrush", IsDark ? darkCards[ThemeIndex] : lightCards[ThemeIndex]);
        SetBrush("SidebarBrush", IsDark ? darkSidebars[ThemeIndex] : lightSidebars[ThemeIndex]);
        SetBrush("TopBrush", IsDark ? darkCards[ThemeIndex] : "#FFFFFF");
        SetBrush("Ink", IsDark ? "#ECF2FA" : "#172636");
        SetBrush("Muted", IsDark ? "#ACBACE" : "#657689");
        SetBrush("Accent", Accents[ThemeIndex]);
        SetBrush("BorderBrushTheme", IsDark ? "#3C4C62" : "#D7DFE7");
        SetBrush("SidebarSelected", IsDark ? "#3D5068" : "#51637A");
        SetBrush("SidebarHover", IsDark ? "#304354" : "#475B70");
        SetBrush("FieldBrush", IsDark ? "#202E43" : "#FFFFFF");
        SetBrush("SidebarText", "#F3F6FA");
        SetBrush("SidebarMuted", "#B5C4D4");
        SetBrush("StatusBrush", IsDark ? "#263B50" : "#3A5067");
    }

    private static void SetBrush(string name, string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        Application.Current.Resources[name] = brush;
    }
}
