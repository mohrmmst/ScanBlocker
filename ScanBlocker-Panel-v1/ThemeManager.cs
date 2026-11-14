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
    private static readonly string[] Accents = ["#CB5B50", "#087D9B", "#09846C", "#8057BE", "#2878CC"];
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
        var darkBackgrounds = new[] { "#73575B", "#416878", "#426E67", "#655678", "#485F80" };
        var darkCards = new[] { "#896A6D", "#527D8A", "#54877C", "#7B6A8D", "#5A7294" };
        var darkSidebars = new[] { "#654A50", "#365967", "#365F58", "#594B6B", "#3A5273" };
        var lightBackgrounds = new[] { "#FFF3F0", "#EBF8FC", "#ECFAF5", "#F6F1FF", "#EEF6FF" };
        var lightCards = new[] { "#FFFCFB", "#FBFEFF", "#FBFFFD", "#FEFCFF", "#FCFEFF" };
        var lightSidebars = new[] { "#FBE0DA", "#D8F0F6", "#D9F4E9", "#E9DFF9", "#DCEBFA" };
        var lightSelected = new[] { "#F5C5BA", "#B6E2ED", "#B9E9D7", "#D5C4F0", "#BEDBF7" };
        var lightHover = new[] { "#F8D2CA", "#C9EAF1", "#C9EEDF", "#E0D2F6", "#CEE5FA" };
        var darkSelected = new[] { "#A47778", "#6495A3", "#659D90", "#927CAB", "#718DB2" };
        var darkHover = new[] { "#906E70", "#588390", "#588A80", "#806F94", "#607B9D" };
        SetBrush("PageBrush", IsDark ? darkBackgrounds[ThemeIndex] : lightBackgrounds[ThemeIndex]);
        SetBrush("CardBrush", IsDark ? darkCards[ThemeIndex] : lightCards[ThemeIndex]);
        SetBrush("SidebarBrush", IsDark ? darkSidebars[ThemeIndex] : lightSidebars[ThemeIndex]);
        SetBrush("TopBrush", IsDark ? darkCards[ThemeIndex] : lightCards[ThemeIndex]);
        SetBrush("Ink", IsDark ? "#FFFFFF" : "#23364B");
        SetBrush("Muted", IsDark ? "#EDF2FA" : "#52677D");
        SetBrush("Accent", Accents[ThemeIndex]);
        SetBrush("BorderBrushTheme", IsDark ? "#9DAABB" : "#D4E2EC");
        SetBrush("SidebarSelected", IsDark ? darkSelected[ThemeIndex] : lightSelected[ThemeIndex]);
        SetBrush("SidebarHover", IsDark ? darkHover[ThemeIndex] : lightHover[ThemeIndex]);
        SetBrush("FieldBrush", IsDark ? darkSidebars[ThemeIndex] : "#FFFFFF");
        SetBrush("SidebarText", IsDark ? "#FFFFFF" : "#23364B");
        SetBrush("SidebarMuted", IsDark ? "#E8EFF7" : "#506B7E");
        SetBrush("StatusBrush", IsDark ? darkSelected[ThemeIndex] : lightSelected[ThemeIndex]);
    }

    private static void SetBrush(string name, string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        Application.Current.Resources[name] = brush;
    }
}
