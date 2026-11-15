using System.IO;
using System.Windows;
namespace ScanBlocker;
internal static class LanguageManager
{
    private static readonly string PathName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ScanBlocker", "language.txt");
    private static readonly (string Fa, string En)[] Texts =
    [
        ("مدیریت امنیت", "SECURITY MANAGEMENT"),
        ("داشبورد امنیتی", "Security dashboard"),
        ("آی‌پی‌های مسدود", "Blocked IPs"),
        ("هشدارهای شبکه داخلی", "Internal network alerts"),
        ("رویدادها", "Events"),
        ("سیاست و فهرست مجاز", "Policy and allowlist"),
        ("وضعیت سرویس", "Service status"),
        ("در حال اتصال...", "Connecting..."),
        ("تغییر حالت روز و شب", "Toggle light and dark mode"),
        ("انتخاب تم", "Choose theme"),
        ("مرجانی", "Coral"),
        ("اقیانوس", "Ocean"),
        ("نعنایی", "Mint"),
        ("اسطوخودوس", "Lavender"),
        ("آسمان", "Sky"),
        ("↻  به‌روزرسانی", "↻  Refresh"),
        ("کنترل و پایش امنیت شبکه", "Network security monitoring"),
        ("پایش ورودی شبکه", "Inbound network monitoring"),
        ("وضعیت زندهٔ سرویس و تصمیم‌های مسدودسازی", "Live service status and blocking decisions"),
        ("وضعیت پایش", "Monitoring status"),
        ("مسدودی فعال", "Active blocks"),
        ("آخرین بررسی", "Last check"),
        ("سیاست تشخیص", "Detection policy"),
        ("در حال خواندن تنظیمات...", "Loading settings..."),
        ("هشدار اسکن داخلی", "Internal scan alerts"),
        ("پیام سرویس", "Service message"),
        ("سرویس ScanBlockerDefender باید در Windows Services فعال باشد. پنل هنگام باز شدن مجوز لازم را از ویندوز درخواست می‌کند.", "The ScanBlockerDefender service must be running. The console requests Windows permission when opened."),
        ("رفع مسدودی انتخاب‌شده", "Unblock selected"),
        ("قوانین فعال", "Active rules"),
        ("فقط قوانین ساخته‌شده توسط سرویس", "Only rules created by the service"),
        ("آخرین رویدادهای سرویس", "Recent service events"),
        ("مسدود کردن IP انتخاب‌شده", "Block selected IP"),
        ("هشدارهای اسکن داخلی", "Internal scan alerts"),
        ("IP داخلی فقط پس از تأیید شما مسدود می‌شود.", "Internal IPs are blocked only after your approval."),
        ("برای کاهش خطای تشخیص، هر سه آستانه باید هم‌زمان برقرار شوند.", "All three thresholds must be met to reduce false detections."),
        ("تعداد پورت متمایز (۱۰ تا ۵۰۰)", "Distinct ports (10–500)"),
        ("حداقل رویداد ثبت‌شده (۲۰ تا ۱۰۰۰۰)", "Minimum recorded events (20–10000)"),
        ("حداقل پورت ردشده (۳ تا ۵۰۰)", "Minimum denied ports (3–500)"),
        ("بازهٔ مشاهده، ثانیه (۱۰ تا ۱۲۰)", "Observation window, seconds (10–120)"),
        ("مدت مسدودی، دقیقه (از ۱ دقیقه)", "Block duration, minutes (minimum 1)"),
        ("نامحدود؛ تا وقتی خودم رفع مسدودی کنم", "Indefinite; until manually unblocked"),
        ("فهرست مجاز؛ هر خط یک IP یا CIDR", "Allowlist; one IP or CIDR per line"),
        ("ذخیرهٔ سیاست", "Save policy")
    ];
    public static bool English { get; private set; }
    public static void Load() { try { English = File.Exists(PathName) && File.ReadAllText(PathName).Trim() == "en"; } catch (IOException) { } catch (UnauthorizedAccessException) { } Apply(); }
    public static void Toggle() { English = !English; Apply(); try { Directory.CreateDirectory(Path.GetDirectoryName(PathName)!); File.WriteAllText(PathName, English ? "en" : "fa"); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
    private static void Apply() { for (int i=0; i<Texts.Length; i++) Application.Current.Resources["Loc"+i] = English ? Texts[i].En : Texts[i].Fa; Application.Current.Resources["LocAllow"] = English ? "Allow selected IP" : "افزودن IP به فهرست مجاز"; Application.Current.Resources["LocObserveOnly"] = English ? "Observation mode: record public scans without automatic blocking" : "حالت مشاهده: ثبت اسکن عمومی بدون مسدودی خودکار"; }
    public static string T(string fa, string en) => English ? en : fa;
}
