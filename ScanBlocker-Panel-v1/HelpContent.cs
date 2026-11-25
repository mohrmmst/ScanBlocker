namespace ScanBlocker;

internal sealed record HelpSection(string Title, string Body);

internal static class HelpContent
{
    public static HelpSection[] GetSections() =>
    [
        new(LanguageManager.T("۱. شروع کار", "1. Getting started"), LanguageManager.T(
            "ScanBlocker سرویس ویندوز و پنل جداگانه دارد. پنل را باز کنید و درخواست دسترسی مدیر را تأیید کنید. در داشبورد، وضعیت پایش و زمان آخرین بررسی را ببینید. بستن پنجره، سرویس را متوقف نمی‌کند؛ پنل می‌تواند کنار ساعت باقی بماند. از منوی آیکون کنار ساعت پنل را دوباره باز یا از آن خارج شوید.",
            "ScanBlocker has a Windows service and a separate console. Open the console and approve the administrator prompt. Check monitoring status and last poll on the dashboard. Closing the window does not stop the service; the console can remain in the system tray. Use its tray menu to reopen or exit the console.")),
        new(LanguageManager.T("۲. کنترل‌های بالای صفحه", "2. Top controls"), LanguageManager.T(
            "دکمهٔ زبان بین فارسی و English جابه‌جا می‌شود. دکمهٔ خورشید یا ماه حالت روشن و تیره و فهرست رنگ، تم را تغییر می‌دهد. به‌روزرسانی وضعیت تازه را از سرویس می‌خواند. انتخاب زبان و ظاهر برای کاربر ذخیره می‌شود.",
            "The language button switches between Persian and English. The sun/moon button changes light or dark mode, and the theme selector changes color. Refresh reads the latest service status. Language and appearance are saved for the current user.")),
        new(LanguageManager.T("۳. داشبورد و سلامت", "3. Dashboard and health"), LanguageManager.T(
            "داشبورد وضعیت پایش، تعداد مسدودی‌های نمایش‌داده‌شده، آخرین بررسی، خلاصهٔ سیاست و هشدار داخلی را نشان می‌دهد. پیام سرویس خطا، ظرفیت پردازش و وضعیت سرویس، فایروال، Event Log و ممیزی WFP را نمایش می‌دهد. «اختلال» یا قطع ارتباط یعنی باید پیام و دسترسی را بررسی کنید؛ نبود خطا تضمین تشخیص همهٔ اسکن‌ها نیست.",
            "The dashboard shows monitoring status, displayed active blocks, last poll, policy summary and internal alerts. The service message includes errors, processing capacity, service, firewall, Event Log and WFP audit status. A degraded or disconnected state needs investigation; no error is not proof that every scan is detected.")),
        new(LanguageManager.T("۴. آی‌پی‌های مسدود", "4. Blocked IPs"), LanguageManager.T(
            "فهرست، مسدودی‌های مدیریت‌شده توسط سرویس را با زمان، پایان، شواهد و وضعیت نشان می‌دهد. برای رفع، ردیف را انتخاب و «رفع مسدودی انتخاب‌شده» را تأیید کنید. پایان نامحدود یعنی قانون تا رفع دستی باقی می‌ماند. پاسخ وضعیت حداکثر ۱۰۰ مسدودی اخیر را نشان می‌دهد؛ فهرست کامل همهٔ قوانین فایروال نیست.",
            "The list shows service-managed blocks, their time, expiry, evidence and status. Select a row and confirm Unblock selected to remove it. Indefinite blocks remain until manually removed. Status returns at most the latest 100 blocks; this is not a complete list of all firewall rules.")),
        new(LanguageManager.T("۵. هشدارهای شبکه داخلی", "5. Internal network alerts"), LanguageManager.T(
            "اسکن از IP داخلی هشدار می‌دهد و خودکار مسدود نمی‌شود. ردیف را انتخاب کنید: «مسدود کردن» پس از تأیید، قانون با مدت داخلی می‌سازد؛ «افزودن به فهرست مجاز» آن IP را مجاز می‌کند. پیش از تصمیم، مبدا و نقش آن در شبکه را بررسی کنید. اعلان نیز می‌تواند پنجرهٔ تصمیم را باز کند.",
            "A scan from a private IP raises an alert and is not blocked automatically. Select the row: Block, after confirmation, creates a rule using the internal duration; Allow adds the IP to the allowlist. Check the source and its role before deciding. A notification can also open the decision window.")),
        new(LanguageManager.T("۶. بررسی IP و رویدادها", "6. IP investigation and events"), LanguageManager.T(
            "در بررسی IP یک آدرس معتبر وارد کنید تا مسدودی، هشدار یا مشاهدهٔ موجود، شواهد و رویدادهای اخیر مرتبط نمایش داده شوند. صفحهٔ رویدادها جست‌وجوی متنی در رویدادهای اخیر سرویس دارد؛ تاریخچهٔ نامحدود یا گزارش همهٔ ترافیک نیست. تعداد رویدادهای WFP لزوماً تعداد اتصال یکتای شبکه نیست.",
            "Enter a valid address in IP investigation to see matching current blocks, alerts or observations, evidence and recent events. Events provides text search over recent service events; it is not unlimited history or a complete traffic log. WFP event counts are not necessarily unique connection attempts.")),
        new(LanguageManager.T("۷. آستانه‌های تشخیص", "7. Detection thresholds"), LanguageManager.T(
            "در سیاست، پورت متمایز (۱۰ تا ۵۰۰)، حداقل رویداد (۲۰ تا ۱۰۰۰۰)، پورت ردشده (۳ تا ۵۰۰) و بازه (۱۰ تا ۱۲۰ ثانیه) را تنظیم کنید. تعداد پورت ردشده نباید از تعداد پورت متمایز بیشتر باشد. مقادیر پیش‌فرض عمومی ۲۰، ۴۰، ۸ و ۳۰ ثانیه‌اند؛ تنظیم فعلی ممکن است متفاوت باشد. هر سه آستانه و شرایط زمانی باید برقرار شوند.",
            "Set distinct ports (10–500), minimum events (20–10,000), denied ports (3–500) and observation window (10–120 seconds). Denied ports cannot exceed distinct ports. Public defaults are 20, 40, 8 and 30 seconds; current settings may differ. All three thresholds and timing conditions must be met.")),
        new(LanguageManager.T("۸. مشاهده، UDP و IPv6", "8. Observe mode, UDP and IPv6"), LanguageManager.T(
            "حالت مشاهده از مسدودی خودکار اسکن عمومی جلوگیری می‌کند. مسدودسازی خودکار UDP عمومی و IPv6 عمومی هر کدام گزینهٔ جدا دارند و پیش‌فرض خاموش‌اند. رفتار مشاهده و استثنای سرویس‌های مورد اعتماد را نیز در نظر بگیرید. پوشش به رویدادهای قابل دریافت ویندوز وابسته است و تضمین همهٔ انواع اسکن نیست.",
            "Observe mode prevents automatic public-scan blocking. Automatic blocking for public UDP and public IPv6 has separate controls and is off by default. Trusted-service observation rules also apply. Coverage depends on Windows events that are actually available and does not guarantee detection of every scan type.")),
        new(LanguageManager.T("۹. سیاست شبکه داخلی", "9. Internal network policy"), LanguageManager.T(
            "آستانه‌های داخلی جداگانه اختیاری‌اند؛ مقدار خالی از آستانهٔ عمومی استفاده می‌کند. پنجرهٔ آهستهٔ خالی ۹۰۰ ثانیه است و مقدار واردشده باید ۱۲۰ تا ۳۶۰۰ ثانیه باشد. مدت داخلی خالی از مدت عمومی استفاده می‌کند و صفر یعنی تا رفع دستی. IP داخلی همچنان برای مسدودشدن به تصمیم شما نیاز دارد.",
            "Internal thresholds are optional; blank values inherit public thresholds. A blank slow window means 900 seconds; an entered value must be 120–3,600 seconds. A blank internal duration inherits the public duration, while zero means until manually unblocked. An internal IP still requires your decision to block.")),
        new(LanguageManager.T("۱۰. مدت و فهرست مجاز", "10. Duration and allowlist"), LanguageManager.T(
            "مدت عمومی موقت حداقل یک دقیقه است؛ گزینهٔ «تا رفع دستی» مدت نامحدود می‌سازد. در فهرست مجاز هر خط یک IP یا شبکهٔ CIDR بنویسید، مانند 192.168.1.10 یا 192.168.1.0/24؛ حداکثر ۲۰۰ ورودی. اجازه‌دادن به یک محدوده، تشخیص اعضای آن را مستثنا می‌کند؛ قبل از افزودن محدوده دقت کنید.",
            "A temporary public block is at least one minute; the indefinite option lasts until manually removed. Enter one IP or CIDR per allowlist line, such as 192.168.1.10 or 192.168.1.0/24; up to 200 entries. An allowed range excludes its members from detection; choose ranges carefully.")),
        new(LanguageManager.T("۱۱. ذخیره و رفع اشکال", "11. Save and troubleshoot"), LanguageManager.T(
            "پس از ویرایش، «ذخیرهٔ سیاست» را بزنید و پیام موفقیت را بررسی کنید. ورودی نامعتبر ذخیره نمی‌شود. اگر ارتباط قطع است، سرویس ScanBlockerDefender، دسترسی مدیر، فایروال و پیام سلامت را بررسی کنید. پس از تغییر وضعیت سرویس از به‌روزرسانی استفاده کنید. هشدار ظرفیت یعنی ممکن است برخی رویدادها با تأخیر پردازش یا از دست بروند.",
            "After editing, choose Save policy and check the success message. Invalid input is rejected. If disconnected, check the ScanBlockerDefender service, administrator access, firewall and health message. Refresh after service changes. A capacity warning means some events may be delayed or missed.")),
        new(LanguageManager.T("۱۲. محدوده و احتیاط", "12. Scope and limitations"), LanguageManager.T(
            "این ابزار جایگزین فایروال، ضدبدافزار یا پایش کامل شبکه نیست. اسکن آهستهٔ عمومی به‌صورت مشاهده ثبت می‌شود؛ تشخیص و پاسخ در همهٔ شبکه‌ها یا برای همهٔ روش‌ها تضمین نیست. آستانه‌ها را با ترافیک واقعی تنظیم کنید و قبل از حذف برنامه، وضعیت قوانین مدیریت‌شده را بررسی کنید.",
            "This tool does not replace a firewall, anti-malware or complete network monitoring. Slow public scans are recorded as observations; detection and response are not guaranteed for every network or method. Tune thresholds against real traffic and review managed rules before uninstalling."))
    ];
}
