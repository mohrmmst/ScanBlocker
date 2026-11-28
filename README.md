<a href="./README.en.md">🇬🇧 English</a>

<div dir="rtl">

# ScanBlocker

**ScanBlocker** (اسکن‌بلاکر) ابزاری برای محافظت از میزبان‌های ویندوزی است که اسکن‌های ورودیِ پورت را شناسایی می‌کند و به آن‌ها واکنش نشان می‌دهد. این برنامه از سه بخش تشکیل شده است که با هم در یک نصب‌کنندهٔ MSI واحد عرضه می‌شوند.

## اجزای سیستم

- **سرویس ویندوز `ScanBlockerDefender`** (`src/ScanBlocker.Service`، با حساب `LocalSystem`): رویدادهای Windows Filtering Platform (WFP) را از لاگ Security می‌خواند و مسدودسازی‌های موقت فایروال را مدیریت می‌کند.
- **پنل WPF (ScanBlocker.exe)** (`ScanBlocker-Panel-v1`): داشبورد با پوستهٔ شیشه‌ای (glass)، هشدارها، تاریخچه، تنظیمات سیاست و نمای زندهٔ بسته‌ها.
- **نصب‌کنندهٔ WiX/MSI** (`installer/`): ساخته‌شده با WiX v6؛ سرویس، پنل، میان‌برها و وظیفهٔ اجرای خودکار (startup task) را نصب می‌کند.

پنل و سرویس از طریق یک named pipe محدود (فقط Administrators + LocalSystem) با هم ارتباط برقرار می‌کنند. سرویس با حساب `LocalSystem` اجرا می‌شود و تنها بخشی است که قوانین فایروال را تغییر می‌دهد.

> [!IMPORTANT]
> ScanBlocker قوانین فایروال ویندوز را تغییر می‌دهد، ممیزی امنیتی (security auditing) را فعال می‌کند و یک سرویس LocalSystem نصب می‌کند. پیش از استفاده روی ترافیک عملیاتی، آن را در یک محیط آزمایشگاهی یا روی دستگاه غیرحیاتی آزمایش کنید. برای گزارش آسیب‌پذیری‌ها [SECURITY.md](SECURITY.md) را ببینید.

## ویژگی‌ها

- تشخیص اسکن ورودی بر پایهٔ پورت‌های مجزا، تعداد تلاش‌ها، پورت‌های ردشده و بازهٔ زمانی.
- سیاست جداگانه برای منابع داخلی (خصوصی) در برابر منابع عمومی: اسکن‌های داخلی هشدار می‌دهند و برای مسدودسازی به تأیید شما نیاز دارند؛ اسکن‌های عمومی می‌توانند به‌طور خودکار مسدود شوند.
- رفتار محافظه‌کارانهٔ «مورد اعتماد / UDP» (Trusted/UDP-conservative) تا سرویس‌های رایج به‌جای آنکه بی‌درنگ در فهرست سیاه قرار گیرند، مشاهده و هشدار داده شوند.
- مسدودسازی موقت با انقضا، ارتقای اختیاری برای متخلفان تکراری و فهرست مجاز (allowlist) بر پایهٔ IP و CIDR.
- تشخیص ورود ناموفق (failed-logon) برای RDP (Security 4625، نوع ورود 10)، SQL Server (Application 18456) و FTP/متن‌ساده (Security 4625، نوع ورود 8)؛ هرکدام تنظیمات مستقل و حالت پیش‌فرض فقط‌مشاهده (observe-only) دارند.
- تاریخچهٔ قابل جستجو (حداکثر ۴۰۰ خط اخیر گزارش سرویس) با خروجی CSV.
- عیب‌یابی سلامت سرویس، فایروال، Event Log و سیاست ممیزی.
- اسکریپت اضطراری خلع‌سلاح (`tools/emergency-disarm.ps1`) که فقط قوانین متعلق به ScanBlocker را حذف می‌کند.

## نیازمندی‌های سیستم

- Windows 10/11 یا Windows Server با معماری x64 یا x86 (32-bit) هرجا .NET 10 for Windows پشتیبانی می‌شود (Windows ARM پشتیبانی/تست نشده)؛ نصب‌کنندهٔ منطبق با معماری سیستم را انتخاب کنید.
- برای ساخت: .NET SDK 10 (سنجاق‌شده با `global.json`)، PowerShell 7+ توصیه‌شده، WiX Toolset v6 برای MSI.
- برای اجرای برنامهٔ نصب‌شده: دسترسی Administrator برای تغییرات فایروال/سرویس لازم است (درخواست UAC).

## دانلود و نصب (نسخه ۲.۲.۰)

آخرین نسخه را از [GitHub Releases](https://github.com/mohrmmst/ScanBlocker/releases) دانلود کنید (تگ انتشار `v2.2.0`) و MSI منطبق با معماری سیستم را اجرا کنید. درخواست UAC را تأیید کنید.

- `ScanBlocker-2.2.0-x64.msi` — ویندوزهای ۶۴بیتی (x64).
- `ScanBlocker-2.2.0-x86.msi` — ویندوزهای ۳۲بیتی (x86).

هر دو artifact در هر نسخه منتشر می‌شوند، همراه با `ScanBlocker-Setup-x64.exe` / `ScanBlocker-Setup-x86.exe` و یک فایل چک‌سام ترکیبی `SHA256SUMS.txt` که همهٔ artifactهای هر دو معماری را پوشش می‌دهد. نصب‌کنندهٔ MSI self-contained است؛ نیازی به نصب جداگانهٔ .NET نیست.

برای اعتبارسنجی فایل دانلودشده، هش SHA-256 آن را در PowerShell بگیرید:

```powershell
Get-FileHash .\ScanBlocker-2.2.0-x64.msi -Algorithm SHA256
```

و هش نمایش‌داده‌شده را با خط متناظر در `SHA256SUMS.txt` مقایسه کنید.

### نصب‌کننده چه می‌کند

- سرویس `ScanBlockerDefender` را نصب و راه‌اندازی می‌کند (LocalSystem، شروع خودکار، راه‌اندازی مجدد خودکار پس از خطا).
- پنل را زیر `Program Files\ScanBlocker` (x64) یا `Program Files (x86)\ScanBlocker` (x86) نصب می‌کند و میان‌برهای منوی Start و دسکتاپ می‌سازد.
- وظیفهٔ `ScanBlockerTray` را برای اجرای پنل هنگام ورود Administrators ثبت می‌کند.

### حذف نصب

از Windows Settings → Apps حذف کنید یا `msiexec /x {ProductCode}` را اجرا کنید. حذف نصب سرویس و فایل‌های نصب‌شده را پاک می‌کند اما داده‌های `%ProgramData%\ScanBlocker` و قوانین فایروال فعال را نگه می‌دارد؛ پیش از حذف نصب، مسدودی‌ها را از پنل پاک کنید.

## پشتیبانی از Windows Server

Windows Server هرجا .NET 10 for Windows پشتیبانی می‌شود، با معماری منطبق (x64 یا x86)، پشتیبانی می‌شود.

## ساخت از سورس

نیازمندی‌ها: .NET SDK 10 (سنجاق‌شده با `global.json`)، PowerShell 7+ توصیه‌شده، WiX Toolset v6 برای MSI.

برای دستورهای ساخت، در صورت نیاز محیط PowerShell را تنظیم کنید:

```powershell
$env:DOTNET_ROOT = Join-Path $env:USERPROFILE '.dotnet'; $env:Path = "$env:DOTNET_ROOT;$env:Path"
```

```powershell
# Build
dotnet build ScanBlocker.slnx -c Release

# Test
dotnet test ScanBlocker.slnx -c Release -v q

# Build installer (requires WiX v6); -Arch x64 (default) or -Arch x86
powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer\Build-Installer.ps1 -Arch x64
powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer\Build-Installer.ps1 -Arch x86
```

خروجی‌های نصب‌کننده در `installer/output/` قرار می‌گیرند (`ScanBlocker-Setup-<arch>.exe` و `ScanBlocker-<version>-<arch>.msi`، یعنی `ScanBlocker-<version>-x64.msi` + `ScanBlocker-<version>-x86.msi`؛ فایل‌های MSI همچنین در `installer/bin/<arch>/Release/` باقی می‌مانند). CI روی `windows-latest` برای هر push و PR اجرا می‌شود؛ نسخه‌های دارای تگ هر دو نصب‌کنندهٔ x64 و x86 را می‌سازند و یک GitHub Release با `SHA256SUMS.txt` ترکیبی منتشر می‌کنند.

## ساختار مخزن

```
src/ScanBlocker.Service/     Windows service (detection, enforcement, named pipe server)
src/ScanBlocker.Contracts/   Shared contracts and decision policy
src/ScanBlocker.Tests/       Unit tests
src/Transport/               Named-pipe transport helpers
ScanBlocker-Panel-v1/        WPF control panel
installer/                   WiX MSI + build script
tools/                       Operational and diagnostic PowerShell scripts
docs/                        Stability, testing, and historical notes
.github/                     CI, CodeQL, templates, Dependabot
```

کدهای قدیمی/مرجع (`ScanBlocker.Host`، `ScanBlocker.Engine`، `Harness`، `ScanBlocker.ps1`) صرفاً برای تاریخچه نگه داشته شده‌اند و بخشی از محصول عرضه‌شده نیستند.

## مستندات

- [CONTRIBUTING.md](CONTRIBUTING.md) — راه‌اندازی توسعه، ساخت/تست و قراردادهای PR و commit.
- [SECURITY.md](SECURITY.md) — نحوهٔ گزارش آسیب‌پذیری‌ها.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — انتظارات رفتاری جامعه.
- [CHANGELOG.md](CHANGELOG.md) — یادداشت‌های انتشار.
- [docs/](docs/) — گزارش‌های پایداری و یادداشت‌های تاریخی، از جمله یادداشت‌های فارسی (`docs/fa/`).
- [README.en.md](README.en.md) — نسخهٔ انگلیسی این سند.

## پروانه

[MIT](LICENSE) © 2026 mohrmmst

</div>
