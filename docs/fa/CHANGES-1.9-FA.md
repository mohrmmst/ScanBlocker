# ScanBlocker — گزارش تغییرات (نسخهٔ 1.9)

تاریخ: 2026-11-27
شاخه: `master`

این گزارش، تغییرات کامیت‌نشدهٔ فعلی (working tree) را مستند می‌کند. محتوای اصلی دو دسته است: **ارتقای نسخه 1.7 → 1.9** و **بازچینش نوار ابزار در چیدمان پنجره**.

## خلاصهٔ فایل‌های تغییرکرده

| فایل | نوع تغییر |
|------|-----------|
| `Directory.Build.props` | ارتقای نسخه به 1.9.0 |
| `ScanBlocker-Panel-v1/Directory.Build.props` | ارتقای نسخه به 1.9.0 |
| `ScanBlocker-Panel-v1/MainWindow.xaml` | بازچینش نوار ابزار + نمایش نسخه v1.9 |
| `installer/Build-Installer.ps1` | مسیر خروجی MSI به 1.9 |
| `installer/Package.wxs` | نسخهٔ MSI به 1.9.0 |
| `installer/ScanBlocker.Msi.wixproj` | نام خروجی به ScanBlocker-1.9-x64 |

## جزئیات تغییرات

### 1) ارتقای نسخه (1.7.0 → 1.9.0)
- `Directory.Build.props`: `Version` / `AssemblyVersion` / `FileVersion` به `1.9.0` / `1.9.0.0`.
- `ScanBlocker-Panel-v1/Directory.Build.props`: همان ارتقای نسخه برای پنل.
- `installer/Package.wxs`: `Version="1.9.0"` در `Package`.
- `installer/ScanBlocker.Msi.wixproj`: `OutputName` به `ScanBlocker-1.9-x64`.
- `installer/Build-Installer.ps1`: مسیر و نام کپی MSI به `ScanBlocker-1.9-x64.msi`.

### 2) بازچینش نوار ابزار و نسخه در پنل (`MainWindow.xaml`)
- افزودن ردیف جدید (ارتفاع 60) به `ContentRoot` برای نوار ابزار جدا از نوار عنوان.
- انتقال کنترل‌های نوار ابزار (زبان، تم، حالت،刷新) به `Border` ردیف 1 با تراز راست.
- `LastChildFill="False"` روی `DockPanel` نوار عنوان برای چیدمان درست دکمه‌های کنترل پنجره.
- صفحهٔ محتوا از `Grid.Row="1"` به `Grid.Row="2"` منتقل شد.
- نمایش نسخه در سایدبار از `v1.7` به `v1.9`.
- ضخامت خط آیکون ناوبری از `1.8` به `1.9`.

## خروجی نصب‌کنندهٔ مرتبط
- `installer/output/ScanBlocker-1.9-x64.msi` — آخرین ساخت: 2026-11-27 16:53:13
- `installer/output/ScanBlocker-Setup.exe` — آخرین ساخت: 2026-11-27 16:52:29

## یادداشت
- حفظ داده‌های کاربر و قوانین فایروال موجود (بدون تغییر در منطق Engine/Service).
- این تغییرات عمدتاً نسخه‌بندی و رابط کاربری است؛ منطق اصلی تشخیص/پاسخ فایروال دست‌نخورده باقی مانده است.