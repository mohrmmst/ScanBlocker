# راهنمای یکپارچه‌سازی Build اسکن‌بلاک (ScanBlocker)

این مجموعه یک **Overlay پیکربندی Build** است، نه نسخه‌ی سورس‌منتشرشده (Source Release).
هیچ فایل سورس واقعی پروژه در اینجا قرار ندارد و **نمی‌توان ادعای موفقیت Build کرد**؛
موفقیت Build فقط پس از اجرای واقعی دستورات و بررسی خروجی قابل تأیید است.

## ساختار درخت مورد انتظار (پس از استخراج آرشیوها در ریشه)

```
root/
  Directory.Build.props            <- از همین Overlay
  ScanBlocker.slnx                 <- از همین Overlay
  ScanBlocker.Contracts/
    ScanBlocker.Contracts.csproj
    *.cs
  Transport/
    ScanBlocker.Transport.csproj   <- از همین Overlay
    *.cs
```

## استخراج آرشیوها

1. محتویات `Contracts.rar` (فایل پیوست: `ScanBlocker.Contracts.rar`) را مستقیماً در
   **`root/ScanBlocker.Contracts`** استخراج کنید تا فایل‌ها
   `root/ScanBlocker.Contracts/*.cs` و `root/ScanBlocker.Contracts/ScanBlocker.Contracts.csproj`
   ساخته شوند.
2. آرشیو `Transport.rar` خودش شامل پوشه‌ی `Transport` است؛ پس آن را نیز در **ریشه**
   استخراج کنید (نه داخل پوشه Transport) تا از ایجاد مسیر تکراری `Transport/Transport` جلوگیری شود.
3. فایل‌های این Overlay (فقط `Directory.Build.props`، `ScanBlocker.slnx` و
   `Transport/ScanBlocker.Transport.csproj`) را در همان ریشه قرار دهید.
4. اگر کپی مستقل از DTO/سورس‌ها خارج از پوشه‌ی صحیح پروژه وجود دارد، آن‌ها را به پروژه اضافه
   نکنید تا آیتم‌های Compile دوباره تعریف نشوند. پروژه‌های SDK-style به‌صورت خودکار `**/*.cs`
   را شامل می‌شوند و تعریف صریح تکراری ممنوع است.

## پیش‌نیازها

- ویندوز
- .NET 10 SDK

## دستورات کامل Build

این دستورات را از پوشه‌ی `root` اجرا کنید.

```powershell
dotnet --info
dotnet restore .\ScanBlocker.slnx
dotnet build .\ScanBlocker.slnx --configuration Release --no-restore
```

## نکات

- `Directory.Build.props` به‌صورت خودکار توسط MSBuild از ریشه به همه پروژه‌ها ارث می‌رسد؛
  تنظیمات هشدار (TreatWarningsAsErrors و سایر ویژگی‌ها) تغییری نکرده و همان‌طور که هست اعمال می‌شود.
- هیچ `global.json` ارائه نشده، بنابراین هیچ SDK خاصی Pin نشده است.
- هیچ تست زمان اجرا ارائه نشده؛ هیچ پیاده‌سازی احراز هویت یا فایروال تغییر نکرده است.
- ادعایی درباره تأیید همه وابستگی‌ها وجود ندارد؛ وابستگی‌های پکیجی تا انجام Build واقعی اضافه نشده‌اند.

## محدودهٔ اعتبارسنجی این بسته

XML سه فایل پیکربندی و سازگاری مسیرهای نسبی با درخت مورد انتظار بررسی شده است؛
این بررسی به معنی وجود یا بررسی سورس Contracts نیست. هیچ آرشیو یا سورس پیوست خوانده
یا استخراج نشده است. در محیط تولید این بسته، دستور `dotnet` در PATH موجود نبود؛
بنابراین restore، build و تست اجرا نشده‌اند.
