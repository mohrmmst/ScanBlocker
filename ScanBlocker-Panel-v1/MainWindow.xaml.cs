using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using System.Windows.Media;

namespace ScanBlocker;

public partial class MainWindow : Window
{
    private readonly DispatcherTimer _refresh = new() { Interval = TimeSpan.FromSeconds(5) };
    private bool _settingsLoaded;
    private bool _busy;
    private DateTimeOffset _nextSystemHealthCheck;

    private async Task RefreshSystemHealthAsync()
    {
        if (DateTimeOffset.UtcNow < _nextSystemHealthCheck) return;
        _nextSystemHealthCheck = DateTimeOffset.UtcNow.AddMinutes(1);
        try { SystemHealthText.Text = await HealthDiagnostics.ReadAsync(); }
        catch (Exception ex) { SystemHealthText.Text = LanguageManager.T("بررسی سلامت ناموفق بود: ", "Health check failed: ") + ex.Message; }
    }
    private bool _connected;
    private bool _themeReady;
    private bool _exitRequested;
    private readonly NotificationTracker _notifications = new();
    private readonly System.Windows.Forms.NotifyIcon _tray = new();
    private ControlAlert? _notificationAlert;
    private readonly DispatcherTimer _notificationTimer = new() { Interval = TimeSpan.FromSeconds(12) };
    private bool _notificationDisplayed;
    private PrivateDecisionWindow? _decisionWindow;
    private ControlSnapshot? _latestSnapshot;



    public MainWindow()
    {
        InitializeComponent();
        MaxHeight = SystemParameters.MaximizedPrimaryScreenHeight;
        MaxWidth = SystemParameters.MaximizedPrimaryScreenWidth;
        StateChanged += (_, _) => UpdateMaximizeButton();
        _tray.Icon = System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!);
        _tray.Text = "ScanBlocker";
        _tray.Visible = true;
        var menu = new System.Windows.Forms.ContextMenuStrip();
        menu.Items.Add(LanguageManager.T("باز کردن پنل", "Open console"), null, (_, _) => ShowPanel());
        menu.Items.Add(LanguageManager.T("خروج از پنل", "Exit console"), null, (_, _) => { _exitRequested = true; Close(); });
        _tray.ContextMenuStrip = menu;
        _tray.DoubleClick += (_, _) => ShowPanel();
        _tray.BalloonTipClicked += (_, _) => { if (_decisionWindow is not null) _decisionWindow.Activate(); else ShowPanel(); };
        _notificationTimer.Tick += (_, _) => { _notificationTimer.Stop(); _notificationDisplayed = false; ShowNextNotification(); };
        Closing += (_, e) => { if (!_exitRequested) { e.Cancel = true; Hide(); } };

        AppVersionText.Text = GetApplicationVersion();
        ThemeSelector.SelectedIndex = ThemeManager.ThemeIndex;
        _themeReady = true;
        UpdateModeButton();
        ApplyLanguage();
        _refresh.Tick += async (_, _) => await RefreshAsync();
        Closed += (_, _) => { _refresh.Stop(); _notificationTimer.Stop(); _tray.Visible = false; _tray.Dispose(); };
        SelectNavigation("dashboard");
    }

    private static string GetApplicationVersion()
    {
        var version = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version;
        return "v" + (version is null ? "?" : $"{version.Major}.{version.Minor}");
    }

    private void ShowPanel() { Show(); WindowState = WindowState.Normal; Activate(); }

    public void StartMonitoring() { _refresh.Start(); _ = RefreshAsync(); }

    private void CheckNotifications(ControlSnapshot snapshot)
    {
        _notifications.Observe(snapshot.Alerts.Select(a => (a.Ip, a.DetectedUtc)),
            snapshot.Blocks.Where(b => !b.Pending).Select(b => (b.Id, b.Ip)), snapshot.LastError,
            snapshot.PublicObservations.Select(a => (a.Ip, a.DetectedUtc)));
        ShowNextNotification();
    }

    private static string DescribeServiceError(string error) => error switch
    {
        "Detection capacity limit reached; some events may be missed." => LanguageManager.T("ظرفیت تشخیص پر شده است؛ ممکن است برخی رویدادها بررسی نشوند.", error),
        "Event log batch limit reached; monitoring may be delayed." => LanguageManager.T("حجم رویدادهای ویندوز زیاد است؛ ممکن است پایش با تأخیر انجام شود.", error),
        "Outbound flow capacity limit reached; some responses may not be identified." => LanguageManager.T("ظرفیت ثبت اتصال‌های خروجی پر شده است؛ ممکن است برخی پاسخ‌ها شناسایی نشوند.", error),
        _ => error
    };

    private void ShowNextNotification()
    {
        if (_notificationDisplayed || !_notifications.TryTake(out var next) || next is null) return;
        _notificationAlert = next.Type == NoticeType.PrivateScan
            ? _latestSnapshot?.Alerts.FirstOrDefault(a => a.Ip == next.Value && a.DetectedUtc == next.DetectedUtc) : null;
        var (title, message) = next.Type switch
        {
            NoticeType.PrivateScan => (LanguageManager.T("هشدار اسکن داخلی", "Internal scan alert"), LanguageManager.T($"{next.Value} — برای تصمیم‌گیری کلیک کنید.", $"{next.Value} — click to decide.")),
            NoticeType.PublicScan => (LanguageManager.T("اسکن عمومی مشاهده شد", "Public scan observed"), LanguageManager.T($"{next.Value} — مشاهده شد؛ مسدود نشد.", $"{next.Value} — observed; not blocked.")),
            NoticeType.Blocked => (LanguageManager.T("مسدودسازی شبکه", "Network block"), LanguageManager.T($"{next.Value} مسدود شد.", $"{next.Value} was blocked.")),
            _ => (LanguageManager.T("خطای سرویس امنیتی", "Security service error"), DescribeServiceError(next.Value))
        };
        _notificationDisplayed = true;
        _tray.ShowBalloonTip(10000, title, message, System.Windows.Forms.ToolTipIcon.Warning);
        if (_notificationAlert is not null)
        {
            var alert = _notificationAlert;
            var prompt = new PrivateDecisionWindow(alert) { Topmost = true, ShowInTaskbar = false };
            _decisionWindow = prompt;
            prompt.Closed += async (_, _) =>
            {
                _decisionWindow = null;
                _notificationAlert = null;
                if (prompt.Decision != PrivateDecision.Later) await DecidePrivateAsync(alert, prompt.Decision);
                _notificationDisplayed = false;
                ShowNextNotification();
            };
            prompt.Show();
            return;
        }
        _notificationTimer.Stop();
        _notificationTimer.Start();
    }

    private async Task DecidePrivateAsync(ControlAlert alert, PrivateDecision decision)
    {
        try
        {
            var response = await ControlClient.SendAsync(new ControlRequest { Action = decision == PrivateDecision.Block ? "blockPrivate" : "allowPrivate", Ip = alert.Ip });
            if (!response.Success) throw new InvalidOperationException(response.Message);
            if (response.Snapshot is not null) { _settingsLoaded = false; Display(response.Snapshot); }
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, "ScanBlocker"); }
    }

    private void Navigate(object sender, RoutedEventArgs e)
    {
        string tag = (sender as Button)?.Tag?.ToString() ?? "dashboard";
        _currentPage = tag;
        DashboardPage.Visibility = tag == "dashboard" ? Visibility.Visible : Visibility.Collapsed;
        BlocksPage.Visibility = tag == "blocks" ? Visibility.Visible : Visibility.Collapsed;
        AlertsPage.Visibility = tag == "alerts" ? Visibility.Visible : Visibility.Collapsed;
        EventsPage.Visibility = tag == "events" ? Visibility.Visible : Visibility.Collapsed;
        InvestigationPage.Visibility = tag == "investigation" ? Visibility.Visible : Visibility.Collapsed;
        SettingsPage.Visibility = tag == "settings" ? Visibility.Visible : Visibility.Collapsed;
        HelpPage.Visibility = tag == "help" ? Visibility.Visible : Visibility.Collapsed;
        CapturePage.Visibility = tag == "capture" ? Visibility.Visible : Visibility.Collapsed;
        SelectNavigation(tag);
    }

    private void SelectNavigation(string tag)
    {
        foreach (var button in new[] { DashboardNav, BlocksNav, AlertsNav, InvestigationNav, EventsNav, SettingsNav, HelpNav })
        {
            bool selected = (string)button.Tag == tag;
            if (selected) button.SetResourceReference(BackgroundProperty, "SidebarSelected");
            else button.Background = Brushes.Transparent;
            if (selected) button.SetResourceReference(BorderBrushProperty, "Accent");
            else button.BorderBrush = Brushes.Transparent;
            button.SetResourceReference(ForegroundProperty, "SidebarText");
            button.FontWeight = selected ? FontWeights.SemiBold : FontWeights.Normal;
        }
    }

    private async void Language_Click(object sender, RoutedEventArgs e)
    {
        LanguageManager.Toggle();
        ApplyLanguage();
        Navigate(new Button { Tag = _currentPage }, new RoutedEventArgs());
        await RefreshAsync();
    }

    private void ApplyLanguage()
    {
        LanguageButton.Content = LanguageManager.English ? "فا" : "EN";
        ContentRoot.FlowDirection = LanguageManager.English ? FlowDirection.LeftToRight : FlowDirection.RightToLeft;
        foreach (var button in new[] { DashboardNav, BlocksNav, AlertsNav, InvestigationNav, EventsNav, SettingsNav, HelpNav })
            button.HorizontalContentAlignment = LanguageManager.English ? HorizontalAlignment.Left : HorizontalAlignment.Right;
        InvestigationNav.Content = LanguageManager.T("بررسی IP", "IP investigation");
        HelpNav.Content = LanguageManager.T("راهنما", "Help");
        CaptureCardHeading.Text = LanguageManager.T("دریافت بسته‌های شبکه", "Network packet capture");
        OpenCaptureButton.Content = LanguageManager.T("مشاهدهٔ زندهٔ TCP/IP", "View live TCP/IP");
        CaptureHeading.Text = LanguageManager.T("نمایش زندهٔ TCP و UDP بر IPv4", "Live TCP and UDP IPv4 packets");
        CaptureDescription.Text = LanguageManager.T("بسته‌های قابل دریافت روی رابط‌های محلی؛ ۲۰۰ بستهٔ اخیر، به‌روزرسانی هر ۵ ثانیه. این نما همهٔ ترافیک شبکه، IPv6 یا محتوای بسته را نشان نمی‌دهد.", "Packets visible on local interfaces; latest 200, refreshed every 5 seconds. This view does not include all network traffic, IPv6 or packet payloads.");
        var captureHeaders = new[] { LanguageManager.T("زمان", "Time"), LanguageManager.T("مبدأ", "Source"), LanguageManager.T("پورت مبدأ", "Src port"), LanguageManager.T("مقصد", "Destination"), LanguageManager.T("پورت مقصد", "Dst port"), LanguageManager.T("پروتکل", "Protocol"), LanguageManager.T("پرچم", "Flags") };
        for (int i = 0; i < captureHeaders.Length; i++) CaptureGrid.Columns[i].Header = captureHeaders[i];
        HelpHeading.Text = LanguageManager.T("راهنمای ScanBlocker", "ScanBlocker user guide");
        HelpSubtitle.Text = LanguageManager.T("از شروع کار تا تنظیم سیاست‌ها و بررسی هشدارها", "From getting started to policies and alerts");
        HelpItems.ItemsSource = HelpContent.GetSections();
        PublicPolicyHeading.Text = LanguageManager.T("آستانه‌های تشخیص عمومی", "Public detection thresholds");
        ResponsePolicyHeading.Text = LanguageManager.T("نحوهٔ واکنش", "Response options");
        DurationPolicyHeading.Text = LanguageManager.T("مدت مسدودی و فهرست مجاز", "Duration and allowlist");
        InvestigationTitle.Text = LanguageManager.T("بررسی آدرس IP", "Investigate an IP address");
        InvestigationSubtitle.Text = LanguageManager.T("آدرس را وارد کنید تا وضعیت فعلی و رویدادهای اخیر نمایش داده شود.", "Enter an address to see current status and recent events.");
        EventSearch.ToolTip = LanguageManager.T("جست‌وجو در رویدادهای اخیر", "Search recent events");
        LoadHistoryButton.Content = LanguageManager.T("بارگذاری تاریخچه", "Load history");
        ExportHistoryButton.Content = LanguageManager.T("خروجی CSV", "Export CSV");
        HistoryHint.Text = LanguageManager.T("با متن، IP یا تاریخ جست‌وجو کنید؛ تاریخچه تا ۴۰۰ خط اخیر گزارش سرویس را می‌خواند.", "Search by text, IP or date; history loads up to 400 recent service log lines.");
        InvestigationSearch.ToolTip = LanguageManager.T("آدرس IP", "IP address");
        PrivatePolicyTitle.Text = LanguageManager.T("سیاست مستقل شبکه داخلی", "Independent internal network policy");
        AutoBlockUdpInput.Content = LanguageManager.T("مسدودسازی خودکار اسکن UDP عمومی (در غیر این صورت فقط اعلان)", "Automatically block public UDP scans (otherwise alert only)");
        AutoBlockIpv6Input.Content = LanguageManager.T("مسدودسازی خودکار اسکن IPv6 عمومی (در غیر این صورت فقط اعلان)", "Automatically block public IPv6 scans (otherwise alert only)");
        EscalateRepeatInput.Content = LanguageManager.T("افزایش مدت مسدودی خودکار عمومی برای تکرار (پیش‌فرض خاموش)", "Escalate repeated automatic public blocks (off by default)");
        EscalationMaxLabel.Text = LanguageManager.T("سقف مدت افزایشی، دقیقه", "Maximum escalated duration, minutes");
        EscalationWindowLabel.Text = LanguageManager.T("بازهٔ تکرار، ساعت", "Repeat window, hours");
        RdpPolicyHeading.Text = LanguageManager.T("ورود ناموفق از راه دور", "Failed remote-interactive logons");
        RdpPolicyHint.Text = LanguageManager.T("فقط رویداد امنیتی ۴۶۲۵ با نوع ورود ۱۰؛ ثبت ناموفق ورود باید در ویندوز فعال باشد. همهٔ خطاهای RDP/NLA پوشش داده نمی‌شوند. پیش‌فرض فقط مشاهده است.", "Security event 4625, logon type 10 only; Windows failure auditing must be enabled. Not all RDP/NLA failures are covered. Observe only by default.");
        RdpDetectionInput.Content = LanguageManager.T("فعال‌سازی تشخیص ورود ناموفق از راه دور", "Enable failed remote-interactive logon detection");
        RdpAutoBlockInput.Content = LanguageManager.T("مسدودسازی خودکار IP عمومی؛ شبکه داخلی فقط با تأیید", "Automatically block public IPs; private IPs require confirmation");
        RdpThresholdLabel.Text = LanguageManager.T("حداقل خطا (۲ تا ۱۰۰۰)", "Failure threshold (2–1000)");
        RdpWindowLabel.Text = LanguageManager.T("بازه، ثانیه (۳۰ تا ۳۶۰۰)", "Window, seconds (30–3600)");
        RdpDurationLabel.Text = LanguageManager.T("مدت مسدودی، دقیقه (۱ تا ۱۰۰۸۰)", "Block duration, minutes (1–10080)");
        RdpAlertsTitle.Text = LanguageManager.T("ورودهای ناموفق از راه دور", "Failed remote-interactive logons");
        RdpAlertsHint.Text = LanguageManager.T("رویداد ۴۶۲۵، نوع ۱۰؛ این تشخیص همهٔ خطاهای RDP را پوشش نمی‌دهد.", "Event 4625, type 10; not all RDP failures are covered.");
        BlockRdpButton.Content = LanguageManager.T("مسدود کردن IP انتخاب‌شده", "Block selected IP");
        SqlPolicyHeading.Text = LanguageManager.T("ورود ناموفق SQL Server", "Failed SQL Server logons");
        SqlPolicyHint.Text = LanguageManager.T("رویداد Application با شناسهٔ 18456. فقط ورودهای ناموفق ثبت‌شدهٔ SQL Server را می‌خواند؛ پیش‌فرض فقط مشاهده است.", "Application event 18456. Reads only recorded SQL Server failed logons; observe only by default.");
        SqlDetectionInput.Content = LanguageManager.T("فعال‌سازی تشخیص ورود ناموفق SQL Server", "Enable failed SQL Server logon detection");
        SqlAutoBlockInput.Content = LanguageManager.T("مسدودسازی خودکار IP عمومی؛ شبکه داخلی فقط با تأیید", "Automatically block public IPs; private IPs require confirmation");
        SqlThresholdLabel.Text = LanguageManager.T("حداقل خطا (۲ تا ۱۰۰۰)", "Failure threshold (2-1000)");
        SqlWindowLabel.Text = LanguageManager.T("پنجرهٔ زمانی (۳۰ تا ۳۶۰۰)", "Window, seconds (30-3600)");
        SqlDurationLabel.Text = LanguageManager.T("مدت مسدودی، دقیقه (۱ تا ۱۰۰۸۰)", "Block duration, minutes (1-10080)");
        SqlAlertsTitle.Text = LanguageManager.T("ورودهای ناموفق SQL Server", "Failed SQL Server logons");
        SqlAlertsHint.Text = LanguageManager.T("رویداد 18456 در Application log؛ IP از پیام رویداد استخراج می‌شود.", "Application event 18456; IP is parsed from the event message.");
        BlockSqlButton.Content = LanguageManager.T("مسدود کردن IP انتخاب‌شده", "Block selected IP");
        FtpPolicyHeading.Text = LanguageManager.T("ورود ناموفق FTP/Cleartext", "Failed FTP/cleartext logons");
        FtpPolicyHint.Text = LanguageManager.T("رویداد امنیتی 4625 با نوع ورود ۸ (NetworkCleartext). ممکن است شامل سرویس‌های cleartext دیگر هم باشد؛ پیش‌فرض فقط مشاهده است.", "Security event 4625, logon type 8 (NetworkCleartext). May include other cleartext services; observe only by default.");
        FtpDetectionInput.Content = LanguageManager.T("فعال‌سازی تشخیص ورود ناموفق FTP/Cleartext", "Enable failed FTP/cleartext logon detection");
        FtpAutoBlockInput.Content = LanguageManager.T("مسدودسازی خودکار IP عمومی؛ شبکه داخلی فقط با تأیید", "Automatically block public IPs; private IPs require confirmation");
        FtpThresholdLabel.Text = LanguageManager.T("حداقل خطا (۲ تا ۱۰۰۰)", "Failure threshold (2-1000)");
        FtpWindowLabel.Text = LanguageManager.T("پنجرهٔ زمانی (۳۰ تا ۳۶۰۰)", "Window, seconds (30-3600)");
        FtpDurationLabel.Text = LanguageManager.T("مدت مسدودی، دقیقه (۱ تا ۱۰۰۸۰)", "Block duration, minutes (1-10080)");
        FtpAlertsTitle.Text = LanguageManager.T("ورودهای ناموفق FTP/Cleartext", "Failed FTP/cleartext logons");
        FtpAlertsHint.Text = LanguageManager.T("رویداد 4625 نوع ۸؛ ممکن است همهٔ شکست‌های FTP را پوشش ندهد.", "Event 4625 type 8; may not cover all FTP failures.");
        BlockFtpButton.Content = LanguageManager.T("مسدود کردن IP انتخاب‌شده", "Block selected IP");
        PrivatePolicyHelp.Text = LanguageManager.T("خالی: استفاده از آستانه یا مدت عمومی؛ پنجرهٔ آهستهٔ خالی: ۹۰۰ ثانیه. IP داخلی فقط با انتخاب شما مسدود می‌شود.", "Blank: inherit public threshold or duration; a blank slow window means 900 seconds. Internal IPs require your decision to block.");
        PrivatePortsLabel.Text = LanguageManager.T("پورت‌های متمایز داخلی (۱۰ تا ۵۰۰)", "Internal distinct ports (10–500)");
        PrivateEventsLabel.Text = LanguageManager.T("حداقل رویداد داخلی (۲۰ تا ۱۰۰۰۰)", "Internal minimum events (20–10000)");
        PrivateDeniedLabel.Text = LanguageManager.T("پورت‌های ردشدهٔ داخلی (۳ تا ۵۰۰)", "Internal denied ports (3–500)");
        PrivateSlowLabel.Text = LanguageManager.T("پنجرهٔ تشخیص آهستهٔ داخلی، ثانیه (۱۲۰ تا ۳۶۰۰)", "Internal slow detection window, seconds (120–3600)");
        PrivateDurationLabel.Text = LanguageManager.T("مدت مسدودی داخلی، دقیقه (۰: نامحدود)", "Internal block duration, minutes (0: indefinite)");
        UpdateInvestigation();
        if (_tray.ContextMenuStrip is { Items.Count: >= 2 } menu)
        {
            menu.Items[0].Text = LanguageManager.T("باز کردن پنل", "Open console");
            menu.Items[1].Text = LanguageManager.T("خروج از پنل", "Exit console");
        }
        var blockHeaders = new[] {
            LanguageManager.T("آدرس IP", "Remote IP"), LanguageManager.T("زمان تشخیص (UTC)", "Detected UTC"),
            LanguageManager.T("پایان مسدودی", "Expires"), LanguageManager.T("شواهد", "Evidence"), LanguageManager.T("وضعیت", "Status") };
        var alertHeaders = new[] {
            LanguageManager.T("آدرس IP", "IP"), LanguageManager.T("زمان تشخیص (UTC)", "Detected UTC"),
            LanguageManager.T("پورت‌ها", "Ports"), LanguageManager.T("رویدادها", "Events"),
            LanguageManager.T("پورت‌های ردشده", "Denied ports") };
        for (int i = 0; i < blockHeaders.Length; i++) BlocksGrid.Columns[i].Header = blockHeaders[i];
        for (int i = 0; i < alertHeaders.Length; i++) AlertsGrid.Columns[i].Header = alertHeaders[i];
    }

    private string _currentPage = "dashboard";

    private void Theme_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!_themeReady || ThemeSelector.SelectedIndex < 0) return;
        ThemeManager.Set(ThemeSelector.SelectedIndex, ThemeManager.IsDark);
    }

    private void Mode_Click(object sender, RoutedEventArgs e)
    {
        ThemeManager.Set(ThemeSelector.SelectedIndex, !ThemeManager.IsDark);
        UpdateModeButton();
    }

    private void UpdateModeButton() => ModeButton.Content = ThemeManager.IsDark ? "☀" : "☾";

    private async void OpenCapture_Click(object sender, RoutedEventArgs e)
    {
        Navigate(new Button { Tag = "capture" }, new RoutedEventArgs());
        await RefreshAsync();
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshAsync();

    private async Task RefreshAsync()
    {
        _ = RefreshSystemHealthAsync();
        if (_busy) return;
        _busy = true;
        try
        {
            var result = await ControlClient.SendAsync(new ControlRequest { Action = _currentPage == "capture" ? "capture" : "status" });
            if (!result.Success || result.Snapshot is null) throw new InvalidOperationException(result.Message);
            Display(result.Snapshot);
        }
        catch (Exception ex)
        {
            _connected = false;
            if (_currentPage == "capture") { CaptureGrid.ItemsSource = null; CaptureStatus.Text = LanguageManager.T("اتصال به سرویس قطع است؛ نمایش زنده متوقف شد.", "Service disconnected; live view stopped."); }
            SaveButton.IsEnabled = false;
            UnblockButton.IsEnabled = false;
            BlockPrivateButton.IsEnabled = false;
            AllowPrivateButton.IsEnabled = false;
            BlockRdpButton.IsEnabled = false;
            SideStatus.Text = LanguageManager.T("اتصال برقرار نیست", "Disconnected");
            HealthText.Text = LanguageManager.T("قطع", "Offline");
            BlockCountText.Text = "—";
            LastPollText.Text = "—";
            PolicySummary.Text = LanguageManager.T("برای مشاهده و تغییر سیاست، سرویس را اجرا کنید.", "Start the service to view or change the policy.");
            ErrorText.Text = ex is UnauthorizedAccessException
                ? LanguageManager.T("دسترسی به کانال سرویس رد شد؛ پنل را با دسترسی مدیر باز کنید.", "Service access was denied; open the console as administrator.")
                : ex is TimeoutException ? LanguageManager.T("سرویس در مهلت مقرر پاسخ نداد.", "The service did not respond in time.")
                : LanguageManager.T("ارتباط با سرویس برقرار نشد: ", "Could not connect to the service: ") + ex.Message;
            ConnectionHelp.Visibility = Visibility.Visible;
        }
        finally { _busy = false; }
    }

    private void Display(ControlSnapshot snapshot)
    {
        _latestSnapshot = snapshot;
        if (_currentPage == "capture")
        {
            CaptureGrid.ItemsSource = snapshot.LivePackets;
            CaptureStatus.Text = LanguageManager.T($"رابط فعال: {snapshot.PacketCaptureInterfaces ?? 0} | خطای رابط: {snapshot.PacketCaptureFailures ?? 0} | بستهٔ جایگزین‌شده در بافر: {snapshot.LiveCaptureOverwritten:N0}", $"Active interfaces: {snapshot.PacketCaptureInterfaces ?? 0} | Interface errors: {snapshot.PacketCaptureFailures ?? 0} | Buffer entries overwritten: {snapshot.LiveCaptureOverwritten:N0}");
        }
        CheckNotifications(snapshot);
        _connected = true;
        SaveButton.IsEnabled = true;
        ConnectionHelp.Visibility = Visibility.Collapsed;
        SideStatus.Text = snapshot.Health == "Monitoring" ? LanguageManager.T("فعال", "Active") : LanguageManager.T("نیازمند بررسی", "Needs attention");
        HealthText.Text = snapshot.Health == "Monitoring" ? LanguageManager.T("در حال پایش", "Monitoring") : LanguageManager.T("اختلال", "Degraded");
        BlockCountText.Text = snapshot.Blocks.Count(b => !b.Pending).ToString();
        LastPollText.Text = snapshot.LastPollUtc == default ? LanguageManager.T("هنوز اجرا نشده", "Not yet checked") : snapshot.LastPollUtc.ToLocalTime().ToString("HH:mm:ss");
        ErrorText.Text = string.IsNullOrEmpty(snapshot.LastError) ? LanguageManager.T("خطایی گزارش نشده است.", "No error reported.") : DescribeServiceError(snapshot.LastError);
        PacketCaptureText.Text = snapshot.PacketCaptureInterfaces is null
            ? LanguageManager.T("وضعیت دریافت بسته در این نسخه در دسترس نیست.", "Packet capture status is unavailable in this version.")
            : LanguageManager.T($"دریافت آزمایشی TCP/IPv4: رابط فعال {snapshot.PacketCaptureInterfaces}، خطا {snapshot.PacketCaptureFailures}، مجموع بسته‌ها از شروع سرویس {snapshot.PacketCaptureParsed:N0}، نمونهٔ ازدست‌رفته {snapshot.PacketCaptureDropped:N0}. فقط ثبت، بدون مسدودی.",
                $"Experimental TCP/IPv4 capture: {snapshot.PacketCaptureInterfaces} active interfaces, {snapshot.PacketCaptureFailures} failures, {snapshot.PacketCaptureParsed:N0} packets since service startup, {snapshot.PacketCaptureDropped:N0} dropped samples. Observe only.");
        if (snapshot.KnownResponseEvents is not null)
            PacketCaptureText.Text += LanguageManager.T($"\nمجموع پاسخ‌های تطبیق‌یافته از شروع سرویس: {snapshot.KnownResponseEvents:N0}", $"\nMatched outbound responses since service startup: {snapshot.KnownResponseEvents:N0}");
        PacketCaptureText.Text += LanguageManager.T($"\nاستثنا از شروع سرویس: فهرست مجاز {snapshot.AllowedSourceEvents:N0}، مبدأ ویژه یا نامعتبر {snapshot.SpecialSourceEvents:N0}.",
            $"\nExcluded since startup: allowlisted sources {snapshot.AllowedSourceEvents:N0}; special or invalid sources {snapshot.SpecialSourceEvents:N0}.");
        foreach (var capacity in snapshot.PolicyCapacity)
            PacketCaptureText.Text += LanguageManager.T(
                $"\n{capacity.Name}: مبدأ {capacity.Sources:N0}، رویداد فعال {capacity.Events:N0} در {capacity.Buckets:N0} گروه؛ افت تجمعی {capacity.Drops:N0}" + (capacity.Drops > 0 ? $" ({capacity.LastReason})" : ""),
                $"\n{capacity.Name}: {capacity.Sources:N0} sources, {capacity.Events:N0} active events in {capacity.Buckets:N0} buckets; cumulative drops {capacity.Drops:N0}" + (capacity.Drops > 0 ? $" ({capacity.LastReason})" : ""));
        PolicySummary.Text = $"{snapshot.Settings.DistinctPorts} پورت متفاوت، {snapshot.Settings.MinimumAttempts} رویداد و " +
            $"{snapshot.Settings.MinimumDeniedPorts} پورت ردشده در {snapshot.Settings.WindowSeconds} ثانیه؛ " +
            (snapshot.Settings.ObserveOnly ? "حالت مشاهده؛ بدون مسدودی خودکار عمومی. " : snapshot.Settings.BlockMinutes == 0 ? "مسدودی تا رفع دستی. " :
                $"مسدودی موقت {snapshot.Settings.BlockMinutes} دقیقه. ") +
            "اسکن IP داخلی هشدار می‌دهد و مسدودی آن با تأیید شما انجام می‌شود.";
        if (LanguageManager.English)
            PolicySummary.Text = $"{snapshot.Settings.DistinctPorts} distinct ports, {snapshot.Settings.MinimumAttempts} events and {snapshot.Settings.MinimumDeniedPorts} denied ports within {snapshot.Settings.WindowSeconds} seconds; " +
                (snapshot.Settings.ObserveOnly ? "observation mode; no automatic public blocks. " : snapshot.Settings.BlockMinutes == 0 ? "blocked until manually removed. " : $"blocked for {snapshot.Settings.BlockMinutes} minutes. ") +
                "Internal IPs generate an alert and require your approval to block.";
        string? selectedBlockIp = (BlocksGrid.SelectedItem as ControlBlock)?.Ip;
        string? selectedAlertIp = (AlertsGrid.SelectedItem as ControlAlert)?.Ip;
        BlocksGrid.ItemsSource = snapshot.Blocks;
        AlertsGrid.ItemsSource = snapshot.Alerts;
        string? selectedRdpIp = (RdpAlertsGrid.SelectedItem as ControlRdpAlert)?.Ip;
        RdpAlertsGrid.ItemsSource = snapshot.RdpAlerts;
        RdpAlertsGrid.SelectedItem = snapshot.RdpAlerts.FirstOrDefault(x => x.Ip == selectedRdpIp);
        BlockRdpButton.IsEnabled = _connected && RdpAlertsGrid.SelectedItem is ControlRdpAlert;
        string? selectedSqlIp = (SqlAlertsGrid.SelectedItem as ControlRdpAlert)?.Ip;
        SqlAlertsGrid.ItemsSource = snapshot.SqlAlerts;
        SqlAlertsGrid.SelectedItem = snapshot.SqlAlerts.FirstOrDefault(x => x.Ip == selectedSqlIp);
        BlockSqlButton.IsEnabled = _connected && SqlAlertsGrid.SelectedItem is ControlRdpAlert;
        string? selectedFtpIp = (FtpAlertsGrid.SelectedItem as ControlRdpAlert)?.Ip;
        FtpAlertsGrid.ItemsSource = snapshot.FtpAlerts;
        FtpAlertsGrid.SelectedItem = snapshot.FtpAlerts.FirstOrDefault(x => x.Ip == selectedFtpIp);
        BlockFtpButton.IsEnabled = _connected && FtpAlertsGrid.SelectedItem is ControlRdpAlert;
        BlocksGrid.SelectedItem = snapshot.Blocks.FirstOrDefault(x => x.Ip == selectedBlockIp);
        AlertsGrid.SelectedItem = snapshot.Alerts.FirstOrDefault(x => x.Ip == selectedAlertIp);
        AlertsSummary.Text = snapshot.Alerts.Count == 0 ? LanguageManager.T("هشدار داخلی ثبت نشده است.", "No internal alerts.") : LanguageManager.T($"{snapshot.Alerts.Count} هشدار داخلی؛ برای بررسی به بخش هشدارهای شبکه داخلی بروید.", $"{snapshot.Alerts.Count} internal alerts; open Internal alerts to review.");
        BlockPrivateButton.IsEnabled = AlertsGrid.SelectedItem is ControlAlert;
        AllowPrivateButton.IsEnabled = AlertsGrid.SelectedItem is ControlAlert;
        UnblockButton.IsEnabled = BlocksGrid.SelectedItem is ControlBlock;
        UpdateEvents();
        UpdateInvestigation();
        if (_settingsLoaded) return;
        PortsInput.Text = snapshot.Settings.DistinctPorts.ToString();
        AttemptsInput.Text = snapshot.Settings.MinimumAttempts.ToString();
        DeniedInput.Text = snapshot.Settings.MinimumDeniedPorts.ToString();
        WindowInput.Text = snapshot.Settings.WindowSeconds.ToString();
        ObserveOnlyInput.IsChecked = snapshot.Settings.ObserveOnly;
        AutoBlockUdpInput.IsChecked = snapshot.Settings.AutoBlockUdp;
        AutoBlockIpv6Input.IsChecked = snapshot.Settings.AutoBlockIpv6;
        EscalateRepeatInput.IsChecked = snapshot.Settings.EscalateRepeatBlocks;
        EscalationMaxInput.Text = snapshot.Settings.EscalationMaxMinutes.ToString();
        EscalationWindowInput.Text = snapshot.Settings.EscalationWindowHours.ToString();
        RdpDetectionInput.IsChecked = snapshot.Settings.RdpDetectionEnabled;
        RdpAutoBlockInput.IsChecked = snapshot.Settings.RdpAutoBlockPublic;
        RdpThresholdInput.Text = snapshot.Settings.RdpFailureThreshold.ToString();
        RdpWindowInput.Text = snapshot.Settings.RdpWindowSeconds.ToString();
        RdpDurationInput.Text = snapshot.Settings.RdpBlockMinutes.ToString();
        SqlDetectionInput.IsChecked = snapshot.Settings.SqlDetectionEnabled;
        SqlAutoBlockInput.IsChecked = snapshot.Settings.SqlAutoBlockPublic;
        SqlThresholdInput.Text = snapshot.Settings.SqlFailureThreshold.ToString();
        SqlWindowInput.Text = snapshot.Settings.SqlWindowSeconds.ToString();
        SqlDurationInput.Text = snapshot.Settings.SqlBlockMinutes.ToString();
        FtpDetectionInput.IsChecked = snapshot.Settings.FtpDetectionEnabled;
        FtpAutoBlockInput.IsChecked = snapshot.Settings.FtpAutoBlockPublic;
        FtpThresholdInput.Text = snapshot.Settings.FtpFailureThreshold.ToString();
        FtpWindowInput.Text = snapshot.Settings.FtpWindowSeconds.ToString();
        FtpDurationInput.Text = snapshot.Settings.FtpBlockMinutes.ToString();
        PrivatePortsInput.Text = snapshot.Settings.PrivateDistinctPorts?.ToString() ?? "";
        PrivateEventsInput.Text = snapshot.Settings.PrivateMinimumAttempts?.ToString() ?? "";
        PrivateDeniedInput.Text = snapshot.Settings.PrivateMinimumDeniedPorts?.ToString() ?? "";
        PrivateSlowInput.Text = snapshot.Settings.PrivateSlowWindowSeconds?.ToString() ?? "";
        PrivateDurationInput.Text = snapshot.Settings.PrivateBlockMinutes?.ToString() ?? "";
        InfiniteBlockInput.IsChecked = snapshot.Settings.BlockMinutes == 0;
        DurationInput.Text = snapshot.Settings.BlockMinutes == 0 ? "30" : snapshot.Settings.BlockMinutes.ToString();
        WhitelistInput.Text = string.Join(Environment.NewLine, snapshot.Settings.Whitelist);
        _settingsLoaded = true;
    }

    private List<string>? _loadedHistory;

    private async void LoadHistory_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var response = await ControlClient.SendAsync(new ControlRequest { Action = "history" });
            if (!response.Success) throw new InvalidOperationException(response.Message);
            _loadedHistory = response.History;
            UpdateEvents();
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, LanguageManager.T("خطای تاریخچه", "History error")); }
    }

    private void ExportHistory_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog { Filter = "CSV (*.csv)|*.csv", FileName = "scanblocker-events.csv" };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var rows = EventsList.Items.Cast<string>().Select(value => "\"" + value.Replace("\"", "\"\"") + "\"");
            System.IO.File.WriteAllLines(dialog.FileName, new[] { "Event" }.Concat(rows), new System.Text.UTF8Encoding(true));
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, LanguageManager.T("خطای خروجی", "Export error")); }
    }

    private void EventSearch_Changed(object sender, TextChangedEventArgs e) => UpdateEvents();
    private void InvestigationSearch_Changed(object sender, TextChangedEventArgs e) => UpdateInvestigation();

    private void UpdateEvents()
    {
        if (EventsList is null || EventSearch is null || _latestSnapshot is null) return;
        string query = EventSearch.Text.Trim();
        var source = _loadedHistory ?? _latestSnapshot.Events;
        EventsList.ItemsSource = source.Where(x => x.Contains(query, StringComparison.OrdinalIgnoreCase)).ToList();
    }

    private void UpdateInvestigation()
    {
        if (InvestigationResult is null || InvestigationSearch is null) return;
        string query = InvestigationSearch.Text.Trim();
        if (!System.Net.IPAddress.TryParse(query, out var parsed))
        {
            InvestigationResult.Text = LanguageManager.T("یک آدرس IP معتبر وارد کنید.", "Enter a valid IP address.");
            return;
        }
        if (_latestSnapshot is null)
        {
            InvestigationResult.Text = LanguageManager.T("اتصال به سرویس برقرار نیست.", "Service is not connected.");
            return;
        }
        string ip = parsed.ToString();
        var block = _latestSnapshot.Blocks.FirstOrDefault(x => x.Ip == ip);
        var alert = _latestSnapshot.Alerts.FirstOrDefault(x => x.Ip == ip);
        var observation = _latestSnapshot.PublicObservations.FirstOrDefault(x => x.Ip == ip);
        string boundary = parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? @"[0-9.]" : @"[0-9a-fA-F:.]";
        string pattern = "(?<!" + boundary + ")" + System.Text.RegularExpressions.Regex.Escape(ip) + "(?!" + boundary + ")";
        var events = _latestSnapshot.Events.Where(x => System.Text.RegularExpressions.Regex.IsMatch(x, pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase)).ToArray();
        var lines = new List<string> { ip, "" };
        lines.Add(block is null ? LanguageManager.T("مسدودی فعال در فهرست سرویس یافت نشد.", "No active managed block found.") :
            LanguageManager.T($"مسدودی: {block.StatusLabel} | پایان: {block.ExpiresLabel}\nشواهد: {block.Reason}", $"Block: {block.StatusLabel} | Expires: {block.ExpiresLabel}\nEvidence: {block.Reason}"));
        foreach (var item in new[] { alert, observation }.Where(x => x is not null))
        {
            string protocol = item!.Protocol == 17 ? "UDP" : "TCP";
            string decision = item.DecisionReason switch
            {
                "private-needs-decision" => LanguageManager.T("IP داخلی؛ منتظر تصمیم کاربر", "Private IP; awaiting user decision"),
                "trusted-service" => LanguageManager.T("سرویس مورد اعتماد؛ فقط مشاهده", "Trusted service; observation only"),
                "udp-conservative" => LanguageManager.T("UDP با سیاست محتاطانه فقط مشاهده شد؛ هویت سرویس تأیید نشده است", "UDP observed under conservative policy; service identity not verified"),
                "policy-observe" => LanguageManager.T("سیاست فعلی مسدودسازی خودکار را مجاز نمی‌کند", "Current policy does not allow automatic blocking"),
                "slow-scan" => LanguageManager.T("اسکن آهسته؛ فقط مشاهده", "Slow scan; observation only"),
                _ => LanguageManager.T("دلیل تصمیم در داده موجود نیست", "Decision reason not available")
            };
            lines.Add(LanguageManager.T("تصمیم: ", "Decision: ") + decision);
            lines.Add(LanguageManager.T($"تشخیص: {item.DetectedUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} | پروتکل: {protocol} | پورت‌ها: {item.DistinctPorts} | رویدادها: {item.Attempts} | پورت‌های ردشده: {item.DeniedPorts}",
                $"Detection: {item.DetectedUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} | Protocol: {protocol} | Ports: {item.DistinctPorts} | Events: {item.Attempts} | Denied ports: {item.DeniedPorts}"));
            if (item.FirstObservedUtc is { } first && item.LastObservedUtc is { } last)
                lines.Add(LanguageManager.T($"بازهٔ شواهد: {first.ToLocalTime():yyyy-MM-dd HH:mm:ss} تا {last.ToLocalTime():yyyy-MM-dd HH:mm:ss}", $"Evidence window: {first.ToLocalTime():yyyy-MM-dd HH:mm:ss} to {last.ToLocalTime():yyyy-MM-dd HH:mm:ss}"));
            if (item.PacketDropEvents is not null)
                lines.Add(LanguageManager.T($"رویدادهای WFP: بستهٔ حذف‌شده {item.PacketDropEvents}، اتصال ردشده {item.DeniedConnectionEvents}، اتصال مجاز {item.AllowedConnectionEvents}. این اعداد تعداد تلاش یکتا نیستند.",
                    $"WFP events: packet drops {item.PacketDropEvents}, denied connections {item.DeniedConnectionEvents}, allowed connections {item.AllowedConnectionEvents}. These are not unique attempts."));
        }
        lines.Add("");
        lines.Add(LanguageManager.T("رویدادهای اخیر مرتبط (حداکثر ۱۰۰ رویداد آخر سرویس):", "Matching recent events (up to the last 100 service events):"));
        lines.AddRange(events.Length == 0 ? new[] { LanguageManager.T("رویدادی یافت نشد.", "No matching events found.") } : events);
        InvestigationResult.Text = string.Join(Environment.NewLine, lines);
    }

    private void BlocksSelectionChanged(object sender, SelectionChangedEventArgs e) =>
        UnblockButton.IsEnabled = _connected && BlocksGrid.SelectedItem is ControlBlock;

    private void AlertsSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        BlockPrivateButton.IsEnabled = _connected && AlertsGrid.SelectedItem is ControlAlert;
        AllowPrivateButton.IsEnabled = _connected && AlertsGrid.SelectedItem is ControlAlert;
    }

    private async void AllowPrivate_Click(object sender, RoutedEventArgs e)
    {
        if (AlertsGrid.SelectedItem is not ControlAlert alert) return;
        if (MessageBox.Show(LanguageManager.T($"IP داخلی {alert.Ip} به فهرست مجاز اضافه شود؟", $"Add internal IP {alert.Ip} to the allowlist?"), "ScanBlocker", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        try
        {
            var response = await ControlClient.SendAsync(new ControlRequest { Action = "allowPrivate", Ip = alert.Ip });
            if (!response.Success) throw new InvalidOperationException(response.Message);
            if (response.Snapshot is not null) { _settingsLoaded = false; Display(response.Snapshot); }
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, "ScanBlocker"); }
    }

    private void RdpAlertsSelectionChanged(object sender, SelectionChangedEventArgs e) =>
        BlockRdpButton.IsEnabled = _connected && RdpAlertsGrid.SelectedItem is ControlRdpAlert;

    private async void BlockRdp_Click(object sender, RoutedEventArgs e)
    {
        if (RdpAlertsGrid.SelectedItem is not ControlRdpAlert alert) return;
        if (MessageBox.Show(LanguageManager.T($"IP {alert.Ip} برای مدت سیاست ورود ناموفق مسدود شود؟", $"Block {alert.Ip} for the failed-logon policy duration?"), "ScanBlocker", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        try
        {
            var response = await ControlClient.SendAsync(new ControlRequest { Action = "blockRdp", Ip = alert.Ip });
            if (!response.Success) throw new InvalidOperationException(response.Message);
            if (response.Snapshot is not null) Display(response.Snapshot);
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, LanguageManager.T("خطای مسدودسازی", "Block error")); }
    }

    private void SqlAlertsSelectionChanged(object sender, SelectionChangedEventArgs e) =>
        BlockSqlButton.IsEnabled = _connected && SqlAlertsGrid.SelectedItem is ControlRdpAlert;

    private async void BlockSql_Click(object sender, RoutedEventArgs e)
    {
        if (SqlAlertsGrid.SelectedItem is not ControlRdpAlert alert) return;
        if (MessageBox.Show(LanguageManager.T($"IP {alert.Ip} برای مدت سیاست ورود ناموفق SQL مسدود شود؟", $"Block {alert.Ip} for the SQL failed-logon policy duration?"), "ScanBlocker", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        try
        {
            var response = await ControlClient.SendAsync(new ControlRequest { Action = "blockSql", Ip = alert.Ip });
            if (!response.Success) throw new InvalidOperationException(response.Message);
            if (response.Snapshot is not null) Display(response.Snapshot);
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, LanguageManager.T("خطای مسدودسازی", "Block error")); }
    }

    private void FtpAlertsSelectionChanged(object sender, SelectionChangedEventArgs e) =>
        BlockFtpButton.IsEnabled = _connected && FtpAlertsGrid.SelectedItem is ControlRdpAlert;

    private async void BlockFtp_Click(object sender, RoutedEventArgs e)
    {
        if (FtpAlertsGrid.SelectedItem is not ControlRdpAlert alert) return;
        if (MessageBox.Show(LanguageManager.T($"IP {alert.Ip} برای مدت سیاست ورود ناموفق FTP مسدود شود؟", $"Block {alert.Ip} for the FTP failed-logon policy duration?"), "ScanBlocker", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        try
        {
            var response = await ControlClient.SendAsync(new ControlRequest { Action = "blockFtp", Ip = alert.Ip });
            if (!response.Success) throw new InvalidOperationException(response.Message);
            if (response.Snapshot is not null) Display(response.Snapshot);
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, LanguageManager.T("خطای مسدودسازی", "Block error")); }
    }

    private async void BlockPrivate_Click(object sender, RoutedEventArgs e)
    {
        if (AlertsGrid.SelectedItem is not ControlAlert alert) return;
        if (MessageBox.Show(LanguageManager.T($"IP داخلی {alert.Ip} با مدت تنظیم‌شده مسدود شود؟", $"Block internal IP {alert.Ip} for the configured duration?"), LanguageManager.T("تأیید مسدودی", "Confirm block"),
                MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        try
        {
            var response = await ControlClient.SendAsync(new ControlRequest { Action = "blockPrivate", Ip = alert.Ip });
            if (!response.Success) throw new InvalidOperationException(response.Message);
            if (response.Snapshot is not null) Display(response.Snapshot);
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, LanguageManager.T("خطای مسدودسازی", "Block error")); }
    }

    private void InfiniteBlockChanged(object sender, RoutedEventArgs e)
    {
        if (DurationInput is not null)
            DurationInput.IsEnabled = InfiniteBlockInput.IsChecked != true;
    }

    private async void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(EscalationMaxInput.Text, out int escalationMax) || !int.TryParse(EscalationWindowInput.Text, out int escalationWindow))
        {
            MessageBox.Show(LanguageManager.T("سقف و بازهٔ تکرار باید عدد صحیح باشند.", "Escalation cap and repeat window must be whole numbers."), "ScanBlocker");
            return;
        }
        if (!int.TryParse(RdpThresholdInput.Text, out int rdpThreshold) || !int.TryParse(RdpWindowInput.Text, out int rdpWindow) || !int.TryParse(RdpDurationInput.Text, out int rdpDuration) ||
            !int.TryParse(SqlThresholdInput.Text, out int sqlThreshold) || !int.TryParse(SqlWindowInput.Text, out int sqlWindow) || !int.TryParse(SqlDurationInput.Text, out int sqlDuration) ||
            !int.TryParse(FtpThresholdInput.Text, out int ftpThreshold) || !int.TryParse(FtpWindowInput.Text, out int ftpWindow) || !int.TryParse(FtpDurationInput.Text, out int ftpDuration))
        {
            MessageBox.Show(LanguageManager.T("مقادیر سیاست ورود ناموفق باید عدد صحیح باشند.", "Failed-logon policy values must be whole numbers."), "ScanBlocker");
            return;
        }
        if (!TryOptionalInt(PrivatePortsInput.Text, out int? privatePorts) || !TryOptionalInt(PrivateEventsInput.Text, out int? privateEvents) ||
            !TryOptionalInt(PrivateDeniedInput.Text, out int? privateDenied) || !TryOptionalInt(PrivateSlowInput.Text, out int? privateSlow) ||
            !TryOptionalInt(PrivateDurationInput.Text, out int? privateDuration))
        {
            MessageBox.Show(LanguageManager.T("مقادیر سیاست داخلی باید خالی یا عدد صحیح باشند.", "Internal policy values must be blank or whole numbers."), "ScanBlocker");
            return;
        }
        if (!int.TryParse(PortsInput.Text, out int ports) || !int.TryParse(AttemptsInput.Text, out int attempts) ||
            !int.TryParse(DeniedInput.Text, out int denied) || !int.TryParse(WindowInput.Text, out int window) ||
            (InfiniteBlockInput.IsChecked != true && !int.TryParse(DurationInput.Text, out _)))
        {
            MessageBox.Show(LanguageManager.T("آستانه‌ها باید عدد صحیح باشند.", "Thresholds must be whole numbers."), "ScanBlocker");
            return;
        }
        if (InfiniteBlockInput.IsChecked != true && int.Parse(DurationInput.Text) < 1)
        {
            MessageBox.Show(LanguageManager.T("مدت مسدودی موقت باید حداقل یک دقیقه باشد؛ برای مدت نامحدود، گزینهٔ «تا رفع دستی» را انتخاب کنید.", "The block duration must be at least one minute; choose indefinite for manual removal."),
                "ScanBlocker");
            return;
        }
        var settings = new ControlSettings
        {
            DistinctPorts = ports, MinimumAttempts = attempts, MinimumDeniedPorts = denied,
            WindowSeconds = window, ObserveOnly = ObserveOnlyInput.IsChecked == true,
            AutoBlockUdp = AutoBlockUdpInput.IsChecked == true, AutoBlockIpv6 = AutoBlockIpv6Input.IsChecked == true,
            EscalateRepeatBlocks = EscalateRepeatInput.IsChecked == true, EscalationMaxMinutes = escalationMax, EscalationWindowHours = escalationWindow,
            RdpDetectionEnabled = RdpDetectionInput.IsChecked == true, RdpAutoBlockPublic = RdpAutoBlockInput.IsChecked == true,
            RdpFailureThreshold = rdpThreshold, RdpWindowSeconds = rdpWindow, RdpBlockMinutes = rdpDuration,
            SqlDetectionEnabled = SqlDetectionInput.IsChecked == true, SqlAutoBlockPublic = SqlAutoBlockInput.IsChecked == true,
            SqlFailureThreshold = sqlThreshold, SqlWindowSeconds = sqlWindow, SqlBlockMinutes = sqlDuration,
            FtpDetectionEnabled = FtpDetectionInput.IsChecked == true, FtpAutoBlockPublic = FtpAutoBlockInput.IsChecked == true,
            FtpFailureThreshold = ftpThreshold, FtpWindowSeconds = ftpWindow, FtpBlockMinutes = ftpDuration,
            BlockMinutes = InfiniteBlockInput.IsChecked == true
                ? 0 : int.Parse(DurationInput.Text),
            PrivateDistinctPorts = privatePorts, PrivateMinimumAttempts = privateEvents, PrivateMinimumDeniedPorts = privateDenied,
            PrivateSlowWindowSeconds = privateSlow, PrivateBlockMinutes = privateDuration,
            Whitelist = WhitelistInput.Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(x => x.Trim()).Where(x => x.Length > 0).ToList()
        };
        try
        {
            var response = await ControlClient.SendAsync(new ControlRequest { Action = "settings", Settings = settings });
            if (!response.Success) throw new InvalidOperationException(response.Message);
            if (response.Snapshot is not null) Display(response.Snapshot);
            MessageBox.Show(LanguageManager.T("سیاست ذخیره شد و سرویس آن را اعمال کرد.", "The policy was saved and applied."), "ScanBlocker");
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, LanguageManager.T("خطای ذخیرهٔ سیاست", "Policy save error")); }
    }

    private static bool TryOptionalInt(string text, out int? result)
    {
        result = null;
        if (string.IsNullOrWhiteSpace(text)) return true;
        if (!int.TryParse(text, out int value)) return false;
        result = value;
        return true;
    }

    private async void Unblock_Click(object sender, RoutedEventArgs e)
    {
        if (BlocksGrid.SelectedItem is not ControlBlock block) return;
        if (MessageBox.Show(LanguageManager.T($"مسدودی {block.Ip} برداشته شود؟", $"Unblock {block.Ip}?"), LanguageManager.T("تأیید رفع مسدودی", "Confirm unblock"),
                MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        try
        {
            var response = await ControlClient.SendAsync(new ControlRequest { Action = "unblock", Ip = block.Ip });
            if (!response.Success) throw new InvalidOperationException(response.Message);
            if (response.Snapshot is not null) Display(response.Snapshot);
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, LanguageManager.T("خطای رفع مسدودی", "Unblock error")); }
    }

    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void Maximize_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void CloseWindow_Click(object sender, RoutedEventArgs e) => Close();

    private void UpdateMaximizeButton()
    {
        if (MaximizeButton is null) return;
        MaximizeButton.Content = WindowState == WindowState.Maximized ? "\uE923" : "\uE922";
        MaximizeButton.ToolTip = WindowState == WindowState.Maximized ? "Restore" : "Maximize";
    }
}
