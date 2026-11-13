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
    private bool _connected;
    private bool _themeReady;
    private bool _exitRequested;
    private readonly NotificationTracker _notifications = new();
    private readonly System.Windows.Forms.NotifyIcon _tray = new();
    private ControlAlert? _notificationAlert;
    private readonly DispatcherTimer _notificationTimer = new() { Interval = TimeSpan.FromSeconds(12) };
    private bool _notificationDisplayed;
    private PrivateDecisionWindow? _decisionWindow;



    public MainWindow()
    {
        InitializeComponent();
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

        ThemeSelector.SelectedIndex = ThemeManager.ThemeIndex;
        _themeReady = true;
        UpdateModeButton();
        ApplyLanguage();
        _refresh.Tick += async (_, _) => await RefreshAsync();
        Closed += (_, _) => { _refresh.Stop(); _notificationTimer.Stop(); _tray.Visible = false; _tray.Dispose(); };
        SelectNavigation("dashboard");
    }

    private void ShowPanel() { Show(); WindowState = WindowState.Normal; Activate(); }

    public void StartMonitoring() { _refresh.Start(); _ = RefreshAsync(); }

    private void CheckNotifications(ControlSnapshot snapshot)
    {
        _notifications.Observe(snapshot.Alerts.Select(a => (a.Ip, a.DetectedUtc)),
            snapshot.Blocks.Where(b => !b.Pending).Select(b => (b.Id, b.Ip)), snapshot.LastError);
        ShowNextNotification();
    }

    private void ShowNextNotification()
    {
        if (_notificationDisplayed || !_notifications.TryTake(out var next) || next is null) return;
        _notificationAlert = next.Type == NoticeType.PrivateScan
            ? new ControlAlert { Ip = next.Value, DetectedUtc = next.DetectedUtc } : null;
        var (title, message) = next.Type switch
        {
            NoticeType.PrivateScan => (LanguageManager.T("هشدار اسکن داخلی", "Internal scan alert"), LanguageManager.T($"{next.Value} — برای تصمیم‌گیری کلیک کنید.", $"{next.Value} — click to decide.")),
            NoticeType.Blocked => (LanguageManager.T("مسدودسازی شبکه", "Network block"), LanguageManager.T($"{next.Value} مسدود شد.", $"{next.Value} was blocked.")),
            _ => (LanguageManager.T("خطای سرویس امنیتی", "Security service error"), next.Value)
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
        SettingsPage.Visibility = tag == "settings" ? Visibility.Visible : Visibility.Collapsed;
        PageTitle.Text = tag switch
        {
            "blocks" => LanguageManager.T("آی‌پی‌های مسدود", "Blocked IPs"),
            "alerts" => LanguageManager.T("هشدارهای شبکه داخلی", "Internal alerts"),
            "events" => LanguageManager.T("رویدادها", "Events"),
            "settings" => LanguageManager.T("سیاست و فهرست مجاز", "Policy and allowlist"),
            _ => LanguageManager.T("داشبورد امنیتی", "Security dashboard")
        };
        SelectNavigation(tag);
    }

    private void SelectNavigation(string tag)
    {
        foreach (var button in new[] { DashboardNav, BlocksNav, AlertsNav, EventsNav, SettingsNav })
        {
            bool selected = (string)button.Tag == tag;
            if (selected) button.SetResourceReference(BackgroundProperty, "SidebarSelected");
            else button.Background = Brushes.Transparent;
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
        TitleStack.FlowDirection = ContentRoot.FlowDirection;
        foreach (var button in new[] { DashboardNav, BlocksNav, AlertsNav, EventsNav, SettingsNav })
            button.HorizontalContentAlignment = LanguageManager.English ? HorizontalAlignment.Left : HorizontalAlignment.Right;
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
            LanguageManager.T("پورت‌ها", "Ports"), LanguageManager.T("تلاش‌ها", "Attempts"),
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

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshAsync();

    private async Task RefreshAsync()
    {
        if (_busy) return;
        _busy = true;
        try
        {
            var result = await ControlClient.SendAsync(new ControlRequest { Action = "status" });
            if (!result.Success || result.Snapshot is null) throw new InvalidOperationException(result.Message);
            Display(result.Snapshot);
        }
        catch (Exception ex)
        {
            _connected = false;
            SaveButton.IsEnabled = false;
            UnblockButton.IsEnabled = false;
            BlockPrivateButton.IsEnabled = false;
            AllowPrivateButton.IsEnabled = false;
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
        CheckNotifications(snapshot);
        _connected = true;
        SaveButton.IsEnabled = true;
        ConnectionHelp.Visibility = Visibility.Collapsed;
        SideStatus.Text = snapshot.Health == "Monitoring" ? LanguageManager.T("فعال", "Active") : LanguageManager.T("نیازمند بررسی", "Needs attention");
        HealthText.Text = snapshot.Health == "Monitoring" ? LanguageManager.T("در حال پایش", "Monitoring") : LanguageManager.T("اختلال", "Degraded");
        BlockCountText.Text = snapshot.Blocks.Count(b => !b.Pending).ToString();
        LastPollText.Text = snapshot.LastPollUtc == default ? LanguageManager.T("هنوز اجرا نشده", "Not yet checked") : snapshot.LastPollUtc.ToLocalTime().ToString("HH:mm:ss");
        ErrorText.Text = string.IsNullOrEmpty(snapshot.LastError) ? LanguageManager.T("خطایی گزارش نشده است.", "No error reported.") : snapshot.LastError;
        PolicySummary.Text = $"{snapshot.Settings.DistinctPorts} پورت متفاوت، {snapshot.Settings.MinimumAttempts} تلاش و " +
            $"{snapshot.Settings.MinimumDeniedPorts} پورت ردشده در {snapshot.Settings.WindowSeconds} ثانیه؛ " +
            (snapshot.Settings.BlockMinutes == 0 ? "مسدودی تا رفع دستی. " :
                $"مسدودی موقت {snapshot.Settings.BlockMinutes} دقیقه. ") +
            "اسکن IP داخلی هشدار می‌دهد و مسدودی آن با تأیید شما انجام می‌شود.";
        if (LanguageManager.English)
            PolicySummary.Text = $"{snapshot.Settings.DistinctPorts} distinct ports, {snapshot.Settings.MinimumAttempts} attempts and {snapshot.Settings.MinimumDeniedPorts} denied ports within {snapshot.Settings.WindowSeconds} seconds; " +
                (snapshot.Settings.BlockMinutes == 0 ? "blocked until manually removed. " : $"blocked for {snapshot.Settings.BlockMinutes} minutes. ") +
                "Internal IPs generate an alert and require your approval to block.";
        string? selectedBlockIp = (BlocksGrid.SelectedItem as ControlBlock)?.Ip;
        string? selectedAlertIp = (AlertsGrid.SelectedItem as ControlAlert)?.Ip;
        BlocksGrid.ItemsSource = snapshot.Blocks;
        AlertsGrid.ItemsSource = snapshot.Alerts;
        BlocksGrid.SelectedItem = snapshot.Blocks.FirstOrDefault(x => x.Ip == selectedBlockIp);
        AlertsGrid.SelectedItem = snapshot.Alerts.FirstOrDefault(x => x.Ip == selectedAlertIp);
        AlertsSummary.Text = snapshot.Alerts.Count == 0 ? LanguageManager.T("هشدار داخلی ثبت نشده است.", "No internal alerts.") : LanguageManager.T($"{snapshot.Alerts.Count} هشدار داخلی؛ برای بررسی به بخش هشدارهای شبکه داخلی بروید.", $"{snapshot.Alerts.Count} internal alerts; open Internal alerts to review.");
        BlockPrivateButton.IsEnabled = AlertsGrid.SelectedItem is ControlAlert;
        AllowPrivateButton.IsEnabled = AlertsGrid.SelectedItem is ControlAlert;
        UnblockButton.IsEnabled = BlocksGrid.SelectedItem is ControlBlock;
        EventsList.ItemsSource = snapshot.Events;
        if (_settingsLoaded) return;
        PortsInput.Text = snapshot.Settings.DistinctPorts.ToString();
        AttemptsInput.Text = snapshot.Settings.MinimumAttempts.ToString();
        DeniedInput.Text = snapshot.Settings.MinimumDeniedPorts.ToString();
        WindowInput.Text = snapshot.Settings.WindowSeconds.ToString();
        InfiniteBlockInput.IsChecked = snapshot.Settings.BlockMinutes == 0;
        DurationInput.Text = snapshot.Settings.BlockMinutes == 0 ? "30" : snapshot.Settings.BlockMinutes.ToString();
        WhitelistInput.Text = string.Join(Environment.NewLine, snapshot.Settings.Whitelist);
        _settingsLoaded = true;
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
            WindowSeconds = window, BlockMinutes = InfiniteBlockInput.IsChecked == true
                ? 0 : int.Parse(DurationInput.Text),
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
}
