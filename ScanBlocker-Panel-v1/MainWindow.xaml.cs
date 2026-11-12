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

    public MainWindow()
    {
        InitializeComponent();
        _refresh.Tick += async (_, _) => await RefreshAsync();
        Loaded += async (_, _) => { _refresh.Start(); await RefreshAsync(); };
        Closed += (_, _) => _refresh.Stop();
        SelectNavigation("dashboard");
    }

    private void Navigate(object sender, RoutedEventArgs e)
    {
        string tag = (sender as Button)?.Tag?.ToString() ?? "dashboard";
        DashboardPage.Visibility = tag == "dashboard" ? Visibility.Visible : Visibility.Collapsed;
        BlocksPage.Visibility = tag == "blocks" ? Visibility.Visible : Visibility.Collapsed;
        EventsPage.Visibility = tag == "events" ? Visibility.Visible : Visibility.Collapsed;
        SettingsPage.Visibility = tag == "settings" ? Visibility.Visible : Visibility.Collapsed;
        PageTitle.Text = tag switch
        {
            "blocks" => "آی‌پی‌های مسدود",
            "events" => "رویدادها",
            "settings" => "سیاست و فهرست مجاز",
            _ => "نمای کلی"
        };
        SelectNavigation(tag);
    }

    private void SelectNavigation(string tag)
    {
        foreach (var button in new[] { DashboardNav, BlocksNav, EventsNav, SettingsNav })
        {
            bool selected = (string)button.Tag == tag;
            button.Background = selected ? new SolidColorBrush(Color.FromRgb(61, 78, 96)) : Brushes.Transparent;
            button.Foreground = selected ? Brushes.White : new SolidColorBrush(Color.FromRgb(231, 237, 244));
            button.FontWeight = selected ? FontWeights.SemiBold : FontWeights.Normal;
        }
    }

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
            SideStatus.Text = "اتصال برقرار نیست";
            HealthText.Text = "قطع";
            BlockCountText.Text = "—";
            LastPollText.Text = "—";
            PolicySummary.Text = "برای مشاهده و تغییر سیاست، سرویس را اجرا کنید.";
            ErrorText.Text = ex is UnauthorizedAccessException
                ? "دسترسی به کانال سرویس رد شد؛ پنل را با دسترسی مدیر باز کنید."
                : ex is TimeoutException ? "سرویس در مهلت مقرر پاسخ نداد."
                : "ارتباط با سرویس برقرار نشد: " + ex.Message;
            ConnectionHelp.Visibility = Visibility.Visible;
        }
        finally { _busy = false; }
    }

    private void Display(ControlSnapshot snapshot)
    {
        _connected = true;
        SaveButton.IsEnabled = true;
        ConnectionHelp.Visibility = Visibility.Collapsed;
        SideStatus.Text = snapshot.Health == "Monitoring" ? "فعال" : "نیازمند بررسی";
        HealthText.Text = snapshot.Health == "Monitoring" ? "در حال پایش" : "اختلال";
        BlockCountText.Text = snapshot.Blocks.Count.ToString();
        LastPollText.Text = snapshot.LastPollUtc == default ? "هنوز اجرا نشده" : snapshot.LastPollUtc.ToLocalTime().ToString("HH:mm:ss");
        ErrorText.Text = string.IsNullOrEmpty(snapshot.LastError) ? "خطایی گزارش نشده است." : snapshot.LastError;
        PolicySummary.Text = $"{snapshot.Settings.DistinctPorts} پورت متفاوت، {snapshot.Settings.MinimumAttempts} تلاش و " +
            $"{snapshot.Settings.MinimumDeniedPorts} پورت ردشده در {snapshot.Settings.WindowSeconds} ثانیه؛ " +
            (snapshot.Settings.BlockMinutes == 0 ? "مسدودی تا رفع دستی. " :
                $"مسدودی موقت {snapshot.Settings.BlockMinutes} دقیقه. ") +
            "شبکه‌های محلی و خصوصی به‌صورت پیش‌فرض مستثنا هستند.";
        BlocksGrid.ItemsSource = snapshot.Blocks;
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
            MessageBox.Show("آستانه‌ها باید عدد صحیح باشند.", "ScanBlocker");
            return;
        }
        if (InfiniteBlockInput.IsChecked != true && int.Parse(DurationInput.Text) < 1)
        {
            MessageBox.Show("مدت مسدودی موقت باید حداقل یک دقیقه باشد؛ برای مدت نامحدود، گزینهٔ «تا رفع دستی» را انتخاب کنید.",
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
            MessageBox.Show("سیاست ذخیره شد و سرویس آن را اعمال کرد.", "ScanBlocker");
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, "خطای ذخیرهٔ سیاست"); }
    }

    private async void Unblock_Click(object sender, RoutedEventArgs e)
    {
        if (BlocksGrid.SelectedItem is not ControlBlock block) return;
        if (MessageBox.Show($"مسدودی {block.Ip} برداشته شود؟", "تأیید رفع مسدودی",
                MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        try
        {
            var response = await ControlClient.SendAsync(new ControlRequest { Action = "unblock", Ip = block.Ip });
            if (!response.Success) throw new InvalidOperationException(response.Message);
            if (response.Snapshot is not null) Display(response.Snapshot);
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, "خطای رفع مسدودی"); }
    }
}
