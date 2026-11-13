using System.Windows;
namespace ScanBlocker;

public enum PrivateDecision { Later, Block, Allow }

public partial class PrivateDecisionWindow : Window
{
    public PrivateDecision Decision { get; private set; }
    public PrivateDecisionWindow(ControlAlert alert)
    {
        InitializeComponent();
        FlowDirection = LanguageManager.English ? FlowDirection.LeftToRight : FlowDirection.RightToLeft;
        Heading.Text = LanguageManager.T("هشدار اسکن شبکه داخلی", "Internal network scan alert");
        Description.Text = LanguageManager.T("برای این IP یکی از گزینه‌ها را انتخاب کنید. بدون انتخاب شما تغییری اعمال نمی‌شود.", "Choose an action for this IP. No change is made until you choose.");
        AddressText.Text = alert.Ip;
        BlockButton.Content = LanguageManager.T("مسدود کردن", "Block");
        AllowButton.Content = LanguageManager.T("فهرست مجاز", "Allowlist");
        LaterButton.Content = LanguageManager.T("بعداً", "Later");
        Loaded += (_, _) => { Left = SystemParameters.WorkArea.Right - ActualWidth - 16; Top = SystemParameters.WorkArea.Bottom - ActualHeight - 16; };
    }
    private void Block_Click(object sender, RoutedEventArgs e) { Decision = PrivateDecision.Block; Close(); }
    private void Allow_Click(object sender, RoutedEventArgs e) { Decision = PrivateDecision.Allow; Close(); }
    private void Later_Click(object sender, RoutedEventArgs e) { Close(); }
}
