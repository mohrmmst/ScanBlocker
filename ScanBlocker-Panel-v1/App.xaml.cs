using System.Windows;
using System.Diagnostics;
using System.Security.Principal;
using System.ComponentModel;
namespace ScanBlocker;
public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            string executable = System.IO.Path.Combine(AppContext.BaseDirectory, "ScanBlocker.exe");
            try
            {
                if (!System.IO.File.Exists(executable))
                    throw new System.IO.FileNotFoundException("ScanBlocker.exe was not found.", executable);
                Process.Start(new ProcessStartInfo(executable) { UseShellExecute = true, Verb = "runas" });
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                MessageBox.Show("برای مدیریت فایروال، درخواست دسترسی ویندوز باید تأیید شود.",
                    "ScanBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("باز کردن پنل ممکن نشد: " + ex.Message,
                    "ScanBlocker", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            Shutdown();
            return;
        }
        base.OnStartup(e);
        var window = new MainWindow();
        MainWindow = window;
        window.Show();
    }
}


