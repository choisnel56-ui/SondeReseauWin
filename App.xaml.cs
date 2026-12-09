using System.Windows;

namespace SondeReseau;

public partial class App : Application
{
    private static Mutex? _single;

    protected override void OnStartup(StartupEventArgs e)
    {
        // Une seule fenêtre à la fois.
        _single = new Mutex(true, "SondeReseau.SingleInstance", out bool isNew);
        if (!isNew)
        {
            MessageBox.Show("Sonde Réseau est déjà ouverte.", "Sonde Réseau", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }
        base.OnStartup(e);
    }
}
