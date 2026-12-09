using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Threading;
using SondeReseau.Capture;

namespace SondeReseau;

public partial class MainWindow : Window
{
    private readonly Engine _engine = new();
    private readonly ProcessTable _procs = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };

    private readonly ObservableCollection<FlowRow> _flows = new();
    private readonly Dictionary<FlowKey, FlowRow> _flowRows = new();
    private readonly ObservableCollection<GroupRow> _apps = new();
    private readonly ObservableCollection<GroupRow> _hosts = new();
    private readonly Dictionary<string, GroupRow> _appRows = new(), _hostRows = new();

    private const int ChartPoints = 120;
    private readonly List<(double In, double Out)> _rate = new();

    // Résolution inverse (PTR) des adresses dont on n'a pas vu de nom passer, comme le fait Sniffnet.
    private readonly ConcurrentDictionary<IPAddress, string> _ptr = new();
    private readonly SemaphoreSlim _dnsSlots = new(4);

    private readonly string _settingsFile =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SondeReseau", "settings.json");

    public MainWindow()
    {
        InitializeComponent();
        RestoreWindowBounds();
        FlowGrid.ItemsSource = _flows;
        AppGrid.ItemsSource = _apps;
        HostGrid.ItemsSource = _hosts;
        SetupView(_flows, nameof(FlowRow.Total), "Application", "Host", "Service", "Proto", "Remote", "In", "Out", "Total", "Packets", "Last", "Activity");
        SetupView(_apps, nameof(GroupRow.Total), "Name", "In", "Out", "Total", "Count");
        SetupView(_hosts, nameof(GroupRow.Total), "Name", "In", "Out", "Total", "Count");
        var fv = (ListCollectionView)CollectionViewSource.GetDefaultView(_flows);
        fv.Filter = FlowFilter;
        fv.IsLiveFiltering = true;
        fv.LiveFilteringProperties.Add(nameof(FlowRow.Application));
        fv.LiveFilteringProperties.Add(nameof(FlowRow.Host));
        fv.LiveFilteringProperties.Add(nameof(FlowRow.IsActive));

        _timer.Tick += (_, _) => Tick();
        Loaded += (_, _) => Init();
        Closing += (_, _) => { _timer.Stop(); SaveSettings(); _engine.Dispose(); };
    }

    private static void SetupView<T>(ObservableCollection<T> items, string defaultSort, params string[] live)
    {
        var v = (ListCollectionView)CollectionViewSource.GetDefaultView(items);
        v.SortDescriptions.Add(new SortDescription(defaultSort, ListSortDirection.Descending));
        v.IsLiveSorting = true;
        foreach (var p in live) v.LiveSortingProperties.Add(p);
    }

    // ---------------- démarrage ----------------

    private void Init()
    {
        List<DeviceInfo> devices;
        try { devices = Engine.ListDevices(); }
        catch (Exception ex) when (ex is DllNotFoundException or TypeInitializationException or BadImageFormatException
                                       || ex.InnerException is DllNotFoundException)
        {
            NpcapPanel.Visibility = Visibility.Visible;
            StartBtn.IsEnabled = ResetBtn.IsEnabled = DeviceBox.IsEnabled = false;
            StatusText.Text = "Npcap manquant";
            return;
        }
        if (devices.Count == 0)
        {
            NpcapPanel.Visibility = Visibility.Visible;
            StartBtn.IsEnabled = false;
            StatusText.Text = "Aucune carte réseau accessible";
            return;
        }
        DeviceBox.ItemsSource = devices;
        var saved = LoadSettings();
        DeviceBox.SelectedItem = devices.FirstOrDefault(d => d.Name == saved) ?? devices[0];
        _timer.Start();
        StartCapture();

        // Test : SondeReseau.exe --snapshot fichier.png [onglet] -> capture d'écran de la fenêtre après 15 s, puis fermeture.
        var args = Environment.GetCommandLineArgs();
        int i = Array.IndexOf(args, "--snapshot");
        if (i >= 0 && i + 1 < args.Length)
        {
            if (i + 2 < args.Length && int.TryParse(args[i + 2], out int tab)) Tabs.SelectedIndex = tab;
            var t = new DispatcherTimer { Interval = TimeSpan.FromSeconds(15) };
            t.Tick += (_, _) =>
            {
                t.Stop();
                var root = (FrameworkElement)Content;
                var bmp = new System.Windows.Media.Imaging.RenderTargetBitmap((int)root.ActualWidth, (int)root.ActualHeight, 96, 96, PixelFormats.Pbgra32);
                var dv = new DrawingVisual();
                using (var dc = dv.RenderOpen())
                {
                    dc.DrawRectangle((Brush)FindResource("Bg"), null, new Rect(0, 0, root.ActualWidth, root.ActualHeight));
                    dc.DrawRectangle(new VisualBrush(root), null, new Rect(0, 0, root.ActualWidth, root.ActualHeight));
                }
                bmp.Render(dv);
                var enc = new System.Windows.Media.Imaging.PngBitmapEncoder();
                enc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bmp));
                using (var fs = File.Create(args[i + 1])) enc.Save(fs);
                Close();
            };
            t.Start();
        }
    }

    private void StartCapture()
    {
        if (DeviceBox.SelectedItem is not DeviceInfo dev) return;
        try
        {
            _engine.Start(dev);
            _procs.Refresh(force: true);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Impossible de démarrer la capture :\n" + ex.Message, "Sonde Réseau", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        bool on = _engine.Running;
        StartBtn.Content = on ? "■  Arrêter" : "▶  Démarrer";
        DeviceBox.IsEnabled = !on;
        LiveDot.Fill = on ? (Brush)FindResource("Accent") : (Brush)FindResource("Muted");
    }

    private void OnStartStop(object sender, RoutedEventArgs e)
    {
        if (_engine.Running) { _engine.Stop(); UpdateButtons(); }
        else
        {
            // Nouvelle carte réseau choisie : on repart de zéro.
            if (_engine.Current != null && DeviceBox.SelectedItem is DeviceInfo d && d.Name != _engine.Current.Name) OnReset(sender, e);
            StartCapture();
        }
        SaveSettings();
    }

    private void OnReset(object sender, RoutedEventArgs e)
    {
        _engine.Reset();
        _flows.Clear(); _flowRows.Clear();
        _apps.Clear(); _appRows.Clear();
        _hosts.Clear(); _hostRows.Clear();
        _rate.Clear();
        DrawChart();
    }

    // ---------------- mise à jour toutes les secondes ----------------

    private void Tick()
    {
        var (inB, outB) = _engine.TakeRate();
        _rate.Add((inB, outB));
        if (_rate.Count > ChartPoints) _rate.RemoveAt(0);
        KIn.Text = Fmt.Rate(inB);
        KOut.Text = Fmt.Rate(outB);
        KTotIn.Text = Fmt.Bytes(_engine.TotalIn);
        KTotOut.Text = Fmt.Bytes(_engine.TotalOut);
        DrawChart();

        if (_engine.Error != null && !_engine.Running) { StatusText.Text = _engine.Error; UpdateButtons(); }
        else StatusText.Text = _engine.Running
            ? $"Capture sur {_engine.Current?.FriendlyName} · {_engine.TotalPackets:N0} paquets"
            : $"Arrêté · {_engine.TotalPackets:N0} paquets";

        _procs.Refresh();
        var snapshot = _engine.Snapshot(_procs);
        int active = 0;
        foreach (var f in snapshot)
        {
            if (!_flowRows.TryGetValue(f.Key, out var row))
            {
                row = new FlowRow
                {
                    Proto = f.Key.Proto,
                    Local = Endpoint(f.Key.LocalIp, f.Key.LocalPort),
                    Remote = Endpoint(f.Key.RemoteIp, f.Key.RemotePort),
                    RemoteIp = f.Key.RemoteIp.ToString(),
                };
                _flowRows[f.Key] = row;
                _flows.Add(row);
                QueueReverseDns(f.Key.RemoteIp);
            }
            row.Application = f.Process ?? "";
            row.Host = HostName(f.Key.RemoteIp);
            row.Service = f.Service;
            row.In = f.In;
            row.Out = f.Out;
            row.Packets = f.Packets;
            row.Last = f.Last;
            row.RefreshActivity();
            if (row.IsActive) active++;
        }
        // Connexions oubliées par le moteur (limite de 5 000).
        if (_flowRows.Count > snapshot.Count)
        {
            var alive = snapshot.Select(f => f.Key).ToHashSet();
            foreach (var k in _flowRows.Keys.Where(k => !alive.Contains(k)).ToList())
            {
                _flows.Remove(_flowRows[k]);
                _flowRows.Remove(k);
            }
        }
        KConn.Text = active.ToString("N0");

        if (Tabs.SelectedIndex == 1) UpdateGroups(_apps, _appRows, r => string.IsNullOrEmpty(r.Application) ? "(inconnu)" : r.Application, r => r.Host.Length > 0 ? r.Host : r.RemoteIp);
        if (Tabs.SelectedIndex == 2) UpdateGroups(_hosts, _hostRows, r => r.Host.Length > 0 ? r.Host : r.RemoteIp, r => string.IsNullOrEmpty(r.Application) ? null : r.Application);
    }

    private void UpdateGroups(ObservableCollection<GroupRow> coll, Dictionary<string, GroupRow> rows,
                              Func<FlowRow, string> key, Func<FlowRow, string?> detail)
    {
        var groups = _flowRows.Values.GroupBy(key);
        double total = Math.Max(1, _flowRows.Values.Sum(r => (double)r.Total));
        var seen = new HashSet<string>();
        foreach (var g in groups)
        {
            seen.Add(g.Key);
            if (!rows.TryGetValue(g.Key, out var row))
            {
                row = new GroupRow { Name = g.Key };
                rows[g.Key] = row;
                coll.Add(row);
            }
            row.In = g.Sum(r => r.In);
            row.Out = g.Sum(r => r.Out);
            row.Count = g.Count();
            row.Share = row.Total / total;
            row.Detail = string.Join(", ", g.Select(r => (Name: detail(r), r.Total)).Where(x => x.Name != null)
                                             .GroupBy(x => x.Name).OrderByDescending(x => x.Sum(y => y.Total))
                                             .Take(4).Select(x => x.Key));
        }
        foreach (var k in rows.Keys.Where(k => !seen.Contains(k)).ToList()) { coll.Remove(rows[k]); rows.Remove(k); }
    }

    private void OnTabChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.Source == Tabs && IsLoaded) Tick();
    }

    // ---------------- noms d'hôtes ----------------

    private string HostName(IPAddress ip)
    {
        if (_engine.Names.TryGetValue(ip, out var n)) return n;
        if (_ptr.TryGetValue(ip, out n)) return n;
        return "";
    }

    private void QueueReverseDns(IPAddress ip)
    {
        if (_engine.Names.ContainsKey(ip) || _ptr.ContainsKey(ip)) return;
        var b = ip.GetAddressBytes();
        bool skip = ip.AddressFamily == AddressFamily.InterNetwork
            ? b[0] >= 224 || b[0] == 0 || (b[0] == 255)          // multicast / diffusion
            : ip.IsIPv6Multicast;
        if (skip) { _ptr[ip] = ip.AddressFamily == AddressFamily.InterNetwork && b[0] >= 224 ? "(multidiffusion)" : ""; return; }
        _ptr[ip] = "";
        _ = Task.Run(async () =>
        {
            await _dnsSlots.WaitAsync();
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                var h = await Dns.GetHostEntryAsync(ip.ToString(), cts.Token);
                if (!string.IsNullOrEmpty(h.HostName) && h.HostName != ip.ToString()) _ptr[ip] = h.HostName;
            }
            catch { /* pas de nom inverse */ }
            finally { _dnsSlots.Release(); }
        });
    }

    private static string Endpoint(IPAddress ip, int port)
    {
        if (port < 0) return ip.ToString();
        return ip.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{ip}]:{port}" : $"{ip}:{port}";
    }

    // ---------------- filtre ----------------

    private bool FlowFilter(object o)
    {
        var r = (FlowRow)o;
        if (ActiveOnly.IsChecked == true && !r.IsActive) return false;
        var q = Search.Text.Trim();
        if (q.Length == 0) return true;
        return r.Application.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.Host.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.Remote.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.Service.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.Proto.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void OnFilterChanged(object sender, RoutedEventArgs e) => CollectionViewSource.GetDefaultView(_flows).Refresh();

    // ---------------- graphique ----------------

    private void OnChartSize(object sender, SizeChangedEventArgs e) => DrawChart();

    private void DrawChart()
    {
        double W = Chart.ActualWidth, H = Chart.ActualHeight;
        if (W <= 0 || H <= 0) return;
        for (int i = 0; i < 3; i++)
        {
            var l = (System.Windows.Shapes.Line)Chart.Children[i];
            l.X1 = 0; l.X2 = W; l.Y1 = l.Y2 = Math.Round(H * (i + 1) / 4) + 0.5;
        }
        double max = 1024;
        foreach (var (i, o) in _rate) max = Math.Max(max, Math.Max(i, o));
        PeakText.Text = "max " + Fmt.Rate(max);
        InLine.Points = Line(_rate.Select(r => r.In), max, W, H, out var inArea);
        OutLine.Points = Line(_rate.Select(r => r.Out), max, W, H, out var outArea);
        InArea.Points = inArea;
        OutArea.Points = outArea;
    }

    private static PointCollection Line(IEnumerable<double> values, double max, double W, double H, out PointCollection area)
    {
        var v = values.ToList();
        var pts = new PointCollection();
        area = new PointCollection();
        if (v.Count < 2) return pts;
        double step = W / (ChartPoints - 1), x0 = W - (v.Count - 1) * step;
        for (int i = 0; i < v.Count; i++) pts.Add(new Point(x0 + i * step, 2 + (1 - v[i] / max) * (H - 4)));
        foreach (var p in pts) area.Add(p);
        area.Add(new Point(W, H));
        area.Add(new Point(x0, H));
        return pts;
    }

    // ---------------- divers ----------------

    private void OnLink(object sender, System.Windows.Navigation.RequestNavigateEventArgs e)
    {
        Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true });
        e.Handled = true;
    }

    private Dictionary<string, string> ReadSettings()
    {
        try { return JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(_settingsFile)) ?? new(); }
        catch { return new(); }
    }

    private string? LoadSettings() => ReadSettings().GetValueOrDefault("device");

    // Position, taille et état agrandi de la fenêtre : remis exactement comme à la dernière fermeture.
    private void RestoreWindowBounds()
    {
        var s = ReadSettings();
        double Get(string k) => s.TryGetValue(k, out var v) && double.TryParse(v, System.Globalization.NumberStyles.Float,
            System.Globalization.CultureInfo.InvariantCulture, out var d) ? d : double.NaN;
        double l = Get("left"), t = Get("top"), w = Get("width"), h = Get("height");
        if (double.IsNaN(l) || double.IsNaN(t) || double.IsNaN(w) || double.IsNaN(h)) return;
        // Garde-fou : la barre de titre doit rester sur le bureau (tous écrans confondus)
        double vl = SystemParameters.VirtualScreenLeft, vt = SystemParameters.VirtualScreenTop;
        double vr = vl + SystemParameters.VirtualScreenWidth, vb = vt + SystemParameters.VirtualScreenHeight;
        if (l + w < vl + 80 || l > vr - 80 || t < vt - 10 || t > vb - 40) return;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Left = l; Top = t;
        Width = Math.Max(MinWidth, w); Height = Math.Max(MinHeight, h);
        if (s.GetValueOrDefault("max") == "1") WindowState = WindowState.Maximized;
    }

    private void SaveSettings()
    {
        try
        {
            var s = ReadSettings();
            if (DeviceBox.SelectedItem is DeviceInfo d) s["device"] = d.Name;
            var b = WindowState == WindowState.Normal ? new Rect(Left, Top, Width, Height) : RestoreBounds;
            if (!b.IsEmpty && b.Width > 0)
            {
                string F(double v) => v.ToString(System.Globalization.CultureInfo.InvariantCulture);
                s["left"] = F(b.Left); s["top"] = F(b.Top); s["width"] = F(b.Width); s["height"] = F(b.Height);
            }
            s["max"] = WindowState == WindowState.Maximized ? "1" : "0";
            Directory.CreateDirectory(Path.GetDirectoryName(_settingsFile)!);
            File.WriteAllText(_settingsFile, JsonSerializer.Serialize(s));
        }
        catch { /* réglage facultatif */ }
    }
}
