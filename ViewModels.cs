using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;

namespace SondeReseau;

public abstract class Observable : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    protected void Raise(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public static class Fmt
{
    private static readonly CultureInfo Fr = CultureInfo.GetCultureInfo("fr-FR");

    public static string Bytes(double b)
    {
        string[] u = { "o", "Ko", "Mo", "Go", "To" };
        int i = 0;
        while (b >= 1024 && i < u.Length - 1) { b /= 1024; i++; }
        return i == 0 ? $"{b:0} {u[i]}" : (b < 10 ? b.ToString("0.00", Fr) : b < 100 ? b.ToString("0.0", Fr) : b.ToString("0", Fr)) + " " + u[i];
    }

    public static string Rate(double bytesPerSec)
    {
        double bits = bytesPerSec * 8;
        if (bits >= 1e9) return (bits / 1e9).ToString("0.00", Fr) + " Gb/s";
        if (bits >= 1e6) return (bits / 1e6).ToString(bits >= 1e8 ? "0" : "0.0", Fr) + " Mb/s";
        if (bits >= 1e3) return (bits / 1e3).ToString("0", Fr) + " kb/s";
        return bits.ToString("0", Fr) + " b/s";
    }

    public static string Ago(DateTime t)
    {
        var s = (DateTime.Now - t).TotalSeconds;
        if (s < 3) return "actif";
        if (s < 60) return $"il y a {s:0} s";
        if (s < 3600) return $"il y a {s / 60:0} min";
        return t.ToString("HH:mm");
    }
}

/// <summary>Ligne de l'onglet Connexions.</summary>
public sealed class FlowRow : Observable
{
    private string _app = "", _host = "", _service = "", _activity = "";
    private long _in, _out, _packets;
    private DateTime _last;

    public required string Proto { get; init; }
    public required string Local { get; init; }
    public required string Remote { get; init; }
    public required string RemoteIp { get; init; }
    public string Application { get => _app; set => Set(ref _app, value); }
    public string Host { get => _host; set => Set(ref _host, value); }
    public string Service { get => _service; set => Set(ref _service, value); }
    public long In { get => _in; set { Set(ref _in, value); Raise(nameof(InText)); Raise(nameof(Total)); } }
    public long Out { get => _out; set { Set(ref _out, value); Raise(nameof(OutText)); Raise(nameof(Total)); } }
    public long Total => _in + _out;
    public long Packets { get => _packets; set => Set(ref _packets, value); }
    public DateTime Last { get => _last; set => Set(ref _last, value); }
    public string Activity { get => _activity; set => Set(ref _activity, value); }
    public bool IsActive => _activity == "actif";
    public string InText => Fmt.Bytes(_in);
    public string OutText => Fmt.Bytes(_out);

    public void RefreshActivity()
    {
        var a = Fmt.Ago(_last);
        if (a != _activity) { Activity = a; Raise(nameof(IsActive)); }
    }
}

/// <summary>Ligne des onglets Applications et Hôtes (totaux regroupés).</summary>
public sealed class GroupRow : Observable
{
    private string _detail = "";
    private long _in, _out;
    private int _count;
    private double _share;

    public required string Name { get; init; }
    public string Detail { get => _detail; set => Set(ref _detail, value); }
    public long In { get => _in; set { Set(ref _in, value); Raise(nameof(InText)); Raise(nameof(Total)); Raise(nameof(TotalText)); } }
    public long Out { get => _out; set { Set(ref _out, value); Raise(nameof(OutText)); Raise(nameof(Total)); Raise(nameof(TotalText)); } }
    public long Total => _in + _out;
    public int Count { get => _count; set => Set(ref _count, value); }
    /// <summary>Part du trafic total (0 à 1), pour la barre.</summary>
    public double Share { get => _share; set => Set(ref _share, value); }
    public string InText => Fmt.Bytes(_in);
    public string OutText => Fmt.Bytes(_out);
    public string TotalText => Fmt.Bytes(_in + _out);
}
