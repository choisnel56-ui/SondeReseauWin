using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using SharpPcap;
using SharpPcap.LibPcap;

namespace SondeReseau.Capture;

public sealed record DeviceInfo(string Name, string FriendlyName, string Description, string Addresses, bool HasGateway, LibPcapLiveDevice Device)
{
    public override string ToString() => string.IsNullOrEmpty(Addresses) ? FriendlyName : $"{FriendlyName}  —  {Addresses}";
}

public readonly record struct FlowKey(string Proto, IPAddress LocalIp, int LocalPort, IPAddress RemoteIp, int RemotePort);

/// <summary>Une connexion (même protocole, mêmes adresses et ports aux deux bouts).</summary>
public sealed class Flow
{
    public required FlowKey Key;
    public string Service = "—";
    public long In, Out, Packets;
    public DateTime First, Last;
    public string? Process;
}

/// <summary>Capture des paquets avec Npcap et agrégation en connexions.</summary>
public sealed class Engine : IDisposable
{
    private LibPcapLiveDevice? _dev;
    private readonly object _gate = new();
    private readonly Dictionary<FlowKey, Flow> _flows = new();
    private HashSet<IPAddress> _local = new();
    private long _inAcc, _outAcc;
    private int _link = 1;

    public long TotalIn, TotalOut, TotalPackets;
    public bool Running { get; private set; }
    public string? Error { get; private set; }
    public DeviceInfo? Current { get; private set; }

    /// <summary>Noms appris en direct (réponses DNS, SNI TLS, Host HTTP) : IP -> nom.</summary>
    public readonly ConcurrentDictionary<IPAddress, string> Names = new();

    public static List<DeviceInfo> ListDevices()
    {
        var list = new List<DeviceInfo>();
        foreach (var d in LibPcapLiveDeviceList.New())
        {
            var itf = d.Interface;
            var ips = itf.Addresses.Select(a => a.Addr?.ipAddress).Where(a => a != null && a.AddressFamily == AddressFamily.InterNetwork)
                         .Select(a => a!.ToString()).ToList();
            bool gw = (itf.GatewayAddresses ?? new List<IPAddress>()).Any(g => g.AddressFamily == AddressFamily.InterNetwork && !g.Equals(IPAddress.Any));
            string friendly = itf.FriendlyName ?? itf.Description ?? d.Name;
            list.Add(new DeviceInfo(d.Name, friendly, itf.Description ?? "", string.Join(", ", ips), gw, d));
        }
        return list
            .OrderByDescending(d => d.HasGateway)
            .ThenBy(d => string.IsNullOrEmpty(d.Addresses) || d.Addresses.StartsWith("169.254"))
            .ThenBy(d => d.FriendlyName)
            .ToList();
    }

    public void Start(DeviceInfo info)
    {
        Stop();
        Error = null;
        _local = LocalAddresses();
        _dev = info.Device;
        _dev.Open(new DeviceConfiguration { Mode = DeviceModes.None, ReadTimeout = 500 });
        _link = (int)_dev.LinkType;
        _dev.OnPacketArrival += OnPacket;
        _dev.OnCaptureStopped += (_, status) => { if (status != CaptureStoppedEventStatus.CompletedWithoutError) { Error = "La capture s'est arrêtée (carte réseau débranchée ?)"; Running = false; } };
        _dev.StartCapture();
        Current = info;
        Running = true;
    }

    public void Stop()
    {
        if (_dev == null) return;
        try
        {
            _dev.OnPacketArrival -= OnPacket;
            if (Running) _dev.StopCapture();
            _dev.Close();
        }
        catch { /* arrêt au mieux */ }
        _dev = null;
        Running = false;
    }

    public void Reset()
    {
        lock (_gate)
        {
            _flows.Clear();
            TotalIn = TotalOut = TotalPackets = 0;
            _inAcc = _outAcc = 0;
        }
    }

    /// <summary>Octets reçus / envoyés depuis le dernier appel (pour le débit par seconde).</summary>
    public (long In, long Out) TakeRate() => (Interlocked.Exchange(ref _inAcc, 0), Interlocked.Exchange(ref _outAcc, 0));

    /// <summary>Copie des connexions (sous verrou) pour l'affichage.</summary>
    public List<Flow> Snapshot(ProcessTable procs)
    {
        lock (_gate)
        {
            foreach (var f in _flows.Values)
                if (f.Process == null && f.Key.Proto is "TCP" or "UDP" && _local.Contains(f.Key.LocalIp))
                    f.Process = procs.Lookup(f.Key.Proto, f.Key.LocalPort);
            // On garde au plus 5 000 connexions : on oublie les plus anciennes inactives.
            if (_flows.Count > 5000)
                foreach (var old in _flows.Values.OrderBy(f => f.Last).Take(_flows.Count - 4000).ToList())
                    _flows.Remove(old.Key);
            return _flows.Values.ToList();
        }
    }

    private void OnPacket(object sender, PacketCapture e)
    {
        var data = e.Data;
        int len = data.Length;
        var p = Parser.Parse(data, _link);
        if (p?.DnsNames != null)
            foreach (var (ip, name) in p.DnsNames) Names[ip] = name;

        bool outgoing = p?.Src != null && _local.Contains(p.Src);
        bool incoming = p?.Dst != null && _local.Contains(p.Dst);
        if (outgoing && !incoming) Interlocked.Add(ref _outAcc, len); else Interlocked.Add(ref _inAcc, len);

        lock (_gate)
        {
            TotalPackets++;
            if (outgoing && !incoming) TotalOut += len; else TotalIn += len;
            if (p?.Src == null || p.Dst == null) return;

            FlowKey key = outgoing
                ? new(p.Proto, p.Src, p.SPort, p.Dst, p.DPort)
                : new(p.Proto, p.Dst, p.DPort, p.Src, p.SPort);
            var now = e.Header.Timeval.Date.ToLocalTime();
            if (!_flows.TryGetValue(key, out var f))
                _flows[key] = f = new Flow { Key = key, First = now, Service = GuessService(key) };
            f.Packets++;
            if (outgoing && !incoming) f.Out += len; else f.In += len;
            f.Last = now;
            if (p.App != null && f.Service != p.App && f.Service is "—" or "TCP" or "UDP" or "HTTP" or "HTTPS")
                f.Service = p.App;
            if (p.ServerName != null) Names[key.RemoteIp] = p.ServerName;
        }
    }

    private static string GuessService(FlowKey k)
    {
        var table = k.Proto == "UDP" ? Parser.UdpServices : k.Proto == "TCP" ? Parser.TcpServices : null;
        if (table == null) return k.Proto;
        if (table.TryGetValue(k.RemotePort, out var s)) return s;
        if (table.TryGetValue(k.LocalPort, out s)) return s;
        return "—";
    }

    private static HashSet<IPAddress> LocalAddresses()
    {
        var set = new HashSet<IPAddress>();
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
            foreach (var a in n.GetIPProperties().UnicastAddresses)
            {
                var ip = a.Address;
                if (ip.IsIPv6LinkLocal) ip = new IPAddress(ip.GetAddressBytes());   // sans l'identifiant de zone
                set.Add(ip);
            }
        return set;
    }

    public void Dispose() => Stop();
}
