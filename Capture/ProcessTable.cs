using System.Diagnostics;
using System.Runtime.InteropServices;

namespace SondeReseau.Capture;

/// <summary>
/// Associe un port local (TCP/UDP) au programme qui l'utilise, via les tables de connexions de Windows
/// (GetExtendedTcpTable / GetExtendedUdpTable). Ne demande pas de droits administrateur.
/// </summary>
public sealed class ProcessTable
{
    private Dictionary<(string Proto, int Port), int> _map = new();
    private readonly Dictionary<int, string> _names = new();
    private DateTime _last = DateTime.MinValue;

    public string? Lookup(string proto, int localPort)
    {
        if (!_map.TryGetValue((proto, localPort), out int pid) || pid <= 0) return null;
        if (pid == 4) return "Système";
        if (_names.TryGetValue(pid, out var n)) return n;
        try { n = Process.GetProcessById(pid).ProcessName; } catch { n = $"processus {pid}"; }
        _names[pid] = n;
        return n;
    }

    public void Refresh(bool force = false)
    {
        if (!force && DateTime.UtcNow - _last < TimeSpan.FromSeconds(2)) return;
        _last = DateTime.UtcNow;
        var m = new Dictionary<(string, int), int>();
        Read(m, "TCP", AF_INET, tcp: true);
        Read(m, "TCP", AF_INET6, tcp: true);
        Read(m, "UDP", AF_INET, tcp: false);
        Read(m, "UDP", AF_INET6, tcp: false);
        _map = m;
        if (_names.Count > 2000) _names.Clear();
    }

    private const int AF_INET = 2, AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5, UDP_TABLE_OWNER_PID = 1;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int cls, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int cls, uint reserved);

    private static void Read(Dictionary<(string, int), int> m, string proto, int af, bool tcp)
    {
        int size = 0;
        uint ret = tcp ? GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
                       : GetExtendedUdpTable(IntPtr.Zero, ref size, false, af, UDP_TABLE_OWNER_PID, 0);
        if (size == 0) return;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            size += 4096;
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                ret = tcp ? GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
                          : GetExtendedUdpTable(buf, ref size, false, af, UDP_TABLE_OWNER_PID, 0);
                if (ret == 122) continue;   // ERROR_INSUFFICIENT_BUFFER : la table a grandi entre-temps
                if (ret != 0) return;
                int count = Marshal.ReadInt32(buf);
                // Taille d'une ligne et position du port local / du PID selon la famille et le protocole.
                (int rowSize, int portOff, int pidOff) = (tcp, af) switch
                {
                    (true, AF_INET) => (24, 8, 20),     // state, localAddr, localPort, remoteAddr, remotePort, pid
                    (true, _) => (56, 20, 52),          // localAddr[16], scope, localPort, remoteAddr[16], scope, remotePort, state, pid
                    (false, AF_INET) => (12, 4, 8),     // localAddr, localPort, pid
                    (false, _) => (28, 20, 24),         // localAddr[16], scope, localPort, pid
                };
                for (int i = 0; i < count; i++)
                {
                    IntPtr row = buf + 4 + i * rowSize;
                    int raw = Marshal.ReadInt32(row + portOff);
                    int port = ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);
                    int pid = Marshal.ReadInt32(row + pidOff);
                    if (pid > 0) m[(proto, port)] = pid;
                }
                return;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }
}
