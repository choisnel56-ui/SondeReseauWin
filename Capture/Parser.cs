using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace SondeReseau.Capture;

/// <summary>Résultat du décodage d'une trame : juste ce qu'il faut pour les statistiques.</summary>
public sealed class PacketInfo
{
    public IPAddress? Src, Dst;
    public int SPort = -1, DPort = -1;
    public string Proto = "";          // TCP, UDP, ICMP…
    public string? App;                // DNS, HTTPS, QUIC… si reconnu
    public string? ServerName;         // SNI TLS ou en-tête Host HTTP
    public List<(IPAddress Ip, string Name)>? DnsNames;
}

/// <summary>Décodeur minimal Ethernet / IPv4 / IPv6 / TCP / UDP / DNS / TLS (sans allocation inutile).</summary>
public static class Parser
{
    public static readonly Dictionary<int, string> TcpServices = new()
    {
        [20] = "FTP", [21] = "FTP", [22] = "SSH", [23] = "Telnet", [25] = "SMTP", [53] = "DNS", [80] = "HTTP",
        [110] = "POP3", [135] = "RPC", [139] = "NetBIOS", [143] = "IMAP", [443] = "HTTPS", [445] = "SMB",
        [465] = "SMTPS", [587] = "SMTP", [993] = "IMAPS", [995] = "POP3S", [1433] = "SQL Server", [1883] = "MQTT",
        [3306] = "MySQL", [3389] = "Bureau à distance", [5222] = "XMPP", [5228] = "Google Play", [5432] = "PostgreSQL",
        [5900] = "VNC", [6379] = "Redis", [7680] = "Optimisation de distribution", [8080] = "HTTP", [8443] = "HTTPS",
        [9100] = "Imprimante", [27017] = "MongoDB",
    };

    public static readonly Dictionary<int, string> UdpServices = new()
    {
        [53] = "DNS", [67] = "DHCP", [68] = "DHCP", [69] = "TFTP", [123] = "NTP", [137] = "NetBIOS", [138] = "NetBIOS",
        [161] = "SNMP", [443] = "QUIC", [500] = "IKE", [514] = "Syslog", [546] = "DHCPv6", [547] = "DHCPv6",
        [1900] = "SSDP", [3478] = "STUN", [3702] = "WS-Discovery", [4500] = "IPsec", [5353] = "mDNS",
        [5355] = "LLMNR", [19302] = "STUN", [51820] = "WireGuard",
    };

    /// <param name="link">1 = Ethernet, 0 = Null/Loopback, 12/101 = IP brut.</param>
    public static PacketInfo? Parse(ReadOnlySpan<byte> d, int link)
    {
        try
        {
            var p = new PacketInfo();
            switch (link)
            {
                case 1: // Ethernet
                {
                    if (d.Length < 14) return null;
                    int etype = BinaryPrimitives.ReadUInt16BigEndian(d[12..]);
                    int off = 14;
                    while ((etype == 0x8100 || etype == 0x88A8) && d.Length >= off + 4)
                    {
                        etype = BinaryPrimitives.ReadUInt16BigEndian(d[(off + 2)..]);
                        off += 4;
                    }
                    if (etype == 0x0800) Ipv4(d[off..], p);
                    else if (etype == 0x86DD) Ipv6(d[off..], p);
                    else if (etype == 0x0806) p.Proto = "ARP";
                    else return null;
                    break;
                }
                case 0: case 108: // Null / Loopback
                {
                    if (d.Length < 4) return null;
                    uint fam = BinaryPrimitives.ReadUInt32LittleEndian(d);
                    if (fam == 2) Ipv4(d[4..], p);
                    else if (fam is 24 or 28 or 30) Ipv6(d[4..], p);
                    else return null;
                    break;
                }
                case 12: case 101: // IP brut
                    if (d.Length > 0 && d[0] >> 4 == 6) Ipv6(d, p); else Ipv4(d, p);
                    break;
                default:
                    return null;
            }
            return p;
        }
        catch (Exception) { return null; }   // trame tronquée ou malformée : ignorée
    }

    private static void Ipv4(ReadOnlySpan<byte> p, PacketInfo r)
    {
        int ihl = (p[0] & 15) * 4;
        int total = BinaryPrimitives.ReadUInt16BigEndian(p[2..]);
        int frag = BinaryPrimitives.ReadUInt16BigEndian(p[6..]) & 0x1FFF;
        r.Src = new IPAddress(p.Slice(12, 4));
        r.Dst = new IPAddress(p.Slice(16, 4));
        if (frag != 0) { r.Proto = "IPv4"; return; }
        var body = total >= ihl && total <= p.Length ? p[ihl..total] : p[ihl..];
        L4(p[9], body, r);
    }

    private static void Ipv6(ReadOnlySpan<byte> p, PacketInfo r)
    {
        int plen = BinaryPrimitives.ReadUInt16BigEndian(p[4..]);
        int nh = p[6];
        r.Src = new IPAddress(p.Slice(8, 16));
        r.Dst = new IPAddress(p.Slice(24, 16));
        var body = p[40..];
        if (plen <= body.Length) body = body[..plen];
        for (int g = 0; g < 8 && nh is 0 or 43 or 60 or 44; g++)
        {
            int len = nh == 44 ? 8 : (body[1] + 1) * 8;
            nh = body[0];
            body = body[len..];
        }
        L4(nh, body, r);
    }

    private static void L4(int proto, ReadOnlySpan<byte> b, PacketInfo r)
    {
        switch (proto)
        {
            case 6: Tcp(b, r); break;
            case 17: Udp(b, r); break;
            case 1: r.Proto = "ICMP"; break;
            case 58: r.Proto = "ICMPv6"; break;
            case 2: r.Proto = "IGMP"; break;
            case 50: r.Proto = "ESP"; break;
            case 47: r.Proto = "GRE"; break;
            default: r.Proto = "IP"; break;
        }
    }

    private static void Tcp(ReadOnlySpan<byte> b, PacketInfo r)
    {
        r.Proto = "TCP";
        r.SPort = BinaryPrimitives.ReadUInt16BigEndian(b);
        r.DPort = BinaryPrimitives.ReadUInt16BigEndian(b[2..]);
        int off = (b[12] >> 4) * 4;
        if (off >= b.Length) return;
        var pay = b[off..];
        if (pay.Length >= 6 && pay[0] == 0x16 && pay[1] == 3 && pay[5] == 1)
        {
            r.App = "HTTPS";
            r.ServerName = Sni(pay[5..]);
        }
        else if (pay.Length >= 5 && pay[0] is >= 0x14 and <= 0x17 && pay[1] == 3)
            r.App = "HTTPS";
        else if (StartsWithHttp(pay))
        {
            r.App = "HTTP";
            r.ServerName = HttpHost(pay);
        }
        else if (r.SPort == 53 || r.DPort == 53)
        {
            r.App = "DNS";
            if (pay.Length > 2) Dns(pay[2..], r);
        }
    }

    private static void Udp(ReadOnlySpan<byte> b, PacketInfo r)
    {
        r.Proto = "UDP";
        r.SPort = BinaryPrimitives.ReadUInt16BigEndian(b);
        r.DPort = BinaryPrimitives.ReadUInt16BigEndian(b[2..]);
        var pay = b[8..];
        if (r.SPort is 53 or 5353 or 5355 || r.DPort is 53 or 5353 or 5355)
        {
            r.App = r.SPort == 5353 || r.DPort == 5353 ? "mDNS" : r.SPort == 5355 || r.DPort == 5355 ? "LLMNR" : "DNS";
            Dns(pay, r);
        }
        else if (r.SPort == 443 || r.DPort == 443) r.App = "QUIC";
    }

    private static readonly byte[][] HttpStarts =
        new[] { "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "HTTP/1." }.Select(Encoding.ASCII.GetBytes).ToArray();

    private static bool StartsWithHttp(ReadOnlySpan<byte> pay)
    {
        foreach (var s in HttpStarts) if (pay.StartsWith(s)) return true;
        return false;
    }

    private static string? HttpHost(ReadOnlySpan<byte> pay)
    {
        var text = Encoding.Latin1.GetString(pay[..Math.Min(pay.Length, 2048)]);
        foreach (var line in text.Split("\r\n").Skip(1))
        {
            if (line.Length == 0) break;
            if (line.StartsWith("host:", StringComparison.OrdinalIgnoreCase)) return line[5..].Trim().Split(':')[0];
        }
        return null;
    }

    /// <summary>Extrait le nom du serveur (extension SNI) d'un Client Hello TLS. rec commence au type de handshake.</summary>
    private static string? Sni(ReadOnlySpan<byte> rec)
    {
        try
        {
            int p = 4 + 2 + 32;                      // en-tête handshake, version, random
            p += 1 + rec[p];                          // session id
            p += 2 + BinaryPrimitives.ReadUInt16BigEndian(rec[p..]);  // suites de chiffrement
            p += 1 + rec[p];                          // compression
            int end = p + 2 + BinaryPrimitives.ReadUInt16BigEndian(rec[p..]);
            p += 2;
            while (p + 4 <= end && p + 4 <= rec.Length)
            {
                int type = BinaryPrimitives.ReadUInt16BigEndian(rec[p..]);
                int len = BinaryPrimitives.ReadUInt16BigEndian(rec[(p + 2)..]);
                if (type == 0)
                {
                    int n = BinaryPrimitives.ReadUInt16BigEndian(rec[(p + 7)..]);
                    return Encoding.ASCII.GetString(rec.Slice(p + 9, n));
                }
                p += 4 + len;
            }
        }
        catch (Exception) { }
        return null;
    }

    private static void Dns(ReadOnlySpan<byte> m, PacketInfo r)
    {
        if (m.Length < 12) return;
        int flags = BinaryPrimitives.ReadUInt16BigEndian(m[2..]);
        if ((flags & 0x8000) == 0) return;   // seulement les réponses
        int qd = BinaryPrimitives.ReadUInt16BigEndian(m[4..]);
        int an = BinaryPrimitives.ReadUInt16BigEndian(m[6..]);
        int off = 12;
        string qname = "";
        for (int i = 0; i < Math.Min(qd, 4); i++) { qname = Name(m, ref off); off += 4; }
        if (qname.Length == 0) return;
        for (int i = 0; i < Math.Min(an, 30); i++)
        {
            Name(m, ref off);
            int type = BinaryPrimitives.ReadUInt16BigEndian(m[off..]);
            int rdl = BinaryPrimitives.ReadUInt16BigEndian(m[(off + 8)..]);
            off += 10;
            if ((type == 1 && rdl == 4) || (type == 28 && rdl == 16))
                (r.DnsNames ??= new()).Add((new IPAddress(m.Slice(off, rdl)), qname));
            off += rdl;
        }
    }

    private static string Name(ReadOnlySpan<byte> m, ref int off)
    {
        var sb = new StringBuilder();
        int pos = off, jumpedFrom = -1;
        for (int guard = 0; guard < 64; guard++)
        {
            int len = m[pos];
            if (len == 0) { pos++; break; }
            if ((len & 0xC0) == 0xC0)
            {
                if (jumpedFrom < 0) jumpedFrom = pos + 2;
                pos = BinaryPrimitives.ReadUInt16BigEndian(m[pos..]) & 0x3FFF;
                continue;
            }
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(m.Slice(pos + 1, len)));
            pos += 1 + len;
        }
        off = jumpedFrom >= 0 ? jumpedFrom : pos;
        return sb.ToString();
    }
}
