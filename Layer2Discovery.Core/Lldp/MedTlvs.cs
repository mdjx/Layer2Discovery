using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Layer2Discovery.Core.Lldp;

/// <summary>LLDP-MED TLVs (OUI 00-12-BB), ANSI/TIA-1057.</summary>
internal static class MedTlvs
{
    private static readonly (uint Mask, string Name)[] CapabilityNames =
    [
        (0x0001, "LLDP-MED capabilities"),
        (0x0002, "network policy"),
        (0x0004, "location identification"),
        (0x0008, "extended power via MDI (PSE)"),
        (0x0010, "extended power via MDI (PD)"),
        (0x0020, "inventory"),
    ];

    public static bool Decode(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        switch (subtype)
        {
            case 1: Capabilities(v, n); return true;
            case 2: n.Add("MED Network Policy", NetworkPolicy(v)); return true;
            case 3: n.Add("MED Location", Location(v)); return true;
            case 4: n.Add("MED Power", ExtendedPower(v)); return true;
            case 5: n.Add("MED Hardware Revision", Fmt.Text(v)); return true;
            case 6: n.Add("MED Firmware Revision", Fmt.Text(v)); return true;
            case 7: n.Add("MED Software Revision", Fmt.Text(v)); return true;
            case 8: n.Add("MED Serial Number", Fmt.Text(v)); return true;
            case 9: n.Add("MED Manufacturer", Fmt.Text(v)); return true;
            case 10: n.Add("MED Model", Fmt.Text(v)); return true;
            case 11: n.Add("MED Asset ID", Fmt.Text(v)); return true;
            default: return false;
        }
    }

    private static void Capabilities(ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (v.Length != 3)
        {
            n.Add("MED Capabilities", Fmt.Malformed(v));
            return;
        }
        n.Add("MED Capabilities", Fmt.Flags(BinaryPrimitives.ReadUInt16BigEndian(v), CapabilityNames));
        n.Add("MED Device Class", v[2] switch
        {
            0 => "not defined",
            1 => "Endpoint Class I",
            2 => "Endpoint Class II",
            3 => "Endpoint Class III",
            4 => "Network Connectivity",
            var other => $"reserved ({other})",
        });
    }

    /// <summary>
    /// Application type byte, then 24 bits: unknown-policy flag, tagged flag, reserved bit,
    /// 12-bit VLAN ID, 3-bit layer-2 priority, 6-bit DSCP.
    /// </summary>
    private static string NetworkPolicy(ReadOnlySpan<byte> v)
    {
        if (v.Length != 4) return Fmt.Malformed(v);

        string application = v[0] switch
        {
            1 => "Voice",
            2 => "Voice Signaling",
            3 => "Guest Voice",
            4 => "Guest Voice Signaling",
            5 => "Softphone Voice",
            6 => "Video Conferencing",
            7 => "Streaming Video",
            8 => "Video Signaling",
            var other => $"Application {other}",
        };

        int bits = v[1] << 16 | v[2] << 8 | v[3];
        if ((bits & 0x800000) != 0) return $"{application}: policy unknown";

        bool tagged = (bits & 0x400000) != 0;
        int vlan = (bits >> 9) & 0x0FFF;
        int priority = (bits >> 6) & 0x07;
        int dscp = bits & 0x3F;
        string vlanText = !tagged ? "untagged" : vlan == 0 ? "priority-tagged" : $"VLAN {vlan} (tagged)";
        return $"{application}: {vlanText}, priority {priority}, DSCP {dscp}";
    }

    private static string Location(ReadOnlySpan<byte> v)
    {
        if (v.Length < 1) return Fmt.Malformed(v);
        var data = v[1..];
        return v[0] switch
        {
            1 => Coordinates(data),
            2 => CivicAddress(data),
            3 => $"ELIN {Fmt.Text(data)}",
            var other => $"format {other}: {Fmt.Hex(data)}",
        };
    }

    /// <summary>
    /// 16 bytes in the DHCP coordinate LCI layout: 6-bit resolution and 34-bit fixed-point value
    /// (25 fractional bits) for latitude and for longitude, then altitude type (4 bits),
    /// resolution (6), value (30 bits, 8 fractional), and the datum.
    /// </summary>
    private static string Coordinates(ReadOnlySpan<byte> v)
    {
        if (v.Length != 16) return $"coordinates {Fmt.Malformed(v)}";

        double latitude = Fixed34(v) / (double)(1 << 25);
        double longitude = Fixed34(v[5..]) / (double)(1 << 25);

        int altitudeType = v[10] >> 4;
        long altitudeRaw = ((long)(v[11] & 0x3F) << 24) | ((long)v[12] << 16) | ((long)v[13] << 8) | v[14];
        if ((altitudeRaw & (1L << 29)) != 0) altitudeRaw -= 1L << 30;
        double altitude = altitudeRaw / 256.0;

        string datum = (v[15] & 0x07) switch
        {
            1 => "WGS 84",
            2 => "NAD 83 (NAVD 88)",
            3 => "NAD 83 (MLLW)",
            var other => $"datum {other}",
        };

        var inv = CultureInfo.InvariantCulture;
        string result = string.Create(inv, $"{latitude:F6}, {longitude:F6} ({datum})");
        result += altitudeType switch
        {
            1 => string.Create(inv, $", altitude {altitude:F1} m"),
            2 => string.Create(inv, $", floor {altitude:F1}"),
            _ => "",
        };
        return result;
    }

    private static long Fixed34(ReadOnlySpan<byte> v)
    {
        long raw = ((long)(v[0] & 0x03) << 32) | ((long)v[1] << 24) | ((long)v[2] << 16) | ((long)v[3] << 8) | v[4];
        if ((raw & (1L << 33)) != 0) raw -= 1L << 34;
        return raw;
    }

    /// <summary>LCI length, "what" byte, 2-letter country code, then type/length/value address elements.</summary>
    private static string CivicAddress(ReadOnlySpan<byte> v)
    {
        var r = new ByteReader(v);
        if (!r.TryU8(out _) || !r.TryU8(out _) || !r.TryBytes(2, out var country)) return $"civic address {Fmt.Malformed(v)}";

        var sb = new StringBuilder("civic address, country ").Append(Fmt.TextOrHex(country));
        while (r.Remaining > 0)
        {
            if (!r.TryU8(out byte type) || !r.TryU8(out byte length) || !r.TryBytes(length, out var value))
            {
                sb.Append("; (truncated)");
                break;
            }
            sb.Append("; ").Append(CivicElementName(type)).Append(": ").Append(Fmt.Text(value));
        }
        return sb.ToString();
    }

    private static string CivicElementName(byte type) => type switch
    {
        0 => "language",
        1 => "state/province",
        2 => "county/district",
        3 => "city",
        4 => "city division",
        5 => "neighbourhood",
        6 => "street",
        16 => "leading street direction",
        17 => "trailing street suffix",
        18 => "street suffix",
        19 => "house number",
        20 => "house number suffix",
        21 => "landmark",
        22 => "additional location",
        23 => "name",
        24 => "postal code",
        25 => "building",
        26 => "unit",
        27 => "floor",
        28 => "room",
        29 => "place type",
        128 => "script",
        _ => $"element {type}",
    };

    /// <summary>Power type (2 bits), source (2 bits), priority (4 bits), then power in tenths of a watt.</summary>
    private static string ExtendedPower(ReadOnlySpan<byte> v)
    {
        if (v.Length != 3) return Fmt.Malformed(v);

        int type = v[0] >> 6;
        bool isPd = (type & 0x01) != 0;
        int source = (v[0] >> 4) & 0x03;
        string sourceName = isPd
            ? source switch { 1 => "PSE", 2 => "local", 3 => "PSE and local", _ => "unknown" }
            : source switch { 1 => "primary", 2 => "backup", _ => "unknown" };
        string priority = (v[0] & 0x0F) switch { 1 => "critical", 2 => "high", 3 => "low", _ => "unknown" };
        int tenths = BinaryPrimitives.ReadUInt16BigEndian(v[1..]);
        return $"{(isPd ? "PD" : "PSE")}, power source {sourceName}, priority {priority}, {Fmt.TenthsOfWatt(tenths)}";
    }
}
