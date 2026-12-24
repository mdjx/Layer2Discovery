using System.Buffers.Binary;

namespace Layer2Discovery.Core.Lldp;

/// <summary>IEEE 802.1 organizationally specific TLVs (OUI 00-80-C2), IEEE 802.1Q Annex D.</summary>
internal static class Ieee8021Tlvs
{
    public static bool Decode(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        switch (subtype)
        {
            case 0x01:
                n.Add("Port VLAN ID", v.Length == 2 ? U16(v).ToString() : Fmt.Malformed(v));
                return true;
            case 0x02:
                n.Add("Port and Protocol VLAN ID", PortAndProtocolVlan(v));
                return true;
            case 0x03:
                n.Add("VLAN Name", VlanName(v));
                return true;
            case 0x04:
                n.Add("Protocol Identity", v.Length >= 1 && v[0] == v.Length - 1 ? Fmt.Hex(v[1..]) : Fmt.Malformed(v));
                return true;
            case 0x05:
                n.Add("VID Usage Digest", v.Length == 4 ? $"0x{BinaryPrimitives.ReadUInt32BigEndian(v):X8}" : Fmt.Malformed(v));
                return true;
            case 0x06:
                n.Add("Management VID", v.Length == 2 ? U16(v).ToString() : Fmt.Malformed(v));
                return true;
            case 0x07:
                n.Add("Link Aggregation (802.1)", LinkAggregation(v, withPortType: true));
                return true;
            case 0x08:
                n.Add("Congestion Notification", v.Length == 2 ? $"CNPV bitmap 0x{v[0]:X2}, ready bitmap 0x{v[1]:X2}" : Fmt.Malformed(v));
                return true;
            case 0x09:
                n.Add("ETS Configuration", Ets(v, isConfiguration: true));
                return true;
            case 0x0A:
                n.Add("ETS Recommendation", Ets(v, isConfiguration: false));
                return true;
            case 0x0B:
                n.Add("Priority Flow Control", Pfc(v));
                return true;
            case 0x0C:
                n.Add("Application Priority", ApplicationPriority(v));
                return true;
            case 0x0D: n.Add("EVB", Fmt.Hex(v)); return true;
            case 0x0E: n.Add("CDCP", Fmt.Hex(v)); return true;
            case 0x0F: n.Add("Port Extension", Fmt.Hex(v)); return true;
            case 0x10: n.Add("Application VLAN", Fmt.Hex(v)); return true;
            case 0x11: n.Add("LRP ECP Discovery", Fmt.Hex(v)); return true;
            case 0x12: n.Add("LRP TCP Discovery", Fmt.Hex(v)); return true;
            case 0x13: n.Add("Congestion Isolation", Fmt.Hex(v)); return true;
            case 0x14: n.Add("Topology Recognition", Fmt.Hex(v)); return true;
            default: return false;
        }
    }

    private static ushort U16(ReadOnlySpan<byte> v) => BinaryPrimitives.ReadUInt16BigEndian(v);

    private static string PortAndProtocolVlan(ReadOnlySpan<byte> v)
    {
        if (v.Length != 3) return Fmt.Malformed(v);
        string supported = (v[0] & 0x02) != 0 ? "supported" : "not supported";
        string enabled = (v[0] & 0x04) != 0 ? "enabled" : "not enabled";
        return $"{U16(v[1..])} ({supported}, {enabled})";
    }

    private static string VlanName(ReadOnlySpan<byte> v)
    {
        if (v.Length < 3 || v[2] > v.Length - 3) return Fmt.Malformed(v);
        return $"{U16(v)}: {Fmt.Text(v.Slice(3, v[2]))}";
    }

    /// <summary>Shared with the deprecated IEEE 802.3 link aggregation TLV, which has no port-type bits.</summary>
    internal static string LinkAggregation(ReadOnlySpan<byte> v, bool withPortType)
    {
        if (v.Length != 5) return Fmt.Malformed(v);
        string capable = (v[0] & 0x01) != 0 ? "capable" : "not capable";
        string enabled = (v[0] & 0x02) != 0 ? "enabled" : "not enabled";
        string result = $"{capable}, {enabled}";
        if (withPortType)
        {
            string? portType = ((v[0] & 0x0C) >> 2) switch
            {
                1 => "aggregation port",
                2 => "aggregator",
                3 => "single-port aggregator",
                _ => null,
            };
            if (portType != null) result += $", {portType}";
        }
        uint portId = BinaryPrimitives.ReadUInt32BigEndian(v[1..]);
        if (portId != 0) result += $", aggregated port ID {portId}";
        return result;
    }

    /// <summary>
    /// Flags byte, 4-byte priority-to-traffic-class table (one nibble per priority),
    /// 8-byte bandwidth table (percent per traffic class), 8-byte transmission selection table.
    /// </summary>
    private static string Ets(ReadOnlySpan<byte> v, bool isConfiguration)
    {
        if (v.Length != 21) return Fmt.Malformed(v);

        var parts = new List<string>();
        if (isConfiguration)
        {
            parts.Add((v[0] & 0x80) != 0 ? "willing" : "not willing");
            if ((v[0] & 0x40) != 0) parts.Add("credit-based shaper supported");
            int maxTcs = v[0] & 0x07;
            parts.Add($"max traffic classes {(maxTcs == 0 ? 8 : maxTcs)}");
        }

        var priorityToTc = new int[8];
        for (int p = 0; p < 8; p++)
        {
            byte b = v[1 + p / 2];
            priorityToTc[p] = p % 2 == 0 ? b >> 4 : b & 0x0F;
        }
        parts.Add($"priority to TC [{string.Join(' ', priorityToTc)}]");
        parts.Add($"TC bandwidth % [{string.Join(' ', v.Slice(5, 8).ToArray())}]");

        var tsa = new string[8];
        for (int tc = 0; tc < 8; tc++)
        {
            tsa[tc] = v[13 + tc] switch
            {
                0 => "strict",
                1 => "CBS",
                2 => "ETS",
                255 => "vendor",
                var other => other.ToString(),
            };
        }
        parts.Add($"TC algorithm [{string.Join(' ', tsa)}]");
        return string.Join("; ", parts);
    }

    private static string Pfc(ReadOnlySpan<byte> v)
    {
        if (v.Length != 2) return Fmt.Malformed(v);
        var parts = new List<string> { (v[0] & 0x80) != 0 ? "willing" : "not willing" };
        if ((v[0] & 0x40) != 0) parts.Add("MACsec bypass");
        parts.Add($"capability {v[0] & 0x0F} classes");

        var enabled = new List<int>();
        for (int p = 0; p < 8; p++)
        {
            if ((v[1] & (1 << p)) != 0) enabled.Add(p);
        }
        parts.Add(enabled.Count == 0 ? "enabled on no priorities" : $"enabled on priorities {string.Join(", ", enabled)}");
        return string.Join(", ", parts);
    }

    /// <summary>Reserved byte, then 3-byte entries: priority (3 bits), selector (3 bits), 16-bit protocol ID.</summary>
    private static string ApplicationPriority(ReadOnlySpan<byte> v)
    {
        if (v.Length < 1 || (v.Length - 1) % 3 != 0) return Fmt.Malformed(v);
        if (v.Length == 1) return "(no entries)";

        var entries = new List<string>();
        for (int i = 1; i + 3 <= v.Length; i += 3)
        {
            int priority = v[i] >> 5;
            int selector = v[i] & 0x07;
            int protocol = U16(v[(i + 1)..]);
            string what = selector switch
            {
                1 => $"EtherType 0x{protocol:X4}{EtherTypeName(protocol)}",
                2 => $"TCP/SCTP port {protocol}",
                3 => $"UDP/DCCP port {protocol}",
                4 => $"TCP/UDP port {protocol}",
                5 => $"DSCP {protocol}",
                _ => $"selector {selector} protocol {protocol}",
            };
            entries.Add($"priority {priority} for {what}");
        }
        return string.Join("; ", entries);
    }

    private static string EtherTypeName(int etherType) => etherType switch
    {
        0x8906 => " (FCoE)",
        0x8914 => " (FIP)",
        0x8915 => " (RoCE)",
        _ => "",
    };
}
