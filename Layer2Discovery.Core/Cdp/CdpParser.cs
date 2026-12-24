using System.Buffers.Binary;

namespace Layer2Discovery.Core.Cdp;

/// <summary>
/// Cisco Discovery Protocol. TLV numbering and layouts follow Wireshark's packet-cdp.c.
/// </summary>
internal static class CdpParser
{
    /// <summary>Capture filter fragment: everything sent to the Cisco multicast address (CDP, VTP, DTP, UDLD...).</summary>
    public const string CaptureFilter = "ether dst 01:00:0c:cc:cc:cc";

    private const int HeaderLength = 4;      // version, TTL, checksum
    private const int TlvHeaderLength = 4;   // type, length (the length counts these four bytes)

    private static readonly (uint Mask, string Name)[] CapabilityNames =
    [
        (0x001, "Router"),
        (0x002, "Transparent Bridge"),
        (0x004, "Source Route Bridge"),
        (0x008, "Switch"),
        (0x010, "Host"),
        (0x020, "IGMP capable"),
        (0x040, "Repeater"),
        (0x080, "VoIP Phone"),
        (0x100, "Remotely Managed Device"),
        (0x200, "CVTA/STP Dispute Resolution/Cisco VT Camera"),
        (0x400, "Two Port MAC Relay"),
    ];

    private static readonly (uint Mask, string Name)[] SparePoeNames =
    [
        (0x01, "PSE four-wire PoE supported"),
        (0x02, "PD spare pair architecture shared"),
        (0x04, "PD requests spare pair PoE"),
        (0x08, "PSE spare pair PoE on"),
    ];

    private static ReadOnlySpan<byte> SnapIpv6 => [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x86, 0xDD];

    /// <summary>Parses the CDP PDU that follows the LLC/SNAP header. Returns false if there is no CDP header.</summary>
    public static bool Parse(ReadOnlySpan<byte> pdu, NeighborBuilder n)
    {
        if (pdu.Length < HeaderLength) return false;

        n.Add("CDP Version", pdu[0].ToString());
        n.Add("Hold Time", $"{pdu[1]} s");

        var rest = pdu[HeaderLength..];
        while (rest.Length > 0)
        {
            if (rest.Length < TlvHeaderLength)
            {
                if (rest.ContainsAnyExcept((byte)0))
                    n.Warn($"{rest.Length} stray byte(s) after the last TLV were ignored");
                break;
            }

            int type = BinaryPrimitives.ReadUInt16BigEndian(rest);
            int length = BinaryPrimitives.ReadUInt16BigEndian(rest[2..]);
            if (length < TlvHeaderLength || length > rest.Length)
            {
                n.Warn($"TLV 0x{type:X4} declares length {length} with {rest.Length} byte(s) left; parsing stopped");
                break;
            }

            Decode(type, rest[TlvHeaderLength..length], n);
            rest = rest[length..];
        }

        return true;
    }

    private static void Decode(int type, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        switch (type)
        {
            case 0x0001: n.Add("Device ID", Fmt.Text(v)); break;
            case 0x0002: n.Add("Addresses", Addresses(v)); break;
            case 0x0003: n.Add("Port ID", Fmt.Text(v)); break;
            case 0x0004: n.Add("Capabilities", v.Length == 4 ? Fmt.Flags(U32(v), CapabilityNames) : Fmt.Malformed(v)); break;
            case 0x0005: n.Add("Software Version", Fmt.Text(v)); break;
            case 0x0006: n.Add("Platform", Fmt.Text(v)); break;
            case 0x0007: IpPrefixes(v, n); break;
            case 0x0008: ProtocolHello(v, n); break;
            case 0x0009: n.Add("VTP Management Domain", Fmt.Text(v)); break;
            case 0x000A: n.Add("Native VLAN", v.Length == 2 ? U16(v).ToString() : Fmt.Malformed(v)); break;
            case 0x000B: n.Add("Duplex", v.Length == 1 ? (v[0] == 1 ? "Full" : "Half") : Fmt.Malformed(v)); break;
            case 0x000E: n.Add("Voice VLAN", VoipVlan(v)); break;
            case 0x000F: n.Add("Voice VLAN Query", VoipVlan(v)); break;
            case 0x0010: n.Add("Power Consumption", v.Length == 2 ? Fmt.Milliwatts(U16(v)) : Fmt.Malformed(v)); break;
            case 0x0011: n.Add("MTU", v.Length == 4 ? U32(v).ToString() : Fmt.Malformed(v)); break;
            case 0x0012: n.Add("Trust Bitmap", v.Length == 1 ? $"0x{v[0]:X2}" : Fmt.Malformed(v)); break;
            case 0x0013: n.Add("Untrusted Port CoS", v.Length == 1 ? v[0].ToString() : Fmt.Malformed(v)); break;
            case 0x0014: n.Add("System Name", Fmt.Text(v)); break;
            case 0x0015: n.Add("System Object ID", SystemOid(v)); break;
            case 0x0016: n.Add("Management Addresses", Addresses(v)); break;
            case 0x0017: n.Add("Location", v.Length >= 1 ? Fmt.Text(v[1..]) : Fmt.Malformed(v)); break;
            case 0x0018: n.Add("External Port ID", Fmt.Text(v)); break;
            case 0x0019: n.Add("Power Requested", PowerList(v)); break;
            case 0x001A: n.Add("Power Available", PowerList(v)); break;
            case 0x001B: n.Add("Port Unidirectional", Fmt.Hex(v)); break;
            case 0x001D: n.Add("EnergyWise", $"present ({v.Length} bytes)"); break;
            case 0x001F: n.Add("Spare Pair PoE", v.Length == 1 ? Fmt.Flags(v[0], SparePoeNames) : Fmt.Malformed(v)); break;

            // 0x1000 range: sent by HP/Aruba access points. All values are text.
            case 0x1000: n.Add("AP BSSID", Fmt.Text(v)); break;
            case 0x1001: n.Add("AP Serial Number", Fmt.Text(v)); break;
            case 0x1002: n.Add("AP SSID", Fmt.Text(v)); break;
            case 0x1003: n.Add("AP Radio 1 Channel", Fmt.Text(v)); break;
            case 0x1006: n.Add("AP SNMP Port", Fmt.Text(v)); break;
            case 0x1007: n.Add("AP Web Port", Fmt.Text(v)); break;
            case 0x1008: n.Add("AP Source MAC", Fmt.Text(v)); break;
            case 0x1009:
                // HP access points use this type for the second radio's channel. Cisco IOS-XE switches
                // (seen on a Catalyst 9200L) send their inventory string in it: "PID:...,VID:...,SN:...".
                n.Add(v.StartsWith("PID:"u8) ? "Hardware Inventory" : "AP Radio 2 Channel", Fmt.Text(v));
                break;
            case 0x100A: n.Add("AP Radio 1 Operating Mode", Fmt.Text(v)); break;
            case 0x100B: n.Add("AP Radio 2 Operating Mode", Fmt.Text(v)); break;
            case 0x100C: n.Add("AP Radio 1 Radio Mode", Fmt.Text(v)); break;
            case 0x100D: n.Add("AP Radio 2 Radio Mode", Fmt.Text(v)); break;

            default: n.Add($"Unknown TLV 0x{type:X4}", Fmt.Hex(v)); break;
        }
    }

    private static ushort U16(ReadOnlySpan<byte> v) => BinaryPrimitives.ReadUInt16BigEndian(v);

    private static uint U32(ReadOnlySpan<byte> v) => BinaryPrimitives.ReadUInt32BigEndian(v);

    /// <summary>Address list: 32-bit count, then per address: protocol type, protocol, 16-bit length, address.</summary>
    private static string Addresses(ReadOnlySpan<byte> v)
    {
        var r = new ByteReader(v);
        if (!r.TryU32(out uint count)) return Fmt.Malformed(v);
        if (count == 0) return "(none)";

        var list = new List<string>();
        for (uint i = 0; i < count; i++)
        {
            if (!r.TryU8(out byte protocolType) ||
                !r.TryU8(out byte protocolLength) ||
                !r.TryBytes(protocolLength, out var protocol) ||
                !r.TryU16(out ushort addressLength) ||
                !r.TryBytes(addressLength, out var address))
            {
                list.Add($"(list truncated after {i} of {count})");
                break;
            }
            list.Add(Address(protocolType, protocol, address));
        }
        return string.Join(", ", list);
    }

    private static string Address(byte protocolType, ReadOnlySpan<byte> protocol, ReadOnlySpan<byte> address)
    {
        bool nlpid = protocolType == 1 && protocol.Length == 1;
        if (nlpid && protocol[0] == 0xCC && address.Length == 4) return Fmt.Ip(address);
        bool ipv6 = (nlpid && protocol[0] == 0x8E) || (protocolType == 2 && protocol.SequenceEqual(SnapIpv6));
        if (ipv6 && address.Length == 16) return Fmt.Ip(address);
        return $"{Fmt.Hex(address)} (protocol {Fmt.Hex(protocol)})";
    }

    /// <summary>Either a 4-byte ODR default gateway, or a list of 5-byte network/prefix-length entries.</summary>
    private static void IpPrefixes(ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (v.Length == 4)
        {
            n.Add("ODR Default Gateway", Fmt.Ip(v));
            return;
        }
        if (v.Length == 0 || v.Length % 5 != 0)
        {
            n.Add("IP Prefixes", Fmt.Malformed(v));
            return;
        }
        var list = new List<string>();
        for (int i = 0; i < v.Length; i += 5) list.Add($"{Fmt.Ip(v.Slice(i, 4))}/{v[i + 4]}");
        n.Add("IP Prefixes", string.Join(", ", list));
    }

    /// <summary>Protocol Hello: OUI, protocol ID, then protocol data. Cluster management (0x0112) is decoded.</summary>
    private static void ProtocolHello(ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (v.Length < 5)
        {
            n.Add("Protocol Hello", Fmt.Malformed(v));
            return;
        }
        var oui = v[..3];
        int protocolId = U16(v[3..]);
        var data = v[5..];
        bool cisco = oui[0] == 0x00 && oui[1] == 0x00 && oui[2] == 0x0C;
        if (cisco && protocolId == 0x0112 && data.Length >= 27)
        {
            n.Add("Cluster Master IP", Fmt.Ip(data[..4]));
            n.Add("Cluster Commander MAC", Fmt.Mac(data.Slice(12, 6)));
            n.Add("Cluster Switch MAC", Fmt.Mac(data.Slice(18, 6)));
            n.Add("Cluster Management VLAN", U16(data[25..]).ToString());
            return;
        }
        n.Add("Protocol Hello", $"OUI {Fmt.Oui(oui)}, protocol 0x{protocolId:X4}, data {Fmt.Hex(data)}");
    }

    /// <summary>One appliance-ID byte followed by a 16-bit VLAN ID.</summary>
    private static string VoipVlan(ReadOnlySpan<byte> v) =>
        v.Length >= 3 ? U16(v[1..]).ToString() : v.Length == 0 ? "(no VLAN)" : Fmt.Hex(v);

    /// <summary>Request ID, management ID, then one or more 32-bit milliwatt values.</summary>
    private static string PowerList(ReadOnlySpan<byte> v)
    {
        if (v.Length < 8 || (v.Length - 4) % 4 != 0) return Fmt.Malformed(v);
        var list = new List<string>();
        for (int i = 4; i + 4 <= v.Length; i += 4)
        {
            uint mw = U32(v[i..]);
            list.Add(mw == 0xFFFFFFFF ? "not specified" : Fmt.Milliwatts(mw));
        }
        return string.Join(", ", list);
    }

    private static string SystemOid(ReadOnlySpan<byte> v)
    {
        // Usually a BER-encoded OBJECT IDENTIFIER: tag 0x06, short-form length, body.
        if (v.Length >= 3 && v[0] == 0x06 && v[1] == v.Length - 2 && Fmt.OidBody(v[2..]) is { } oid) return oid;
        return Fmt.Hex(v);
    }
}
