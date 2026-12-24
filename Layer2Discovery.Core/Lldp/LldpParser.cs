using System.Buffers.Binary;

namespace Layer2Discovery.Core.Lldp;

/// <summary>
/// IEEE 802.1AB Link Layer Discovery Protocol. Each TLV has a 16-bit header:
/// a 7-bit type and a 9-bit length, followed by that many bytes of value.
/// </summary>
internal static class LldpParser
{
    /// <summary>Capture filter fragment: LLDP is identified by its EtherType, whatever address it is sent to.</summary>
    public const string CaptureFilter = "ether proto 0x88cc";

    private static readonly (uint Mask, string Name)[] CapabilityNames =
    [
        (0x0001, "Other"),
        (0x0002, "Repeater"),
        (0x0004, "Bridge"),
        (0x0008, "WLAN Access Point"),
        (0x0010, "Router"),
        (0x0020, "Telephone"),
        (0x0040, "DOCSIS Cable Device"),
        (0x0080, "Station Only"),
        (0x0100, "C-VLAN Component"),
        (0x0200, "S-VLAN Component"),
        (0x0400, "Two-port MAC Relay"),
    ];

    public static void Parse(ReadOnlySpan<byte> pdu, NeighborBuilder n)
    {
        var rest = pdu;
        while (rest.Length >= 2)
        {
            ushort header = BinaryPrimitives.ReadUInt16BigEndian(rest);
            int type = header >> 9;
            int length = header & 0x01FF;
            rest = rest[2..];

            if (type == 0) return; // End of LLDPDU; anything after it is padding.

            if (length > rest.Length)
            {
                n.Warn($"TLV type {type} declares {length} byte(s) with {rest.Length} left; parsing stopped");
                return;
            }

            Decode(type, rest[..length], n);
            rest = rest[length..];
        }
    }

    private static void Decode(int type, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        switch (type)
        {
            case 1: n.Add("Chassis ID", ChassisId(v)); break;
            case 2: n.Add("Port ID", PortId(v)); break;
            case 3: n.Add("Time To Live", v.Length == 2 ? Ttl(BinaryPrimitives.ReadUInt16BigEndian(v)) : Fmt.Malformed(v)); break;
            case 4: n.Add("Port Description", Fmt.Text(v)); break;
            case 5: n.Add("System Name", Fmt.Text(v)); break;
            case 6: n.Add("System Description", Fmt.Text(v)); break;
            case 7: SystemCapabilities(v, n); break;
            case 8: n.Add("Management Address", ManagementAddress(v)); break;
            // Type 9 is the multiframe-LLDP Manifest TLV added by IEEE 802.1ABdh-2021.
            case 9: n.Add("Manifest (802.1ABdh)", Fmt.Hex(v)); break;
            case 127: OrgTlvs.Decode(v, n); break;
            default: n.Add($"Reserved TLV type {type}", Fmt.Hex(v)); break;
        }
    }

    private static string Ttl(ushort seconds) => seconds == 0 ? "0 s (neighbour is shutting down)" : $"{seconds} s";

    private static string ChassisId(ReadOnlySpan<byte> v)
    {
        if (v.Length < 2) return Fmt.Malformed(v);
        var id = v[1..];
        return v[0] switch
        {
            1 => $"{Fmt.TextOrHex(id)} (chassis component)",
            2 => $"{Fmt.Text(id)} (interface alias)",
            3 => $"{Fmt.TextOrHex(id)} (port component)",
            4 => $"{Fmt.Mac(id)} (MAC address)",
            5 => $"{NetworkAddress(id)} (network address)",
            6 => $"{Fmt.Text(id)} (interface name)",
            7 => $"{Fmt.TextOrHex(id)} (locally assigned)",
            _ => $"{Fmt.Hex(id)} (reserved subtype {v[0]})",
        };
    }

    private static string PortId(ReadOnlySpan<byte> v)
    {
        if (v.Length < 2) return Fmt.Malformed(v);
        var id = v[1..];
        return v[0] switch
        {
            1 => $"{Fmt.Text(id)} (interface alias)",
            2 => $"{Fmt.TextOrHex(id)} (port component)",
            3 => $"{Fmt.Mac(id)} (MAC address)",
            4 => $"{NetworkAddress(id)} (network address)",
            5 => $"{Fmt.Text(id)} (interface name)",
            6 => $"{Fmt.TextOrHex(id)} (agent circuit ID)",
            7 => $"{Fmt.TextOrHex(id)} (locally assigned)",
            _ => $"{Fmt.Hex(id)} (reserved subtype {v[0]})",
        };
    }

    /// <summary>One IANA address-family byte, then the address.</summary>
    internal static string NetworkAddress(ReadOnlySpan<byte> v)
    {
        if (v.Length < 2) return Fmt.Hex(v);
        var address = v[1..];
        return v[0] switch
        {
            1 when address.Length == 4 => Fmt.Ip(address),
            2 when address.Length == 16 => Fmt.Ip(address),
            6 when address.Length == 6 => Fmt.Mac(address),
            _ => $"{Fmt.Hex(address)} (address family {v[0]})",
        };
    }

    private static void SystemCapabilities(ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (v.Length != 4)
        {
            n.Add("System Capabilities", Fmt.Malformed(v));
            return;
        }
        n.Add("System Capabilities", Fmt.Flags(BinaryPrimitives.ReadUInt16BigEndian(v), CapabilityNames));
        n.Add("Enabled Capabilities", Fmt.Flags(BinaryPrimitives.ReadUInt16BigEndian(v[2..]), CapabilityNames));
    }

    /// <summary>
    /// Address-string length, address family, address, interface numbering subtype,
    /// interface number, OID length, OID.
    /// </summary>
    private static string ManagementAddress(ReadOnlySpan<byte> v)
    {
        var r = new ByteReader(v);
        if (!r.TryU8(out byte addressStringLength) || addressStringLength < 1 ||
            !r.TryBytes(addressStringLength, out var addressString))
        {
            return Fmt.Malformed(v);
        }

        string result = NetworkAddress(addressString);

        if (r.TryU8(out byte interfaceSubtype) && r.TryU32(out uint interfaceNumber))
        {
            string? kind = interfaceSubtype switch
            {
                2 => "ifIndex",
                3 => "system port number",
                _ => null,
            };
            if (kind != null) result += $" ({kind} {interfaceNumber})";

            if (r.TryU8(out byte oidLength) && oidLength > 0 && r.TryBytes(oidLength, out var oid))
            {
                result += $", OID {Fmt.OidBody(oid) ?? Fmt.Hex(oid)}";
            }
        }

        return result;
    }
}
