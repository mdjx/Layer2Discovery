using System.Buffers.Binary;
using System.Globalization;

namespace Layer2Discovery.Core.Lldp;

/// <summary>
/// Vendor and industry-body TLVs. Layouts follow Wireshark's packet-lldp.c unless noted.
/// Subtypes that are known by name but not decoded here are shown as hex under that name.
/// </summary>
internal static class VendorTlvs
{
    private static ushort U16(ReadOnlySpan<byte> v) => BinaryPrimitives.ReadUInt16BigEndian(v);

    private static uint U32(ReadOnlySpan<byte> v) => BinaryPrimitives.ReadUInt32BigEndian(v);

    // ---- PROFINET (00-0E-CF) -------------------------------------------------------------

    public static bool Profinet(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        switch (subtype)
        {
            case 1:
                n.Add("PROFINET Measured Delay", v.Length == 20
                    ? $"port Rx local {U32(v)} ns, Rx remote {U32(v[4..])} ns, Tx local {U32(v[8..])} ns, " +
                      $"Tx remote {U32(v[12..])} ns, cable {U32(v[16..])} ns"
                    : Fmt.Malformed(v));
                return true;
            case 2:
                n.Add("PROFINET Port Status", v.Length == 4 ? ProfinetPortStatus(v) : Fmt.Malformed(v));
                return true;
            case 3: n.Add("PROFINET Alias", Fmt.Text(v)); return true;
            case 4:
                n.Add("PROFINET MRP Port Status", v.Length == 18
                    ? $"domain {Fmt.Uuid(v[..16])}, MRRT {U16(v[16..]) switch { 0 => "off", 1 => "configured", 2 => "up", var o => o.ToString() }}"
                    : Fmt.Malformed(v));
                return true;
            case 5: n.Add("PROFINET Chassis MAC", Fmt.Mac(v)); return true;
            case 6:
                n.Add("PROFINET PTCP Status", v.Length >= 38
                    ? $"master {Fmt.Mac(v[..6])}, subdomain {Fmt.Uuid(v.Slice(6, 16))}, IR data {Fmt.Uuid(v.Slice(22, 16))}"
                    : Fmt.Malformed(v));
                return true;
            case 7: n.Add("PROFINET MAU Type Extension", v.Length == 2 ? $"0x{U16(v):X4}" : Fmt.Malformed(v)); return true;
            case 8: n.Add("PROFINET MRP Interconnection Port Status", Fmt.Hex(v)); return true;
            case 9: n.Add("PROFINET NME Domain", Fmt.Uuid(v)); return true;
            case 10: n.Add("PROFINET NME Management Address", Fmt.Hex(v)); return true;
            case 11: n.Add("PROFINET NME Name UUID", Fmt.Uuid(v)); return true;
            case 12: n.Add("PROFINET NME Parameter UUID", Fmt.Uuid(v)); return true;
            case 13: n.Add("PROFINET AS Working Clock", Fmt.Hex(v)); return true;
            case 14: n.Add("PROFINET AS Global Time", Fmt.Hex(v)); return true;
            default: return false;
        }
    }

    private static string ProfinetPortStatus(ReadOnlySpan<byte> v)
    {
        string class2 = U16(v) switch { 0 => "off", 1 => "sync data loaded", 2 => "up", var o => $"reserved ({o})" };
        string class3 = (U16(v[2..]) & 0x07) switch { 0 => "off", 2 => "up", 3 => "down", 4 => "run", var o => $"reserved ({o})" };
        return $"RT class 2 {class2}, RT class 3 {class3}";
    }

    // ---- Hytec (30-B2-16) ----------------------------------------------------------------

    /// <summary>One byte holding a 3-bit group and 5-bit identifier, then the value.</summary>
    public static bool Hytec(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (subtype is not (1 or 2)) return false;
        string family = subtype == 1 ? "Hytec Transceiver" : "Hytec Trace";
        if (v.Length < 1)
        {
            n.Add(family, Fmt.Malformed(v));
            return true;
        }

        int group = v[0] >> 5;
        int identifier = v[0] & 0x1F;
        var data = v[1..];
        var inv = CultureInfo.InvariantCulture;

        if (subtype == 1 && group == 1 && identifier == 1)
        {
            n.Add("Hytec Transceiver", Fmt.Text(data));
        }
        else if (subtype == 1 && group == 2 && identifier is >= 1 and <= 3 && data.Length == 4)
        {
            string fibre = identifier switch { 1 => "single mode 9/125", 2 => "multimode 50/125", _ => "multimode 62.5/125" };
            n.Add("Hytec Bridgeable Distance", $"{U32(data)} m ({fibre})");
        }
        else if (subtype == 1 && group == 3 && identifier is 1 or 2 && data.Length == 4)
        {
            double microwatts = BinaryPrimitives.ReadInt32BigEndian(data) * 0.1;
            n.Add(identifier == 1 ? "Hytec Tx Output Power" : "Hytec Rx Input Power", string.Create(inv, $"{microwatts:F1} uW"));
        }
        else if (subtype == 1 && group == 3 && identifier is 3 or 4 && data.Length == 4)
        {
            double decibels = BinaryPrimitives.ReadInt32BigEndian(data) / 256.0;
            n.Add(identifier == 3 ? "Hytec Rx Input SNR" : "Hytec Line Loss", string.Create(inv, $"{decibels:F2} dB"));
        }
        else
        {
            n.Add($"{family} (group {group}, item {identifier})", Fmt.TextOrHex(data));
        }
        return true;
    }

    // ---- Cisco (00-01-42) ----------------------------------------------------------------

    private static readonly (uint Mask, string Name)[] UpoeFlags =
    [
        (0x01, "PSE 4-wire PoE supported"),
        (0x02, "PD spare pair architecture shared"),
        (0x04, "PD requests spare pair PoE"),
        (0x08, "PSE spare pair PoE on"),
    ];

    public static bool Cisco(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        switch (subtype)
        {
            case 0x01:
                n.Add("Cisco UPOE", v.Length == 1 ? Fmt.Flags(v[0], UpoeFlags) : Fmt.Malformed(v));
                return true;
            case 0xC9:
                n.Add("ACI Port State", Byte(v, b => b switch { 1 => "in service", 2 => "out of service", _ => b.ToString() }));
                return true;
            case 0xCA:
                n.Add("ACI Node Role", Byte(v, b => b switch { 0 => "APIC", 1 => "leaf", 2 => "spine", 3 => "vLeaf", _ => b.ToString() }));
                return true;
            case 0xCB: n.Add("ACI Node ID", v.Length == 4 ? U32(v).ToString() : Fmt.Malformed(v)); return true;
            case 0xCC: n.Add("ACI Spine Level", Byte(v, b => b.ToString())); return true;
            case 0xCD: n.Add("ACI Pod ID", v.Length == 2 ? U16(v).ToString() : Fmt.Malformed(v)); return true;
            case 0xCE: n.Add("ACI Fabric Name", Fmt.Text(v)); return true;
            case 0xCF: n.Add("ACI Appliance Vector", ApplianceVector(v)); return true;
            case 0xD0: n.Add("ACI Node IP", v.Length == 4 ? Fmt.Ip(v) : Fmt.Malformed(v)); return true;
            case 0xD1:
                n.Add("ACI Port Role", Byte(v, b => b switch { 1 => "active", 2 => "backup", _ => b.ToString() }));
                return true;
            case 0xD2: n.Add("ACI Firmware Version", Fmt.Text(v)); return true;
            case 0xD3: n.Add("ACI Infra VLAN", v.Length == 2 ? U16(v).ToString() : Fmt.Malformed(v)); return true;
            case 0xD4: n.Add("ACI Serial Number", Fmt.Text(v)); return true;
            case 0xD6: n.Add("ACI Model", Fmt.Text(v)); return true;
            case 0xD7: n.Add("ACI Node Name", Fmt.Text(v)); return true;
            case 0xD8:
                n.Add("ACI Port Mode", v.Length == 2 ? U16(v) switch { 0 => "normal", 1 => "recovery mode", var o => o.ToString() } : Fmt.Malformed(v));
                return true;
            case 0xD9: n.Add("ACI Authentication Cookie", Fmt.Hex(v)); return true;
            case 0xDA:
                n.Add("ACI APIC Mode", Byte(v, b => b switch { 0 => "active", 1 => "standby", _ => b.ToString() }));
                return true;
            case 0xDB: n.Add("ACI Fabric ID", v.Length == 2 ? U16(v).ToString() : Fmt.Malformed(v)); return true;
            default: return false;
        }
    }

    private static string Byte(ReadOnlySpan<byte> v, Func<byte, string> describe) =>
        v.Length == 1 ? describe(v[0]) : Fmt.Malformed(v);

    /// <summary>Repeated 41-byte entries: controller ID, IPv4 address, 36-character UUID.</summary>
    private static string ApplianceVector(ReadOnlySpan<byte> v)
    {
        if (v.Length == 0 || v.Length % 41 != 0) return Fmt.Hex(v);
        var list = new List<string>();
        for (int i = 0; i < v.Length; i += 41)
        {
            list.Add($"APIC {v[i]} at {Fmt.Ip(v.Slice(i + 1, 4))} ({Fmt.TextOrHex(v.Slice(i + 5, 36))})");
        }
        return string.Join("; ", list);
    }

    // ---- Juniper (00-90-69), Dell (F8-B1-56), IANA (00-00-5E) -----------------------------

    public static bool Juniper(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (subtype != 1) return false;
        n.Add("Juniper Chassis Serial Number", Fmt.TextOrHex(v));
        return true;
    }

    /// <summary>Subtype numbers taken from Dell OS10 documentation; not confirmed against a capture.</summary>
    public static bool Dell(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        string? name = subtype switch
        {
            21 => "Dell Service Tag",
            22 => "Dell Product Base",
            23 => "Dell Product Serial Number",
            24 => "Dell Product Part Number",
            _ => null,
        };
        if (name == null) return false;
        n.Add(name, Fmt.TextOrHex(v));
        return true;
    }

    public static bool Iana(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (subtype != 1) return false;
        n.Add("MUD URL", Fmt.Text(v));
        return true;
    }

    // ---- Avaya (00-40-0D) and Extreme (00-04-0D, D8-84-66) --------------------------------

    public static bool Avaya(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        switch (subtype)
        {
            case 1: n.Add("Avaya PoE Conservation Level Support", Fmt.Hex(v)); return true;
            case 3: n.Add("Avaya Call Server", Ipv4List(v)); return true;
            case 4:
                n.Add("Avaya IP Phone Addresses", v.Length == 12
                    ? $"address {Fmt.Ip(v[..4])}, mask {Fmt.Ip(v.Slice(4, 4))}, gateway {Fmt.Ip(v.Slice(8, 4))}"
                    : Fmt.Malformed(v));
                return true;
            case 5: n.Add("Avaya CNA Server", Ipv4List(v)); return true;
            case 6: n.Add("Avaya File Server", Ipv4List(v)); return true;
            case 7:
                n.Add("Avaya 802.1Q Framing", v.Length == 1 ? v[0] switch { 1 => "tagging", 2 => "no tagging", var o => o.ToString() } : Fmt.Malformed(v));
                return true;
            default: return false;
        }
    }

    private static string Ipv4List(ReadOnlySpan<byte> v)
    {
        if (v.Length == 0 || v.Length % 4 != 0) return Fmt.Malformed(v);
        var list = new List<string>();
        for (int i = 0; i < v.Length; i += 4) list.Add(Fmt.Ip(v.Slice(i, 4)));
        return string.Join(", ", list);
    }

    public static bool ExtremeFabricAttach(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        switch (subtype)
        {
            case 11: n.Add("Fabric Attach Element", Fmt.Hex(v)); return true;
            case 12: n.Add("Fabric Attach Assignment", Fmt.Hex(v)); return true;
            default: return false;
        }
    }

    public static bool ExtremeFabric(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (subtype != 4) return false;
        n.Add("Extreme Zero Touch Fabric Connect", Fmt.Hex(v));
        return true;
    }

    // ---- ODVA / EtherNet/IP (00-21-6C), ONOS (A4-23-05) -----------------------------------

    public static bool Odva(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        switch (subtype)
        {
            case 1: n.Add("CIP Identification", Fmt.Hex(v)); return true;
            case 2: n.Add("CIP MAC Address", Fmt.Mac(v)); return true;
            case 3: n.Add("CIP Interface Label", Fmt.TextOrHex(v)); return true;
            case 4: n.Add("CIP Position ID", Fmt.Hex(v)); return true;
            case 5: n.Add("CIP T1S PHY Data", Fmt.Hex(v)); return true;
            case 6: n.Add("CIP Commission Request", Fmt.Hex(v)); return true;
            case 7: n.Add("CIP Commission Response", Fmt.Hex(v)); return true;
            case 8: n.Add("CIP Discover Topology Response", Fmt.Hex(v)); return true;
            default: return false;
        }
    }

    public static bool Onos(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        string? name = subtype switch { 1 => "ONOS Chassis", 2 => "ONOS Port", 3 => "ONOS TTL", _ => null };
        if (name == null) return false;
        n.Add(name, Fmt.TextOrHex(v));
        return true;
    }

    // ---- Pre-standard data-centre bridging -------------------------------------------------

    /// <summary>
    /// Pre-standard DCBX (CIN 1.0 and CEE 1.01). The body is a list of sub-TLVs using the same
    /// 7-bit type / 9-bit length header as LLDP; only their names are reported.
    /// </summary>
    public static bool PreStandardDcbx(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        string? version = subtype switch { 1 => "1.0 (CIN)", 2 => "1.01 (CEE)", _ => null };
        if (version == null) return false;

        var names = new List<string>();
        var rest = v;
        while (rest.Length >= 2)
        {
            ushort header = U16(rest);
            int type = header >> 9;
            int length = header & 0x01FF;
            rest = rest[2..];
            if (length > rest.Length) break;
            names.Add(type switch
            {
                1 => "Control",
                2 => "Priority Groups",
                3 => "Priority Flow Control",
                4 => "Application Protocol",
                6 => "Logical Link Down",
                _ => $"sub-TLV {type}",
            });
            rest = rest[length..];
        }
        n.Add("Pre-standard DCBX", names.Count > 0 ? $"version {version}: {string.Join(", ", names)}" : $"version {version}");
        return true;
    }

    public static bool Ieee8021Qbg(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        string? name = subtype switch { 0 => "EVB (pre-standard)", 1 => "CDCP (pre-standard)", 2 => "VDP (pre-standard)", _ => null };
        if (name == null) return false;
        n.Add(name, Fmt.Hex(v));
        return true;
    }
}
