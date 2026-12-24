using System.Buffers.Binary;

namespace Layer2Discovery.Core.Lldp;

/// <summary>IEEE 802.3 organizationally specific TLVs (OUI 00-12-0F), IEEE 802.3 Clause 79.</summary>
internal static class Ieee8023Tlvs
{
    // ifMauAutoNegCapAdvertisedBits (RFC 4836), most significant bit first.
    private static readonly (uint Mask, string Name)[] AdvertisedModes =
    [
        (0x4000, "10BASE-T"),
        (0x2000, "10BASE-T FD"),
        (0x1000, "100BASE-T4"),
        (0x0800, "100BASE-TX"),
        (0x0400, "100BASE-TX FD"),
        (0x0200, "100BASE-T2"),
        (0x0100, "100BASE-T2 FD"),
        (0x0080, "PAUSE"),
        (0x0040, "asymmetric PAUSE"),
        (0x0020, "symmetric PAUSE"),
        (0x0010, "asymmetric and symmetric PAUSE"),
        (0x0008, "1000BASE-X"),
        (0x0004, "1000BASE-X FD"),
        (0x0002, "1000BASE-T"),
        (0x0001, "1000BASE-T FD"),
        (0x8000, "other"),
    ];

    private static readonly (uint Mask, string Name)[] PreemptionFlags =
    [
        (0x0001, "supported"),
        (0x0002, "enabled"),
        (0x0004, "active"),
    ];

    public static bool Decode(byte subtype, ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        switch (subtype)
        {
            case 0x01: MacPhy(v, n); return true;
            case 0x02: PowerViaMdi(v, n); return true;
            case 0x03:
                n.Add("Link Aggregation (802.3)", Ieee8021Tlvs.LinkAggregation(v, withPortType: false));
                return true;
            case 0x04:
                n.Add("Maximum Frame Size", v.Length == 2 ? U16(v).ToString() : Fmt.Malformed(v));
                return true;
            case 0x05:
                n.Add("Energy-Efficient Ethernet", Eee(v));
                return true;
            case 0x06: n.Add("EEE Fast Wake", Fmt.Hex(v)); return true;
            case 0x07:
                n.Add("Frame Preemption", Preemption(v));
                return true;
            case 0x08: n.Add("Power via MDI Measurements", Fmt.Hex(v)); return true;
            case 0x09: n.Add("PLCA", Fmt.Hex(v)); return true;
            default: return false;
        }
    }

    private static ushort U16(ReadOnlySpan<byte> v) => BinaryPrimitives.ReadUInt16BigEndian(v);

    private static void MacPhy(ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (v.Length != 5)
        {
            n.Add("MAC/PHY", Fmt.Malformed(v));
            return;
        }
        string supported = (v[0] & 0x01) != 0 ? "supported" : "not supported";
        string enabled = (v[0] & 0x02) != 0 ? "enabled" : "not enabled";
        n.Add("Auto-negotiation", $"{supported}, {enabled}");
        n.Add("Advertised Modes", Fmt.Flags(U16(v[1..]), AdvertisedModes));
        n.Add("Operational MAU Type", MauTypes.Describe(U16(v[3..])));
    }

    /// <summary>
    /// Three basic bytes, optionally followed by the 802.3at extension (5 bytes)
    /// and then the 802.3bt extension (17 bytes).
    /// </summary>
    private static void PowerViaMdi(ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (v.Length < 3)
        {
            n.Add("Power via MDI", Fmt.Malformed(v));
            return;
        }

        bool isPse = (v[0] & 0x01) != 0;
        var basic = new List<string>
        {
            isPse ? "PSE" : "PD",
            (v[0] & 0x02) != 0 ? "power supported" : "power not supported",
            (v[0] & 0x04) != 0 ? "enabled" : "disabled",
        };
        if ((v[0] & 0x08) != 0) basic.Add("pair selection controllable");
        string? pairs = v[1] switch { 1 => "signal pairs", 2 => "spare pairs", _ => null };
        if (pairs != null) basic.Add(pairs);
        if (v[2] is >= 1 and <= 5) basic.Add($"class {v[2] - 1}");
        n.Add("Power via MDI", string.Join(", ", basic));

        if (v.Length < 8) return;

        int powerType = v[3] >> 6;
        bool typeIsPd = (powerType & 0x01) != 0;
        string typeName = powerType switch
        {
            0 => "Type 2 PSE",
            1 => "Type 2 PD",
            2 => "Type 1 PSE",
            _ => "Type 1 PD",
        };
        int source = (v[3] >> 4) & 0x03;
        string sourceName = typeIsPd
            ? source switch { 1 => "PSE", 2 => "local", 3 => "PSE and local", _ => "unknown" }
            : source switch { 1 => "primary", 2 => "backup", _ => "unknown" };
        string priority = (v[3] & 0x03) switch { 1 => "critical", 2 => "high", 3 => "low", _ => "unknown" };
        n.Add("PoE Type", $"{typeName}, power source {sourceName}, priority {priority}");
        n.Add("PoE PD Requested", Fmt.TenthsOfWatt(U16(v[4..])));
        n.Add("PoE PSE Allocated", Fmt.TenthsOfWatt(U16(v[6..])));

        if (v.Length < 25) return;

        int requestedA = U16(v[8..]), requestedB = U16(v[10..]);
        int allocatedA = U16(v[12..]), allocatedB = U16(v[14..]);
        if (requestedA != 0 || requestedB != 0)
            n.Add("PoE Dual-signature Requested", $"A {Fmt.TenthsOfWatt(requestedA)}, B {Fmt.TenthsOfWatt(requestedB)}");
        if (allocatedA != 0 || allocatedB != 0)
            n.Add("PoE Dual-signature Allocated", $"A {Fmt.TenthsOfWatt(allocatedA)}, B {Fmt.TenthsOfWatt(allocatedB)}");

        int status = U16(v[16..]);
        var bt = new List<string>();
        string? psePowering = (status >> 14) switch { 1 => "PSE powering 2-pair", 2 => "PSE powering 4-pair single-signature", 3 => "PSE powering 4-pair dual-signature", _ => null };
        if (psePowering != null) bt.Add(psePowering);
        string? pdPowered = ((status >> 12) & 0x03) switch { 1 => "single-signature PD", 2 => "2-pair dual-signature PD", 3 => "4-pair dual-signature PD", _ => null };
        if (pdPowered != null) bt.Add(pdPowered);
        int classExt = status & 0x0F;
        if (classExt is >= 1 and <= 8) bt.Add($"class {classExt}");
        else if (classExt == 15) bt.Add("dual-signature class");
        string? typeExt = ((v[18] >> 1) & 0x07) switch
        {
            0 => "Type 3 PSE",
            1 => "Type 4 PSE",
            2 => "Type 3 single-signature PD",
            3 => "Type 3 dual-signature PD",
            4 => "Type 4 single-signature PD",
            5 => "Type 4 dual-signature PD",
            _ => null,
        };
        if (typeExt != null) bt.Add(typeExt);
        if (bt.Count > 0) n.Add("PoE 802.3bt Status", string.Join(", ", bt));

        int maxAvailable = U16(v[19..]);
        if (maxAvailable != 0) n.Add("PoE PSE Maximum Available", Fmt.TenthsOfWatt(maxAvailable));
    }

    private static string Eee(ReadOnlySpan<byte> v)
    {
        if (v.Length != 10) return Fmt.Malformed(v);
        return $"Tx wake {U16(v)} us, Rx wake {U16(v[2..])} us, fallback Rx {U16(v[4..])} us, " +
               $"echo Tx {U16(v[6..])} us, echo Rx {U16(v[8..])} us";
    }

    private static string Preemption(ReadOnlySpan<byte> v)
    {
        if (v.Length != 2) return Fmt.Malformed(v);
        int flags = U16(v);
        string state = Fmt.Flags((uint)(flags & 0x0007), PreemptionFlags);
        int addFragSize = (flags >> 3) & 0x03;
        return $"{state}, minimum fragment size {64 * (1 + addFragSize) - 4} bytes";
    }
}
