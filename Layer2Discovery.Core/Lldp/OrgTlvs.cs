namespace Layer2Discovery.Core.Lldp;

/// <summary>
/// Organizationally Specific TLVs (type 127): a 3-byte OUI, a 1-byte subtype, then data whose
/// meaning is defined by the OUI's owner. Decoders are always selected by OUI <em>and</em> subtype.
/// </summary>
internal static class OrgTlvs
{
    public const uint Ieee8021 = 0x0080C2;
    public const uint Ieee8023 = 0x00120F;
    public const uint TiaMed = 0x0012BB;
    public const uint Profinet = 0x000ECF;
    public const uint Hytec = 0x30B216;
    public const uint Cisco = 0x000142;
    public const uint Juniper = 0x009069;
    public const uint Dell = 0xF8B156;
    public const uint Avaya = 0x00400D;
    public const uint ExtremeFabricAttach = 0x00040D;
    public const uint ExtremeFabric = 0xD88466;
    public const uint Iana = 0x00005E;
    public const uint Odva = 0x00216C;
    public const uint Onos = 0xA42305;
    public const uint PreStandardDcbx = 0x001B21;
    public const uint Ieee8021Qbg = 0x001B3F;

    public static void Decode(ReadOnlySpan<byte> v, NeighborBuilder n)
    {
        if (v.Length < 4)
        {
            n.Add("Organization Specific TLV", Fmt.Malformed(v));
            return;
        }

        uint oui = (uint)(v[0] << 16 | v[1] << 8 | v[2]);
        byte subtype = v[3];
        var info = v[4..];

        bool handled = oui switch
        {
            Ieee8021 => Ieee8021Tlvs.Decode(subtype, info, n),
            Ieee8023 => Ieee8023Tlvs.Decode(subtype, info, n),
            TiaMed => MedTlvs.Decode(subtype, info, n),
            Profinet => VendorTlvs.Profinet(subtype, info, n),
            Hytec => VendorTlvs.Hytec(subtype, info, n),
            Cisco => VendorTlvs.Cisco(subtype, info, n),
            Juniper => VendorTlvs.Juniper(subtype, info, n),
            Dell => VendorTlvs.Dell(subtype, info, n),
            Avaya => VendorTlvs.Avaya(subtype, info, n),
            ExtremeFabricAttach => VendorTlvs.ExtremeFabricAttach(subtype, info, n),
            ExtremeFabric => VendorTlvs.ExtremeFabric(subtype, info, n),
            Iana => VendorTlvs.Iana(subtype, info, n),
            Odva => VendorTlvs.Odva(subtype, info, n),
            Onos => VendorTlvs.Onos(subtype, info, n),
            PreStandardDcbx => VendorTlvs.PreStandardDcbx(subtype, info, n),
            Ieee8021Qbg => VendorTlvs.Ieee8021Qbg(subtype, info, n),
            _ => false,
        };

        if (!handled)
        {
            n.Add($"{OrganizationName(oui)} subtype {subtype}", Fmt.TextOrHex(info));
        }
    }

    public static string OrganizationName(uint oui) => oui switch
    {
        Ieee8021 => "IEEE 802.1",
        Ieee8023 => "IEEE 802.3",
        TiaMed => "LLDP-MED",
        Profinet => "PROFINET",
        Hytec => "Hytec",
        Cisco => "Cisco",
        Juniper => "Juniper",
        Dell => "Dell",
        Avaya => "Avaya",
        ExtremeFabricAttach => "Extreme Fabric Attach",
        ExtremeFabric => "Extreme Fabric",
        Iana => "IANA",
        Odva => "ODVA",
        Onos => "ONOS",
        PreStandardDcbx => "Pre-standard DCBX",
        Ieee8021Qbg => "IEEE 802.1Qbg (pre-standard)",
        _ => $"OUI {(byte)(oui >> 16):X2}-{(byte)(oui >> 8):X2}-{(byte)oui:X2}",
    };
}
