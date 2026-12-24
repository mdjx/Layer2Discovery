using System.Text;

namespace Layer2Discovery.Tests;

/// <summary>Builds raw Ethernet frames for the parser tests.</summary>
internal static class Frames
{
    public static readonly byte[] CdpMac = [0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC];
    public static readonly byte[] LldpMac = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E];
    public static readonly byte[] SourceMac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    public const string SourceMacText = "00:11:22:33:44:55";

    public const int Ieee8021 = 0x0080C2;
    public const int Ieee8023 = 0x00120F;
    public const int Med = 0x0012BB;

    public static byte[] Cat(params byte[][] parts) => parts.SelectMany(p => p).ToArray();

    public static byte[] U16(int v) => [(byte)(v >> 8), (byte)v];

    public static byte[] U32(uint v) => [(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v];

    public static byte[] A(string s) => Encoding.ASCII.GetBytes(s);

    public static byte[] B(params byte[] bytes) => bytes;

    // ---- CDP ----

    public static byte[] CdpTlv(int type, params byte[] value) => Cat(U16(type), U16(4 + value.Length), value);

    /// <summary>A TLV whose declared length does not have to match its value.</summary>
    public static byte[] CdpTlvRaw(int type, int declaredLength, params byte[] value) =>
        Cat(U16(type), U16(declaredLength), value);

    /// <summary>LLC/SNAP header for the given protocol ID, then CDP version 2, hold time 180, checksum.</summary>
    public static byte[] CdpPayload(int pid, params byte[][] tlvs) =>
        Cat(B(0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C), U16(pid), B(0x02, 0xB4, 0x00, 0x00), Cat(tlvs));

    public static byte[] Cdp(params byte[][] tlvs)
    {
        var payload = CdpPayload(0x2000, tlvs);
        return Cat(CdpMac, SourceMac, U16(payload.Length), payload);
    }

    // ---- LLDP ----

    public static byte[] Tlv(int type, params byte[] value) => Cat(U16((type << 9) | value.Length), value);

    public static byte[] TlvRaw(int type, int declaredLength, params byte[] value) =>
        Cat(U16((type << 9) | declaredLength), value);

    public static byte[] Org(int oui, int subtype, params byte[] info) =>
        Tlv(127, Cat(B((byte)(oui >> 16), (byte)(oui >> 8), (byte)oui, (byte)subtype), info));

    public static byte[] End => [0x00, 0x00];

    public static byte[] ChassisMac => Tlv(1, 0x04, 0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01);

    public static byte[] PortName(string name) => Tlv(2, Cat(B(0x05), A(name)));

    public static byte[] Ttl(int seconds) => Tlv(3, U16(seconds));

    /// <summary>The three mandatory TLVs every LLDPDU starts with.</summary>
    public static byte[] Mandatory => Cat(ChassisMac, PortName("Gi1/0/1"), Ttl(120));

    public static byte[] LldpTo(byte[] destination, int etherType, params byte[][] tlvs) =>
        Cat(destination, SourceMac, U16(etherType), Cat(tlvs));

    /// <summary>Mandatory TLVs, the given TLVs, then End of LLDPDU.</summary>
    public static byte[] Lldp(params byte[][] tlvs) => LldpTo(LldpMac, 0x88CC, Mandatory, Cat(tlvs), End);

    /// <summary>Only the given TLVs: no mandatory TLVs and no End of LLDPDU.</summary>
    public static byte[] LldpRaw(params byte[][] tlvs) => LldpTo(LldpMac, 0x88CC, tlvs);

    // ---- Ethernet ----

    /// <summary>Inserts a VLAN tag after the source address.</summary>
    public static byte[] Tagged(byte[] frame, int vlanId, int tpid = 0x8100) =>
        Cat(frame[..12], U16(tpid), U16(vlanId), frame[12..]);

    /// <summary>Classic pcap file (microsecond timestamps, link type Ethernet).</summary>
    public static void WritePcap(string path, params byte[][] frames)
    {
        using var w = new BinaryWriter(File.Create(path));
        w.Write(0xA1B2C3D4u);
        w.Write((ushort)2);
        w.Write((ushort)4);
        w.Write(0);
        w.Write(0u);
        w.Write(65535u);
        w.Write(1u);
        uint seconds = 1_700_000_000;
        foreach (var frame in frames)
        {
            w.Write(seconds++);
            w.Write(0u);
            w.Write((uint)frame.Length);
            w.Write((uint)frame.Length);
            w.Write(frame);
        }
    }
}
