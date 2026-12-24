using System.Buffers.Binary;
using Layer2Discovery.Core.Cdp;
using Layer2Discovery.Core.Lldp;

namespace Layer2Discovery.Core;

/// <summary>
/// Entry point: takes a raw Ethernet frame and, if it is a CDP or LLDP announcement, decodes it.
/// Frames are recognised by protocol (EtherType, or LLC/SNAP header), not by destination address.
/// </summary>
public static class DiscoveryParser
{
    public const ushort EtherTypeLldp = 0x88CC;

    private const int EthernetHeaderLength = 14;
    private const int MaxVlanTags = 2;

    private static ReadOnlySpan<byte> SnapCdp => [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00];

    /// <summary>
    /// Kernel capture filter (pcap syntax) matching every frame this parser understands, built from
    /// the fragment each protocol declares. A fragment that tests an address (CDP) also matches
    /// VLAN-tagged frames; one that tests the EtherType (LLDP) has to be repeated inside a vlan clause.
    /// The vlan clause must stay last because it shifts the offsets used by anything after it.
    /// </summary>
    public const string CaptureFilter =
        $"{CdpParser.CaptureFilter} or {LldpParser.CaptureFilter} or (vlan and {LldpParser.CaptureFilter})";

    /// <summary>
    /// Returns a decoded neighbour, or null when the frame is not CDP or LLDP.
    /// Never throws on malformed input; problems are reported in <see cref="Neighbor.Warnings"/>.
    /// </summary>
    public static Neighbor? Parse(ReadOnlySpan<byte> frame)
    {
        if (frame.Length < EthernetHeaderLength) return null;

        var destination = frame[..6];
        var source = frame.Slice(6, 6);
        int offset = 12;
        int? vlanId = null;

        ushort typeOrLength = BinaryPrimitives.ReadUInt16BigEndian(frame[offset..]);
        for (int tags = 0; tags < MaxVlanTags && IsVlanTag(typeOrLength); tags++)
        {
            if (frame.Length < offset + 6) return null;
            vlanId ??= BinaryPrimitives.ReadUInt16BigEndian(frame[(offset + 2)..]) & 0x0FFF;
            offset += 4;
            typeOrLength = BinaryPrimitives.ReadUInt16BigEndian(frame[offset..]);
        }

        var payload = frame[(offset + 2)..];
        var builder = new NeighborBuilder();
        DiscoveryProtocol protocol;

        if (typeOrLength == EtherTypeLldp)
        {
            protocol = DiscoveryProtocol.Lldp;
            LldpParser.Parse(payload, builder);
        }
        else if (typeOrLength <= 1500)
        {
            // IEEE 802.3 frame: the field is a length, which also tells us where padding starts.
            if (typeOrLength < payload.Length) payload = payload[..typeOrLength];
            if (payload.Length < SnapCdp.Length || !payload[..SnapCdp.Length].SequenceEqual(SnapCdp)) return null;
            protocol = DiscoveryProtocol.Cdp;
            if (!CdpParser.Parse(payload[SnapCdp.Length..], builder)) return null;
        }
        else
        {
            return null;
        }

        return builder.Build(protocol, Fmt.Mac(source), Fmt.Mac(destination), vlanId);
    }

    private static bool IsVlanTag(ushort etherType) => etherType is 0x8100 or 0x88A8 or 0x9100;
}
