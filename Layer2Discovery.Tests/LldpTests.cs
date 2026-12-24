using Layer2Discovery.Core;
using static Layer2Discovery.Tests.Frames;

namespace Layer2Discovery.Tests;

public class LldpTests
{
    private static Neighbor Parse(byte[] frame)
    {
        var neighbor = DiscoveryParser.Parse(frame);
        Assert.NotNull(neighbor);
        Assert.Equal(DiscoveryProtocol.Lldp, neighbor.Protocol);
        return neighbor;
    }

    [Fact]
    public void DecodesTheBaseTlvs()
    {
        var n = Parse(Lldp(
            Tlv(4, A("Uplink to core")),
            Tlv(5, A("sw-access-07")),
            Tlv(6, A("Aruba JL256A 2930F-48G-PoE+\nWC.16.11.0004")),
            Tlv(7, Cat(U16(0x0014), U16(0x0004))),
            Tlv(8, Cat(B(5, 1, 10, 20, 30, 40), B(2), U32(1001), B(0)))));

        Assert.Equal(SourceMacText, n.SourceMac);
        Assert.Equal("01:80:c2:00:00:0e", n.DestinationMac);
        Assert.Empty(n.Warnings);

        Assert.Equal("aa:bb:cc:00:00:01 (MAC address)", n.Get("Chassis ID"));
        Assert.Equal("Gi1/0/1 (interface name)", n.Get("Port ID"));
        Assert.Equal("120 s", n.Get("Time To Live"));
        Assert.Equal("Uplink to core", n.Get("Port Description"));
        Assert.Equal("sw-access-07", n.Get("System Name"));
        Assert.Equal("Aruba JL256A 2930F-48G-PoE+\nWC.16.11.0004", n.Get("System Description"));
        Assert.Equal("Bridge, Router", n.Get("System Capabilities"));
        Assert.Equal("Bridge", n.Get("Enabled Capabilities"));
        Assert.Equal("10.20.30.40 (ifIndex 1001)", n.Get("Management Address"));
    }

    [Fact]
    public void DecodesNewerCapabilityBits()
    {
        var n = Parse(Lldp(Tlv(7, Cat(U16(0x0700), U16(0x0100)))));
        Assert.Equal("C-VLAN Component, S-VLAN Component, Two-port MAC Relay", n.Get("System Capabilities"));
        Assert.Equal("C-VLAN Component", n.Get("Enabled Capabilities"));
    }

    [Fact]
    public void DecodesEveryChassisAndPortIdForm()
    {
        Neighbor With(byte[] chassis, byte[] port) => Parse(LldpRaw(chassis, port, Ttl(120), End));

        var text = With(Tlv(1, Cat(B(7), A("FOC1234X0AB"))), Tlv(2, Cat(B(7), A("17"))));
        Assert.Equal("FOC1234X0AB (locally assigned)", text.Get("Chassis ID"));
        Assert.Equal("17 (locally assigned)", text.Get("Port ID"));

        var network = With(Tlv(1, 5, 1, 192, 0, 2, 1), Tlv(2, 4, 1, 192, 0, 2, 2));
        Assert.Equal("192.0.2.1 (network address)", network.Get("Chassis ID"));
        Assert.Equal("192.0.2.2 (network address)", network.Get("Port ID"));

        var mac = With(ChassisMac, Tlv(2, 3, 0x00, 0x1B, 0x54, 0xAA, 0xBB, 0xCC));
        Assert.Equal("00:1b:54:aa:bb:cc (MAC address)", mac.Get("Port ID"));

        var binary = With(Tlv(1, 7, 0x00, 0xFF, 0x10), Tlv(2, Cat(B(1), A("alias"))));
        Assert.Equal("00-FF-10 (locally assigned)", binary.Get("Chassis ID"));
        Assert.Equal("alias (interface alias)", binary.Get("Port ID"));
    }

    [Fact]
    public void ReservedOrEmptyChassisIdDoesNotThrow()
    {
        var reserved = Parse(LldpRaw(Tlv(1, 0, 0xAA, 0xBB), PortName("p1"), Ttl(1), End));
        Assert.Equal("AA-BB (reserved subtype 0)", reserved.Get("Chassis ID"));
        Assert.Equal("p1 (interface name)", reserved.Get("Port ID"));

        var empty = Parse(LldpRaw(Tlv(1), PortName("p1"), Ttl(1), End));
        Assert.Equal("malformed (empty)", empty.Get("Chassis ID"));
        Assert.Equal("p1 (interface name)", empty.Get("Port ID"));
    }

    [Theory]
    [InlineData(0x0E)] // nearest bridge
    [InlineData(0x03)] // nearest non-TPMR bridge
    [InlineData(0x00)] // nearest customer bridge
    public void AllThreeLldpDestinationAddressesAreAccepted(byte lastByte)
    {
        byte[] destination = [0x01, 0x80, 0xC2, 0x00, 0x00, lastByte];
        var n = Parse(LldpTo(destination, 0x88CC, Mandatory, End));
        Assert.Equal("Gi1/0/1 (interface name)", n.Get("Port ID"));
    }

    [Fact]
    public void OtherEtherTypesOnTheLldpAddressAreIgnored()
    {
        // gPTP (802.1AS) shares the 01-80-C2-00-00-0E address.
        Assert.Null(DiscoveryParser.Parse(LldpTo(LldpMac, 0x88F7, B(0x12, 0x02, 0x00, 0x36, 0x00, 0x00))));
    }

    [Fact]
    public void UnknownTlvTypesDoNotHideWhatFollows()
    {
        var n = Parse(Lldp(Tlv(9, 0x01, 0x02), Tlv(50, 0xFF), Tlv(5, A("after-unknown"))));
        Assert.Equal("01-02", n.Get("Manifest (802.1ABdh)"));
        Assert.Equal("FF", n.Get("Reserved TLV type 50"));
        Assert.Equal("after-unknown", n.Get("System Name"));
    }

    [Fact]
    public void TruncatedTlvKeepsEarlierFieldsAndWarns()
    {
        var n = Parse(LldpRaw(Mandatory, TlvRaw(5, 200, A("cut"))));
        Assert.Equal("120 s", n.Get("Time To Live"));
        Assert.Null(n.Get("System Name"));
        Assert.Contains("TLV type 5 declares 200 byte(s)", Assert.Single(n.Warnings));
    }

    [Fact]
    public void NothingAfterEndOfLldpduIsParsed()
    {
        var n = Parse(LldpTo(LldpMac, 0x88CC, Mandatory, End, Tlv(5, A("padding")), B(0, 0, 0)));
        Assert.Null(n.Get("System Name"));
        Assert.Empty(n.Warnings);
    }

    [Fact]
    public void VlanTagsAreSkipped()
    {
        var single = Parse(Tagged(Lldp(), 30));
        Assert.Equal(30, single.VlanId);
        Assert.Equal("Gi1/0/1 (interface name)", single.Get("Port ID"));

        var qinq = Parse(Tagged(Tagged(Lldp(), 30), 500, tpid: 0x88A8));
        Assert.Equal(500, qinq.VlanId);
        Assert.Equal("Gi1/0/1 (interface name)", qinq.Get("Port ID"));
    }

    [Fact]
    public void TtlZeroIsExplained()
    {
        var n = Parse(LldpRaw(ChassisMac, PortName("p1"), Ttl(0), End));
        Assert.Equal("0 s (neighbour is shutting down)", n.Get("Time To Live"));
    }

    [Fact]
    public void ControlCharactersAreNeutralised()
    {
        var n = Parse(Lldp(Tlv(5, Cat(A("sw"), B(0x1B), A("]0;owned"), B(0x07), A("\r\nline2")))));
        Assert.Equal("sw?]0;owned?\nline2", n.Get("System Name"));
    }

    [Fact]
    public void DecodesIpv6ManagementAddressAndOid()
    {
        byte[] ipv6 = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55];
        var n = Parse(Lldp(Tlv(8, Cat(B(17, 2), ipv6, B(3), U32(7), B(3, 0x2B, 0x06, 0x01)))));
        Assert.Equal("fe80::211:22ff:fe33:4455 (system port number 7), OID 1.3.6.1", n.Get("Management Address"));
    }

    [Fact]
    public void ReportsEveryManagementAddress()
    {
        var n = Parse(Lldp(
            Tlv(8, Cat(B(5, 1, 10, 0, 0, 1), B(1), U32(0), B(0))),
            Tlv(8, Cat(B(7, 6, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55), B(1), U32(0), B(0)))));
        Assert.Equal(["10.0.0.1", "00:11:22:33:44:55"], n.GetAll("Management Address"));
    }

    [Fact]
    public void MalformedManagementAddressDoesNotThrow()
    {
        var n = Parse(Lldp(Tlv(8, 40, 1, 10), Tlv(8), Tlv(5, A("still here"))));
        Assert.All(n.GetAll("Management Address"), v => Assert.StartsWith("malformed", v));
        Assert.Equal("still here", n.Get("System Name"));
    }
}
