using Layer2Discovery.Core;
using static Layer2Discovery.Tests.Frames;

namespace Layer2Discovery.Tests;

public class CdpTests
{
    private static Neighbor Parse(byte[] frame)
    {
        var neighbor = DiscoveryParser.Parse(frame);
        Assert.NotNull(neighbor);
        Assert.Equal(DiscoveryProtocol.Cdp, neighbor.Protocol);
        return neighbor;
    }

    private static byte[] Ipv4Address(params byte[] ip) => Cat(B(0x01, 0x01, 0xCC), U16(4), ip);

    [Fact]
    public void DecodesTheCommonTlvs()
    {
        var n = Parse(Cdp(
            CdpTlv(0x0001, A("sw-core-01.example.net")),
            CdpTlv(0x0002, Cat(U32(1), Ipv4Address(10, 1, 2, 3))),
            CdpTlv(0x0003, A("GigabitEthernet1/0/24")),
            CdpTlv(0x0004, U32(0x00000029)),
            CdpTlv(0x0005, A("Cisco IOS Software\nVersion 15.2(7)E")),
            CdpTlv(0x0006, A("cisco WS-C2960X-48FPD-L")),
            CdpTlv(0x0009, A("LAB")),
            CdpTlv(0x000A, U16(10)),
            CdpTlv(0x000B, 0x01),
            CdpTlv(0x000E, Cat(B(0x01), U16(200))),
            CdpTlv(0x0011, U32(1500)),
            CdpTlv(0x0014, A("sw-core-01")),
            CdpTlv(0x0016, Cat(U32(1), Ipv4Address(10, 1, 2, 3))),
            CdpTlv(0x001A, Cat(U16(1), U16(2), U32(15400)))));

        Assert.Equal(SourceMacText, n.SourceMac);
        Assert.Equal("01:00:0c:cc:cc:cc", n.DestinationMac);
        Assert.Null(n.VlanId);
        Assert.Empty(n.Warnings);

        Assert.Equal("2", n.Get("CDP Version"));
        Assert.Equal("180 s", n.Get("Hold Time"));
        Assert.Equal("sw-core-01.example.net", n.Get("Device ID"));
        Assert.Equal("10.1.2.3", n.Get("Addresses"));
        Assert.Equal("GigabitEthernet1/0/24", n.Get("Port ID"));
        Assert.Equal("Router, Switch, IGMP capable", n.Get("Capabilities"));
        Assert.Equal("Cisco IOS Software\nVersion 15.2(7)E", n.Get("Software Version"));
        Assert.Equal("cisco WS-C2960X-48FPD-L", n.Get("Platform"));
        Assert.Equal("LAB", n.Get("VTP Management Domain"));
        Assert.Equal("10", n.Get("Native VLAN"));
        Assert.Equal("Full", n.Get("Duplex"));
        Assert.Equal("200", n.Get("Voice VLAN"));
        Assert.Equal("1500", n.Get("MTU"));
        Assert.Equal("sw-core-01", n.Get("System Name"));
        Assert.Equal("10.1.2.3", n.Get("Management Addresses"));
        Assert.Equal("15400 mW (15.4 W)", n.Get("Power Available"));
    }

    [Fact]
    public void ListsEveryAddress()
    {
        var n = Parse(Cdp(CdpTlv(0x0002, Cat(U32(2), Ipv4Address(10, 0, 0, 1), Ipv4Address(192, 168, 1, 1)))));
        Assert.Equal("10.0.0.1, 192.168.1.1", n.Get("Addresses"));
    }

    [Fact]
    public void AcceptsAnEmptyAddressList()
    {
        var n = Parse(Cdp(CdpTlv(0x0002, U32(0))));
        Assert.Equal("(none)", n.Get("Addresses"));
    }

    [Fact]
    public void DecodesIpv6Addresses()
    {
        byte[] ipv6 = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
        var address = Cat(B(0x02, 0x08, 0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x86, 0xDD), U16(16), ipv6);
        var n = Parse(Cdp(CdpTlv(0x0002, Cat(U32(2), address, Ipv4Address(10, 0, 0, 1)))));
        Assert.Equal("2001:db8::1, 10.0.0.1", n.Get("Addresses"));
    }

    [Fact]
    public void ReportsATruncatedAddressListWithoutThrowing()
    {
        var n = Parse(Cdp(CdpTlv(0x0002, Cat(U32(3), Ipv4Address(10, 0, 0, 1), B(0x01, 0x01)))));
        Assert.Equal("10.0.0.1, (list truncated after 1 of 3)", n.Get("Addresses"));
    }

    [Fact]
    public void AddressCountLargerThanTheTlvDoesNotLoopForLong()
    {
        var n = Parse(Cdp(CdpTlv(0x0002, U32(0xFFFFFFFF))));
        Assert.Equal("(list truncated after 0 of 4294967295)", n.Get("Addresses"));
    }

    [Fact]
    public void PowerConsumptionIsUnsigned()
    {
        var n = Parse(Cdp(CdpTlv(0x0010, U16(40000))));
        Assert.Equal("40000 mW (40.0 W)", n.Get("Power Consumption"));
    }

    [Fact]
    public void WrongSizedValuesAreShownAsMalformed()
    {
        var n = Parse(Cdp(CdpTlv(0x000A, 0x00, 0x00, 0x0A), CdpTlv(0x0003, A("Gi0/1"))));
        Assert.Equal("malformed (00-00-0A)", n.Get("Native VLAN"));
        Assert.Equal("Gi0/1", n.Get("Port ID"));
    }

    [Fact]
    public void ZeroLengthTlvStopsParsingInsteadOfLoopingForever()
    {
        var n = Parse(Cdp(CdpTlv(0x0001, A("sw1")), CdpTlvRaw(0x0003, 0), CdpTlv(0x0006, A("never reached"))));
        Assert.Equal("sw1", n.Get("Device ID"));
        Assert.Null(n.Get("Platform"));
        Assert.Contains("TLV 0x0003 declares length 0", Assert.Single(n.Warnings));
    }

    [Fact]
    public void TlvLongerThanTheFrameStopsParsing()
    {
        var n = Parse(Cdp(CdpTlv(0x0001, A("sw1")), CdpTlvRaw(0x0006, 500, A("short"))));
        Assert.Equal("sw1", n.Get("Device ID"));
        Assert.Contains("TLV 0x0006 declares length 500", Assert.Single(n.Warnings));
    }

    [Fact]
    public void TrailingZeroPaddingIsIgnored()
    {
        var frame = Cat(Cdp(CdpTlv(0x0001, A("sw1"))), B(0x00));
        // Rewrite the 802.3 length so the pad byte counts as payload.
        var payloadLength = frame.Length - 14;
        frame[12] = (byte)(payloadLength >> 8);
        frame[13] = (byte)payloadLength;

        var n = Parse(frame);
        Assert.Equal("sw1", n.Get("Device ID"));
        Assert.Empty(n.Warnings);
    }

    [Fact]
    public void BytesBeyondThe8023LengthAreNotParsed()
    {
        // Ethernet padding / FCS after the declared payload must not be read as a TLV.
        var frame = Cat(Cdp(CdpTlv(0x0001, A("sw1"))), CdpTlv(0x0006, A("padding")), B(0xDE, 0xAD, 0xBE, 0xEF));
        var n = Parse(frame);
        Assert.Equal("sw1", n.Get("Device ID"));
        Assert.Null(n.Get("Platform"));
        Assert.Empty(n.Warnings);
    }

    [Fact]
    public void VlanTaggedFramesAreDecoded()
    {
        var n = Parse(Tagged(Cdp(CdpTlv(0x0001, A("sw1"))), 1));
        Assert.Equal(1, n.VlanId);
        Assert.Equal("sw1", n.Get("Device ID"));
    }

    [Theory]
    [InlineData(0x2003)] // VTP
    [InlineData(0x2004)] // DTP
    [InlineData(0x0111)] // UDLD
    [InlineData(0x0104)] // PAgP
    public void OtherProtocolsOnTheCdpAddressAreIgnored(int pid)
    {
        var payload = CdpPayload(pid, CdpTlv(0x0001, A("x")));
        var frame = Cat(CdpMac, SourceMac, U16(payload.Length), payload);
        Assert.Null(DiscoveryParser.Parse(frame));
    }

    [Fact]
    public void UnknownTlvsAreShownAsHex()
    {
        var n = Parse(Cdp(CdpTlv(0x00FE, 0x01, 0x02, 0xFF)));
        Assert.Equal("01-02-FF", n.Get("Unknown TLV 0x00FE"));
    }

    [Fact]
    public void ControlCharactersAreNeutralised()
    {
        var n = Parse(Cdp(CdpTlv(0x0001, Cat(A("sw1"), B(0x1B), A("[2J"), B(0x07, 0x00)))));
        Assert.Equal("sw1?[2J?", n.Get("Device ID"));
    }

    [Fact]
    public void DecodesIpPrefixesAndOdrGateway()
    {
        var prefixes = Parse(Cdp(CdpTlv(0x0007, 10, 1, 0, 0, 16, 192, 168, 5, 0, 24)));
        Assert.Equal("10.1.0.0/16, 192.168.5.0/24", prefixes.Get("IP Prefixes"));

        var gateway = Parse(Cdp(CdpTlv(0x0007, 10, 1, 1, 254)));
        Assert.Equal("10.1.1.254", gateway.Get("ODR Default Gateway"));
    }

    [Fact]
    public void DecodesClusterManagementHello()
    {
        var hello = Cat(
            B(0x00, 0x00, 0x0C), U16(0x0112),
            B(10, 0, 0, 1), B(255, 255, 255, 0), B(1, 2, 0x21, 0xFF),
            B(0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E), B(0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5F),
            B(0xFF), U16(99));
        var n = Parse(Cdp(CdpTlv(0x0008, hello)));
        Assert.Equal("10.0.0.1", n.Get("Cluster Master IP"));
        Assert.Equal("00:1a:2b:3c:4d:5e", n.Get("Cluster Commander MAC"));
        Assert.Equal("00:1a:2b:3c:4d:5f", n.Get("Cluster Switch MAC"));
        Assert.Equal("99", n.Get("Cluster Management VLAN"));
    }

    [Fact]
    public void DecodesPowerNegotiationAndSparePair()
    {
        var n = Parse(Cdp(
            CdpTlv(0x0019, Cat(U16(1), U16(1), U32(30000), U32(15400))),
            CdpTlv(0x001A, Cat(U16(1), U16(1), U32(30000), U32(0xFFFFFFFF))),
            CdpTlv(0x001F, 0x09)));
        Assert.Equal("30000 mW (30.0 W), 15400 mW (15.4 W)", n.Get("Power Requested"));
        Assert.Equal("30000 mW (30.0 W), not specified", n.Get("Power Available"));
        Assert.Equal("PSE four-wire PoE supported, PSE spare pair PoE on", n.Get("Spare Pair PoE"));
    }

    [Fact]
    public void DecodesTheRemainingCiscoTlvs()
    {
        var n = Parse(Cdp(
            CdpTlv(0x000B, 0x00),
            CdpTlv(0x000F, Cat(B(0x01), U16(150))),
            CdpTlv(0x0012, 0x00),
            CdpTlv(0x0013, 0x05),
            CdpTlv(0x0015, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x09, 0x01, 0x2A),
            CdpTlv(0x0017, Cat(B(0x00), A("Rack 4, Comms Room B"))),
            CdpTlv(0x0018, A("ext-port-7"))));
        Assert.Equal("Half", n.Get("Duplex"));
        Assert.Equal("150", n.Get("Voice VLAN Query"));
        Assert.Equal("0x00", n.Get("Trust Bitmap"));
        Assert.Equal("5", n.Get("Untrusted Port CoS"));
        Assert.Equal("1.3.6.1.4.1.9.1.42", n.Get("System Object ID"));
        Assert.Equal("Rack 4, Comms Room B", n.Get("Location"));
        Assert.Equal("ext-port-7", n.Get("External Port ID"));
    }

    [Fact]
    public void DecodesAccessPointTlvs()
    {
        var n = Parse(Cdp(
            CdpTlv(0x1000, A("00:11:22:33:44:55")),
            CdpTlv(0x1001, A("CN12345678")),
            CdpTlv(0x1002, A("Corp-WiFi")),
            CdpTlv(0x1003, A("36")),
            CdpTlv(0x1009, A("11"))));
        Assert.Equal("00:11:22:33:44:55", n.Get("AP BSSID"));
        Assert.Equal("CN12345678", n.Get("AP Serial Number"));
        Assert.Equal("Corp-WiFi", n.Get("AP SSID"));
        Assert.Equal("36", n.Get("AP Radio 1 Channel"));
        Assert.Equal("11", n.Get("AP Radio 2 Channel"));
    }

    [Fact]
    public void CiscoInventoryStringInType0x1009IsNotCalledARadioChannel()
    {
        var n = Parse(Cdp(CdpTlv(0x1009, A("PID:C9200L-48P-4X,VID:V01,SN:ABC1234567D"))));
        Assert.Equal("PID:C9200L-48P-4X,VID:V01,SN:ABC1234567D", n.Get("Hardware Inventory"));
        Assert.Null(n.Get("AP Radio 2 Channel"));
    }

    [Fact]
    public void HeaderOnlyFrameIsAccepted()
    {
        var n = Parse(Cdp());
        Assert.Equal(2, n.Fields.Count);
    }

    [Fact]
    public void FrameWithoutACompleteCdpHeaderIsIgnored()
    {
        var payload = B(0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00, 0x02);
        Assert.Null(DiscoveryParser.Parse(Cat(CdpMac, SourceMac, U16(payload.Length), payload)));
    }
}
