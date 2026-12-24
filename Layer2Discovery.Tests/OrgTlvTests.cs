using Layer2Discovery.Core;
using static Layer2Discovery.Tests.Frames;

namespace Layer2Discovery.Tests;

public class OrgTlvTests
{
    private const int Profinet = 0x000ECF;
    private const int Cisco = 0x000142;
    private const int Avaya = 0x00400D;

    private static Neighbor Parse(params byte[][] tlvs)
    {
        var neighbor = DiscoveryParser.Parse(Lldp(tlvs));
        Assert.NotNull(neighbor);
        Assert.Empty(neighbor.Warnings);
        return neighbor;
    }

    [Fact]
    public void SameSubtypeNumberMeansDifferentThingsPerOrganization()
    {
        var n = Parse(
            Org(Ieee8021, 1, U16(10)),
            Org(Ieee8023, 1, Cat(B(0x03), U16(0x6C01), U16(30))),
            Org(Med, 1, Cat(U16(0x003F), B(4))));

        Assert.Equal("10", n.Get("Port VLAN ID"));
        Assert.Equal("supported, enabled", n.Get("Auto-negotiation"));
        Assert.Equal("LLDP-MED capabilities, network policy, location identification, extended power via MDI (PSE), extended power via MDI (PD), inventory",
            n.Get("MED Capabilities"));
        Assert.Equal("Network Connectivity", n.Get("MED Device Class"));
    }

    // ---- IEEE 802.1 ----

    [Fact]
    public void DecodesVlanTlvs()
    {
        var n = Parse(
            Org(Ieee8021, 2, Cat(B(0x06), U16(0))),
            Org(Ieee8021, 3, Cat(U16(100), B(5), A("VOICE"))),
            Org(Ieee8021, 3, Cat(U16(200), B(4), A("DATA"))),
            Org(Ieee8021, 6, U16(99)),
            Org(Ieee8021, 4, 4, 0x00, 0x26, 0x42, 0x42));

        Assert.Equal("0 (supported, enabled)", n.Get("Port and Protocol VLAN ID"));
        Assert.Equal(["100: VOICE", "200: DATA"], n.GetAll("VLAN Name"));
        Assert.Equal("99", n.Get("Management VID"));
        Assert.Equal("00-26-42-42", n.Get("Protocol Identity"));
    }

    [Fact]
    public void DecodesLinkAggregationFromBothOrganizations()
    {
        var n = Parse(
            Org(Ieee8021, 7, Cat(B(0x07), U32(1001))),
            Org(Ieee8023, 3, Cat(B(0x01), U32(0))));
        Assert.Equal("capable, enabled, aggregation port, aggregated port ID 1001", n.Get("Link Aggregation (802.1)"));
        Assert.Equal("capable, not enabled", n.Get("Link Aggregation (802.3)"));
    }

    [Fact]
    public void DecodesDataCentreBridgingTlvs()
    {
        var ets = Cat(
            B(0x83),
            B(0x00, 0x01, 0x11, 0x22),
            B(50, 30, 20, 0, 0, 0, 0, 0),
            B(2, 2, 0, 0, 0, 0, 0, 0));
        var n = Parse(
            Org(Ieee8021, 9, ets),
            Org(Ieee8021, 0x0B, 0x88, 0x18),
            Org(Ieee8021, 0x0C, Cat(B(0), B(0x61), U16(0x8906), B(0x82), U16(3260))),
            Org(Ieee8021, 8, 0x08, 0x08));

        Assert.Equal(
            "willing; max traffic classes 3; priority to TC [0 0 0 1 1 1 2 2]; " +
            "TC bandwidth % [50 30 20 0 0 0 0 0]; TC algorithm [ETS ETS strict strict strict strict strict strict]",
            n.Get("ETS Configuration"));
        Assert.Equal("willing, capability 8 classes, enabled on priorities 3, 4", n.Get("Priority Flow Control"));
        Assert.Equal("priority 3 for EtherType 0x8906 (FCoE); priority 4 for TCP/SCTP port 3260", n.Get("Application Priority"));
        Assert.Equal("CNPV bitmap 0x08, ready bitmap 0x08", n.Get("Congestion Notification"));
    }

    [Fact]
    public void NamedButUndecoded8021SubtypesAreShownAsHex()
    {
        var n = Parse(Org(Ieee8021, 0x0D, 0x01, 0x02), Org(Ieee8021, 0x14, 0xAB));
        Assert.Equal("01-02", n.Get("EVB"));
        Assert.Equal("AB", n.Get("Topology Recognition"));
    }

    // ---- IEEE 802.3 ----

    [Fact]
    public void DecodesMacPhy()
    {
        var n = Parse(Org(Ieee8023, 1, Cat(B(0x03), U16(0x6C01), U16(30))));
        Assert.Equal("supported, enabled", n.Get("Auto-negotiation"));
        Assert.Equal("10BASE-T, 10BASE-T FD, 100BASE-TX, 100BASE-TX FD, 1000BASE-T FD", n.Get("Advertised Modes"));
        Assert.Equal("1000BaseTFD - Four-pair Category 5 UTP, full duplex mode", n.Get("Operational MAU Type"));
    }

    [Theory]
    [InlineData(54, "10GBASE-T")]
    [InlineData(103, "2.5GBASE-T")]
    [InlineData(104, "5GBASE-T")]
    [InlineData(9999, "MAU type 9999")]
    public void NamesMultiGigabitMauTypes(int mauType, string expected)
    {
        var n = Parse(Org(Ieee8023, 1, Cat(B(0x03), U16(0), U16(mauType))));
        Assert.Equal(expected, n.Get("Operational MAU Type"));
    }

    [Fact]
    public void DecodesBasicPowerViaMdi()
    {
        var n = Parse(Org(Ieee8023, 2, 0x0F, 0x01, 0x05));
        Assert.Equal("PSE, power supported, enabled, pair selection controllable, signal pairs, class 4", n.Get("Power via MDI"));
        Assert.Null(n.Get("PoE Type"));
    }

    [Fact]
    public void Decodes8023atPowerViaMdi()
    {
        var n = Parse(Org(Ieee8023, 2, Cat(B(0x07, 0x01, 0x05), B(0x13), U16(255), U16(240))));
        Assert.Equal("Type 2 PSE, power source primary, priority low", n.Get("PoE Type"));
        Assert.Equal("25.5 W", n.Get("PoE PD Requested"));
        Assert.Equal("24.0 W", n.Get("PoE PSE Allocated"));
        Assert.Null(n.Get("PoE 802.3bt Status"));
    }

    [Fact]
    public void Decodes8023btPowerViaMdi()
    {
        var bt = Cat(
            U16(0), U16(0), U16(0), U16(0),
            U16(0x9006),                 // PSE powering 4-pair single-signature, single-signature PD, class 6
            B(0x02),                     // Type 4 PSE
            U16(600),
            B(0x00), B(0x00, 0x00, 0x00));
        var n = Parse(Org(Ieee8023, 2, Cat(B(0x07, 0x01, 0x05), B(0x53), U16(600), U16(600), bt)));
        Assert.Equal("Type 2 PD, power source PSE, priority low", n.Get("PoE Type"));
        Assert.Equal("60.0 W", n.Get("PoE PD Requested"));
        Assert.Equal("PSE powering 4-pair single-signature, single-signature PD, class 6, Type 4 PSE", n.Get("PoE 802.3bt Status"));
        Assert.Equal("60.0 W", n.Get("PoE PSE Maximum Available"));
    }

    [Fact]
    public void DecodesTheRemaining8023Tlvs()
    {
        var n = Parse(
            Org(Ieee8023, 4, U16(9216)),
            Org(Ieee8023, 5, Cat(U16(17), U16(17), U16(17), U16(17), U16(17))),
            Org(Ieee8023, 7, U16(0x000F)),
            Org(Ieee8023, 9, 0x01));
        Assert.Equal("9216", n.Get("Maximum Frame Size"));
        Assert.Equal("Tx wake 17 us, Rx wake 17 us, fallback Rx 17 us, echo Tx 17 us, echo Rx 17 us", n.Get("Energy-Efficient Ethernet"));
        Assert.Equal("supported, enabled, active, minimum fragment size 124 bytes", n.Get("Frame Preemption"));
        Assert.Equal("01", n.Get("PLCA"));
    }

    // ---- LLDP-MED ----

    [Fact]
    public void DecodesNetworkPolicy()
    {
        var n = Parse(
            Org(Med, 2, 0x01, 0x40, 0xC9, 0x6E),
            Org(Med, 2, 0x02, 0x00, 0x00, 0x00),
            Org(Med, 2, 0x06, 0x80, 0x00, 0x00));
        Assert.Equal(
            ["Voice: VLAN 100 (tagged), priority 5, DSCP 46", "Voice Signaling: untagged, priority 0, DSCP 0", "Video Conferencing: policy unknown"],
            n.GetAll("MED Network Policy"));
    }

    [Fact]
    public void DecodesInventoryAndPower()
    {
        var n = Parse(
            Org(Med, 4, Cat(B(0x53), U16(64))),
            Org(Med, 5, A("V02")),
            Org(Med, 6, A("1.2.3")),
            Org(Med, 7, A("sip88xx.14-2-1")),
            Org(Med, 8, A("FCH2345ABCD")),
            Org(Med, 9, A("Cisco Systems, Inc.")),
            Org(Med, 10, A("CP-8851")),
            Org(Med, 11, A("ASSET-0042")));
        Assert.Equal("PD, power source PSE, priority low, 6.4 W", n.Get("MED Power"));
        Assert.Equal("V02", n.Get("MED Hardware Revision"));
        Assert.Equal("1.2.3", n.Get("MED Firmware Revision"));
        Assert.Equal("sip88xx.14-2-1", n.Get("MED Software Revision"));
        Assert.Equal("FCH2345ABCD", n.Get("MED Serial Number"));
        Assert.Equal("Cisco Systems, Inc.", n.Get("MED Manufacturer"));
        Assert.Equal("CP-8851", n.Get("MED Model"));
        Assert.Equal("ASSET-0042", n.Get("MED Asset ID"));
    }

    [Fact]
    public void DecodesElinAndCivicLocation()
    {
        var civic = Cat(
            B(2), B(0), B(1), A("AU"),
            B(1, 2), A("SA"),
            B(3, 8), A("Adelaide"),
            B(27, 1), A("3"));
        civic[1] = (byte)(civic.Length - 2);

        var n = Parse(Org(Med, 3, Cat(B(3), A("0883001234"))), Org(Med, 3, civic));
        Assert.Equal(
            ["ELIN 0883001234", "civic address, country AU; state/province: SA; city: Adelaide; floor: 3"],
            n.GetAll("MED Location"));
    }

    [Fact]
    public void DecodesCoordinateLocationIncludingNegativeValues()
    {
        // Fixed point with 25 fractional bits, two's complement in 34 bits.
        static byte[] Coordinate(double degrees)
        {
            long raw = (long)Math.Round(degrees * (1 << 25)) & 0x3FFFFFFFFL;
            long withResolution = (34L << 34) | raw;
            return [(byte)(withResolution >> 32), (byte)(withResolution >> 24), (byte)(withResolution >> 16), (byte)(withResolution >> 8), (byte)withResolution];
        }

        long altitude = (long)(50.5 * 256);
        byte[] altitudeBytes = [(byte)((1 << 4) | (30 >> 2)), (byte)(((30 & 0x03) << 6) | (int)(altitude >> 24)), (byte)(altitude >> 16), (byte)(altitude >> 8), (byte)altitude];

        var n = Parse(Org(Med, 3, Cat(B(1), Coordinate(-34.928500), Coordinate(138.600700), altitudeBytes, B(1))));
        Assert.Equal("-34.928500, 138.600700 (WGS 84), altitude 50.5 m", n.Get("MED Location"));
    }

    [Fact]
    public void TruncatedLocationDoesNotThrow()
    {
        var n = Parse(Org(Med, 3, 1, 0x01, 0x02), Org(Med, 3, 2, 9, 1), Org(Med, 3));
        Assert.Equal(3, n.GetAll("MED Location").Count());
    }

    // ---- Vendors ----

    [Fact]
    public void DecodesCiscoTlvs()
    {
        var n = Parse(
            Org(Cisco, 0x01, 0x09),
            Org(Cisco, 0xCA, 0x01),
            Org(Cisco, 0xCB, U32(101)),
            Org(Cisco, 0xCD, U16(1)),
            Org(Cisco, 0xCE, A("FABRIC1")),
            Org(Cisco, 0xD0, 10, 0, 72, 64),
            Org(Cisco, 0xD3, U16(3967)),
            Org(Cisco, 0xD6, A("N9K-C93180YC-EX")),
            Org(Cisco, 0xD7, A("leaf-101")));
        Assert.Equal("PSE 4-wire PoE supported, PSE spare pair PoE on", n.Get("Cisco UPOE"));
        Assert.Equal("leaf", n.Get("ACI Node Role"));
        Assert.Equal("101", n.Get("ACI Node ID"));
        Assert.Equal("1", n.Get("ACI Pod ID"));
        Assert.Equal("FABRIC1", n.Get("ACI Fabric Name"));
        Assert.Equal("10.0.72.64", n.Get("ACI Node IP"));
        Assert.Equal("3967", n.Get("ACI Infra VLAN"));
        Assert.Equal("N9K-C93180YC-EX", n.Get("ACI Model"));
        Assert.Equal("leaf-101", n.Get("ACI Node Name"));
    }

    [Fact]
    public void DecodesProfinetTlvs()
    {
        var n = Parse(
            Org(Profinet, 2, Cat(U16(0), U16(2))),
            Org(Profinet, 3, A("port-001.plc-line4")),
            Org(Profinet, 5, 0x00, 0x0E, 0xCF, 0x01, 0x02, 0x03),
            Org(Profinet, 1, Cat(U32(100), U32(110), U32(120), U32(130), U32(45))));
        Assert.Equal("RT class 2 off, RT class 3 up", n.Get("PROFINET Port Status"));
        Assert.Equal("port-001.plc-line4", n.Get("PROFINET Alias"));
        Assert.Equal("00:0e:cf:01:02:03", n.Get("PROFINET Chassis MAC"));
        Assert.Equal("port Rx local 100 ns, Rx remote 110 ns, Tx local 120 ns, Tx remote 130 ns, cable 45 ns", n.Get("PROFINET Measured Delay"));
    }

    [Fact]
    public void DecodesOtherVendorTlvs()
    {
        var n = Parse(
            Org(Avaya, 3, 10, 5, 5, 10, 10, 5, 5, 11),
            Org(Avaya, 4, 10, 5, 6, 20, 255, 255, 255, 0, 10, 5, 6, 1),
            Org(Avaya, 7, 1),
            Org(0x009069, 1, A("PE3716210123")),
            Org(0xF8B156, 21, A("7XYZ123")),
            Org(0x00005E, 1, A("https://example.com/mud/lightbulb.json")),
            Org(0x30B216, 1, Cat(B(0x21), A("FINISAR FTLX8571D3BCL A"))),
            Org(0x30B216, 1, Cat(B(0x61), U32(5012))),
            Org(0x001B21, 2, Cat(TlvRaw(1, 10, new byte[10]), TlvRaw(3, 6, new byte[6]))));
        Assert.Equal("10.5.5.10, 10.5.5.11", n.Get("Avaya Call Server"));
        Assert.Equal("address 10.5.6.20, mask 255.255.255.0, gateway 10.5.6.1", n.Get("Avaya IP Phone Addresses"));
        Assert.Equal("tagging", n.Get("Avaya 802.1Q Framing"));
        Assert.Equal("PE3716210123", n.Get("Juniper Chassis Serial Number"));
        Assert.Equal("7XYZ123", n.Get("Dell Service Tag"));
        Assert.Equal("https://example.com/mud/lightbulb.json", n.Get("MUD URL"));
        Assert.Equal("FINISAR FTLX8571D3BCL A", n.Get("Hytec Transceiver"));
        Assert.Equal("501.2 uW", n.Get("Hytec Tx Output Power"));
        Assert.Equal("version 1.01 (CEE): Control, Priority Flow Control", n.Get("Pre-standard DCBX"));
    }

    [Fact]
    public void UnknownOrganizationsAndSubtypesAreShownGenerically()
    {
        var n = Parse(
            Org(0xAABBCC, 5, A("hello")),
            Org(0xAABBCC, 6, 0x00, 0x01),
            Org(Ieee8023, 200, 0x7F),
            Org(Med, 99));
        Assert.Equal("hello", n.Get("OUI AA-BB-CC subtype 5"));
        Assert.Equal("00-01", n.Get("OUI AA-BB-CC subtype 6"));
        Assert.Equal("7F", n.Get("IEEE 802.3 subtype 200"));
        Assert.Equal("", n.Get("LLDP-MED subtype 99"));
    }

    [Fact]
    public void WrongSizedOrgTlvsAreShownAsMalformed()
    {
        var n = Parse(
            Tlv(127, 0x00, 0x80, 0xC2),
            Org(Ieee8021, 1, 0x01),
            Org(Ieee8023, 1, 0x03),
            Org(Ieee8023, 2, 0x01),
            Org(Med, 1),
            Org(Med, 2, 0x01),
            Org(Ieee8021, 3, Cat(U16(5), B(200), A("x"))),
            Tlv(5, A("still parsed")));
        Assert.Equal("malformed (00-80-C2)", n.Get("Organization Specific TLV"));
        Assert.Equal("malformed (01)", n.Get("Port VLAN ID"));
        Assert.Equal("malformed (03)", n.Get("MAC/PHY"));
        Assert.Equal("malformed (01)", n.Get("Power via MDI"));
        Assert.Equal("malformed (empty)", n.Get("MED Capabilities"));
        Assert.Equal("malformed (01)", n.Get("MED Network Policy"));
        Assert.StartsWith("malformed", n.Get("VLAN Name"));
        Assert.Equal("still parsed", n.Get("System Name"));
    }
}
