using Layer2Discovery.Core;
using static Layer2Discovery.Tests.Frames;

namespace Layer2Discovery.Tests;

/// <summary>The parser reads frames from untrusted devices; no input may make it throw or hang.</summary>
public class RobustnessTests
{
    private static byte[] RichCdp() => Cdp(
        CdpTlv(0x0001, A("sw-core-01")),
        CdpTlv(0x0002, Cat(U32(1), B(0x01, 0x01, 0xCC), U16(4), B(10, 1, 2, 3))),
        CdpTlv(0x0003, A("Gi1/0/24")),
        CdpTlv(0x0004, U32(0x29)),
        CdpTlv(0x0007, 10, 1, 0, 0, 16),
        CdpTlv(0x0008, Cat(B(0x00, 0x00, 0x0C), U16(0x0112), new byte[27])),
        CdpTlv(0x000A, U16(10)),
        CdpTlv(0x000E, Cat(B(1), U16(200))),
        CdpTlv(0x0015, 0x06, 0x03, 0x2B, 0x06, 0x01),
        CdpTlv(0x0016, Cat(U32(1), B(0x01, 0x01, 0xCC), U16(4), B(10, 1, 2, 3))),
        CdpTlv(0x0017, Cat(B(0), A("Room 1"))),
        CdpTlv(0x001A, Cat(U16(1), U16(1), U32(15400))),
        CdpTlv(0x001F, 0x01));

    private static byte[] RichLldp() => Lldp(
        Tlv(4, A("uplink")),
        Tlv(5, A("sw1")),
        Tlv(7, Cat(U16(0x14), U16(0x04))),
        Tlv(8, Cat(B(5, 1, 10, 0, 0, 1), B(2), U32(1), B(3, 0x2B, 0x06, 0x01))),
        Org(Ieee8021, 1, U16(10)),
        Org(Ieee8021, 3, Cat(U16(10), B(4), A("DATA"))),
        Org(Ieee8021, 7, Cat(B(3), U32(5))),
        Org(Ieee8021, 9, new byte[21]),
        Org(Ieee8021, 0x0B, 0x08, 0x08),
        Org(Ieee8021, 0x0C, Cat(B(0), B(0x61), U16(0x8906))),
        Org(Ieee8023, 1, Cat(B(3), U16(0x6C01), U16(30))),
        Org(Ieee8023, 2, Cat(B(7, 1, 5, 0x13), U16(255), U16(255), new byte[17])),
        Org(Ieee8023, 4, U16(1522)),
        Org(Ieee8023, 5, new byte[10]),
        Org(Med, 1, Cat(U16(0x3F), B(4))),
        Org(Med, 2, 1, 0x40, 0xC9, 0x6E),
        Org(Med, 3, Cat(B(1), new byte[16])),
        Org(Med, 3, Cat(B(2, 8, 1), A("AU"), B(3, 3), A("ADL"))),
        Org(Med, 4, Cat(B(0x53), U16(64))),
        Org(0x000ECF, 4, new byte[18]),
        Org(0x000ECF, 6, new byte[54]),
        Org(0x000142, 0xCF, new byte[41]),
        Org(0x30B216, 1, Cat(B(0x63), U32(1))),
        Org(0x001B21, 2, Cat(TlvRaw(1, 4, new byte[4]))),
        Org(0x00400D, 4, new byte[12]));

    private static readonly string[] SeedNames = ["cdp", "lldp", "cdp-tagged", "lldp-tagged"];

    public static TheoryData<string> Seeds => new(SeedNames);

    private static byte[] Seed(string name) => name switch
    {
        "cdp" => RichCdp(),
        "lldp" => RichLldp(),
        "cdp-tagged" => Tagged(RichCdp(), 10),
        _ => Tagged(RichLldp(), 10),
    };

    [Fact]
    public void SeedFramesParseCleanly()
    {
        foreach (var name in SeedNames)
        {
            var n = DiscoveryParser.Parse(Seed(name));
            Assert.NotNull(n);
            Assert.Empty(n.Warnings);
            Assert.DoesNotContain(n.Fields, f => f.Value.StartsWith("malformed", StringComparison.Ordinal));
        }
    }

    [Theory]
    [MemberData(nameof(Seeds))]
    public void EveryTruncationIsHandled(string seed)
    {
        var frame = Seed(seed);
        for (int length = 0; length <= frame.Length; length++)
        {
            Render(DiscoveryParser.Parse(frame.AsSpan(0, length)));
        }
    }

    [Theory]
    [MemberData(nameof(Seeds))]
    public void EverySingleByteCorruptionIsHandled(string seed)
    {
        var original = Seed(seed);
        byte[] values = [0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
        for (int i = 12; i < original.Length; i++)
        {
            foreach (byte value in values)
            {
                var frame = (byte[])original.Clone();
                frame[i] = value;
                Render(DiscoveryParser.Parse(frame));
            }
        }
    }

    [Theory]
    [MemberData(nameof(Seeds))]
    public void RandomCorruptionIsHandled(string seed)
    {
        var original = Seed(seed);
        var random = new Random(20260101);
        for (int round = 0; round < 20_000; round++)
        {
            var frame = (byte[])original.Clone();
            int changes = random.Next(1, 8);
            for (int c = 0; c < changes; c++) frame[random.Next(12, frame.Length)] = (byte)random.Next(256);
            int length = random.Next(4) == 0 ? random.Next(frame.Length + 1) : frame.Length;
            Render(DiscoveryParser.Parse(frame.AsSpan(0, length)));
        }
    }

    [Fact]
    public void RandomPayloadsAreHandled()
    {
        var random = new Random(42);
        for (int round = 0; round < 20_000; round++)
        {
            var body = new byte[random.Next(0, 300)];
            random.NextBytes(body);
            Render(DiscoveryParser.Parse(LldpRaw(body)));
            Render(DiscoveryParser.Parse(Cdp(body)));
            Render(DiscoveryParser.Parse(body));
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(13)]
    public void FramesShorterThanAnEthernetHeaderAreIgnored(int length)
    {
        Assert.Null(DiscoveryParser.Parse(new byte[length]));
    }

    [Fact]
    public void VlanTagWithNothingAfterItIsIgnored()
    {
        Assert.Null(DiscoveryParser.Parse(Cat(LldpMac, SourceMac, U16(0x8100), U16(10))));
        Assert.Null(DiscoveryParser.Parse(Cat(LldpMac, SourceMac, U16(0x8100), U16(10), B(0x88))));
    }

    [Fact]
    public void OrdinaryTrafficIsIgnored()
    {
        // IPv4, ARP, and an STP BPDU (802.3 + LLC 42-42-03).
        Assert.Null(DiscoveryParser.Parse(Cat(LldpMac, SourceMac, U16(0x0800), new byte[40])));
        Assert.Null(DiscoveryParser.Parse(Cat(LldpMac, SourceMac, U16(0x0806), new byte[28])));
        Assert.Null(DiscoveryParser.Parse(Cat(B(0x01, 0x80, 0xC2, 0, 0, 0), SourceMac, U16(38), B(0x42, 0x42, 0x03), new byte[35])));
    }

    /// <summary>Runs both formatters so that problems in rendering are caught too.</summary>
    private static void Render(Neighbor? neighbor)
    {
        if (neighbor == null) return;
        var now = DateTimeOffset.UnixEpoch;
        Assert.NotEmpty(TextOutput.Format(neighbor, now, "eth0"));
        using var json = System.Text.Json.JsonDocument.Parse(JsonOutput.Format(neighbor, now, "eth0"));
        foreach (var field in neighbor.Fields)
        {
            Assert.DoesNotContain(field.Value, c => c != '\n' && char.IsControl(c));
        }
    }
}
