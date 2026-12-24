using System.Text.Json;
using Layer2Discovery.Core;
using static Layer2Discovery.Tests.Frames;

namespace Layer2Discovery.Tests;

public class OutputTests
{
    private static readonly DateTimeOffset When = new(2026, 3, 4, 9, 30, 15, TimeSpan.FromHours(10.5));

    private static Neighbor Sample() => DiscoveryParser.Parse(Tagged(Lldp(
        Tlv(5, A("sw1")),
        Tlv(6, A("Line one\nLine two")),
        TlvRaw(4, 300, A("cut"))), 20))!;

    [Fact]
    public void TextOutputIsAlignedAndIndentsContinuationLines()
    {
        string text = TextOutput.Format(Sample(), When, "Ethernet 2");
        string[] lines = text.TrimEnd('\n').Split('\n');

        Assert.Equal("[2026-03-04 09:30:15] LLDP from 00:11:22:33:44:55 (VLAN tag 20) on Ethernet 2", lines[0]);
        Assert.Equal("  Chassis ID         : aa:bb:cc:00:00:01 (MAC address)", lines[1]);
        Assert.Equal("  System Name        : sw1", lines[4]);
        Assert.Equal("  System Description : Line one", lines[5]);
        Assert.Equal("                       Line two", lines[6]);
        Assert.StartsWith("  ! TLV type 4 declares 300 byte(s)", lines[7]);
        Assert.Equal(8, lines.Length);
    }

    [Fact]
    public void JsonOutputIsOneLineOfValidJson()
    {
        string json = JsonOutput.Format(Sample(), When, "Ethernet 2");
        Assert.DoesNotContain('\n', json);

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal("2026-03-04T09:30:15.0000000+10:30", root.GetProperty("timestamp").GetString());
        Assert.Equal("LLDP", root.GetProperty("protocol").GetString());
        Assert.Equal("Ethernet 2", root.GetProperty("interface").GetString());
        Assert.Equal("00:11:22:33:44:55", root.GetProperty("sourceMac").GetString());
        Assert.Equal("01:80:c2:00:00:0e", root.GetProperty("destinationMac").GetString());
        Assert.Equal(20, root.GetProperty("vlanTag").GetInt32());

        var fields = root.GetProperty("fields").EnumerateArray()
            .Select(f => (Name: f.GetProperty("name").GetString(), Value: f.GetProperty("value").GetString()))
            .ToList();
        Assert.Contains(("System Name", "sw1"), fields);
        Assert.Contains(("System Description", "Line one\nLine two"), fields);
        Assert.Single(root.GetProperty("warnings").EnumerateArray());
    }

    [Fact]
    public void JsonOmitsWhatIsNotThere()
    {
        var n = DiscoveryParser.Parse(Lldp())!;
        using var doc = JsonDocument.Parse(JsonOutput.Format(n, When, interfaceName: null));
        Assert.False(doc.RootElement.TryGetProperty("interface", out _));
        Assert.False(doc.RootElement.TryGetProperty("vlanTag", out _));
        Assert.False(doc.RootElement.TryGetProperty("warnings", out _));
    }

    [Fact]
    public void ContentKeyIgnoresNothingThatIsShown()
    {
        var a = DiscoveryParser.Parse(Lldp(Tlv(5, A("sw1"))))!;
        var same = DiscoveryParser.Parse(Lldp(Tlv(5, A("sw1"))))!;
        var renamed = DiscoveryParser.Parse(Lldp(Tlv(5, A("sw2"))))!;
        var tagged = DiscoveryParser.Parse(Tagged(Lldp(Tlv(5, A("sw1"))), 5))!;

        Assert.Equal(a.ContentKey(), same.ContentKey());
        Assert.NotEqual(a.ContentKey(), renamed.ContentKey());
        Assert.NotEqual(a.ContentKey(), tagged.ContentKey());
    }

    [Fact]
    public void CaptureFilterCoversBothProtocolsAndKeepsTheVlanClauseLast()
    {
        string filter = DiscoveryParser.CaptureFilter;
        Assert.Contains("ether dst 01:00:0c:cc:cc:cc", filter);
        Assert.Contains("ether proto 0x88cc", filter);
        Assert.EndsWith("(vlan and ether proto 0x88cc)", filter);
    }
}

public class NeighborPrinterTests
{
    private static readonly DateTimeOffset When = DateTimeOffset.UnixEpoch;

    [Fact]
    public void RepeatsAreSkippedButChangesAreShown()
    {
        var output = new StringWriter();
        var printer = new NeighborPrinter(output, json: true, every: false);

        Assert.True(printer.Handle(Lldp(Tlv(5, A("sw1"))), When, null));
        Assert.False(printer.Handle(Lldp(Tlv(5, A("sw1"))), When, null));
        Assert.True(printer.Handle(Lldp(Tlv(5, A("sw1-renamed"))), When, null));
        Assert.True(printer.Handle(Cdp(CdpTlv(1, A("sw1"))), When, null));
        Assert.False(printer.Handle(new byte[60], When, null));

        Assert.Equal(4, printer.Received);
        Assert.Equal(3, printer.Shown);
        Assert.Equal(3, output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
    }

    [Fact]
    public void FramesSentByThisComputerAreLabelledAndCountedSeparately()
    {
        var text = new StringWriter();
        var printer = new NeighborPrinter(text, json: false, every: false) { LocalMac = SourceMacText.ToUpperInvariant() };

        var fromNeighbour = Lldp(Tlv(5, A("sw1")));
        fromNeighbour[11] ^= 0xFF; // a different source address

        Assert.True(printer.Handle(Lldp(Tlv(5, A("my-laptop"))), When, "Ethernet"));
        Assert.Equal(0, printer.ShownFromNeighbors);
        Assert.True(printer.Handle(fromNeighbour, When, "Ethernet"));

        Assert.Equal(2, printer.Received);
        Assert.Equal(1, printer.SentByThisComputer);
        Assert.Equal(2, printer.Shown);
        Assert.Equal(1, printer.ShownFromNeighbors);

        string[] headers = text.ToString().Split('\n').Where(l => l.StartsWith('[')).ToArray();
        Assert.EndsWith("LLDP from 00:11:22:33:44:55 (this computer) on Ethernet", headers[0]);
        Assert.EndsWith("LLDP from 00:11:22:33:44:aa on Ethernet", headers[1]);
    }

    [Fact]
    public void JsonMarksFramesSentByThisComputer()
    {
        var json = new StringWriter();
        var printer = new NeighborPrinter(json, json: true, every: true) { LocalMac = SourceMacText };
        printer.Handle(Lldp(), When, null);
        printer.LocalMac = null;
        printer.Handle(Lldp(), When, null);

        string[] lines = json.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        using var own = JsonDocument.Parse(lines[0]);
        using var other = JsonDocument.Parse(lines[1]);
        Assert.True(own.RootElement.GetProperty("thisComputer").GetBoolean());
        Assert.False(other.RootElement.TryGetProperty("thisComputer", out _));
    }

    [Fact]
    public void EveryShowsRepeats()
    {
        var printer = new NeighborPrinter(new StringWriter(), json: false, every: true);
        Assert.True(printer.Handle(Lldp(), When, null));
        Assert.True(printer.Handle(Lldp(), When, null));
        Assert.Equal(2, printer.Shown);
    }
}

public class OptionsTests
{
    [Fact]
    public void DefaultsAreAllOff()
    {
        var o = Options.Parse([]);
        Assert.Null(o.Interface);
        Assert.Null(o.TimeoutSeconds);
        Assert.Null(o.ReadFile);
        Assert.False(o.List || o.All || o.Once || o.Json || o.Every || o.NoFilter || o.Help || o.Version);
    }

    [Fact]
    public void ParsesShortAndLongForms()
    {
        var o = Options.Parse(["-i", "Ethernet 2", "-1", "-t", "90", "-j", "-e", "-a", "--no-filter"]);
        Assert.Equal("Ethernet 2", o.Interface);
        Assert.Equal(90, o.TimeoutSeconds);
        Assert.True(o.Once && o.Json && o.Every && o.All && o.NoFilter);

        var l = Options.Parse(["--interface=3", "--timeout=5", "--once", "--json", "--every", "--all"]);
        Assert.Equal("3", l.Interface);
        Assert.Equal(5, l.TimeoutSeconds);
        Assert.True(l.Once && l.Json && l.Every && l.All);

        Assert.Equal("capture.pcapng", Options.Parse(["--read", "capture.pcapng"]).ReadFile);
        Assert.True(Options.Parse(["--list"]).List);
        Assert.True(Options.Parse(["-h"]).Help);
        Assert.True(Options.Parse(["/?"]).Help);
        Assert.True(Options.Parse(["--version"]).Version);
    }

    [Theory]
    [InlineData("--bogus")]
    [InlineData("-i")]
    [InlineData("--timeout", "soon")]
    [InlineData("--timeout", "0")]
    [InlineData("--timeout", "-5")]
    [InlineData("--once=yes")]
    [InlineData("--read", "a.pcap", "--list")]
    [InlineData("--read", "a.pcap", "-i", "1")]
    public void RejectsBadCommandLines(params string[] args)
    {
        Assert.Throws<OptionException>(() => Options.Parse(args));
    }
}

public class ProgramTests
{
    private static (int Exit, string Output, string Status) Run(params string[] args)
    {
        var output = new StringWriter();
        var status = new StringWriter();
        int exit = Program.Run(args, output, status);
        return (exit, output.ToString(), status.ToString());
    }

    [Fact]
    public void HelpAndVersionGoToStandardOutput()
    {
        var help = Run("--help");
        Assert.Equal(0, help.Exit);
        Assert.Contains("--interface", help.Output);
        Assert.Empty(help.Status);

        var version = Run("--version");
        Assert.Equal(0, version.Exit);
        Assert.Matches(@"^Layer2Discovery \d+\.\d+\.\d+", version.Output);
    }

    [Fact]
    public void BadOptionsAndMissingFilesFailWithAMessage()
    {
        var bad = Run("--bogus");
        Assert.Equal(1, bad.Exit);
        Assert.Contains("Unknown option '--bogus'", bad.Status);
        Assert.Empty(bad.Output);

        var missing = Run("--read", Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".pcap"));
        Assert.Equal(1, missing.Exit);
        Assert.Contains("File not found", missing.Status);
    }

    /// <summary>
    /// End to end through libpcap. Does nothing on a machine without Npcap/libpcap,
    /// where the program reports that the capture library could not be loaded.
    /// </summary>
    [Fact]
    public void ReadsACaptureFileWhenLibpcapIsInstalled()
    {
        string path = Path.Combine(Path.GetTempPath(), $"l2d-test-{Guid.NewGuid():N}.pcap");
        try
        {
            WritePcap(path,
                Lldp(Tlv(5, A("sw-from-file"))),
                Cat(LldpMac, SourceMac, U16(0x0800), new byte[40]),
                Lldp(Tlv(5, A("sw-from-file"))),
                Cdp(CdpTlv(1, A("cdp-from-file")), CdpTlvRaw(3, 0)));

            var result = Run("--read", path, "--json");
            if (result.Exit == 1 && result.Status.Contains("capture library could not be loaded")) return;

            Assert.Equal(0, result.Exit);
            Assert.Contains("4 frame(s) read, 3 announcement(s) found, 2 shown.", result.Status);

            string[] lines = result.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            Assert.Equal(2, lines.Length);
            using var lldp = JsonDocument.Parse(lines[0]);
            using var cdp = JsonDocument.Parse(lines[1]);
            Assert.Equal("LLDP", lldp.RootElement.GetProperty("protocol").GetString());
            Assert.Contains("sw-from-file", lines[0]);
            Assert.Equal("CDP", cdp.RootElement.GetProperty("protocol").GetString());
            Assert.Single(cdp.RootElement.GetProperty("warnings").EnumerateArray());

            var every = Run("--read", path, "--every");
            Assert.Contains("3 shown", every.Status);
            Assert.Contains("System Name", every.Output);

            var once = Run("--read", path, "--once");
            Assert.Contains("1 shown", once.Status);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
