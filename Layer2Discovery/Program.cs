using System.Reflection;
using System.Text;
using Layer2Discovery.Core;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;

namespace Layer2Discovery;

public static class Program
{
    private const int ExitOk = 0;
    private const int ExitError = 1;
    private const int ExitNothingReceived = 2;

    private const int ReadTimeoutMilliseconds = 1000;

    public static int Main(string[] args)
    {
        Encoding? originalEncoding = null;
        try
        {
            // Neighbours send UTF-8 text; make sure it is not mangled by a legacy code page.
            originalEncoding = Console.OutputEncoding;
            Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        }
        catch (IOException)
        {
            originalEncoding = null;
        }

        try
        {
            return Run(args, Console.Out, Console.Error);
        }
        finally
        {
            if (originalEncoding != null)
            {
                try { Console.OutputEncoding = originalEncoding; } catch (IOException) { }
            }
        }
    }

    internal static int Run(string[] args, TextWriter output, TextWriter status)
    {
        Options options;
        try
        {
            options = Options.Parse(args);
        }
        catch (OptionException e)
        {
            status.WriteLine(e.Message);
            return ExitError;
        }

        if (options.Help)
        {
            output.WriteLine(Options.Usage);
            return ExitOk;
        }
        if (options.Version)
        {
            output.WriteLine($"Layer2Discovery {VersionText()}");
            return ExitOk;
        }

        var printer = new NeighborPrinter(output, options.Json, options.Every);

        try
        {
            if (options.ReadFile != null) return ReadFile(options, printer, status);

            var adapters = Adapters.Find(options.All);
            if (adapters.Count == 0)
            {
                status.WriteLine("No capture adapters were found.");
                return ExitError;
            }

            if (options.List)
            {
                WriteAdapterList(adapters, output);
                return ExitOk;
            }

            var adapter = ChooseAdapter(adapters, options, status);
            return adapter == null ? ExitError : Capture(adapter, options, printer, status);
        }
        catch (OptionException e)
        {
            status.WriteLine(e.Message);
            return ExitError;
        }
        catch (Exception e) when (e is DllNotFoundException || e.InnerException is DllNotFoundException)
        {
            status.WriteLine("The packet capture library could not be loaded.");
            status.WriteLine("On Windows, install Npcap from https://npcap.com and run this again.");
            return ExitError;
        }
        catch (PcapException e)
        {
            status.WriteLine($"Capture failed: {e.Message}");
            return ExitError;
        }
    }

    private static string VersionText() =>
        typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";

    private static void WriteAdapterList(IReadOnlyList<Adapter> adapters, TextWriter writer)
    {
        for (int i = 0; i < adapters.Count; i++)
        {
            writer.WriteLine($"{i + 1,2}) {adapters[i].Label}");
        }
    }

    private static Adapter? ChooseAdapter(IReadOnlyList<Adapter> adapters, Options options, TextWriter status)
    {
        if (options.Interface != null) return Adapters.Select(adapters, options.Interface);

        var connected = adapters.Where(a => a.IsUp && a.IsWiredEthernet).ToList();
        if (connected.Count == 1) return connected[0];
        if (adapters.Count == 1) return adapters[0];

        if (Console.IsInputRedirected)
        {
            status.WriteLine("More than one adapter is available; choose one with --interface:");
            WriteAdapterList(adapters, status);
            return null;
        }

        status.WriteLine();
        status.WriteLine("Adapters:");
        WriteAdapterList(adapters, status);
        status.WriteLine();

        while (true)
        {
            status.Write($"Adapter to listen on (1-{adapters.Count}, or Enter to quit): ");
            string? line = Console.ReadLine();
            if (string.IsNullOrWhiteSpace(line)) return null;
            if (int.TryParse(line.Trim(), out int number) && number >= 1 && number <= adapters.Count)
            {
                return adapters[number - 1];
            }
            status.WriteLine($"'{line.Trim()}' is not a number between 1 and {adapters.Count}.");
        }
    }

    private static int Capture(Adapter adapter, Options options, NeighborPrinter printer, TextWriter status)
    {
        using var device = adapter.Device;

        try
        {
            // NoCaptureLocal only leaves out frames injected through Npcap. Frames Windows itself sends
            // (its own LLDP announcements, for example) are still captured; those are recognised by
            // their source address and labelled as coming from this computer.
            device.Open(mode: DeviceModes.Promiscuous | DeviceModes.NoCaptureLocal, read_timeout: ReadTimeoutMilliseconds);
        }
        catch (PcapException)
        {
            device.Open(mode: DeviceModes.Promiscuous, read_timeout: ReadTimeoutMilliseconds);
        }

        if (device.LinkType != LinkLayers.Ethernet)
        {
            status.WriteLine($"{adapter.Name} does not deliver Ethernet frames (link type {device.LinkType}), so CDP and LLDP cannot be seen on it.");
            return ExitError;
        }

        printer.LocalMac = adapter.Mac ?? FormatMac(device.MacAddress);

        if (!options.NoFilter)
        {
            try
            {
                device.Filter = DiscoveryParser.CaptureFilter;
            }
            catch (PcapException e)
            {
                status.WriteLine($"The capture filter could not be installed ({e.Message}); inspecting every frame instead.");
            }
        }

        using var done = new ManualResetEventSlim();
        bool handlerFailureReported = false;
        string? captureError = null;

        device.OnPacketArrival += (_, e) =>
        {
            // An exception escaping this handler would end the capture, so nothing is allowed out.
            try
            {
                if (options.Once && done.IsSet) return;
                printer.Handle(e.Data, Timestamp(e.Header.Timeval), adapter.Name);
                // This computer's own announcements do not count as having found a neighbour.
                if (options.Once && printer.ShownFromNeighbors > 0) done.Set();
            }
            catch (Exception ex)
            {
                if (!handlerFailureReported)
                {
                    handlerFailureReported = true;
                    status.WriteLine($"A frame could not be processed and was skipped: {ex.GetType().Name}: {ex.Message}");
                }
            }
        };

        device.OnCaptureStopped += (_, stopStatus) =>
        {
            if (stopStatus != CaptureStoppedEventStatus.CompletedWithoutError)
            {
                captureError = $"Capture on {adapter.Name} stopped unexpectedly (was the adapter unplugged or disabled?).";
            }
            done.Set();
        };

        ConsoleCancelEventHandler onCancel = (_, e) =>
        {
            e.Cancel = true;
            done.Set();
        };
        Console.CancelKeyPress += onCancel;

        bool interactive = !Console.IsInputRedirected;
        string howToStop = interactive ? "Press Enter to stop." : "Press Ctrl+C to stop.";
        status.WriteLine($"Listening on {adapter.Label}");
        status.WriteLine($"LLDP is usually sent every 30 seconds and CDP every 60 seconds. {howToStop}");
        status.WriteLine();

        device.StartCapture();

        if (interactive)
        {
            var enterWatcher = new Thread(() =>
            {
                Console.ReadLine();
                done.Set();
            })
            { IsBackground = true, Name = "stdin" };
            enterWatcher.Start();
        }

        bool timedOut = false;
        if (options.TimeoutSeconds is { } seconds)
        {
            timedOut = !done.Wait(TimeSpan.FromSeconds(seconds));
        }
        else
        {
            done.Wait();
        }

        Console.CancelKeyPress -= onCancel;
        try
        {
            if (device.Started) device.StopCapture();
        }
        catch (PcapException)
        {
            // The adapter may already be gone.
        }

        if (captureError != null)
        {
            status.WriteLine(captureError);
            return ExitError;
        }

        string own = printer.SentByThisComputer > 0 ? $" ({printer.SentByThisComputer} sent by this computer)" : "";
        status.WriteLine($"Stopped. {printer.Received} announcement(s) captured{own}, {printer.Shown} shown.");
        return timedOut && printer.Received == printer.SentByThisComputer ? ExitNothingReceived : ExitOk;
    }

    private static int ReadFile(Options options, NeighborPrinter printer, TextWriter status)
    {
        string path = options.ReadFile!;
        if (!File.Exists(path))
        {
            status.WriteLine($"File not found: {path}");
            return ExitError;
        }

        using var device = new CaptureFileReaderDevice(path);
        device.Open();

        if (device.LinkType != LinkLayers.Ethernet)
        {
            status.WriteLine($"{path} does not contain Ethernet frames (link type {device.LinkType}).");
            return ExitError;
        }

        long frames = 0;
        while (device.GetNextPacket(out PacketCapture e) == GetPacketStatus.PacketRead)
        {
            frames++;
            bool shown = printer.Handle(e.Data, Timestamp(e.Header.Timeval), interfaceName: null);
            if (shown && options.Once) break;
        }

        status.WriteLine($"{frames} frame(s) read, {printer.Received} announcement(s) found, {printer.Shown} shown.");
        return ExitOk;
    }

    private static string? FormatMac(System.Net.NetworkInformation.PhysicalAddress? address)
    {
        byte[]? bytes = address?.GetAddressBytes();
        return bytes is { Length: 6 } ? string.Join(':', bytes.Select(b => b.ToString("x2"))) : null;
    }

    private static DateTimeOffset Timestamp(PosixTimeval time) =>
        new DateTimeOffset(DateTime.SpecifyKind(time.Date, DateTimeKind.Utc)).ToLocalTime();
}

/// <summary>Decodes frames and writes the neighbours found, skipping repeats unless asked not to.</summary>
internal sealed class NeighborPrinter(TextWriter output, bool json, bool every)
{
    private const int MaxRemembered = 4096;

    private readonly HashSet<string> _seen = new();
    private readonly Lock _gate = new();

    /// <summary>
    /// MAC address of the adapter being captured on (lower case, colon separated), if known.
    /// Announcements with this source address were sent by this computer and are labelled as such.
    /// </summary>
    public string? LocalMac { get; set; }

    /// <summary>CDP and LLDP frames decoded so far, including this computer's own.</summary>
    public int Received { get; private set; }

    /// <summary>How many of <see cref="Received"/> were sent by this computer.</summary>
    public int SentByThisComputer { get; private set; }

    /// <summary>Announcements written to the output.</summary>
    public int Shown { get; private set; }

    /// <summary>How many of <see cref="Shown"/> came from another device.</summary>
    public int ShownFromNeighbors { get; private set; }

    /// <summary>Returns true when the frame was an announcement and it was written out.</summary>
    public bool Handle(ReadOnlySpan<byte> frame, DateTimeOffset timestamp, string? interfaceName)
    {
        var neighbor = DiscoveryParser.Parse(frame);
        if (neighbor == null) return false;

        bool fromThisComputer = LocalMac != null && string.Equals(neighbor.SourceMac, LocalMac, StringComparison.OrdinalIgnoreCase);

        lock (_gate)
        {
            Received++;
            if (fromThisComputer) SentByThisComputer++;

            if (!every)
            {
                if (_seen.Count >= MaxRemembered) _seen.Clear();
                if (!_seen.Add(neighbor.ContentKey())) return false;
            }

            if (json)
            {
                output.WriteLine(JsonOutput.Format(neighbor, timestamp, interfaceName, fromThisComputer));
            }
            else
            {
                output.Write(TextOutput.Format(neighbor, timestamp, interfaceName, fromThisComputer));
                output.WriteLine();
            }
            output.Flush();
            Shown++;
            if (!fromThisComputer) ShownFromNeighbors++;
            return true;
        }
    }
}
