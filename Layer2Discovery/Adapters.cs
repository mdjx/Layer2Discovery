using System.Net.NetworkInformation;
using SharpPcap;
using SharpPcap.LibPcap;

namespace Layer2Discovery;

/// <summary>A capture device together with what the operating system knows about it.</summary>
internal sealed record Adapter(
    ILiveDevice Device,
    string Name,
    string Description,
    string? Mac,
    bool IsWiredEthernet,
    bool IsUp,
    long SpeedBitsPerSecond)
{
    public string Label
    {
        get
        {
            string label = string.IsNullOrEmpty(Description) || Description == Name ? Name : $"{Name} - {Description}";
            string state = IsUp ? "connected" + FormatSpeed(SpeedBitsPerSecond) : "not connected";
            return $"{label} [{state}]";
        }
    }

    private static string FormatSpeed(long bps) => bps switch
    {
        <= 0 => "",
        >= 1_000_000_000 => $", {bps / 1_000_000_000.0:0.#} Gbps",
        _ => $", {bps / 1_000_000.0:0.#} Mbps",
    };
}

internal static class Adapters
{
    // Adapters the operating system reports as Ethernet that are never plugged into a switch.
    private static readonly string[] VirtualMarkers =
    [
        "Hyper-V Virtual Ethernet",
        "VirtualBox Host-Only",
        "VMware Virtual Ethernet Adapter for VMnet",
        "TAP-Windows",
        "Wintun",
        "WireGuard",
        "Bluetooth",
        "Loopback",
        "WAN Miniport",
    ];

    /// <summary>
    /// Capture devices, connected ones first. Unless <paramref name="includeAll"/> is set, only wired
    /// Ethernet adapters are returned (falling back to everything if that would leave nothing).
    /// </summary>
    public static List<Adapter> Find(bool includeAll)
    {
        var osInterfaces = NetworkInterface.GetAllNetworkInterfaces();
        var all = new List<Adapter>();

        foreach (var device in CaptureDeviceList.Instance)
        {
            var os = Match(device.Name, osInterfaces);
            string? friendly = (device as LibPcapLiveDevice)?.Interface?.FriendlyName;
            string name = !string.IsNullOrEmpty(os?.Name) ? os.Name : !string.IsNullOrEmpty(friendly) ? friendly : device.Name;
            string description = os?.Description ?? device.Description ?? "";

            bool ethernetType = os?.NetworkInterfaceType is
                NetworkInterfaceType.Ethernet or
                NetworkInterfaceType.Ethernet3Megabit or
                NetworkInterfaceType.FastEthernetT or
                NetworkInterfaceType.FastEthernetFx or
                NetworkInterfaceType.GigabitEthernet;
            bool looksVirtual = VirtualMarkers.Any(m => description.Contains(m, StringComparison.OrdinalIgnoreCase));

            all.Add(new Adapter(
                device,
                name,
                description,
                FormatMac(os?.GetPhysicalAddress()),
                ethernetType && !looksVirtual,
                os?.OperationalStatus == OperationalStatus.Up,
                SafeSpeed(os)));
        }

        var wired = all.Where(a => a.IsWiredEthernet).ToList();
        var chosen = includeAll || wired.Count == 0 ? all : wired;
        return chosen.OrderByDescending(a => a.IsUp).ToList();
    }

    /// <summary>
    /// Resolves --interface: a 1-based number from the list, or text matched against the adapter's
    /// name, description and device name (an exact name wins over a partial match).
    /// </summary>
    public static Adapter Select(IReadOnlyList<Adapter> adapters, string wanted)
    {
        if (int.TryParse(wanted, out int number))
        {
            if (number >= 1 && number <= adapters.Count) return adapters[number - 1];
            throw new OptionException($"There is no adapter number {number}. Use --list to see the adapters.");
        }

        var exact = adapters.Where(a =>
            a.Name.Equals(wanted, StringComparison.OrdinalIgnoreCase) ||
            a.Device.Name.Equals(wanted, StringComparison.OrdinalIgnoreCase)).ToList();
        if (exact.Count == 1) return exact[0];

        var partial = adapters.Where(a =>
            a.Name.Contains(wanted, StringComparison.OrdinalIgnoreCase) ||
            a.Description.Contains(wanted, StringComparison.OrdinalIgnoreCase) ||
            a.Device.Name.Contains(wanted, StringComparison.OrdinalIgnoreCase)).ToList();

        return partial.Count switch
        {
            1 => partial[0],
            0 => throw new OptionException($"No adapter matches '{wanted}'. Use --list to see the adapters (add --all for non-Ethernet ones)."),
            _ => throw new OptionException($"'{wanted}' matches more than one adapter: {string.Join("; ", partial.Select(a => a.Name))}."),
        };
    }

    private static NetworkInterface? Match(string deviceName, NetworkInterface[] osInterfaces)
    {
        // Npcap names devices \Device\NPF_{GUID}; the GUID is the operating system's interface ID.
        int open = deviceName.IndexOf('{');
        int close = deviceName.IndexOf('}');
        string id = open >= 0 && close > open ? deviceName[open..(close + 1)] : deviceName;

        foreach (var ni in osInterfaces)
        {
            if (string.Equals(ni.Id, id, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(ni.Name, deviceName, StringComparison.Ordinal))
            {
                return ni;
            }
        }
        return null;
    }

    private static string? FormatMac(PhysicalAddress? address)
    {
        byte[]? bytes = address?.GetAddressBytes();
        if (bytes == null || bytes.Length != 6) return null;
        return string.Join(':', bytes.Select(b => b.ToString("x2")));
    }

    private static long SafeSpeed(NetworkInterface? ni)
    {
        try
        {
            return ni?.Speed ?? 0;
        }
        catch (Exception e) when (e is NetworkInformationException or PlatformNotSupportedException)
        {
            return 0;
        }
    }
}
