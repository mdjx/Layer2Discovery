namespace Layer2Discovery.Core;

public enum DiscoveryProtocol
{
    Cdp,
    Lldp
}

/// <summary>One decoded item from an announcement, in the order it appeared on the wire.</summary>
public sealed record Field(string Name, string Value);

/// <summary>A single CDP or LLDP announcement, fully decoded and safe to print.</summary>
public sealed class Neighbor
{
    internal Neighbor(DiscoveryProtocol protocol, string sourceMac, string destinationMac, int? vlanId,
        IReadOnlyList<Field> fields, IReadOnlyList<string> warnings)
    {
        Protocol = protocol;
        SourceMac = sourceMac;
        DestinationMac = destinationMac;
        VlanId = vlanId;
        Fields = fields;
        Warnings = warnings;
    }

    public DiscoveryProtocol Protocol { get; }

    public string ProtocolName => Protocol == DiscoveryProtocol.Cdp ? "CDP" : "LLDP";

    public string SourceMac { get; }

    public string DestinationMac { get; }

    /// <summary>802.1Q VLAN ID if the frame arrived tagged, otherwise null.</summary>
    public int? VlanId { get; }

    public IReadOnlyList<Field> Fields { get; }

    /// <summary>Problems found while parsing, e.g. a truncated TLV. The fields before the problem are still valid.</summary>
    public IReadOnlyList<string> Warnings { get; }

    /// <summary>First value with this field name, or null.</summary>
    public string? Get(string name)
    {
        foreach (var f in Fields)
        {
            if (f.Name == name) return f.Value;
        }
        return null;
    }

    /// <summary>All values with this field name.</summary>
    public IEnumerable<string> GetAll(string name) => Fields.Where(f => f.Name == name).Select(f => f.Value);

    /// <summary>
    /// Identifies the content of the announcement. Two frames with the same key carry the same
    /// information, which is how repeats are suppressed.
    /// </summary>
    public string ContentKey()
    {
        var sb = new System.Text.StringBuilder();
        sb.Append(ProtocolName).Append('|').Append(SourceMac).Append('|').Append(VlanId);
        foreach (var f in Fields) sb.Append('\u001f').Append(f.Name).Append('=').Append(f.Value);
        foreach (var w in Warnings) sb.Append('\u001e').Append(w);
        return sb.ToString();
    }
}

internal sealed class NeighborBuilder
{
    private readonly List<Field> _fields = new();
    private readonly List<string> _warnings = new();

    public void Add(string name, string value) => _fields.Add(new Field(name, value));

    public void Warn(string message) => _warnings.Add(message);

    public Neighbor Build(DiscoveryProtocol protocol, string sourceMac, string destinationMac, int? vlanId) =>
        new(protocol, sourceMac, destinationMac, vlanId, _fields, _warnings);
}
