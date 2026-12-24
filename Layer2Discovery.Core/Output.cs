using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Layer2Discovery.Core;

/// <summary>Renders a decoded neighbour as aligned text for a terminal.</summary>
public static class TextOutput
{
    /// <param name="fromThisComputer">The frame was sent by the capturing machine itself, not received.</param>
    public static string Format(Neighbor neighbor, DateTimeOffset timestamp, string? interfaceName, bool fromThisComputer = false)
    {
        var sb = new StringBuilder();
        sb.Append('[').Append(timestamp.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)).Append("] ");
        sb.Append(neighbor.ProtocolName).Append(" from ").Append(neighbor.SourceMac);
        if (fromThisComputer) sb.Append(" (this computer)");
        if (neighbor.VlanId is { } vlan) sb.Append(" (VLAN tag ").Append(vlan).Append(')');
        if (!string.IsNullOrEmpty(interfaceName)) sb.Append(" on ").Append(Fmt.Sanitize(interfaceName));
        sb.Append('\n');

        int width = 0;
        foreach (var f in neighbor.Fields) width = Math.Max(width, f.Name.Length);

        foreach (var f in neighbor.Fields)
        {
            sb.Append("  ").Append(f.Name.PadRight(width)).Append(" : ");
            AppendValue(sb, f.Value, width + 5);
        }

        foreach (var w in neighbor.Warnings)
        {
            sb.Append("  ! ").Append(w).Append('\n');
        }

        return sb.ToString();
    }

    private static void AppendValue(StringBuilder sb, string value, int indent)
    {
        bool first = true;
        foreach (var line in value.Split('\n'))
        {
            if (!first) sb.Append(' ', indent);
            sb.Append(line).Append('\n');
            first = false;
        }
    }
}

/// <summary>Renders a decoded neighbour as one JSON object per line.</summary>
public static class JsonOutput
{
    // The relaxed encoder leaves characters such as '+' and non-ASCII text readable. The output is
    // never embedded in HTML, and control characters are still escaped.
    private static readonly JsonWriterOptions Options = new()
    {
        Indented = false,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <param name="fromThisComputer">The frame was sent by the capturing machine itself, not received.</param>
    public static string Format(Neighbor neighbor, DateTimeOffset timestamp, string? interfaceName, bool fromThisComputer = false)
    {
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream, Options))
        {
            w.WriteStartObject();
            w.WriteString("timestamp", timestamp.ToString("o", CultureInfo.InvariantCulture));
            w.WriteString("protocol", neighbor.ProtocolName);
            if (!string.IsNullOrEmpty(interfaceName)) w.WriteString("interface", interfaceName);
            w.WriteString("sourceMac", neighbor.SourceMac);
            if (fromThisComputer) w.WriteBoolean("thisComputer", true);
            w.WriteString("destinationMac", neighbor.DestinationMac);
            if (neighbor.VlanId is { } vlan) w.WriteNumber("vlanTag", vlan);

            w.WriteStartArray("fields");
            foreach (var f in neighbor.Fields)
            {
                w.WriteStartObject();
                w.WriteString("name", f.Name);
                w.WriteString("value", f.Value);
                w.WriteEndObject();
            }
            w.WriteEndArray();

            if (neighbor.Warnings.Count > 0)
            {
                w.WriteStartArray("warnings");
                foreach (var warning in neighbor.Warnings) w.WriteStringValue(warning);
                w.WriteEndArray();
            }
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.GetBuffer(), 0, (int)stream.Length);
    }
}
