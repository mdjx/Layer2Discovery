using System.Net;
using System.Text;

namespace Layer2Discovery.Core;

/// <summary>Formatting helpers shared by the parsers. Nothing here throws on odd input.</summary>
internal static class Fmt
{
    private const int MaxHexBytes = 64;

    /// <summary>
    /// Decodes neighbour-supplied text and makes it safe to print: control characters
    /// (including ESC, so no terminal escape sequences), C1 controls and bidirectional
    /// overrides are replaced. Line feeds are kept; carriage returns and trailing NULs are dropped.
    /// </summary>
    public static string Text(ReadOnlySpan<byte> bytes)
    {
        while (bytes.Length > 0 && bytes[^1] == 0) bytes = bytes[..^1];
        return Sanitize(Encoding.UTF8.GetString(bytes));
    }

    public static string Sanitize(string s)
    {
        StringBuilder? sb = null;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            bool drop = c == '\r';
            bool bad = !drop && c != '\n' && (
                c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F) ||
                (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069));
            if (!drop && !bad)
            {
                sb?.Append(c);
                continue;
            }
            sb ??= new StringBuilder(s, 0, i, s.Length);
            if (bad) sb.Append(c == '\t' ? ' ' : '?');
        }
        return (sb?.ToString() ?? s).Trim('\n', ' ');
    }

    /// <summary>Text when every byte is printable ASCII, otherwise hex.</summary>
    public static string TextOrHex(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0) return "";
        foreach (byte b in bytes)
        {
            if (b < 0x20 || b > 0x7E) return Hex(bytes);
        }
        return Encoding.ASCII.GetString(bytes);
    }

    public static string Hex(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0) return "(empty)";
        var shown = bytes.Length > MaxHexBytes ? bytes[..MaxHexBytes] : bytes;
        var hex = Convert.ToHexString(shown);
        var sb = new StringBuilder(hex.Length + hex.Length / 2 + 24);
        for (int i = 0; i < hex.Length; i += 2)
        {
            if (i > 0) sb.Append('-');
            sb.Append(hex, i, 2);
        }
        if (bytes.Length > MaxHexBytes) sb.Append($"... ({bytes.Length} bytes)");
        return sb.ToString();
    }

    public static string Mac(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 6) return Hex(bytes);
        return string.Create(17, bytes.ToArray(), static (dst, src) =>
        {
            const string digits = "0123456789abcdef";
            for (int i = 0; i < 6; i++)
            {
                dst[i * 3] = digits[src[i] >> 4];
                dst[i * 3 + 1] = digits[src[i] & 0xF];
                if (i < 5) dst[i * 3 + 2] = ':';
            }
        });
    }

    public static string Oui(ReadOnlySpan<byte> oui) =>
        oui.Length == 3 ? $"{oui[0]:X2}-{oui[1]:X2}-{oui[2]:X2}" : Hex(oui);

    public static string Ip(ReadOnlySpan<byte> bytes) =>
        bytes.Length is 4 or 16 ? new IPAddress(bytes).ToString() : Hex(bytes);

    public static string Uuid(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 16) return Hex(bytes);
        var h = Convert.ToHexString(bytes).ToLowerInvariant();
        return $"{h[..8]}-{h[8..12]}-{h[12..16]}-{h[16..20]}-{h[20..]}";
    }

    /// <summary>Names of the set bits in <paramref name="value"/>; unknown bits are listed in hex.</summary>
    public static string Flags(uint value, ReadOnlySpan<(uint Mask, string Name)> names)
    {
        if (value == 0) return "(none)";
        var parts = new List<string>();
        uint known = 0;
        foreach (var (mask, name) in names)
        {
            known |= mask;
            if ((value & mask) != 0) parts.Add(name);
        }
        uint unknown = value & ~known;
        if (unknown != 0) parts.Add($"unknown bits 0x{unknown:X}");
        return string.Join(", ", parts);
    }

    /// <summary>Power expressed in tenths of a watt, as LLDP carries it.</summary>
    public static string TenthsOfWatt(int tenths) => $"{tenths / 10}.{tenths % 10} W";

    public static string Milliwatts(uint mw) => $"{mw} mW ({mw / 1000}.{mw % 1000 / 100} W)";

    public static string Malformed(ReadOnlySpan<byte> bytes) =>
        bytes.Length == 0 ? "malformed (empty)" : $"malformed ({Hex(bytes)})";

    /// <summary>Decodes a BER-encoded OBJECT IDENTIFIER body into dotted form, or returns null.</summary>
    public static string? OidBody(ReadOnlySpan<byte> body)
    {
        if (body.Length == 0) return null;
        var sb = new StringBuilder();
        ulong acc = 0;
        bool first = true;
        int started = 0;
        for (int i = 0; i < body.Length; i++)
        {
            if (acc > (ulong.MaxValue >> 7)) return null;
            acc = (acc << 7) | (uint)(body[i] & 0x7F);
            started++;
            if ((body[i] & 0x80) != 0) continue;
            if (first)
            {
                ulong a = acc < 40 ? 0u : acc < 80 ? 1u : 2u;
                sb.Append(a).Append('.').Append(acc - a * 40);
                first = false;
            }
            else
            {
                sb.Append('.').Append(acc);
            }
            acc = 0;
            started = 0;
        }
        return started == 0 ? sb.ToString() : null;
    }
}
