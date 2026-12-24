using System.Buffers.Binary;

namespace Layer2Discovery.Core;

/// <summary>
/// Forward-only, bounds-checked reader over network-order bytes.
/// Every read reports failure instead of throwing, so a truncated or
/// malformed frame can never take the caller past the end of the buffer.
/// </summary>
internal ref struct ByteReader
{
    private ReadOnlySpan<byte> _data;

    public ByteReader(ReadOnlySpan<byte> data) => _data = data;

    public readonly int Remaining => _data.Length;

    public bool TryU8(out byte value)
    {
        if (_data.Length < 1) { value = 0; return false; }
        value = _data[0];
        _data = _data[1..];
        return true;
    }

    public bool TryU16(out ushort value)
    {
        if (_data.Length < 2) { value = 0; return false; }
        value = BinaryPrimitives.ReadUInt16BigEndian(_data);
        _data = _data[2..];
        return true;
    }

    public bool TryU32(out uint value)
    {
        if (_data.Length < 4) { value = 0; return false; }
        value = BinaryPrimitives.ReadUInt32BigEndian(_data);
        _data = _data[4..];
        return true;
    }

    public bool TryBytes(int count, out ReadOnlySpan<byte> value)
    {
        if (count < 0 || _data.Length < count) { value = default; return false; }
        value = _data[..count];
        _data = _data[count..];
        return true;
    }

    /// <summary>Returns everything left and empties the reader.</summary>
    public ReadOnlySpan<byte> Rest()
    {
        var rest = _data;
        _data = default;
        return rest;
    }
}
