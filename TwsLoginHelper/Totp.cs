using System.Buffers.Binary;
using System.Security.Cryptography;

namespace TwsLoginHelperHost;

internal static class Totp
{
    private const int Digits = 6;
    private const int PeriodSeconds = 30;

    /// <summary>
    /// Returns the current code as a pinned null-terminated array, which the caller must wipe.
    /// </summary>
    /// <param name="base32Secret">The Base32 secret as ASCII.</param>
    public static char[] Generate(ReadOnlySpan<byte> base32Secret, DateTimeOffset now)
    {
        using var key = Base32Decode(base32Secret);

        Span<byte> counter = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(counter, now.ToUnixTimeSeconds() / PeriodSeconds);

        Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
        HMACSHA1.HashData(key.Span, counter, hash);

        var offset = hash[^1] & 0x0F;
        var value = BinaryPrimitives.ReadUInt32BigEndian(hash[offset..]) & 0x7FFFFFFF;
        CryptographicOperations.ZeroMemory(hash);

        var code = SecretBytes.AllocateChars(Digits + 1);
        for (var i = Digits - 1; i >= 0; i--)
        {
            code[i] = (char)('0' + value % 10);
            value /= 10;
        }
        return code;
    }

    private static SecretBytes Base32Decode(ReadOnlySpan<byte> input)
    {
        var output = new SecretBytes(input.Length * 5 / 8);
        var length = 0;
        var buffer = 0;
        var bitsLeft = 0;

        foreach (var b in input)
        {
            if (b is (byte)'=' or (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n') continue;

            var value = b switch
            {
                >= (byte)'A' and <= (byte)'Z' => b - 'A',
                >= (byte)'a' and <= (byte)'z' => b - 'a',
                >= (byte)'2' and <= (byte)'7' => b - '2' + 26,
                _ => -1
            };
            if (value < 0)
            {
                output.Dispose();
                throw new FormatException("The TOTP secret is not valid Base32.");
            }

            buffer = (buffer << 5 | value) & 0xFFFF;
            bitsLeft += 5;

            if (bitsLeft >= 8)
            {
                bitsLeft -= 8;
                output.Span[length++] = (byte)(buffer >> bitsLeft);
            }
        }

        output.Truncate(length);
        return output;
    }
}
