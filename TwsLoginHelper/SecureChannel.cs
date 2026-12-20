using System.Buffers.Binary;
using System.Security.Cryptography;

namespace TwsLoginHelperHost;

/// <summary>
/// Encrypted messages between the tray process and its --login child.
///
/// The transport is a pair of anonymous pipes whose handles only the child inherits, so there is no
/// pipe name for another process to connect to or squat on. On top of that, each side sends an
/// ephemeral P-256 key, and messages use AES-256-GCM with a separate key and counter per direction.
/// </summary>
internal sealed class SecureChannel : IDisposable
{
    private const int KeyLength = 32;
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int MaxFrameLength = 64 * 1024;

    private readonly Stream input;
    private readonly Stream output;
    private readonly AesGcm sendCipher;
    private readonly AesGcm receiveCipher;
    private ulong sendCounter;
    private ulong receiveCounter;

    private SecureChannel(Stream input, Stream output, ReadOnlySpan<byte> sendKey, ReadOnlySpan<byte> receiveKey)
    {
        this.input = input;
        this.output = output;
        this.sendCipher = new AesGcm(sendKey, TagLength);
        this.receiveCipher = new AesGcm(receiveKey, TagLength);
    }

    public static SecureChannel Connect(Stream input, Stream output, bool isParent)
    {
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var localKey = ephemeral.ExportSubjectPublicKeyInfo();
        WriteFrame(output, localKey);
        var remoteKey = ReadFrame(input) ?? throw new EndOfStreamException("The login channel closed during the handshake.");

        using var remote = ECDiffieHellman.Create();
        remote.ImportSubjectPublicKeyInfo(remoteKey, out _);
        if (remote.KeySize != 256) throw new CryptographicException("Unexpected key size in the login channel handshake.");

        // Both public keys go into the salt, so the keys only match if neither was altered.
        var salt = SHA256.HashData(isParent ? [.. localKey, .. remoteKey] : [.. remoteKey, .. localKey]);

        var sharedSecret = ephemeral.DeriveRawSecretAgreement(remote.PublicKey);
        Span<byte> keys = stackalloc byte[2 * KeyLength];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, keys, salt, "TwsLoginHelper login channel v1"u8);

            var parentKey = keys[..KeyLength];
            var childKey = keys[KeyLength..];
            return isParent
                ? new SecureChannel(input, output, parentKey, childKey)
                : new SecureChannel(input, output, childKey, parentKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    public void Send(ReadOnlySpan<byte> plaintext)
    {
        var frame = new byte[plaintext.Length + TagLength];
        this.sendCipher.Encrypt(Nonce(this.sendCounter++), plaintext, frame.AsSpan(0, plaintext.Length), frame.AsSpan(plaintext.Length));
        WriteFrame(this.output, frame);
    }

    /// <summary>Returns null once the other side has closed the channel.</summary>
    public SecretBytes Receive()
    {
        var frame = ReadFrame(this.input);
        if (frame == null) return null;
        if (frame.Length < TagLength) throw new CryptographicException("Malformed login channel message.");

        var length = frame.Length - TagLength;
        var plaintext = new SecretBytes(length);
        try
        {
            this.receiveCipher.Decrypt(Nonce(this.receiveCounter++), frame.AsSpan(0, length), frame.AsSpan(length), plaintext.Span);
            return plaintext;
        }
        catch
        {
            plaintext.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        this.sendCipher.Dispose();
        this.receiveCipher.Dispose();
    }

    private static byte[] Nonce(ulong counter)
    {
        var nonce = new byte[NonceLength];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(NonceLength - sizeof(ulong)), counter);
        return nonce;
    }

    private static void WriteFrame(Stream stream, ReadOnlySpan<byte> data)
    {
        Span<byte> header = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, data.Length);
        stream.Write(header);
        stream.Write(data);
        stream.Flush();
    }

    private static byte[] ReadFrame(Stream stream)
    {
        Span<byte> header = stackalloc byte[sizeof(int)];
        var read = stream.ReadAtLeast(header, header.Length, throwOnEndOfStream: false);
        if (read == 0) return null;
        if (read < header.Length) throw new EndOfStreamException("The login channel closed in the middle of a message.");

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 0 or > MaxFrameLength) throw new InvalidDataException($"Invalid login channel message length: {length}");

        var data = new byte[length];
        stream.ReadExactly(data);
        return data;
    }
}
