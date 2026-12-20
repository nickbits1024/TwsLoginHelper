using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace TwsLoginHelperHost;

/// <summary>
/// Plaintext secret bytes. The buffer is pinned so the GC can't leave copies behind when it compacts,
/// and it is overwritten on dispose. Secrets must not be put in strings, which can't be cleared.
/// </summary>
internal sealed class SecretBytes : IDisposable
{
    private readonly byte[] buffer;

    public SecretBytes(int length)
    {
        this.buffer = GC.AllocateArray<byte>(length, pinned: true);
        this.Length = length;
    }

    public int Length { get; private set; }

    public Span<byte> Span => this.buffer.AsSpan(0, this.Length);

    public ReadOnlyMemory<byte> Memory => this.buffer.AsMemory(0, this.Length);

    public void Truncate(int length)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, this.Length);
        this.Length = length;
    }

    /// <summary>
    /// Converts UTF-8 to the pinned null-terminated array that <see cref="LoginDetails"/> expects.
    /// </summary>
    public char[] ToNullTerminatedChars()
    {
        var chars = AllocateChars(Encoding.UTF8.GetCharCount(this.Span) + 1);
        Encoding.UTF8.GetChars(this.Span, chars);
        return chars;
    }

    public static char[] AllocateChars(int length) => GC.AllocateArray<char>(length, pinned: true);

    public void Dispose() => CryptographicOperations.ZeroMemory(this.buffer);
}

/// <summary>
/// A secret that is held for longer than it takes to use it. It is encrypted in memory with a key that
/// Windows keeps for this process, so the plaintext can't reach the page file or a memory dump.
/// </summary>
internal sealed class ProtectedSecret : IDisposable
{
    private const int BlockSize = 16; // CRYPTPROTECTMEMORY_BLOCK_SIZE
    private const uint SameProcess = 0; // CRYPTPROTECTMEMORY_SAME_PROCESS

    private readonly byte[] data;
    private readonly int length;

    public ProtectedSecret(SecretBytes plaintext)
    {
        this.length = plaintext.Length;
        this.data = GC.AllocateArray<byte>((plaintext.Length / BlockSize + 1) * BlockSize, pinned: true);
        plaintext.Span.CopyTo(this.data);

        if (!CryptProtectMemory(this.data, (uint)this.data.Length, SameProcess))
        {
            var error = Marshal.GetLastPInvokeError();
            Dispose();
            throw new Win32Exception(error);
        }
    }

    /// <summary>Returns a plaintext copy, which the caller must dispose.</summary>
    public SecretBytes Reveal()
    {
        var plaintext = new SecretBytes(this.data.Length);
        this.data.CopyTo(plaintext.Span);

        if (!CryptUnprotectMemory(ref MemoryMarshal.GetReference(plaintext.Span), (uint)plaintext.Length, SameProcess))
        {
            var error = Marshal.GetLastPInvokeError();
            plaintext.Dispose();
            throw new Win32Exception(error);
        }

        plaintext.Truncate(this.length);
        return plaintext;
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(this.data);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptProtectMemory(byte[] data, uint size, uint flags);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptUnprotectMemory(ref byte data, uint size, uint flags);
}

/// <summary>
/// The TWS login as read from Bitwarden.
/// </summary>
internal sealed class ProtectedLogin(ProtectedSecret username, ProtectedSecret password, ProtectedSecret totpSecret) : IDisposable
{
    public LoginDetails RevealLogin()
    {
        using var usernameBytes = username.Reveal();
        using var passwordBytes = password.Reveal();

        return new LoginDetails(usernameBytes.ToNullTerminatedChars(), passwordBytes.ToNullTerminatedChars());
    }

    public char[] GenerateTotpCode()
    {
        using var secret = totpSecret.Reveal();
        return Totp.Generate(secret.Span, DateTimeOffset.UtcNow);
    }

    public void Dispose()
    {
        username.Dispose();
        password.Dispose();
        totpSecret.Dispose();
    }
}
