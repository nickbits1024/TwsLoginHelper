using System.Security.Cryptography;
using System.Text.Json;

namespace TwsLoginHelperHost;

/// <summary>
/// Limits on when the login in memory may be used without another Bitwarden prompt, and the last day that
/// <see cref="VaultSession.AskToExtend"/> asked its question. These are the only settings saved to disk.
///
/// The file is encrypted and authenticated with DPAPI for the current Windows user. If it is missing,
/// altered, or from another user or computer, every limit is on, so tampering can't loosen them. DPAPI
/// can't tell programs of the same user apart, so one that calls it on purpose could still write a valid file.
/// </summary>
internal sealed record UnlockOptions(bool PremarketOnly, bool OnceADay, DateOnly? AskedToExtendOn = null)
{
    private static readonly UnlockOptions AllLimits = new(PremarketOnly: true, OnceADay: true);

    private static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TwsLoginHelper", "options.dat");

    // Keeps data that another program protected for the same user from being accepted here.
    private static ReadOnlySpan<byte> Purpose => "TwsLoginHelper unlock options v1"u8;

    public static UnlockOptions Load()
    {
        try
        {
            return Decrypt(File.ReadAllBytes(FilePath));
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            Console.WriteLine("No saved unlock options, turning on all limits");
            return AllLimits;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            Console.WriteLine($"Could not read {FilePath}, turning on all limits: {ex.Message}");
            return AllLimits;
        }
    }

    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath));
        File.WriteAllBytes(FilePath, Encrypt());
    }

    internal byte[] Encrypt() =>
        ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(this), Purpose.ToArray(), DataProtectionScope.CurrentUser);

    internal static UnlockOptions Decrypt(byte[] data) =>
        JsonSerializer.Deserialize<UnlockOptions>(ProtectedData.Unprotect(data, Purpose.ToArray(), DataProtectionScope.CurrentUser))
            ?? throw new JsonException("The file is empty.");
}
