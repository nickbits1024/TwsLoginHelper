using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TwsLoginHelperHost;

internal sealed class BitwardenVault : IDisposable
{
    private const int ConnectTimeoutMs = 3_000;

    private DataJson dataJson;
    private SecretBytes userKey;

    public BitwardenVault()
    {
        dataJson = new DataJson();
    }

    public JsonElement GetItem(string itemId) => this.dataJson.GetItem(itemId);

    /// <summary>Decrypts a property of the item's login. The caller disposes the result.</summary>
    public SecretBytes GetLoginProperty(JsonElement item, string name)
    {
        if (this.userKey == null) throw new InvalidOperationException("The vault is locked.");

        if (item.ValueKind != JsonValueKind.Object ||
            !item.TryGetProperty("key", out var keyElement) || keyElement.ValueKind != JsonValueKind.String ||
            !item.TryGetProperty("login", out var loginElement) || loginElement.ValueKind != JsonValueKind.Object ||
            !loginElement.TryGetProperty(name, out var propertyElement) || propertyElement.ValueKind != JsonValueKind.String)
        {
            throw new BitwardenException($"The vault item was not found, or it has no {name}.");
        }

        using var itemKey = BitwardenEncryption.Decrypt(keyElement.GetString(), this.userKey.Span);
        return BitwardenEncryption.Decrypt(propertyElement.GetString(), itemKey.Span);
    }

    private string PipeName
    {
        get
        {
            string homeFolder = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(homeFolder));

            string hex = Convert.ToBase64String(hash).Replace("+", "-").Replace("/", "_").TrimEnd('=');

            return $@"{hex}.s.bw";
        }
    }

    public void Unlock()
    {
        using var session = new BitwardenIpcSession();
        Console.WriteLine($"Connecting to Bitwarden desktop app at {this.PipeName}...");
        session.Connect(this.PipeName, BitwardenVault.ConnectTimeoutMs);
        session.Handshake();
        this.userKey = session.BiometricUnlock(this.dataJson.GetActiveUserId()) ?? throw new BitwardenException("Login failed", new AuthenticationException());
    }

    private static class BitwardenEncryption
    {
        public static SecretBytes Decrypt(string encryptedString, ReadOnlySpan<byte> key)
        {
            // Split "2.iv|data|mac"
            var dot = encryptedString.IndexOf('.');
            var type = encryptedString.Substring(0, dot);

            if (type != "2")
                throw new NotSupportedException($"EncString type {type}");

            var parts = encryptedString[(dot + 1)..].Split('|');

            byte[] iv = Convert.FromBase64String(parts[0]);
            byte[] cipher = Convert.FromBase64String(parts[1]);
            byte[] mac = Convert.FromBase64String(parts[2]);

            // Verify MAC
            using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key[32..64]))
            {
                hmac.AppendData(iv);
                hmac.AppendData(cipher);

                if (!CryptographicOperations.FixedTimeEquals(hmac.GetHashAndReset(), mac))
                    throw new CryptographicException("MAC verification failed");
            }

            using var aes = Aes.Create();
            aes.SetKey(key[..32]);

            var plaintext = new SecretBytes(cipher.Length);
            try
            {
                plaintext.Truncate(aes.DecryptCbc(cipher, iv, plaintext.Span, PaddingMode.PKCS7));
                return plaintext;
            }
            catch
            {
                plaintext.Dispose();
                throw;
            }
        }
    }

    private class DataJson : IDisposable
    {
        private JsonDocument doc;
        private string userId;

        private JsonElement ciphersElement;

        private static readonly string[] SearchPaths =
        [
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Bitwarden", "data.json"),
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Bitwarden CLI", "data.json")
        ];

        public DataJson()
        {
            LoadJson();
        }

        public void Dispose()
        {
            this.doc?.Dispose();
            this.userId = null;
        }

        private void LoadJson()
        {
            foreach (string path in SearchPaths)
            {
                if (!File.Exists(path)) continue;
                try
                {
                    this.doc = JsonDocument.Parse(File.ReadAllText(path));

                    var root = this.doc.RootElement;

                    if (root.TryGetProperty("global_account_activeAccountId", out JsonElement idElement))
                    {
                        this.userId = idElement.GetString();

                        this.ciphersElement = root.GetProperty($"user_{userId}_ciphers_ciphers");
                    }
                }
                catch { /* corrupt / locked file — try next path */ }
            }
        }

        public string GetActiveUserId() => this.userId ?? throw new InvalidDataException();

        public JsonElement GetItem(string itemId)
        {
            return this.ciphersElement.TryGetProperty(itemId, out var propertyElement) ? propertyElement : default;
        }
    }

    public void Dispose()
    {
        this.userKey?.Dispose();
        this.dataJson?.Dispose();
    }
}

/// <summary>
/// Thrown when a Bitwarden vault operation fails.
/// </summary>
public sealed class BitwardenException : Exception
{
    public BitwardenException(string message) : base(message) { }
    public BitwardenException(string message, Exception inner) : base(message, inner) { }
}
