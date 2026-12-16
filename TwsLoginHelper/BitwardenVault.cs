using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

public sealed class BitwardenVault : IDisposable
{
    private const int ConnectTimeoutMs = 3_000;

    private DataJson dataJson;
    private byte[] userKey;

    public BitwardenVault()
    {
        dataJson = new DataJson();
    }

    public JsonElement GetItem(string itemId) => this.dataJson.GetItem(itemId);

    public string GetLoginProperty(JsonElement item, string name)
    {
        if (item.TryGetProperty("key", out var keyElement) == true &&
            item.TryGetProperty("login", out var loginElement) == true)
        {
            var keyBytes = BitwardenEncryption.DecryptBytes(keyElement.ToString(), this.userKey);
            return GetItemProperty(loginElement, name, encrypted: true, keyBytes);
        }

        return null;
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

    public string GetItemProperty(JsonElement item, string name, bool encrypted = true, byte[] itemKeyBytes = null)
    {
        if (item.TryGetProperty(name, out var propElement) == true)
        {
            if (encrypted && itemKeyBytes is not null)
            {
                //var itemKeyString = item.Value.GetProperty("key").GetString();
                //var itemKey = VaultCrypto.DecryptBytes(itemKeyString, this.userKey);
                var itemString = propElement.GetString();
                var itemValue = BitwardenEncryption.Decrypt(itemString, itemKeyBytes);
                return itemValue;
            }
        }
        return null;
    }

    public string GenerateTotp(JsonElement item)
    {
        var totpSecret = GetLoginProperty(item, "totp");
        if (totpSecret == null) return null;
        var totp = BitwardenEncryption.GenerateTotp(totpSecret);

        return totp;
    }

    public static string GenerateTotp(string totpSecret) => BitwardenEncryption.GenerateTotp(totpSecret);

    private static class BitwardenEncryption
    {
        public static byte[] DecryptBytes(string encryptedString, byte[] key)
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

            byte[] aesKey = key[..32];
            byte[] hmacKey = key[32..64];

            // Verify MAC
            using (var hmac = new HMACSHA256(hmacKey))
            {
                byte[] macInput = new byte[iv.Length + cipher.Length];

                Buffer.BlockCopy(iv, 0, macInput, 0, iv.Length);
                Buffer.BlockCopy(cipher, 0, macInput, iv.Length, cipher.Length);

                byte[] computed = hmac.ComputeHash(macInput);

                if (!CryptographicOperations.FixedTimeEquals(computed, mac))
                    throw new CryptographicException("MAC verification failed");
            }

            using var aes = Aes.Create();

            aes.Key = aesKey;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using var decryptor = aes.CreateDecryptor();

            byte[] decryptedBytes = decryptor.TransformFinalBlock(cipher, 0, cipher.Length);

            return decryptedBytes;
        }

        public static string Decrypt(string encryptedString, byte[] key)
        {
            return Encoding.UTF8.GetString(DecryptBytes(encryptedString, key));
        }

        private static byte[] Base32Decode(string input)
        {
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

            input = input
                .Trim()
                .Replace("=", "")
                .Replace(" ", "")
                .ToUpperInvariant();

            List<byte> output = new();

            int buffer = 0;
            int bitsLeft = 0;

            foreach (char c in input)
            {
                int value = alphabet.IndexOf(c);

                if (value < 0)
                    throw new FormatException($"Invalid Base32 character: {c}");

                buffer = (buffer << 5) | value;
                bitsLeft += 5;

                while (bitsLeft >= 8)
                {
                    bitsLeft -= 8;
                    output.Add((byte)((buffer >> bitsLeft) & 0xFF));
                }
            }

            return output.ToArray();
        }

        public static string GenerateTotp(string secret, int digits = 6) => GenerateTotp(Base32Decode(secret), digits);

        public static string GenerateTotp(byte[] secret, int digits = 6)
        {
            long timestep = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;

            byte[] counter = BitConverter.GetBytes(timestep);

            if (BitConverter.IsLittleEndian)
                Array.Reverse(counter);

            using var hmac = new HMACSHA1(secret);

            byte[] hash = hmac.ComputeHash(counter);

            int offset = hash[^1] & 0x0F;

            int binary =
                ((hash[offset] & 0x7F) << 24) |
                ((hash[offset + 1] & 0xFF) << 16) |
                ((hash[offset + 2] & 0xFF) << 8) |
                (hash[offset + 3] & 0xFF);

            int otp = binary % (int)Math.Pow(10, digits);

            return otp.ToString(new string('0', digits));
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
        if (this.userKey is not null) CryptographicOperations.ZeroMemory(this.userKey);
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
