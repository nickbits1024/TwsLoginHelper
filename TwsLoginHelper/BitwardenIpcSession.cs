using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TwsLoginHelperHost;

/// <summary>
/// Client for the Bitwarden desktop app's SDK IPC, which is what the official CLI uses for
/// biometric unlock. Desktop 2026.11.1 removed the older "setupEncryption" protocol.
///
/// Layers, outermost first:
///   1. Named pipe frames: native-endian uint32 length + JSON.
///   2. JSON envelope addressed to "DesktopRenderer", payload is a byte array.
///   3. CBOR frame: HandshakeStart / HandshakeFinish / TransportFrame / CryptoInvalidated.
///   4. Noise NN encryption (P-256, AES-256-GCM, SHA-256).
///   5. JSON RPC request/response.
///
/// Reference: crates/bitwarden-ipc and crates/bitwarden-shared-unlock/src/wasm/biometrics.rs
/// in https://github.com/bitwarden/sdk-internal
/// </summary>
internal sealed class BitwardenIpcSession : IDisposable
{
    private const string Destination = "DesktopRenderer";
    private const string RpcRequestTopic = "RpcRequestMessage";
    private const string RpcResponseTopic = "RpcResponseMessage";
    private const int MaxFrameLength = 1024 * 1024;

    private static readonly TimeSpan ResponseTimeout = TimeSpan.FromSeconds(5);

    // The Windows Hello prompt stays open until the user answers it, so wait as long as it does.
    // Giving up early leaves a stale prompt behind, and every retry opens another one.
    private static readonly TimeSpan InteractionTimeout = Timeout.InfiniteTimeSpan;

    private NamedPipeClientStream pipe;
    private NoiseSession noise;

    public void Connect(string pipeName, int timeoutMs)
    {
        this.pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            this.pipe.Connect(timeoutMs);
        }
        catch (Exception ex)
        {
            throw new BitwardenException(
                "Bitwarden desktop app is not running or pipe is unavailable. " +
                "Make sure the app is open and Settings → Browser integration is enabled.",
                ex);
        }

        // The first frame on the pipe must announce the client, otherwise the connection is dropped.
        WriteFrame(new JsonObject { ["clientType"] = "unknown" });
    }

    public void Handshake()
    {
        using var handshake = new NoiseHandshake();

        SendPayload(Cbor.EncodeHandshakeStart(NoiseHandshake.CipherSuite, handshake.WriteStart()), topic: null);

        using var timeout = new CancellationTokenSource(ResponseTimeout);
        try
        {
            while (true)
            {
                var (_, payload) = ReceivePayload(timeout.Token);
                if (Cbor.Decode(payload) is Dictionary<string, object> frame &&
                    frame.TryGetValue("HandshakeFinish", out var finish))
                {
                    this.noise = handshake.ReadFinish(Cbor.ToBytes(finish));
                    return;
                }
            }
        }
        catch (OperationCanceledException ex)
        {
            throw new BitwardenException(
                "Bitwarden desktop app did not answer the IPC handshake. Version 2026.9.0 or newer is required.", ex);
        }
    }

    /// <summary>
    /// Prompts for biometrics and returns the user key, or null if the prompt was canceled or failed.
    /// </summary>
    public SecretBytes BiometricUnlock(string userId)
    {
        var status = Request("GetBiometricsStatus", userId, ResponseTimeout, result => result.GetString());
        Console.WriteLine($"Bitwarden: biometrics status is {status}");

        if (status != "Available")
        {
            throw new BitwardenException(status switch
            {
                "UnlockNeeded" => "Biometric unlock is not ready. Unlock the Bitwarden desktop app with your master password or PIN first.",
                "NotEnabled" => "Biometric unlock is not enabled for this account in the Bitwarden desktop app.",
                _ => $"Biometric unlock is unavailable: {status}"
            });
        }

        return Request("UnlockBiometrics", userId, InteractionTimeout, result =>
            result.TryGetProperty("user_key", out var userKey) && userKey.ValueKind == JsonValueKind.String
                ? DecodeBase64(userKey)
                : null);
    }

    /// <summary>Decodes straight from the JSON buffer, so the key is never in a string.</summary>
    private static SecretBytes DecodeBase64(JsonElement element)
    {
        var base64 = JsonMarshal.GetRawUtf8Value(element)[1..^1]; // without the quotes
        var bytes = new SecretBytes(Base64.GetMaxDecodedFromUtf8Length(base64.Length));

        if (Base64.DecodeFromUtf8(base64, bytes.Span, out _, out var written) != OperationStatus.Done)
        {
            bytes.Dispose();
            throw new BitwardenException("Malformed key in the Bitwarden IPC response.");
        }

        bytes.Truncate(written);
        return bytes;
    }

    /// <param name="read">
    /// Reads the result. The element is only valid during the call, because the response is wiped afterwards.
    /// </param>
    private T Request<T>(string requestType, string userId, TimeSpan responseTimeout, Func<JsonElement, T> read)
    {
        if (this.noise == null)
            throw new InvalidOperationException("Handshake not completed. Call Handshake() before sending requests.");

        var requestId = Guid.NewGuid().ToString();
        var responseTopic = $"{RpcResponseTopic}:{requestId}";

        var request = new JsonObject
        {
            ["request"] = new JsonObject { ["user_id"] = userId },
            ["request_id"] = requestId,
            ["request_type"] = requestType,
            ["response_topic"] = responseTopic
        };

        var (ciphertext, nonce) = this.noise.Encrypt(Encoding.UTF8.GetBytes(request.ToJsonString()));
        SendPayload(Cbor.EncodeTransportFrame(ciphertext, nonce), RpcRequestTopic);

        using var timeout = new CancellationTokenSource(responseTimeout);
        try
        {
            while (true)
            {
                var (topic, payload) = ReceivePayload(timeout.Token);
                var frame = Cbor.Decode(payload);

                if (frame is "CryptoInvalidated")
                    throw new BitwardenException("Bitwarden desktop app reset the IPC session.");

                if (topic != responseTopic ||
                    frame is not Dictionary<string, object> frames ||
                    !frames.TryGetValue("TransportFrame", out var value) ||
                    value is not Dictionary<string, object> transport)
                    continue;

                using var plaintext = this.noise.Decrypt(Cbor.ToBytes(transport["payload"]), (ulong)transport["nonce"]);
                using var document = JsonDocument.Parse(plaintext.Memory); // doesn't copy the buffer
                var result = document.RootElement.GetProperty("result");

                if (result.TryGetProperty("Ok", out var ok) && ok.ValueKind != JsonValueKind.Null) return read(ok);

                throw new BitwardenException(
                    $"{requestType} failed: {(result.TryGetProperty("Err", out var error) ? error.GetRawText() : null)}");
            }
        }
        catch (OperationCanceledException ex)
        {
            throw new BitwardenException($"Timed out waiting for the Bitwarden desktop app to answer {requestType}.", ex);
        }
    }

    private void SendPayload(byte[] payload, string topic)
    {
        var message = new JsonObject
        {
            ["destination"] = Destination,
            ["payload"] = new JsonArray(payload.Select(b => (JsonNode)(int)b).ToArray())
        };
        if (topic != null) message["topic"] = topic;

        WriteFrame(new JsonObject
        {
            ["type"] = "bitwarden-ipc-message",
            ["message"] = message
        });
    }

    /// <summary>
    /// Reads the next IPC message sent by the desktop renderer, skipping anything else on the pipe.
    /// </summary>
    private (string Topic, byte[] Payload) ReceivePayload(CancellationToken cancellationToken)
    {
        while (true)
        {
            using var document = JsonDocument.Parse(ReadFrame(cancellationToken));
            var root = document.RootElement;

            // originalSource is an object for some senders, so compare kinds before values.
            if (!root.TryGetProperty("originalSource", out var source) ||
                source.ValueKind != JsonValueKind.String ||
                source.GetString() != Destination)
                continue;

            var message = root.GetProperty("message");
            var topic = message.TryGetProperty("topic", out var topicElement) ? topicElement.GetString() : null;
            var payload = message.GetProperty("payload").EnumerateArray().Select(b => b.GetByte()).ToArray();

            return (topic, payload);
        }
    }

    private void WriteFrame(JsonObject message)
    {
        var json = Encoding.UTF8.GetBytes(message.ToJsonString());
        var frame = new byte[sizeof(uint) + json.Length];
        BitConverter.TryWriteBytes(frame, (uint)json.Length);
        json.CopyTo(frame, sizeof(uint));

        this.pipe.Write(frame);
        this.pipe.Flush();

        Console.WriteLine($"Bitwarden: sent {json.Length} bytes");
    }

    private byte[] ReadFrame(CancellationToken cancellationToken)
    {
        try
        {
            var header = new byte[sizeof(uint)];
            this.pipe.ReadExactlyAsync(header, cancellationToken).AsTask().GetAwaiter().GetResult();

            var length = BitConverter.ToUInt32(header);
            if (length > MaxFrameLength)
                throw new BitwardenException($"Bitwarden IPC frame is too large: {length} bytes.");

            var json = new byte[length];
            this.pipe.ReadExactlyAsync(json, cancellationToken).AsTask().GetAwaiter().GetResult();

            Console.WriteLine($"Bitwarden: read {length} bytes");
            return json;
        }
        catch (EndOfStreamException ex)
        {
            throw new BitwardenException("Bitwarden desktop app closed the connection.", ex);
        }
    }

    public void Dispose()
    {
        this.noise?.Dispose();
        this.pipe?.Dispose();
    }

    /// <summary>
    /// Initiator side of the Noise NN handshake. See https://noiseprotocol.org/noise.html
    /// </summary>
    private sealed class NoiseHandshake : IDisposable
    {
        public const string CipherSuite = "Noise_NN_P256_AESGCM_SHA256";

        private const int PublicKeyLength = 65; // 0x04 || X || Y
        private const int KeyLength = 32;
        private const int TagLength = 16;

        private readonly ECDiffieHellman ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        private readonly byte[] chainingKey;
        private byte[] hash;

        public NoiseHandshake()
        {
            // The protocol name is zero padded to the hash length.
            this.hash = new byte[SHA256.HashSizeInBytes];
            Encoding.ASCII.GetBytes(CipherSuite, this.hash);
            this.chainingKey = this.hash;

            MixHash([]); // empty prologue
        }

        /// <summary>-&gt; e</summary>
        public byte[] WriteStart()
        {
            var point = this.ephemeral.ExportParameters(includePrivateParameters: false).Q;
            byte[] publicKey = [0x04, .. point.X, .. point.Y];

            MixHash(publicKey);
            MixHash([]); // empty payload, no key yet
            return publicKey;
        }

        /// <summary>&lt;- e, ee</summary>
        public NoiseSession ReadFinish(byte[] message)
        {
            if (message.Length != PublicKeyLength + TagLength || message[0] != 0x04)
                throw new BitwardenException("Malformed Bitwarden IPC handshake response.");

            var remotePublicKey = message[..PublicKeyLength];
            var tag = message[PublicKeyLength..];

            MixHash(remotePublicKey);

            using var remote = ECDiffieHellman.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = remotePublicKey[1..33], Y = remotePublicKey[33..] }
            });
            var sharedSecret = this.ephemeral.DeriveRawSecretAgreement(remote.PublicKey);
            Span<byte> mixedKeys = stackalloc byte[2 * KeyLength];
            Span<byte> transportKeys = stackalloc byte[2 * KeyLength];
            try
            {
                // MixKey, then verify the encrypted empty payload.
                Hkdf(this.chainingKey, sharedSecret, mixedKeys);
                using (var cipher = new AesGcm(mixedKeys[KeyLength..], TagLength))
                {
                    cipher.Decrypt(NoiseSession.Nonce(0), Array.Empty<byte>(), tag, Array.Empty<byte>(), this.hash);
                }

                Hkdf(mixedKeys[..KeyLength], [], transportKeys);
                return new NoiseSession(transportKeys[..KeyLength], transportKeys[KeyLength..]);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sharedSecret);
                CryptographicOperations.ZeroMemory(mixedKeys);
                CryptographicOperations.ZeroMemory(transportKeys);
            }
        }

        private void MixHash(byte[] data) => this.hash = SHA256.HashData([.. this.hash, .. data]);

        private static void Hkdf(ReadOnlySpan<byte> chainingKey, ReadOnlySpan<byte> input, Span<byte> output) =>
            HKDF.DeriveKey(HashAlgorithmName.SHA256, input, output, salt: chainingKey, info: []);

        public void Dispose() => this.ephemeral.Dispose();
    }

    /// <summary>
    /// Transport encryption. Unlike standard Noise, nonces are explicit and start at 1.
    /// </summary>
    private sealed class NoiseSession(ReadOnlySpan<byte> sendKey, ReadOnlySpan<byte> receiveKey) : IDisposable
    {
        private const int TagLength = 16;

        private readonly AesGcm sendCipher = new(sendKey, TagLength);
        private readonly AesGcm receiveCipher = new(receiveKey, TagLength);
        private ulong sendNonce;
        private ulong receiveNonce;

        public (byte[] Ciphertext, ulong Nonce) Encrypt(byte[] plaintext)
        {
            var nonce = ++this.sendNonce;
            var output = new byte[plaintext.Length + TagLength];
            this.sendCipher.Encrypt(Nonce(nonce), plaintext, output.AsSpan(0, plaintext.Length), output.AsSpan(plaintext.Length));
            return (output, nonce);
        }

        public SecretBytes Decrypt(byte[] message, ulong nonce)
        {
            if (nonce <= this.receiveNonce)
                throw new BitwardenException("Replayed Bitwarden IPC message.");
            if (message.Length < TagLength)
                throw new BitwardenException("Malformed Bitwarden IPC message.");

            var length = message.Length - TagLength;
            var plaintext = new SecretBytes(length);
            this.receiveCipher.Decrypt(Nonce(nonce), message.AsSpan(0, length), message.AsSpan(length), plaintext.Span);
            this.receiveNonce = nonce;
            return plaintext;
        }

        public static byte[] Nonce(ulong value)
        {
            var nonce = new byte[12];
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), value);
            return nonce;
        }

        public void Dispose()
        {
            this.sendCipher.Dispose();
            this.receiveCipher.Dispose();
        }
    }

    /// <summary>
    /// The small subset of CBOR used by the IPC frames.
    /// </summary>
    private static class Cbor
    {
        private const int UnsignedInteger = 0, ByteString = 2, TextString = 3, ArrayType = 4, MapType = 5;

        public static byte[] EncodeHandshakeStart(string cipherSuite, byte[] noiseFrame)
        {
            List<byte> output = [];
            WriteHeader(output, MapType, 1);
            WriteText(output, "HandshakeStart");
            WriteHeader(output, MapType, 2);
            WriteText(output, "ciphersuite");
            WriteText(output, cipherSuite);
            WriteText(output, "noise_frame");
            // Handshake bytes are an array of integers, not a byte string.
            WriteHeader(output, ArrayType, (ulong)noiseFrame.Length);
            foreach (var b in noiseFrame) WriteHeader(output, UnsignedInteger, b);
            return output.ToArray();
        }

        public static byte[] EncodeTransportFrame(byte[] payload, ulong nonce)
        {
            List<byte> output = [];
            WriteHeader(output, MapType, 1);
            WriteText(output, "TransportFrame");
            WriteHeader(output, MapType, 2);
            WriteText(output, "payload");
            WriteHeader(output, ByteString, (ulong)payload.Length);
            output.AddRange(payload);
            WriteText(output, "nonce");
            WriteHeader(output, UnsignedInteger, nonce);
            return output.ToArray();
        }

        /// <summary>
        /// Decodes to ulong, byte[], string, object[] or Dictionary&lt;string, object&gt;.
        /// </summary>
        public static object Decode(byte[] data)
        {
            ReadOnlySpan<byte> remaining = data;
            return Read(ref remaining);
        }

        public static byte[] ToBytes(object value) => value switch
        {
            byte[] bytes => bytes,
            object[] items => items.Select(item => checked((byte)(ulong)item)).ToArray(),
            _ => throw new BitwardenException("Malformed Bitwarden IPC frame.")
        };

        private static void WriteText(List<byte> output, string text)
        {
            var bytes = Encoding.UTF8.GetBytes(text);
            WriteHeader(output, TextString, (ulong)bytes.Length);
            output.AddRange(bytes);
        }

        private static void WriteHeader(List<byte> output, int majorType, ulong value)
        {
            var (info, size) = value switch
            {
                < 24 => ((int)value, 0),
                <= byte.MaxValue => (24, 1),
                <= ushort.MaxValue => (25, 2),
                <= uint.MaxValue => (26, 4),
                _ => (27, 8)
            };

            output.Add((byte)(majorType << 5 | info));
            for (var i = size - 1; i >= 0; i--) output.Add((byte)(value >> (8 * i)));
        }

        private static object Read(ref ReadOnlySpan<byte> data)
        {
            var initial = Take(ref data, 1)[0];
            var majorType = initial >> 5;
            var info = initial & 0x1F;

            if (info > 27) throw new BitwardenException("Unsupported CBOR in Bitwarden IPC frame.");

            ulong value = (ulong)info;
            if (info >= 24)
            {
                value = 0;
                foreach (var b in Take(ref data, 1 << (info - 24))) value = value << 8 | b;
            }

            switch (majorType)
            {
                case UnsignedInteger:
                    return value;
                case ByteString:
                    return Take(ref data, value).ToArray();
                case TextString:
                    return Encoding.UTF8.GetString(Take(ref data, value));
                case ArrayType:
                    List<object> items = [];
                    for (ulong i = 0; i < value; i++) items.Add(Read(ref data));
                    return items.ToArray();
                case MapType:
                    Dictionary<string, object> map = [];
                    for (ulong i = 0; i < value; i++)
                    {
                        var key = Read(ref data) as string
                            ?? throw new BitwardenException("Malformed Bitwarden IPC frame.");
                        map[key] = Read(ref data);
                    }
                    return map;
                default:
                    throw new BitwardenException("Unsupported CBOR in Bitwarden IPC frame.");
            }
        }

        private static ReadOnlySpan<byte> Take(ref ReadOnlySpan<byte> data, ulong count)
        {
            if (count > (ulong)data.Length) throw new BitwardenException("Truncated Bitwarden IPC frame.");

            var result = data[..(int)count];
            data = data[(int)count..];
            return result;
        }

        private static ReadOnlySpan<byte> Take(ref ReadOnlySpan<byte> data, int count) => Take(ref data, (ulong)count);
    }
}
