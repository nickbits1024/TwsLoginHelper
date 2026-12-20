using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;

namespace TwsLoginHelperHost;

/// <summary>
/// The requests the --login child sends to the tray process, which keeps the login. The child gets the
/// username and password only while it types them, and never gets the TOTP secret, only a code.
/// </summary>
internal static class LoginChannel
{
    private const byte GetLogin = 1;
    private const byte GetTotpCode = 2;

    private const byte Unavailable = 0;
    private const byte Available = 1;

    private const int HeaderLength = 1 + sizeof(ushort);

    /// <summary>Answers requests until the child closes its end of the pipe.</summary>
    public static void Serve(SecureChannel channel, ILoginProvider loginProvider)
    {
        while (true)
        {
            using var request = channel.Receive();
            if (request == null) return;

            using var response = (request.Length == 1 ? request.Span[0] : 0) switch
            {
                GetLogin => EncodeLogin(loginProvider.GetLogin()),
                GetTotpCode => EncodeTotpCode(loginProvider.GetTotpCode()),
                _ => throw new InvalidDataException("Unknown login channel request.")
            };
            channel.Send(response.Span);
        }
    }

    // Response: status, username length in bytes, username, password. Both are UTF-16, not terminated.
    private static SecretBytes EncodeLogin(LoginDetails login)
    {
        if (login == null) return new SecretBytes(1);

        using (login)
        {
            var username = AsBytes(login.Username);
            var password = AsBytes(login.Password);

            var response = new SecretBytes(HeaderLength + username.Length + password.Length);
            response.Span[0] = Available;
            BinaryPrimitives.WriteUInt16LittleEndian(response.Span[1..], checked((ushort)username.Length));
            username.CopyTo(response.Span[HeaderLength..]);
            password.CopyTo(response.Span[(HeaderLength + username.Length)..]);
            return response;
        }
    }

    private static SecretBytes EncodeTotpCode(char[] code)
    {
        if (code == null) return new SecretBytes(1);

        var bytes = AsBytes(code);
        var response = new SecretBytes(1 + bytes.Length);
        response.Span[0] = Available;
        bytes.CopyTo(response.Span[1..]);
        LoginDetails.Wipe(code);
        return response;
    }

    private static Span<byte> AsBytes(char[] nullTerminated) => MemoryMarshal.AsBytes(nullTerminated.AsSpan(0, nullTerminated.Length - 1));

    private static char[] ToNullTerminatedChars(ReadOnlySpan<byte> utf16)
    {
        var source = MemoryMarshal.Cast<byte, char>(utf16);
        var chars = SecretBytes.AllocateChars(source.Length + 1);
        source.CopyTo(chars);
        return chars;
    }

    /// <summary>The child's end.</summary>
    public sealed class Client : ILoginProvider, IDisposable
    {
        private readonly AnonymousPipeClientStream input;
        private readonly AnonymousPipeClientStream output;
        private readonly SecureChannel channel;

        public Client(string inputHandle, string outputHandle)
        {
            this.input = new AnonymousPipeClientStream(PipeDirection.In, inputHandle);
            this.output = new AnonymousPipeClientStream(PipeDirection.Out, outputHandle);
            this.channel = SecureChannel.Connect(this.input, this.output, isParent: false);
        }

        public LoginDetails GetLogin()
        {
            using var response = Request(LoginChannel.GetLogin);
            if (response.Span[0] != Available) return null;

            var usernameLength = BinaryPrimitives.ReadUInt16LittleEndian(response.Span[1..]);
            var text = response.Span[HeaderLength..];
            return new LoginDetails(ToNullTerminatedChars(text[..usernameLength]), ToNullTerminatedChars(text[usernameLength..]));
        }

        public char[] GetTotpCode()
        {
            using var response = Request(LoginChannel.GetTotpCode);
            return response.Span[0] == Available ? ToNullTerminatedChars(response.Span[1..]) : null;
        }

        private SecretBytes Request(byte request)
        {
            this.channel.Send([request]);
            return this.channel.Receive() ?? throw new EndOfStreamException("The TWS Login Helper tray process has exited.");
        }

        public void Dispose()
        {
            this.channel.Dispose();
            this.input.Dispose();
            this.output.Dispose();
        }
    }
}
