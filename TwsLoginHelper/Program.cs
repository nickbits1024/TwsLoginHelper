namespace TwsLoginHelperHost;

using System;
using System.CommandLine;
using System.CommandLine.Invocation;

internal class Program
{
#if true
    static FakeConsoleWindow console;

    public static int Main(string[] args)
    {
        if (ProcessHardening.RelaunchWithoutDiagnostics(args, out var exitCode)) return exitCode;

        ProcessHardening.Apply();
        JavaAccessBridge.Initialize();

        var vaultIdOption = new Option<Guid>("--vault-id") { Description = "Bitwarden Vault ID", Required = true };

        // Passed by the tray process, which then supplies the login instead of Bitwarden.
        var channelOption = new Option<string[]>("--channel") { Arity = new ArgumentArity(2, 2), AllowMultipleArgumentsPerToken = true, Hidden = true };

        var loginCommand = new Command("--login", "Perform login immediately and exit")
        {
            vaultIdOption,
            channelOption
        };
        loginCommand.Validators.Add((result) =>
        {
            if (result.GetValue(vaultIdOption) == default)
            {
                result.AddError("--vault-id is required for --login");
            }
        });
        loginCommand.SetAction((result) =>
        {
            if (result.GetValue(channelOption) is [var inputHandle, var outputHandle])
            {
                using var client = new LoginChannel.Client(inputHandle, outputHandle);
                new TwsLoginHelper(client).Login();
            }
            else
            {
                // Nothing can unlock this session, so it always asks Bitwarden.
                using var session = CreateSession(result.GetRequiredValue(vaultIdOption), IntPtr.Zero);
                new TwsLoginHelper(session).Login();
            }
        });

        var rootCommand = new RootCommand("TWS Login Helper")
        {
            vaultIdOption,
            loginCommand
        };
        rootCommand.Validators.Add((result) =>
        {
            if (result.GetValue(vaultIdOption) == default)
            {
                result.AddError("--vault-id is required");
            }
        });
        rootCommand.SetAction((result) =>
        {
            // Only the long-running instance gets the console window; --login is transient.
            Program.console = new FakeConsoleWindow("TWS Login Helper");

            var vaultId = result.GetRequiredValue(vaultIdOption);

            var session = CreateSession(vaultId, Program.console.Handle);
            AppDomain.CurrentDomain.ProcessExit += (_, _) => session.Dispose();
            Program.console.Session = session;

            new LoginHost(session, vaultId).Run();
        });

        var result = rootCommand.Parse(args);

        return result.Invoke();
    }

    private static VaultSession CreateSession(Guid vaultId, IntPtr window) => new(
        new LoginProvider(vaultId).ReadLogin,
        message => WindowsHello.Verify(window, message),
        question => ConfirmDialog.Ask("TWS Login Helper", question),
        UnlockOptions.Load(),
        options => options.Save(),
        TimeProvider.System);
#else
    public static async Task Main(string[] args)
    {
        using var vault = new BitwardenVault();

        vault.Unlock();

        var login = vault.GetItem(args[1]);

        using var username = vault.GetLoginProperty(login, "username");
        using var password = vault.GetLoginProperty(login, "password");
        using var totpSecret = vault.GetLoginProperty(login, "totp");
        var totp = Totp.Generate(totpSecret.Span, DateTimeOffset.UtcNow);
    }
#endif
}
