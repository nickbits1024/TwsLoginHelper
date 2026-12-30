using System.Diagnostics;
using System.IO.Pipes;
using System.Text;

namespace TwsLoginHelperHost;

/// <summary>
/// Waits for TWS to show its login window, and runs a --login child process to fill it in.
/// </summary>
internal sealed class LoginHost(VaultSession session, Guid vaultId)
{
    public void Run()
    {
        while (true)
        {
            Console.WriteLine("Waiting for TWS Login window...");
            TwsLoginHelper.WaitForLoginWindow();

            try
            {
                if (Debugger.IsAttached)
                    new TwsLoginHelper(session).Login();
                else
                    RunLoginProcess();
            }
            finally
            {
                session.EndLogin();
            }

            // In the background, so an unanswered question doesn't hold up the next login.
            Task.Run(AskToExtend);

            Console.WriteLine("Waiting for TWS to exit...");

            while (Process.GetProcessesByName("tws").Length > 0)
            {
                Thread.Sleep(5000);
            }
        }
    }

    private void AskToExtend()
    {
        try
        {
            session.AskToExtend();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Could not extend the unlock: {ex}");
        }
    }

    private void RunLoginProcess()
    {
        using var process = new Process();

        using (var toChild = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable))
        using (var fromChild = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable))
        {
            // The login child is a GUI-subsystem process with no window of its own, so capture its
            // stdout/stderr and forward each line to our console window.
            process.StartInfo = new ProcessStartInfo(ProcessHardening.ExePath)
            {
                ArgumentList =
                {
                    "--login",
                    "--vault-id", vaultId.ToString(),
                    "--channel", toChild.GetClientHandleAsString(), fromChild.GetClientHandleAsString()
                },
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            process.OutputDataReceived += (_, e) => { if (e.Data != null) Console.WriteLine(e.Data); };
            process.ErrorDataReceived += (_, e) => { if (e.Data != null) Console.Error.WriteLine(e.Data); };

            process.Start();
            toChild.DisposeLocalCopyOfClientHandle();
            fromChild.DisposeLocalCopyOfClientHandle();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            try
            {
                using var channel = SecureChannel.Connect(fromChild, toChild, isParent: true);
                LoginChannel.Serve(channel, session);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Login channel error: {ex}");
            }
        }

        // The pipes are closed by now, so a child that still wants something from us fails instead of
        // waiting forever. The parameterless overload also waits for the redirected streams to drain.
        process.WaitForExit();

        Console.WriteLine($"Login process exited with code {process.ExitCode}");
    }
}
