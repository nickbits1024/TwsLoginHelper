using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace TwsLoginHelperHost;

/// <summary>
/// Makes it harder for other programs to read this process's memory while it holds secrets. This stops
/// ordinary programs run by the same user; it can't stop an administrator.
/// </summary>
internal static class ProcessHardening
{
    private const uint DaclSecurityInformation = 0x00000004;
    private const uint ProtectedDaclSecurityInformation = 0x80000000;
    private const uint WerFaultReportingFlagNoHeap = 1;

    private const string DiagnosticsVariable = "DOTNET_EnableDiagnostics";

    public static string ExePath => Path.ChangeExtension(Assembly.GetEntryAssembly().Location, ".exe");

    /// <summary>
    /// The .NET runtime opens a named pipe through which any program run by the same user can trace this
    /// process or load a profiler DLL into it. That can only be turned off by an environment variable that
    /// is set before the runtime starts, so this runs the program again with it set, and waits for it.
    /// Login child processes inherit the variable.
    /// </summary>
    /// <returns>False if the variable is already set, and this process should carry on.</returns>
    public static bool RelaunchWithoutDiagnostics(string[] args, out int exitCode)
    {
        exitCode = 0;
#if DEBUG
        return false;
#else
        if (Debugger.IsAttached || Environment.GetEnvironmentVariable(DiagnosticsVariable) == "0") return false;

        var startInfo = new ProcessStartInfo(ExePath, args) { UseShellExecute = false };
        startInfo.Environment[DiagnosticsVariable] = "0";

        using var process = Process.Start(startInfo);
        process.WaitForExit();
        exitCode = process.ExitCode;
        return true;
#endif
    }

    public static void Apply()
    {
        // Leave the heap out of crash reports.
        WerSetFlags(WerFaultReportingFlagNoHeap);

        // The debugger needs the access that is removed below.
        if (Debugger.IsAttached) return;

        try
        {
            RestrictProcessAccess();
        }
        catch (Win32Exception ex)
        {
            Console.WriteLine($"Could not restrict access to the process: {ex.Message}");
        }
    }

    /// <summary>
    /// Other processes may only query basic information, wait, and terminate. In particular they can't
    /// read memory, duplicate handles or inject threads. The OWNER RIGHTS entry stops the user, who owns
    /// the process, from simply granting the access back.
    /// </summary>
    private static void RestrictProcessAccess()
    {
        // PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE
        const string access = "0x101001";
        using var identity = WindowsIdentity.GetCurrent();
        var sddl = $"D:P(A;;{access};;;{identity.User})(A;;{access};;;SY)(A;;{access};;;BA)(A;;RC;;;OW)";

        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out var descriptor, IntPtr.Zero))
            throw new Win32Exception();

        try
        {
            if (!SetKernelObjectSecurity(GetCurrentProcess(), DaclSecurityInformation | ProtectedDaclSecurityInformation, descriptor))
                throw new Win32Exception();
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    [DllImport("kernel32.dll")]
    private static extern int WerSetFlags(uint flags);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetKernelObjectSecurity(IntPtr handle, uint securityInformation, IntPtr securityDescriptor);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW")]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl, uint revision, out IntPtr descriptor, IntPtr size);
}
