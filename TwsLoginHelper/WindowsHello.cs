using System.Runtime.InteropServices;
using Windows.Security.Credentials.UI;

namespace TwsLoginHelperHost;

internal static class WindowsHello
{
    /// <summary>
    /// Shows a Windows Hello prompt and waits for the answer. Returns false if it was not approved, or if
    /// Windows Hello is unavailable. Don't call this on the UI thread.
    /// </summary>
    public static bool Verify(IntPtr ownerWindow, string message, CancellationToken cancellationToken = default)
    {
        var availability = UserConsentVerifier.CheckAvailabilityAsync().AsTask().GetAwaiter().GetResult();
        if (availability != UserConsentVerifierAvailability.Available)
        {
            Console.WriteLine($"Windows Hello is unavailable: {availability}");
            return false;
        }

        var prompt = UserConsentVerifierInterop.RequestVerificationForWindowAsync(ownerWindow, message).AsTask(cancellationToken);
        BringPromptToFront(prompt);

        var result = prompt.GetAwaiter().GetResult();
        if (result != UserConsentVerificationResult.Verified) Console.WriteLine($"Windows Hello: {result}");

        return result == UserConsentVerificationResult.Verified;
    }

    /// <summary>
    /// The prompt belongs to another process and can open behind other windows when our own window is hidden.
    /// </summary>
    private static void BringPromptToFront(Task prompt)
    {
        for (var i = 0; i < 20 && !prompt.IsCompleted; i++)
        {
            var window = FindWindow("Credential Dialog Xaml Host", null);
            if (window != IntPtr.Zero)
            {
                SetForegroundWindow(window);
                return;
            }
            Thread.Sleep(100);
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindow(string className, string windowName);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr window);
}
