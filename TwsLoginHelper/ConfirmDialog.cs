using System.Runtime.InteropServices;

namespace TwsLoginHelperHost;

internal static class ConfirmDialog
{
    private const uint MB_YESNO = 0x0004;
    private const uint MB_ICONQUESTION = 0x0020;
    private const uint MB_DEFBUTTON2 = 0x0100;
    private const uint MB_SETFOREGROUND = 0x10000;
    private const uint MB_TOPMOST = 0x40000;
    private const int IDYES = 6;

    /// <summary>
    /// Shows a Yes/No dialog on top of other windows, with keyboard focus, and waits for the answer.
    /// No is the default button, since keys meant for another window can land here.
    /// Don't call this on the UI thread.
    /// </summary>
    public static bool Ask(string title, string message)
    {
        using var closed = new CancellationTokenSource();
        var focus = Task.Run(() => BringToFront(title, closed.Token));
        try
        {
            return MessageBox(IntPtr.Zero, message, title,
                MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST) == IDYES;
        }
        finally
        {
            closed.Cancel();
            focus.Wait();
        }
    }

    /// <summary>
    /// Windows doesn't let a background process take focus, and MB_SETFOREGROUND alone is subject to that.
    /// Sharing input state with the thread that has focus lifts the restriction.
    /// </summary>
    private static void BringToFront(string title, CancellationToken closed)
    {
        for (var i = 0; i < 20 && !closed.IsCancellationRequested; i++)
        {
            var dialog = FindWindow("#32770", title);
            if (dialog != IntPtr.Zero && IsWindowVisible(dialog))
            {
                var foreground = GetForegroundWindow();
                if (foreground == dialog) return;

                var thread = GetCurrentThreadId();
                var foregroundThread = GetWindowThreadProcessId(foreground, IntPtr.Zero);
                var attached = foregroundThread != 0 && AttachThreadInput(thread, foregroundThread, true);
                try
                {
                    BringWindowToTop(dialog);
                    SetForegroundWindow(dialog);
                }
                finally
                {
                    if (attached) AttachThreadInput(thread, foregroundThread, false);
                }
            }
            Thread.Sleep(100);
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBox(IntPtr owner, string text, string caption, uint type);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindow(string className, string windowName);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr window);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr window);

    [DllImport("user32.dll")]
    private static extern bool BringWindowToTop(IntPtr window);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, IntPtr processId);

    [DllImport("user32.dll")]
    private static extern bool AttachThreadInput(uint thread, uint attachTo, bool attach);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();
}
