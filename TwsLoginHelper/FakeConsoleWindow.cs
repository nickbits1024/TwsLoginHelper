using System;
using System.Runtime.InteropServices;
using System.Threading;
using TwsLoginHelperHost;

internal sealed class FakeConsoleWindow
{
    private Thread uiThread;
    private IntPtr hwnd;
    private IntPtr edit;
    private IntPtr trayMenu;
    private IntPtr unlockMenu;
    private uint taskbarRestartMsg;
    private AutoResetEvent readyEvent = new(initialState: false);

    private const int WM_USER = 0x0400;
    private const int WM_TRAYICON = WM_USER + 1;
    private const int WM_APPENDTEXT = WM_USER + 2;
    private const int WM_SMOOTHSCROLL = WM_USER + 3;
    private const int NIF_MESSAGE = 0x00000001;
    private const int NIF_ICON = 0x00000002;
    private const int NIF_TIP = 0x00000004;


    private const int ID_SHOW = 1001;
    private const int ID_HIDE = 1002;
    private const int ID_EXIT = 1003;
    private const int ID_LOCK = 1004;
    private const int ID_PREMARKET_ONLY = 1005;
    private const int ID_ONCE_A_DAY = 1006;
    private const int ID_UNLOCK_DAYS = 1100; // plus the number of days

    private const uint MF_STRING = 0x0000;
    private const uint MF_GRAYED = 0x0001;
    private const uint MF_CHECKED = 0x0008;
    private const uint MF_POPUP = 0x0010;
    private const uint MF_SEPARATOR = 0x0800;

    private const int TIMER_SCROLL = 1;

    private const int AppIconResourceId = 32512;

    private IntPtr iconLarge;
    private IntPtr iconSmall;
    private string name;
    private WNDPROC wndProc;

    public FakeConsoleWindow(string name)
    {
        this.name = name;
        this.wndProc = new WNDPROC(WndProc);

        this.uiThread = new Thread(this.UIThread);
        this.uiThread.SetApartmentState(ApartmentState.STA);
        this.uiThread.IsBackground = true;
        this.uiThread.Start();
        this.readyEvent.WaitOne();
    }

    public IntPtr Handle => this.hwnd;

    /// <summary>
    /// The session that the Lock and Unlock menu items control. They are unavailable until this is set.
    /// </summary>
    public VaultSession Session { get; set; }

    public void Write(string text)
    {
        if (this.hwnd == IntPtr.Zero)
            return;

        IntPtr str = Marshal.StringToHGlobalUni(text);
        SendMessage(this.hwnd, WM_APPENDTEXT, IntPtr.Zero, str); // the window procedure frees str
    }

    public void WriteLine(string text)
    {
        if (this.hwnd == IntPtr.Zero)
            return;

        IntPtr str = Marshal.StringToHGlobalUni(text + "\r\n");
        PostMessage(this.hwnd, WM_APPENDTEXT, IntPtr.Zero, str);
    }

    // ---------------- UI THREAD ----------------

    private void UIThread()
    {
        string className = "FakeConsoleWindowClass";

        WNDCLASSEX wc = new WNDCLASSEX();
        wc.cbSize = (uint)Marshal.SizeOf(typeof(WNDCLASSEX));
        wc.style = 0x0003; // CS_HREDRAW | CS_VREDRAW
        wc.lpfnWndProc = Marshal.GetFunctionPointerForDelegate(this.wndProc);
        wc.hInstance = GetModuleHandle(null);
        wc.hCursor = LoadCursor(IntPtr.Zero, (IntPtr)32512); // IDC_ARROW
        this.iconLarge = LoadAppIcon(small: false);
        this.iconSmall = LoadAppIcon(small: true);
        wc.hIcon = this.iconLarge;
        wc.hIconSm = this.iconSmall;
        wc.hbrBackground = (IntPtr)(1 + 1); // COLOR_WINDOW
        wc.lpszClassName = className;

        RegisterClassEx(ref wc);

        this.hwnd = CreateWindowEx(
            0,
            className,
            name,
            0xCF0000, // WS_OVERLAPPEDWINDOW
            int.MinValue, int.MinValue, 1920, 1080,
            IntPtr.Zero,
            IntPtr.Zero,
            wc.hInstance,
            IntPtr.Zero);

        this.taskbarRestartMsg = RegisterWindowMessage("TaskbarCreated");

        this.CreateEditControl();
        this.CreateTrayIcon();
        this.CreateTrayMenu();

        ShowWindow(this.hwnd, 0); // hidden initially

        var writer = new FakeConsoleWriter(this);

        Console.SetOut(writer);
        Console.SetError(writer);

        this.readyEvent.Set();

        MSG msg;
        while (GetMessage(out msg, IntPtr.Zero, 0, 0) > 0)
        {
            TranslateMessage(ref msg);
            DispatchMessage(ref msg);
        }
    }

    // ---------------- WINDOW PROCEDURE ----------------

    private IntPtr WndProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        if (msg == WM_TRAYICON)
        {
            if ((int)lParam == 0x205) // WM_RBUTTONUP
                this.ShowTrayMenu();
            else if ((int)lParam == 0x201) // WM_LBUTTONDOWN
                this.ToggleWindowVisibility();
        }
        else if (msg == this.taskbarRestartMsg)
        {
            this.CreateTrayIcon();
        }
        else if (msg == WM_APPENDTEXT)
        {
            string s = Marshal.PtrToStringUni(lParam);
            this.AppendText(s);
            Marshal.FreeHGlobal(lParam);
        }
        else if (msg == 0x0111) // WM_COMMAND
        {
            int cmd = (int)wParam;

            if (cmd == ID_SHOW)
                ShowWindow(this.hwnd, 5);
            else if (cmd == ID_HIDE)
                ShowWindow(this.hwnd, 0);
            else if (cmd == ID_EXIT)
            {
                PostQuitMessage(0);
                Environment.Exit(0);
            }
            else if (this.Session is { } session)
            {
                if (cmd == ID_LOCK)
                    session.Lock();
                else if (cmd == ID_PREMARKET_ONLY)
                    RunInBackground(session.TogglePremarketOnly);
                else if (cmd == ID_ONCE_A_DAY)
                    RunInBackground(session.ToggleOnceADay);
                else if (cmd > ID_UNLOCK_DAYS && cmd <= ID_UNLOCK_DAYS + VaultSession.MaxDays)
                    RunInBackground(() => session.UnlockFor(cmd - ID_UNLOCK_DAYS));
            }
        }
        else if (msg == 0x0005) // WM_SIZE
        {
            this.ResizeEditControl();
        }
        else if (msg == 0x0138) // WM_CTLCOLORSTATIC
        {
            IntPtr hdc = wParam;
            SetTextColor(hdc, 0x00FFFFFF); // white
            SetBkColor(hdc, 0x00000000);   // black
            return GetStockObject(0x0004); // BLACK_BRUSH
        }
        else if (msg == 0x0113) // WM_TIMER
        {
            if ((int)wParam == TIMER_SCROLL)
                this.SmoothScrollTick();
        }
        else if (msg == 0x0010) // WM_CLOSE
        {
            ShowWindow(this.hwnd, 0);
            return IntPtr.Zero;
        }

        return DefWindowProc(hwnd, msg, wParam, lParam);
    }

    // ---------------- EDIT CONTROL ----------------

    private void CreateEditControl()
    {

        this.edit = CreateWindowEx(
            0,
            "EDIT",
            "",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_LEFT | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            0, 0, 1920, 1080,
            this.hwnd,
            IntPtr.Zero,
            GetModuleHandle(null),
            IntPtr.Zero);
        // Font: Consolas
        IntPtr hFont = CreateFont(
            -16, 0, 0, 0, 400, 0, 0, 0,
            0, 0, 0, 0, 0,
            "Consolas");

        SendMessage(this.edit, 0x0030, hFont, 0); // WM_SETFONT
    }

    private void ResizeEditControl()
    {
        RECT r;
        GetClientRect(this.hwnd, out r);
        MoveWindow(this.edit, 0, 0, r.right - r.left, r.bottom - r.top, true);
    }

    private void AppendText(string text)
    {
        SendMessage(this.edit, 0x00B1, (IntPtr)int.MaxValue, (IntPtr)int.MaxValue); // EM_SETSEL
        SendMessage(this.edit, 0x00C2, IntPtr.Zero, text); // EM_REPLACESEL

        this.StartSmoothScroll();
    }

    // ---------------- SMOOTH SCROLLING ----------------

    private void StartSmoothScroll()
    {
        SetTimer(this.hwnd, TIMER_SCROLL, 16, IntPtr.Zero); // ~60 FPS
    }

    private void SmoothScrollTick()
    {
        int maxLines = (int)SendMessage(this.edit, 0x00CE, IntPtr.Zero, IntPtr.Zero); // EM_GETLINECOUNT
        int firstVisible = (int)SendMessage(this.edit, 0x00CE - 1, IntPtr.Zero, IntPtr.Zero); // EM_GETFIRSTVISIBLELINE

        if (firstVisible >= maxLines - 1)
        {
            KillTimer(this.hwnd, TIMER_SCROLL);
            return;
        }

        SendMessage(this.edit, 0x00B6, IntPtr.Zero, (IntPtr)1); // EM_LINESCROLL
    }

    // ---------------- TRAY ICON ----------------

    private void CreateTrayIcon()
    {
        NOTIFYICONDATA data = new NOTIFYICONDATA();
        data.cbSize = Marshal.SizeOf(typeof(NOTIFYICONDATA));
        data.hWnd = this.hwnd;
        data.uID = 1;
        data.uFlags = NIF_MESSAGE | NIF_TIP | NIF_ICON;
        data.uCallbackMessage = WM_TRAYICON;
        data.hIcon = this.iconSmall;
        data.szTip = this.name;

        Shell_NotifyIcon(0x0, ref data); // NIM_ADD
    }

    /// <summary>
    /// Loads app.ico (embedded via ApplicationIcon as icon group 32512 in the exe) at the
    /// system's large or small icon size, falling back to the stock application icon.
    /// </summary>
    private static IntPtr LoadAppIcon(bool small)
    {
        int cx = GetSystemMetrics(small ? 49 : 11); // SM_CXSMICON : SM_CXICON
        int cy = GetSystemMetrics(small ? 50 : 12); // SM_CYSMICON : SM_CYICON

        IntPtr icon = LoadImage(GetModuleHandle(null), (IntPtr)AppIconResourceId, 1 /* IMAGE_ICON */, cx, cy, 0x8000 /* LR_SHARED */);

        return icon != IntPtr.Zero ? icon : LoadIcon(IntPtr.Zero, (IntPtr)0x7F00); // IDI_APPLICATION
    }

    private void ToggleWindowVisibility()
    {
        int style = GetWindowLong(this.hwnd, -16);
        bool visible = (style & 0x10000000) != 0; // WS_VISIBLE

        if (visible)
            ShowWindow(this.hwnd, 0);
        else
            ShowWindow(this.hwnd, 5);
    }

    // ---------------- TRAY MENU ----------------

    private void CreateTrayMenu()
    {
        this.trayMenu = CreatePopupMenu();
        AppendMenu(this.trayMenu, MF_STRING, ID_SHOW, "Show");
        AppendMenu(this.trayMenu, MF_STRING, ID_HIDE, "Hide");
        AppendMenu(this.trayMenu, MF_SEPARATOR, 0, null);
        AppendMenu(this.trayMenu, MF_STRING, ID_LOCK, "Lock");

        this.unlockMenu = CreatePopupMenu();
        AppendMenu(this.unlockMenu, MF_STRING, ID_PREMARKET_ONLY, "Premarket only");
        AppendMenu(this.unlockMenu, MF_STRING, ID_ONCE_A_DAY, "Once a day");
        AppendMenu(this.unlockMenu, MF_SEPARATOR, 0, null);
        for (int days = 1; days <= VaultSession.MaxDays; days++)
            AppendMenu(this.unlockMenu, MF_STRING, ID_UNLOCK_DAYS + days, ""); // UpdateTrayMenu names the day
        AppendMenu(this.trayMenu, MF_POPUP, this.unlockMenu, "Unlock");

        AppendMenu(this.trayMenu, MF_SEPARATOR, 0, null);
        AppendMenu(this.trayMenu, MF_STRING, ID_EXIT, "Exit");
    }

    private void UpdateTrayMenu()
    {
        UnlockOptions options = this.Session?.Options ?? new UnlockOptions(PremarketOnly: false, OnceADay: false);
        int daysRemaining = this.Session?.DaysRemaining ?? 0;
        DateOnly today = this.Session?.CurrentDate ?? DateOnly.FromDateTime(DateTime.Now);

        EnableMenuItem(this.trayMenu, ID_LOCK, daysRemaining > 0 ? MF_STRING : MF_GRAYED);
        CheckMenuItem(this.unlockMenu, ID_PREMARKET_ONLY, options.PremarketOnly ? MF_CHECKED : MF_STRING);
        CheckMenuItem(this.unlockMenu, ID_ONCE_A_DAY, options.OnceADay ? MF_CHECKED : MF_STRING);
        for (int days = 1; days <= VaultSession.MaxDays; days++)
        {
            ModifyMenu(this.unlockMenu, (uint)(ID_UNLOCK_DAYS + days), days == daysRemaining ? MF_CHECKED : MF_STRING,
                ID_UNLOCK_DAYS + days, VaultSession.GetLastDayName(today, days));
        }
    }

    /// <summary>
    /// Runs a menu action that waits for a prompt, so that the window stays responsive.
    /// </summary>
    private static void RunInBackground(Action action)
    {
        Task.Run(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error: {ex}");
            }
        });
    }

    private void ShowTrayMenu()
    {
        POINT pt;
        GetCursorPos(out pt);

        UpdateTrayMenu();
        SetForegroundWindow(this.hwnd);

        TrackPopupMenu(
            this.trayMenu,
            0,
            pt.x,
            pt.y,
            0,
            this.hwnd,
            IntPtr.Zero);
    }

    const int WS_CHILD = 0x40000000;
    const int WS_VISIBLE = 0x10000000;
    const int WS_VSCROLL = 0x00200000;
    const int ES_LEFT = 0x0000;
    const int ES_MULTILINE = 0x0004;
    const int ES_AUTOVSCROLL = 0x0040;
    const int ES_READONLY = 0x0800;

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetModuleHandle(string lpModuleName);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern IntPtr LoadIcon(IntPtr hInstance, IntPtr lpIconName);

    [DllImport("user32.dll")]
    private static extern IntPtr LoadImage(IntPtr hInst, IntPtr name, uint type, int cx, int cy, uint fuLoad);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll")]
    private static extern IntPtr LoadCursor(IntPtr hInstance, IntPtr lpCursorName);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern bool Shell_NotifyIcon(uint dwMessage, ref NOTIFYICONDATA lpData);

    [DllImport("user32.dll")]
    private static extern int GetWindowLong(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, string lParam);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern ushort RegisterClassEx(ref WNDCLASSEX lpwcx);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateWindowEx(
        uint dwExStyle, string lpClassName, string lpWindowName,
        uint dwStyle, int x, int y, int nWidth, int nHeight,
        IntPtr hWndParent, IntPtr hMenu, IntPtr hInstance, IntPtr lpParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr DefWindowProc(IntPtr hWnd, uint uMsg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool TranslateMessage(ref MSG lpMsg);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr DispatchMessage(ref MSG lpMsg);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern sbyte GetMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterWindowMessage(string lpString);

    [DllImport("user32.dll")]
    private static extern bool GetClientRect(IntPtr hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    private static extern bool MoveWindow(IntPtr hWnd, int X, int Y, int nWidth, int nHeight, bool bRepaint);

    [DllImport("user32.dll")]
    private static extern IntPtr CreatePopupMenu();

    [DllImport("user32.dll")]
    private static extern bool AppendMenu(IntPtr hMenu, uint uFlags, IntPtr uIDNewItem, string lpNewItem);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool ModifyMenu(IntPtr hMenu, uint uPosition, uint uFlags, IntPtr uIDNewItem, string lpNewItem);

    [DllImport("user32.dll")]
    private static extern int EnableMenuItem(IntPtr hMenu, uint uIDEnableItem, uint uEnable);

    [DllImport("user32.dll")]
    private static extern uint CheckMenuItem(IntPtr hMenu, uint uIDCheckItem, uint uCheck);

    [DllImport("user32.dll")]
    private static extern bool TrackPopupMenu(IntPtr hMenu, uint uFlags, int x, int y, int nReserved, IntPtr hWnd, IntPtr prcRect);

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool SetTimer(IntPtr hWnd, int nIDEvent, int uElapse, IntPtr lpTimerFunc);

    [DllImport("user32.dll")]
    private static extern bool KillTimer(IntPtr hWnd, int uIDEvent);

    [DllImport("gdi32.dll")]
    private static extern uint SetTextColor(IntPtr hdc, uint color);

    [DllImport("gdi32.dll")]
    private static extern uint SetBkColor(IntPtr hdc, uint color);

    [DllImport("gdi32.dll", CharSet = CharSet.Auto)]
    private static extern IntPtr CreateFont(
        int nHeight, int nWidth, int nEscapement, int nOrientation,
        int fnWeight, uint fdwItalic, uint fdwUnderline, uint fdwStrikeOut,
        uint fdwCharSet, uint fdwOutputPrecision, uint fdwClipPrecision,
        uint fdwQuality, uint fdwPitchAndFamily, string lpFaceName);

    [DllImport("user32.dll")]
    private static extern void PostQuitMessage(int nExitCode);

    [DllImport("gdi32.dll")]
    private static extern IntPtr GetStockObject(int fnObject);

    // ---------------- Structs ----------------

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int pt_x;
        public int pt_y;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WNDCLASSEX
    {
        public uint cbSize;
        public uint style;
        public IntPtr lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string lpszMenuName;
        public string lpszClassName;
        public IntPtr hIconSm;
    }

    private delegate IntPtr WNDPROC(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct NOTIFYICONDATA
    {
        public int cbSize;
        public IntPtr hWnd;
        public int uID;
        public int uFlags;
        public int uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public int dwState;
        public int dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public int uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public int dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT { public int x; public int y; }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int left, top, right, bottom; }
}
