namespace TwsLoginHelperHost;

/// <summary>
/// Decides where each TWS login comes from: the login kept in memory while unlocked, or a Bitwarden
/// prompt. Always starts locked, and nothing here is saved except <see cref="UnlockOptions"/>.
/// </summary>
/// <param name="readVault">Prompts for and reads the login from Bitwarden. Throws if that fails.</param>
/// <param name="verifyUser">Shows a Windows Hello prompt with the given message.</param>
/// <param name="confirm">Asks the given yes or no question.</param>
internal sealed class VaultSession : ILoginProvider, IDisposable
{
    /// <summary>
    /// The longest unlock: Wednesday through Friday of next week, which <see cref="AskToExtend"/> offers.
    /// </summary>
    public const int MaxDays = 10;

    // AskToExtend only asks when fewer days than this are left.
    private const int ExtendBelowDays = 7;

    // One TWS login asks for the password and then the app code, so the login is kept this long to
    // cover both with a single authorization.
    private static readonly TimeSpan LoginLifetime = TimeSpan.FromMinutes(5);

    private static readonly TimeSpan ExpiryCheckInterval = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan PremarketStart = new(1, 0, 0);
    private static readonly TimeSpan PremarketEnd = new(6, 30, 0);
    private static readonly TimeZoneInfo PacificTime = TimeZoneInfo.FindSystemTimeZoneById("Pacific Standard Time");

    private readonly Func<ProtectedLogin> readVault;
    private readonly Func<string, bool> verifyUser;
    private readonly Func<string, bool> confirm;
    private readonly Action<UnlockOptions> saveOptions;
    private readonly TimeProvider time;
    private readonly ITimer expiryTimer;

    private readonly Lock gate = new();
    private readonly SemaphoreSlim promptGate = new(1, 1); // one prompt on screen at a time

    // Everything below is guarded by gate.
    private UnlockOptions options;
    private ProtectedLogin unlocked;
    private DateOnly expiresOn;
    private DateTimeOffset unlockTime;
    private long unlockTimestamp;
    private DateOnly? lastUsedOn;
    private ProtectedLogin current; // the login in progress; can be the same object as unlocked
    private long currentTimestamp;
    private bool autoLoginCompleted; // the unlocked login was used, and got as far as the app code
    private bool askingToExtend;

    public VaultSession(
        Func<ProtectedLogin> readVault,
        Func<string, bool> verifyUser,
        Func<string, bool> confirm,
        UnlockOptions options,
        Action<UnlockOptions> saveOptions,
        TimeProvider time)
    {
        this.readVault = readVault;
        this.verifyUser = verifyUser;
        this.confirm = confirm;
        this.options = options;
        this.saveOptions = saveOptions;
        this.time = time;
        this.expiryTimer = time.CreateTimer(_ => { lock (this.gate) ClearExpired(); }, null, ExpiryCheckInterval, ExpiryCheckInterval);
    }

    public UnlockOptions Options
    {
        get { lock (this.gate) return this.options; }
    }

    /// <summary>Days left including today, or 0 when locked.</summary>
    public int DaysRemaining
    {
        get
        {
            lock (this.gate)
            {
                ClearExpired();
                return this.unlocked == null ? 0 : this.expiresOn.DayNumber - Today().DayNumber;
            }
        }
    }

    public DateOnly CurrentDate
    {
        get { lock (this.gate) return Today(); }
    }

    /// <summary>
    /// Names the last day of an unlock for a number of days, counting today. A weekday that comes up twice
    /// within <see cref="MaxDays"/> is "Next" the second time.
    /// </summary>
    public static string GetLastDayName(DateOnly today, int days) => days switch
    {
        1 => "Today",
        2 => "Tomorrow",
        _ => (days > 7 ? "Next " : "") + today.AddDays(days - 1).ToString("dddd")
    };

    /// <summary>The unlock lengths to offer, in days counting today. Leaves out those that end on a weekend.</summary>
    public static IEnumerable<int> GetDayChoices(DateOnly today) => Enumerable.Range(1, MaxDays)
        .Where(days => today.AddDays(days - 1).DayOfWeek is not (DayOfWeek.Saturday or DayOfWeek.Sunday));

    public void Lock()
    {
        lock (this.gate) Clear("Locked");
    }

    /// <summary>
    /// Keeps the login in memory for a number of calendar days, counting today. Windows Hello authorizes
    /// this when already unlocked; otherwise the Bitwarden prompt that reads the login does.
    /// </summary>
    public void UnlockFor(int days)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(days, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(days, MaxDays);

        // Set before prompting, so that the prompt names the right day even if it is answered after midnight.
        var lastDay = CurrentDate.AddDays(days - 1);
        Prompt(() => Unlock(lastDay));
    }

    /// <summary>
    /// After a login on Wednesday to Friday that used the unlocked login, offers to keep it unlocked through
    /// Friday of next week if few days are left. A login that Bitwarden prompted for doesn't count. Asks at
    /// most once a day, and Windows Hello has to authorize a yes. Waits for the answers, but logins keep
    /// working while the question is open.
    /// </summary>
    public void AskToExtend()
    {
        DateOnly friday;
        string question;

        lock (this.gate)
        {
            if (!this.autoLoginCompleted) return;
            this.autoLoginCompleted = false;

            var today = Today();
            if (this.askingToExtend ||
                today.DayOfWeek is not (DayOfWeek.Wednesday or DayOfWeek.Thursday or DayOfWeek.Friday) ||
                DaysRemaining is 0 or >= ExtendBelowDays ||
                this.options.AskedToExtendOn == today)
            {
                return;
            }

            friday = today.AddDays(DayOfWeek.Friday - today.DayOfWeek + 7);
            question = $"Keep the TWS login unlocked through {FormatDate(friday)}?\n\n" +
                $"It is now unlocked through {FormatDate(this.expiresOn.AddDays(-1))}.";

            this.options = this.options with { AskedToExtendOn = today };
            this.saveOptions(this.options);
            this.askingToExtend = true;
        }

        try
        {
            if (!this.confirm(question))
            {
                Console.WriteLine("Not extending the TWS login unlock");
                return;
            }

            this.promptGate.Wait();
            try
            {
                lock (this.gate)
                {
                    // The question can stay open for days, and the tray menu works in the meantime.
                    ClearExpired();
                    if (this.unlocked == null || this.expiresOn > friday)
                    {
                        Console.WriteLine("Not extending the TWS login unlock: it was locked or extended in the meantime");
                        return;
                    }
                }
                Unlock(friday);
            }
            finally
            {
                this.promptGate.Release();
            }
        }
        finally
        {
            lock (this.gate) this.askingToExtend = false;
        }
    }

    private static string FormatDate(DateOnly date) => date.ToString("dddd, MMMM d");

    /// <summary>Call with promptGate held.</summary>
    private void Unlock(DateOnly lastDay)
    {
        if (DaysRemaining > 0)
        {
            if (!this.verifyUser($"Keep the TWS login unlocked through {FormatDate(lastDay)}")) return;

            lock (this.gate)
            {
                ClearExpired();
                if (this.unlocked == null)
                {
                    Console.WriteLine("The TWS login was locked while waiting for Windows Hello");
                    return;
                }
                StartUnlock(lastDay);
            }
        }
        else
        {
            var login = this.readVault();
            lock (this.gate)
            {
                this.unlocked = login;
                StartUnlock(lastDay);
            }
        }

        Console.WriteLine($"TWS login unlocked through {FormatDate(lastDay)}");
    }

    public void TogglePremarketOnly() => ChangeOptions("Premarket only", o => o.PremarketOnly, (o, on) => o with { PremarketOnly = on });

    public void ToggleOnceADay() => ChangeOptions("Once a day", o => o.OnceADay, (o, on) => o with { OnceADay = on });

    /// <summary>
    /// Turning a limit on only makes things stricter, so it always works, even while a prompt is open.
    /// Turning one off needs Windows Hello.
    /// </summary>
    private void ChangeOptions(string name, Func<UnlockOptions, bool> get, Func<UnlockOptions, bool, UnlockOptions> set)
    {
        if (!get(Options))
        {
            Apply(true);
            return;
        }

        Prompt(() =>
        {
            if (this.verifyUser($"Turn off \"{name}\" for the TWS login")) Apply(false);
        });

        void Apply(bool on)
        {
            lock (this.gate)
            {
                this.options = set(this.options, on);
                this.saveOptions(this.options);
            }
            Console.WriteLine($"{name}: {(on ? "on" : "off")}");
        }
    }

    /// <summary>Runs a tray menu action that prompts, unless another prompt is already open.</summary>
    private void Prompt(Action action)
    {
        if (!this.promptGate.Wait(0))
        {
            Console.WriteLine("Answer the prompt that is already open first");
            return;
        }
        try
        {
            action();
        }
        finally
        {
            this.promptGate.Release();
        }
    }

    // ---------------- LOGIN ----------------

    public LoginDetails GetLogin() => UseLogin(login => login.RevealLogin());

    public char[] GetTotpCode() => UseLogin(login =>
    {
        var code = login.GenerateTotpCode();
        this.autoLoginCompleted = login == this.unlocked;
        return code;
    });

    /// <summary>Forgets the login in progress. The unlocked login is kept.</summary>
    public void EndLogin()
    {
        lock (this.gate) ClearCurrent();
    }

    /// <param name="use">Called with gate held.</param>
    private T UseLogin<T>(Func<ProtectedLogin, T> use) where T : class
    {
        try
        {
            if (TryUseLogin(use, out var result)) return result;

            this.promptGate.Wait();
            try
            {
                // The prompt we waited for may have unlocked it.
                if (TryUseLogin(use, out result)) return result;

                var login = this.readVault();
                lock (this.gate)
                {
                    SetCurrent(login);
                    return use(login);
                }
            }
            finally
            {
                this.promptGate.Release();
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Bitwarden error: {ex}");
            Thread.Sleep(5000);
            return null;
        }
    }

    private bool TryUseLogin<T>(Func<ProtectedLogin, T> use, out T result)
    {
        lock (this.gate)
        {
            ClearExpired();

            if (this.current == null && this.unlocked != null)
            {
                if (this.options.PremarketOnly && !IsPremarket())
                {
                    Console.WriteLine("Premarket only: outside Mon-Fri 1:00-6:30 AM Pacific, asking Bitwarden");
                }
                else if (this.options.OnceADay && this.lastUsedOn == Today())
                {
                    Console.WriteLine("Once a day: already used today, asking Bitwarden");
                }
                else
                {
                    Console.WriteLine("Using the unlocked TWS login");
                    this.lastUsedOn = Today();
                    SetCurrent(this.unlocked);
                }
            }

            result = this.current == null ? default : use(this.current);
            return this.current != null;
        }
    }

    // ---------------- STATE, call with gate held ----------------

    private void StartUnlock(DateOnly lastDay)
    {
        this.unlockTime = this.time.GetUtcNow();
        this.unlockTimestamp = this.time.GetTimestamp();
        this.expiresOn = lastDay.AddDays(1);
    }

    private void SetCurrent(ProtectedLogin login)
    {
        ClearCurrent();
        this.current = login;
        this.currentTimestamp = this.time.GetTimestamp();
    }

    private void ClearExpired()
    {
        if (this.unlocked != null && Today() >= this.expiresOn) Clear("Unlock expired, locked");
        if (this.current != null && this.time.GetElapsedTime(this.currentTimestamp) >= LoginLifetime) ClearCurrent();
    }

    private void ClearCurrent()
    {
        if (this.current != this.unlocked) this.current?.Dispose();
        this.current = null;
    }

    private void Clear(string reason)
    {
        if (this.unlocked != null) Console.WriteLine(reason);

        ClearCurrent();
        this.unlocked?.Dispose();
        this.unlocked = null;
    }

    /// <summary>
    /// The clock, except that setting it back doesn't extend an unlock.
    /// </summary>
    private DateTimeOffset Now()
    {
        var now = this.time.GetUtcNow();
        if (this.unlocked == null) return now;

        var earliest = this.unlockTime + this.time.GetElapsedTime(this.unlockTimestamp);
        return now > earliest ? now : earliest;
    }

    private DateOnly Today() => DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(Now(), this.time.LocalTimeZone).DateTime);

    private bool IsPremarket()
    {
        var now = TimeZoneInfo.ConvertTime(Now(), PacificTime);
        return now.DayOfWeek is not (DayOfWeek.Saturday or DayOfWeek.Sunday) &&
            now.TimeOfDay >= PremarketStart && now.TimeOfDay < PremarketEnd;
    }

    public void Dispose()
    {
        this.expiryTimer.Dispose();
        Lock();
    }
}
