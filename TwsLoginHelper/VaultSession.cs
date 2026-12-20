namespace TwsLoginHelperHost;

/// <summary>
/// Decides where each TWS login comes from: the login kept in memory while unlocked, or a Bitwarden
/// prompt. Always starts locked, and nothing here is saved except <see cref="UnlockOptions"/>.
/// </summary>
/// <param name="readVault">Prompts for and reads the login from Bitwarden. Throws if that fails.</param>
/// <param name="verifyUser">Shows a Windows Hello prompt with the given message.</param>
internal sealed class VaultSession : ILoginProvider, IDisposable
{
    public const int MaxDays = 7;

    // One TWS login asks for the password and then the app code, so the login is kept this long to
    // cover both with a single authorization.
    private static readonly TimeSpan LoginLifetime = TimeSpan.FromMinutes(5);

    private static readonly TimeSpan ExpiryCheckInterval = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan PremarketStart = new(1, 0, 0);
    private static readonly TimeSpan PremarketEnd = new(6, 30, 0);
    private static readonly TimeZoneInfo PacificTime = TimeZoneInfo.FindSystemTimeZoneById("Pacific Standard Time");

    private readonly Func<ProtectedLogin> readVault;
    private readonly Func<string, bool> verifyUser;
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

    public VaultSession(
        Func<ProtectedLogin> readVault,
        Func<string, bool> verifyUser,
        UnlockOptions options,
        Action<UnlockOptions> saveOptions,
        TimeProvider time)
    {
        this.readVault = readVault;
        this.verifyUser = verifyUser;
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

        Prompt(() =>
        {
            var length = days switch { 1 => "through today", 2 => "through tomorrow", _ => $"for {days} days" };

            if (DaysRemaining > 0)
            {
                if (!this.verifyUser($"Keep the TWS login unlocked {length}")) return;

                lock (this.gate)
                {
                    ClearExpired();
                    if (this.unlocked == null)
                    {
                        Console.WriteLine("The TWS login was locked while waiting for Windows Hello");
                        return;
                    }
                    StartUnlock(days);
                }
            }
            else
            {
                var login = this.readVault();
                lock (this.gate)
                {
                    this.unlocked = login;
                    StartUnlock(days);
                }
            }

            Console.WriteLine($"TWS login unlocked {length}");
        });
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

    public char[] GetTotpCode() => UseLogin(login => login.GenerateTotpCode());

    /// <summary>Forgets the login in progress. The unlocked login is kept.</summary>
    public void EndLogin()
    {
        lock (this.gate) ClearCurrent();
    }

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

    private void StartUnlock(int days)
    {
        this.unlockTime = this.time.GetUtcNow();
        this.unlockTimestamp = this.time.GetTimestamp();
        this.expiresOn = Today().AddDays(days);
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
