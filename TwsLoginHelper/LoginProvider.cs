namespace TwsLoginHelperHost;

internal sealed class LoginProvider(Guid itemId)
{
    /// <summary>
    /// Reads the login from Bitwarden, which shows its own biometric prompt. The vault key is wiped
    /// before this returns.
    /// </summary>
    public ProtectedLogin ReadLogin()
    {
        using var vault = new BitwardenVault();
        vault.Unlock();

        var item = vault.GetItem(itemId.ToString());

        using var username = vault.GetLoginProperty(item, "username");
        using var password = vault.GetLoginProperty(item, "password");
        using var totpSecret = vault.GetLoginProperty(item, "totp");

        return new ProtectedLogin(new ProtectedSecret(username), new ProtectedSecret(password), new ProtectedSecret(totpSecret));
    }
}
