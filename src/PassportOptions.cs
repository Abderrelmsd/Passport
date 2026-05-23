namespace Passport;

public sealed class PassportOptions
{
    public const string SectionName = "Passport";

    public string Issuer { get; set; } = "passport";
    /// <summary>Cipher key name used to sign session tokens (created on first use).</summary>
    public string SessionKeyId { get; set; } = "passport-session";
    /// <summary>Cipher key name used to encrypt MFA secrets (created on first use).</summary>
    public string MfaKeyId { get; set; } = "passport-mfa";
    /// <summary>Session tokens embed permissions, so keep them short-lived: role changes apply at next refresh.</summary>
    public TimeSpan SessionLifetime { get; set; } = TimeSpan.FromMinutes(15);
    public TimeSpan MfaChallengeLifetime { get; set; } = TimeSpan.FromMinutes(5);
    public int MaxMfaAttempts { get; set; } = 5;
    public int MaxFailedPasswordAttempts { get; set; } = 5;
    public TimeSpan LockoutDuration { get; set; } = TimeSpan.FromMinutes(15);
    public int MinPasswordLength { get; set; } = 12;
    public int RecoveryCodeCount { get; set; } = 10;
    public string TotpIssuer { get; set; } = "";
    /// <summary>A verified passkey (user-verifying by design) satisfies MFA.</summary>
    public bool PasskeySatisfiesMfa { get; set; } = true;

    public string TenantClaim { get; set; } = "tenant_id";
    public string PermissionClaim { get; set; } = "perm";
}
