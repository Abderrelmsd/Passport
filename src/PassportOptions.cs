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

    /// <summary>How long a refresh token stays usable (each use issues a new one); <see cref="TimeSpan.Zero"/> issues none.</summary>
    public TimeSpan RefreshLifetime { get; set; } = TimeSpan.FromDays(14);
    /// <summary>How long an email confirmation link works.</summary>
    public TimeSpan EmailConfirmationLifetime { get; set; } = TimeSpan.FromDays(3);
    /// <summary>How long a password reset link works.</summary>
    public TimeSpan PasswordResetLifetime { get; set; } = TimeSpan.FromHours(1);
    /// <summary>
    /// The shortest time between two confirmation or reset emails to one account, however many clients ask: while the open
    /// token of a purpose is younger than this, no new one is issued (the request answers null, and the open link keeps
    /// working). <see cref="TimeSpan.Zero"/> (the default) issues one on every request.
    /// </summary>
    public TimeSpan AccountEmailInterval { get; set; } = TimeSpan.Zero;
    /// <summary>Refuse password sign-in until the email is confirmed (<see cref="AuthFailureReason.EmailNotConfirmed"/>).</summary>
    public bool RequireConfirmedEmail { get; set; }

    public string TenantClaim { get; set; } = "tenant_id";
    public string PermissionClaim { get; set; } = "perm";
}
