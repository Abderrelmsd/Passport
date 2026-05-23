namespace Passport;

public enum ExternalProviderKind { Oidc, Saml }

/// <summary>A login attempt. Every request names its tenant (from subdomain/host/route) — Passport applies it as the ambient tenant.</summary>
public abstract record AuthRequest(string TenantId);

public sealed record PasswordAuthRequest(string TenantId, string Identifier, string Password) : AuthRequest(TenantId);

/// <summary>Result of an OIDC/SAML flow already validated by the product's protocol handler: Passport maps (provider, subject) to a principal.</summary>
public sealed record ExternalAuthRequest(string TenantId, ExternalProviderKind Kind, string Provider, string Subject) : AuthRequest(TenantId);

public sealed record LdapAuthRequest(string TenantId, string Directory, string Username, string Password) : AuthRequest(TenantId);

public sealed record PasskeyAuthRequest(string TenantId, byte[] CredentialId, string AssertionJson) : AuthRequest(TenantId);

public enum AuthFailureReason
{
    /// <summary>Unknown identifier and wrong secret are deliberately indistinguishable.</summary>
    InvalidCredentials,
    AccountLocked,
    AccountDisabled,
    TenantDisabled,
    MfaEnrollmentRequired,
    MfaFailed,
    ChallengeExpired,
    ChallengeInvalid,
    MethodNotConfigured,
}

public abstract record AuthResult;

public sealed record AuthSuccess(string SessionToken, Guid PrincipalId, string TenantId, IReadOnlyList<string> Permissions, DateTimeOffset ExpiresAt) : AuthResult;

/// <summary>Primary factor passed; complete with <see cref="IAuthenticationService.VerifyMfaAsync"/>.</summary>
public sealed record AuthMfaRequired(Guid ChallengeId, DateTimeOffset ExpiresAt) : AuthResult;

public sealed record AuthFailure(AuthFailureReason Reason) : AuthResult;

public interface IAuthenticationService
{
    /// <summary>Step one of the two-step login: → <see cref="AuthSuccess"/>, <see cref="AuthMfaRequired"/> or <see cref="AuthFailure"/>.</summary>
    Task<AuthResult> AuthenticateAsync(AuthRequest request, CancellationToken cancellationToken = default);

    /// <summary>Step two: completes a stateful, single-use, attempt-limited <c>MfaChallenge</c> with a TOTP or recovery code.</summary>
    Task<AuthResult> VerifyMfaAsync(string tenantId, Guid challengeId, string code, CancellationToken cancellationToken = default);
}

/// <summary>What a validated session token says about its holder. Permissions are embedded, so authorization needs no database hit.</summary>
public sealed record PassportSession(Guid PrincipalId, string TenantId, IReadOnlyList<string> Permissions, Guid SessionId, bool MfaVerified, DateTimeOffset ExpiresAt)
{
    public bool Has(string permission) => Permissions.Contains(permission, StringComparer.Ordinal);
}

public interface ISessionTokenService
{
    Task<(string Token, DateTimeOffset ExpiresAt)> IssueAsync(Guid principalId, string tenantId, IReadOnlyList<string> permissions, bool mfaVerified, CancellationToken cancellationToken = default);
    Task<PassportSession?> ValidateAsync(string token, CancellationToken cancellationToken = default);
}
