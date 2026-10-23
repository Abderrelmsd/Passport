using Bedrock;

namespace Passport.Data;

/// <summary>A customer organisation of the product. Global table (isolated by <c>id</c> via RLS, not by <c>tenant_id</c>).</summary>
public class Tenant
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>Default locale for the tenant (BCP-47); Babel reads this.</summary>
    public string DefaultLocale { get; set; } = "en";
    public bool IsActive { get; set; } = true;
    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>An authenticatable identity (user or service account) within one tenant.</summary>
public class Principal : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    /// <summary>Login identifier (email/username), stored trimmed + lower-cased; unique per tenant.</summary>
    public string Identifier { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public bool IsActive { get; set; } = true;
    /// <summary>Principal-level MFA override: true/false wins outright; null defers to roles.</summary>
    public bool? MfaRequired { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? LastLoginAt { get; set; }
    /// <summary>When the principal proved they own <see cref="Identifier"/> (an email); null until then.</summary>
    public DateTimeOffset? EmailConfirmedAt { get; set; }
}

/// <summary>Tenant-owned role composed from the product's fixed permission catalog.</summary>
public class Role : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public string Name { get; set; } = "";
    public bool MfaRequired { get; set; }
}

public class RolePermission : ITenantScoped
{
    public Guid RoleId { get; set; }
    public string Permission { get; set; } = "";
    public string TenantId { get; set; } = "";
}

public class PrincipalRole : ITenantScoped
{
    public Guid PrincipalId { get; set; }
    public Guid RoleId { get; set; }
    public string TenantId { get; set; } = "";
}

// ---- one table per authentication method --------------------------------------------------------------------

public class PasswordCredential : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid PrincipalId { get; set; }
    public string Hash { get; set; } = "";
    public int FailedAttempts { get; set; }
    public DateTimeOffset? LockedUntil { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}

public class OidcLink : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid PrincipalId { get; set; }
    public string Provider { get; set; } = "";
    public string Subject { get; set; } = "";
}

public class SamlLink : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid PrincipalId { get; set; }
    public string IdpEntityId { get; set; } = "";
    public string NameId { get; set; } = "";
}

public class LdapLink : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid PrincipalId { get; set; }
    public string Directory { get; set; } = "";
    public string DistinguishedName { get; set; } = "";
}

public class PasskeyCredential : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid PrincipalId { get; set; }
    public byte[] CredentialId { get; set; } = [];
    public byte[] PublicKey { get; set; } = [];
    public long SignCount { get; set; }
    public string? Name { get; set; }
}

// ---- MFA -----------------------------------------------------------------------------------------------------

public class MfaFactor : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid PrincipalId { get; set; }
    /// <summary>Currently only "totp".</summary>
    public string Type { get; set; } = "totp";
    /// <summary>Secret encrypted with Cipher (AES-GCM, AAD = tenant|principal).</summary>
    public byte[] SecretEnvelope { get; set; } = [];
    public bool Confirmed { get; set; }
    /// <summary>Last accepted TOTP time-step, to reject replays.</summary>
    public long LastUsedStep { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

public class RecoveryCode : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid PrincipalId { get; set; }
    public string CodeHash { get; set; } = "";
    public bool Used { get; set; }
}

/// <summary>A single-use, expiring token for an account step (email confirmation, password reset); only its hash is stored.</summary>
public class AccountToken : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid PrincipalId { get; set; }
    /// <summary><see cref="AccountTokenPurposes"/>.</summary>
    public string Purpose { get; set; } = "";
    public string Hash { get; set; } = "";
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
}

public static class AccountTokenPurposes
{
    public const string ConfirmEmail = "confirm-email";
    public const string ResetPassword = "reset-password";
}

/// <summary>
/// A refresh token: rotated on every use (the used one points to its successor). Presenting a rotated token again means it was copied, so
/// its whole family is revoked. Only its hash is stored.
/// </summary>
public class RefreshToken : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid PrincipalId { get; set; }
    /// <summary>The sign-in it descends from; revoking the family signs that device out.</summary>
    public Guid FamilyId { get; set; }
    public string Hash { get; set; } = "";
    public bool MfaVerified { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public Guid? ReplacedById { get; set; }
}

/// <summary>Stateful, single-use, attempt-limited second-factor challenge (not a stateless token).</summary>
public class MfaChallenge : ITenantScoped
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string TenantId { get; set; } = "";
    public Guid PrincipalId { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public int AttemptCount { get; set; }
    public bool Consumed { get; set; }
}
