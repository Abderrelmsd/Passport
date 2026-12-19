using Passport.Data;

namespace Passport;

public class PassportException(string message) : Exception(message);
public sealed class PassportValidationException(string message) : PassportException(message);
public sealed class PassportNotFoundException(string what) : PassportException($"{what} was not found.");
public sealed class PassportConflictException(string message) : PassportException(message);

/// <summary>Creates DbContexts for Passport's own database. Production binds to Bedrock; tests can bind to EF InMemory.</summary>
public interface IPassportDbFactory
{
    /// <summary>Context for the ambient tenant.</summary>
    PassportDb CreateTenant();

    /// <summary>Cross-tenant context (Bedrock's system-bypass connection). Requires ambient <c>UseSystem()</c>.</summary>
    PassportDb CreateSystem();
}

// ---- external protocol validators (products plug real implementations in) ----------------------------------

/// <summary>Verifies a WebAuthn assertion for a stored credential (wire up a FIDO2 library). Returns the new signature counter, or null if invalid.</summary>
public interface IPasskeyVerifier
{
    Task<long?> VerifyAsync(byte[] credentialId, byte[] publicKey, long storedSignCount, string assertionJson, CancellationToken cancellationToken = default);
}

/// <summary>Binds to a directory and returns the authenticated distinguished name, or null when the bind fails.</summary>
public interface ILdapAuthenticator
{
    Task<string?> AuthenticateAsync(string directory, string username, string password, CancellationToken cancellationToken = default);
}

// ---- management ----------------------------------------------------------------------------------------------

public sealed record RoleView(Guid Id, string Name, bool MfaRequired, IReadOnlyList<string> Permissions);
public sealed record PrincipalView(Guid Id, string Identifier, string DisplayName, bool IsActive, bool? MfaRequired, IReadOnlyList<string> Roles);

/// <summary>Tenant-owned roles over the fixed permission catalog. Acts on the ambient tenant.</summary>
public interface IRoleService
{
    Task<RoleView> CreateAsync(string name, IEnumerable<string> permissions, bool mfaRequired = false, CancellationToken ct = default);
    Task<RoleView> UpdateAsync(Guid roleId, IEnumerable<string> permissions, bool mfaRequired, CancellationToken ct = default);
    /// <summary>Hard delete: also removes its permission rows and assignments.</summary>
    Task DeleteAsync(Guid roleId, CancellationToken ct = default);
    Task<IReadOnlyList<RoleView>> ListAsync(CancellationToken ct = default);
}

/// <summary>Principals, role assignment and authentication-method enrolment. Acts on the ambient tenant.</summary>
public interface IPrincipalService
{
    Task<PrincipalView> CreateAsync(string identifier, string displayName, CancellationToken ct = default);
    Task<PrincipalView?> GetAsync(Guid principalId, CancellationToken ct = default);
    Task<PrincipalView?> FindByIdentifierAsync(string identifier, CancellationToken ct = default);
    /// <summary>Principals of the tenant ordered by identifier; <paramref name="search"/> matches identifier/display name (case-insensitive contains).</summary>
    Task<IReadOnlyList<PrincipalView>> ListAsync(int skip = 0, int take = 50, string? search = null, CancellationToken ct = default);
    /// <summary>The principals among <paramref name="principalIds"/> (unknown ids are left out), without their roles: for lists of people.</summary>
    Task<IReadOnlyList<PrincipalView>> GetManyAsync(IReadOnlyCollection<Guid> principalIds, CancellationToken ct = default);
    Task SetActiveAsync(Guid principalId, bool active, CancellationToken ct = default);
    /// <summary>Changes the name shown for the principal (1 to 200 characters).</summary>
    Task SetDisplayNameAsync(Guid principalId, string displayName, CancellationToken ct = default);
    /// <summary>Hard delete with all credentials, links, factors and assignments.</summary>
    Task DeleteAsync(Guid principalId, CancellationToken ct = default);

    Task AssignRoleAsync(Guid principalId, Guid roleId, CancellationToken ct = default);
    Task UnassignRoleAsync(Guid principalId, Guid roleId, CancellationToken ct = default);
    /// <summary>The union of permissions from all the principal's roles.</summary>
    Task<IReadOnlyList<string>> ResolvePermissionsAsync(Guid principalId, CancellationToken ct = default);

    /// <summary>Principal-level MFA override: true/false wins outright, null defers to roles.</summary>
    Task SetMfaOverrideAsync(Guid principalId, bool? required, CancellationToken ct = default);
    Task<bool> IsMfaRequiredAsync(Guid principalId, CancellationToken ct = default);

    Task SetPasswordAsync(Guid principalId, string password, CancellationToken ct = default);
    Task LinkOidcAsync(Guid principalId, string provider, string subject, CancellationToken ct = default);
    Task LinkSamlAsync(Guid principalId, string idpEntityId, string nameId, CancellationToken ct = default);
    Task LinkLdapAsync(Guid principalId, string directory, string distinguishedName, CancellationToken ct = default);
    Task RegisterPasskeyAsync(Guid principalId, byte[] credentialId, byte[] publicKey, string? name = null, CancellationToken ct = default);
}

public sealed record TotpEnrollment(string SecretBase32, string ProvisioningUri);

public interface IMfaService
{
    /// <summary>Starts (or restarts) TOTP enrolment; the factor is inactive until confirmed.</summary>
    Task<TotpEnrollment> BeginTotpEnrollmentAsync(Guid principalId, CancellationToken ct = default);

    /// <summary>Confirms enrolment with a first valid code and returns one-time recovery codes (shown once; stored hashed).</summary>
    Task<IReadOnlyList<string>> ConfirmTotpEnrollmentAsync(Guid principalId, string code, CancellationToken ct = default);

    Task RemoveFactorsAsync(Guid principalId, CancellationToken ct = default);
}

/// <summary>Cross-tenant tenant administration (superadmin): uses the system-bypass path.</summary>
public interface ITenantAdmin
{
    Task<Tenant> CreateAsync(string id, string name, string defaultLocale = "en", CancellationToken ct = default);
    Task<Tenant?> GetAsync(string id, CancellationToken ct = default);
    Task<IReadOnlyList<Tenant>> ListAsync(CancellationToken ct = default);
    Task SetActiveAsync(string id, bool active, CancellationToken ct = default);
    Task SetDefaultLocaleAsync(string id, string locale, CancellationToken ct = default);
}
