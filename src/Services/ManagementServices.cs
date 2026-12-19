using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Bedrock;
using Cipher.Hashing;
using Passport.Data;

namespace Passport;

internal sealed class RoleService(IPassportDbFactory dbf, IPermissionCatalog catalog, IPassportTenant tenant) : IRoleService
{
    public async Task<RoleView> CreateAsync(string name, IEnumerable<string> permissions, bool mfaRequired = false, CancellationToken ct = default)
    {
        var tenantId = tenant.RequireTenantId();
        if (string.IsNullOrWhiteSpace(name)) throw new PassportValidationException("Role name is required.");
        var perms = Validate(permissions);
        await using var db = TenantDb();
        if (await db.Roles.AnyAsync(r => r.Name == name, ct)) throw new PassportConflictException($"Role '{name}' already exists.");

        var role = new Role { TenantId = tenantId, Name = name.Trim(), MfaRequired = mfaRequired };
        db.Roles.Add(role);
        db.RolePermissions.AddRange(perms.Select(p => new RolePermission { RoleId = role.Id, Permission = p, TenantId = tenantId }));
        await db.SaveChangesAsync(ct);
        return new RoleView(role.Id, role.Name, role.MfaRequired, perms);
    }

    public async Task<RoleView> UpdateAsync(Guid roleId, IEnumerable<string> permissions, bool mfaRequired, CancellationToken ct = default)
    {
        var tenantId = tenant.RequireTenantId();
        var perms = Validate(permissions);
        await using var db = TenantDb();
        var role = await db.Roles.SingleOrDefaultAsync(r => r.Id == roleId, ct) ?? throw new PassportNotFoundException("Role");
        role.MfaRequired = mfaRequired;
        db.RolePermissions.RemoveRange(await db.RolePermissions.Where(p => p.RoleId == roleId).ToListAsync(ct));
        db.RolePermissions.AddRange(perms.Select(p => new RolePermission { RoleId = roleId, Permission = p, TenantId = tenantId }));
        await db.SaveChangesAsync(ct);
        return new RoleView(role.Id, role.Name, role.MfaRequired, perms);
    }

    public async Task DeleteAsync(Guid roleId, CancellationToken ct = default)
    {
        await using var db = TenantDb();
        var role = await db.Roles.SingleOrDefaultAsync(r => r.Id == roleId, ct) ?? throw new PassportNotFoundException("Role");
        db.PrincipalRoles.RemoveRange(await db.PrincipalRoles.Where(x => x.RoleId == roleId).ToListAsync(ct));
        db.RolePermissions.RemoveRange(await db.RolePermissions.Where(x => x.RoleId == roleId).ToListAsync(ct));
        db.Roles.Remove(role);
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<RoleView>> ListAsync(CancellationToken ct = default)
    {
        await using var db = TenantDb();
        var roles = await db.Roles.OrderBy(r => r.Name).ToListAsync(ct);
        var perms = (await db.RolePermissions.ToListAsync(ct)).ToLookup(p => p.RoleId, p => p.Permission);
        return [.. roles.Select(r => new RoleView(r.Id, r.Name, r.MfaRequired, [.. perms[r.Id].Order(StringComparer.Ordinal)]))];
    }

    private List<string> Validate(IEnumerable<string> permissions)
    {
        var list = permissions.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var unknown = list.Where(p => !catalog.IsValid(p)).ToList();
        if (unknown.Count > 0) throw new PassportValidationException($"Unknown permission(s): {string.Join(", ", unknown)}. Roles can only use the product's permission catalog.");
        return list;
    }

    private PassportDb TenantDb()
    {
        tenant.RequireTenantId(); // fail fast: no ambient tenant means no data access
        return dbf.CreateTenant();
    }
}

internal sealed class PrincipalService(IPassportDbFactory dbf, IPasswordHasher hasher, IOptions<PassportOptions> options, IPassportTenant tenant, TimeProvider time) : IPrincipalService
{
    public static string Normalize(string identifier) => identifier.Trim().ToLowerInvariant();

    public async Task<PrincipalView> CreateAsync(string identifier, string displayName, CancellationToken ct = default)
    {
        var tenantId = tenant.RequireTenantId();
        var id = Normalize(identifier ?? "");
        if (id.Length == 0) throw new PassportValidationException("Identifier is required.");
        await using var db = TenantDb();
        if (await db.Principals.AnyAsync(p => p.Identifier == id, ct)) throw new PassportConflictException($"'{id}' already exists in this tenant.");
        var p = new Principal { TenantId = tenantId, Identifier = id, DisplayName = displayName ?? "", CreatedAt = time.GetUtcNow() };
        db.Principals.Add(p);
        await db.SaveChangesAsync(ct);
        return ToView(p, []);
    }

    public async Task<PrincipalView?> GetAsync(Guid principalId, CancellationToken ct = default)
    {
        await using var db = TenantDb();
        var p = await db.Principals.SingleOrDefaultAsync(x => x.Id == principalId, ct);
        return p is null ? null : await LoadView(db, p, ct);
    }

    public async Task<PrincipalView?> FindByIdentifierAsync(string identifier, CancellationToken ct = default)
    {
        var id = Normalize(identifier);
        await using var db = TenantDb();
        var p = await db.Principals.SingleOrDefaultAsync(x => x.Identifier == id, ct);
        return p is null ? null : await LoadView(db, p, ct);
    }

    public async Task<IReadOnlyList<PrincipalView>> ListAsync(int skip = 0, int take = 50, string? search = null, CancellationToken ct = default)
    {
        await using var db = TenantDb();
        var q = db.Principals.AsQueryable();
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim().ToLowerInvariant();
            q = q.Where(p => p.Identifier.ToLower().Contains(term) || p.DisplayName.ToLower().Contains(term));
        }
        var page = await q.OrderBy(p => p.Identifier).Skip(Math.Max(0, skip)).Take(Math.Clamp(take, 1, 500)).ToListAsync(ct);
        var ids = page.Select(p => p.Id).ToList();
        var links = await db.PrincipalRoles.Where(x => ids.Contains(x.PrincipalId)).ToListAsync(ct);
        var roleNames = (await db.Roles.ToListAsync(ct)).ToDictionary(r => r.Id, r => r.Name);
        return [.. page.Select(p => ToView(p, [.. links.Where(l => l.PrincipalId == p.Id).Select(l => roleNames.GetValueOrDefault(l.RoleId, "?")).Order()]))];
    }

    public async Task<IReadOnlyList<PrincipalView>> GetManyAsync(IReadOnlyCollection<Guid> principalIds, CancellationToken ct = default)
    {
        if (principalIds.Count == 0) return [];
        await using var db = TenantDb();
        var ids = principalIds.Distinct().ToList();
        var found = await db.Principals.Where(p => ids.Contains(p.Id)).OrderBy(p => p.Identifier).ToListAsync(ct);
        return [.. found.Select(p => ToView(p, []))];
    }

    public async Task SetDisplayNameAsync(Guid principalId, string displayName, CancellationToken ct = default)
    {
        var name = displayName?.Trim() ?? "";
        if (name.Length is 0 or > 200) throw new PassportValidationException("A display name has 1 to 200 characters.");
        await using var db = TenantDb();
        (await Get(db, principalId, ct)).DisplayName = name;
        await db.SaveChangesAsync(ct);
    }

    public async Task SetActiveAsync(Guid principalId, bool active, CancellationToken ct = default)
    {
        await using var db = TenantDb();
        (await Get(db, principalId, ct)).IsActive = active;
        await db.SaveChangesAsync(ct);
    }

    public async Task DeleteAsync(Guid principalId, CancellationToken ct = default)
    {
        await using var db = TenantDb();
        var p = await Get(db, principalId, ct);
        // Explicit (the database cascades too); required for providers that don't enforce FKs.
        db.PrincipalRoles.RemoveRange(db.PrincipalRoles.Where(x => x.PrincipalId == principalId));
        db.PasswordCredentials.RemoveRange(db.PasswordCredentials.Where(x => x.PrincipalId == principalId));
        db.OidcLinks.RemoveRange(db.OidcLinks.Where(x => x.PrincipalId == principalId));
        db.SamlLinks.RemoveRange(db.SamlLinks.Where(x => x.PrincipalId == principalId));
        db.LdapLinks.RemoveRange(db.LdapLinks.Where(x => x.PrincipalId == principalId));
        db.PasskeyCredentials.RemoveRange(db.PasskeyCredentials.Where(x => x.PrincipalId == principalId));
        db.MfaFactors.RemoveRange(db.MfaFactors.Where(x => x.PrincipalId == principalId));
        db.RecoveryCodes.RemoveRange(db.RecoveryCodes.Where(x => x.PrincipalId == principalId));
        db.MfaChallenges.RemoveRange(db.MfaChallenges.Where(x => x.PrincipalId == principalId));
        db.Principals.Remove(p);
        await db.SaveChangesAsync(ct);
    }

    public async Task AssignRoleAsync(Guid principalId, Guid roleId, CancellationToken ct = default)
    {
        var tenantId = tenant.RequireTenantId();
        await using var db = TenantDb();
        await Get(db, principalId, ct);
        if (!await db.Roles.AnyAsync(r => r.Id == roleId, ct)) throw new PassportNotFoundException("Role");
        if (await db.PrincipalRoles.AnyAsync(x => x.PrincipalId == principalId && x.RoleId == roleId, ct)) return;
        db.PrincipalRoles.Add(new PrincipalRole { PrincipalId = principalId, RoleId = roleId, TenantId = tenantId });
        await db.SaveChangesAsync(ct);
    }

    public async Task UnassignRoleAsync(Guid principalId, Guid roleId, CancellationToken ct = default)
    {
        await using var db = TenantDb();
        db.PrincipalRoles.RemoveRange(await db.PrincipalRoles.Where(x => x.PrincipalId == principalId && x.RoleId == roleId).ToListAsync(ct));
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<string>> ResolvePermissionsAsync(Guid principalId, CancellationToken ct = default)
    {
        await using var db = TenantDb();
        return await ResolvePermissions(db, principalId, ct);
    }

    internal static async Task<IReadOnlyList<string>> ResolvePermissions(PassportDb db, Guid principalId, CancellationToken ct)
    {
        var roleIds = await db.PrincipalRoles.Where(x => x.PrincipalId == principalId).Select(x => x.RoleId).ToListAsync(ct);
        return await db.RolePermissions.Where(p => roleIds.Contains(p.RoleId)).Select(p => p.Permission).Distinct().OrderBy(p => p).ToListAsync(ct);
    }

    public async Task SetMfaOverrideAsync(Guid principalId, bool? required, CancellationToken ct = default)
    {
        await using var db = TenantDb();
        (await Get(db, principalId, ct)).MfaRequired = required;
        await db.SaveChangesAsync(ct);
    }

    public async Task<bool> IsMfaRequiredAsync(Guid principalId, CancellationToken ct = default)
    {
        await using var db = TenantDb();
        return await IsMfaRequired(db, await Get(db, principalId, ct), ct);
    }

    internal static async Task<bool> IsMfaRequired(PassportDb db, Principal p, CancellationToken ct)
    {
        if (p.MfaRequired is not null) return p.MfaRequired.Value;
        var roleIds = await db.PrincipalRoles.Where(x => x.PrincipalId == p.Id).Select(x => x.RoleId).ToListAsync(ct);
        var flags = await db.Roles.Where(r => roleIds.Contains(r.Id)).Select(r => r.MfaRequired).ToListAsync(ct);
        return MfaPolicy.IsRequired(p.MfaRequired, flags);
    }

    public async Task SetPasswordAsync(Guid principalId, string password, CancellationToken ct = default)
    {
        var tenantId = tenant.RequireTenantId();
        if (password is null || password.Length < options.Value.MinPasswordLength)
            throw new PassportValidationException($"Password must be at least {options.Value.MinPasswordLength} characters.");
        await using var db = TenantDb();
        await Get(db, principalId, ct);
        var cred = await db.PasswordCredentials.SingleOrDefaultAsync(c => c.PrincipalId == principalId, ct);
        if (cred is null) db.PasswordCredentials.Add(cred = new PasswordCredential { TenantId = tenantId, PrincipalId = principalId });
        cred.Hash = hasher.Hash(password);
        cred.FailedAttempts = 0;
        cred.LockedUntil = null;
        cred.UpdatedAt = time.GetUtcNow();
        await db.SaveChangesAsync(ct);
    }

    public Task LinkOidcAsync(Guid principalId, string provider, string subject, CancellationToken ct = default)
        => Link(principalId, (db, c) => db.OidcLinks.AnyAsync(l => l.Provider == provider && l.Subject == subject, c),
            (db, t) => db.OidcLinks.Add(new OidcLink { TenantId = t, PrincipalId = principalId, Provider = Req(provider), Subject = Req(subject) }), ct);

    public Task LinkSamlAsync(Guid principalId, string idpEntityId, string nameId, CancellationToken ct = default)
        => Link(principalId, (db, c) => db.SamlLinks.AnyAsync(l => l.IdpEntityId == idpEntityId && l.NameId == nameId, c),
            (db, t) => db.SamlLinks.Add(new SamlLink { TenantId = t, PrincipalId = principalId, IdpEntityId = Req(idpEntityId), NameId = Req(nameId) }), ct);

    public Task LinkLdapAsync(Guid principalId, string directory, string distinguishedName, CancellationToken ct = default)
        => Link(principalId, (db, c) => db.LdapLinks.AnyAsync(l => l.Directory == directory && l.DistinguishedName == distinguishedName, c),
            (db, t) => db.LdapLinks.Add(new LdapLink { TenantId = t, PrincipalId = principalId, Directory = Req(directory), DistinguishedName = Req(distinguishedName) }), ct);

    public Task RegisterPasskeyAsync(Guid principalId, byte[] credentialId, byte[] publicKey, string? name = null, CancellationToken ct = default)
        => Link(principalId, (db, c) => db.PasskeyCredentials.AnyAsync(k => k.CredentialId == credentialId, c),
            (db, t) => db.PasskeyCredentials.Add(new PasskeyCredential { TenantId = t, PrincipalId = principalId, CredentialId = credentialId, PublicKey = publicKey, Name = name }), ct);

    private async Task Link(Guid principalId, Func<PassportDb, CancellationToken, Task<bool>> exists, Action<PassportDb, string> add, CancellationToken ct)
    {
        var tenantId = tenant.RequireTenantId();
        await using var db = TenantDb();
        await Get(db, principalId, ct);
        if (await exists(db, ct)) throw new PassportConflictException("That external identity is already linked.");
        add(db, tenantId);
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException) { throw new PassportConflictException("That external identity is already linked."); }
    }

    private static string Req(string v) => string.IsNullOrWhiteSpace(v) ? throw new PassportValidationException("Value is required.") : v;

    private static async Task<Principal> Get(PassportDb db, Guid id, CancellationToken ct)
        => await db.Principals.SingleOrDefaultAsync(p => p.Id == id, ct) ?? throw new PassportNotFoundException("Principal");

    private static async Task<PrincipalView> LoadView(PassportDb db, Principal p, CancellationToken ct)
    {
        var roleIds = await db.PrincipalRoles.Where(x => x.PrincipalId == p.Id).Select(x => x.RoleId).ToListAsync(ct);
        var names = await db.Roles.Where(r => roleIds.Contains(r.Id)).Select(r => r.Name).OrderBy(n => n).ToListAsync(ct);
        return ToView(p, names);
    }

    private static PrincipalView ToView(Principal p, IReadOnlyList<string> roles) => new(p.Id, p.Identifier, p.DisplayName, p.IsActive, p.MfaRequired, roles);

    private PassportDb TenantDb()
    {
        tenant.RequireTenantId(); // fail fast: no ambient tenant means no data access
        return dbf.CreateTenant();
    }
}

internal sealed class TenantAdmin(IPassportDbFactory dbf, IPassportTenant tenant, TimeProvider time) : ITenantAdmin
{
    public async Task<Tenant> CreateAsync(string id, string name, string defaultLocale = "en", CancellationToken ct = default)
    {
        RequireSystem();
        if (string.IsNullOrWhiteSpace(id) || id.Length > 64 || !id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            throw new PassportValidationException("Tenant id must be 1-64 characters of letters, digits, '-' or '_'.");
        await using var db = dbf.CreateSystem();
        if (await db.Tenants.AnyAsync(t => t.Id == id, ct)) throw new PassportConflictException($"Tenant '{id}' already exists.");
        var t = new Tenant { Id = id, Name = name, DefaultLocale = defaultLocale, CreatedAt = time.GetUtcNow() };
        db.Tenants.Add(t);
        await db.SaveChangesAsync(ct);
        return t;
    }

    public async Task<Tenant?> GetAsync(string id, CancellationToken ct = default)
    {
        RequireSystem();
        await using var db = dbf.CreateSystem();
        return await db.Tenants.SingleOrDefaultAsync(t => t.Id == id, ct);
    }

    public async Task<IReadOnlyList<Tenant>> ListAsync(CancellationToken ct = default)
    {
        RequireSystem();
        await using var db = dbf.CreateSystem();
        return await db.Tenants.OrderBy(t => t.Id).ToListAsync(ct);
    }

    public async Task SetActiveAsync(string id, bool active, CancellationToken ct = default)
    {
        RequireSystem();
        await using var db = dbf.CreateSystem();
        (await db.Tenants.SingleOrDefaultAsync(t => t.Id == id, ct) ?? throw new PassportNotFoundException("Tenant")).IsActive = active;
        await db.SaveChangesAsync(ct);
    }

    public async Task SetDefaultLocaleAsync(string id, string locale, CancellationToken ct = default)
    {
        RequireSystem();
        await using var db = dbf.CreateSystem();
        (await db.Tenants.SingleOrDefaultAsync(t => t.Id == id, ct) ?? throw new PassportNotFoundException("Tenant")).DefaultLocale = locale;
        await db.SaveChangesAsync(ct);
    }

    private void RequireSystem()
    {
        if (!tenant.IsSystem) throw new TenantViolationException("Tenant administration is cross-tenant and requires ITenantContextAccessor.UseSystem().");
    }
}
