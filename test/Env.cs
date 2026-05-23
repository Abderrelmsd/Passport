using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Bedrock;
using Cipher;
using Passport.Data;

namespace Passport.Tests;

public static class Perm
{
    [Permission("Read orders")] public const string OrdersRead = "orders.read";
    [Permission("Write orders")] public const string OrdersWrite = "orders.write";
    public const string UsersManage = "users.manage";
}

public sealed class FakeTime(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
    public void Advance(TimeSpan by) => Now += by;
}

internal sealed class InMemoryDbFactory(InMemoryDatabaseRoot root, string name, ITenantContext ambient) : IPassportDbFactory
{
    private PassportDb Make(ITenantContext t)
    {
        var o = new DbContextOptionsBuilder<PassportDb>().UseInMemoryDatabase(name, root).AddInterceptors(new TenantSaveChangesInterceptor(t)).Options;
        return new PassportDb(o, t);
    }
    public PassportDb CreateTenant() => Make(ambient);
    public PassportDb CreateSystem() => Make(FixedTenantContext.System);
}

public sealed class FakePasskeys : IPasskeyVerifier
{
    public long? NextCount { get; set; } = 1;
    public Task<long?> VerifyAsync(byte[] credentialId, byte[] publicKey, long storedSignCount, string assertionJson, CancellationToken ct = default)
        => Task.FromResult(assertionJson == "valid" ? NextCount : null);
}

public sealed class FakeLdap : ILdapAuthenticator
{
    public Task<string?> AuthenticateAsync(string directory, string username, string password, CancellationToken ct = default)
        => Task.FromResult<string?>(password == "ldap-pass" ? $"uid={username},dc=corp" : null);
}

/// <summary>A full Passport stack over EF InMemory with a controllable clock.</summary>
public sealed class Env : IAsyncDisposable
{
    public FakeTime Time { get; } = new(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));
    public ServiceProvider Sp { get; }
    public ITenantContextAccessor Tenants => Sp.GetRequiredService<ITenantContextAccessor>();
    public IRoleService Roles => Sp.GetRequiredService<IRoleService>();
    public IPrincipalService Principals => Sp.GetRequiredService<IPrincipalService>();
    public IAuthenticationService Auth => Sp.GetRequiredService<IAuthenticationService>();
    public IMfaService Mfa => Sp.GetRequiredService<IMfaService>();
    public ISessionTokenService Sessions => Sp.GetRequiredService<ISessionTokenService>();
    public ITenantAdmin TenantAdmin => Sp.GetRequiredService<ITenantAdmin>();
    public const string Password = "correct horse battery";

    public Env(bool passkeys = false, bool ldap = false, Action<PassportOptions>? configure = null, Action<IServiceCollection>? more = null)
    {
        var s = new ServiceCollection();
        s.AddLogging();
        s.AddSingleton<TimeProvider>(Time);
        s.AddCipher(o => o.PasswordHashIterations = 10_000);
        var ambient = new AmbientTenantContext();
        s.AddSingleton(ambient);
        s.AddSingleton<ITenantContextAccessor>(ambient);
        s.AddSingleton<ITenantContext>(ambient);
        s.AddSingleton<IPassportDbFactory>(new InMemoryDbFactory(new InMemoryDatabaseRoot(), Guid.NewGuid().ToString(), ambient));
        s.AddPassport(PermissionCatalog.FromTypes(typeof(Perm)), o => { o.MinPasswordLength = 8; configure?.Invoke(o); });
        if (passkeys) s.AddSingleton<IPasskeyVerifier, FakePasskeys>();
        if (ldap) s.AddSingleton<ILdapAuthenticator, FakeLdap>();
        more?.Invoke(s);
        Sp = s.BuildServiceProvider();
    }

    public async Task CreateTenantAsync(string id, bool active = true)
    {
        using (Tenants.UseSystem())
        {
            await TenantAdmin.CreateAsync(id, id.ToUpperInvariant());
            if (!active) await TenantAdmin.SetActiveAsync(id, false);
        }
    }

    /// <summary>A tenant with one principal ("alice@x.io") who has a password and the given permissions through a role.</summary>
    public async Task<(Guid PrincipalId, Guid RoleId)> SeedUserAsync(string tenant, string identifier = "alice@x.io", string[]? permissions = null, bool roleMfa = false, bool withPassword = true)
    {
        using var _ = Tenants.Use(tenant);
        var role = await Roles.CreateAsync("staff", permissions ?? [Perm.OrdersRead], roleMfa);
        var p = await Principals.CreateAsync(identifier, "Alice");
        await Principals.AssignRoleAsync(p.Id, role.Id);
        if (withPassword) await Principals.SetPasswordAsync(p.Id, Password);
        return (p.Id, role.Id);
    }

    public Task<AuthResult> LoginAsync(string tenant, string identifier = "alice@x.io", string password = Password)
        => Auth.AuthenticateAsync(new PasswordAuthRequest(tenant, identifier, password));

    public static string CodeFor(string secretBase32, DateTimeOffset at) => Totp.Compute(Totp.Base32Decode(secretBase32), Totp.StepFor(at));

    public ValueTask DisposeAsync() => Sp.DisposeAsync();
}
