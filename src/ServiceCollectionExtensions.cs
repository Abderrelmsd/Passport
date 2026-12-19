using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Bedrock;
using Passport.Data;

namespace Passport;

internal sealed class BedrockPassportDbFactory(IBedrockDbContextFactory<PassportDb> inner) : IPassportDbFactory
{
    public PassportDb CreateTenant() => inner.CreateTenant();
    public PassportDb CreateSystem() => inner.CreateSystem();
}

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers Passport's services. Requires Cipher (<c>AddCipher</c>) and Bedrock (<c>AddBedrock</c>); call
    /// <see cref="AddPassportBedrockData"/> for the Postgres-backed store, or register your own <see cref="IPassportDbFactory"/>.
    /// </summary>
    /// <param name="catalog">The product's fixed permission catalog.</param>
    public static IServiceCollection AddPassport(this IServiceCollection services, IPermissionCatalog catalog, Action<PassportOptions>? configure = null)
    {
        var o = services.AddOptions<PassportOptions>();
        if (configure is not null) o.Configure(configure);
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(catalog);
        services.TryAddSingleton<IPassportTenant>(sp => new AmbientPassportTenant(sp.GetRequiredService<ITenantContextAccessor>()));
        services.TryAddSingleton<KeyProvisioner>();
        services.TryAddSingleton<ISessionTokenService, SessionTokenService>();
        services.TryAddSingleton<IAuthenticationService, AuthenticationService>();
        services.TryAddSingleton<IRoleService, RoleService>();
        services.TryAddSingleton<IPrincipalService, PrincipalService>();
        services.TryAddSingleton<IMfaService, MfaService>();
        services.TryAddSingleton<IAccountService, AccountService>();
        services.TryAddSingleton<ITenantAdmin, TenantAdmin>();
        return services;
    }

    /// <summary>
    /// Stores Passport data in its own database, apart from the product's Bedrock tenancy: every account lives in one realm (a product whose
    /// users belong to many organizations keeps them global). Row-level security still applies, with <c>app.tenant_id</c> set to the realm on each
    /// connection, and Passport's services act on the realm whatever the product's ambient tenant is (another tenant cannot be used);
    /// <see cref="ITenantAdmin"/> uses the same data source as a system context. Run <c>PassportDb.GenerateSchemaScript()</c> on it.
    /// </summary>
    public static IServiceCollection AddPassportDataSource(this IServiceCollection services, Npgsql.NpgsqlDataSource dataSource, string realm)
    {
        ArgumentNullException.ThrowIfNull(dataSource);
        ArgumentException.ThrowIfNullOrWhiteSpace(realm);
        services.RemoveAll<IPassportDbFactory>();
        services.AddSingleton<IPassportDbFactory>(new DataSourcePassportDbFactory(dataSource, realm));
        services.RemoveAll<IPassportTenant>();
        services.AddSingleton<IPassportTenant>(new RealmPassportTenant(realm));
        return services;
    }

    /// <summary>
    /// <see cref="AddPassportDataSource(IServiceCollection, Npgsql.NpgsqlDataSource, string)"/> with the data source resolved when first
    /// needed, for a product that builds its data sources from its own services (and configuration a test host may change late).
    /// </summary>
    public static IServiceCollection AddPassportDataSource(this IServiceCollection services, Func<IServiceProvider, Npgsql.NpgsqlDataSource> dataSource, string realm)
    {
        ArgumentNullException.ThrowIfNull(dataSource);
        ArgumentException.ThrowIfNullOrWhiteSpace(realm);
        services.RemoveAll<IPassportDbFactory>();
        services.AddSingleton<IPassportDbFactory>(sp => new DataSourcePassportDbFactory(dataSource(sp), realm));
        services.RemoveAll<IPassportTenant>();
        services.AddSingleton<IPassportTenant>(new RealmPassportTenant(realm));
        return services;
    }

    /// <summary>Stores Passport data in Postgres through Bedrock (RLS-protected, tenant + system connections).</summary>
    public static IServiceCollection AddPassportBedrockData(this IServiceCollection services)
    {
        services.AddBedrockDbContext<PassportDb>();
        services.TryAddSingleton<IPassportDbFactory, BedrockPassportDbFactory>();
        return services;
    }
}
