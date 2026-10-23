using Bedrock;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Npgsql;

namespace Passport.Data;

/// <summary>Contexts on one data source for one realm: the realm is set on each connection (session scope), whatever the product's Bedrock does.</summary>
internal sealed class DataSourcePassportDbFactory(NpgsqlDataSource dataSource, string realm) : IPassportDbFactory
{
    private readonly FixedTenantContext _realm = new(realm);
    private readonly IOptions<BedrockOptions> _options = Options.Create(new BedrockOptions { ConnectionString = "unused", TenantScope = TenantScope.Connection });

    public PassportDb CreateTenant() => new(
        new DbContextOptionsBuilder<PassportDb>().UseNpgsql(dataSource)
            .AddInterceptors(new TenantConnectionInterceptor(_realm, _options), new TenantSaveChangesInterceptor(_realm)).Options,
        _realm);

    public PassportDb CreateSystem() => new(new DbContextOptionsBuilder<PassportDb>().UseNpgsql(dataSource).Options, FixedTenantContext.System);
}
