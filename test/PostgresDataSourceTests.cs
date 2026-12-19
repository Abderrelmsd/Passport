using Bedrock;
using Cipher;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Passport.Data;
using Testcontainers.PostgreSql;

namespace Passport.Tests;

public sealed class PgFixture : IAsyncLifetime
{
    private PostgreSqlContainer? _c;
    public bool Available { get; private set; }
    public string Reason { get; private set; } = "Docker/Postgres unavailable";
    public NpgsqlDataSource? DataSource { get; private set; }

    public async ValueTask InitializeAsync()
    {
        try
        {
            _c = new PostgreSqlBuilder("postgres:17-alpine").Build();
            await _c.StartAsync();
            var admin = _c.GetConnectionString();
            using var design = new PassportDb(new DbContextOptionsBuilder<PassportDb>().UseNpgsql(admin).Options, FixedTenantContext.System);
            await using var connection = new NpgsqlConnection(admin);
            await connection.OpenAsync();
            foreach (var sql in new[]
            {
                design.GenerateSchemaScript(),
                "CREATE ROLE accounts LOGIN PASSWORD 'accounts' NOBYPASSRLS",
                "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO accounts",
                "INSERT INTO passport_tenants (id, \"Name\", \"DefaultLocale\", \"IsActive\", \"CreatedAt\") VALUES ('accounts', 'Accounts', 'en', true, now())",
            })
            {
                await using var cmd = new NpgsqlCommand(sql, connection);
                await cmd.ExecuteNonQueryAsync();
            }

            DataSource = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(admin) { Username = "accounts", Password = "accounts" }.ConnectionString);
            Available = true;
        }
        catch (Exception ex) { Reason = "Docker/Postgres unavailable: " + ex.GetType().Name + ": " + ex.Message; }
    }

    public async ValueTask DisposeAsync()
    {
        if (DataSource is not null) await DataSource.DisposeAsync();
        if (_c is not null) await _c.DisposeAsync();
    }
}

/// <summary>Passport on its own database: every account in one realm, with row-level security set per connection, whatever the app's Bedrock is.</summary>
public class PostgresDataSourceTests(PgFixture pg) : IClassFixture<PgFixture>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Accounts_in_one_realm_sign_up_and_sign_in()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var s = new ServiceCollection();
        s.AddLogging();
        s.AddCipher(o => o.PasswordHashIterations = 10_000);
        s.AddSingleton<AmbientTenantContext>();
        s.AddSingleton<ITenantContextAccessor>(sp => sp.GetRequiredService<AmbientTenantContext>());
        s.AddSingleton<ITenantContext>(sp => sp.GetRequiredService<AmbientTenantContext>());
        s.AddPassport(PermissionCatalog.FromTypes(typeof(Perm)));
        s.AddPassportDataSource(pg.DataSource!, "accounts");
        await using var sp = s.BuildServiceProvider();

        using (sp.GetRequiredService<ITenantContextAccessor>().Use("accounts"))
        {
            await sp.GetRequiredService<IAccountService>().RegisterAsync("ada@example.test", "long enough password", "Ada", Ct);
        }

        var signedIn = Assert.IsType<AuthSuccess>(await sp.GetRequiredService<IAuthenticationService>()
            .AuthenticateAsync(new PasswordAuthRequest("accounts", "ada@example.test", "long enough password"), Ct));
        Assert.IsType<AuthSuccess>(await sp.GetRequiredService<IAuthenticationService>().RefreshAsync("accounts", signedIn.RefreshToken!, Ct));

        // The rows carry the realm, and row-level security hides them from any other setting.
        await using var other = await pg.DataSource!.OpenConnectionAsync(Ct);
        await using (var set = new NpgsqlCommand("SELECT set_config('app.tenant_id', 'someone-else', false)", other)) await set.ExecuteNonQueryAsync(Ct);
        await using var count = new NpgsqlCommand("SELECT count(*) FROM passport_principals", other);
        Assert.Equal(0L, await count.ExecuteScalarAsync(Ct));
    }
    [Fact]
    public async Task Accounts_stay_in_the_realm_whatever_the_products_ambient_tenant()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var s = new ServiceCollection();
        s.AddLogging();
        s.AddCipher(o => o.PasswordHashIterations = 10_000);
        s.AddSingleton<AmbientTenantContext>();
        s.AddSingleton<ITenantContextAccessor>(sp => sp.GetRequiredService<AmbientTenantContext>());
        s.AddSingleton<ITenantContext>(sp => sp.GetRequiredService<AmbientTenantContext>());
        s.AddPassport(PermissionCatalog.FromTypes(typeof(Perm)));
        s.AddPassportDataSource(_ => pg.DataSource!, "accounts");
        await using var sp = s.BuildServiceProvider();

        // No ambient tenant at all (a sign-up before any organization), then the product's own tenant (an organization's request).
        var accounts = sp.GetRequiredService<IAccountService>();
        await accounts.RegisterAsync("grace@example.test", "long enough password", "Grace", Ct);
        using (sp.GetRequiredService<ITenantContextAccessor>().Use(Guid.NewGuid().ToString()))
        {
            var mfa = await sp.GetRequiredService<IMfaService>().BeginTotpEnrollmentAsync(
                (await sp.GetRequiredService<IPrincipalService>().FindByIdentifierAsync("grace@example.test", Ct))!.Id, Ct);
            Assert.NotEmpty(mfa.SecretBase32);
        }

        Assert.IsType<AuthSuccess>(await sp.GetRequiredService<IAuthenticationService>()
            .AuthenticateAsync(new PasswordAuthRequest("accounts", "grace@example.test", "long enough password"), Ct));
        Assert.Throws<TenantViolationException>(() => sp.GetRequiredService<IPassportTenant>().Use("someone-else"));

        var principals = sp.GetRequiredService<IPrincipalService>();
        var grace = (await principals.FindByIdentifierAsync("grace@example.test", Ct))!;
        await principals.SetDisplayNameAsync(grace.Id, "  Grace Hopper ", Ct);
        var many = await principals.GetManyAsync([grace.Id, Guid.NewGuid()], Ct);
        Assert.Equal("Grace Hopper", Assert.Single(many).DisplayName);
        await Assert.ThrowsAsync<PassportValidationException>(() => principals.SetDisplayNameAsync(grace.Id, " ", Ct));
    }
}
