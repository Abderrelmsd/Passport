using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Bedrock;
using Passport.Data;
using Passport.Web;

namespace Passport.Tests;

public class SchemaAndWebTests
{
    [Fact]
    public void Schema_script_protects_every_table_including_join_tables_and_isolates_tenants_by_id()
    {
        var options = new DbContextOptionsBuilder<PassportDb>().UseNpgsql("Host=localhost;Database=x").Options;
        using var db = new PassportDb(options, new FixedTenantContext("t"));
        var script = db.GenerateSchemaScript();

        foreach (var table in new[] { "passport_principals", "passport_roles", "passport_role_permissions", "passport_principal_roles", "passport_password_credentials",
                     "passport_oidc_links", "passport_saml_links", "passport_ldap_links", "passport_passkeys", "passport_mfa_factors", "passport_recovery_codes", "passport_mfa_challenges" })
        {
            Assert.Contains($"ALTER TABLE \"public\".\"{table}\" FORCE ROW LEVEL SECURITY", script);
            Assert.Contains($"CREATE POLICY tenant_isolation ON \"public\".\"{table}\" USING (\"tenant_id\" = current_setting('app.tenant_id', true))", script);
        }
        Assert.Contains("CREATE POLICY tenant_isolation ON \"public\".\"passport_tenants\" USING (\"id\" = current_setting('app.tenant_id', true))", script);
    }

    [Fact]
    public void Mfa_challenge_has_the_documented_shape()
    {
        var props = typeof(MfaChallenge).GetProperties().Select(p => p.Name).ToHashSet();
        Assert.Superset(new HashSet<string> { "Id", "TenantId", "PrincipalId", "ExpiresAt", "AttemptCount", "Consumed" }, props);
    }

    private static async Task<(WebApplication App, HttpClient Client, Env Env)> Start()
    {
        var env = new Env();
        var b = WebApplication.CreateBuilder();
        b.WebHost.UseTestServer();
        b.Logging.ClearProviders();
        foreach (var d in env.Sp.GetServices<ISessionTokenService>()) _ = d; // keep env alive
        b.Services.AddSingleton(env.Sp.GetRequiredService<ISessionTokenService>());
        b.Services.AddSingleton(env.Sp.GetRequiredService<ITenantContextAccessor>());
        b.Services.AddSingleton(env.Sp.GetRequiredService<ITenantContext>());
        b.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(new PassportOptions()));
        b.Services.AddPassportWeb();
        var app = b.Build();
        app.UseAuthentication();
        app.UsePassportTenant();
        app.UseAuthorization();
        app.MapGet("/orders", (ITenantContext t) => $"tenant={t.TenantId}").RequireAuthorization("perm:orders.read");
        app.MapGet("/admin", () => "admin").RequireAuthorization(p => p.RequirePermission(Perm.UsersManage));
        app.MapGet("/open", () => "open");
        await app.StartAsync();
        return (app, app.GetTestClient(), env);
    }

    [Fact]
    public async Task Bearer_token_authenticates_locally_authorizes_by_permission_and_sets_the_tenant()
    {
        var (app, client, env) = await Start();
        await using var _ = env; await using var __ = app;
        await env.CreateTenantAsync("acme");
        await env.SeedUserAsync("acme", permissions: [Perm.OrdersRead]);
        var token = ((AuthSuccess)await env.LoginAsync("acme")).SessionToken;

        Assert.Equal(System.Net.HttpStatusCode.OK, (await client.GetAsync("/open")).StatusCode);
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, (await client.GetAsync("/orders")).StatusCode);

        var req = new HttpRequestMessage(HttpMethod.Get, "/orders"); req.Headers.Authorization = new("Bearer", token);
        var ok = await client.SendAsync(req);
        Assert.Equal(System.Net.HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal("tenant=acme", await ok.Content.ReadAsStringAsync());

        var forbidden = new HttpRequestMessage(HttpMethod.Get, "/admin"); forbidden.Headers.Authorization = new("Bearer", token);
        Assert.Equal(System.Net.HttpStatusCode.Forbidden, (await client.SendAsync(forbidden)).StatusCode);

        var bad = new HttpRequestMessage(HttpMethod.Get, "/orders"); bad.Headers.Authorization = new("Bearer", token + "x");
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, (await client.SendAsync(bad)).StatusCode);
    }
}
