using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Bedrock;
using Cipher;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using Testcontainers.PostgreSql;
using Passport.Data;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Passport.Server.Tests;

public static class Perm
{
    [Permission("Read orders")] public const string OrdersRead = "orders.read";
    [Permission("Write orders")] public const string OrdersWrite = "orders.write";
}

internal sealed class InMemoryDbFactory(InMemoryDatabaseRoot root, string name, ITenantContext ambient) : IPassportDbFactory
{
    private PassportDb Make(ITenantContext t) =>
        new(new DbContextOptionsBuilder<PassportDb>().UseInMemoryDatabase(name, root).AddInterceptors(new TenantSaveChangesInterceptor(t)).Options, t);

    public PassportDb CreateTenant() => Make(ambient);
    public PassportDb CreateSystem() => Make(FixedTenantContext.System);
}

/// <summary>The product's sign-in cookie, reduced to a header: <c>X-Test-User: principal|tenant</c>. Challenges go to /login.</summary>
internal sealed class TestUserHandler(IOptionsMonitor<AuthenticationSchemeOptions> o, ILoggerFactory l, UrlEncoder e)
    : AuthenticationHandler<AuthenticationSchemeOptions>(o, l, e), IAuthenticationSignOutHandler
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-Test-User", out var value)) return Task.FromResult(AuthenticateResult.NoResult());
        var parts = value.ToString().Split('|');
        var identity = new ClaimsIdentity([new Claim("sub", parts[0]), new Claim("tenant_id", parts[1])], Scheme.Name);
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name)));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.Redirect("/login?returnUrl=" + Uri.EscapeDataString(properties.RedirectUri ?? "/"));
        return Task.CompletedTask;
    }

    public Task SignOutAsync(AuthenticationProperties? properties) => Task.CompletedTask;
}

/// <summary>One Postgres for the run; each host gets its own database (OpenIddict's store needs a relational provider).</summary>
public sealed class Pg : IAsyncLifetime
{
    private PostgreSqlContainer? _c;
    public string? ConnectionString { get; private set; }
    public bool Available { get; private set; }
    // xUnit rejects a null skip reason even when the test runs, so it is never null.
    public string Reason { get; private set; } = "Docker/Postgres unavailable";

    public async ValueTask InitializeAsync()
    {
        try
        {
            _c = new PostgreSqlBuilder("postgres:17-alpine").Build();
            await _c.StartAsync();
            ConnectionString = _c.GetConnectionString();
            Available = true;
        }
        catch (Exception ex) { Reason = "Docker/Postgres unavailable: " + ex.GetType().Name; }
    }

    public async Task<string> NewDatabaseAsync()
    {
        var name = "oidc_" + Guid.NewGuid().ToString("N")[..12];
        await using (var conn = new NpgsqlConnection(ConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand($"CREATE DATABASE {name}", conn);
            await cmd.ExecuteNonQueryAsync();
        }

        return new NpgsqlConnectionStringBuilder(ConnectionString) { Database = name }.ConnectionString;
    }

    public async ValueTask DisposeAsync()
    {
        if (_c is not null) await _c.DisposeAsync();
    }
}

/// <summary>An API host with Passport, the OIDC server, a test sign-in, and <c>/api/me</c> echoing the caller's claims.</summary>
public sealed class Host : IAsyncDisposable
{
    public const string Redirect = "https://app.example/callback";
    private readonly WebApplication _app;
    public HttpClient Http { get; }
    public IServiceProvider Services => _app.Services;

    public string Database
    {
        get
        {
            using var db = _app.Services.GetRequiredService<IDbContextFactory<PassportServerDb>>().CreateDbContext();
            return db.Database.GetConnectionString()!;
        }
    }

    private Host(WebApplication app)
    {
        _app = app;
        Http = app.GetTestClient();
    }

    /// <summary>A host; with <paramref name="keys"/>, its OIDC keys come from that Cipher key store, and <paramref name="database"/> is shared.</summary>
    public static async Task<Host> StartAsync(Pg pg, Cipher.Keys.IKeyStore? keys = null, string? database = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        var s = builder.Services;
        if (keys is not null) s.AddSingleton(keys);
        s.AddCipher(o => o.PasswordHashIterations = 10_000);
        var ambient = new AmbientTenantContext();
        s.AddSingleton(ambient);
        s.AddSingleton<ITenantContextAccessor>(ambient);
        s.AddSingleton<ITenantContext>(ambient);
        s.AddSingleton<IPassportDbFactory>(new InMemoryDbFactory(new InMemoryDatabaseRoot(), Guid.NewGuid().ToString(), ambient));
        s.AddPassport(PermissionCatalog.FromTypes(typeof(Perm)), o => o.MinPasswordLength = 8);
        var oidc = database ?? await pg.NewDatabaseAsync();
        s.AddPassportServer((_, db) => db.UseNpgsql(oidc), o =>
        {
            o.Development = true;
            if (keys is not null) { o.UseCipherKeys(); o.SharedDataProtection = true; }
            o.UserScheme = "Test";
            o.Scopes = [PassportServerScopes.Api, new ScopeDefinition("orders", "Read your orders", [Perm.OrdersRead])];
        });
        s.AddAuthentication("Test").AddScheme<AuthenticationSchemeOptions, TestUserHandler>("Test", null);
        s.AddAuthorization(o => o.AddPolicy("api", p => p.AddAuthenticationSchemes(ServiceCollectionExtensions.TokenScheme, ServiceCollectionExtensions.ApiKeyScheme).RequireAuthenticatedUser()));

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapPassportServer();
        app.MapGet("/api/me", (ClaimsPrincipal user) => new
        {
            sub = user.FindFirst("sub")?.Value,
            tenant = user.FindFirst("tenant_id")?.Value,
            perms = user.FindAll("perm").Select(c => c.Value).Order().ToArray(),
        }).RequireAuthorization("api");
        await using (var db = await app.Services.GetRequiredService<IDbContextFactory<PassportServerDb>>().CreateDbContextAsync()) await db.Database.EnsureCreatedAsync();
        await app.StartAsync();
        return new Host(app);
    }

    public async Task<Guid> SeedUserAsync(string tenant, string[] permissions, string identifier = "alice@x.io")
    {
        var tenants = Services.GetRequiredService<ITenantContextAccessor>();
        using (tenants.UseSystem()) await Services.GetRequiredService<ITenantAdmin>().CreateAsync(tenant, tenant);
        using var _ = tenants.Use(tenant);
        var role = await Services.GetRequiredService<IRoleService>().CreateAsync("staff", permissions);
        var p = await Services.GetRequiredService<IPrincipalService>().CreateAsync(identifier, "Alice");
        await Services.GetRequiredService<IPrincipalService>().AssignRoleAsync(p.Id, role.Id);
        return p.Id;
    }

    public async Task<(string? Secret, string ClientId)> RegisterAsync(ClientRegistration registration)
    {
        using var scope = Services.CreateScope();
        var (_, secret) = await scope.ServiceProvider.GetRequiredService<IClientRegistry>().RegisterAsync(registration);
        return (secret, registration.ClientId);
    }

    public static (string Verifier, string Challenge) Pkce()
    {
        var verifier = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var challenge = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return (verifier, challenge);
    }

    public Task<HttpResponseMessage> AuthorizeAsync(string clientId, string scope, string? user, string? challenge, string extra = "")
    {
        var url = $"/connect/authorize?client_id={clientId}&response_type=code&redirect_uri={Uri.EscapeDataString(Redirect)}&scope={Uri.EscapeDataString(scope)}&state=s1"
            + (challenge is null ? "" : $"&code_challenge={challenge}&code_challenge_method=S256") + extra;
        var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (user is not null) request.Headers.Add("X-Test-User", user);
        return Http.SendAsync(request);
    }

    public static string? CodeFrom(HttpResponseMessage response)
    {
        var location = response.Headers.Location?.ToString() ?? "";
        if (location.Length == 0) Console.WriteLine($"No redirect: {(int)response.StatusCode} {response.Content.ReadAsStringAsync().Result}");
        if (!location.StartsWith(Redirect, StringComparison.Ordinal)) return null;
        return Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(location).Query).TryGetValue("code", out var code) ? code.ToString() : null;
    }

    public async Task<JsonElement> TokenAsync(params (string Key, string Value)[] form)
    {
        var response = await Http.PostAsync("/connect/token", new FormUrlEncodedContent(form.Select(f => new KeyValuePair<string, string>(f.Key, f.Value))));
        var body = await response.Content.ReadAsStringAsync();
        if (body.Length == 0) throw new InvalidOperationException($"Token endpoint: {(int)response.StatusCode} with no body.");
        return JsonDocument.Parse(body).RootElement.Clone();
    }

    public async Task<(int Status, JsonElement? Body)> MeAsync(string? bearer = null, string? apiKey = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/me");
        if (bearer is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        if (apiKey is not null) request.Headers.Add("X-Api-Key", apiKey);
        var response = await Http.SendAsync(request);
        return ((int)response.StatusCode, response.IsSuccessStatusCode ? JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone() : null);
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    public static ClientRegistration FirstPartyWeb => new("web", "Example", ClientKind.Public, [Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.OfflineAccess, "api"])
    {
        RedirectUris = [new Uri(Redirect)], ConsentType = ConsentTypes.Implicit,
    };
}
