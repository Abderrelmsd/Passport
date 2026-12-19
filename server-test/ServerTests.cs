using System.Net;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Bedrock;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Passport.Server.Tests;

public sealed class ServerTests(Pg pg) : IClassFixture<Pg>
{
    [Fact]
    public async Task Code_flow_with_pkce_issues_tokens_carrying_the_users_permissions()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        var alice = await host.SeedUserAsync("acme", [Perm.OrdersRead]);
        await host.RegisterAsync(Host.FirstPartyWeb);
        var (verifier, challenge) = Host.Pkce();

        var anonymous = await host.AuthorizeAsync("web", "openid profile email offline_access api", null, challenge);
        Assert.StartsWith("/login?returnUrl=", anonymous.Headers.Location!.ToString());

        var code = Host.CodeFrom(await host.AuthorizeAsync("web", "openid profile email offline_access api", $"{alice}|acme", challenge));
        Assert.NotNull(code);
        var tokens = await host.TokenAsync(("grant_type", "authorization_code"), ("client_id", "web"), ("code", code!), ("redirect_uri", Host.Redirect), ("code_verifier", verifier));
        Assert.True(tokens.TryGetProperty("id_token", out _));
        Assert.True(tokens.TryGetProperty("refresh_token", out _));

        var (status, me) = await host.MeAsync(tokens.GetProperty("access_token").GetString());
        Assert.Equal(200, status);
        Assert.Equal(alice.ToString(), me!.Value.GetProperty("sub").GetString());
        Assert.Equal("acme", me.Value.GetProperty("tenant").GetString());
        Assert.Equal([Perm.OrdersRead], me.Value.GetProperty("perms").EnumerateArray().Select(p => p.GetString()));

        var info = await host.Http.SendAsync(new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo") { Headers = { Authorization = new("Bearer", tokens.GetProperty("access_token").GetString()) } });
        Assert.Contains("alice@x.io", await info.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Refresh_reads_permissions_again_and_stops_for_a_deactivated_user()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        var alice = await host.SeedUserAsync("acme", [Perm.OrdersRead]);
        await host.RegisterAsync(Host.FirstPartyWeb);
        var (verifier, challenge) = Host.Pkce();
        var code = Host.CodeFrom(await host.AuthorizeAsync("web", "openid offline_access api", $"{alice}|acme", challenge))!;
        var tokens = await host.TokenAsync(("grant_type", "authorization_code"), ("client_id", "web"), ("code", code), ("redirect_uri", Host.Redirect), ("code_verifier", verifier));

        var tenants = host.Services.GetRequiredService<ITenantContextAccessor>();
        using (tenants.Use("acme"))
        {
            var roles = host.Services.GetRequiredService<IRoleService>();
            var role = (await roles.ListAsync()).Single();
            await roles.UpdateAsync(role.Id, [Perm.OrdersRead, Perm.OrdersWrite], false);
        }

        var refreshed = await host.TokenAsync(("grant_type", "refresh_token"), ("client_id", "web"), ("refresh_token", tokens.GetProperty("refresh_token").GetString()!));
        var (_, me) = await host.MeAsync(refreshed.GetProperty("access_token").GetString());
        Assert.Equal([Perm.OrdersRead, Perm.OrdersWrite], me!.Value.GetProperty("perms").EnumerateArray().Select(p => p.GetString()));

        using (tenants.Use("acme")) await host.Services.GetRequiredService<IPrincipalService>().SetActiveAsync(alice, false);
        var refused = await host.TokenAsync(("grant_type", "refresh_token"), ("client_id", "web"), ("refresh_token", refreshed.GetProperty("refresh_token").GetString()!));
        Assert.Equal(Errors.InvalidGrant, refused.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Pkce_is_required()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        var alice = await host.SeedUserAsync("acme", [Perm.OrdersRead]);
        await host.RegisterAsync(Host.FirstPartyWeb);
        var response = await host.AuthorizeAsync("web", "openid api", $"{alice}|acme", challenge: null);
        Assert.Null(Host.CodeFrom(response));
        Assert.Contains("invalid_request", (response.Headers.Location?.ToString() ?? "") + await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Third_party_clients_ask_for_consent_once_and_get_only_their_scopes_permissions()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        var alice = await host.SeedUserAsync("acme", [Perm.OrdersRead, Perm.OrdersWrite]);
        await host.RegisterAsync(new ClientRegistration("partner", "Partner App", ClientKind.Public, [Scopes.OpenId, "orders"]) { Tenant = "acme", RedirectUris = [new Uri(Host.Redirect)] });
        var (verifier, challenge) = Host.Pkce();

        var ask = await host.AuthorizeAsync("partner", "openid orders", $"{alice}|acme", challenge);
        var consentUrl = ask.Headers.Location!.ToString();
        Assert.StartsWith("/consent?", consentUrl);
        var query = QueryHelpers.ParseQuery(new Uri("https://x" + consentUrl).Query);
        using (var scope = host.Services.CreateScope())
        {
            var view = await scope.ServiceProvider.GetRequiredService<IPassportConsent>().DescribeAsync(query["consent_token"]!, alice.ToString());
            Assert.Equal("Partner App", view!.ClientName);
            Assert.Contains(view.Scopes, s => s.DisplayName == "Read your orders");
            Assert.Null(await scope.ServiceProvider.GetRequiredService<IPassportConsent>().DescribeAsync(query["consent_token"]!, Guid.NewGuid().ToString()));
        }

        // A decision without the token (another site posting for the user) only leads back to the consent page.
        var forged = await PostAuthorize(host, alice, query.Where(q => q.Key != "consent_token").Append(new("passport_consent", "accept")));
        Assert.StartsWith("/consent?", forged.Headers.Location!.ToString());

        var accepted = await PostAuthorize(host, alice, query.Append(new("passport_consent", "accept")));
        var code = Host.CodeFrom(accepted);
        Assert.NotNull(code);
        var tokens = await host.TokenAsync(("grant_type", "authorization_code"), ("client_id", "partner"), ("code", code!), ("redirect_uri", Host.Redirect), ("code_verifier", verifier));
        var (_, me) = await host.MeAsync(tokens.GetProperty("access_token").GetString());
        Assert.Equal([Perm.OrdersRead], me!.Value.GetProperty("perms").EnumerateArray().Select(p => p.GetString()));

        // Remembered: the next request goes straight through.
        Assert.NotNull(Host.CodeFrom(await host.AuthorizeAsync("partner", "openid orders", $"{alice}|acme", Host.Pkce().Challenge)));

        var bob = await host.SeedUserAsync("other", [Perm.OrdersRead], "bob@y.io");
        var foreign = await host.AuthorizeAsync("partner", "openid orders", $"{bob}|other", Host.Pkce().Challenge);
        Assert.Contains("access_denied", foreign.Headers.Location?.ToString() ?? "");
    }

    [Fact]
    public async Task A_declined_consent_is_access_denied()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        var alice = await host.SeedUserAsync("acme", [Perm.OrdersRead]);
        await host.RegisterAsync(new ClientRegistration("partner", "Partner App", ClientKind.Public, [Scopes.OpenId, "orders"]) { Tenant = "acme", RedirectUris = [new Uri(Host.Redirect)] });
        var ask = await host.AuthorizeAsync("partner", "openid orders", $"{alice}|acme", Host.Pkce().Challenge);
        var query = QueryHelpers.ParseQuery(new Uri("https://x" + ask.Headers.Location).Query);
        var denied = await PostAuthorize(host, alice, query.Append(new("passport_consent", "deny")));
        Assert.Contains("error=access_denied", denied.Headers.Location!.ToString());
    }

    private static Task<HttpResponseMessage> PostAuthorize(Host host, Guid user, IEnumerable<KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues>> form)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/connect/authorize")
        {
            Content = new FormUrlEncodedContent(form.Select(f => new KeyValuePair<string, string>(f.Key, f.Value.ToString()))),
        };
        request.Headers.Add("X-Test-User", $"{user}|acme");
        return host.Http.SendAsync(request);
    }

    [Fact]
    public async Task Client_credentials_act_for_the_clients_tenant_with_the_scopes_permissions()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        var (secret, _) = await host.RegisterAsync(new ClientRegistration("integration", "Warehouse sync", ClientKind.Confidential, ["orders"])
        {
            Tenant = "acme", AuthorizationCode = false, ClientCredentials = true, RefreshTokens = false,
        });

        var tokens = await host.TokenAsync(("grant_type", "client_credentials"), ("client_id", "integration"), ("client_secret", secret!), ("scope", "orders"));
        var (status, me) = await host.MeAsync(tokens.GetProperty("access_token").GetString());
        Assert.Equal(200, status);
        Assert.Equal(("integration", "acme"), (me!.Value.GetProperty("sub").GetString(), me.Value.GetProperty("tenant").GetString()));
        Assert.Equal([Perm.OrdersRead], me.Value.GetProperty("perms").EnumerateArray().Select(p => p.GetString()));

        Assert.Equal(Errors.InvalidClient, (await host.TokenAsync(("grant_type", "client_credentials"), ("client_id", "integration"), ("client_secret", "wrong"), ("scope", "orders"))).GetProperty("error").GetString());
        // A scope the client was not given is refused (OpenIddict reports it as invalid_request).
        Assert.Contains((await host.TokenAsync(("grant_type", "client_credentials"), ("client_id", "integration"), ("client_secret", secret!), ("scope", "api"))).GetProperty("error").GetString(), new[] { Errors.InvalidScope, Errors.InvalidRequest });
        Assert.Equal(401, (await host.MeAsync("not-a-token")).Status);
    }

    [Fact]
    public async Task Api_keys_carry_their_tenant_and_scopes_and_stop_when_revoked()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        var keys = host.Services.GetRequiredService<IApiKeys>();
        var (key, plaintext) = await keys.CreateAsync("acme", "Shop", ["orders"]);

        var (status, me) = await host.MeAsync(apiKey: plaintext);
        Assert.Equal(200, status);
        Assert.Equal("acme", me!.Value.GetProperty("tenant").GetString());
        Assert.Equal([Perm.OrdersRead], me.Value.GetProperty("perms").EnumerateArray().Select(p => p.GetString()));
        Assert.Equal(401, (await host.MeAsync(apiKey: plaintext[..^1] + (plaintext[^1] == 'a' ? 'b' : 'a'))).Status);
        Assert.NotNull((await keys.ListAsync("acme")).Single().LastUsedAt);
        Assert.Empty(await keys.ListAsync("other"));

        await Assert.ThrowsAsync<PassportServerException>(() => keys.RevokeAsync("other", key.Id));
        await keys.RevokeAsync("acme", key.Id);
        Assert.Equal(401, (await host.MeAsync(apiKey: plaintext)).Status);
        await Assert.ThrowsAsync<PassportServerException>(() => keys.CreateAsync("acme", "Everything", ["api"]));   // "all of the user's" means nothing for a key
    }

    [Fact]
    public async Task Registration_refuses_unsafe_clients_and_tenants_manage_only_their_own()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        using var scope = host.Services.CreateScope();
        var registry = scope.ServiceProvider.GetRequiredService<IClientRegistry>();
        var e = await Assert.ThrowsAsync<PassportServerException>(() => registry.RegisterAsync(new ClientRegistration("bad", "Bad", ClientKind.Public, ["nope"])
        {
            RedirectUris = [new Uri("http://evil.example/cb")], ClientCredentials = true,
        }));
        Assert.Contains("Unknown scope 'nope'.", e.Errors);
        Assert.Contains(e.Errors, x => x.Contains("HTTPS"));
        Assert.Contains(e.Errors, x => x.Contains("confidential"));

        await registry.RegisterAsync(new ClientRegistration("mine", "Mine", ClientKind.Confidential, ["orders"]) { Tenant = "acme", RedirectUris = [new Uri(Host.Redirect)] });
        Assert.Single(await registry.ListAsync("acme"));
        Assert.Empty(await registry.ListAsync("other"));
        await Assert.ThrowsAsync<PassportServerException>(() => registry.DeleteAsync("other", "mine"));
        Assert.NotEmpty(await registry.RotateSecretAsync("acme", "mine"));
        await registry.DeleteAsync("acme", "mine");
        Assert.Empty(await registry.ListAsync("acme"));
    }

    [Fact]
    public async Task Discovery_advertises_the_flows()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        var json = await host.Http.GetStringAsync("/.well-known/openid-configuration");
        Assert.Contains("\"code_challenge_methods_supported\"", json);
        Assert.Contains("client_credentials", json);
        Assert.Equal(HttpStatusCode.OK, (await host.Http.GetAsync("/.well-known/jwks")).StatusCode);
    }

    [Fact]
    public async Task Keys_from_the_key_store_are_shared_by_every_instance()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var store = new Cipher.Keys.InMemoryKeyStore();
        await using var first = await Host.StartAsync(pg, store);
        var (secret, _) = await first.RegisterAsync(new ClientRegistration("sync", "Sync", ClientKind.Confidential, ["orders"])
        {
            Tenant = "acme", AuthorizationCode = false, ClientCredentials = true, RefreshTokens = false,
        });
        var token = (await first.TokenAsync(("grant_type", "client_credentials"), ("client_id", "sync"), ("client_secret", secret!), ("scope", "orders"))).GetProperty("access_token").GetString();

        // Another instance on the same store and database accepts the first one's token and publishes the same key.
        await using var second = await Host.StartAsync(pg, store, first.Database);
        Assert.Equal(200, (await second.MeAsync(token)).Status);
        Assert.Contains($"\"{CipherKeyIds.DefaultSigning}:1\"", await second.Http.GetStringAsync("/.well-known/jwks"));
        await using var stranger = await Host.StartAsync(pg, new Cipher.Keys.InMemoryKeyStore(), first.Database);
        Assert.Equal(401, (await stranger.MeAsync(token)).Status);
    }

    [Fact]
    public async Task Saving_a_first_party_client_again_keeps_its_sign_ins()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        var alice = await host.SeedUserAsync("acme", [Perm.OrdersRead]);
        using (var scope = host.Services.CreateScope()) await scope.ServiceProvider.GetRequiredService<IClientRegistry>().SaveAsync(Host.FirstPartyWeb);
        var (verifier, challenge) = Host.Pkce();
        var code = Host.CodeFrom(await host.AuthorizeAsync("web", "openid offline_access api", $"{alice}|acme", challenge));
        var tokens = await host.TokenAsync(("grant_type", "authorization_code"), ("client_id", "web"), ("code", code!), ("redirect_uri", Host.Redirect), ("code_verifier", verifier));

        using (var scope = host.Services.CreateScope())
        {
            var registry = scope.ServiceProvider.GetRequiredService<IClientRegistry>();
            await registry.SaveAsync(Host.FirstPartyWeb with { DisplayName = "Example (renamed)" });
            await Assert.ThrowsAsync<PassportServerException>(() => registry.SaveAsync(Host.FirstPartyWeb with { Kind = ClientKind.Confidential }));
        }

        var refreshed = await host.TokenAsync(("grant_type", "refresh_token"), ("client_id", "web"), ("refresh_token", tokens.GetProperty("refresh_token").GetString()!));
        Assert.True(refreshed.TryGetProperty("access_token", out _));
    }

    [Fact]
    public async Task A_native_app_may_use_its_own_scheme_and_nothing_else_may()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        await using var host = await Host.StartAsync(pg);
        using var scope = host.Services.CreateScope();
        var registry = scope.ServiceProvider.GetRequiredService<IClientRegistry>();
        await registry.RegisterAsync(new ClientRegistration("app", "App", ClientKind.Public, ["api"]) { RedirectUris = [new Uri("com.example.app:/callback")] });
        await Assert.ThrowsAsync<PassportServerException>(() => registry.RegisterAsync(new ClientRegistration("server", "Server", ClientKind.Confidential, ["api"]) { RedirectUris = [new Uri("com.example.app:/callback")] }));
        await Assert.ThrowsAsync<PassportServerException>(() => registry.RegisterAsync(new ClientRegistration("plain", "Plain", ClientKind.Public, ["api"]) { RedirectUris = [new Uri("myapp:/callback")] }));
    }

    [Fact]
    public async Task Instances_share_the_data_protection_key_ring()
    {
        Assert.SkipUnless(pg.Available, pg.Reason);
        var store = new Cipher.Keys.InMemoryKeyStore();
        await using var first = await Host.StartAsync(pg, store);
        await using var second = await Host.StartAsync(pg, store, first.Database);
        var sealedText = first.Services.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>().CreateProtector("test").Protect("hello");
        Assert.Equal("hello", second.Services.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>().CreateProtector("test").Unprotect(sealedText));

        using var db = await first.Services.GetRequiredService<IDbContextFactory<PassportServerDb>>().CreateDbContextAsync();
        var row = await db.DataProtectionKeys.FirstAsync();
        Assert.DoesNotContain("<masterKey", System.Text.Encoding.UTF8.GetString(row.Envelope));
    }
}
