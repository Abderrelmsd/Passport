namespace Passport.Tests;

public class AuthenticationTests
{
    private static AuthSuccess Ok(AuthResult r) => Assert.IsType<AuthSuccess>(r);
    private static AuthFailureReason Fail(AuthResult r) => Assert.IsType<AuthFailure>(r).Reason;

    [Fact]
    public async Task Password_login_returns_a_session_token_embedding_permissions()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        var (pid, _) = await env.SeedUserAsync("acme", permissions: [Perm.OrdersRead, Perm.OrdersWrite]);

        var ok = Ok(await env.LoginAsync("acme", " Alice@X.io "));
        Assert.Equal(pid, ok.PrincipalId);
        Assert.Equal([Perm.OrdersRead, Perm.OrdersWrite], ok.Permissions);

        var session = (await env.Sessions.ValidateAsync(ok.SessionToken))!;
        Assert.Equal(pid, session.PrincipalId);
        Assert.Equal("acme", session.TenantId);
        Assert.Equal([Perm.OrdersRead, Perm.OrdersWrite], session.Permissions);
        Assert.True(session.Has(Perm.OrdersWrite));
        Assert.False(session.Has(Perm.UsersManage));
        Assert.False(session.MfaVerified);
        Assert.Equal(env.Time.Now + TimeSpan.FromMinutes(15), ok.ExpiresAt);
    }

    [Fact]
    public async Task Wrong_password_and_unknown_user_and_unknown_tenant_are_indistinguishable()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        await env.SeedUserAsync("acme");

        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.LoginAsync("acme", password: "wrong password!")));
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.LoginAsync("acme", "nobody@x.io")));
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.LoginAsync("nope")));
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.LoginAsync("")));
    }

    [Fact]
    public async Task Logging_into_another_tenant_with_valid_credentials_fails()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme"); await env.CreateTenantAsync("globex");
        await env.SeedUserAsync("acme");
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.LoginAsync("globex")));
    }

    [Fact]
    public async Task Account_locks_after_repeated_failures_and_unlocks_after_the_duration()
    {
        await using var env = new Env(configure: o => { o.MaxFailedPasswordAttempts = 3; o.LockoutDuration = TimeSpan.FromMinutes(10); });
        await env.CreateTenantAsync("acme");
        await env.SeedUserAsync("acme");

        for (var i = 0; i < 3; i++) Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.LoginAsync("acme", password: "nope nope nope")));
        Assert.Equal(AuthFailureReason.AccountLocked, Fail(await env.LoginAsync("acme"))); // even the right password is refused

        env.Time.Advance(TimeSpan.FromMinutes(11));
        Ok(await env.LoginAsync("acme"));
        for (var i = 0; i < 2; i++) await env.LoginAsync("acme", password: "nope nope nope");
        Ok(await env.LoginAsync("acme")); // counter was reset by the success
    }

    [Fact]
    public async Task Disabled_principal_and_disabled_tenant_cannot_log_in()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        var (pid, _) = await env.SeedUserAsync("acme");

        using (env.Tenants.Use("acme")) await env.Principals.SetActiveAsync(pid, false);
        Assert.Equal(AuthFailureReason.AccountDisabled, Fail(await env.LoginAsync("acme")));
        using (env.Tenants.Use("acme")) await env.Principals.SetActiveAsync(pid, true);
        Ok(await env.LoginAsync("acme"));

        using (env.Tenants.UseSystem()) await env.TenantAdmin.SetActiveAsync("acme", false);
        Assert.Equal(AuthFailureReason.TenantDisabled, Fail(await env.LoginAsync("acme")));
    }

    [Fact]
    public async Task Principal_without_a_password_cannot_password_login()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        await env.SeedUserAsync("acme", withPassword: false);
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.LoginAsync("acme")));
    }

    [Fact]
    public async Task Oidc_and_saml_logins_map_external_subjects_to_principals()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        var (pid, _) = await env.SeedUserAsync("acme", withPassword: false);
        using (env.Tenants.Use("acme"))
        {
            await env.Principals.LinkOidcAsync(pid, "google", "sub-123");
            await env.Principals.LinkSamlAsync(pid, "https://idp.corp", "alice@corp");
            await Assert.ThrowsAsync<PassportConflictException>(() => env.Principals.LinkOidcAsync(pid, "google", "sub-123"));
        }

        Assert.Equal(pid, Ok(await env.Auth.AuthenticateAsync(new ExternalAuthRequest("acme", ExternalProviderKind.Oidc, "google", "sub-123"))).PrincipalId);
        Assert.Equal(pid, Ok(await env.Auth.AuthenticateAsync(new ExternalAuthRequest("acme", ExternalProviderKind.Saml, "https://idp.corp", "alice@corp"))).PrincipalId);
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.Auth.AuthenticateAsync(new ExternalAuthRequest("acme", ExternalProviderKind.Oidc, "google", "other"))));
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.Auth.AuthenticateAsync(new ExternalAuthRequest("acme", ExternalProviderKind.Oidc, "github", "sub-123"))));
    }

    [Fact]
    public async Task Ldap_login_requires_an_authenticator_and_a_linked_dn()
    {
        await using (var none = new Env())
        {
            await none.CreateTenantAsync("acme");
            Assert.Equal(AuthFailureReason.MethodNotConfigured, Fail(await none.Auth.AuthenticateAsync(new LdapAuthRequest("acme", "corp", "alice", "ldap-pass"))));
        }
        await using var env = new Env(ldap: true);
        await env.CreateTenantAsync("acme");
        var (pid, _) = await env.SeedUserAsync("acme", withPassword: false);
        using (env.Tenants.Use("acme")) await env.Principals.LinkLdapAsync(pid, "corp", "uid=alice,dc=corp");

        Assert.Equal(pid, Ok(await env.Auth.AuthenticateAsync(new LdapAuthRequest("acme", "corp", "alice", "ldap-pass"))).PrincipalId);
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.Auth.AuthenticateAsync(new LdapAuthRequest("acme", "corp", "alice", "bad"))));
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.Auth.AuthenticateAsync(new LdapAuthRequest("acme", "corp", "bob", "ldap-pass")))); // valid bind, no link
    }

    [Fact]
    public async Task Passkey_login_updates_sign_count_and_satisfies_mfa_by_default()
    {
        await using var env = new Env(passkeys: true);
        await env.CreateTenantAsync("acme");
        var (pid, _) = await env.SeedUserAsync("acme", roleMfa: true, withPassword: false); // role requires MFA
        var credId = new byte[] { 1, 2, 3 };
        using (env.Tenants.Use("acme")) await env.Principals.RegisterPasskeyAsync(pid, credId, [9], "laptop");

        var ok = Ok(await env.Auth.AuthenticateAsync(new PasskeyAuthRequest("acme", credId, "valid")));
        Assert.True((await env.Sessions.ValidateAsync(ok.SessionToken))!.MfaVerified);
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.Auth.AuthenticateAsync(new PasskeyAuthRequest("acme", credId, "forged"))));
        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.Auth.AuthenticateAsync(new PasskeyAuthRequest("acme", [7, 7], "valid"))));

        await using var strict = new Env(passkeys: true, configure: o => o.PasskeySatisfiesMfa = false);
        await strict.CreateTenantAsync("acme");
        var (p2, _) = await strict.SeedUserAsync("acme", roleMfa: true, withPassword: false);
        using (strict.Tenants.Use("acme")) await strict.Principals.RegisterPasskeyAsync(p2, credId, [9]);
        Assert.Equal(AuthFailureReason.MfaEnrollmentRequired, Fail(await strict.Auth.AuthenticateAsync(new PasskeyAuthRequest("acme", credId, "valid"))));
    }

    [Fact]
    public async Task Passkey_without_a_verifier_is_not_configured()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        Assert.Equal(AuthFailureReason.MethodNotConfigured, Fail(await env.Auth.AuthenticateAsync(new PasskeyAuthRequest("acme", [1], "valid"))));
    }

    [Fact]
    public async Task Session_tokens_reject_tampering_and_expiry()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        await env.SeedUserAsync("acme");
        var token = Ok(await env.LoginAsync("acme")).SessionToken;

        Assert.NotNull(await env.Sessions.ValidateAsync(token));
        var parts = token.Split('.');
        Assert.Null(await env.Sessions.ValidateAsync($"{parts[0]}.{parts[1]}x.{parts[2]}"));
        Assert.Null(await env.Sessions.ValidateAsync("garbage"));

        env.Time.Advance(TimeSpan.FromMinutes(17)); // 15 min lifetime + 1 min skew
        Assert.Null(await env.Sessions.ValidateAsync(token));
    }
}
