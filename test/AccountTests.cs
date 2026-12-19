using Microsoft.Extensions.DependencyInjection;

namespace Passport.Tests;

/// <summary>Self-service accounts and refresh tokens: sign-up, confirmation, reset, change, rotation and theft detection.</summary>
public class AccountTests
{
    private static AuthSuccess Ok(AuthResult r) => Assert.IsType<AuthSuccess>(r);
    private static AuthFailureReason Fail(AuthResult r) => Assert.IsType<AuthFailure>(r).Reason;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static IAccountService Accounts(Env env) => env.Sp.GetRequiredService<IAccountService>();

    [Fact]
    public async Task People_sign_up_confirm_their_email_and_sign_in()
    {
        await using var env = new Env(configure: o => o.RequireConfirmedEmail = true);
        await env.CreateTenantAsync("app");
        Registration registration;
        using (env.Tenants.Use("app"))
        {
            registration = await Accounts(env).RegisterAsync(" Ada@Example.test ", "long enough password", "Ada", Ct);
            await Assert.ThrowsAsync<PassportConflictException>(() => Accounts(env).RegisterAsync("ada@example.test", "another password", "Ada", Ct));
            await Assert.ThrowsAsync<PassportValidationException>(() => Accounts(env).RegisterAsync("bob@example.test", "short", "Bob", Ct));
        }

        Assert.Equal(AuthFailureReason.EmailNotConfirmed, Fail(await env.Auth.AuthenticateAsync(new PasswordAuthRequest("app", "ada@example.test", "long enough password"), Ct)));
        using (env.Tenants.Use("app"))
        {
            Assert.False(await Accounts(env).ConfirmEmailAsync(registration.Principal.Id, "not the token", Ct));
            Assert.True(await Accounts(env).ConfirmEmailAsync(registration.Principal.Id, registration.ConfirmationToken, Ct));
            Assert.False(await Accounts(env).ConfirmEmailAsync(registration.Principal.Id, registration.ConfirmationToken, Ct), "single use");
            Assert.True(await Accounts(env).IsEmailConfirmedAsync(registration.Principal.Id, Ct));
            Assert.Null(await Accounts(env).RequestEmailConfirmationAsync(registration.Principal.Id, Ct));
        }

        Ok(await env.Auth.AuthenticateAsync(new PasswordAuthRequest("app", "ada@example.test", "long enough password"), Ct));
    }

    [Fact]
    public async Task A_reset_link_works_once_and_in_time_and_signs_every_device_out()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("app");
        await env.SeedUserAsync("app");
        var before = Ok(await env.LoginAsync("app"));
        string token;
        using (env.Tenants.Use("app"))
        {
            Assert.Null(await Accounts(env).RequestPasswordResetAsync("nobody@x.io", Ct));
            var expired = (await Accounts(env).RequestPasswordResetAsync("alice@x.io", Ct))!;
            env.Time.Advance(TimeSpan.FromHours(2));
            Assert.False(await Accounts(env).ResetPasswordAsync("alice@x.io", expired, "a brand new password", Ct));
            token = (await Accounts(env).RequestPasswordResetAsync("alice@x.io", Ct))!;
            Assert.True(await Accounts(env).ResetPasswordAsync("alice@x.io", token, "a brand new password", Ct));
            Assert.False(await Accounts(env).ResetPasswordAsync("alice@x.io", token, "yet another password", Ct), "single use");
        }

        Assert.Equal(AuthFailureReason.InvalidCredentials, Fail(await env.LoginAsync("app")));
        Ok(await env.Auth.AuthenticateAsync(new PasswordAuthRequest("app", "alice@x.io", "a brand new password"), Ct));
        Assert.Equal(AuthFailureReason.RefreshInvalid, Fail(await env.Auth.RefreshAsync("app", before.RefreshToken!, Ct)));
    }

    [Fact]
    public async Task With_an_interval_an_account_gets_one_reset_or_confirmation_email_per_interval()
    {
        await using var env = new Env(configure: o => o.AccountEmailInterval = TimeSpan.FromMinutes(15));
        await env.CreateTenantAsync("app");
        await env.SeedUserAsync("app");
        using (env.Tenants.Use("app"))
        {
            var first = (await Accounts(env).RequestPasswordResetAsync("alice@x.io", Ct))!;
            Assert.Null(await Accounts(env).RequestPasswordResetAsync("alice@x.io", Ct));
            env.Time.Advance(TimeSpan.FromMinutes(10));
            Assert.Null(await Accounts(env).RequestPasswordResetAsync("ALICE@x.io", Ct));
            env.Time.Advance(TimeSpan.FromMinutes(6));
            var second = (await Accounts(env).RequestPasswordResetAsync("alice@x.io", Ct))!;
            Assert.False(await Accounts(env).ResetPasswordAsync("alice@x.io", first, "a brand new password", Ct), "replaced");
            Assert.True(await Accounts(env).ResetPasswordAsync("alice@x.io", second, "a brand new password", Ct));
            // Spent, it no longer holds the next one back.
            Assert.NotNull(await Accounts(env).RequestPasswordResetAsync("alice@x.io", Ct));

            var registration = await Accounts(env).RegisterAsync("bob@x.io", "long enough password", "Bob", Ct);
            Assert.Null(await Accounts(env).RequestEmailConfirmationAsync(registration.Principal.Id, Ct));
            env.Time.Advance(TimeSpan.FromMinutes(16));
            Assert.NotNull(await Accounts(env).RequestEmailConfirmationAsync(registration.Principal.Id, Ct));
        }
    }

    [Fact]
    public async Task The_product_can_confirm_an_email_it_reached_another_way_and_the_open_link_is_spent()
    {
        await using var env = new Env(configure: o => o.AccountEmailInterval = TimeSpan.FromMinutes(15));
        await env.CreateTenantAsync("app");
        using (env.Tenants.Use("app"))
        {
            var registration = await Accounts(env).RegisterAsync("carol@x.io", "long enough password", "Carol", Ct);
            Assert.True(await Accounts(env).MarkEmailConfirmedAsync(registration.Principal.Id, Ct));
            Assert.True(await Accounts(env).IsEmailConfirmedAsync(registration.Principal.Id, Ct));
            Assert.False(await Accounts(env).ConfirmEmailAsync(registration.Principal.Id, registration.ConfirmationToken, Ct), "spent");
            Assert.True(await Accounts(env).MarkEmailConfirmedAsync(registration.Principal.Id, Ct), "idempotent");
            Assert.False(await Accounts(env).MarkEmailConfirmedAsync(Guid.NewGuid(), Ct));
        }
    }

    [Fact]
    public async Task Changing_the_password_needs_the_current_one()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("app");
        var (pid, _) = await env.SeedUserAsync("app");
        using (env.Tenants.Use("app"))
        {
            Assert.False(await Accounts(env).ChangePasswordAsync(pid, "wrong password", "a brand new password", Ct));
            Assert.True(await Accounts(env).ChangePasswordAsync(pid, Env.Password, "a brand new password", Ct));
        }

        Ok(await env.Auth.AuthenticateAsync(new PasswordAuthRequest("app", "alice@x.io", "a brand new password"), Ct));
    }

    [Fact]
    public async Task Refresh_tokens_rotate_and_a_reused_one_signs_its_sign_in_out()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("app");
        await env.SeedUserAsync("app");
        var first = Ok(await env.LoginAsync("app"));
        Assert.NotNull(first.RefreshToken);
        Assert.Equal(env.Time.Now + TimeSpan.FromDays(14), first.RefreshExpiresAt);

        var second = Ok(await env.Auth.RefreshAsync("app", first.RefreshToken!, Ct));
        Assert.NotEqual(first.RefreshToken, second.RefreshToken);
        Assert.NotNull(await env.Sessions.ValidateAsync(second.SessionToken));

        // The first token, copied by someone, comes back: the whole sign-in is revoked, the thief's and the user's.
        Assert.Equal(AuthFailureReason.RefreshInvalid, Fail(await env.Auth.RefreshAsync("app", first.RefreshToken!, Ct)));
        Assert.Equal(AuthFailureReason.RefreshInvalid, Fail(await env.Auth.RefreshAsync("app", second.RefreshToken!, Ct)));

        // Another sign-in is untouched until it signs out.
        var other = Ok(await env.LoginAsync("app"));
        await env.Auth.SignOutAsync("app", other.RefreshToken!, Ct);
        Assert.Equal(AuthFailureReason.RefreshInvalid, Fail(await env.Auth.RefreshAsync("app", other.RefreshToken!, Ct)));
        Assert.Equal(AuthFailureReason.RefreshInvalid, Fail(await env.Auth.RefreshAsync("app", "garbage", Ct)));
    }

    [Fact]
    public async Task Refresh_tokens_expire()
    {
        await using var env = new Env(configure: o => o.RefreshLifetime = TimeSpan.FromDays(1));
        await env.CreateTenantAsync("app");
        await env.SeedUserAsync("app");
        var first = Ok(await env.LoginAsync("app"));
        env.Time.Advance(TimeSpan.FromDays(2));
        Assert.Equal(AuthFailureReason.RefreshInvalid, Fail(await env.Auth.RefreshAsync("app", first.RefreshToken!, Ct)));
    }
}
