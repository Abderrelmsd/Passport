using System.Text;
using Passport.Data;

namespace Passport.Tests;

public class MfaTests
{
    [Fact]
    public void Totp_matches_rfc6238_sha1_vectors()
    {
        var secret = Encoding.ASCII.GetBytes("12345678901234567890");
        (long Time, string Code)[] vectors = [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")];
        foreach (var (t, code) in vectors)
            Assert.Equal(code, Totp.Compute(secret, t / 30, 8));
    }

    [Fact]
    public void Base32_roundtrips_and_matches_rfc4648()
    {
        Assert.Equal("MZXW6YQ", Totp.Base32Encode("foob"u8.ToArray()));
        var bytes = Totp.NewSecret();
        Assert.Equal(bytes, Totp.Base32Decode(Totp.Base32Encode(bytes)));
        Assert.Throws<FormatException>(() => Totp.Base32Decode("!!!"));
    }

    [Fact]
    public void Totp_verification_window_and_replay_protection()
    {
        var secret = Totp.NewSecret();
        var now = DateTimeOffset.UnixEpoch.AddSeconds(30 * 1000);
        var step = Totp.StepFor(now);

        Assert.True(Totp.TryVerify(secret, Totp.Compute(secret, step), now, 0, out var matched)); Assert.Equal(step, matched);
        Assert.True(Totp.TryVerify(secret, Totp.Compute(secret, step - 1), now, 0, out _));       // clock skew ±1
        Assert.True(Totp.TryVerify(secret, Totp.Compute(secret, step + 1), now, 0, out _));
        Assert.False(Totp.TryVerify(secret, Totp.Compute(secret, step + 2), now, 0, out _));
        Assert.False(Totp.TryVerify(secret, Totp.Compute(secret, step), now, step, out _));       // replay of an already-used step
        Assert.False(Totp.TryVerify(secret, "12345", now, 0, out _));
        Assert.False(Totp.TryVerify(secret, "abcdef", now, 0, out _));
    }

    [Fact]
    public void Mfa_resolution_principal_override_wins_then_any_role_then_off()
    {
        Assert.True(MfaPolicy.IsRequired(true, [false, false]));   // override true, no role needs it
        Assert.False(MfaPolicy.IsRequired(false, [true, true]));   // override false beats roles
        Assert.True(MfaPolicy.IsRequired(null, [false, true]));    // any role
        Assert.False(MfaPolicy.IsRequired(null, [false, false]));
        Assert.False(MfaPolicy.IsRequired(null, []));
    }

    private static async Task<(Env Env, Guid Pid, string Secret, string[] Recovery)> Enrolled(Action<PassportOptions>? cfg = null)
    {
        var env = new Env(configure: cfg);
        await env.CreateTenantAsync("acme");
        var (pid, _) = await env.SeedUserAsync("acme", roleMfa: true);
        using var _ = env.Tenants.Use("acme");
        var enrol = await env.Mfa.BeginTotpEnrollmentAsync(pid);
        var codes = await env.Mfa.ConfirmTotpEnrollmentAsync(pid, Env.CodeFor(enrol.SecretBase32, env.Time.Now));
        return (env, pid, enrol.SecretBase32, [.. codes]);
    }

    [Fact]
    public async Task Required_mfa_without_an_enrolled_factor_asks_for_enrolment()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        await env.SeedUserAsync("acme", roleMfa: true);
        Assert.Equal(AuthFailureReason.MfaEnrollmentRequired, Assert.IsType<AuthFailure>(await env.LoginAsync("acme")).Reason);
    }

    [Fact]
    public async Task Enrolment_yields_provisioning_uri_hashed_recovery_codes_and_needs_a_valid_first_code()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        var (pid, _) = await env.SeedUserAsync("acme");
        using var _ = env.Tenants.Use("acme");

        var e = await env.Mfa.BeginTotpEnrollmentAsync(pid);
        Assert.StartsWith("otpauth://totp/alice%40x.io?secret=" + e.SecretBase32, e.ProvisioningUri);
        await Assert.ThrowsAsync<PassportValidationException>(() => env.Mfa.ConfirmTotpEnrollmentAsync(pid, "000000"));

        var codes = await env.Mfa.ConfirmTotpEnrollmentAsync(pid, Env.CodeFor(e.SecretBase32, env.Time.Now));
        Assert.Equal(10, codes.Count);
        Assert.Matches(@"^[A-Z2-9]{5}-[A-Z2-9]{5}$", codes[0]);
        await Assert.ThrowsAsync<PassportConflictException>(() => env.Mfa.BeginTotpEnrollmentAsync(pid)); // already confirmed

        var db = env.Sp.GetService(typeof(IPassportDbFactory)) as IPassportDbFactory;
        await using var raw = db!.CreateTenant();
        var stored = raw.RecoveryCodes.ToList();
        Assert.Equal(10, stored.Count);
        Assert.DoesNotContain(stored, s => codes.Contains(s.CodeHash)); // hashes, not plaintext
        var factor = raw.MfaFactors.Single();
        Assert.DoesNotContain(e.SecretBase32, Encoding.UTF8.GetString(factor.SecretEnvelope)); // encrypted at rest
    }

    [Fact]
    public async Task Two_step_login_totp_success()
    {
        var (env, pid, secret, _) = await Enrolled();
        await using var _ = env;

        var first = await env.LoginAsync("acme");
        var required = Assert.IsType<AuthMfaRequired>(first);
        Assert.Equal(env.Time.Now + TimeSpan.FromMinutes(5), required.ExpiresAt);

        env.Time.Advance(TimeSpan.FromSeconds(30)); // next step: the enrolment code's step is already used
        var ok = Assert.IsType<AuthSuccess>(await env.Auth.VerifyMfaAsync("acme", required.ChallengeId, Env.CodeFor(secret, env.Time.Now)));
        Assert.Equal(pid, ok.PrincipalId);
        Assert.True((await env.Sessions.ValidateAsync(ok.SessionToken))!.MfaVerified);
    }

    [Fact]
    public async Task Challenge_is_single_use()
    {
        var (env, _, secret, _) = await Enrolled();
        await using var _ = env;
        var ch = Assert.IsType<AuthMfaRequired>(await env.LoginAsync("acme")).ChallengeId;
        env.Time.Advance(TimeSpan.FromSeconds(30));
        var code = Env.CodeFor(secret, env.Time.Now);

        Assert.IsType<AuthSuccess>(await env.Auth.VerifyMfaAsync("acme", ch, code));
        Assert.Equal(AuthFailureReason.ChallengeInvalid, Assert.IsType<AuthFailure>(await env.Auth.VerifyMfaAsync("acme", ch, code)).Reason);
    }

    [Fact]
    public async Task Used_totp_codes_cannot_be_replayed_on_a_new_challenge()
    {
        var (env, _, secret, _) = await Enrolled();
        await using var _ = env;
        env.Time.Advance(TimeSpan.FromSeconds(30));
        var code = Env.CodeFor(secret, env.Time.Now);

        var c1 = Assert.IsType<AuthMfaRequired>(await env.LoginAsync("acme")).ChallengeId;
        Assert.IsType<AuthSuccess>(await env.Auth.VerifyMfaAsync("acme", c1, code));
        var c2 = Assert.IsType<AuthMfaRequired>(await env.LoginAsync("acme")).ChallengeId;
        Assert.Equal(AuthFailureReason.MfaFailed, Assert.IsType<AuthFailure>(await env.Auth.VerifyMfaAsync("acme", c2, code)).Reason);
    }

    [Fact]
    public async Task Challenge_is_attempt_limited_even_for_the_right_code_afterwards()
    {
        var (env, _, secret, _) = await Enrolled(o => o.MaxMfaAttempts = 3);
        await using var _ = env;
        env.Time.Advance(TimeSpan.FromSeconds(30));
        var ch = Assert.IsType<AuthMfaRequired>(await env.LoginAsync("acme")).ChallengeId;

        for (var i = 0; i < 3; i++) Assert.Equal(AuthFailureReason.MfaFailed, Assert.IsType<AuthFailure>(await env.Auth.VerifyMfaAsync("acme", ch, "000000")).Reason);
        Assert.Equal(AuthFailureReason.ChallengeInvalid, Assert.IsType<AuthFailure>(await env.Auth.VerifyMfaAsync("acme", ch, Env.CodeFor(secret, env.Time.Now))).Reason);
    }

    [Fact]
    public async Task Challenge_expires()
    {
        var (env, _, secret, _) = await Enrolled();
        await using var _ = env;
        var ch = Assert.IsType<AuthMfaRequired>(await env.LoginAsync("acme")).ChallengeId;
        env.Time.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(AuthFailureReason.ChallengeExpired, Assert.IsType<AuthFailure>(await env.Auth.VerifyMfaAsync("acme", ch, Env.CodeFor(secret, env.Time.Now))).Reason);
    }

    [Fact]
    public async Task Recovery_codes_work_once_and_unknown_challenges_are_rejected()
    {
        var (env, _, _, recovery) = await Enrolled();
        await using var _ = env;

        var c1 = Assert.IsType<AuthMfaRequired>(await env.LoginAsync("acme")).ChallengeId;
        Assert.IsType<AuthSuccess>(await env.Auth.VerifyMfaAsync("acme", c1, recovery[0].ToLowerInvariant().Replace("-", "")));
        var c2 = Assert.IsType<AuthMfaRequired>(await env.LoginAsync("acme")).ChallengeId;
        Assert.Equal(AuthFailureReason.MfaFailed, Assert.IsType<AuthFailure>(await env.Auth.VerifyMfaAsync("acme", c2, recovery[0])).Reason);
        Assert.IsType<AuthSuccess>(await env.Auth.VerifyMfaAsync("acme", c2, recovery[1]));

        Assert.Equal(AuthFailureReason.ChallengeInvalid, Assert.IsType<AuthFailure>(await env.Auth.VerifyMfaAsync("acme", Guid.NewGuid(), "000000")).Reason);
    }

    [Fact]
    public async Task Challenge_from_another_tenant_is_invisible()
    {
        var (env, _, secret, _) = await Enrolled();
        await using var _ = env;
        await env.CreateTenantAsync("globex");
        var ch = Assert.IsType<AuthMfaRequired>(await env.LoginAsync("acme")).ChallengeId;
        env.Time.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(AuthFailureReason.ChallengeInvalid, Assert.IsType<AuthFailure>(await env.Auth.VerifyMfaAsync("globex", ch, Env.CodeFor(secret, env.Time.Now))).Reason);
    }

    [Fact]
    public async Task Principal_override_disables_or_forces_mfa_regardless_of_roles()
    {
        var (env, pid, _, _) = await Enrolled();
        await using var _ = env;
        using (env.Tenants.Use("acme")) await env.Principals.SetMfaOverrideAsync(pid, false);
        Assert.IsType<AuthSuccess>(await env.LoginAsync("acme"));                       // role requires it, override says no

        await using var env2 = new Env();
        await env2.CreateTenantAsync("acme");
        var (p2, _) = await env2.SeedUserAsync("acme", roleMfa: false);
        using (env2.Tenants.Use("acme")) await env2.Principals.SetMfaOverrideAsync(p2, true);
        Assert.Equal(AuthFailureReason.MfaEnrollmentRequired, Assert.IsType<AuthFailure>(await env2.LoginAsync("acme")).Reason); // no role needs it, override says yes
    }
}
