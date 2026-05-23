using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Bedrock;
using Cipher.Encryption;
using Cipher.Hashing;
using Passport.Data;

namespace Passport;

internal sealed class AuthenticationService(
    IPassportDbFactory dbf, ITenantContextAccessor tenants, IPasswordHasher hasher, IHashService hashes, IEncryptionService encryption,
    ISessionTokenService sessions, KeyProvisioner provisioner, IOptions<PassportOptions> options, TimeProvider time,
    IPasskeyVerifier? passkeys = null, ILdapAuthenticator? ldap = null) : IAuthenticationService
{
    private readonly PassportOptions _o = options.Value;
    private readonly string _dummyHash = hasher.Hash("dummy-password-for-timing");

    private sealed record Primary(Principal? Principal, AuthFailureReason? Failure, bool SatisfiesMfa = false);

    public async Task<AuthResult> AuthenticateAsync(AuthRequest request, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.TenantId)) return new AuthFailure(AuthFailureReason.InvalidCredentials);
        using var _ = tenants.Use(request.TenantId);
        await using var db = dbf.CreateTenant();

        var tenant = await db.Tenants.SingleOrDefaultAsync(t => t.Id == request.TenantId, ct);
        if (tenant is null) { if (request is PasswordAuthRequest p0) hasher.Verify(p0.Password, _dummyHash); return new AuthFailure(AuthFailureReason.InvalidCredentials); }
        if (!tenant.IsActive) return new AuthFailure(AuthFailureReason.TenantDisabled);

        var primary = request switch
        {
            PasswordAuthRequest r => await Password(db, r, ct),
            ExternalAuthRequest r => await External(db, r, ct),
            LdapAuthRequest r => await Ldap(db, r, ct),
            PasskeyAuthRequest r => await Passkey(db, r, ct),
            _ => new Primary(null, AuthFailureReason.MethodNotConfigured),
        };
        if (primary.Principal is null) return new AuthFailure(primary.Failure ?? AuthFailureReason.InvalidCredentials);
        return await Complete(db, primary.Principal, primary.SatisfiesMfa, ct);
    }

    public async Task<AuthResult> VerifyMfaAsync(string tenantId, Guid challengeId, string code, CancellationToken ct = default)
    {
        using var _ = tenants.Use(tenantId);
        await using var db = dbf.CreateTenant();
        var now = time.GetUtcNow();

        var challenge = await db.MfaChallenges.SingleOrDefaultAsync(c => c.Id == challengeId, ct);
        if (challenge is null || challenge.Consumed) return new AuthFailure(AuthFailureReason.ChallengeInvalid);
        if (challenge.ExpiresAt <= now) { challenge.Consumed = true; await db.SaveChangesAsync(ct); return new AuthFailure(AuthFailureReason.ChallengeExpired); }
        if (challenge.AttemptCount >= _o.MaxMfaAttempts) { challenge.Consumed = true; await db.SaveChangesAsync(ct); return new AuthFailure(AuthFailureReason.ChallengeInvalid); }

        challenge.AttemptCount++; // count before checking, so parallel guesses can't outrun the limit
        await db.SaveChangesAsync(ct);

        var principal = await db.Principals.SingleOrDefaultAsync(p => p.Id == challenge.PrincipalId, ct);
        if (principal is null || !principal.IsActive) { challenge.Consumed = true; await db.SaveChangesAsync(ct); return new AuthFailure(AuthFailureReason.AccountDisabled); }

        if (!await CheckSecondFactor(db, principal, code, now, ct))
        {
            if (challenge.AttemptCount >= _o.MaxMfaAttempts) challenge.Consumed = true;
            await db.SaveChangesAsync(ct);
            return new AuthFailure(AuthFailureReason.MfaFailed);
        }

        challenge.Consumed = true;
        return await Issue(db, principal, mfaVerified: true, ct);
    }

    // ---- primary factors ---------------------------------------------------------------------------------

    private async Task<Primary> Password(PassportDb db, PasswordAuthRequest r, CancellationToken ct)
    {
        var id = PrincipalService.Normalize(r.Identifier ?? "");
        var principal = await db.Principals.SingleOrDefaultAsync(p => p.Identifier == id, ct);
        var cred = principal is null ? null : await db.PasswordCredentials.SingleOrDefaultAsync(c => c.PrincipalId == principal.Id, ct);
        if (principal is null || cred is null)
        {
            hasher.Verify(r.Password ?? "", _dummyHash); // equalise timing with the found-user path
            return new Primary(null, AuthFailureReason.InvalidCredentials);
        }

        var now = time.GetUtcNow();
        if (cred.LockedUntil > now) return new Primary(null, AuthFailureReason.AccountLocked);

        if (!hasher.Verify(r.Password ?? "", cred.Hash))
        {
            if (++cred.FailedAttempts >= _o.MaxFailedPasswordAttempts)
            {
                cred.LockedUntil = now + _o.LockoutDuration;
                cred.FailedAttempts = 0;
            }
            await db.SaveChangesAsync(ct);
            return new Primary(null, AuthFailureReason.InvalidCredentials);
        }

        cred.FailedAttempts = 0;
        cred.LockedUntil = null;
        if (hasher.NeedsRehash(cred.Hash)) { cred.Hash = hasher.Hash(r.Password!); cred.UpdatedAt = now; }
        await db.SaveChangesAsync(ct);
        return new Primary(principal, null);
    }

    private async Task<Primary> External(PassportDb db, ExternalAuthRequest r, CancellationToken ct)
    {
        Guid? principalId = r.Kind switch
        {
            ExternalProviderKind.Oidc => (await db.OidcLinks.SingleOrDefaultAsync(l => l.Provider == r.Provider && l.Subject == r.Subject, ct))?.PrincipalId,
            ExternalProviderKind.Saml => (await db.SamlLinks.SingleOrDefaultAsync(l => l.IdpEntityId == r.Provider && l.NameId == r.Subject, ct))?.PrincipalId,
            _ => null,
        };
        return await ByPrincipal(db, principalId, ct);
    }

    private async Task<Primary> Ldap(PassportDb db, LdapAuthRequest r, CancellationToken ct)
    {
        if (ldap is null) return new Primary(null, AuthFailureReason.MethodNotConfigured);
        var dn = await ldap.AuthenticateAsync(r.Directory, r.Username, r.Password, ct);
        if (dn is null) return new Primary(null, AuthFailureReason.InvalidCredentials);
        var link = await db.LdapLinks.SingleOrDefaultAsync(l => l.Directory == r.Directory && l.DistinguishedName == dn, ct);
        return await ByPrincipal(db, link?.PrincipalId, ct);
    }

    private async Task<Primary> Passkey(PassportDb db, PasskeyAuthRequest r, CancellationToken ct)
    {
        if (passkeys is null) return new Primary(null, AuthFailureReason.MethodNotConfigured);
        var cred = await db.PasskeyCredentials.SingleOrDefaultAsync(c => c.CredentialId == r.CredentialId, ct);
        if (cred is null) return new Primary(null, AuthFailureReason.InvalidCredentials);
        var newCount = await passkeys.VerifyAsync(cred.CredentialId, cred.PublicKey, cred.SignCount, r.AssertionJson, ct);
        if (newCount is null) return new Primary(null, AuthFailureReason.InvalidCredentials);
        cred.SignCount = newCount.Value;
        await db.SaveChangesAsync(ct);
        var result = await ByPrincipal(db, cred.PrincipalId, ct);
        return result with { SatisfiesMfa = _o.PasskeySatisfiesMfa };
    }

    private static async Task<Primary> ByPrincipal(PassportDb db, Guid? principalId, CancellationToken ct)
    {
        if (principalId is null) return new Primary(null, AuthFailureReason.InvalidCredentials);
        var p = await db.Principals.SingleOrDefaultAsync(x => x.Id == principalId, ct);
        return p is null ? new Primary(null, AuthFailureReason.InvalidCredentials) : new Primary(p, null);
    }

    // ---- after the primary factor --------------------------------------------------------------------------

    private async Task<AuthResult> Complete(PassportDb db, Principal principal, bool satisfiesMfa, CancellationToken ct)
    {
        if (!principal.IsActive) return new AuthFailure(AuthFailureReason.AccountDisabled);

        var required = await PrincipalService.IsMfaRequired(db, principal, ct);
        if (required && !satisfiesMfa)
        {
            if (!await db.MfaFactors.AnyAsync(f => f.PrincipalId == principal.Id && f.Confirmed, ct))
                return new AuthFailure(AuthFailureReason.MfaEnrollmentRequired);

            var challenge = new MfaChallenge { TenantId = principal.TenantId, PrincipalId = principal.Id, ExpiresAt = time.GetUtcNow() + _o.MfaChallengeLifetime };
            db.MfaChallenges.Add(challenge);
            await db.SaveChangesAsync(ct);
            return new AuthMfaRequired(challenge.Id, challenge.ExpiresAt);
        }
        return await Issue(db, principal, mfaVerified: required && satisfiesMfa, ct);
    }

    private async Task<AuthResult> Issue(PassportDb db, Principal principal, bool mfaVerified, CancellationToken ct)
    {
        var permissions = await PrincipalService.ResolvePermissions(db, principal.Id, ct);
        principal.LastLoginAt = time.GetUtcNow();
        await db.SaveChangesAsync(ct);
        var (token, expires) = await sessions.IssueAsync(principal.Id, principal.TenantId, permissions, mfaVerified, ct);
        return new AuthSuccess(token, principal.Id, principal.TenantId, permissions, expires);
    }

    private async Task<bool> CheckSecondFactor(PassportDb db, Principal principal, string code, DateTimeOffset now, CancellationToken ct)
    {
        code = (code ?? "").Trim();
        var factor = await db.MfaFactors.SingleOrDefaultAsync(f => f.PrincipalId == principal.Id && f.Confirmed && f.Type == "totp", ct);
        if (factor is not null)
        {
            await provisioner.EnsureAsync(_o.MfaKeyId, ct);
            var secret = await encryption.DecryptAsync(_o.MfaKeyId, factor.SecretEnvelope, MfaService.Aad(principal.TenantId, principal.Id), ct);
            if (Totp.TryVerify(secret, code, now, factor.LastUsedStep, out var step))
            {
                factor.LastUsedStep = step;
                await db.SaveChangesAsync(ct);
                return true;
            }
        }

        var hash = MfaService.HashRecoveryCode(hashes, code);
        var recovery = await db.RecoveryCodes.FirstOrDefaultAsync(c => c.PrincipalId == principal.Id && !c.Used && c.CodeHash == hash, ct);
        if (recovery is null) return false;
        recovery.Used = true;
        await db.SaveChangesAsync(ct);
        return true;
    }
}
