using Bedrock;
using Cipher.Hashing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Passport.Data;

namespace Passport;

/// <summary>A new account and the token that confirms its email (send it to the user; Passport sends nothing).</summary>
public sealed record Registration(PrincipalView Principal, string ConfirmationToken);

/// <summary>
/// Self-service account steps on the ambient tenant: sign-up, email confirmation, password reset and change. Tokens are single-use,
/// expiring and stored hashed; delivering them (an email with a link) is the product's.
/// </summary>
public interface IAccountService
{
    /// <summary>Creates a principal with a password. Throws <see cref="PassportConflictException"/> when the identifier is taken.</summary>
    Task<Registration> RegisterAsync(string identifier, string password, string displayName, CancellationToken cancellationToken = default);

    /// <summary>A new confirmation token for an unconfirmed principal (resending the email), or null when there is nothing to confirm.</summary>
    Task<string?> RequestEmailConfirmationAsync(Guid principalId, CancellationToken cancellationToken = default);

    /// <summary>Marks the email confirmed; false for a wrong, used or expired token.</summary>
    Task<bool> ConfirmEmailAsync(Guid principalId, string token, CancellationToken cancellationToken = default);

    /// <summary>A reset token, or null for an unknown identifier (answer the user the same either way, so accounts cannot be probed).</summary>
    Task<string?> RequestPasswordResetAsync(string identifier, CancellationToken cancellationToken = default);

    /// <summary>Sets a new password with a reset token and signs every device out; false for a wrong, used or expired token.</summary>
    Task<bool> ResetPasswordAsync(string identifier, string token, string newPassword, CancellationToken cancellationToken = default);

    /// <summary>Changes the password after checking the current one, and signs every device out; false when the current password is wrong.</summary>
    Task<bool> ChangePasswordAsync(Guid principalId, string currentPassword, string newPassword, CancellationToken cancellationToken = default);

    Task<bool> IsEmailConfirmedAsync(Guid principalId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Confirms the email without a token, when the product knows the person reached it another way (an invitation link sent
    /// to it). Open confirmation tokens are spent. False when there is no such principal; idempotent otherwise.
    /// </summary>
    Task<bool> MarkEmailConfirmedAsync(Guid principalId, CancellationToken cancellationToken = default);
}

internal sealed class AccountService(
    IPassportDbFactory dbf, IPrincipalService principals, IPasswordHasher hasher, IHashService hashes, IPassportTenant tenant,
    IOptions<PassportOptions> options, TimeProvider time) : IAccountService
{
    private readonly PassportOptions _o = options.Value;

    public async Task<Registration> RegisterAsync(string identifier, string password, string displayName, CancellationToken ct = default)
    {
        CheckPassword(password);
        var principal = await principals.CreateAsync(identifier, displayName, ct);
        await principals.SetPasswordAsync(principal.Id, password, ct);
        return new Registration(principal, (await IssueAsync(principal.Id, AccountTokenPurposes.ConfirmEmail, _o.EmailConfirmationLifetime, ct))!);
    }

    public async Task<string?> RequestEmailConfirmationAsync(Guid principalId, CancellationToken ct = default)
    {
        await using var db = Db();
        var principal = await db.Principals.SingleOrDefaultAsync(p => p.Id == principalId, ct);
        return principal is null || principal.EmailConfirmedAt is not null ? null : await IssueAsync(principalId, AccountTokenPurposes.ConfirmEmail, _o.EmailConfirmationLifetime, ct);
    }

    public async Task<bool> ConfirmEmailAsync(Guid principalId, string token, CancellationToken ct = default)
    {
        await using var db = Db();
        if (!await SpendAsync(db, principalId, AccountTokenPurposes.ConfirmEmail, token, ct)) return false;
        var principal = await db.Principals.SingleAsync(p => p.Id == principalId, ct);
        principal.EmailConfirmedAt ??= time.GetUtcNow();
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<bool> MarkEmailConfirmedAsync(Guid principalId, CancellationToken ct = default)
    {
        await using var db = Db();
        var principal = await db.Principals.SingleOrDefaultAsync(p => p.Id == principalId, ct);
        if (principal is null) return false;
        var now = time.GetUtcNow();
        principal.EmailConfirmedAt ??= now;
        foreach (var open in await db.AccountTokens.Where(t => t.PrincipalId == principalId && t.Purpose == AccountTokenPurposes.ConfirmEmail && t.UsedAt == null).ToListAsync(ct))
            open.UsedAt = now;
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<string?> RequestPasswordResetAsync(string identifier, CancellationToken ct = default)
    {
        var principal = await principals.FindByIdentifierAsync(identifier ?? "", ct);
        return principal is not { IsActive: true } ? null : await IssueAsync(principal.Id, AccountTokenPurposes.ResetPassword, _o.PasswordResetLifetime, ct);
    }

    public async Task<bool> ResetPasswordAsync(string identifier, string token, string newPassword, CancellationToken ct = default)
    {
        CheckPassword(newPassword);
        var principal = await principals.FindByIdentifierAsync(identifier ?? "", ct);
        if (principal is null) return false;
        await using (var db = Db())
        {
            if (!await SpendAsync(db, principal.Id, AccountTokenPurposes.ResetPassword, token, ct)) return false;
            // Whoever could read the reset email owns the mailbox: the email counts as confirmed.
            var row = await db.Principals.SingleAsync(p => p.Id == principal.Id, ct);
            row.EmailConfirmedAt ??= time.GetUtcNow();
            await db.SaveChangesAsync(ct);
        }

        await principals.SetPasswordAsync(principal.Id, newPassword, ct);
        await SignOutEverywhereAsync(principal.Id, ct);
        return true;
    }

    public async Task<bool> ChangePasswordAsync(Guid principalId, string currentPassword, string newPassword, CancellationToken ct = default)
    {
        CheckPassword(newPassword);
        await using (var db = Db())
        {
            var credential = await db.PasswordCredentials.SingleOrDefaultAsync(c => c.PrincipalId == principalId, ct);
            if (credential is null || !hasher.Verify(currentPassword ?? "", credential.Hash)) return false;
        }

        await principals.SetPasswordAsync(principalId, newPassword, ct);
        await SignOutEverywhereAsync(principalId, ct);
        return true;
    }

    public async Task<bool> IsEmailConfirmedAsync(Guid principalId, CancellationToken ct = default)
    {
        await using var db = Db();
        return await db.Principals.AnyAsync(p => p.Id == principalId && p.EmailConfirmedAt != null, ct);
    }

    private async Task<string?> IssueAsync(Guid principalId, string purpose, TimeSpan lifetime, CancellationToken ct)
    {
        await using var db = Db();
        var now = time.GetUtcNow();
        var opens = await db.AccountTokens.Where(t => t.PrincipalId == principalId && t.Purpose == purpose && t.UsedAt == null).ToListAsync(ct);
        // One email per interval per account: a token issued (its expiry less its lifetime) within it still stands.
        if (_o.AccountEmailInterval > TimeSpan.Zero && opens.Any(t => t.ExpiresAt > now && t.ExpiresAt - lifetime > now - _o.AccountEmailInterval))
            return null;
        // A new token replaces the open ones of its purpose: only the latest email works.
        foreach (var open in opens)
            db.AccountTokens.Remove(open);
        var token = AuthenticationService.Base64Url(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        db.AccountTokens.Add(new AccountToken
        {
            TenantId = tenant.RequireTenantId(), PrincipalId = principalId, Purpose = purpose, Hash = hashes.HashHex(token), ExpiresAt = now + lifetime,
        });
        await db.SaveChangesAsync(ct);
        return token;
    }

    private async Task<bool> SpendAsync(PassportDb db, Guid principalId, string purpose, string token, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token)) return false;
        var hash = hashes.HashHex(token.Trim());
        var row = await db.AccountTokens.SingleOrDefaultAsync(t => t.PrincipalId == principalId && t.Purpose == purpose && t.Hash == hash && t.UsedAt == null, ct);
        if (row is null || row.ExpiresAt <= time.GetUtcNow()) return false;
        row.UsedAt = time.GetUtcNow();
        await db.SaveChangesAsync(ct);
        return true;
    }

    private async Task SignOutEverywhereAsync(Guid principalId, CancellationToken ct)
    {
        await using var db = Db();
        foreach (var family in await db.RefreshTokens.Where(t => t.PrincipalId == principalId && t.RevokedAt == null).Select(t => t.FamilyId).Distinct().ToListAsync(ct))
            await AuthenticationService.RevokeFamilyAsync(db, family, time.GetUtcNow(), ct);
    }

    private void CheckPassword(string password)
    {
        if (password is null || password.Length < _o.MinPasswordLength)
            throw new PassportValidationException($"Password must be at least {_o.MinPasswordLength} characters.");
    }

    private PassportDb Db()
    {
        tenant.RequireTenantId();
        return dbf.CreateTenant();
    }
}
