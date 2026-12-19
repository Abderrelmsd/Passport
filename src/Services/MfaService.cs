using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Bedrock;
using Cipher;
using Cipher.Encryption;
using Cipher.Hashing;
using Cipher.Keys;
using Passport.Data;

namespace Passport;

/// <summary>Creates a named Cipher key on first use.</summary>
internal sealed class KeyProvisioner(IKeyStore keys)
{
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task EnsureAsync(string keyId, CancellationToken ct)
    {
        try { await keys.GetActiveAsync(keyId, ct); return; } catch (CipherKeyNotFoundException) { }
        await _gate.WaitAsync(ct);
        try
        {
            try { await keys.GetActiveAsync(keyId, ct); }
            catch (CipherKeyNotFoundException) { await keys.RotateAsync(keyId, KeyKind.Symmetric, ct); }
        }
        finally { _gate.Release(); }
    }
}

internal sealed class MfaService(IPassportDbFactory dbf, IEncryptionService encryption, IHashService hashes, KeyProvisioner provisioner,
    IOptions<PassportOptions> options, IPassportTenant tenant, TimeProvider time) : IMfaService
{
    private const string CodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O/1/I
    private readonly PassportOptions _o = options.Value;

    public static byte[] Aad(string tenantId, Guid principalId) => Encoding.UTF8.GetBytes($"passport.mfa|{tenantId}|{principalId}");

    public async Task<TotpEnrollment> BeginTotpEnrollmentAsync(Guid principalId, CancellationToken ct = default)
    {
        var tenantId = tenant.RequireTenantId();
        await provisioner.EnsureAsync(_o.MfaKeyId, ct);
        await using var db = dbf.CreateTenant();
        var principal = await db.Principals.SingleOrDefaultAsync(p => p.Id == principalId, ct) ?? throw new PassportNotFoundException("Principal");
        if (await db.MfaFactors.AnyAsync(f => f.PrincipalId == principalId && f.Confirmed, ct))
            throw new PassportConflictException("A confirmed factor already exists; remove it before enrolling a new one.");

        db.MfaFactors.RemoveRange(await db.MfaFactors.Where(f => f.PrincipalId == principalId && !f.Confirmed).ToListAsync(ct));
        var secret = Totp.NewSecret();
        db.MfaFactors.Add(new MfaFactor
        {
            TenantId = tenantId, PrincipalId = principalId, Type = "totp", CreatedAt = time.GetUtcNow(),
            SecretEnvelope = await encryption.EncryptAsync(_o.MfaKeyId, secret, Aad(tenantId, principalId), ct),
        });
        await db.SaveChangesAsync(ct);
        return new TotpEnrollment(Totp.Base32Encode(secret), Totp.ProvisioningUri(_o.TotpIssuer, principal.Identifier, secret));
    }

    public async Task<IReadOnlyList<string>> ConfirmTotpEnrollmentAsync(Guid principalId, string code, CancellationToken ct = default)
    {
        var tenantId = tenant.RequireTenantId();
        await using var db = dbf.CreateTenant();
        var factor = await db.MfaFactors.SingleOrDefaultAsync(f => f.PrincipalId == principalId && !f.Confirmed, ct)
            ?? throw new PassportNotFoundException("Pending MFA enrolment");
        var secret = await encryption.DecryptAsync(_o.MfaKeyId, factor.SecretEnvelope, Aad(tenantId, principalId), ct);
        if (!Totp.TryVerify(secret, code, time.GetUtcNow(), 0, out var step)) throw new PassportValidationException("That code is not valid.");

        factor.Confirmed = true;
        factor.LastUsedStep = step;
        db.RecoveryCodes.RemoveRange(await db.RecoveryCodes.Where(c => c.PrincipalId == principalId).ToListAsync(ct));
        var codes = Enumerable.Range(0, _o.RecoveryCodeCount).Select(_ => NewRecoveryCode()).ToList();
        db.RecoveryCodes.AddRange(codes.Select(c => new RecoveryCode { TenantId = tenantId, PrincipalId = principalId, CodeHash = HashRecoveryCode(hashes, c) }));
        await db.SaveChangesAsync(ct);
        return codes;
    }

    public async Task RemoveFactorsAsync(Guid principalId, CancellationToken ct = default)
    {
        await using var db = dbf.CreateTenant();
        db.MfaFactors.RemoveRange(await db.MfaFactors.Where(f => f.PrincipalId == principalId).ToListAsync(ct));
        db.RecoveryCodes.RemoveRange(await db.RecoveryCodes.Where(c => c.PrincipalId == principalId).ToListAsync(ct));
        await db.SaveChangesAsync(ct);
    }

    internal static string HashRecoveryCode(IHashService hashes, string code)
        => hashes.HashHex(code.Replace("-", "").Trim().ToUpperInvariant());

    private static string NewRecoveryCode()
    {
        var chars = new char[10];
        for (var i = 0; i < chars.Length; i++) chars[i] = CodeAlphabet[RandomNumberGenerator.GetInt32(CodeAlphabet.Length)];
        return $"{new string(chars, 0, 5)}-{new string(chars, 5, 5)}";
    }
}
