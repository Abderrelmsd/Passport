using System.Text.Json;
using Microsoft.Extensions.Options;
using Cipher;
using Cipher.Jwt;
using Cipher.Keys;

namespace Passport;

/// <summary>Signs sessions as JWTs via Cipher. Claims: sub, tenant_id, perm[] (resolved permissions), sid, mfa.</summary>
internal sealed class SessionTokenService(IJwtService jwt, IKeyStore keys, IOptions<PassportOptions> options, TimeProvider time) : ISessionTokenService
{
    private readonly PassportOptions _o = options.Value;
    private readonly SemaphoreSlim _keyGate = new(1, 1);

    public async Task<(string Token, DateTimeOffset ExpiresAt)> IssueAsync(Guid principalId, string tenantId, IReadOnlyList<string> permissions, bool mfaVerified, CancellationToken ct = default)
    {
        await EnsureKey(ct);
        var descriptor = new JwtDescriptor
        {
            Issuer = _o.Issuer, Audience = _o.Issuer, Subject = principalId.ToString(), Lifetime = _o.SessionLifetime,
            Claims = new Dictionary<string, object>
            {
                [_o.TenantClaim] = tenantId,
                [_o.PermissionClaim] = permissions.ToArray(),
                ["sid"] = Guid.NewGuid().ToString(),
                ["mfa"] = mfaVerified,
            },
        };
        return (await jwt.CreateAsync(_o.SessionKeyId, descriptor, ct), time.GetUtcNow() + _o.SessionLifetime);
    }

    public async Task<PassportSession?> ValidateAsync(string token, CancellationToken ct = default)
    {
        var r = await jwt.ValidateAsync(token, new JwtValidationOptions { ValidIssuer = _o.Issuer, ValidAudience = _o.Issuer, AllowedKeyIds = [_o.SessionKeyId] }, ct);
        if (!r.IsValid) return null;
        var c = r.Claims;
        if (!c.TryGetValue("sub", out var sub) || !Guid.TryParse(sub?.ToString(), out var principal)) return null;
        if (!c.TryGetValue(_o.TenantClaim, out var tenant) || tenant?.ToString() is not { Length: > 0 } tenantId) return null;
        var exp = c.TryGetValue("exp", out var e) ? DateTimeOffset.FromUnixTimeSeconds(Convert.ToInt64(e is JsonElement je ? je.GetInt64() : e)) : default;
        return new PassportSession(principal, tenantId, ReadPermissions(c), Guid.TryParse(c.GetValueOrDefault("sid")?.ToString(), out var sid) ? sid : Guid.Empty,
            c.GetValueOrDefault("mfa") is true or "True" or "true", exp);
    }

    private IReadOnlyList<string> ReadPermissions(IReadOnlyDictionary<string, object> claims)
    {
        if (!claims.TryGetValue(_o.PermissionClaim, out var v)) return [];
        return v switch
        {
            IEnumerable<object> list => [.. list.Select(x => x.ToString()!)],
            JsonElement { ValueKind: JsonValueKind.Array } je => [.. je.EnumerateArray().Select(x => x.GetString()!)],
            string s => [s],
            _ => [],
        };
    }

    private async Task EnsureKey(CancellationToken ct)
    {
        try { await keys.GetActiveAsync(_o.SessionKeyId, ct); return; } catch (CipherKeyNotFoundException) { }
        await _keyGate.WaitAsync(ct);
        try
        {
            try { await keys.GetActiveAsync(_o.SessionKeyId, ct); }
            catch (CipherKeyNotFoundException) { await keys.RotateAsync(_o.SessionKeyId, KeyKind.Symmetric, ct); }
        }
        finally { _keyGate.Release(); }
    }
}
