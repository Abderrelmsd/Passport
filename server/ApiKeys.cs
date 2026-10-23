using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Passport.Server;

public sealed record ApiKeyView(Guid Id, string Tenant, string Name, IReadOnlyList<string> Scopes, string Prefix, DateTimeOffset CreatedAt, DateTimeOffset? ExpiresAt, DateTimeOffset? LastUsedAt, bool Revoked);

public sealed record ApiKeyIdentity(Guid Id, string Tenant, IReadOnlyList<string> Scopes, IReadOnlyList<string> Permissions);

/// <summary>
/// API keys for integrations: <c>pk_&lt;id&gt;_&lt;secret&gt;</c>, shown once, stored as a SHA-256 of the secret (256 random bits, so no slow
/// hash is needed), bound to a tenant and scopes. Sent as <c>Authorization: ApiKey …</c> or <c>X-Api-Key</c>.
/// </summary>
public interface IApiKeys
{
    Task<(ApiKeyView Key, string Plaintext)> CreateAsync(string tenant, string name, IReadOnlyList<string> scopes, DateTimeOffset? expiresAt = null, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ApiKeyView>> ListAsync(string tenant, CancellationToken cancellationToken = default);

    Task RevokeAsync(string tenant, Guid id, CancellationToken cancellationToken = default);

    /// <summary>The key's identity, or null when it is unknown, wrong, revoked or expired.</summary>
    Task<ApiKeyIdentity?> ValidateAsync(string plaintext, CancellationToken cancellationToken = default);
}

internal sealed class ApiKeys(IDbContextFactory<PassportServerDb> db, ScopePermissions scopes, TimeProvider time) : IApiKeys
{
    private const string Prefix = "pk_";

    public async Task<(ApiKeyView Key, string Plaintext)> CreateAsync(string tenant, string name, IReadOnlyList<string> requested, DateTimeOffset? expiresAt = null, CancellationToken cancellationToken = default)
    {
        var errors = requested.Where(s => scopes.Find(s) is not { Permissions: not null }).Select(s => $"'{s}' is not a scope an API key may hold.").ToList();
        if (string.IsNullOrWhiteSpace(tenant)) errors.Add("An API key belongs to a tenant.");
        if (requested.Count == 0) errors.Add("An API key needs at least one scope.");
        if (expiresAt is { } e && e <= time.GetUtcNow()) errors.Add("The expiry is in the past.");
        if (errors.Count > 0) throw new PassportServerException(errors);

        var secret = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        var key = new ApiKey
        {
            Id = Guid.CreateVersion7(), TenantId = tenant, Name = name.Trim(), SecretHash = Hash(secret), Scopes = string.Join(' ', requested.Distinct()),
            CreatedAt = time.GetUtcNow(), ExpiresAt = expiresAt,
        };
        await using var context = await db.CreateDbContextAsync(cancellationToken);
        context.ApiKeys.Add(key);
        await context.SaveChangesAsync(cancellationToken);
        return (View(key), $"{Prefix}{key.Id:N}_{secret}");
    }

    public async Task<IReadOnlyList<ApiKeyView>> ListAsync(string tenant, CancellationToken cancellationToken = default)
    {
        await using var context = await db.CreateDbContextAsync(cancellationToken);
        return (await context.ApiKeys.Where(k => k.TenantId == tenant).OrderBy(k => k.CreatedAt).ToListAsync(cancellationToken)).Select(View).ToList();
    }

    public async Task RevokeAsync(string tenant, Guid id, CancellationToken cancellationToken = default)
    {
        await using var context = await db.CreateDbContextAsync(cancellationToken);
        var key = await context.ApiKeys.FirstOrDefaultAsync(k => k.Id == id && k.TenantId == tenant, cancellationToken) ?? throw new PassportServerException(["The API key does not exist."]);
        key.RevokedAt ??= time.GetUtcNow();
        await context.SaveChangesAsync(cancellationToken);
    }

    public async Task<ApiKeyIdentity?> ValidateAsync(string plaintext, CancellationToken cancellationToken = default)
    {
        if (!plaintext.StartsWith(Prefix, StringComparison.Ordinal)) return null;
        var parts = plaintext[Prefix.Length..].Split('_');
        if (parts.Length != 2 || !Guid.TryParseExact(parts[0], "N", out var id)) return null;

        await using var context = await db.CreateDbContextAsync(cancellationToken);
        var key = await context.ApiKeys.FirstOrDefaultAsync(k => k.Id == id, cancellationToken);
        var now = time.GetUtcNow();
        if (key is null || key.RevokedAt is not null || key.ExpiresAt <= now) return null;
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Hash(parts[1])), Encoding.ASCII.GetBytes(key.SecretHash))) return null;

        // Recorded at most once a minute, so busy keys do not write on every call.
        if (key.LastUsedAt is null || now - key.LastUsedAt > TimeSpan.FromMinutes(1))
        {
            key.LastUsedAt = now;
            await context.SaveChangesAsync(cancellationToken);
        }

        var granted = key.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return new ApiKeyIdentity(key.Id, key.TenantId, granted, scopes.ForClient(granted));
    }

    private static string Hash(string secret) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));

    private static ApiKeyView View(ApiKey k) =>
        new(k.Id, k.TenantId, k.Name, k.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries), $"{Prefix}{k.Id:N}"[..11], k.CreatedAt, k.ExpiresAt, k.LastUsedAt, k.RevokedAt is not null);
}

/// <summary>Authenticates API keys; the principal carries the tenant and the keys' permissions in Passport's claim types.</summary>
internal sealed class ApiKeyAuthenticationHandler(IOptionsMonitor<AuthenticationSchemeOptions> o, ILoggerFactory l, UrlEncoder e, IApiKeys keys, IOptions<PassportOptions> passport)
    : AuthenticationHandler<AuthenticationSchemeOptions>(o, l, e)
{
    public const string SchemeName = "ApiKey";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string? value = null;
        if (Request.Headers.TryGetValue("X-Api-Key", out var header)) value = header.ToString();
        else if (Request.Headers.Authorization.ToString() is { } auth && auth.StartsWith("ApiKey ", StringComparison.OrdinalIgnoreCase)) value = auth["ApiKey ".Length..];
        if (string.IsNullOrWhiteSpace(value)) return AuthenticateResult.NoResult();

        var identity = await keys.ValidateAsync(value.Trim(), Context.RequestAborted);
        if (identity is null) return AuthenticateResult.Fail("Invalid, revoked or expired API key.");

        var opts = passport.Value;
        var claims = new List<Claim> { new("sub", $"apikey:{identity.Id}"), new(opts.TenantClaim, identity.Tenant), new("api_key", identity.Id.ToString()) };
        claims.AddRange(identity.Permissions.Select(p => new Claim(opts.PermissionClaim, p)));
        claims.AddRange(identity.Scopes.Select(s => new Claim("scope", s)));
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name, "sub", null)), Scheme.Name));
    }
}
