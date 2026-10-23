using Microsoft.IdentityModel.Tokens;

namespace Passport.Server;

/// <summary>A scope a client may ask for, and the permissions it lets a token carry (null: every permission the user has).</summary>
public sealed record ScopeDefinition(string Name, string DisplayName, IReadOnlyList<string>? Permissions);

public sealed class PassportServerOptions
{
    public const string SectionName = "Passport:Server";

    /// <summary>The issuer (the public base address of the identity endpoints).</summary>
    public Uri? Issuer { get; set; }

    /// <summary>The audience of access tokens (the API).</summary>
    public string Audience { get; set; } = "api";

    /// <summary>The product's sign-in scheme (a cookie): the authorize endpoint challenges it when nobody is signed in.</summary>
    public string UserScheme { get; set; } = "Cookies";

    /// <summary>The product's consent page; it receives <c>consent_token</c> and the original request, and posts back to the authorize endpoint.</summary>
    public string ConsentPath { get; set; } = "/consent";

    public List<ScopeDefinition> Scopes { get; set; } = [];

    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(15);
    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(14);
    public TimeSpan AuthorizationCodeLifetime { get; set; } = TimeSpan.FromMinutes(2);
    public TimeSpan ConsentTokenLifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Signing key for tokens (ECDSA P-256 or RSA); and a symmetric key encrypting codes and refresh tokens.</summary>
    public SecurityKey? SigningKey { get; set; }
    public SecurityKey? EncryptionKey { get; set; }

    /// <summary>Ephemeral keys and plain HTTP, for local development and tests only.</summary>
    public bool Development { get; set; }

    /// <summary>Schema of the server's tables (clients, authorizations, tokens, API keys).</summary>
    public string Schema { get; set; } = "passport_oidc";
}

public static class PassportServerScopes
{
    /// <summary>First-party access to the API with the user's own permissions.</summary>
    public static readonly ScopeDefinition Api = new("api", "Use the API as you", null);
}
