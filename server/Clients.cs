using System.Security.Cryptography;
using System.Text.Json;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Passport.Server;

public enum ClientKind
{
    /// <summary>A browser or native app (no secret; PKCE).</summary>
    Public,

    /// <summary>A server-side app or an integration (with a secret).</summary>
    Confidential,
}

/// <summary>
/// A client to register. A tenant's client (an integration, a third-party app it installed) has <see cref="Tenant"/>; first-party
/// clients have none. Consent: <c>explicit</c> (ask), <c>implicit</c> (first-party, never ask) or <c>external</c> (an admin decides).
/// </summary>
public sealed record ClientRegistration(string ClientId, string DisplayName, ClientKind Kind, IReadOnlyList<string> Scopes)
{
    public string? Tenant { get; init; }
    public IReadOnlyList<Uri> RedirectUris { get; init; } = [];
    public IReadOnlyList<Uri> PostLogoutRedirectUris { get; init; } = [];
    public bool AuthorizationCode { get; init; } = true;
    public bool ClientCredentials { get; init; }
    public bool RefreshTokens { get; init; } = true;
    public string ConsentType { get; init; } = ConsentTypes.Explicit;
}

public sealed record ClientView(string ClientId, string DisplayName, ClientKind Kind, string? Tenant, IReadOnlyList<string> Scopes);

/// <summary>Registers and removes clients. A tenant manages only its own.</summary>
public interface IClientRegistry
{
    /// <summary>Registers a client; a confidential one gets a generated secret, returned once.</summary>
    Task<(ClientView Client, string? Secret)> RegisterAsync(ClientRegistration registration, CancellationToken cancellationToken = default);

    /// <summary>Registers a public client, or updates it in place (its sign-ins stay): for first-party clients saved at every start.</summary>
    Task<ClientView> SaveAsync(ClientRegistration registration, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ClientView>> ListAsync(string? tenant, CancellationToken cancellationToken = default);

    Task<string> RotateSecretAsync(string? tenant, string clientId, CancellationToken cancellationToken = default);

    Task DeleteAsync(string? tenant, string clientId, CancellationToken cancellationToken = default);
}

internal sealed class ClientRegistry(IOpenIddictApplicationManager applications, ScopePermissions scopes) : IClientRegistry
{
    internal const string TenantProperty = "tenant";

    public async Task<(ClientView Client, string? Secret)> RegisterAsync(ClientRegistration r, CancellationToken cancellationToken = default)
    {
        var errors = Errors(r);
        if (!string.IsNullOrWhiteSpace(r.ClientId) && await applications.FindByClientIdAsync(r.ClientId, cancellationToken) is not null) errors.Add($"Client '{r.ClientId}' exists already.");
        if (errors.Count > 0) throw new PassportServerException(errors);

        var secret = r.Kind == ClientKind.Confidential ? NewSecret() : null;
        await applications.CreateAsync(Describe(r, secret), cancellationToken);
        return (new ClientView(r.ClientId, r.DisplayName, r.Kind, r.Tenant, r.Scopes), secret);
    }

    private List<string> Errors(ClientRegistration r)
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(r.ClientId)) errors.Add("A client needs an id.");
        errors.AddRange(r.Scopes.Where(s => scopes.Find(s) is null && s is not (Scopes.OpenId or Scopes.Profile or Scopes.Email or Scopes.OfflineAccess)).Select(s => $"Unknown scope '{s}'."));
        if (r.AuthorizationCode && r.RedirectUris.Count == 0) errors.Add("The authorization code flow needs a redirect URI.");
        if (r.ClientCredentials && r.Kind == ClientKind.Public) errors.Add("Only a confidential client may use client credentials.");
        if (r.ClientCredentials && r.Tenant is null) errors.Add("A client acting for itself belongs to a tenant.");
        if (r.RedirectUris.Concat(r.PostLogoutRedirectUris).Any(u => !SafeRedirect(u, r.Kind)))
            errors.Add("Redirect URIs are absolute and use HTTPS (HTTP only on loopback; a native app's own reverse-domain scheme, RFC 8252).");
        return errors;
    }

    /// <summary>HTTPS; HTTP on loopback; for a public (native) client, a private-use scheme in reverse-domain form (<c>com.example.app:/cb</c>).</summary>
    private static bool SafeRedirect(Uri u, ClientKind kind) =>
        u.IsAbsoluteUri && (u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && u.IsLoopback)
            || (kind == ClientKind.Public && u.Scheme.Contains('.') && u.Scheme is not ("javascript" or "data" or "file")));

    private static OpenIddictApplicationDescriptor Describe(ClientRegistration r, string? secret)
    {
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = r.ClientId,
            DisplayName = r.DisplayName,
            ClientType = r.Kind == ClientKind.Confidential ? ClientTypes.Confidential : ClientTypes.Public,
            ConsentType = r.ConsentType,
        };
        if (secret is not null) descriptor.ClientSecret = secret;
        if (r.Tenant is not null) descriptor.Properties[TenantProperty] = JsonSerializer.SerializeToElement(r.Tenant);
        foreach (var u in r.RedirectUris) descriptor.RedirectUris.Add(u);
        foreach (var u in r.PostLogoutRedirectUris) descriptor.PostLogoutRedirectUris.Add(u);

        descriptor.Permissions.UnionWith([Permissions.Endpoints.Token, Permissions.Endpoints.Revocation]);
        if (r.AuthorizationCode)
        {
            descriptor.Permissions.UnionWith([Permissions.Endpoints.Authorization, Permissions.Endpoints.EndSession, Permissions.GrantTypes.AuthorizationCode, Permissions.ResponseTypes.Code]);
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        }

        if (r.ClientCredentials) descriptor.Permissions.Add(Permissions.GrantTypes.ClientCredentials);
        if (r.RefreshTokens) descriptor.Permissions.Add(Permissions.GrantTypes.RefreshToken);
        foreach (var s in r.Scopes.Where(s => s != Scopes.OpenId)) descriptor.Permissions.Add(Permissions.Prefixes.Scope + s);
        return descriptor;
    }

    public async Task<ClientView> SaveAsync(ClientRegistration r, CancellationToken cancellationToken = default)
    {
        if (await applications.FindByClientIdAsync(r.ClientId, cancellationToken) is not { } app) return (await RegisterAsync(r, cancellationToken)).Client;
        if (await TenantOf(app, cancellationToken) != r.Tenant) throw new PassportServerException([$"Client '{r.ClientId}' belongs to someone else."]);
        if (r.Kind == ClientKind.Confidential) throw new PassportServerException(["Only public clients are saved this way (a confidential one keeps its secret: rotate it instead)."]);
        if (Errors(r) is { Count: > 0 } errors) throw new PassportServerException(errors);

        // Updated in place: its authorizations and tokens stay, so saving a first-party client at every start signs nobody out.
        var descriptor = Describe(r, null);
        await applications.UpdateAsync(app, descriptor, cancellationToken);
        return new ClientView(r.ClientId, r.DisplayName, r.Kind, r.Tenant, r.Scopes);
    }

    public async Task<IReadOnlyList<ClientView>> ListAsync(string? tenant, CancellationToken cancellationToken = default)
    {
        var list = new List<ClientView>();
        await foreach (var app in applications.ListAsync(null, null, cancellationToken))
        {
            var owner = await TenantOf(app, cancellationToken);
            if (owner != tenant) continue;
            var permissions = await applications.GetPermissionsAsync(app, cancellationToken);
            list.Add(new ClientView((await applications.GetClientIdAsync(app, cancellationToken))!, (await applications.GetDisplayNameAsync(app, cancellationToken)) ?? "",
                await applications.GetClientTypeAsync(app, cancellationToken) == ClientTypes.Confidential ? ClientKind.Confidential : ClientKind.Public, owner,
                permissions.Where(p => p.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal)).Select(p => p[Permissions.Prefixes.Scope.Length..]).ToList()));
        }

        return list.OrderBy(c => c.ClientId, StringComparer.Ordinal).ToList();
    }

    public async Task<string> RotateSecretAsync(string? tenant, string clientId, CancellationToken cancellationToken = default)
    {
        var app = await Owned(tenant, clientId, cancellationToken);
        if (await applications.GetClientTypeAsync(app, cancellationToken) != ClientTypes.Confidential) throw new PassportServerException(["A public client has no secret."]);
        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, app, cancellationToken);
        var secret = NewSecret();
        descriptor.ClientSecret = secret;
        await applications.UpdateAsync(app, descriptor, cancellationToken);
        return secret;
    }

    public async Task DeleteAsync(string? tenant, string clientId, CancellationToken cancellationToken = default) =>
        await applications.DeleteAsync(await Owned(tenant, clientId, cancellationToken), cancellationToken);

    private async Task<object> Owned(string? tenant, string clientId, CancellationToken cancellationToken)
    {
        var app = await applications.FindByClientIdAsync(clientId, cancellationToken);
        if (app is null || await TenantOf(app, cancellationToken) != tenant) throw new PassportServerException([$"Client '{clientId}' does not exist or is not the caller's."]);
        return app;
    }

    internal async Task<string?> TenantOf(object app, CancellationToken cancellationToken)
    {
        var properties = await applications.GetPropertiesAsync(app, cancellationToken);
        return properties.TryGetValue(TenantProperty, out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() : null;
    }

    private static string NewSecret() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

public sealed class PassportServerException(IReadOnlyList<string> errors) : Exception(string.Join("; ", errors))
{
    public IReadOnlyList<string> Errors { get; } = errors;
}
