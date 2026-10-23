using System.Collections.Immutable;
using System.Security.Claims;
using Bedrock;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Passport.Server;

public static class PassportServerEndpoints
{
    /// <summary>
    /// Maps <c>/connect/authorize</c>, <c>/connect/token</c>, <c>/connect/userinfo</c> and <c>/connect/logout</c> (OpenIddict handles
    /// discovery, keys, revocation and introspection itself). Call after <c>UseAuthentication()</c>.
    /// </summary>
    public static IEndpointRouteBuilder MapPassportServer(this IEndpointRouteBuilder endpoints)
    {
        // As Delegate: a Task<IResult>(HttpContext) method would otherwise bind as a RequestDelegate and its result be dropped.
        endpoints.MapMethods("connect/authorize", ["GET", "POST"], (Delegate)AuthorizeAsync).ExcludeFromDescription();
        endpoints.MapPost("connect/token", (Delegate)TokenAsync).ExcludeFromDescription();
        endpoints.MapMethods("connect/userinfo", ["GET", "POST"], (Delegate)UserInfoAsync).ExcludeFromDescription();
        endpoints.MapMethods("connect/logout", ["GET", "POST"], (Delegate)LogoutAsync).ExcludeFromDescription();
        return endpoints;
    }

    private const string Decision = "passport_consent";
    private const string ConsentToken = "consent_token";

    private static async Task<IResult> AuthorizeAsync(HttpContext context)
    {
        var services = context.RequestServices;
        var options = services.GetRequiredService<IOptions<PassportServerOptions>>().Value;
        var passport = services.GetRequiredService<IOptions<PassportOptions>>().Value;
        var request = context.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Not an OpenID Connect request.");
        var prompts = (request.Prompt ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);

        var user = await context.AuthenticateAsync(options.UserScheme);
        if (!user.Succeeded || prompts.Contains(PromptValues.Login) && !context.Request.HasFormContentType)
        {
            if (prompts.Contains(PromptValues.None)) return Forbid(Errors.LoginRequired, "Nobody is signed in.");
            var parameters = (context.Request.HasFormContentType ? context.Request.Form.AsEnumerable() : context.Request.Query.AsEnumerable())
                .Where(p => p.Key != Parameters.Prompt);
            return Results.Challenge(new AuthenticationProperties { RedirectUri = context.Request.PathBase + context.Request.Path + QueryString.Create(parameters) }, [options.UserScheme]);
        }

        var subject = user.Principal!.FindFirst("sub")?.Value ?? user.Principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        var tenant = user.Principal.FindFirst(passport.TenantClaim)?.Value;
        if (subject is null || tenant is null) return Forbid(Errors.AccessDenied, "The signed-in user has no subject or tenant.");

        var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
        var authorizations = services.GetRequiredService<IOpenIddictAuthorizationManager>();
        var registry = (ClientRegistry)services.GetRequiredService<IClientRegistry>();
        var consent = services.GetRequiredService<ConsentTokens>();
        var app = await applications.FindByClientIdAsync(request.ClientId!) ?? throw new InvalidOperationException("Unknown client.");
        if (await registry.TenantOf(app, context.RequestAborted) is { } owner && owner != tenant) return Forbid(Errors.AccessDenied, "This client belongs to another organization.");

        var appId = (await applications.GetIdAsync(app))!;
        var scopes = request.GetScopes();
        var existing = new List<object>();
        await foreach (var a in authorizations.FindAsync(subject: subject, client: appId, status: Statuses.Valid, type: AuthorizationTypes.Permanent, scopes: scopes)) existing.Add(a);

        var form = context.Request.HasFormContentType ? context.Request.Form : null;
        var ticket = form?[ConsentToken].ToString() is { Length: > 0 } t ? consent.Read(t, subject) : null;
        var answered = ticket is not null && ticket.ClientId == request.ClientId && ticket.Scopes.SequenceEqual(scopes.Order(StringComparer.Ordinal));
        if (answered && form![Decision] == "deny") return Forbid(Errors.AccessDenied, "The user declined.");

        var consentType = await applications.GetConsentTypeAsync(app);
        var granted = (answered && form![Decision] == "accept")
            || consentType == ConsentTypes.Implicit
            || (consentType == ConsentTypes.External && existing.Count > 0)
            || (consentType == ConsentTypes.Explicit && existing.Count > 0 && !prompts.Contains(PromptValues.Consent));
        if (!granted)
        {
            if (consentType == ConsentTypes.External) return Forbid(Errors.ConsentRequired, "An administrator must allow this client first.");
            if (prompts.Contains(PromptValues.None)) return Forbid(Errors.ConsentRequired, "Consent is needed.");
            var parameters = (form?.AsEnumerable() ?? context.Request.Query.AsEnumerable())
                .Where(p => p.Key is not (Decision or ConsentToken) && p.Key != Parameters.Prompt)
                .Append(new(ConsentToken, consent.Issue(subject, request.ClientId!, scopes)));
            return Results.Redirect(options.ConsentPath + QueryString.Create(parameters));
        }

        var identity = await UserIdentityAsync(services, tenant, subject, scopes, context.RequestAborted);
        if (identity is null) return Forbid(Errors.AccessDenied, "The account is not active.");
        var authorization = existing.LastOrDefault() ?? await authorizations.CreateAsync(identity, subject, appId, AuthorizationTypes.Permanent, scopes);
        identity.SetAuthorizationId(await authorizations.GetIdAsync(authorization));
        return Results.SignIn(new ClaimsPrincipal(identity), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static async Task<IResult> TokenAsync(HttpContext context)
    {
        var services = context.RequestServices;
        var request = context.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Not an OpenID Connect request.");

        if (request.IsClientCredentialsGrantType())
        {
            var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
            var app = await applications.FindByClientIdAsync(request.ClientId!) ?? throw new InvalidOperationException("Unknown client.");
            var tenant = await ((ClientRegistry)services.GetRequiredService<IClientRegistry>()).TenantOf(app, context.RequestAborted);
            if (tenant is null) return Forbid(Errors.UnauthorizedClient, "This client does not act for an organization.");

            var passport = services.GetRequiredService<IOptions<PassportOptions>>().Value;
            var identity = NewIdentity();
            identity.SetClaim(Claims.Subject, request.ClientId);
            identity.SetClaim(Claims.Name, await applications.GetDisplayNameAsync(app));
            identity.SetClaim(passport.TenantClaim, tenant);
            identity.SetClaims(passport.PermissionClaim, [.. services.GetRequiredService<ScopePermissions>().ForClient(request.GetScopes())]);
            identity.SetScopes(request.GetScopes());
            identity.SetResources(services.GetRequiredService<IOptions<PassportServerOptions>>().Value.Audience);
            identity.SetDestinations(c => Destinations(c, identity, passport));
            return Results.SignIn(new ClaimsPrincipal(identity), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType())
        {
            // Permissions are read again at every refresh, so role changes reach the next access token.
            var result = await context.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            var passport = services.GetRequiredService<IOptions<PassportOptions>>().Value;
            var subject = result.Principal?.GetClaim(Claims.Subject);
            var tenant = result.Principal?.GetClaim(passport.TenantClaim);
            if (subject is null || tenant is null) return Forbid(Errors.InvalidGrant, "The grant is no longer valid.");

            var fresh = await UserIdentityAsync(services, tenant, subject, result.Principal!.GetScopes(), context.RequestAborted);
            if (fresh is null) return Forbid(Errors.InvalidGrant, "The account is not active.");
            fresh.SetAuthorizationId(result.Principal!.GetAuthorizationId());
            return Results.SignIn(new ClaimsPrincipal(fresh), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        return Forbid(Errors.UnsupportedGrantType, "This grant is not supported.");
    }

    private static async Task<IResult> UserInfoAsync(HttpContext context)
    {
        var result = await context.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (result.Principal is not { } principal) return Results.Challenge(authenticationSchemes: [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
        var claims = new Dictionary<string, object?> { [Claims.Subject] = principal.GetClaim(Claims.Subject) };
        if (principal.HasScope(Scopes.Profile)) claims[Claims.Name] = principal.GetClaim(Claims.Name);
        if (principal.HasScope(Scopes.Email) && principal.GetClaim(Claims.Email) is { } email) claims[Claims.Email] = email;
        return Results.Ok(claims);
    }

    private static async Task<IResult> LogoutAsync(HttpContext context)
    {
        var options = context.RequestServices.GetRequiredService<IOptions<PassportServerOptions>>().Value;
        await context.SignOutAsync(options.UserScheme);
        return Results.SignOut(new AuthenticationProperties { RedirectUri = "/" }, [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
    }

    /// <summary>The user's identity for a token: their name, login, tenant, and permissions within the scopes; null when inactive.</summary>
    private static async Task<ClaimsIdentity?> UserIdentityAsync(IServiceProvider services, string tenant, string subject, ImmutableArray<string> scopes, CancellationToken cancellationToken)
    {
        if (!Guid.TryParse(subject, out var principalId)) return null;
        var passport = services.GetRequiredService<IOptions<PassportOptions>>().Value;
        var principals = services.GetRequiredService<IPrincipalService>();
        PrincipalView? view;
        IReadOnlyList<string> permissions;
        using (services.GetRequiredService<ITenantContextAccessor>().Use(tenant))
        {
            view = await principals.GetAsync(principalId, cancellationToken);
            if (view is not { IsActive: true }) return null;
            permissions = await principals.ResolvePermissionsAsync(principalId, cancellationToken);
        }

        var identity = NewIdentity();
        identity.SetClaim(Claims.Subject, subject);
        identity.SetClaim(Claims.Name, view.DisplayName);
        if (view.Identifier.Contains('@')) identity.SetClaim(Claims.Email, view.Identifier);
        identity.SetClaim(passport.TenantClaim, tenant);
        identity.SetClaims(passport.PermissionClaim, [.. services.GetRequiredService<ScopePermissions>().ForUser(scopes, permissions)]);
        identity.SetScopes(scopes);
        identity.SetResources(services.GetRequiredService<IOptions<PassportServerOptions>>().Value.Audience);
        identity.SetDestinations(c => Destinations(c, identity, passport));
        return identity;
    }

    private static ClaimsIdentity NewIdentity() => new(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);

    private static IEnumerable<string> Destinations(Claim claim, ClaimsIdentity identity, PassportOptions passport)
    {
        if (claim.Type == Claims.Name) return identity.HasScope(Scopes.Profile) ? [OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken] : [OpenIddictConstants.Destinations.AccessToken];
        if (claim.Type == Claims.Email) return identity.HasScope(Scopes.Email) ? [OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken] : [OpenIddictConstants.Destinations.AccessToken];
        if (claim.Type == passport.PermissionClaim || claim.Type == passport.TenantClaim) return [OpenIddictConstants.Destinations.AccessToken];
        return [OpenIddictConstants.Destinations.AccessToken];
    }

    private static IResult Forbid(string error, string description) =>
        Results.Forbid(new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
        }), [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
}
