using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Bedrock;

namespace Passport.Web;

public static class PassportDefaults
{
    public const string Scheme = "Passport";
    public const string PolicyPrefix = "perm:";
}

/// <summary>Validates <c>Authorization: Bearer &lt;session token&gt;</c> locally (signature + expiry) — no database hit — and exposes permissions as <c>perm</c> claims.</summary>
internal sealed class PassportAuthenticationHandler(IOptionsMonitor<AuthenticationSchemeOptions> o, ILoggerFactory l, UrlEncoder e,
    ISessionTokenService sessions, IOptions<PassportOptions> passport) : AuthenticationHandler<AuthenticationSchemeOptions>(o, l, e)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("Authorization", out var header)) return AuthenticateResult.NoResult();
        var value = header.ToString();
        if (!value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return AuthenticateResult.NoResult();

        var session = await sessions.ValidateAsync(value["Bearer ".Length..].Trim(), Context.RequestAborted);
        if (session is null) return AuthenticateResult.Fail("Invalid or expired session token.");

        var opts = passport.Value;
        var claims = new List<Claim>
        {
            new("sub", session.PrincipalId.ToString()), new(ClaimTypes.NameIdentifier, session.PrincipalId.ToString()),
            new(opts.TenantClaim, session.TenantId), new("sid", session.SessionId.ToString()), new("mfa", session.MfaVerified ? "true" : "false"),
        };
        claims.AddRange(session.Permissions.Select(p => new Claim(opts.PermissionClaim, p)));
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name, "sub", null));
        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }
}

public sealed class PermissionRequirement(string permission) : IAuthorizationRequirement
{
    public string Permission { get; } = permission;
}

internal sealed class PermissionHandler(IOptions<PassportOptions> options) : AuthorizationHandler<PermissionRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        if (context.User.HasClaim(options.Value.PermissionClaim, requirement.Permission)) context.Succeed(requirement);
        return Task.CompletedTask;
    }
}

/// <summary>Resolves <c>[Authorize(Policy = "perm:orders.read")]</c> on the fly, so no per-permission policy registration is needed.</summary>
internal sealed class PermissionPolicyProvider(IOptions<AuthorizationOptions> options) : DefaultAuthorizationPolicyProvider(options)
{
    public override async Task<AuthorizationPolicy?> GetPolicyAsync(string policyName)
    {
        if (policyName.StartsWith(PassportDefaults.PolicyPrefix, StringComparison.Ordinal))
            return new AuthorizationPolicyBuilder(PassportDefaults.Scheme).RequireAuthenticatedUser()
                .AddRequirements(new PermissionRequirement(policyName[PassportDefaults.PolicyPrefix.Length..])).Build();
        return await base.GetPolicyAsync(policyName);
    }
}

/// <summary><c>[RequirePermission("orders.read")]</c> — needs the Passport scheme and the permission in the token.</summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequirePermissionAttribute(string permission) : AuthorizeAttribute(PassportDefaults.PolicyPrefix + permission)
{
    public string Permission { get; } = permission;
}

/// <summary>Sets the ambient tenant (Bedrock) from the authenticated token for the duration of the request.</summary>
internal sealed class PassportTenantMiddleware(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext context, ITenantContextAccessor tenants, IOptions<PassportOptions> options)
    {
        var tenantId = context.User.FindFirst(options.Value.TenantClaim)?.Value;
        if (context.User.Identity?.IsAuthenticated == true && !string.IsNullOrEmpty(tenantId))
        {
            using (tenants.Use(tenantId)) await next(context);
            return;
        }
        await next(context);
    }
}

public static class PassportWebExtensions
{
    /// <summary>Adds the "Passport" bearer scheme, permission authorization handler and dynamic <c>perm:*</c> policies.</summary>
    public static IServiceCollection AddPassportWeb(this IServiceCollection services)
    {
        services.AddAuthentication(PassportDefaults.Scheme).AddScheme<AuthenticationSchemeOptions, PassportAuthenticationHandler>(PassportDefaults.Scheme, _ => { });
        services.AddAuthorization();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IAuthorizationHandler, PermissionHandler>());
        services.RemoveAll<IAuthorizationPolicyProvider>();
        services.AddSingleton<IAuthorizationPolicyProvider, PermissionPolicyProvider>();
        return services;
    }

    /// <summary>Place after <c>UseAuthentication()</c> and before endpoints that touch tenant data.</summary>
    public static IApplicationBuilder UsePassportTenant(this IApplicationBuilder app) => app.UseMiddleware<PassportTenantMiddleware>();

    public static AuthorizationPolicyBuilder RequirePermission(this AuthorizationPolicyBuilder builder, string permission)
        => builder.AddAuthenticationSchemes(PassportDefaults.Scheme).RequireAuthenticatedUser().AddRequirements(new PermissionRequirement(permission));
}
