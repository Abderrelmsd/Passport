using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;

namespace Passport.Server;

/// <summary>What the consent page shows: who asks, and for what.</summary>
public sealed record ConsentView(string ClientId, string ClientName, IReadOnlyList<(string Scope, string DisplayName)> Scopes);

/// <summary>
/// Reads a consent token for the product's consent page. The token binds the user, the client and the scopes, expires within
/// minutes, and must come back with the decision, so another site cannot post a consent on the user's behalf.
/// </summary>
public interface IPassportConsent
{
    Task<ConsentView?> DescribeAsync(string consentToken, string subject, CancellationToken cancellationToken = default);
}

internal sealed record ConsentTicket(string Subject, string ClientId, string[] Scopes, DateTimeOffset ExpiresAt);

internal sealed class ConsentTokens(IDataProtectionProvider protection, IOptions<PassportServerOptions> options, TimeProvider time, IOpenIddictApplicationManager applications, ScopePermissions scopes) : IPassportConsent
{
    private readonly IDataProtector _protector = protection.CreateProtector("Passport.Server.Consent");

    public string Issue(string subject, string clientId, IEnumerable<string> requested) =>
        _protector.Protect(JsonSerializer.Serialize(new ConsentTicket(subject, clientId, requested.Order(StringComparer.Ordinal).ToArray(), time.GetUtcNow() + options.Value.ConsentTokenLifetime)));

    public ConsentTicket? Read(string token, string subject)
    {
        try
        {
            var ticket = JsonSerializer.Deserialize<ConsentTicket>(_protector.Unprotect(token));
            return ticket is not null && ticket.Subject == subject && ticket.ExpiresAt > time.GetUtcNow() ? ticket : null;
        }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }

    public async Task<ConsentView?> DescribeAsync(string consentToken, string subject, CancellationToken cancellationToken = default)
    {
        if (Read(consentToken, subject) is not { } ticket) return null;
        var app = await applications.FindByClientIdAsync(ticket.ClientId, cancellationToken);
        if (app is null) return null;
        return new ConsentView(ticket.ClientId, await applications.GetDisplayNameAsync(app, cancellationToken) ?? ticket.ClientId,
            ticket.Scopes.Select(s => (s, scopes.Find(s)?.DisplayName ?? s)).ToList());
    }
}
