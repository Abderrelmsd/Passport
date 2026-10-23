using Microsoft.Extensions.Options;

namespace Passport.Server;

/// <summary>Turns granted scopes into the permissions a token carries, always within what the subject holds.</summary>
public sealed class ScopePermissions(IOptions<PassportServerOptions> options, IPermissionCatalog catalog)
{
    public ScopeDefinition? Find(string scope) => options.Value.Scopes.FirstOrDefault(s => s.Name == scope);

    /// <summary>The user's permissions limited to what the scopes allow.</summary>
    public IReadOnlyList<string> ForUser(IEnumerable<string> scopes, IReadOnlyList<string> userPermissions)
    {
        var defined = scopes.Select(Find).OfType<ScopeDefinition>().ToList();
        if (defined.Any(s => s.Permissions is null)) return userPermissions;
        var allowed = defined.SelectMany(s => s.Permissions!).ToHashSet(StringComparer.Ordinal);
        return userPermissions.Where(allowed.Contains).ToList();
    }

    /// <summary>A client or API key acting for itself: exactly the scopes' permissions, which must be named (no "everything").</summary>
    public IReadOnlyList<string> ForClient(IEnumerable<string> scopes) =>
        scopes.Select(Find).OfType<ScopeDefinition>().SelectMany(s => s.Permissions ?? []).Where(catalog.IsValid).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
}
