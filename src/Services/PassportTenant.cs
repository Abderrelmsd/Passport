using Bedrock;

namespace Passport;

/// <summary>
/// The tenant Passport's services act on: the ambient Bedrock tenant, or the one realm of
/// <c>AddPassportDataSource</c>, whatever the product's own tenant context holds.
/// </summary>
public interface IPassportTenant : ITenantContextAccessor;

internal sealed class AmbientPassportTenant(ITenantContextAccessor ambient) : IPassportTenant
{
    public string? TenantId => ambient.TenantId;
    public bool IsSystem => ambient.IsSystem;
    public IDisposable Use(string tenantId) => ambient.Use(tenantId);
    public IDisposable UseSystem() => ambient.UseSystem();
}

/// <summary>Every account in one realm: the tenant is always the realm, and only the realm can be used.</summary>
internal sealed class RealmPassportTenant(string realm) : IPassportTenant
{
    private static readonly AsyncLocal<bool> s_system = new();

    public string? TenantId => realm;
    public bool IsSystem => s_system.Value;

    public IDisposable Use(string tenantId) => string.Equals(tenantId, realm, StringComparison.Ordinal)
        ? new Scope(() => { })
        : throw new TenantViolationException($"Passport keeps its accounts in the realm '{realm}', not in '{tenantId}'.");

    public IDisposable UseSystem()
    {
        var before = s_system.Value;
        s_system.Value = true;
        return new Scope(() => s_system.Value = before);
    }

    private sealed class Scope(Action end) : IDisposable
    {
        public void Dispose() => end();
    }
}
