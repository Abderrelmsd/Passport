using System.Reflection;

namespace Passport;

/// <summary>Optional human description for a permission constant.</summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class PermissionAttribute(string description) : Attribute
{
    public string Description { get; } = description;
}

public sealed record PermissionInfo(string Key, string? Description);

/// <summary>
/// The product's fixed permission catalog: defined at compile time, identical for every tenant. Tenants compose <em>roles</em> from it.
/// Build from static classes of <c>public const string</c> fields — <c>[Permission("Read orders")] public const string OrdersRead = "orders.read";</c>
/// </summary>
public interface IPermissionCatalog
{
    IReadOnlyList<PermissionInfo> All { get; }
    bool IsValid(string permission);
}

public sealed class PermissionCatalog : IPermissionCatalog
{
    private readonly Dictionary<string, PermissionInfo> _byKey;

    public PermissionCatalog(IEnumerable<PermissionInfo> permissions)
    {
        _byKey = new Dictionary<string, PermissionInfo>(StringComparer.Ordinal);
        foreach (var p in permissions)
            if (!_byKey.TryAdd(p.Key, p)) throw new ArgumentException($"Duplicate permission '{p.Key}'.");
        All = [.. _byKey.Values.OrderBy(p => p.Key, StringComparer.Ordinal)];
    }

    public IReadOnlyList<PermissionInfo> All { get; }
    public bool IsValid(string permission) => _byKey.ContainsKey(permission);

    public static PermissionCatalog FromTypes(params Type[] types)
        => new(types.SelectMany(t => t.GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.FlattenHierarchy))
            .Where(f => f is { IsLiteral: true, IsInitOnly: false } && f.FieldType == typeof(string))
            .Select(f => new PermissionInfo((string)f.GetRawConstantValue()!, f.GetCustomAttribute<PermissionAttribute>()?.Description)));
}
