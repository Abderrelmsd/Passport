using Bedrock;

namespace Passport.Tests;

public class CatalogAndManagementTests
{
    [Fact]
    public void Catalog_reads_constants_with_descriptions_and_rejects_duplicates()
    {
        var c = PermissionCatalog.FromTypes(typeof(Perm));
        Assert.Equal(["orders.read", "orders.write", "users.manage"], c.All.Select(p => p.Key));
        Assert.Equal("Read orders", c.All[0].Description);
        Assert.True(c.IsValid("orders.read"));
        Assert.False(c.IsValid("orders.delete"));
        Assert.Throws<ArgumentException>(() => new PermissionCatalog([new("a", null), new("a", null)]));
    }

    [Fact]
    public async Task Roles_use_only_catalog_permissions_and_are_tenant_owned()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme"); await env.CreateTenantAsync("globex");

        using (env.Tenants.Use("acme"))
        {
            var r = await env.Roles.CreateAsync("editor", [Perm.OrdersRead, Perm.OrdersWrite, Perm.OrdersRead]);
            Assert.Equal([Perm.OrdersRead, Perm.OrdersWrite], r.Permissions);
            await Assert.ThrowsAsync<PassportValidationException>(() => env.Roles.CreateAsync("bad", ["orders.explode"]));
            await Assert.ThrowsAsync<PassportConflictException>(() => env.Roles.CreateAsync("editor", []));
            var updated = await env.Roles.UpdateAsync(r.Id, [Perm.UsersManage], true);
            Assert.Equal([Perm.UsersManage], updated.Permissions);
            Assert.True(updated.MfaRequired);
        }
        using (env.Tenants.Use("globex"))
        {
            Assert.Empty(await env.Roles.ListAsync());                       // acme's role is invisible
            await env.Roles.CreateAsync("editor", [Perm.OrdersRead]);        // same name allowed per tenant
        }
        await Assert.ThrowsAsync<TenantContextMissingException>(() => env.Roles.ListAsync()); // no ambient tenant
    }

    [Fact]
    public async Task Principals_are_normalized_unique_per_tenant_and_resolve_the_union_of_role_permissions()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme"); await env.CreateTenantAsync("globex");
        using (env.Tenants.Use("acme"))
        {
            var p = await env.Principals.CreateAsync("  Alice@X.io ", "Alice");
            Assert.Equal("alice@x.io", p.Identifier);
            await Assert.ThrowsAsync<PassportConflictException>(() => env.Principals.CreateAsync("ALICE@x.io", "dup"));

            var a = await env.Roles.CreateAsync("a", [Perm.OrdersRead]);
            var b = await env.Roles.CreateAsync("b", [Perm.OrdersRead, Perm.OrdersWrite]);
            await env.Principals.AssignRoleAsync(p.Id, a.Id);
            await env.Principals.AssignRoleAsync(p.Id, b.Id);
            await env.Principals.AssignRoleAsync(p.Id, b.Id); // idempotent
            Assert.Equal([Perm.OrdersRead, Perm.OrdersWrite], await env.Principals.ResolvePermissionsAsync(p.Id));
            Assert.Equal(["a", "b"], (await env.Principals.GetAsync(p.Id))!.Roles);

            await env.Principals.UnassignRoleAsync(p.Id, b.Id);
            Assert.Equal([Perm.OrdersRead], await env.Principals.ResolvePermissionsAsync(p.Id));
        }
        using (env.Tenants.Use("globex"))
        {
            await env.Principals.CreateAsync("alice@x.io", "Other Alice"); // same identifier, other tenant
            Assert.Null(await env.Principals.FindByIdentifierAsync("bob@x.io"));
        }
    }

    [Fact]
    public async Task Principals_can_be_listed_searched_and_paged_within_the_tenant()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme"); await env.CreateTenantAsync("globex");
        using (env.Tenants.Use("globex")) await env.Principals.CreateAsync("other@x.io", "Other");
        using var _ = env.Tenants.Use("acme");
        var role = await env.Roles.CreateAsync("staff", [Perm.OrdersRead]);
        foreach (var n in new[] { "carol", "alice", "bob" })
        {
            var p = await env.Principals.CreateAsync($"{n}@x.io", n.ToUpperInvariant());
            if (n == "alice") await env.Principals.AssignRoleAsync(p.Id, role.Id);
        }

        var all = await env.Principals.ListAsync();
        Assert.Equal(["alice@x.io", "bob@x.io", "carol@x.io"], all.Select(p => p.Identifier));
        Assert.Equal(["staff"], all[0].Roles);
        Assert.Equal(["bob@x.io"], (await env.Principals.ListAsync(skip: 1, take: 1)).Select(p => p.Identifier));
        Assert.Equal(["carol@x.io"], (await env.Principals.ListAsync(search: "CAR")).Select(p => p.Identifier));
    }

    [Fact]
    public async Task Deleting_a_role_or_principal_is_a_hard_delete_that_cleans_up_dependents()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        var (pid, rid) = await env.SeedUserAsync("acme");
        using var _ = env.Tenants.Use("acme");

        await env.Roles.DeleteAsync(rid);
        Assert.Empty(await env.Roles.ListAsync());
        Assert.Empty(await env.Principals.ResolvePermissionsAsync(pid));

        await env.Principals.DeleteAsync(pid);
        Assert.Null(await env.Principals.GetAsync(pid));
        await Assert.ThrowsAsync<PassportNotFoundException>(() => env.Principals.DeleteAsync(pid));
    }

    [Fact]
    public async Task Password_policy_is_enforced()
    {
        await using var env = new Env();
        await env.CreateTenantAsync("acme");
        using var _ = env.Tenants.Use("acme");
        var p = await env.Principals.CreateAsync("a@x.io", "A");
        await Assert.ThrowsAsync<PassportValidationException>(() => env.Principals.SetPasswordAsync(p.Id, "short"));
    }

    [Fact]
    public async Task Tenant_admin_is_system_only_and_validates_ids()
    {
        await using var env = new Env();
        await Assert.ThrowsAsync<TenantViolationException>(() => env.TenantAdmin.ListAsync());
        using (env.Tenants.Use("acme")) await Assert.ThrowsAsync<TenantViolationException>(() => env.TenantAdmin.ListAsync());

        using (env.Tenants.UseSystem())
        {
            await env.TenantAdmin.CreateAsync("acme", "Acme", "fr");
            await Assert.ThrowsAsync<PassportConflictException>(() => env.TenantAdmin.CreateAsync("acme", "again"));
            await Assert.ThrowsAsync<PassportValidationException>(() => env.TenantAdmin.CreateAsync("bad id!", "x"));
            await env.TenantAdmin.SetDefaultLocaleAsync("acme", "de-DE");
            Assert.Equal("de-DE", (await env.TenantAdmin.GetAsync("acme"))!.DefaultLocale);
            Assert.Single(await env.TenantAdmin.ListAsync());
        }
    }
}
