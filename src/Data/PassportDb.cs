using Microsoft.EntityFrameworkCore;
using Bedrock;

namespace Passport.Data;

public sealed class PassportDb(DbContextOptions<PassportDb> options, ITenantContext tenant) : BedrockDbContext(options, tenant)
{
    public DbSet<Tenant> Tenants => Set<Tenant>();
    public DbSet<Principal> Principals => Set<Principal>();
    public DbSet<Role> Roles => Set<Role>();
    public DbSet<RolePermission> RolePermissions => Set<RolePermission>();
    public DbSet<PrincipalRole> PrincipalRoles => Set<PrincipalRole>();
    public DbSet<PasswordCredential> PasswordCredentials => Set<PasswordCredential>();
    public DbSet<OidcLink> OidcLinks => Set<OidcLink>();
    public DbSet<SamlLink> SamlLinks => Set<SamlLink>();
    public DbSet<LdapLink> LdapLinks => Set<LdapLink>();
    public DbSet<PasskeyCredential> PasskeyCredentials => Set<PasskeyCredential>();
    public DbSet<MfaFactor> MfaFactors => Set<MfaFactor>();
    public DbSet<RecoveryCode> RecoveryCodes => Set<RecoveryCode>();
    public DbSet<MfaChallenge> MfaChallenges => Set<MfaChallenge>();
    public DbSet<AccountToken> AccountTokens => Set<AccountToken>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();

    protected override void OnModelCreating(ModelBuilder mb)
    {
        mb.Entity<Tenant>(e => { e.ToTable("passport_tenants"); e.HasKey(x => x.Id); e.Property(x => x.Id).HasColumnName("id").HasMaxLength(64); e.Property(x => x.Name).HasMaxLength(200); e.Property(x => x.DefaultLocale).HasMaxLength(35); });

        mb.Entity<Principal>(e =>
        {
            e.ToTable("passport_principals"); e.HasKey(x => x.Id);
            e.Property(x => x.Identifier).HasMaxLength(320).IsRequired();
            e.Property(x => x.DisplayName).HasMaxLength(200);
            e.HasIndex(x => new { x.TenantId, x.Identifier }).IsUnique();
        });
        mb.Entity<Role>(e =>
        {
            e.ToTable("passport_roles"); e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(100).IsRequired();
            e.HasIndex(x => new { x.TenantId, x.Name }).IsUnique();
        });
        mb.Entity<RolePermission>(e =>
        {
            e.ToTable("passport_role_permissions"); e.HasKey(x => new { x.RoleId, x.Permission });
            e.Property(x => x.Permission).HasMaxLength(200);
            e.HasOne<Role>().WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);
        });
        mb.Entity<PrincipalRole>(e =>
        {
            e.ToTable("passport_principal_roles"); e.HasKey(x => new { x.PrincipalId, x.RoleId });
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne<Role>().WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);
        });

        mb.Entity<AccountToken>(e =>
        {
            e.ToTable("passport_account_tokens"); e.HasKey(x => x.Id);
            e.Property(x => x.Purpose).HasMaxLength(20);
            e.Property(x => x.Hash).HasMaxLength(64);
            e.HasIndex(x => new { x.TenantId, x.PrincipalId, x.Purpose });
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
        });
        mb.Entity<RefreshToken>(e =>
        {
            e.ToTable("passport_refresh_tokens"); e.HasKey(x => x.Id);
            e.Property(x => x.Hash).HasMaxLength(64);
            e.HasIndex(x => new { x.TenantId, x.FamilyId });
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
        });

        mb.Entity<PasswordCredential>(e =>
        {
            e.ToTable("passport_password_credentials"); e.HasKey(x => x.Id);
            e.HasIndex(x => x.PrincipalId).IsUnique();
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
        });
        mb.Entity<OidcLink>(e =>
        {
            e.ToTable("passport_oidc_links"); e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.TenantId, x.Provider, x.Subject }).IsUnique();
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
        });
        mb.Entity<SamlLink>(e =>
        {
            e.ToTable("passport_saml_links"); e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.TenantId, x.IdpEntityId, x.NameId }).IsUnique();
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
        });
        mb.Entity<LdapLink>(e =>
        {
            e.ToTable("passport_ldap_links"); e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.TenantId, x.Directory, x.DistinguishedName }).IsUnique();
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
        });
        mb.Entity<PasskeyCredential>(e =>
        {
            e.ToTable("passport_passkeys"); e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.TenantId, x.CredentialId }).IsUnique();
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
        });
        mb.Entity<MfaFactor>(e =>
        {
            e.ToTable("passport_mfa_factors"); e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.PrincipalId, x.Type });
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
        });
        mb.Entity<RecoveryCode>(e =>
        {
            e.ToTable("passport_recovery_codes"); e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.PrincipalId, x.CodeHash });
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
        });
        mb.Entity<MfaChallenge>(e =>
        {
            e.ToTable("passport_mfa_challenges"); e.HasKey(x => x.Id);
            e.HasOne<Principal>().WithMany().HasForeignKey(x => x.PrincipalId).OnDelete(DeleteBehavior.Cascade);
        });

        base.OnModelCreating(mb); // last: Bedrock conventions (tenant_id, filters) see every entity
    }

    /// <summary>Full DDL plus RLS for every table (tenants table is isolated by <c>id</c>).</summary>
    public string GenerateSchemaScript() => this.GenerateScript(new Dictionary<Type, string> { [typeof(Tenant)] = "id" });
}
