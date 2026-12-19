using System.Text;
using System.Xml.Linq;
using Cipher;
using Cipher.Encryption;
using Cipher.Keys;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Passport.Server;

/// <summary>One element of ASP.NET's data-protection key ring, encrypted with Cipher.</summary>
public sealed class DataProtectionKey
{
    public int Id { get; set; }
    public string FriendlyName { get; set; } = "";
    public byte[] Envelope { get; set; } = [];
    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>
/// ASP.NET's data-protection key ring (identity cookies, antiforgery, consent tokens) in the server's schema, so every instance reads
/// the same keys; each element is encrypted with a Cipher key, so the database alone does not reveal them.
/// </summary>
internal sealed class CipherXmlRepository(IDbContextFactory<PassportServerDb> db, IEncryptionService encryption, IKeyStore keys, TimeProvider time) : IXmlRepository
{
    public const string KeyId = "passport.dataprotection";
    private static readonly byte[] Aad = Encoding.UTF8.GetBytes("passport.dataprotection");

    public IReadOnlyCollection<XElement> GetAllElements() => Task.Run(async () =>
    {
        await EnsureKeyAsync();
        await using var context = await db.CreateDbContextAsync();
        var rows = await context.DataProtectionKeys.AsNoTracking().OrderBy(k => k.Id).ToListAsync();
        var elements = new List<XElement>(rows.Count);
        foreach (var row in rows)
            elements.Add(XElement.Parse(Encoding.UTF8.GetString(await encryption.DecryptAsync(KeyId, row.Envelope, Aad))));
        return (IReadOnlyCollection<XElement>)elements;
    }).GetAwaiter().GetResult();

    public void StoreElement(XElement element, string friendlyName) => Task.Run(async () =>
    {
        await EnsureKeyAsync();
        await using var context = await db.CreateDbContextAsync();
        context.DataProtectionKeys.Add(new DataProtectionKey
        {
            FriendlyName = friendlyName,
            Envelope = await encryption.EncryptAsync(KeyId, Encoding.UTF8.GetBytes(element.ToString(SaveOptions.DisableFormatting)), Aad),
            CreatedAt = time.GetUtcNow(),
        });
        await context.SaveChangesAsync();
    }).GetAwaiter().GetResult();

    private async Task EnsureKeyAsync()
    {
        try { await keys.GetActiveAsync(KeyId); }
        catch (CipherKeyNotFoundException) { await keys.RotateAsync(KeyId, KeyKind.Symmetric); }
    }
}

internal sealed class CipherKeyRing(IDbContextFactory<PassportServerDb> db, IEncryptionService encryption, IKeyStore keys, TimeProvider time) : IConfigureOptions<KeyManagementOptions>
{
    public void Configure(KeyManagementOptions options) => options.XmlRepository = new CipherXmlRepository(db, encryption, keys, time);
}
