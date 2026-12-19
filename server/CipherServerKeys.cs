using System.Security.Cryptography;
using Cipher;
using Cipher.Keys;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;

namespace Passport.Server;

/// <summary>
/// The server's keys from Cipher's key store: the active versions sign and encrypt, older versions that are not revoked still
/// validate and decrypt (tokens issued before a rotation). Created on first use. The keys are read once, when OpenIddict's options are
/// first built; a rotation reaches a running host at its next start.
/// </summary>
internal sealed class CipherServerKeys(IKeyStore keys, IOptions<PassportServerOptions> options) : IConfigureOptions<OpenIddictServerOptions>
{
    /// <summary>How many versions before the active one stay usable for validation.</summary>
    private const int PreviousVersions = 3;

    public void Configure(OpenIddictServerOptions server)
    {
        if (options.Value.CipherKeys is not { } ids) return;

        // Options are built synchronously; the store is asynchronous (and may be a database).
        var (signing, encryption) = Task.Run(async () => (await LoadAsync(ids.SigningKeyId, KeyKind.EcdsaP256), await LoadAsync(ids.EncryptionKeyId, KeyKind.Symmetric)))
            .GetAwaiter().GetResult();
        foreach (var key in signing) server.SigningCredentials.Add(new SigningCredentials(SigningKey(key), SecurityAlgorithms.EcdsaSha256));
        foreach (var key in encryption)
            server.EncryptionCredentials.Add(new EncryptingCredentials(new SymmetricSecurityKey(key.Material) { KeyId = key.Kid }, SecurityAlgorithms.Aes256KW, SecurityAlgorithms.Aes256CbcHmacSha512));
    }

    private async Task<IReadOnlyList<CryptoKey>> LoadAsync(string keyId, KeyKind kind)
    {
        CryptoKey active;
        try { active = await keys.GetActiveAsync(keyId); }
        catch (CipherKeyNotFoundException) { active = await keys.RotateAsync(keyId, kind); }
        if (active.Kind != kind) throw new InvalidOperationException($"Key '{keyId}' is {active.Kind}, not {kind}.");

        var all = new List<CryptoKey> { active };
        for (var version = active.Version - 1; version >= 1 && version >= active.Version - PreviousVersions; version--)
        {
            try { all.Add(await keys.GetAsync(keyId, version)); }
            catch (CipherException) { } // revoked or gone: no longer usable
        }

        return all;
    }

    private static ECDsaSecurityKey SigningKey(CryptoKey key)
    {
        var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(key.Material, out _);
        return new ECDsaSecurityKey(ecdsa) { KeyId = key.Kid };
    }
}
