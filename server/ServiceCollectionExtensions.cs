using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using OpenIddict.Validation.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Passport.Server;

public static class ServiceCollectionExtensions
{
    /// <summary>The scheme that validates access tokens issued here (for the API's authentication).</summary>
    public const string TokenScheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;

    public const string ApiKeyScheme = ApiKeyAuthenticationHandler.SchemeName;

    /// <summary>
    /// Adds the OpenID Connect server (on top of <c>AddPassport</c>), its tables in <paramref name="database"/> (one schema), API keys,
    /// and local validation of the tokens it issues. Map the endpoints with <c>MapPassportServer()</c>.
    /// </summary>
    public static IServiceCollection AddPassportServer(this IServiceCollection services, Action<DbContextOptionsBuilder> database, Action<PassportServerOptions> configure)
        => services.AddPassportServer((_, db) => database(db), configure);

    /// <summary>
    /// As above, with the database configured from the product's services (a data source it registers), so nothing is read before
    /// the host's configuration is final.
    /// </summary>
    public static IServiceCollection AddPassportServer(this IServiceCollection services, Action<IServiceProvider, DbContextOptionsBuilder> database, Action<PassportServerOptions> configure)
    {
        var options = new PassportServerOptions();
        configure(options);
        if (!options.Development && options.CipherKeys is null && (options.SigningKey is null || options.EncryptionKey is null))
            throw new InvalidOperationException("Passport.Server needs Cipher keys, or a signing key and an encryption key, outside development.");

        services.AddSingleton(Options.Create(options));
        services.AddSingleton(new PassportServerSchema(options.Schema));
        services.TryAddSingleton(TimeProvider.System);
        services.AddDbContextFactory<PassportServerDb>(database);
        var protection = services.AddDataProtection();
        if (options.SharedDataProtection)
        {
            protection.SetApplicationName("passport-server");
            services.AddSingleton<IConfigureOptions<Microsoft.AspNetCore.DataProtection.KeyManagement.KeyManagementOptions>, CipherKeyRing>();
        }

        services.AddOpenIddict()
            .AddCore(core => core.UseEntityFrameworkCore().UseDbContext<PassportServerDb>())
            .AddServer(server =>
            {
                if (options.Issuer is not null) server.SetIssuer(options.Issuer);
                server.SetAuthorizationEndpointUris("connect/authorize")
                    .SetTokenEndpointUris("connect/token")
                    .SetUserInfoEndpointUris("connect/userinfo")
                    .SetEndSessionEndpointUris("connect/logout")
                    .SetRevocationEndpointUris("connect/revoke")
                    .SetIntrospectionEndpointUris("connect/introspect");
                server.AllowAuthorizationCodeFlow().RequireProofKeyForCodeExchange().AllowClientCredentialsFlow().AllowRefreshTokenFlow();
                server.RegisterScopes([Scopes.Profile, Scopes.Email, Scopes.OfflineAccess, .. options.Scopes.Select(s => s.Name)]);
                server.SetAccessTokenLifetime(options.AccessTokenLifetime).SetRefreshTokenLifetime(options.RefreshTokenLifetime).SetAuthorizationCodeLifetime(options.AuthorizationCodeLifetime);

                // Access tokens are signed JWTs any resource server can read; codes and refresh tokens stay encrypted.
                server.DisableAccessTokenEncryption();
                if (options.CipherKeys is not null) { } // added from the key store when the options are first built (CipherServerKeys)
                else if (options.Development) server.AddEphemeralEncryptionKey().AddEphemeralSigningKey();
                else server.AddSigningKey(options.SigningKey!).AddEncryptionKey(options.EncryptionKey!);

                var aspnet = server.UseAspNetCore()
                    .EnableAuthorizationEndpointPassthrough()
                    .EnableTokenEndpointPassthrough()
                    .EnableUserInfoEndpointPassthrough()
                    .EnableEndSessionEndpointPassthrough();
                if (options.Development) aspnet.DisableTransportSecurityRequirement();
            })
            .AddValidation(validation =>
            {
                validation.UseLocalServer();
                validation.AddAudiences(options.Audience);
                validation.UseAspNetCore();
            });

        if (options.CipherKeys is not null) services.AddSingleton<IConfigureOptions<OpenIddictServerOptions>, CipherServerKeys>();
        services.AddSingleton<ScopePermissions>();
        services.AddScoped<ConsentTokens>();
        services.AddScoped<IPassportConsent>(provider => provider.GetRequiredService<ConsentTokens>());
        services.AddScoped<IClientRegistry, ClientRegistry>();
        services.AddSingleton<IApiKeys, ApiKeys>();
        services.AddAuthentication().AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(ApiKeyScheme, null);
        return services;
    }
}
