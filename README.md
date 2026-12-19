# Passport

Embedded identity, tenancy and authorization for a product. Passport is a library, not an auth server: each product references it, owns its own database and auth schema, and exposes its own API.

It covers tenants, users (principals), roles and permissions, several sign-in methods, multi-factor authentication (MFA), sessions, and the ASP.NET Core wiring to protect endpoints.

## Install

```bash
dotnet add package Abderrelmsd.Passport
```

## Quick start

```csharp
services.AddCipher(); services.AddBedrock(o => { /* ... */ });
services.AddPassport(PermissionCatalog.FromTypes(typeof(Permissions)));
services.AddPassportBedrockData();                      // Postgres through Bedrock, RLS on every table
services.AddPassportWeb();                        // the "Passport" bearer scheme and [RequirePermission]
app.UseAuthentication(); app.UsePassportTenant(); app.UseAuthorization();

// two-step login
var r = await auth.AuthenticateAsync(new PasswordAuthRequest("acme", "alice@x.io", password));
//   AuthSuccess(token, permissions...) | AuthMfaRequired(challengeId) | AuthFailure(reason)
var done = await auth.VerifyMfaAsync("acme", challengeId, totpOrRecoveryCode);

[RequirePermission("orders.read")]                      // checked from the token, no database call per request
```

## Permissions and roles

Permissions are a fixed catalog defined in code as `public const string` fields (mark them with `[Permission("description")]`). Tenants build **roles** out of those permissions, and Passport only accepts catalog permissions when a role is created or updated. Permissions themselves are not tenant data.

## Sign-in methods

Password, OIDC, SAML, LDAP and passkeys, each stored in its own table.

Passport does not implement the protocols. The handshake is delegated: OIDC and SAML through your ASP.NET handlers (`ExternalAuthRequest`), LDAP binds through `ILdapAuthenticator`, and WebAuthn through `IPasskeyVerifier` (Fido2NetLib is the natural choice). Passport maps the verified identity to a principal, applies the MFA policy and issues the session. No default SAML, WebAuthn or LDAP implementation ships in v0.1.

## MFA

TOTP (RFC 6238) plus recovery codes.
- MFA is required per **role** and per **principal** only. A principal override (true or false) wins outright; otherwise any role that requires it applies; otherwise it is not required. There is no tenant-wide switch.
- Login is a two-step contract. `AuthenticateAsync` returns `AuthSuccess`, `AuthMfaRequired` or `AuthFailure`; `VerifyMfaAsync` finishes it against a stateful challenge that is single-use, attempt-limited (counted *before* checking the code) and expiring.
- TOTP secrets are encrypted with Cipher (AAD is tenant and principal), replays are rejected through the last-used time step, and recovery codes are stored hashed.
- A verified passkey satisfies MFA by default (`PasskeySatisfiesMfa`).

## Sessions

Sessions are Cipher-signed JWTs that embed the resolved **permissions** (not roles). Authorization is local claim checking with no database call per request. The trade-off is that role changes apply at the next token, so keep sessions short (15 minutes by default).

## Hardening

- An unknown tenant, an unknown user and a wrong password all return the same failure and take similar time, so accounts cannot be enumerated.
- Accounts lock after repeated failures.
- Password hashes are upgraded transparently when the iteration count grows.

## Self-service accounts

`IAccountService` (on the ambient tenant): `RegisterAsync` creates a principal with a password and returns an email-confirmation token;
`ConfirmEmailAsync`, `RequestPasswordResetAsync` / `ResetPasswordAsync` and `ChangePasswordAsync` finish the steps;
`MarkEmailConfirmedAsync` confirms without a token when the product reached the address another way (an invitation link). Tokens are single-use,
expiring (`EmailConfirmationLifetime`, `PasswordResetLifetime`) and stored hashed; a new one replaces the open ones of its purpose.
Passport sends no email: the product delivers the token. `AccountEmailInterval` (off by default) caps the emails per account:
while the open token of a purpose is younger than it, the request returns null and the open link keeps working. A reset or change signs every device out. `RequireConfirmedEmail` refuses
password sign-in until the email is confirmed.

## Refresh tokens

A sign-in also returns a refresh token (`RefreshLifetime`, 14 days; zero turns them off). `RefreshAsync` spends it for a new session and
a new refresh token, with permissions resolved again. Presenting a spent token again means it was copied: its whole sign-in (the token
family) is revoked. `SignOutAsync` revokes a sign-in. Only token hashes are stored.

## Accounts in their own database

`AddPassportDataSource(dataSource, realm)` keeps Passport's tables in one database for one realm, apart from the product's Bedrock tenancy,
for a product whose users belong to many organizations: the realm is set on each connection, so row-level security still applies, and
Passport's services act on the realm whatever the product's ambient tenant is (an organization's request, or none before sign-up);
naming another tenant is refused. `IPrincipalService.GetManyAsync` reads the principals of a list of people in one query.

## Multi-tenancy and admin

Every login names its tenant, and services act on the ambient Bedrock tenant, failing fast when none is set. Superadmin operations (`ITenantAdmin`) require `UseSystem()` and Bedrock's system connection. Deletes are hard deletes, with dependents removed explicitly and through foreign-key cascades; history is Chronicle's job.

`PassportDb.GenerateSchemaScript()` produces the DDL and RLS for every table.

## Configuration

Section `Passport`.

| Option | Default | Meaning |
|---|---|---|
| `Issuer` | `passport` | Token issuer |
| `SessionKeyId` | `passport-session` | Cipher key used to sign sessions (created on first use) |
| `MfaKeyId` | `passport-mfa` | Cipher key used to encrypt MFA secrets |
| `SessionLifetime` | `15 min` | Lifetime of a session token |
| `MfaChallengeLifetime` | `5 min` | How long an MFA challenge is valid |
| `MaxMfaAttempts` | `5` | Wrong codes allowed per challenge |
| `MaxFailedPasswordAttempts` | `5` | Failures before lockout |
| `LockoutDuration` | `15 min` | Length of a lockout |
| `MinPasswordLength` | `12` | Minimum password length |
| `RecoveryCodeCount` | `10` | Recovery codes issued |
| `TotpIssuer` | none | Name shown in authenticator apps; set it to your product's name (left out of the QR code when empty) |
| `PasskeySatisfiesMfa` | `true` | A verified passkey counts as MFA |
| `RefreshLifetime` | `14 days` | Life of a refresh token (zero: none issued) |
| `EmailConfirmationLifetime` / `PasswordResetLifetime` | `3 days` / `1 h` | Life of account tokens |
| `AccountEmailInterval` | `0` (off) | Shortest time between two confirmation or reset tokens of one account |
| `RequireConfirmedEmail` | `false` | Refuse password sign-in until the email is confirmed |
| `TenantClaim` / `PermissionClaim` | `tenant_id` / `perm` | Claim names in the token |

## Depends on

Cipher, Bedrock.

## Passport.Server (OAuth 2.0 / OpenID Connect)

An OAuth 2.0 / OpenID Connect server for Passport, on OpenIddict.

- **Flows:** authorization code with PKCE (always required), client credentials, rotating refresh tokens; discovery, JWKS,
  user info, end session, revocation and introspection.
- **Scopes → permissions:** each scope names the permissions a token may carry (`ScopeDefinition`); user tokens carry the user's
  permissions within the scopes, read again at every refresh; a scope with no list (`api`) means all of the user's.
- **Consent:** implicit (first party), explicit (the product's consent page gets a short-lived `consent_token` bound to user,
  client and scopes, and posts the decision back), or external (an administrator allows the client). Decisions are remembered.
- **Clients** (`IClientRegistry`) belong to a tenant or are first party; a tenant's client serves only that tenant's users and its
  client-credentials tokens act for that tenant.
- **API keys** (`IApiKeys`): `pk_<id>_<secret>`, shown once, hashed, scoped, revocable, sent as `X-Api-Key` or `Authorization: ApiKey`.
- **Validation:** `TokenScheme` and `ApiKeyScheme` authenticate API calls; claims use Passport's tenant and permission claim types.

```csharp
services.AddPassport(catalog);
services.AddPassportServer(db => db.UseNpgsql(connectionString), o => { o.Issuer = new("https://id.example"); o.UserScheme = "Cookies";
    o.SigningKey = ...; o.EncryptionKey = ...; o.Scopes = [PassportServerScopes.Api, new("orders", "Read your orders", ["orders.read"])]; });
app.UseAuthentication(); app.UseAuthorization(); app.MapPassportServer();
```
