# Changelog: `toxi-auth`

Per-crate history extracted from the monolith changelog
([toxi-rs/toxi-auth](https://github.com/toxi-rs/toxi-auth/blob/main/CHANGELOG.md)),
which remains the full documentation hub.

## Unreleased

### Added

- `JwtManager::verify_as::<C>(token, &validation)` decodes into your own claims type under your own `Validation`, so tokens with `id` instead of `sub`, without `exp`, or with an audience or issuer to check can be verified. `JwtManager::validation()` returns the default rules to start from. `toxi_auth::jwt::Validation` and `Algorithm` are re-exported. `verify` is unchanged.
- `OAuth2Store`, the storage behind `OAuth2Provider` for clients, codes and issued tokens, with `InMemoryOAuth2Store` as the default and `OAuth2Provider::with_store` for your own. Codes and tokens are stored as SHA-256 hashes.
- `OAuth2Provider::introspect` (RFC 7662), `revoke` (RFC 7009), `refresh`, and `token`, which answers a token request by its `grant_type`. Lifetimes are set with `access_token_ttl`, `refresh_token_ttl` and `code_ttl`.

### Changed

- Tokens from `OAuth2Provider` are 256-bit random strings, stored so they can be checked, and the token response carries the scope the user approved. Expired codes are dropped as new ones are issued.

## 4.0.0 - 2026-12-18

Auth and session layers that stack with any tower layer, role and API key checks over any store, and OAuth2 and Redis behind their own features so the default build stays small.

### Changed

- `AuthLayer` and `SessionLayer` answer `http::Response<Body>` and take any inner service whose response is a `Response` or an `http::Response<B>`, so they stack with tower-http layers around a `Router` in one `ServiceBuilder`.
- **Breaking:** `RequireRole::new`, `RequirePermission::new` and `ApiKeyMiddleware::new` take any `RoleStore` or `ApiKeyStore` instead of `Arc<dyn Database>`. `Arc<dyn Database>`, `DbPool` and `Arc<DbPool>` still work as before. A type of your own that implemented `Database` needs `RoleStore` or `ApiKeyStore` as well.
- **Breaking:** `RequireRole::check` and `RequirePermission::check` return `Granted` instead of `bool`. Use `.granted()` for the bool, or `require()` to refuse the request with a 403.
- **Breaking:** sessions are stored under a hash of their id, so 3.x sessions are not found. `RedisSessionStore::with_legacy_lookup` moves them over as users return.
- **Breaking:** API keys in the query string are refused unless `allow_query_param()` is set.
- **Breaking:** `RedisSessionStore` and `SessionManager::new_redis` need the `redis` feature, and the `oauth2` module needs `oauth2`. Through the facade these are `auth-redis` and `auth-oauth2`.
- **Breaking:** TOTP secrets are stored encrypted. `two_factor::enable` and `two_factor::get_secret` take a `&TotpCipher`, and `users.two_factor_secret` needs `VARCHAR(96)`. Secrets stored in plain text do not decrypt, so those users enrol again.
- **Breaking:** `two_factor::generate_provisioning_uri` returns `Result<String>`. Add `?`; a secret that `generate_secret` did not issue is an error.
- `AuthLayer` answers a missing or invalid token with a 401 response carrying `WWW-Authenticate: Bearer` instead of an `Err`, so layers above it add their headers. CORS preflights (`OPTIONS` with `Origin` and `Access-Control-Request-Method`) pass through without a token.
- `SessionLayer` turns an error from below into its error response and still refreshes the session cookie on it. A 5xx is logged with its cause.
- The direct `sqlx` dependency only uses `derive`, and `chrono` comes with the `database` feature.
- The minimum supported Rust version is now 1.89.

### Added

- `RoleStore` and `ApiKeyStore`: `RequireRole`, `RequirePermission` and `ApiKeyMiddleware` read through them, so the guards and API keys work over Diesel, SeaORM, plain sqlx or anything else. toxi-db's `DbPool`, `DbTransaction` and `dyn Database` implement both. The guards, `Granted`, `ApiKey` and `ApiKeyMiddleware` no longer need the `database` feature.
- `ApiKey::verify_with`, which checks a key against any `ApiKeyStore`.
- `security::token_digest`, the digest the token helpers store, for storing reset and verification tokens with another ORM.
- `database`, `redis` and `oauth2` features, all on by default. With `database` off, toxi-db is not compiled.
- `TotpGuard`, which stops TOTP code reuse and limits attempts per user.
- `TotpCipher` for encrypting TOTP secrets.
- `verify_password_or_dummy`, for sign-in that takes the same time whether or not the account exists.
- `require()` on the role and permission guards.
- `OAuth2Client::get_resource`, to call another provider endpoint (such as GitHub's `/user/emails`) with the access token.
- Docs pages for features, JWT, authorization, sessions, API keys, OAuth2, and passwords and 2FA.

### Fixed

- TOTP provisioning URIs encode the secret as Base32, so authenticator apps generate valid codes.
- The OAuth2 client works with GitHub: token requests ask for JSON, and userinfo requests send a `User-Agent`. Errors from the provider report the status.
- Sessions expire, and expired sessions are removed on read.
- The crate builds on its own, without toxi-db in the graph.
- Roles, permissions, API keys and the authorization guards are compiled in with the `database` feature.

### Security

- Password reset and email verification tokens are stored as SHA-256 hashes.
- OAuth2 authorization codes can only be redeemed by the client they were issued to.
- OAuth2 client secrets and `state` values are compared in constant time.
- `password_reset::verify_token` returns an error when the user id cannot be read.

## 3.2.1 - 2026-12-17

- Twenty-seven queries across sign-in, API keys, RBAC and email verification went through `execute_query` / `fetch_one` / `fetch_all`, which hand SQL to the backend untranslated. Every `?` placeholder in the auth layer would have failed on PostgreSQL. They go through `toxi_db::query` and the `_sql` methods now.
- The authorization service is tested against a real database rather than a mock whose `execute` returned `Ok(1)` for everything.

## 3.2.0 - 2026-09-28

- **toxi-auth** (`3.2.0`): password hashes use a fresh random salt per
  password. The previous fixed salt made identical passwords hash
  identically. Stored hashes remain verifiable; new hashes differ.
