# Features

Three features, all on by default when you depend on `toxi-auth` directly.

| Feature | Compiles |
|---|---|
| `database` | the toxi-db side: `RoleStore` and `ApiKeyStore` for toxi-db, `AuthorizationService`, the `ApiKey` helpers that write rows, the token stores in `security`, and `Role::permissions` / `Role::has_permission` |
| `redis` | `RedisSessionStore` and `SessionManager::new_redis` |
| `oauth2` | the whole `oauth2` module, client and provider |

```toml
# Everything.
toxi-auth = "4"

# JWT, sessions in memory, Argon2 hashing, TOTP. No database, no Redis, no OAuth2.
toxi-auth = { version = "4", default-features = false }
```

## What `database` gates

With it off, `toxi-db` and sqlx are not compiled. What remains needs no
storage:

- JWT: `Claims`, `JwtManager`, `create_token`, `verify_token`,
  `AuthMiddleware`, `AuthLayer`.
- Sessions: `Session`, `SessionStore`, `InMemorySessionStore`,
  `SessionManager`, `SessionMiddleware`, `SessionLayer`, and
  `RedisSessionStore` when `redis` is also on.
- Password hashing: `PasswordHasher`, `hash_password`, `verify_password`,
  `verify_password_or_dummy`.
- The `Role` and `Permission` types, as plain structs.
- The TOTP maths: `two_factor::generate_secret`, `verify_code`,
  `generate_provisioning_uri`, `TotpGuard` and `CodeCheck`, along with
  `TotpCipher`, which seals a secret for storage.
- Token generation: `email_verification::generate_token` and
  `password_reset::generate_token`, and `security::token_digest` for the
  column.
- The guards and API keys: `RequireRole`, `RequirePermission`, `Granted`,
  `ApiKey`, `ApiKeyMiddleware`, `ApiKey::verify_with`, over any
  `RoleStore` or `ApiKeyStore` you implement for your own data layer.
  See `authorization.md` and `api-keys.md`.

What goes with it:

- The toxi-db implementations of `RoleStore` and `ApiKeyStore`, and
  `AuthorizationService`.
- `ApiKey::create_for_user`, `verify_key`, `revoke` and `get_user_keys`,
  and the `sqlx::FromRow` derive on `ApiKey`.
- `Role::permissions` and `Role::has_permission`, which read the join
  tables. The structs themselves stay; only the two database methods go,
  along with the `sqlx::FromRow` derive on them.
- Everything in `security` that reads or writes a row:
  `email_verification::create_token`, `verify_email`, `is_verified`,
  `password_reset::create_token`, `verify_token`, `consume_token`,
  `cleanup_expired`, `two_factor::enable`, `disable`, `get_secret`.

## Through the facade

The facade uses different names:

| Facade feature | Turns on |
|---|---|
| `auth` | `toxi-auth` with **no** default features |
| `database` | `toxi-db`, and `toxi-auth/database` if `auth` is also on |
| `auth-oauth2` | `auth`, and `toxi-auth/oauth2` |
| `auth-redis` | `auth`, and `toxi-auth/redis` |

`auth` on its own does not include the database parts, so an app doing JWT
and sessions against its own storage does not compile `toxi-db`. Add
`database` for the role and permission guards. OAuth2 and Redis sessions
have their own facade features:

```toml
# The defaults: database, auth, templates, utils.
toxi = "4"

# Auth with roles, OAuth2 and Redis sessions.
toxi = { version = "4", features = ["auth", "database", "auth-oauth2", "auth-redis"] }

# Auth with nothing else.
toxi = { version = "4", default-features = false, features = ["auth"] }
```

`toxi = "4"` includes the database parts, because `database` is a facade
default.

## Reaching for something that is not compiled

A missing feature shows up as a name that does not exist, not as a
runtime error:

```text
error[E0432]: unresolved import `toxi_auth::RequireRole`      // needs `database`
error[E0432]: unresolved import `toxi_auth::RedisSessionStore` // needs `redis`
error[E0433]: failed to resolve: could not find `oauth2` in `toxi_auth`
```

`SessionManager::new_redis` is behind `redis` for the same reason, so a
build without it has `new` and `new_memory` only.

## The sqlx dependency

With `database` on, `toxi-auth` runs its SQL through `toxi-db`, so it works
on SQLite, PostgreSQL and MySQL. If you need more of sqlx than `derive` in your own code, depend on it
yourself at a semver-compatible version, or turn on `toxi-db`'s `sqlx-full`
feature. See toxi-db's `docs/bring-your-own-orm.md`.
