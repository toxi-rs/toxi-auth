# Features

Three features, all on by default when you depend on `toxi-auth` directly.

| Feature | Compiles |
|---|---|
| `database` | `authorization`, `api_key`, `api_key_middleware`, the token stores in `security`, and `Role::permissions` / `Role::has_permission` |
| `redis` | `RedisSessionStore` and `SessionManager::new_redis` |
| `oauth2` | the whole `oauth2` module, client and provider |

```toml
# Everything.
toxi-auth = "4"

# JWT, sessions in memory, Argon2 hashing, TOTP. No database, no Redis, no OAuth2.
toxi-auth = { version = "4", default-features = false }
```

## What `database` gates

It is the feature that decides whether `toxi-db` is in your build at all.
With it off, `toxi-db`, the direct `sqlx` dependency and `chrono` are not
compiled, and what is left is the half of this crate that needs no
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
  `password_reset::generate_token`.

What goes with it:

- `RequireRole`, `RequirePermission`, `Granted`, `AuthorizationService`.
- `ApiKey` and `ApiKeyMiddleware`.
- `Role::permissions` and `Role::has_permission`, which read the join
  tables. The structs themselves stay; only the two database methods go,
  along with the `sqlx::FromRow` derive on them.
- Everything in `security` that reads or writes a row:
  `email_verification::create_token`, `verify_email`, `is_verified`,
  `password_reset::create_token`, `verify_token`, `consume_token`,
  `cleanup_expired`, `two_factor::enable`, `disable`, `get_secret`.

## Through the facade

The facade's names are different, and the mapping is not one to one:

| Facade feature | Turns on |
|---|---|
| `auth` | `toxi-auth` with **no** default features |
| `database` | `toxi-db`, and `toxi-auth/database` if `auth` is also on |
| `auth-oauth2` | `auth`, and `toxi-auth/oauth2` |
| `auth-redis` | `auth`, and `toxi-auth/redis` |

Two consequences worth stating, because they are the ones that bite:

**`auth` on its own no longer brings the database half.** The facade takes
`toxi-auth` with `default-features = false`, so `features = ["auth"]`
without `database` is a real build that compiles no ORM. That is the point:
an application doing JWT and sessions against its own storage should not
have to compile `toxi-db`. If you want the role and permission guards, ask
for `database` as well.

**OAuth2 and the Redis session store are not part of `auth`.** They have
their own facade features:

```toml
# The defaults: database, auth, templates, utils.
toxi = "4"

# Auth with roles, OAuth2 and Redis sessions.
toxi = { version = "4", features = ["auth", "database", "auth-oauth2", "auth-redis"] }

# Auth with nothing else.
toxi = { version = "4", default-features = false, features = ["auth"] }
```

`toxi = "4"` on its own is unchanged, because `database` is one of the
facade's defaults and it turns `toxi-auth/database` back on.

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

With `database` on, `toxi-auth` declares `sqlx` with `derive` and nothing
else, and gets the drivers through `toxi-db`. It uses `toxi_db::query` and
the `_sql` methods for every statement it runs, so each one is translated
for the backend rather than reaching PostgreSQL with `?` placeholders.

If you need more of sqlx than `derive` in your own code, depend on it
yourself at a semver-compatible version, or turn on `toxi-db`'s `sqlx-full`
feature. See toxi-db's `docs/bring-your-own-orm.md`.
