# toxi-auth

Authentication and authorization for Toxi: Argon2id password hashing, JWTs,
sessions, API keys, TOTP two-factor, role and permission guards backed by
the database, and OAuth2 on both sides.

```toml
[dependencies]
toxi-auth = "4"
```

Through the facade it is the `auth` feature, which is on by default.

## The map

| You want to | Read |
|---|---|
| Know which feature compiles what | [docs/features.md](docs/features.md) |
| Issue and check tokens | [docs/jwt.md](docs/jwt.md) |
| Guard a route by role or permission | [docs/authorization.md](docs/authorization.md) |
| Keep sessions, in memory or Redis | [docs/sessions.md](docs/sessions.md) |
| Authenticate machines | [docs/api-keys.md](docs/api-keys.md) |
| Sign in with Google, or be the provider | [docs/oauth2.md](docs/oauth2.md) |
| Hash passwords, enrol 2FA, reset a password | [docs/passwords-and-2fa.md](docs/passwords-and-2fa.md) |

## Secrets come from the environment

Every example below takes its secret from the environment rather than a
literal, because this is the crate where that matters. `toxi-config` reads
`toxi.toml`, `.env` and the OS environment into one `Config`, and a value
in the file can name a variable instead of holding one:

```toml
# toxi.toml, committed
[auth]
jwt_secret = "$JWT_SECRET"
session_url = "${REDIS_URL:-redis://127.0.0.1:6379}"

[github]
client_id = "$GITHUB_CLIENT_ID"
client_secret = "$GITHUB_CLIENT_SECRET"
callback = "${PUBLIC_URL:-http://localhost:3000}/auth/github/callback"
```

`$NAME`, `${NAME}` and `${NAME:-default}` are all accepted. A name with no
value and no default stops the load and says which key wanted it, rather
than handing you a half-built secret that fails somewhere else. `$$` is a
literal dollar, so a password may contain one.

The shape of the configuration stays in the repository and the values stay
on the host, which is what a platform that only offers a dashboard needs.

```rust
use toxi_auth::JwtManager;
use toxi_config::Config;

fn manager(config: &Config) -> Result<JwtManager, String> {
    let secret: String = config
        .get("auth.jwt_secret")
        .ok_or("auth.jwt_secret is not set")?;
    Ok(JwtManager::new(secret))
}
```

`Config::get` falls back to the environment for a plain name the config
structure does not carry, so `config.get::<String>("JWT_SECRET")` finds an
exported variable on a host with no `toxi.toml` at all. `config.var(name)`
is the same lookup typed as `Option<String>`.

## JWT

```rust
use toxi_auth::{Claims, JwtManager};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let secret = std::env::var("JWT_SECRET").unwrap_or_else(|_| "dev-only".to_string());
let manager = JwtManager::new(secret);

let claims = Claims::new("user-1".to_string(), 3600).with_roles(vec!["admin".to_string()]);
let token = manager.generate_token(&claims)?;

let back = manager.verify(&token)?;
assert_eq!(back.sub, "user-1");
assert!(back.has_role("admin"));
# Ok(())
# }
```

`Claims::new` sets `exp`, `iat` and `nbf` from the expiry in seconds. Keep
the `JwtManager`: it derives the signing key, the verification key and the
validation policy once at construction. The free `create_token` and
`verify_token` build a whole manager per call, which is HMAC setup on every
authenticated request.

Tokens are HS256, `exp` is required and checked with 60 seconds of leeway,
and the signature is always checked. `nbf` is carried in the claims and not
enforced, and no issuer, audience or subject check is applied. See
[docs/jwt.md](docs/jwt.md).

## Authorization, and `Granted`

`RequireRole` and `RequirePermission` read the authenticated user id from
the request extensions and check the database.

**Call `require()`.** It returns `Ok(())` when the subject holds what was
asked for and `Error::Forbidden` when it does not, so
`guard.require(&req).await?;` is the whole check, on one line, and the
refusal is a 403 you cannot forget to return.

```rust
use std::sync::Arc;
use toxi_auth::RequireRole;
use toxi_core::{Result as ToxiResult, ToxiRequest};
use toxi_db::Database;

async fn admin_only(req: &ToxiRequest, db: Arc<dyn Database>) -> ToxiResult<&'static str> {
    RequireRole::new("admin", db).require(req).await?;
    Ok("ok")
}
```

`check()` is the other half, for when you really do want to branch on the
answer rather than refuse. Since 4.0.0 it returns `Granted`, not `bool`:

```rust
use std::sync::Arc;
use toxi_auth::{Granted, RequirePermission};
use toxi_core::{Result as ToxiResult, ToxiRequest};
use toxi_db::Database;

async fn maybe_show_drafts(req: &ToxiRequest, db: Arc<dyn Database>) -> ToxiResult<&'static str> {
    let granted: Granted = RequirePermission::new("posts.draft.read", db).check(req).await?;
    if granted.granted() {
        Ok("drafts included")
    } else {
        Ok("published only")
    }
}
```

The reason for the type is narrow and worth knowing, because it is the most
likely thing to break on the way to 4.0.0. `#[must_use]` on a
`ToxiResult<bool>` stops warning the moment `?` unwraps it: the attribute is
on the `Result`, and `?` consumes that `Result` and yields a bare `bool`,
which is not itself must-use. So this compiled, silently, and checked
nothing:

```text
guard.check(&req).await?;   // the answer is computed and thrown away
```

`Granted` carries `#[must_use]` itself, so the attribute survives the `?`
and that line now warns. Three ways to fix it, in order of preference:

```rust
# use std::sync::Arc;
# use toxi_auth::RequireRole;
# use toxi_core::{Result as ToxiResult, ToxiRequest};
# use toxi_db::Database;
# async fn example(req: &ToxiRequest, db: Arc<dyn Database>) -> ToxiResult<()> {
# let guard = RequireRole::new("admin", db);
// 1. You wanted to refuse the request.
guard.require(req).await?;

// 2. You wanted the bool.
let allowed: bool = guard.check(req).await?.granted();

// 3. The same, by conversion.
let allowed: bool = guard.check(req).await?.into();
# let _ = allowed;
# Ok(())
# }
```

Both guards answer `Error::Unauthorized` when no user id is in the request
extensions, which is what the JWT or API key middleware puts there.
[docs/authorization.md](docs/authorization.md) has the tables those queries
read.

## Sessions

```rust
use std::sync::Arc;
use toxi_auth::{InMemorySessionStore, Session, SessionManager};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let sessions = SessionManager::new(Arc::new(InMemorySessionStore::new()));

let id = sessions.create(Session::new("user-1".to_string(), 3600)).await?;
let found = sessions.get(&id).await?;
assert!(found.is_some());
# Ok(())
# }
```

Sessions expire: an entry past its `expires_at` is refused on read and
dropped from the store. They are held under a SHA-256 of the id rather than
the id itself, so reading the store does not hand over usable cookies, and
what Redis holds carries the hash in place of the id.

That key change means sessions written by 3.x do not resolve.
`RedisSessionStore::with_legacy_lookup` reads those once, rewriting each
under its hash as it goes, so you can drain them rather than signing
everyone out. It is a migration aid: while it is on, the old keys are still
usable credentials, so turn it off once the pre-upgrade sessions have
expired.

```rust
use toxi_auth::RedisSessionStore;

# fn example(redis_url: &str) -> Result<RedisSessionStore, Box<dyn std::error::Error>> {
// During the upgrade window only.
let store = RedisSessionStore::with_legacy_lookup(redis_url, "sess")?;
# Ok(store)
# }
```

See [docs/sessions.md](docs/sessions.md).

## API keys

Generated as 32 random bytes, URL-safe Base64, prefixed `ox_`, and stored
as a SHA-256 hex digest. The plaintext key is returned once, at creation,
and never again.

```rust
use toxi_auth::ApiKey;
use toxi_db::Database;

async fn issue(db: &impl Database, user_id: i64) -> toxi_db::Result<String> {
    let (record, key) = ApiKey::create_for_user(db, user_id, "ci", None).await?;
    let _ = record.id;
    // `key` is the only copy. Show it once.
    Ok(key)
}
```

Keys are read from the `Authorization: Bearer` or `X-API-Key` header. A key
in the query string is refused, because a URL lands in access logs, proxy
and CDN logs, browser history and the `Referer` header sent to third
parties. `allow_query_param()` accepts one anyway, for a client that cannot
set a header:

```rust
use std::sync::Arc;
use toxi_auth::ApiKeyMiddleware;
use toxi_db::Database;

fn middleware(db: Arc<dyn Database>) -> ApiKeyMiddleware {
    ApiKeyMiddleware::new(db).allow_query_param()
}
```

Treat keys accepted that way as disclosed. See
[docs/api-keys.md](docs/api-keys.md).

## What is hashed, what is constant-time, what is refused

| | |
|---|---|
| Passwords | Argon2id, fresh random salt per password from `OsRng` |
| Session ids | stored under SHA-256 of the id; Redis holds the hash in the record too |
| API keys | stored as SHA-256 hex; the plaintext is returned once |
| Password reset and email verification tokens | 32 random bytes, hex; stored and matched as SHA-256 hex, the plaintext mailed once |
| TOTP secrets | 20 random bytes; stored AES-256-GCM sealed under a key you hold, since verifying a code needs the bytes back. The enrolment URI carries the same bytes as unpadded Base32 |
| TOTP code comparison | constant-time, over a window of the current step plus or minus one |
| OAuth2 client secret, at the provider | constant-time; the length is compared in the clear |
| OAuth2 `state`, at the client | constant-time; the length is compared in the clear |
| An API key in the query string | refused unless `allow_query_param()` |
| An expired session | refused on read, and removed |
| A replayed TOTP code | refused; a verified code consumes its step |
| A TOTP guess, after the budget | refused; five attempts per user per minute by default |
| An authorization code redeemed by another client | refused; the code is bound to the `client_id` it was issued to |

`verify_password_or_dummy` hashes against a fixed dummy when there is no
stored hash, so a sign-in for an unknown address costs what a known one
costs. Nothing in this crate calls it, because there is no sign-in function
here to call it from. A handler that returns early on an unknown address
still leaks which addresses exist, whatever this helper does.

## What it does not do

There is no sign-in function. This crate hashes and verifies passwords,
issues and checks tokens, and stores sessions; the route that ties them
together is yours.

`TotpGuard` keeps its replay and rate-limit state in the process. A
deployment running several processes needs one guard behind a shared store
instead.

No SAML, no LDAP, no passkeys, no magic links.

[Docs](https://rust-toxi.dev/docs/toxi-auth) ·
[Repo](https://github.com/toxi-rs/toxi-auth) ·
[Changelog](https://github.com/toxi-rs/toxi-auth/blob/main/CHANGELOG.md)
