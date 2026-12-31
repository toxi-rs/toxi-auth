# toxi-auth

Authentication and authorization for Toxi: password hashing, JWTs,
sessions, API keys, TOTP two-factor, role and permission guards, and
OAuth2 as a client or a provider.

## Install

```toml
[dependencies]
toxi-auth = "4"
```

Through the `toxi` facade it is the `auth` feature, on by default. Roles,
permissions and API keys also need the facade's `database` feature (on by
default); OAuth2 and Redis sessions are `auth-oauth2` and `auth-redis`.

## Quick start

Issue a token at sign-in and check it on later requests.

```rust
use toxi_auth::{hash_password, verify_password, Claims, JwtManager};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// At sign-up, store the hash, never the password.
let stored = hash_password("correct horse battery staple")?;

// At sign-in, check the password and issue a token.
assert!(verify_password("correct horse battery staple", &stored)?);

let secret = std::env::var("JWT_SECRET").unwrap_or_else(|_| "dev-only".to_string());
let jwt = JwtManager::new(secret);
let claims = Claims::new("42".to_string(), 3600).with_roles(vec!["admin".to_string()]);
let token = jwt.generate_token(&claims)?;

// On a later request, verify it.
let back = jwt.verify(&token)?;
assert_eq!(back.sub, "42");
assert!(back.has_role("admin"));
# Ok(())
# }
```

Build one `JwtManager` and share it (for example in an `Arc`).

For tokens shaped differently, such as ones from another service with
`id` instead of `sub` or no `exp`, `jwt.verify_as::<YourClaims>(&token,
&rules)` decodes into your own type under rules you set. See
[docs/jwt.md](https://github.com/toxi-rs/toxi-auth/blob/main/docs/jwt.md).

## Protect routes with a JWT

`AuthLayer` (a tower layer) checks the `Authorization: Bearer` header and answers 401,
with `WWW-Authenticate: Bearer`, when it is missing or invalid. On success
the `Claims` are in the request extensions. CORS preflights pass through
without a token.

```rust
use toxi_auth::middleware::AuthLayer;
use toxi_auth::Claims;
use toxi_core::ToxiRequest;

fn layer(secret: String) -> AuthLayer {
    AuthLayer::new(secret)
}

fn subject(req: &ToxiRequest) -> Option<String> {
    req.extensions().get::<Claims>().map(|c| c.sub.clone())
}
```

## Require a role or permission

`require()` returns 403 when the user lacks the role, so one line guards
the route. Roles and permissions are read from the database.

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

To branch instead of refusing, use `check()`, which returns `Granted`:

```rust
use std::sync::Arc;
use toxi_auth::RequirePermission;
use toxi_core::{Result as ToxiResult, ToxiRequest};
use toxi_db::Database;

async fn posts(req: &ToxiRequest, db: Arc<dyn Database>) -> ToxiResult<&'static str> {
    let drafts = RequirePermission::new("posts.draft.read", db).check(req).await?;
    Ok(if drafts.granted() { "drafts included" } else { "published only" })
}
```

## Keep sessions

```rust
use std::sync::Arc;
use toxi_auth::{InMemorySessionStore, Session, SessionManager};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let sessions = SessionManager::new(Arc::new(InMemorySessionStore::new()));

let id = sessions.create(Session::new("user-1".to_string(), 3600)).await?;
assert!(sessions.get(&id).await?.is_some());
# Ok(())
# }
```

Put the returned id in a cookie. `SessionLayer` loads the session from that
cookie on each request. For several processes, use `RedisSessionStore`.

## Issue API keys

```rust
use toxi_auth::ApiKey;
use toxi_db::Database;

async fn issue(db: &impl Database, user_id: i64) -> toxi_db::Result<String> {
    let (_record, key) = ApiKey::create_for_user(db, user_id, "ci", None).await?;
    // Show `key` to the user once. Only its hash is stored.
    Ok(key)
}
```

`ApiKeyMiddleware` reads keys from `Authorization: Bearer` or `X-API-Key`.

## Add two-factor sign-in

```rust
use toxi_auth::security::two_factor::{self, CodeCheck, TotpGuard};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let secret = two_factor::generate_secret();
let uri = two_factor::generate_provisioning_uri(&secret, "ada@example.com", "Acme")?;
// Show `uri` as a QR code, then check codes with a guard:
let guard = TotpGuard::new();
match guard.check(42, &secret, "123456") {
    CodeCheck::Accepted => { /* signed in */ }
    _ => { /* wrong, reused, or too many tries */ }
}
# let _ = uri;
# Ok(())
# }
```

## Load secrets from config

Keep the secret out of the source. In `toxi.toml`, name an environment
variable instead of a value:

```toml
[auth]
jwt_secret = "$JWT_SECRET"
```

```rust
use toxi_auth::JwtManager;
use toxi_config::Config;

fn manager(config: &Config) -> Result<JwtManager, String> {
    let secret: String = config.get("auth.jwt_secret").ok_or("auth.jwt_secret is not set")?;
    Ok(JwtManager::new(secret))
}
```

## Good to know

- There is no ready-made sign-in route. You combine the pieces above in
  your own handler.
- JWTs are HS256. `exp` is checked; `nbf`, issuer and audience are not.
- `TotpGuard` keeps its state in the process, so each process has its own.
- No SAML, LDAP, passkeys or magic links.

## Feature flags

| Flag | Default | What it adds |
| --- | --- | --- |
| `database` | on | role and permission guards, API keys, email verification, password reset, TOTP storage |
| `redis` | on | `RedisSessionStore` |
| `oauth2` | on | OAuth2 client and provider |

With `default-features = false` you get JWT, in-memory sessions, password
hashing and TOTP codes. See [docs/features.md](https://github.com/toxi-rs/toxi-auth/blob/main/docs/features.md).

## Docs

| Page | Covers |
| --- | --- |
| [docs/jwt.md](https://github.com/toxi-rs/toxi-auth/blob/main/docs/jwt.md) | issuing and checking tokens, the middleware |
| [docs/authorization.md](https://github.com/toxi-rs/toxi-auth/blob/main/docs/authorization.md) | role and permission guards, the tables they read |
| [docs/sessions.md](https://github.com/toxi-rs/toxi-auth/blob/main/docs/sessions.md) | sessions, Redis, the cookie layer, custom stores |
| [docs/api-keys.md](https://github.com/toxi-rs/toxi-auth/blob/main/docs/api-keys.md) | issuing, checking and revoking keys |
| [docs/oauth2.md](https://github.com/toxi-rs/toxi-auth/blob/main/docs/oauth2.md) | sign in with Google or GitHub, or be the provider |
| [docs/passwords-and-2fa.md](https://github.com/toxi-rs/toxi-auth/blob/main/docs/passwords-and-2fa.md) | password hashing, TOTP, email verification, password reset |
| [docs/features.md](https://github.com/toxi-rs/toxi-auth/blob/main/docs/features.md) | what each feature compiles |

[Docs](https://rust-toxi.dev/docs/toxi-auth) ·
[Repo](https://github.com/toxi-rs/toxi-auth) ·
[Changelog](https://github.com/toxi-rs/toxi-auth/blob/main/CHANGELOG.md)
