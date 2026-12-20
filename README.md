# toxi-auth

Authentication and authorization for Toxi: argon2 password hashing, JWTs,
sessions, API keys, TOTP two-factor, role and permission guards backed by
the database, and OAuth2.

```toml
[dependencies]
toxi-auth = "4"
```

Through the facade it is the `auth` feature, which is on by default. OAuth2
and the Redis session store moved out of it in 4.0.0:

```toml
toxi = { version = "4", features = ["auth", "auth-oauth2", "auth-redis"] }
```

On this crate the matching features are `oauth2` and `redis`, both on by
default here, alongside `database`. Turning `database` off takes toxi-db out
of the build and leaves JWT, in-memory and Redis sessions, OAuth2, Argon2
hashing, the `Role` and `Permission` types and the TOTP maths; roles,
permissions, API keys and the token stores go with it.

```rust
use toxi_auth::{Claims, JwtManager};

let manager = JwtManager::new("secret".to_string());
let claims = Claims::new("user-1".to_string(), 3600)
    .with_roles(vec!["admin".to_string()]);

let token = manager.generate_token(&claims)?;
let claims = manager.verify(&token)?;
assert!(claims.has_role("admin"));
```

`Claims::new` sets `exp`, `iat` and `nbf` from the expiry in seconds.
Keep the `JwtManager`: it derives the signing and validation keys once at
construction. The free `create_token` and `verify_token` build a whole
manager per call, which is HMAC setup on every authenticated request.

## Authorization

`RequireRole` and `RequirePermission` read the user from the request and
check the database. Call `require()`, which refuses with 403, rather than
`check()`, which hands you the answer and leaves enforcing it to you.

```rust
use std::sync::Arc;

use toxi::prelude::*;
use toxi_auth::RequireRole;

async fn admin_only(mut req: Request) -> AnyResult<Response> {
    let State(db): State<Arc<dyn toxi::db::Database>> = State::from_request(&mut req).await?;
    RequireRole::new("admin", db).require(&req).await?;
    Ok(Response::text("ok"))
}
```

Since 4.0.0 `check()` returns `Granted`, not `bool`. `#[must_use]` on a
`ToxiResult<bool>` is lost the moment `?` unwraps it, so
`guard.check(&req).await?;` used to compile silently and throw the answer
away. `Granted` carries the attribute itself, so that line now warns. Call
`.granted()` if you want the bool.

## Other things that changed in 4.0.0

Sessions expire. Nothing called `Session::is_expired` before, so a stolen
cookie worked for as long as the process lived. Sessions are also stored
under a hash of the id, which means sessions written by 3.x stop resolving;
`RedisSessionStore::with_legacy_lookup` reads them once so you can migrate.

API keys are header only. A key in a query string lands in access logs,
referrers and proxy history. `allow_query_param()` puts it back if you need
it. A TOTP code cannot be replayed within its step, and attempts are capped
per user per window.

## What it does not do

There is no sign-in function. This crate hashes and verifies passwords,
issues and checks tokens, and stores sessions; the route that ties them
together is yours. `verify_password_or_dummy` exists so an unknown address
costs the same time as a known one, but it only helps if your handler
actually calls it instead of returning early.

No SAML, no LDAP, no passkeys, no magic links.

[Docs](https://rust-toxi.dev/docs/toxi-auth) ·
[Repo](https://github.com/toxi-rs/toxi-auth) ·
[Changelog](https://github.com/toxi-rs/toxi-auth/blob/main/CHANGELOG.md)
