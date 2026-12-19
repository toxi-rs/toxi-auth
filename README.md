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

On this crate the matching features are `oauth2` and `redis`, and both are
on by default here, so `default-features = false` is the lean build.

```rust
use toxi_auth::{create_token, verify_token, Claims, JwtManager};

let manager = JwtManager::new("secret".to_string());
let token = create_token(&manager, Claims {
    sub: "user-1".to_string(),
    ..Default::default()
})?;
let claims = verify_token(&manager, &token)?;
```

`Claims::new(user_id, expiry_secs)` sets `exp`, `iat` and `nbf` for you, and
`with_roles` and `with_permissions` attach the rest.

## Authorization

`RequireRole` and `RequirePermission` read the user from the request and
check the database. Call `require()`, which refuses with 403, rather than
`check()`, which hands you the answer and leaves enforcing it to you.

```rust
RequireRole::new("admin", db.clone()).require(&req).await?;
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
