# JWT

Available with no features at all.

## Issuing and verifying

```rust
use toxi_auth::{Claims, JwtManager};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let manager = JwtManager::new(std::env::var("JWT_SECRET").unwrap_or_else(|_| "dev-only".into()));

let claims = Claims::new("user-1".to_string(), 3600)
    .with_roles(vec!["admin".to_string()])
    .with_permissions(vec!["posts.delete".to_string()]);

let token = manager.generate_token(&claims)?;
let back = manager.verify(&token)?;

assert_eq!(back.sub, "user-1");
assert!(back.has_role("admin"));
assert!(back.has_permission("posts.delete"));
assert!(!back.has_role("owner"));
# Ok(())
# }
```

`Claims::new(subject, expiry_secs)` sets `sub`, and sets `exp`, `iat` and
`nbf` from the current time. `roles` and `permissions` are `Option<Vec<
String>>` and are left out of the encoded token when they are `None`, so a
token for a user with no roles is not carrying two empty arrays.

`generate_token` is generic over anything `Serialize`, so a claims struct
of your own works. `verify` always decodes into this crate's `Claims`.

## Keep the manager

`JwtManager::new` derives the encoding key, the decoding key and the
validation policy once. The free functions do not:

```rust
use toxi_auth::{create_token, verify_token};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let token = create_token("user-1".to_string(), "secret", 3600)?;
let claims = verify_token(&token, "secret")?;
assert_eq!(claims.sub, "user-1");
# Ok(())
# }
```

Each call builds a whole `JwtManager` and throws it away, which is HMAC key
setup and a validation allocation per call. Fine in a script, wasteful on
an authenticated request path. Build one `JwtManager`, put it in an `Arc`,
and share it.

## What is checked

`JwtManager` uses `jsonwebtoken`'s default validation, which is:

| | |
|---|---|
| Algorithm | HS256 only. A token signed with anything else is rejected. |
| Signature | always verified |
| `exp` | required, and checked, with 60 seconds of leeway |
| `nbf` | carried in the claims, **not** enforced |
| `iss`, `aud`, `sub` | not checked against anything |

So a token without an `exp` claim does not verify, and a token whose `exp`
has passed does not verify once it is more than a minute stale. If you need
an issuer or audience check, or `nbf` enforced, decode with `jsonwebtoken`
yourself and your own `Validation`.

HS256 is a symmetric signature: whoever can verify a token can also mint
one. A secret shared with a service that should only be able to verify is a
secret that service can forge with.

## The secret

Take it from the environment rather than a literal. `toxi-config` will read
it from the host, from `.env`, or from a `toxi.toml` value that names the
variable:

```toml
# toxi.toml
[auth]
jwt_secret = "$JWT_SECRET"
```

```rust
use std::sync::Arc;
use toxi_auth::JwtManager;
use toxi_config::Config;

fn manager(config: &Config) -> Result<Arc<JwtManager>, String> {
    let secret: String = config
        .get("auth.jwt_secret")
        .ok_or("auth.jwt_secret is not set")?;
    Ok(Arc::new(JwtManager::new(secret)))
}
```

`Config::get` falls back to the environment for a plain name the structure
does not carry, so `config.get::<String>("JWT_SECRET")` works on a host
that exports it and has no `toxi.toml`. A `$NAME` in the file with no value
behind it and no `${NAME:-default}` stops the load and names the key that
wanted it, rather than letting an empty secret through.

## Middleware

`AuthMiddleware` is a tower service that verifies the bearer token and
refuses the request when it is missing or invalid.

```rust
use toxi_auth::AuthMiddleware;

fn wrap<S>(inner: S, secret: String) -> AuthMiddleware<S> {
    AuthMiddleware::new(inner, secret)
}
```

`AuthLayer::new(secret)` is the `tower::Layer` form, for a
`ServiceBuilder`.

On success it inserts two things into the request extensions: the `Claims`,
and, when `claims.sub` parses as an `i64`, that id. The role and permission
guards read the `i64`, so a token whose subject is a UUID string
authenticates but leaves those guards answering
`Error::Unauthorized`.

On failure it returns `Error::Unauthorized`, with
`"Missing authorization header"` when there is no `Authorization: Bearer`
header and `"Invalid token"` when there is one and it does not verify. The
two messages distinguish those cases for the client, and nothing else about
the token is reported.

The manager is built once when the middleware is constructed and shared
across requests through an `Arc`, so verification does no key derivation
on the hot path.

## Claims in a handler

```rust
use toxi_auth::Claims;
use toxi_core::ToxiRequest;

fn subject(req: &ToxiRequest) -> Option<String> {
    req.extensions().get::<Claims>().map(|c| c.sub.clone())
}
```

Roles and permissions carried in a token are what the token said when it
was issued. They are not re-read from the database, so a role revoked after
the token was minted is still in that token until it expires. The
`RequireRole` and `RequirePermission` guards do read the database, which is
the difference between them and `Claims::has_role`.
