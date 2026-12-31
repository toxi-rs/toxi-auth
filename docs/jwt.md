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
`nbf` from the current time. `roles` and `permissions` are
`Option<Vec<String>>` and are left out of the token when they are `None`.

`generate_token` is generic over anything `Serialize`, so a claims struct
of your own works. `verify` decodes into this crate's `Claims`; to read
your own claims type, use `verify_as` (below).

## Keep the manager

`JwtManager::new` sets up the keys once. The free functions are handy in
scripts and tests, but set up a new manager on every call:

```rust
use toxi_auth::{create_token, verify_token};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let token = create_token("user-1".to_string(), "secret", 3600)?;
let claims = verify_token(&token, "secret")?;
assert_eq!(claims.sub, "user-1");
# Ok(())
# }
```

In a server, build one `JwtManager`, put it in an `Arc`, and share it.

## What is checked

`JwtManager` checks:

| | |
|---|---|
| Algorithm | HS256 only. A token signed with anything else is rejected. |
| Signature | always verified |
| `exp` | required, and checked, with 60 seconds of leeway |
| `nbf` | carried in the claims, **not** enforced |
| `iss`, `aud`, `sub` | not checked against anything |

So a token without an `exp` claim does not verify, and a token whose `exp`
has passed does not verify once it is more than a minute stale.

## Your own claims and rules

`verify_as` decodes into any type you name and checks the token against a
`Validation` you pass. The signature is always checked. Start from
`validation()`, the rules `verify` uses, and change what you need:

```rust
use serde::{Deserialize, Serialize};
use toxi_auth::jwt::{Algorithm, Validation};
use toxi_auth::JwtManager;

// Tokens from another service: `id` instead of `sub`, and no `exp`.
#[derive(Serialize, Deserialize)]
struct WorkerClaims {
    id: String,
    team: String,
}

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let jwt = JwtManager::new("secret".to_string());
let token = jwt.generate_token(&WorkerClaims { id: "w-1".into(), team: "ops".into() })?;

let mut rules = jwt.validation();
rules.required_spec_claims.clear(); // no claim is required
rules.validate_exp = false;         // and expiry is not checked
let claims: WorkerClaims = jwt.verify_as(&token, &rules)?;
assert_eq!(claims.id, "w-1");

// Or check audience, issuer and nbf.
let mut strict = Validation::new(Algorithm::HS256);
strict.set_audience(&["billing"]);
strict.set_issuer(&["auth.example.com"]);
strict.validate_nbf = true;
# let _ = strict;
# Ok(())
# }
```

Only turn off `exp` for tokens you have another way to expire, such as
short-lived service tokens on a private network.

HS256 uses one shared secret: anyone who can verify a token can also create
one.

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
that exports it and has no `toxi.toml`. A `$NAME` with no value and no
`${NAME:-default}` fails the config load and names the key.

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

On failure it answers with the 401 response `Error::Unauthorized` turns
into, plus `WWW-Authenticate: Bearer`, with `"Missing authorization
header"` when there is no `Authorization: Bearer` header and `"Invalid
token"` when the token does not verify. It is a response, not an `Err`, so
layers above it (a request id, security headers, CORS) treat it like any
other response.

A CORS preflight (`OPTIONS` with `Origin` and
`Access-Control-Request-Method`) goes through without a token, because
browsers never send credentials on one. A plain `OPTIONS` still needs a
token.

## Claims in a handler

```rust
use toxi_auth::Claims;
use toxi_core::ToxiRequest;

fn subject(req: &ToxiRequest) -> Option<String> {
    req.extensions().get::<Claims>().map(|c| c.sub.clone())
}
```

Roles and permissions in a token are fixed when it is issued, so a revoked
role stays in the token until it expires. `RequireRole` and
`RequirePermission` read the database on each request instead.
