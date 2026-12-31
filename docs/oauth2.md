# OAuth2

Behind the `oauth2` feature, which also pulls in `reqwest` and `url`.
Through the facade it is `auth-oauth2`, which is not part of `auth`.

Two halves, which do not depend on each other:

- `OAuth2Client`, for being the client: send a user to Google, get a code
  back, exchange it for a token.
- `OAuth2Provider`, for being the authorization server: register clients,
  issue codes, redeem them for tokens, and introspect, refresh and revoke
  those tokens.

## Credentials come from the environment

A client id is public; a client secret is not, and neither belongs in a
committed file. Name them in `toxi.toml` and let the host hold the values:

```toml
# toxi.toml, committed
[github]
client_id = "$GITHUB_CLIENT_ID"
client_secret = "$GITHUB_CLIENT_SECRET"
callback = "${PUBLIC_URL:-http://localhost:3000}/auth/github/callback"
```

```rust
use toxi_auth::oauth2::{OAuth2Client, ProviderConfig};
use toxi_config::Config;

fn github(config: &Config) -> Result<OAuth2Client, String> {
    let id: String = config.get("github.client_id").ok_or("github.client_id is not set")?;
    let secret: String = config.get("github.client_secret").ok_or("github.client_secret is not set")?;
    let callback: String = config.get("github.callback").ok_or("github.callback is not set")?;

    Ok(OAuth2Client::new(ProviderConfig::github().to_config(id, secret, callback)))
}
```

A `$NAME` with no value and no `${NAME:-default}` fails the config load at
startup and names the key. `${PUBLIC_URL:-http://localhost:3000}` gives
local development a default.

`Config::get` also falls back to the environment for a plain name, so
`config.get::<String>("GITHUB_CLIENT_SECRET")` reads an exported variable
on a host with no `toxi.toml`.

## Being the client

`ProviderConfig` has the endpoints for three providers already filled in:

```rust
use toxi_auth::oauth2::ProviderConfig;

let google = ProviderConfig::google();
assert_eq!(google.default_scopes, ["openid", "email", "profile"]);

let github = ProviderConfig::github();
assert_eq!(github.default_scopes, ["user:email"]);

let microsoft = ProviderConfig::microsoft();
assert!(microsoft.userinfo_endpoint.is_some());
```

`to_config(client_id, client_secret, redirect_uri)` turns one into an
`OAuth2Config`. Build `OAuth2Config` by hand for anything else; the fields
are public.

### The round trip

```rust
use toxi_auth::oauth2::{generate_pkce, OAuth2Client, OAuth2Config, ProviderConfig};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let config: OAuth2Config = ProviderConfig::google().to_config(
    "client-id".to_string(),
    "client-secret".to_string(),
    "https://example.com/auth/callback".to_string(),
);
let client = OAuth2Client::new(config);

// 1. Send the user here. Keep `state` and `verifier` in their session.
let (verifier, challenge) = generate_pkce();
let state = "a-random-value";
let url = client.authorization_url(state, Some(&challenge))?;
assert!(url.contains("code_challenge_method=S256"));
assert!(url.contains("response_type=code"));
# let _ = verifier;
# Ok(())
# }
```

```rust
use toxi_auth::oauth2::OAuth2Client;

// 2. On the callback, with `code` and `state` from the query string.
async fn callback(
    client: &OAuth2Client,
    code: &str,
    state: &str,
    expected_state: &str,
    verifier: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let token = client
        .exchange_code_with_state(code, state, expected_state, Some(verifier))
        .await?;

    // 3. And, if you want it.
    let user = client.get_userinfo(&token.access_token).await?;
    Ok(user)
}
```

`exchange_code_with_state` compares the returned `state` with the one you
stored and refuses with `AuthError::TokenError("Invalid OAuth2 state")`
when they differ. This protects against CSRF. `exchange_code` skips the
check, so use it only when you check `state` yourself.

`refresh_token(&refresh_token)` is the fourth call, with the same shape.

`generate_pkce` returns `(verifier, challenge)`: 128 alphanumerics, and
its SHA-256 as URL-safe Base64 without padding, which is the `S256`
method. Store the verifier against the user's session, not in the URL.

A `TokenResponse` from the client half carries `access_token`,
`token_type`, and `expires_in`, `refresh_token` and `scope` as `Option`s,
since not every provider sends all of them. The token response must be
JSON. An error from the provider shows up as a parse failure inside
`AuthError::TokenError`, so read its message.

## Being the provider

```rust
use toxi_auth::oauth2::provider::ClientConfig;
use toxi_auth::oauth2::{AuthorizationRequest, OAuth2Provider, TokenRequest};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let provider = OAuth2Provider::new();

provider
    .register_client(ClientConfig {
        client_id: "partner".to_string(),
        client_secret: "a-long-random-secret".to_string(),
        redirect_uris: vec!["https://partner.example.com/cb".to_string()],
    })
    .await?;

// The user approved; issue a code.
let code = provider
    .authorize(
        AuthorizationRequest {
            client_id: "partner".to_string(),
            redirect_uri: "https://partner.example.com/cb".to_string(),
            response_type: "code".to_string(),
            scope: None,
            state: None,
            code_challenge: None,
            code_challenge_method: None,
        },
        "user-1".to_string(),
    )
    .await?;

// The partner redeems it.
let token = provider
    .exchange_code(TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code),
        redirect_uri: Some("https://partner.example.com/cb".to_string()),
        client_id: "partner".to_string(),
        client_secret: "a-long-random-secret".to_string(),
        code_verifier: None,
        refresh_token: None,
    })
    .await?;

assert_eq!(token.token_type, "Bearer");
assert_eq!(token.expires_in, 3600);
# Ok(())
# }
```

### What `exchange_code` enforces

In order:

1. The code exists. A code works for one exchange only.
2. The client is registered.
3. The client secret matches (constant-time comparison).
4. The code was issued to this client.
5. The `redirect_uri`, when the request carries one, matches the one the
   code was issued against.
6. The code has not expired. Codes live ten minutes.
7. PKCE, when the authorization request carried a `code_challenge`: the
   SHA-256 of the verifier, URL-safe Base64 without padding, must equal
   the stored challenge. A missing verifier is `AuthError::InvalidToken`.

`authorize` checks that the client is registered and that the
`redirect_uri` is one of its registered ones, before issuing anything.

### Refresh, introspection and revocation

Every token the provider issues is stored (as a SHA-256 hash), so it can
be looked up, refreshed and revoked:

```rust
use toxi_auth::oauth2::provider::ClientConfig;
use toxi_auth::oauth2::{AuthorizationRequest, OAuth2Provider, TokenRequest};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# let provider = OAuth2Provider::new();
# provider.register_client(ClientConfig {
#     client_id: "partner".into(),
#     client_secret: "secret".into(),
#     redirect_uris: vec!["https://partner.example.com/cb".into()],
# }).await?;
# let code = provider.authorize(AuthorizationRequest {
#     client_id: "partner".into(),
#     redirect_uri: "https://partner.example.com/cb".into(),
#     response_type: "code".into(),
#     scope: Some("read".into()),
#     state: None, code_challenge: None, code_challenge_method: None,
# }, "user-1".into()).await?;
let request = |grant: &str, code: Option<String>, refresh: Option<String>| TokenRequest {
    grant_type: grant.to_string(),
    code,
    redirect_uri: Some("https://partner.example.com/cb".to_string()),
    client_id: "partner".to_string(),
    client_secret: "secret".to_string(),
    code_verifier: None,
    refresh_token: refresh,
};

// `token` answers by grant_type: authorization_code or refresh_token.
let issued = provider.token(request("authorization_code", Some(code), None)).await?;

// Introspection (RFC 7662): who the token is for, and whether it still works.
let info = provider.introspect(&issued.access_token).await?;
assert!(info.active);
assert_eq!(info.sub.as_deref(), Some("user-1"));
assert_eq!(info.scope.as_deref(), Some("read"));

// Refresh: a new pair; the old pair stops working.
let renewed = provider.token(request("refresh_token", None, issued.refresh_token)).await?;
assert!(!provider.introspect(&issued.access_token).await?.active);

// Revocation (RFC 7009): either token ends the grant.
provider.revoke(&renewed.access_token, "partner", "secret").await?;
assert!(!provider.introspect(&renewed.access_token).await?.active);
# Ok(())
# }
```

- `introspect` never errors for a bad token; it answers `active: false`.
  `Introspection` serializes to the RFC 7662 JSON. Put the endpoint that
  calls it behind client authentication.
- `refresh` and `revoke` require the client's id and secret, and only
  touch tokens issued to that client. Revoking an unknown token is not
  an error.
- Lifetimes: `access_token_ttl` (one hour), `refresh_token_ttl` (30 days)
  and `code_ttl` (ten minutes), set on the provider.

### Your own storage

`OAuth2Provider::new()` keeps clients, codes and tokens in memory, lost on
restart and not shared between processes. Implement `OAuth2Store` over
your database and pass it to `with_store`:

```rust
use std::sync::Arc;
use toxi_auth::oauth2::{InMemoryOAuth2Store, OAuth2Provider, OAuth2Store};

let store: Arc<dyn OAuth2Store> = Arc::new(InMemoryOAuth2Store::new()); // or yours
let provider = OAuth2Provider::with_store(store);
# let _ = provider;
```

The trait has eight methods: `get_client`, `put_client`, `put_code`,
`take_code` (remove and return, so a code works once), `put_token`,
`token_by_access`, `token_by_refresh` and `delete_token`. Lookups get the
SHA-256 hex of the code or token (`toxi_auth::oauth2::store::token_hash`),
never the raw value, so keep those hashes in indexed columns.

### Limits

- Only the authorization code and refresh token grants are supported.
  `scope` is recorded on the token and reported by `introspect`, but not
  enforced; check it in your handlers.
