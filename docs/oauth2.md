# OAuth2

Behind the `oauth2` feature, which also pulls in `reqwest` and `url`.
Through the facade it is `auth-oauth2`, which is not part of `auth`.

Two halves, which do not depend on each other:

- `OAuth2Client`, for being the client: send a user to Google, get a code
  back, exchange it for a token.
- `OAuth2Provider`, for being the authorization server: register clients,
  issue codes, redeem them.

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

A `$NAME` with no value behind it and no `${NAME:-default}` stops the load
and names the key that wanted it, so a deployment missing
`GITHUB_CLIENT_SECRET` fails at startup rather than at the token endpoint.
`${PUBLIC_URL:-http://localhost:3000}` is the form that keeps a developer
working with nothing set.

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
when they differ, which is the CSRF check. The comparison is
constant-time, with the length compared in the clear, the same way the
provider compares a client secret. `exchange_code` skips the check, so
call it only when you are checking `state` yourself.

`refresh_token(&refresh_token)` is the fourth call, with the same shape.

`generate_pkce` returns `(verifier, challenge)`: 128 alphanumerics, and
its SHA-256 as URL-safe Base64 without padding, which is the `S256`
method. Store the verifier against the user's session, not in the URL.

A `TokenResponse` from the client half carries `access_token`,
`token_type`, and `expires_in`, `refresh_token` and `scope` as `Option`s,
since not every provider sends all of them. The response body is parsed as
JSON; a provider that answers `application/x-www-form-urlencoded` by
default, as GitHub does unless asked otherwise, will not parse.

An HTTP error status is not checked before parsing, so a provider's error
response surfaces as a JSON deserialisation failure inside
`AuthError::TokenError`. Read the message rather than assuming the network
failed.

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

1. The code exists. It is removed from the store as it is read, so a code
   is good for exactly one exchange whatever happens next.
2. The client is registered.
3. The client secret matches, compared in constant time. The lengths are
   compared in the clear first, which is not the thing worth hiding: a
   matching prefix is.
4. The code was issued to this client. RFC 6749 section 4.1.3 requires it,
   and without it a second registered client with a valid secret of its
   own could spend the first one's code.
5. The `redirect_uri`, when the request carries one, matches the one the
   code was issued against.
6. The code has not expired. Codes live ten minutes.
7. PKCE, when the authorization request carried a `code_challenge`: the
   SHA-256 of the verifier, URL-safe Base64 without padding, must equal
   the stored challenge. A missing verifier is `AuthError::InvalidToken`.

`authorize` checks that the client is registered and that the
`redirect_uri` is one of its registered ones, before issuing anything.

### What it does not do

The provider is in-process and in-memory: codes and clients live in
`HashMap`s behind `RwLock`s, so they are gone on restart and not shared
between processes.

The issued access and refresh tokens are v4 UUIDs. Nothing stores them and
nothing validates them: `expires_in` is reported as 3600 but no expiry is
recorded, and there is no introspection, revocation or refresh endpoint.
Those are yours to build on top, and the `refresh_token` field of
`TokenRequest` is carried but not acted on.

`response_type` and `scope` from the authorization request are accepted
and not acted on either. `GrantType` and `ClientCredentialsGrant` exist as
types; only the authorization code path is implemented.

Expired codes are not swept. A code that is never redeemed stays in the
map until the process ends.

Use this for a first-party partner integration you control. For a public
authorization server, you want token storage, revocation and a scope model
that this does not have.
