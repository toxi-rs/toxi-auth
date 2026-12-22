# API keys

Behind the `database` feature.

For machines: a long random string a client sends on every request, stored
as a hash, with an optional expiry and a record of when it was last used.

## The table

```sql
CREATE TABLE api_keys (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER      NOT NULL,
    key_hash      VARCHAR(255) NOT NULL,
    name          VARCHAR(100) NOT NULL,
    last_used_at  INTEGER,
    expires_at    INTEGER,
    created_at    INTEGER      NOT NULL,
    updated_at    INTEGER      NOT NULL
)
```

`last_used_at` and `expires_at` are nullable; everything else is required,
because `ApiKey` maps them with `sqlx::FromRow` by name. Timestamps are
Unix seconds. Put a unique index on `key_hash`: it is what every lookup
reads.

## Issuing one

```rust
use toxi_auth::ApiKey;
use toxi_db::Database;

async fn issue(db: &impl Database, user_id: i64) -> toxi_db::Result<()> {
    let (record, key) = ApiKey::create_for_user(db, user_id, "ci-deploy", None).await?;

    // `key` is the plaintext, and this is the only time it exists.
    // `record` is the row, which holds the hash.
    println!("save this now, it will not be shown again: {key}");
    let _ = record.key_hash;
    Ok(())
}
```

The fourth argument is `Option<i64>`, an `expires_at` in Unix seconds, or
`None` for a key that does not expire.

What a key looks like:

```rust
use toxi_auth::ApiKey;

let key = ApiKey::generate_key();
assert!(key.starts_with("ox_"));
assert!(key.len() > 40);
```

32 bytes from the thread RNG, URL-safe Base64 without padding, behind an
`ox_` prefix. The prefix is there so a key is recognisable in a support
ticket or a secret scanner.

## How it is stored

```rust
use toxi_auth::ApiKey;

let hash = ApiKey::hash_key("ox_example");
assert_eq!(hash.len(), 64);
assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
assert_eq!(hash, ApiKey::hash_key("ox_example"));
```

A SHA-256 of the key, hex encoded. The plaintext is never written to the
database, so a dump of `api_keys` does not let anyone authenticate.

SHA-256 and not Argon2, deliberately: the key is 256 bits of randomness
that this crate generated, not a password a human chose, so there is no
guessing attack for a slow hash to frustrate, and a key is checked on every
request where a password is checked once per session.

Verification is a lookup by hash, which an index answers:

```sql
SELECT * FROM api_keys
WHERE key_hash = ? AND (expires_at IS NULL OR expires_at > ?)
```

The comparison happens in the database, over a hash of the secret rather
than the secret. There is no constant-time comparison here and none is
needed: what is compared is the digest, and learning a prefix of a SHA-256
digest does not help you produce a key that hashes to it.

An expired key does not match, because the expiry is part of the `WHERE`.

## Using one

```rust
use std::sync::Arc;
use toxi_auth::ApiKeyMiddleware;
use toxi_core::{Result as ToxiResult, ToxiRequest};
use toxi_db::Database;

async fn authenticate(db: Arc<dyn Database>, req: &mut ToxiRequest) -> ToxiResult<i64> {
    let middleware = ApiKeyMiddleware::new(db);
    middleware.authenticate(req).await
}
```

`authenticate` returns the `user_id` and also inserts it into the request
extensions as an `i64`, which is what `RequireRole` and
`RequirePermission` read. So a request authenticated by API key reaches the
role and permission guards the same way one authenticated by JWT does.

Where it looks, in order:

1. `Authorization: Bearer <key>`
2. `X-API-Key: <key>`
3. the `api_key` query parameter, only when opted in

Nothing found is `Error::Unauthorized("API key required")`. A key that
does not match a live row is
`Error::Unauthorized("Invalid or expired API key")`. A database failure is
`Error::InternalServerError("Database error")`, with nothing of the
underlying error in it.

## The query string is refused

A key in a URL is written to the web server's access log, to every proxy
and CDN in front of it, to the browser's history, and into the `Referer`
header sent to whatever third party the page links to. RFC 6750 section
2.3 deprecates the practice for bearer tokens, and the same applies here.

So it is off:

```rust
use std::sync::Arc;
use toxi_auth::ApiKeyMiddleware;
use toxi_db::Database;

fn strict(db: Arc<dyn Database>) -> ApiKeyMiddleware {
    ApiKeyMiddleware::new(db) // headers only
}

fn permissive(db: Arc<dyn Database>) -> ApiKeyMiddleware {
    ApiKeyMiddleware::new(db).allow_query_param()
}
```

With `allow_query_param()`, an `api_key=` parameter is accepted. The value
is taken as written, so a key containing characters that needed
percent-encoding will not match; the keys this crate generates are
URL-safe Base64 and never need it.

Keys that have travelled in a URL should be treated as disclosed. Rotate
them when the client that needed this can send a header.

## Managing them

```rust
use toxi_auth::ApiKey;
use toxi_db::Database;

async fn manage(db: &impl Database, user_id: i64, key_id: i64) -> toxi_db::Result<()> {
    let keys = ApiKey::get_user_keys(db, user_id).await?; // newest first
    let revoked: bool = ApiKey::revoke(db, key_id, user_id).await?;
    let _ = (keys, revoked);
    Ok(())
}
```

`revoke` deletes the row and takes the `user_id` as well as the key id, so
one user cannot revoke another's key by guessing an id. It returns whether
a row went.

`get_user_keys` returns the records, which hold the hashes. There is no way
to recover a plaintext key: if it is lost, issue a new one and revoke the
old.

## `last_used_at`

`verify_key` refreshes `last_used_at`, but at most once every 300 seconds
per key. Writing it on every request would turn each verification into a
read plus a write, and the timestamp only needs to be roughly right.

The refresh is fire and forget: its result is discarded, so a failure to
write the timestamp does not fail the request the key authenticated. The
returned `ApiKey` has the new value in it either way.

Treat `last_used_at` as accurate to five minutes. It is for spotting keys
nobody uses any more, not for an audit trail.
