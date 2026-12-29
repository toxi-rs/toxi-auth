# API keys

`ApiKey` and `ApiKeyMiddleware` work over any `ApiKeyStore`. With the
`database` feature, a `toxi-db` `Database` is one, and the helpers that
issue and revoke keys write to it. On another data layer, see
[Your own store](#your-own-store).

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

`last_used_at` and `expires_at` may be `NULL`; everything else is
required. Timestamps are Unix seconds. Put a unique index on `key_hash`,
since every lookup uses it.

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

32 random bytes, URL-safe Base64 without padding, with an `ox_` prefix so a
key is easy to recognise in logs and secret scanners.

## How it is stored

```rust
use toxi_auth::ApiKey;

let hash = ApiKey::hash_key("ox_example");
assert_eq!(hash.len(), 64);
assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
assert_eq!(hash, ApiKey::hash_key("ox_example"));
```

A SHA-256 of the key, hex encoded. The plaintext is never stored, so a copy
of `api_keys` does not let anyone sign in. A fast hash is fine here because
the key is long and random, not a human password.

Checking a key looks up its hash. An expired key does not match.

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

`authenticate` returns the `user_id` and inserts it into the request
extensions as an `i64`, so `RequireRole` and `RequirePermission` work the
same as with a JWT.

Where it looks, in order:

1. `Authorization: Bearer <key>`
2. `X-API-Key: <key>`
3. the `api_key` query parameter, only when opted in

Nothing found is `Error::Unauthorized("API key required")`. A key that
does not match a live row is
`Error::Unauthorized("Invalid or expired API key")`. A database failure is
`Error::InternalServerError("Database error")`.

## Keys in the query string

By default a key in the URL is refused, because URLs end up in logs,
browser history and `Referer` headers. You can opt in for clients that
cannot set a header:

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

With `allow_query_param()`, an `api_key=` parameter is accepted. Treat keys
sent that way as exposed and rotate them when you can.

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

`revoke` deletes the key only if it belongs to that user, and returns
whether a row was deleted.

A lost key cannot be recovered: issue a new one and revoke the old.

## `last_used_at`

`verify_key` updates `last_used_at` at most once every five minutes per
key, and a failed update does not fail the request. Use it to spot unused
keys, not as an audit trail.

## Your own store

`ApiKeyStore` has one required method: find a live key by its hash.
`touch_key` is optional and stamps `last_used_at`.

```rust
use sqlx::SqlitePool;
use toxi_auth::{ApiKey, ApiKeyMiddleware, ApiKeyStore, StoreResult};

struct Keys(SqlitePool);

#[async_trait::async_trait]
impl ApiKeyStore for Keys {
    async fn find_key(&self, key_hash: &str, now: i64) -> StoreResult<Option<ApiKey>> {
        let row: Option<(i64, i64, String)> = sqlx::query_as(
            "select id, user_id, name from api_keys \
             where key_hash = ? and (expires_at is null or expires_at > ?)",
        )
        .bind(key_hash)
        .bind(now)
        .fetch_optional(&self.0)
        .await?;
        Ok(row.map(|(id, user_id, name)| ApiKey {
            id,
            user_id,
            key_hash: key_hash.to_string(),
            name,
            last_used_at: None,
            expires_at: None,
            created_at: 0,
            updated_at: 0,
        }))
    }
}

fn middleware(pool: SqlitePool) -> ApiKeyMiddleware {
    ApiKeyMiddleware::new(Keys(pool))
}
```

To issue a key, store `ApiKey::hash_key(&key)` for `ApiKey::generate_key()`
with your own insert, and hand the plaintext to the client once.
`ApiKey::verify_with(&store, key)` checks a key without the middleware.
