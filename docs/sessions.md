# Sessions

`Session`, `SessionStore`, `InMemorySessionStore` and `SessionManager` are
always available. `RedisSessionStore` and `SessionManager::new_redis` are
behind the `redis` feature.

## A session

```rust
use toxi_auth::Session;

let mut session = Session::new("user-1".to_string(), 3600);
assert!(!session.is_expired());

session.set_data("theme".to_string(), serde_json::json!("dark"));
assert_eq!(session.get_data("theme"), Some(&serde_json::json!("dark")));

session.renew(7200); // expires_at = now + 7200
```

The id is a v4 UUID. `created_at` and `expires_at` are Unix seconds, and
`data` is a `HashMap<String, serde_json::Value>`, so anything that
serialises can go in it.

## Storing them

```rust
use std::sync::Arc;
use toxi_auth::{InMemorySessionStore, Session, SessionManager};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let sessions = SessionManager::new(Arc::new(InMemorySessionStore::new()));
// or: SessionManager::new_memory()

let id = sessions.create(Session::new("user-1".to_string(), 3600)).await?;

if let Some(found) = sessions.get(&id).await? {
    assert_eq!(found.user_id, "user-1");
}

sessions.delete(&id).await?;
assert!(sessions.get(&id).await?.is_none());
# Ok(())
# }
```

`create` returns the session id, which is the value that goes in the
cookie. `get` returns an `Arc<Session>`.

`SessionManager` is `Clone` and holds an `Arc<dyn SessionStore>`, so put
one in application state and clone it where you need it.

## Expiry

A session past its `expires_at` is not returned, and reading it removes it
from the store. `Session::is_expired` is the test, and both stores apply
it on read.

```rust
use toxi_auth::{InMemorySessionStore, Session, SessionStore};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let store = InMemorySessionStore::new();
let mut stale = Session::new("user-1".to_string(), 3600);
stale.expires_at = 1; // 1970
let id = store.create(stale).await?;

assert!(store.get(&id).await?.is_none());
# Ok(())
# }
```

The in-memory store also clears expired entries on its own once it holds
1024 or more. `cleanup_expired()` clears them on demand and returns how
many went.

Redis expires its own keys, so `cleanup_expired` returns 0 there. The Redis
TTL is measured from `created_at`, so a session extended with `renew` and
saved with `update` still expires on its original Redis TTL.

## Ids are stored hashed

Both stores key sessions on the SHA-256 of the id, so a copy of the store
does not contain usable cookies. You always pass and receive the real id.

```rust
use toxi_auth::{InMemorySessionStore, Session, SessionStore};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let store = InMemorySessionStore::new();
let id = store.create(Session::new("user-1".to_string(), 3600)).await?;

// The id still resolves, through the hash.
assert!(store.get(&id).await?.is_some());
# Ok(())
# }
```

## Upgrading from 3.x

Sessions stored by 3.x are keyed by the raw id and are not found by a 4.x
store. To keep users signed in through the upgrade, use
`RedisSessionStore::with_legacy_lookup` for a while: it finds old sessions
and moves each one to the new key the first time its owner returns.

```rust
use toxi_auth::RedisSessionStore;

# fn example(redis_url: &str) -> Result<(), Box<dyn std::error::Error>> {
// During the upgrade window.
let draining = RedisSessionStore::with_legacy_lookup(redis_url, "sess")?;

// Afterwards.
let plain = RedisSessionStore::new(redis_url, "sess")?;
# let _ = (draining, plain);
# Ok(())
# }
```

Switch back to `RedisSessionStore::new` once the longest pre-upgrade
session has expired, since old keys stay usable while the lookup is on.
The in-memory store needs nothing: it is empty after a restart.

## Redis

```rust
use toxi_auth::SessionManager;
use toxi_config::Config;

fn sessions(config: &Config) -> Result<SessionManager, Box<dyn std::error::Error>> {
    let url: String = config
        .get("auth.session_url")
        .ok_or("auth.session_url is not set")?;
    Ok(SessionManager::new_redis(&url, "sess")?)
}
```

with the URL named in the file and held by the host:

```toml
# toxi.toml
[auth]
session_url = "${REDIS_URL:-redis://127.0.0.1:6379}"
```

`${NAME:-default}` gives local development a default while production
sets `REDIS_URL`.

The prefix is the first half of every key, so `sess` gives
`sess:<sha256 of the id>`. Use different prefixes for different
applications on one Redis.

Redis errors are returned as `AuthError::HashError(String)` with the Redis
message.

## Middleware

`SessionLayer` loads the session named by the `toxi_session` cookie, puts
it in the request extensions, and writes the cookie back on the way out.

```rust
use std::sync::Arc;
use toxi_auth::{InMemorySessionStore, SessionLayer};

let layer = SessionLayer::with_defaults(Arc::new(InMemorySessionStore::new()));
// or SessionLayer::new(store, cookie_secure, cookie_http_only, ttl_secs)
```

`with_defaults` is `secure`, `http_only`, and an hour. The cookie is always
`SameSite=Lax` with `Path=/`.

What it puts in the extensions, when a session resolved:

- `Arc<Session>`
- the `user_id` as a `String`
- the `user_id` as an `i64`, when it parses

The `i64` is what the role and permission guards read, so a `user_id` that
is a UUID string will not reach them.

The middleware refreshes the cookie when the request carried a live
session, on error responses too: an error from below is turned into the
response the server would send (a 5xx is logged with its cause) and gets
the cookie. It does not create sessions: create one at sign-in and set the
cookie in that response.

## Writing your own store

`SessionStore` has five async methods. It uses `#[async_trait]`, so add
`async-trait` to your dependencies:

```toml
async-trait = "0.1"
```

```rust
use async_trait::async_trait;
use std::sync::Arc;
use toxi_auth::{Result, Session, SessionStore};

struct Nowhere;

#[async_trait]
impl SessionStore for Nowhere {
    async fn create(&self, session: Session) -> Result<String> {
        Ok(session.id)
    }
    async fn get(&self, _id: &str) -> Result<Option<Arc<Session>>> {
        Ok(None)
    }
    async fn update(&self, _session: Session) -> Result<()> {
        Ok(())
    }
    async fn delete(&self, _id: &str) -> Result<()> {
        Ok(())
    }
    async fn cleanup_expired(&self) -> Result<usize> {
        Ok(0)
    }
}
```

In your own store, hash the id before using it as a key and check
`Session::is_expired` on read.
