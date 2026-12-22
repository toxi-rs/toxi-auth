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
cookie. `get` hands back an `Arc<Session>`, so attaching a session to a
request is a reference count rather than a copy of its data.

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

The in-memory store also sweeps expired entries when it is asked to store
a new one and already holds 1024 or more, so a process that keeps creating
sessions for users who never come back does not grow without bound.
`cleanup_expired()` sweeps on demand and returns how many went.

Redis expires its own keys: `create` sets a TTL of
`expires_at - created_at`, and `cleanup_expired` is therefore a no-op that
returns 0. Note that the TTL is computed from `created_at`, so a session
renewed with `renew` and written back through `update` gets a TTL measured
from when it was first created, not from now.

## Ids are stored hashed

A session id is a bearer credential: whoever has it is the user. Both
stores therefore key on the SHA-256 of the id rather than the id itself, so
a dump of the store yields hashes rather than cookies. The Redis store goes
one further and replaces the `id` field inside the stored record with the
hash too, then puts the real id back on the way out, because the caller is
the only party that should be holding it.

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

This is a storage-key change, so sessions written by 3.x do not resolve
against a 4.0.0 store. Everyone holding one is signed out, unless you drain
them.

## Draining 3.x sessions

`RedisSessionStore::with_legacy_lookup` builds a store that, on a miss
against the hashed key, also looks under the raw id. When it finds one it
rewrites the session under its hash and deletes the old key, so each
session migrates the first time its owner shows up.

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

It is a migration aid and not a setting to keep. While it is on, the old
raw-id keys are still usable credentials, which is the property the hashing
removed. Turn it off once the longest session TTL you issued before the
upgrade has passed.

There is no legacy lookup for the in-memory store, because an in-memory
store is empty after a restart anyway.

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

The `${NAME:-default}` form covers a developer who has set nothing, while
production supplies `REDIS_URL` and the file does not carry it.

The prefix is the first half of every key, so `sess` gives
`sess:<sha256 of the id>`. Use different prefixes for different
applications on one Redis.

Every method opens a multiplexed async connection from the client, which
is cheap and shared. Redis errors arrive as
`AuthError::HashError(String)`, which is the variant that carries a
message rather than a hashing-specific one.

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

The middleware refreshes the cookie on a request that carried a live
session. It does not create one: a request with no cookie, or with a
cookie naming a session that is gone or expired, runs with no session in
the extensions and gets no `Set-Cookie` back. Creating the session at
sign-in, and setting the cookie then, is yours.

## Writing your own store

`SessionStore` is five async methods and nothing in the crate assumes a
particular backend. It is an `#[async_trait]` trait, so you need
`async-trait` as a dependency of your own:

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

If you write one, hash the id before you use it as a key, and apply
`Session::is_expired` on read. Neither is done for you by the trait.
