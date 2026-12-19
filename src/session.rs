//! Session types and storage backends.
//!
//! Breaking change: stores look sessions up by the SHA-256 of the id, and
//! what Redis holds carries the hash in place of the id, so a dump of the
//! store yields nothing replayable. Sessions written by an earlier version do
//! not resolve; see [`RedisSessionStore::with_legacy_lookup`] for reading
//! them once.

use async_trait::async_trait;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use uuid::Uuid;
#[cfg(feature = "redis")]
use redis::{Client, AsyncCommands};
#[cfg(feature = "redis")]
use crate::AuthError;
use crate::Result;

/// Session data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub user_id: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub data: HashMap<String, serde_json::Value>,
}

impl Session {
    /// Create a new session for the given user with a specified TTL.
    pub fn new(user_id: String, ttl_secs: u64) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        Self {
            id: Uuid::new_v4().to_string(),
            user_id,
            created_at: now,
            expires_at: now + ttl_secs,
            data: HashMap::new(),
        }
    }

    /// Check whether the session has expired.
    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        now >= self.expires_at
    }

    /// Extend the session expiration by the given TTL from now.
    pub fn renew(&mut self, ttl_secs: u64) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        self.expires_at = now + ttl_secs;
    }

    /// Associate a value with the given key in the session data.
    pub fn set_data(&mut self, key: String, value: serde_json::Value) {
        self.data.insert(key, value);
    }

    /// Retrieve a value from the session data by key.
    pub fn get_data(&self, key: &str) -> Option<&serde_json::Value> {
        self.data.get(key)
    }
}

/// The key a session is stored under: the id itself is a bearer credential.
fn lookup_key(session_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(session_id.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Session storage trait
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn create(&self, session: Session) -> Result<String>;
    /// Retrieve a session. Returns a shared reference so reads perform
    /// no deep copy of session data.
    async fn get(&self, session_id: &str) -> Result<Option<Arc<Session>>>;
    async fn update(&self, session: Session) -> Result<()>;
    async fn delete(&self, session_id: &str) -> Result<()>;
    async fn cleanup_expired(&self) -> Result<usize>;
}

/// In-memory session store
pub struct InMemorySessionStore {
    sessions: Arc<RwLock<HashMap<String, Arc<Session>>>>,
}

impl InMemorySessionStore {
    /// Create an empty in-memory session store.
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl Default for InMemorySessionStore {
    /// Create a default in-memory session store.
    fn default() -> Self {
        Self::new()
    }
}

/// Sweep expired sessions once the store holds at least this many.
const PURGE_THRESHOLD: usize = 1024;

#[async_trait]
impl SessionStore for InMemorySessionStore {
    async fn create(&self, session: Session) -> Result<String> {
        let session_id = session.id.clone();
        let key = lookup_key(&session_id);
        let mut sessions = self.sessions.write().await;
        // Nobody reads the sessions of users who never return.
        if sessions.len() >= PURGE_THRESHOLD {
            sessions.retain(|_, s| !s.is_expired());
        }
        sessions.insert(key, Arc::new(session));
        Ok(session_id)
    }

    async fn get(&self, session_id: &str) -> Result<Option<Arc<Session>>> {
        let key = lookup_key(session_id);
        {
            let sessions = self.sessions.read().await;
            match sessions.get(&key) {
                None => return Ok(None),
                Some(session) if !session.is_expired() => return Ok(Some(session.clone())),
                // Expired: fall through and take the write lock to remove it.
                Some(_) => {}
            }
        }

        let mut sessions = self.sessions.write().await;
        if sessions.get(&key).is_some_and(|s| s.is_expired()) {
            sessions.remove(&key);
        }
        Ok(None)
    }

    async fn update(&self, session: Session) -> Result<()> {
        let key = lookup_key(&session.id);
        let mut sessions = self.sessions.write().await;
        sessions.insert(key, Arc::new(session));
        Ok(())
    }

    async fn delete(&self, session_id: &str) -> Result<()> {
        let mut sessions = self.sessions.write().await;
        sessions.remove(&lookup_key(session_id));
        Ok(())
    }

    async fn cleanup_expired(&self) -> Result<usize> {
        let mut sessions = self.sessions.write().await;
        let initial_count = sessions.len();
        sessions.retain(|_, session| !session.is_expired());
        Ok(initial_count - sessions.len())
    }
}

#[cfg(feature = "redis")]
/// Redis session store
pub struct RedisSessionStore {
    client: Client,
    prefix: String,
    legacy_lookup: bool,
}

#[cfg(feature = "redis")]
impl RedisSessionStore {
    /// Create a new Redis-backed session store.
    pub fn new(url: &str, prefix: &str) -> Result<Self> {
        let client = Client::open(url)
            .map_err(|e| AuthError::HashError(e.to_string()))?;

        Ok(Self {
            client,
            prefix: prefix.to_string(),
            legacy_lookup: false,
        })
    }

    /// Also read sessions written under the raw id by an earlier version,
    /// rewriting each one under its hash as it is read.
    ///
    /// A migration aid, not a setting to keep: while it is on, the old keys
    /// remain readable credentials. Turn it off once the sessions written
    /// before the upgrade have expired.
    pub fn with_legacy_lookup(url: &str, prefix: &str) -> Result<Self> {
        Ok(Self { legacy_lookup: true, ..Self::new(url, prefix)? })
    }

    fn session_key(&self, session_id: &str) -> String {
        format!("{}:{}", self.prefix, lookup_key(session_id))
    }

    fn legacy_key(&self, session_id: &str) -> String {
        format!("{}:{}", self.prefix, session_id)
    }
}

#[cfg(feature = "redis")]
#[async_trait]
impl SessionStore for RedisSessionStore {
    async fn create(&self, session: Session) -> Result<String> {
        let session_id = session.id.clone();
        let key = self.session_key(&session_id);
        let ttl = session.expires_at - session.created_at;

        let mut conn = self.client.get_multiplexed_async_connection()
            .await
            .map_err(|e| AuthError::HashError(e.to_string()))?;

        let mut stored = session;
        stored.id = lookup_key(&session_id);
        let data = serde_json::to_string(&stored)
            .map_err(|e| AuthError::HashError(e.to_string()))?;
        
        let _: () = conn.set_ex(&key, data, ttl)
            .await
            .map_err(|e| AuthError::HashError(e.to_string()))?;
        
        Ok(session_id)
    }

    async fn get(&self, session_id: &str) -> Result<Option<Arc<Session>>> {
        let key = self.session_key(session_id);
        
        let mut conn = self.client.get_multiplexed_async_connection()
            .await
            .map_err(|e| AuthError::HashError(e.to_string()))?;
        
        let mut result: Option<String> = conn.get(&key)
            .await
            .map_err(|e| AuthError::HashError(e.to_string()))?;

        let mut from_legacy = false;
        if result.is_none() && self.legacy_lookup {
            result = conn.get(&self.legacy_key(session_id))
                .await
                .map_err(|e| AuthError::HashError(e.to_string()))?;
            from_legacy = result.is_some();
        }

        if let Some(data) = result {
            let mut session: Session = serde_json::from_str(&data)
                .map_err(|e| AuthError::HashError(e.to_string()))?;
            // Stored hashed; the caller holds the only copy of the id.
            session.id = session_id.to_string();

            if session.is_expired() {
                self.delete(session_id).await?;
                return Ok(None);
            }

            if from_legacy {
                self.create(session.clone()).await?;
                let _: std::result::Result<(), _> =
                    conn.del(&self.legacy_key(session_id)).await;
            }

            Ok(Some(Arc::new(session)))
        } else {
            Ok(None)
        }
    }

    async fn update(&self, session: Session) -> Result<()> {
        self.create(session).await?;
        Ok(())
    }

    async fn delete(&self, session_id: &str) -> Result<()> {
        let key = self.session_key(session_id);
        
        let mut conn = self.client.get_multiplexed_async_connection()
            .await
            .map_err(|e| AuthError::HashError(e.to_string()))?;
        
        let _: () = conn.del(&key)
            .await
            .map_err(|e| AuthError::HashError(e.to_string()))?;
        
        Ok(())
    }

    async fn cleanup_expired(&self) -> Result<usize> {
        // Redis automatically expires keys with TTL, so no cleanup needed
        Ok(0)
    }
}

/// Session Manager
#[derive(Clone)]
pub struct SessionManager {
    store: Arc<dyn SessionStore>,
}

impl SessionManager {
    /// Create a session manager backed by the given store.
    pub fn new(store: Arc<dyn SessionStore>) -> Self {
        Self { store }
    }
    
    /// Create a session manager backed by an in-memory store.
    pub fn new_memory() -> Self {
        Self::new(Arc::new(InMemorySessionStore::new()))
    }
    
    #[cfg(feature = "redis")]
    /// Create a session manager backed by a Redis store.
    pub fn new_redis(url: &str, prefix: &str) -> Result<Self> {
        Ok(Self::new(Arc::new(RedisSessionStore::new(url, prefix)?)))
    }
    
    /// Persist a session via the backing store.
    pub async fn create(&self, session: Session) -> Result<String> {
        self.store.create(session).await
    }

    /// Retrieve a session from the backing store.
    pub async fn get(&self, session_id: &str) -> Result<Option<Arc<Session>>> {
        self.store.get(session_id).await
    }

    /// Update an existing session in the backing store.
    pub async fn update(&self, session: Session) -> Result<()> {
        self.store.update(session).await
    }

    /// Remove a session from the backing store.
    pub async fn delete(&self, session_id: &str) -> Result<()> {
        self.store.delete(session_id).await
    }
}

#[cfg(test)]
mod expiry {
    use super::*;

    fn expired_session(id: &str) -> Session {
        let mut session = Session::new("user-1".to_string(), 3600);
        session.id = id.to_string();
        session.expires_at = 1; // 1970
        session
    }

    #[tokio::test]
    async fn an_expired_session_is_not_returned() {
        let store = InMemorySessionStore::new();
        store.create(expired_session("stale")).await.unwrap();

        assert!(
            store.get("stale").await.unwrap().is_none(),
            "an expired session was accepted, so a stolen cookie never stops working"
        );
    }

    #[tokio::test]
    async fn a_live_session_is_returned() {
        let store = InMemorySessionStore::new();
        let live = Session::new("user-1".to_string(), 3600);
        let id = store.create(live).await.unwrap();
        assert!(store.get(&id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn reading_an_expired_session_drops_it() {
        let store = InMemorySessionStore::new();
        store.create(expired_session("stale")).await.unwrap();
        let _ = store.get("stale").await.unwrap();
        assert!(store.sessions.read().await.get(&lookup_key("stale")).is_none());
    }
}

#[cfg(test)]
mod at_rest {
    use super::*;

    #[tokio::test]
    async fn the_store_is_not_keyed_by_the_cookie_value() {
        let store = InMemorySessionStore::new();
        let id = store.create(Session::new("user-1".to_string(), 3600)).await.unwrap();

        assert!(
            store.sessions.read().await.get(&id).is_none(),
            "the session id is in the store verbatim, so a read of it is a takeover"
        );
        assert!(store.get(&id).await.unwrap().is_some(), "the session still resolves");
    }

    #[tokio::test]
    async fn a_hashed_lookup_still_updates_and_deletes() {
        let store = InMemorySessionStore::new();
        let mut session = Session::new("user-1".to_string(), 3600);
        let id = store.create(session.clone()).await.unwrap();

        session.set_data("theme".to_string(), serde_json::json!("dark"));
        store.update(session).await.unwrap();
        assert_eq!(
            store.get(&id).await.unwrap().unwrap().get_data("theme"),
            Some(&serde_json::json!("dark"))
        );

        store.delete(&id).await.unwrap();
        assert!(store.get(&id).await.unwrap().is_none());
    }
}
