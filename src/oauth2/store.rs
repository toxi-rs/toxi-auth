//! Where [`OAuth2Provider`](super::OAuth2Provider) keeps clients, codes and
//! the tokens it issues.

use async_trait::async_trait;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

use super::provider::ClientConfig;
use crate::Result;

/// An authorization code waiting to be redeemed.
///
/// `code_hash` is the SHA-256 of the code, hex encoded; the code itself is
/// never stored.
#[derive(Debug, Clone)]
pub struct IssuedCode {
    pub code_hash: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub user_id: String,
    pub scope: Option<String>,
    pub code_challenge: Option<String>,
    /// Unix seconds.
    pub expires_at: u64,
}

/// An access token and its refresh token, as one grant.
///
/// Both are stored as SHA-256 hex, so a leaked store does not hand out
/// working tokens. Deleting the record revokes both.
#[derive(Debug, Clone)]
pub struct IssuedToken {
    /// A random id for the record, used to delete it.
    pub id: String,
    pub access_hash: String,
    pub refresh_hash: Option<String>,
    pub client_id: String,
    pub user_id: String,
    pub scope: Option<String>,
    /// Unix seconds.
    pub issued_at: u64,
    /// Unix seconds.
    pub access_expires_at: u64,
    /// Unix seconds.
    pub refresh_expires_at: Option<u64>,
}

/// Storage for the provider: registered clients, codes and issued tokens.
///
/// [`InMemoryOAuth2Store`] is the default. Implement this over your
/// database so tokens survive a restart and every instance sees the same
/// ones. Lookups get hashes, never raw codes or tokens.
#[async_trait]
pub trait OAuth2Store: Send + Sync {
    /// The client registered under `client_id`.
    async fn get_client(&self, client_id: &str) -> Result<Option<ClientConfig>>;
    /// Register a client, replacing one with the same id.
    async fn put_client(&self, client: ClientConfig) -> Result<()>;
    /// Keep a new code.
    async fn put_code(&self, code: IssuedCode) -> Result<()>;
    /// Remove a code and return it, so it can be redeemed only once.
    async fn take_code(&self, code_hash: &str) -> Result<Option<IssuedCode>>;
    /// Keep a newly issued token.
    async fn put_token(&self, token: IssuedToken) -> Result<()>;
    /// The token whose access token hashes to `access_hash`.
    async fn token_by_access(&self, access_hash: &str) -> Result<Option<IssuedToken>>;
    /// The token whose refresh token hashes to `refresh_hash`.
    async fn token_by_refresh(&self, refresh_hash: &str) -> Result<Option<IssuedToken>>;
    /// Remove a token by its record id. Removing one that is gone is fine.
    async fn delete_token(&self, id: &str) -> Result<()>;
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The SHA-256 of a code or token, hex encoded, as the store sees it.
pub fn token_hash(raw: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(raw.as_bytes()))
}

#[derive(Default)]
struct Maps {
    clients: HashMap<String, ClientConfig>,
    codes: HashMap<String, IssuedCode>,
    tokens: HashMap<String, IssuedToken>,
    by_access: HashMap<String, String>,
    by_refresh: HashMap<String, String>,
}

impl Maps {
    fn remove_token(&mut self, id: &str) {
        if let Some(t) = self.tokens.remove(id) {
            self.by_access.remove(&t.access_hash);
            if let Some(r) = &t.refresh_hash {
                self.by_refresh.remove(r);
            }
        }
    }
}

/// The default store: everything in process memory, lost on restart and
/// not shared between processes. Expired codes and tokens are dropped as
/// new ones come in.
#[derive(Default)]
pub struct InMemoryOAuth2Store {
    maps: RwLock<Maps>,
}

impl InMemoryOAuth2Store {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl OAuth2Store for InMemoryOAuth2Store {
    async fn get_client(&self, client_id: &str) -> Result<Option<ClientConfig>> {
        Ok(self.maps.read().await.clients.get(client_id).cloned())
    }

    async fn put_client(&self, client: ClientConfig) -> Result<()> {
        self.maps.write().await.clients.insert(client.client_id.clone(), client);
        Ok(())
    }

    async fn put_code(&self, code: IssuedCode) -> Result<()> {
        let mut maps = self.maps.write().await;
        let now = now();
        maps.codes.retain(|_, c| c.expires_at > now);
        maps.codes.insert(code.code_hash.clone(), code);
        Ok(())
    }

    async fn take_code(&self, code_hash: &str) -> Result<Option<IssuedCode>> {
        Ok(self.maps.write().await.codes.remove(code_hash))
    }

    async fn put_token(&self, token: IssuedToken) -> Result<()> {
        let mut maps = self.maps.write().await;
        let now = now();
        let stale: Vec<String> = maps
            .tokens
            .values()
            .filter(|t| t.access_expires_at <= now && t.refresh_expires_at.is_none_or(|r| r <= now))
            .map(|t| t.id.clone())
            .collect();
        for id in stale {
            maps.remove_token(&id);
        }
        maps.by_access.insert(token.access_hash.clone(), token.id.clone());
        if let Some(r) = &token.refresh_hash {
            maps.by_refresh.insert(r.clone(), token.id.clone());
        }
        maps.tokens.insert(token.id.clone(), token);
        Ok(())
    }

    async fn token_by_access(&self, access_hash: &str) -> Result<Option<IssuedToken>> {
        let maps = self.maps.read().await;
        Ok(maps.by_access.get(access_hash).and_then(|id| maps.tokens.get(id)).cloned())
    }

    async fn token_by_refresh(&self, refresh_hash: &str) -> Result<Option<IssuedToken>> {
        let maps = self.maps.read().await;
        Ok(maps.by_refresh.get(refresh_hash).and_then(|id| maps.tokens.get(id)).cloned())
    }

    async fn delete_token(&self, id: &str) -> Result<()> {
        self.maps.write().await.remove_token(id);
        Ok(())
    }
}
