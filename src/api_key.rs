use sha2::{Sha256, Digest};
use rand::Rng;
use base64::Engine;

use crate::store::{unix_now, ApiKeyStore, StoreResult};
#[cfg(feature = "database")]
use toxi_db::sqlx::{self, FromRow};

/// An API key record.
///
/// With `database` it reads straight out of an `api_keys` row. Over
/// another ORM, build it from your own row in an [`ApiKeyStore`].
#[cfg_attr(feature = "database", derive(FromRow))]
#[derive(Clone, Debug)]
pub struct ApiKey {
    pub id: i64,
    pub user_id: i64,
    pub key_hash: String,
    pub name: String,
    pub last_used_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ApiKey {
    /// Generate a new API key with prefix
    pub fn generate_key() -> String {
        let mut rng = rand::rng();
        let random_bytes: Vec<u8> = (0..32).map(|_| rng.random()).collect();
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(&random_bytes);
        format!("ox_{}", key)
    }
    
    /// Hash an API key for storage
    pub fn hash_key(key: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(key.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// Look `key` up in any [`ApiKeyStore`] and return it when valid.
    ///
    /// Hashes the key, asks the store, and stamps `last_used_at` when it
    /// is more than five minutes old.
    pub async fn verify_with<S: ApiKeyStore + ?Sized>(
        store: &S,
        key: &str,
    ) -> StoreResult<Option<ApiKey>> {
        let now = unix_now();
        let Some(mut api_key) = store.find_key(&Self::hash_key(key), now).await? else {
            return Ok(None);
        };
        // Coarse on purpose: a write on every request is not worth it.
        let stale = api_key.last_used_at.map(|t| now - t > 300).unwrap_or(true);
        if stale {
            if let Err(e) = store.touch_key(api_key.id, now).await {
                log::warn!("api key {}: could not stamp last_used_at: {e}", api_key.id);
            }
            api_key.last_used_at = Some(now);
        }
        Ok(Some(api_key))
    }
}

#[cfg(feature = "database")]
impl ApiKey {
    /// Create a new API key for a user
    pub async fn create_for_user<D: toxi_db::Database>(
        db: &D,
        user_id: i64,
        name: &str,
        expires_at: Option<i64>,
    ) -> toxi_db::Result<(ApiKey, String)> {
        let key = Self::generate_key();
        let key_hash = Self::hash_key(&key);
        let now = chrono::Utc::now().timestamp();
        
        let query = toxi_db::query(
            "INSERT INTO api_keys (user_id, key_hash, name, expires_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)"
        )
            .bind(user_id)
            .bind(&key_hash)
            .bind(name)
            .bind(expires_at)
            .bind(now)
            .bind(now);

        db.execute_sql(query).await?;
        
        // Retrieve the created key
        let get_query = toxi_db::query(
            "SELECT * FROM api_keys WHERE key_hash = ?"
        )
            .bind(&key_hash);
        let row = db.fetch_one_sql(get_query).await?
            .ok_or_else(|| sqlx::Error::RowNotFound)?;
        
        let api_key = ApiKey::from_row(&row)?;
        Ok((api_key, key))
    }
    
    /// Find API key by key string and verify it's valid
    pub async fn verify_key<D: toxi_db::Database + ?Sized>(
        db: &D,
        key: &str,
    ) -> toxi_db::Result<Option<ApiKey>> {
        let key_hash = Self::hash_key(key);
        let now = chrono::Utc::now().timestamp();
        
        let query = toxi_db::query(
            "SELECT * FROM api_keys
             WHERE key_hash = ?
             AND (expires_at IS NULL OR expires_at > ?)"
        )
            .bind(&key_hash)
            .bind(now);

        let row = db.fetch_one_sql(query).await?;
        
        match row {
            Some(row) => {
                let mut api_key = ApiKey::from_row(&row)?;

                // Refresh last_used_at at most every five minutes. Verifying
                // a key otherwise costs a read plus a write on every request;
                // the timestamp only needs coarse freshness.
                let stale = api_key
                    .last_used_at
                    .map(|t| now - t > 300)
                    .unwrap_or(true);
                if stale {
                    let update_query = toxi_db::query(
                        "UPDATE api_keys SET last_used_at = ? WHERE id = ?"
                    )
                        .bind(now)
                        .bind(api_key.id);
                    let _ = db.execute_sql(update_query).await;
                    api_key.last_used_at = Some(now);
                }

                Ok(Some(api_key))
            }
            None => Ok(None),
        }
    }
    
    /// Revoke (delete) an API key
    pub async fn revoke<D: toxi_db::Database>(
        db: &D,
        key_id: i64,
        user_id: i64,
    ) -> toxi_db::Result<bool> {
        let query = toxi_db::query(
            "DELETE FROM api_keys WHERE id = ? AND user_id = ?"
        )
            .bind(key_id)
            .bind(user_id);
        let rows = db.execute_sql(query).await?;
        Ok(rows > 0)
    }
    
    /// Get all API keys for a user
    pub async fn get_user_keys<D: toxi_db::Database>(
        db: &D,
        user_id: i64,
    ) -> toxi_db::Result<Vec<ApiKey>> {
        let query = toxi_db::query(
            "SELECT * FROM api_keys WHERE user_id = ? ORDER BY created_at DESC"
        )
            .bind(user_id);

        let rows = db.fetch_all_sql(query).await?;
        let mut keys = Vec::new();
        
        for row in rows {
            keys.push(ApiKey::from_row(&row)?);
        }
        
        Ok(keys)
    }
}
