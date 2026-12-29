//! Where the guards and the API key middleware read from.
//!
//! [`RoleStore`] and [`ApiKeyStore`] are the whole contract. With the
//! `database` feature, toxi-db's `DbPool`, `DbTransaction` and
//! `dyn Database` implement both. Anything else, a Diesel pool, a SeaORM
//! connection, a plain sqlx pool or an HTTP client, implements them in a
//! few lines and the guards work the same.
//!
//! ```rust
//! use toxi_auth::{RoleStore, StoreResult};
//!
//! // Roles held in memory. A real one runs a query.
//! struct Fixed;
//!
//! #[async_trait::async_trait]
//! impl RoleStore for Fixed {
//!     async fn has_role(&self, user_id: i64, role: &str) -> StoreResult<bool> {
//!         Ok(user_id == 1 && role == "admin")
//!     }
//!     async fn has_permission(&self, user_id: i64, permission: &str) -> StoreResult<bool> {
//!         Ok(user_id == 1 && permission == "posts.delete")
//!     }
//! }
//!
//! let guard = toxi_auth::RequireRole::new("admin", Fixed);
//! # let _ = guard;
//! ```

use std::sync::Arc;

use async_trait::async_trait;

use crate::api_key::ApiKey;

/// Any error a store hands back. The guards log it and answer 500.
pub type StoreError = Box<dyn std::error::Error + Send + Sync>;

/// What a store returns.
pub type StoreResult<T> = std::result::Result<T, StoreError>;

/// Answers "does this user hold this role or permission".
#[async_trait]
pub trait RoleStore: Send + Sync {
    /// True when `user_id` holds the role named `role`.
    async fn has_role(&self, user_id: i64, role: &str) -> StoreResult<bool>;

    /// True when `user_id` holds the permission named `permission`.
    async fn has_permission(&self, user_id: i64, permission: &str) -> StoreResult<bool>;
}

/// Looks up API keys by digest.
///
/// Keys are stored as [`ApiKey::hash_key`] of the key, never the key itself.
#[async_trait]
pub trait ApiKeyStore: Send + Sync {
    /// The key whose `key_hash` matches and which has not expired at `now`
    /// (unix seconds), or `None`.
    async fn find_key(&self, key_hash: &str, now: i64) -> StoreResult<Option<ApiKey>>;

    /// Stamp `last_used_at`. Called at most every five minutes per key.
    /// The default does nothing.
    async fn touch_key(&self, _id: i64, _now: i64) -> StoreResult<()> {
        Ok(())
    }
}

#[async_trait]
impl<S: RoleStore + ?Sized> RoleStore for Arc<S> {
    async fn has_role(&self, user_id: i64, role: &str) -> StoreResult<bool> {
        (**self).has_role(user_id, role).await
    }
    async fn has_permission(&self, user_id: i64, permission: &str) -> StoreResult<bool> {
        (**self).has_permission(user_id, permission).await
    }
}

#[async_trait]
impl<S: ApiKeyStore + ?Sized> ApiKeyStore for Arc<S> {
    async fn find_key(&self, key_hash: &str, now: i64) -> StoreResult<Option<ApiKey>> {
        (**self).find_key(key_hash, now).await
    }
    async fn touch_key(&self, id: i64, now: i64) -> StoreResult<()> {
        (**self).touch_key(id, now).await
    }
}

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(feature = "database")]
mod toxi_db_impls {
    use super::*;
    use toxi_db::{Database, DbPool, DbTransaction};

    const HAS_ROLE: &str = "SELECT 1 FROM roles r
         INNER JOIN user_roles ur ON r.id = ur.role_id
         WHERE ur.user_id = ? AND r.name = ?
         LIMIT 1";

    const HAS_PERMISSION: &str = "SELECT 1 FROM permissions p
         INNER JOIN role_permissions rp ON p.id = rp.permission_id
         INNER JOIN user_roles ur ON rp.role_id = ur.role_id
         WHERE ur.user_id = ? AND p.name = ?
         LIMIT 1";

    pub(crate) async fn exists<D: Database + ?Sized>(
        db: &D,
        sql: &'static str,
        user_id: i64,
        name: &str,
    ) -> toxi_db::Result<bool> {
        let q = toxi_db::query(sql).bind(user_id).bind(name.to_string());
        Ok(db.fetch_one_sql(q).await?.is_some())
    }

    async fn find<D: Database + ?Sized>(db: &D, hash: &str, now: i64) -> StoreResult<Option<ApiKey>> {
        use toxi_db::sqlx::FromRow;
        let q = toxi_db::query(
            "SELECT * FROM api_keys
             WHERE key_hash = ?
             AND (expires_at IS NULL OR expires_at > ?)",
        )
        .bind(hash.to_string())
        .bind(now);
        match db.fetch_one_sql(q).await? {
            Some(row) => Ok(Some(ApiKey::from_row(&row)?)),
            None => Ok(None),
        }
    }

    async fn touch<D: Database + ?Sized>(db: &D, id: i64, now: i64) -> StoreResult<()> {
        let q = toxi_db::query("UPDATE api_keys SET last_used_at = ? WHERE id = ?")
            .bind(now)
            .bind(id);
        db.execute_sql(q).await?;
        Ok(())
    }

    // One impl per type: a blanket over D: Database would collide with the
    // Arc one above.
    macro_rules! via_toxi_db {
        ($($ty:ty),*) => {$(
            #[async_trait]
            impl RoleStore for $ty {
                async fn has_role(&self, user_id: i64, role: &str) -> StoreResult<bool> {
                    Ok(exists(self, HAS_ROLE, user_id, role).await?)
                }
                async fn has_permission(&self, user_id: i64, permission: &str) -> StoreResult<bool> {
                    Ok(exists(self, HAS_PERMISSION, user_id, permission).await?)
                }
            }

            #[async_trait]
            impl ApiKeyStore for $ty {
                async fn find_key(&self, key_hash: &str, now: i64) -> StoreResult<Option<ApiKey>> {
                    find(self, key_hash, now).await
                }
                async fn touch_key(&self, id: i64, now: i64) -> StoreResult<()> {
                    touch(self, id, now).await
                }
            }
        )*};
    }

    via_toxi_db!(dyn Database, DbPool, DbTransaction);
}
