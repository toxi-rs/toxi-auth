//! The guards and the API key middleware over a store that is not toxi-db.
//! Runs with or without the `database` feature.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use toxi_auth::{
    ApiKey, ApiKeyMiddleware, ApiKeyStore, RequirePermission, RequireRole, RoleStore, StoreResult,
};
use toxi_core::{Error, ToxiRequest};

struct Roles;

#[async_trait::async_trait]
impl RoleStore for Roles {
    async fn has_role(&self, user_id: i64, role: &str) -> StoreResult<bool> {
        Ok(user_id == 7 && role == "admin")
    }
    async fn has_permission(&self, user_id: i64, permission: &str) -> StoreResult<bool> {
        if permission == "boom" {
            return Err("the store is down".into());
        }
        Ok(user_id == 7 && permission == "posts.delete")
    }
}

#[derive(Default)]
struct Keys {
    rows: Mutex<HashMap<String, ApiKey>>,
    touched: Mutex<Vec<i64>>,
}

#[async_trait::async_trait]
impl ApiKeyStore for Keys {
    async fn find_key(&self, key_hash: &str, now: i64) -> StoreResult<Option<ApiKey>> {
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .get(key_hash)
            .filter(|k| k.expires_at.map_or(true, |e| e > now))
            .cloned())
    }
    async fn touch_key(&self, id: i64, _now: i64) -> StoreResult<()> {
        self.touched.lock().unwrap().push(id);
        Ok(())
    }
}

fn request_for(user_id: i64) -> ToxiRequest {
    let mut req = ToxiRequest::new(Default::default());
    req.extensions_mut().insert(user_id);
    req
}

#[tokio::test]
async fn role_guard_reads_any_store() {
    let guard = RequireRole::new("admin", Roles);
    assert!(guard.require(&request_for(7)).await.is_ok());
    assert!(matches!(
        guard.require(&request_for(8)).await,
        Err(Error::Forbidden(_))
    ));

    let shared: Arc<dyn RoleStore> = Arc::new(Roles);
    let perm = RequirePermission::new("posts.delete", shared.clone());
    assert!(perm.check(&request_for(7)).await.unwrap().granted());
    assert!(!perm.check(&request_for(8)).await.unwrap().granted());
}

#[tokio::test]
async fn a_store_error_is_a_500_without_detail() {
    let guard = RequirePermission::new("boom", Roles);
    match guard.check(&request_for(7)).await {
        Err(Error::InternalServerError(msg)) => assert!(!msg.contains("down")),
        _ => panic!("expected a 500"),
    }
}

#[tokio::test]
async fn api_keys_verify_against_any_store() {
    let key = ApiKey::generate_key();
    let keys = Arc::new(Keys::default());
    keys.rows.lock().unwrap().insert(
        ApiKey::hash_key(&key),
        ApiKey {
            id: 3,
            user_id: 42,
            key_hash: ApiKey::hash_key(&key),
            name: "ci".into(),
            last_used_at: None,
            expires_at: None,
            created_at: 0,
            updated_at: 0,
        },
    );

    let mw = ApiKeyMiddleware::new(keys.clone());
    let mut req = ToxiRequest::new(Default::default());
    req.headers_mut().insert("x-api-key", key.parse().unwrap());
    assert_eq!(mw.authenticate(&mut req).await.unwrap(), 42);
    assert_eq!(req.extensions().get::<i64>(), Some(&42));
    assert_eq!(*keys.touched.lock().unwrap(), vec![3]);

    let mut bad = ToxiRequest::new(Default::default());
    bad.headers_mut().insert("x-api-key", "ox_nope".parse().unwrap());
    assert!(matches!(
        mw.authenticate(&mut bad).await,
        Err(Error::Unauthorized(_))
    ));
}
