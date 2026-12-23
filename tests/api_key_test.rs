// API keys are behind `database`, and so is this file.
#![cfg(feature = "database")]

use toxi_db::Database;
use toxi_auth::{ApiKey, ApiKeyMiddleware};
use std::sync::Arc;

#[test]
fn test_api_key_generation() {
    let key1 = ApiKey::generate_key();
    let key2 = ApiKey::generate_key();
    
    // Keys should start with ox_ prefix
    assert!(key1.starts_with("ox_"));
    assert!(key2.starts_with("ox_"));
    
    // Keys should be unique
    assert_ne!(key1, key2);
    
    // Keys should be reasonably long
    assert!(key1.len() > 40);
}

#[test]
fn test_api_key_hashing() {
    let key = "ox_test_key_12345";
    let hash1 = ApiKey::hash_key(key);
    let hash2 = ApiKey::hash_key(key);
    
    // Same key should produce same hash
    assert_eq!(hash1, hash2);
    
    // Hash should be hex string
    assert!(hash1.chars().all(|c| c.is_ascii_hexdigit()));
    
    // Different keys should produce different hashes
    let different_key = "ox_different_key";
    let hash3 = ApiKey::hash_key(different_key);
    assert_ne!(hash1, hash3);
}

#[tokio::test]
async fn a_middleware_can_be_built_over_a_real_database() {
    // This used to build the middleware and then assert!(true), which said
    // nothing. At minimum the table it reads has to be reachable.
    let db = Arc::new(keys_db().await);
    let _middleware = ApiKeyMiddleware::new(db.clone());

    let rows = db.query("SELECT * FROM api_keys").await.expect("query");
    assert!(rows.is_empty(), "a fresh table has no keys in it");
}

/// A real SQLite database with the table the api-key queries read back.
async fn keys_db() -> toxi_db::DbPool {
    let db = toxi_db::DbPool::connect("sqlite::memory:").await.expect("connect");
    db.execute(
        "CREATE TABLE api_keys (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, \
         key_hash VARCHAR(255) NOT NULL, name VARCHAR(100) NOT NULL, \
         last_used_at INTEGER, expires_at INTEGER, created_at INTEGER NOT NULL, \
         updated_at INTEGER NOT NULL)",
    )
    .await
    .expect("create api_keys");
    db
}

fn request_with_query(key: &str) -> toxi_core::ToxiRequest {
    let mut req = toxi_core::ToxiRequest::new(Default::default());
    *req.uri_mut() = format!("/items?api_key={}", key).parse().expect("uri");
    req
}

fn request_with_header(key: &str) -> toxi_core::ToxiRequest {
    let mut req = toxi_core::ToxiRequest::new(Default::default());
    *req.uri_mut() = "/items".parse().expect("uri");
    req.headers_mut().insert("x-api-key", key.parse().expect("header"));
    req
}

#[tokio::test]
async fn a_key_in_the_query_string_is_refused_by_default() {
    let db = Arc::new(keys_db().await);
    let (_, key) = ApiKey::create_for_user(&*db, 7, "ci", None).await.expect("create key");
    let middleware = ApiKeyMiddleware::new(db);

    assert!(
        middleware.authenticate(&mut request_with_query(&key)).await.is_err(),
        "a key read from the query string ends up in access logs and Referer headers"
    );
    assert_eq!(
        middleware.authenticate(&mut request_with_header(&key)).await.expect("header auth"),
        7
    );
}

#[tokio::test]
async fn the_query_string_still_works_when_it_is_opted_into() {
    let db = Arc::new(keys_db().await);
    let (_, key) = ApiKey::create_for_user(&*db, 7, "legacy", None).await.expect("create key");
    let middleware = ApiKeyMiddleware::new(db).allow_query_param();

    assert_eq!(
        middleware.authenticate(&mut request_with_query(&key)).await.expect("query auth"),
        7
    );
}
