//! The guard contract: `require` refuses, `check` answers, and the answer
//! comes back in a type that cannot be dropped by a `?`.

// The guards it exercises are behind `database`.
#![cfg(feature = "database")]

use std::sync::Arc;

use toxi_auth::{Granted, RequirePermission, RequireRole};
use toxi_core::{Error, ToxiRequest};
use toxi_db::Database;

/// The four tables the guards read, with one admin role carrying one
/// permission.
async fn db() -> Arc<dyn Database> {
    let db = toxi_db::DbPool::connect("sqlite::memory:").await.expect("connect");
    for ddl in [
        "CREATE TABLE roles (id INTEGER PRIMARY KEY, name VARCHAR(50) NOT NULL, \
         description TEXT, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)",
        "CREATE TABLE permissions (id INTEGER PRIMARY KEY, name VARCHAR(100) NOT NULL, \
         resource VARCHAR(50) NOT NULL, action VARCHAR(50) NOT NULL, description TEXT, \
         created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)",
        "CREATE TABLE user_roles (user_id INTEGER NOT NULL, role_id INTEGER NOT NULL)",
        "CREATE TABLE role_permissions (role_id INTEGER NOT NULL, permission_id INTEGER NOT NULL)",
        "INSERT INTO roles (id, name) VALUES (1, 'admin')",
        "INSERT INTO permissions (id, name, resource, action) VALUES (1, 'posts.delete', 'posts', 'delete')",
        "INSERT INTO role_permissions (role_id, permission_id) VALUES (1, 1)",
        "INSERT INTO user_roles (user_id, role_id) VALUES (7, 1)",
    ] {
        db.execute(ddl).await.expect(ddl);
    }
    Arc::new(db)
}

/// What the JWT, session and API key middleware all leave behind.
fn request_for(user_id: i64) -> ToxiRequest {
    let mut req = ToxiRequest::new(Default::default());
    req.extensions_mut().insert(user_id);
    req
}

fn anonymous() -> ToxiRequest {
    ToxiRequest::new(Default::default())
}

#[tokio::test]
async fn require_passes_the_holder_and_refuses_everyone_else() {
    let db = db().await;
    let guard = RequireRole::new("admin", db);

    guard.require(&request_for(7)).await.expect("user 7 is an admin");

    match guard.require(&request_for(8)).await {
        Err(Error::Forbidden(message)) => assert!(message.contains("admin"), "{message}"),
        other => panic!("expected a 403 naming the role, got {other:?}"),
    }
}

#[tokio::test]
async fn check_answers_rather_than_refusing() {
    let db = db().await;
    let guard = RequireRole::new("admin", db);

    let held: Granted = guard.check(&request_for(7)).await.expect("query");
    let not_held: Granted = guard.check(&request_for(8)).await.expect("query");

    assert!(held.granted());
    assert!(!not_held.granted());

    // Both ways out of the wrapper agree.
    assert!(bool::from(held));
    assert_eq!(bool::from(not_held), not_held.granted());
}

#[tokio::test]
async fn a_permission_reaches_a_user_through_their_role() {
    let db = db().await;
    let guard = RequirePermission::new("posts.delete", db.clone());

    guard.require(&request_for(7)).await.expect("admin may delete posts");
    assert!(!guard.check(&request_for(8)).await.expect("query").granted());

    // A permission nobody holds.
    let absent = RequirePermission::new("posts.publish", db);
    assert!(!absent.check(&request_for(7)).await.expect("query").granted());
}

#[tokio::test]
async fn a_request_with_no_user_is_unauthorized_not_forbidden() {
    let db = db().await;

    match RequireRole::new("admin", db.clone()).require(&anonymous()).await {
        Err(Error::Unauthorized(_)) => {}
        other => panic!("expected 401, got {other:?}"),
    }
    match RequirePermission::new("posts.delete", db).check(&anonymous()).await {
        Err(Error::Unauthorized(_)) => {}
        other => panic!("expected 401, got {other:?}"),
    }
}

/// `Granted` is the answer, not the enforcement. This is the shape that
/// used to compile as a `bool` and check nothing, and it is why the
/// wrapper carries `#[must_use]`.
#[tokio::test]
async fn the_answer_has_to_be_looked_at() {
    let db = db().await;
    let guard = RequireRole::new("admin", db);

    let answer = guard.check(&request_for(8)).await.expect("query");
    assert!(!answer.granted(), "user 8 holds no roles");

    // Reading it is what the caller owes; refusing is require()'s job.
    assert!(guard.require(&request_for(8)).await.is_err());
}
