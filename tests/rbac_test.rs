// Roles and permissions are behind `database`, and so is this file.
#![cfg(feature = "database")]

use toxi_db::Database;
use toxi_auth::{Role, Permission, AuthorizationService};
use std::sync::Arc;

#[tokio::test]
async fn test_role_creation() {
    let role = Role {
        id: 1,
        name: "admin".to_string(),
        description: Some("Administrator role".to_string()),
        created_at: 1234567890,
        updated_at: 1234567890,
    };
    
    assert_eq!(role.name, "admin");
    assert_eq!(role.id, 1);
}

#[tokio::test]
async fn test_permission_creation() {
    let permission = Permission {
        id: 1,
        name: "users.create".to_string(),
        resource: "users".to_string(),
        action: "create".to_string(),
        description: Some("Create users".to_string()),
        created_at: 1234567890,
        updated_at: 1234567890,
    };
    
    assert_eq!(permission.name, "users.create");
    assert!(permission.matches("users", "create"));
    assert!(!permission.matches("posts", "create"));
}

/// A real SQLite database with the tables the authorization queries expect.
async fn authz_db() -> toxi_db::DbPool {
    let db = toxi_db::DbPool::connect("sqlite::memory:").await.expect("connect");
    for ddl in [
        "CREATE TABLE roles (id INTEGER PRIMARY KEY, name VARCHAR(50) NOT NULL, \
         description TEXT, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)",
        "CREATE TABLE permissions (id INTEGER PRIMARY KEY, name VARCHAR(100) NOT NULL, \
         resource VARCHAR(50) NOT NULL, action VARCHAR(50) NOT NULL, description TEXT, \
         created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)",
        "CREATE TABLE user_roles (user_id INTEGER NOT NULL, role_id INTEGER NOT NULL)",
        "CREATE TABLE role_permissions (role_id INTEGER NOT NULL, permission_id INTEGER NOT NULL)",
        "INSERT INTO roles (id, name, description) VALUES (1, 'admin', 'can do anything')",
        "INSERT INTO roles (id, name, description) VALUES (2, 'reader', NULL)",
        "INSERT INTO permissions (id, name, resource, action) VALUES (1, 'users.create', 'users', 'create')",
        "INSERT INTO role_permissions (role_id, permission_id) VALUES (1, 1)",
    ] {
        db.execute(ddl).await.expect(ddl);
    }
    db
}

#[tokio::test]
async fn a_user_has_only_the_roles_assigned_to_them() {
    let service = AuthorizationService::new(Arc::new(authz_db().await));

    assert!(!service.user_has_role(7, "admin").await.unwrap());
    service.assign_role(7, 1).await.unwrap();
    assert!(service.user_has_role(7, "admin").await.unwrap());
    assert!(!service.user_has_role(7, "reader").await.unwrap());
    assert!(!service.user_has_role(8, "admin").await.unwrap(), "someone else's role");
}

#[tokio::test]
async fn assigning_the_same_role_twice_changes_nothing() {
    let service = AuthorizationService::new(Arc::new(authz_db().await));

    service.assign_role(7, 1).await.unwrap();
    service.assign_role(7, 1).await.unwrap();

    let roles = service.user_roles(7).await.unwrap();
    assert_eq!(roles.len(), 1, "expected one row, got {roles:?}");
}

#[tokio::test]
async fn a_permission_arrives_through_a_role() {
    let service = AuthorizationService::new(Arc::new(authz_db().await));

    assert!(!service.user_can(7, "users.create").await.unwrap());
    service.assign_role(7, 1).await.unwrap();
    assert!(service.user_can(7, "users.create").await.unwrap());
    assert!(!service.user_can(7, "users.delete").await.unwrap(), "no such permission");

    let permissions = service.user_permissions(7).await.unwrap();
    assert_eq!(permissions.len(), 1);
    assert_eq!(permissions[0].name, "users.create");
}

#[tokio::test]
async fn removing_a_role_takes_its_permissions_with_it() {
    let service = AuthorizationService::new(Arc::new(authz_db().await));

    service.assign_role(7, 1).await.unwrap();
    assert!(service.user_can(7, "users.create").await.unwrap());

    service.remove_role(7, 1).await.unwrap();
    assert!(!service.user_has_role(7, "admin").await.unwrap());
    assert!(!service.user_can(7, "users.create").await.unwrap());
    assert!(service.user_roles(7).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_role_without_a_description_still_loads() {
    let service = AuthorizationService::new(Arc::new(authz_db().await));
    service.assign_role(7, 2).await.unwrap();

    let roles = service.user_roles(7).await.unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].name, "reader");
    assert!(roles[0].description.is_none());
}
