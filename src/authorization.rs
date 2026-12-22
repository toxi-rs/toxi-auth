use toxi_core::{ToxiRequest, Result as ToxiResult, Error};
use toxi_db::Database;
use toxi_db::sqlx::Row;
use std::sync::Arc;
use crate::rbac::{Role, Permission};

/// A guard's answer: whether the subject holds what was asked for.
///
/// Returned by [`RequireRole::check`] and [`RequirePermission::check`]
/// instead of a bare `bool`, so that the answer cannot be computed and
/// then silently dropped.
///
/// `#[must_use]` on a function marks the value it returns, which for a
/// `ToxiResult<bool>` is the `Result`. `guard.check(&req).await?;` uses
/// that `Result`, because `?` consumes it, and what `?` yields is a bare
/// `bool`, which is not must-use. So the line reads like a check, compiles
/// without a warning, and enforces nothing. The attribute lives on this
/// type instead, where it survives the `?`.
///
/// ```rust
/// use std::sync::Arc;
/// use toxi_auth::{Granted, RequireRole};
/// use toxi_core::{Result as ToxiResult, ToxiRequest};
/// use toxi_db::Database;
///
/// # async fn example(req: &ToxiRequest, db: Arc<dyn Database>) -> ToxiResult<()> {
/// let guard = RequireRole::new("admin", db);
///
/// // Refusing the request: this is the whole check.
/// guard.require(req).await?;
///
/// // Branching on the answer instead.
/// let granted: Granted = guard.check(req).await?;
/// if granted.granted() {
///     // ...
/// }
///
/// // Or by conversion.
/// let allowed: bool = guard.check(req).await?.into();
/// # let _ = allowed;
/// # Ok(())
/// # }
/// ```
#[must_use = "this only reports whether it is held; use require() to refuse the request"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Granted(bool);

impl Granted {
    /// True when the subject holds it.
    pub fn granted(self) -> bool {
        self.0
    }
}

impl From<Granted> for bool {
    fn from(g: Granted) -> Self {
        g.0
    }
}

/// Middleware to require a specific role
pub struct RequireRole {
    role_name: String,
    db: Arc<dyn Database>,
}

impl RequireRole {
    /// Create a role guard that checks the named role.
    pub fn new(role_name: impl Into<String>, db: Arc<dyn Database>) -> Self {
        Self {
            role_name: role_name.into(),
            db,
        }
    }
    
    /// Whether the authenticated user has the required role.
    ///
    /// This answers the question, it does not act on the answer.
    /// `guard.check(&req).await?;` compiles and throws away a `false`, which
    /// reads like a check and is not one. Use [`require`](Self::require)
    /// unless you mean to branch on the result yourself.
    pub async fn check(&self, req: &ToxiRequest) -> ToxiResult<Granted> {
        // Get user_id from request extensions (set by auth middleware)
        let user_id = req.extensions()
            .get::<i64>()
            .ok_or_else(|| Error::Unauthorized("User not authenticated".to_string()))?;

        // Check if user has the required role
        let query = toxi_db::query(
            "SELECT 1 FROM roles r
             INNER JOIN user_roles ur ON r.id = ur.role_id
             WHERE ur.user_id = ? AND r.name = ?
             LIMIT 1"
        )
            .bind(*user_id)
            .bind(&self.role_name);

        let row = self.db.fetch_one_sql(query).await
            .map_err(|_| Error::InternalServerError("Database error".to_string()))?;

        Ok(Granted(row.is_some()))
    }

    /// Refuse the request unless the user holds the role.
    ///
    /// `Ok(())` means the role is held. Anything else is an error you should
    /// return, so `guard.require(&req).await?;` is the whole check.
    pub async fn require(&self, req: &ToxiRequest) -> ToxiResult<()> {
        if self.check(req).await?.granted() {
            Ok(())
        } else {
            Err(Error::Forbidden(format!(
                "requires the {} role",
                self.role_name
            )))
        }
    }

}

/// Middleware to require a specific permission
pub struct RequirePermission {
    permission_name: String,
    db: Arc<dyn Database>,
}

impl RequirePermission {
    /// Create a permission guard that checks the named permission.
    pub fn new(permission_name: impl Into<String>, db: Arc<dyn Database>) -> Self {
        Self {
            permission_name: permission_name.into(),
            db,
        }
    }

    /// Whether the authenticated user has the required permission.
    ///
    /// This answers the question, it does not act on the answer. Use
    /// [`require`](Self::require) to refuse a request that lacks it.
    pub async fn check(&self, req: &ToxiRequest) -> ToxiResult<Granted> {
        // Get user_id from request extensions
        let user_id = req.extensions()
            .get::<i64>()
            .ok_or_else(|| Error::Unauthorized("User not authenticated".to_string()))?;
        
        // Check if user has the required permission through any of their roles
        let query = toxi_db::query(
            "SELECT 1 FROM permissions p
             INNER JOIN role_permissions rp ON p.id = rp.permission_id
             INNER JOIN user_roles ur ON rp.role_id = ur.role_id
             WHERE ur.user_id = ? AND p.name = ?
             LIMIT 1"
        )
            .bind(*user_id)
            .bind(&self.permission_name);

        let row = self.db.fetch_one_sql(query).await
            .map_err(|_| Error::InternalServerError("Database error".to_string()))?;

        Ok(Granted(row.is_some()))
    }

    /// Refuse the request unless the user holds the permission.
    ///
    /// `Ok(())` means the permission is held, so
    /// `guard.require(&req).await?;` is the whole check.
    pub async fn require(&self, req: &ToxiRequest) -> ToxiResult<()> {
        if self.check(req).await?.granted() {
            Ok(())
        } else {
            Err(Error::Forbidden(format!(
                "requires the {} permission",
                self.permission_name
            )))
        }
    }

}

/// Utility functions for authorization checks
pub struct AuthorizationService {
    db: Arc<dyn Database>,
}

impl AuthorizationService {
    /// Create a new authorization service backed by the given database.
    pub fn new(db: Arc<dyn Database>) -> Self {
        Self { db }
    }
    
    /// Check if user has a specific role
    pub async fn user_has_role(&self, user_id: i64, role_name: &str) -> toxi_db::Result<bool> {
        let query = toxi_db::query(
            "SELECT COUNT(*) as count FROM user_roles ur
             INNER JOIN roles r ON ur.role_id = r.id
             WHERE ur.user_id = ? AND r.name = ?"
        )
            .bind(user_id)
            .bind(role_name);

        let row = self.db.fetch_one_sql(query).await?;
        Ok(row
            .and_then(|r| r.try_get::<i64, _>("count").ok())
            .unwrap_or(0) > 0)
    }
    
    /// Check if user has a specific permission
    pub async fn user_can(&self, user_id: i64, permission_name: &str) -> toxi_db::Result<bool> {
        let query = toxi_db::query(
            "SELECT COUNT(*) as count FROM permissions p
             INNER JOIN role_permissions rp ON p.id = rp.permission_id
             INNER JOIN user_roles ur ON rp.role_id = ur.role_id
             WHERE ur.user_id = ? AND p.name = ?"
        )
            .bind(user_id)
            .bind(permission_name);

        let row = self.db.fetch_one_sql(query).await?;
        Ok(row
            .and_then(|r| r.try_get::<i64, _>("count").ok())
            .unwrap_or(0) > 0)
    }
    
    /// Get all roles for a user
    pub async fn user_roles(&self, user_id: i64) -> toxi_db::Result<Vec<Role>> {
        use toxi_db::sqlx::FromRow;
        
        let query = toxi_db::query(
            "SELECT r.* FROM roles r
             INNER JOIN user_roles ur ON r.id = ur.role_id
             WHERE ur.user_id = ?"
        )
            .bind(user_id);

        let rows = self.db.fetch_all_sql(query).await?;
        let mut roles = Vec::new();
        
        for row in rows {
            roles.push(Role::from_row(&row)?);
        }
        
        Ok(roles)
    }
    
    /// Get all permissions for a user (through their roles)
    pub async fn user_permissions(&self, user_id: i64) -> toxi_db::Result<Vec<Permission>> {
        use toxi_db::sqlx::FromRow;
        
        let query = toxi_db::query(
            "SELECT DISTINCT p.* FROM permissions p
             INNER JOIN role_permissions rp ON p.id = rp.permission_id
             INNER JOIN user_roles ur ON rp.role_id = ur.role_id
             WHERE ur.user_id = ?"
        )
            .bind(user_id);

        let rows = self.db.fetch_all_sql(query).await?;
        let mut permissions = Vec::new();
        
        for row in rows {
            permissions.push(Permission::from_row(&row)?);
        }
        
        Ok(permissions)
    }
    
    /// Assign role to user
    pub async fn assign_role(&self, user_id: i64, role_id: i64) -> toxi_db::Result<()> {
        // Use SELECT before INSERT for backend portability.
        let exists_query = toxi_db::query(
            "SELECT 1 FROM user_roles WHERE user_id = ? AND role_id = ? LIMIT 1"
        )
            .bind(user_id)
            .bind(role_id);

        if self.db.fetch_one_sql(exists_query).await?.is_none() {
            let insert_query = toxi_db::query(
                "INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)"
            )
                .bind(user_id)
                .bind(role_id);
            self.db.execute_sql(insert_query).await?;
        }
        Ok(())
    }
    
    /// Remove role from user
    pub async fn remove_role(&self, user_id: i64, role_id: i64) -> toxi_db::Result<()> {
        let query = toxi_db::query(
            "DELETE FROM user_roles WHERE user_id = ? AND role_id = ?"
        )
            .bind(user_id)
            .bind(role_id);
        self.db.execute_sql(query).await?;
        Ok(())
    }
}
