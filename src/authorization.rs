use std::sync::Arc;

use toxi_core::{Error, Result as ToxiResult, ToxiRequest};

use crate::store::RoleStore;

#[cfg(feature = "database")]
pub use crate::authorization_service::AuthorizationService;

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
/// use toxi_auth::{Granted, RequireRole, RoleStore};
/// use toxi_core::{Result as ToxiResult, ToxiRequest};
///
/// # async fn example(req: &ToxiRequest, roles: impl RoleStore + 'static) -> ToxiResult<()> {
/// let guard = RequireRole::new("admin", roles);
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
    store: Arc<dyn RoleStore>,
}

impl RequireRole {
    /// Create a role guard that checks the named role.
    ///
    /// `store` is any [`RoleStore`]: a toxi-db `Arc<dyn Database>` or
    /// `DbPool`, or your own type over another ORM.
    pub fn new(role_name: impl Into<String>, store: impl RoleStore + 'static) -> Self {
        Self {
            role_name: role_name.into(),
            store: Arc::new(store),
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

        let held = self.store.has_role(*user_id, &self.role_name).await
            .map_err(store_failed)?;
        Ok(Granted(held))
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
    store: Arc<dyn RoleStore>,
}

impl RequirePermission {
    /// Create a permission guard that checks the named permission.
    ///
    /// `store` is any [`RoleStore`], as for [`RequireRole::new`].
    pub fn new(permission_name: impl Into<String>, store: impl RoleStore + 'static) -> Self {
        Self {
            permission_name: permission_name.into(),
            store: Arc::new(store),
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
        
        let held = self.store.has_permission(*user_id, &self.permission_name).await
            .map_err(store_failed)?;
        Ok(Granted(held))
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


// The cause is logged, never sent to the client.
fn store_failed(e: crate::store::StoreError) -> Error {
    log::error!("role store: {e}");
    Error::InternalServerError("Database error".to_string())
}
