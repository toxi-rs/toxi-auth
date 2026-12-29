//! # Toxi Auth
//!
//! Authentication and authorization for Toxi: password hashing, JWTs,
//! sessions, API keys, TOTP two-factor, role and permission guards, and
//! OAuth2 as a client or a provider.
//!
//! ## Modules
//!
//! | Module | Holds | Feature |
//! |---|---|---|
//! | [`hasher`] | Argon2id hashing and verification | always |
//! | [`jwt`] | `Claims`, `JwtManager`, token creation and checking | always |
//! | [`middleware`] | JWT bearer-token middleware | always |
//! | [`rbac`] | the `Role` and `Permission` types | always |
//! | [`session`] | sessions and their stores | always; Redis store behind `redis` |
//! | [`session_middleware`] | the session cookie layer | always |
//! | [`security`] | email verification, password reset, TOTP, [`TotpCipher`] | always; the stores behind `database` |
//! | [`store`] | [`RoleStore`], [`ApiKeyStore`]: what the guards read from | always; toxi-db impls behind `database` |
//! | [`authorization`] | `RequireRole`, `RequirePermission`, [`Granted`] | always; `AuthorizationService` behind `database` |
//! | [`api_key`], [`api_key_middleware`] | API keys | always; the toxi-db helpers behind `database` |
//! | [`oauth2`] | OAuth2 client and provider | `oauth2` |
//!
//! All three features are on by default. Through the `toxi` facade, use
//! `auth`, plus `database` for the database parts, `auth-oauth2` and
//! `auth-redis`. See `docs/features.md`.
//!
//! ## Quick start
//!
//! ```rust
//! use toxi_auth::{Claims, JwtManager};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let secret = std::env::var("JWT_SECRET").unwrap_or_else(|_| "dev-only".to_string());
//! let manager = JwtManager::new(secret);
//!
//! let claims = Claims::new("user-123".to_string(), 3600).with_roles(vec!["admin".to_string()]);
//! let token = manager.generate_token(&claims)?;
//!
//! let back = manager.verify(&token)?;
//! assert_eq!(back.sub, "user-123");
//! assert!(back.has_role("admin"));
//! # Ok(())
//! # }
//! ```
//!
//! Build one [`JwtManager`] and share it. [`create_token`] and
//! [`verify_token`] are shortcuts for scripts and tests.
//!
//! Take the secret from the environment, not a literal. In `toxi.toml` a
//! value can name a variable, as `$NAME`, `${NAME}` or `${NAME:-default}`.
//!
//! ## Guarding a route
//!
//! `require()` refuses the request with a 403 when the user lacks the role:
//!
//! ```rust
//! use std::sync::Arc;
//! use toxi_auth::RequireRole;
//! use toxi_core::{Result as ToxiResult, ToxiRequest};
//! use toxi_db::Database;
//!
//! async fn admin_only(req: &ToxiRequest, db: Arc<dyn Database>) -> ToxiResult<&'static str> {
//!     RequireRole::new("admin", db).require(req).await?;
//!     Ok("ok")
//! }
//! ```
//!
//! To branch instead, `check()` returns [`Granted`]. See [`authorization`].
//!
//! ## Further reading
//!
//! In the repository: `docs/features.md`, `docs/jwt.md`,
//! `docs/authorization.md`, `docs/sessions.md`, `docs/api-keys.md`,
//! `docs/oauth2.md` and `docs/passwords-and-2fa.md`.

/// Password hashing and verification using Argon2id.
pub mod hasher;
/// JSON Web Token (JWT) creation and verification.
pub mod jwt;
/// Auth middleware for validating JWT tokens in HTTP requests.
pub mod middleware;
/// Role-based access control models (roles and permissions).
pub mod rbac;

/// Re-exports from the `hasher` module.
pub use hasher::{PasswordHasher, hash_password, verify_password, verify_password_or_dummy};
/// Re-exports from the `jwt` module.
pub use jwt::{JwtManager, create_token, verify_token, Claims};
/// Re-export of the JWT auth middleware.
pub use middleware::AuthMiddleware;
/// Re-exports from the `rbac` module.
pub use rbac::{Role, Permission};

/// Session types and storage backends.
pub mod session;
/// Tower middleware and layer for session cookie management.
pub mod session_middleware;

/// Re-exports from the `session` module.
pub use session::{Session, SessionStore, InMemorySessionStore, SessionManager};
#[cfg(feature = "redis")]
pub use session::RedisSessionStore;
/// Re-exports from the `session_middleware` module.
pub use session_middleware::{SessionMiddleware, SessionLayer};

/// OAuth2 client and server-side provider implementation.
#[cfg(feature = "oauth2")]
pub mod oauth2;
/// Re-exports from the `oauth2` module.
#[cfg(feature = "oauth2")]
pub use oauth2::{OAuth2Client, OAuth2Config, ProviderConfig, OAuth2Provider};

/// The storage traits the guards and the API key middleware read through.
pub mod store;
pub use store::{ApiKeyStore, RoleStore, StoreError, StoreResult};

/// Role and permission guards.
pub mod authorization;
pub use authorization::{RequireRole, RequirePermission, Granted};
#[cfg(feature = "database")]
mod authorization_service;
#[cfg(feature = "database")]
pub use authorization::AuthorizationService;

/// API key generation, hashing, and verification.
pub mod api_key;
/// Middleware to authenticate requests via API keys.
pub mod api_key_middleware;
/// Re-export of the `ApiKey` type.
pub use api_key::ApiKey;
/// Re-export of the `ApiKeyMiddleware` type.
pub use api_key_middleware::ApiKeyMiddleware;

/// Security utilities: email verification, password reset, and 2FA.
pub mod security;
/// Re-exports from the `security` module.
pub use security::{email_verification, password_reset, two_factor, TotpCipher};

use thiserror::Error;

/// Authentication errors for the toxi-auth crate.
#[derive(Error, Debug)]
pub enum AuthError {
    #[error("Invalid credentials")]
    InvalidCredentials,
    
    #[error("Token expired")]
    TokenExpired,
    
    #[error("Invalid token")]
    InvalidToken,
    
    #[error("Missing authorization header")]
    MissingHeader,
    
    #[error("Permission denied")]
    PermissionDenied,
    
    #[error("Hash error: {0}")]
    HashError(String),

    #[error("Token error: {0}")]
    TokenError(String),
    
    #[error("JWT error: {0}")]
    JwtError(#[from] jsonwebtoken::errors::Error),

    #[error("Invalid two-factor secret: {0}")]
    InvalidSecret(String),
}

/// Crate-level result alias using [`AuthError`].
pub type Result<T> = std::result::Result<T, AuthError>;

// The README and the pages under docs/ are compiled as doctests, so an
// example that stops matching the code fails the build instead of sitting
// there misleading someone. Each page is gated on the features its
// examples need.
#[cfg(doctest)]
mod prose {
    #[doc = include_str!("../docs/features.md")]
    pub struct Features;

    #[doc = include_str!("../docs/jwt.md")]
    pub struct Jwt;

    #[cfg(feature = "redis")]
    #[doc = include_str!("../docs/sessions.md")]
    pub struct Sessions;

    #[cfg(feature = "database")]
    #[doc = include_str!("../docs/passwords-and-2fa.md")]
    pub struct PasswordsAnd2fa;

    #[cfg(feature = "database")]
    #[doc = include_str!("../docs/authorization.md")]
    pub struct Authorization;

    #[cfg(feature = "database")]
    #[doc = include_str!("../docs/api-keys.md")]
    pub struct ApiKeys;

    #[cfg(feature = "oauth2")]
    #[doc = include_str!("../docs/oauth2.md")]
    pub struct OAuth2;

    #[cfg(all(feature = "database", feature = "redis"))]
    #[doc = include_str!("../README.md")]
    pub struct Readme;
}
