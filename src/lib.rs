//! # Toxi Auth
//!
//! Authentication and authorization: Argon2id password hashing, JWTs,
//! sessions, API keys, TOTP two-factor, role and permission guards backed
//! by the database, and OAuth2 on both sides.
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
//! | [`authorization`] | `RequireRole`, `RequirePermission`, [`Granted`] | `database` |
//! | [`api_key`], [`api_key_middleware`] | API keys | `database` |
//! | [`oauth2`] | OAuth2 client and provider | `oauth2` |
//!
//! All three features are on by default here. Through the facade the
//! names differ: `auth` takes this crate with no default features,
//! `database` adds the database half, and OAuth2 and the Redis session
//! store are `auth-oauth2` and `auth-redis`. See `docs/features.md`.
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
//! Keep the [`JwtManager`]: it derives the keys and the validation policy
//! once. The free [`create_token`] and [`verify_token`] build a whole
//! manager per call.
//!
//! Take the secret from the environment, not a literal. `toxi-config`
//! reads `toxi.toml`, `.env` and the OS environment into one `Config`, and
//! a value in the file can name a variable rather than hold one, as
//! `$NAME`, `${NAME}` or `${NAME:-default}`, so the shape of the
//! configuration stays in the repository and the secret stays on the host.
//!
//! ## Guarding a route
//!
//! Call `require()`, which refuses the request, rather than `check()`,
//! which hands you the answer:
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
//! `check()` returns [`Granted`] rather than a bool, so the answer cannot
//! be dropped by a `?`. See [`authorization`].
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

// These read roles, permissions and keys out of a database, so they are
// behind `database`. JWT, sessions, OAuth2 and password hashing are not.
/// Authorization middleware and service for role/permission checks.
#[cfg(feature = "database")]
pub mod authorization;
/// Re-exports from the `authorization` module.
#[cfg(feature = "database")]
pub use authorization::{RequireRole, RequirePermission, AuthorizationService, Granted};

/// API key generation, hashing, and verification.
#[cfg(feature = "database")]
pub mod api_key;
/// Middleware to authenticate requests via API keys.
#[cfg(feature = "database")]
pub mod api_key_middleware;
/// Re-export of the `ApiKey` type.
#[cfg(feature = "database")]
pub use api_key::ApiKey;
/// Re-export of the `ApiKeyMiddleware` type.
#[cfg(feature = "database")]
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
