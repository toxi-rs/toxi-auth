//! # Toxi Auth
//!
//! Identity and Access Management for Toxi applications.
//!
//! Provides JWT token management, password hashing (Argon2id), role-based
//! access control (RBAC), session management, OAuth2 integration, API key
//! authentication, and middleware for protecting routes.
//!
//! ## Components
//!
//! | Module        | Description                                      |
//! |---------------|--------------------------------------------------|
//! | `hasher`      | Argon2id password hashing and verification        |
//! | `jwt`         | JWT creation, verification, and claims management |
//! | `middleware`   | Auth middleware for validating tokens in requests  |
//! | `rbac`        | Role and permission models for access control     |
//! | `session`     | Session types and storage backends                |
//! | `oauth2`      | OAuth2 provider integration                       |
//! | `api_key`     | API key generation and validation                 |
//! | `authorization` | Fine-grained authorization helpers              |
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use toxi_auth::{create_token, verify_token};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let secret = "secret-key";
//! let token = create_token("user-123".to_string(), secret, 3600)?;
//! let claims = verify_token(&token, secret)?;
//! assert_eq!(claims.sub, "user-123");
//! # Ok(())
//! # }
//! ```
//!
//! `JwtManager` is the same thing with the secret and expiry held for
//! you, for when a request path mints more than one token.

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
pub use security::{email_verification, password_reset, two_factor};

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
