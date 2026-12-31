use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// The rules a token is checked against, from `jsonwebtoken`. Start from
/// [`JwtManager::validation`] and change what you need.
pub use jsonwebtoken::{Algorithm, Validation};
use std::time::{SystemTime, UNIX_EPOCH};
use crate::Result;

/// JWT Claims structure
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,  // Subject (user ID)
    pub exp: usize,   // Expiration time
    pub iat: usize,   // Issued at
    pub nbf: usize,   // Not before
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
}

impl Claims {
    /// Create new claims for the given user expiring in `expiry_secs`.
    pub fn new(user_id: String, expiry_secs: u64) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize;

        Self {
            sub: user_id,
            exp: now + expiry_secs as usize,
            iat: now,
            nbf: now,
            roles: None,
            permissions: None,
        }
    }

    /// Attach roles to the claims.
    pub fn with_roles(mut self, roles: Vec<String>) -> Self {
        self.roles = Some(roles);
        self
    }

    /// Attach permissions to the claims.
    pub fn with_permissions(mut self, permissions: Vec<String>) -> Self {
        self.permissions = Some(permissions);
        self
    }

    /// Check whether the claims include the given role.
    pub fn has_role(&self, role: &str) -> bool {
        self.roles
            .as_ref()
            .map(|roles| roles.iter().any(|r| r == role))
            .unwrap_or(false)
    }

    /// Check whether the claims include the given permission.
    pub fn has_permission(&self, permission: &str) -> bool {
        self.permissions
            .as_ref()
            .map(|perms| perms.iter().any(|p| p == permission))
            .unwrap_or(false)
    }
}

/// JWT Manager for creating and verifying tokens.
///
/// Encoding and decoding keys with the validation policy are derived once
/// at construction. Deriving them per call repeats HMAC setup and
/// validation allocation on every authenticated request.
pub struct JwtManager {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    validation: Validation,
}

impl JwtManager {
    /// Create a new `JwtManager` with the given signing secret.
    pub fn new(secret: String) -> Self {
        Self {
            encoding_key: EncodingKey::from_secret(secret.as_bytes()),
            decoding_key: DecodingKey::from_secret(secret.as_bytes()),
            validation: Validation::default(),
        }
    }

    /// Generate a signed JWT from the given claims.
    pub fn generate_token<T: Serialize>(&self, claims: &T) -> Result<String> {
        let token = encode(&Header::default(), claims, &self.encoding_key)?;
        Ok(token)
    }

    /// Verify a signed JWT and return its claims.
    ///
    /// Decodes into [`Claims`] (`sub`, `exp`, `iat` and `nbf` required)
    /// under the default rules. For tokens shaped differently, use
    /// [`verify_as`](Self::verify_as).
    pub fn verify(&self, token: &str) -> Result<Claims> {
        let token_data = decode::<Claims>(token, &self.decoding_key, &self.validation)?;
        Ok(token_data.claims)
    }

    /// The rules [`verify`](Self::verify) uses: HS256, signature checked,
    /// `exp` required and checked. A copy, to adjust and pass to
    /// [`verify_as`](Self::verify_as).
    pub fn validation(&self) -> Validation {
        self.validation.clone()
    }

    /// Verify a signed JWT against your own rules and decode it into your
    /// own claims type.
    ///
    /// The signature is always checked. Everything else is up to
    /// `validation`: required claims, expiry, leeway, audience, issuer.
    ///
    /// ```rust
    /// use serde::{Deserialize, Serialize};
    /// use toxi_auth::JwtManager;
    ///
    /// // A token another service issues: `id` instead of `sub`, no `exp`.
    /// #[derive(Serialize, Deserialize)]
    /// struct ServiceClaims {
    ///     id: String,
    /// }
    ///
    /// let jwt = JwtManager::new("secret".into());
    /// let token = jwt.generate_token(&ServiceClaims { id: "svc-1".into() }).unwrap();
    ///
    /// let mut rules = jwt.validation();
    /// rules.required_spec_claims.clear(); // nothing is required
    /// rules.validate_exp = false;         // and no expiry is checked
    ///
    /// let claims: ServiceClaims = jwt.verify_as(&token, &rules).unwrap();
    /// assert_eq!(claims.id, "svc-1");
    /// ```
    pub fn verify_as<C: DeserializeOwned>(&self, token: &str, validation: &Validation) -> Result<C> {
        Ok(decode::<C>(token, &self.decoding_key, validation)?.claims)
    }
}

/// Create a JWT token
pub fn create_token(user_id: String, secret: &str, expiry_secs: u64) -> Result<String> {
    let claims = Claims::new(user_id, expiry_secs);
    let jwt = JwtManager::new(secret.to_string());
    jwt.generate_token(&claims)
}

/// Verify a JWT token
pub fn verify_token(token: &str, secret: &str) -> Result<Claims> {
    let jwt = JwtManager::new(secret.to_string());
    jwt.verify(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_and_verify_token() {
        let secret = "test_secret_key";
        let user_id = "user123";
        
        let token = create_token(user_id.to_string(), secret, 3600).unwrap();
        let claims = verify_token(&token, secret).unwrap();
        
        assert_eq!(claims.sub, user_id);
    }

    #[test]
    fn test_claims_with_roles() {
        let claims = Claims::new("user123".to_string(), 3600)
            .with_roles(vec!["admin".to_string(), "user".to_string()]);
        
        assert!(claims.has_role("admin"));
        assert!(claims.has_role("user"));
        assert!(!claims.has_role("guest"));
    }
}
