use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use crate::{AuthError, Result};
use crate::oauth2::grants::AuthorizationCodeGrant;
use crate::oauth2::store::{now, token_hash, InMemoryOAuth2Store, IssuedCode, OAuth2Store};
use base64::Engine;

/// Authorization request
#[derive(Debug, Clone, Deserialize)]
pub struct AuthorizationRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

/// Token request
#[derive(Debug, Clone, Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: String,
    pub client_secret: String,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
}

/// Token response
#[derive(Debug, Clone, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// OAuth2 authorization server: register clients, issue codes, redeem
/// them for tokens, and introspect, refresh and revoke those tokens.
///
/// Clients, codes and tokens live in an [`OAuth2Store`]. [`new`](Self::new)
/// keeps them in memory; [`with_store`](Self::with_store) takes your own.
pub struct OAuth2Provider {
    pub(super) store: Arc<dyn OAuth2Store>,
    pub(super) code_ttl: Duration,
    pub(super) access_ttl: Duration,
    pub(super) refresh_ttl: Duration,
}

/// Configuration for an OAuth2 client registered with the provider.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uris: Vec<String>,
}

impl OAuth2Provider {
    /// Create a new `OAuth2Provider` with no registered clients, keeping
    /// everything in memory.
    pub fn new() -> Self {
        Self::with_store(Arc::new(InMemoryOAuth2Store::new()))
    }

    /// A provider over your own storage, so tokens survive a restart and
    /// every instance sees the same ones.
    pub fn with_store(store: Arc<dyn OAuth2Store>) -> Self {
        Self {
            store,
            code_ttl: Duration::from_secs(600),
            access_ttl: Duration::from_secs(3600),
            refresh_ttl: Duration::from_secs(30 * 24 * 3600),
        }
    }

    /// How long an access token lives. One hour by default.
    pub fn access_token_ttl(mut self, ttl: Duration) -> Self {
        self.access_ttl = ttl;
        self
    }

    /// How long a refresh token lives. 30 days by default.
    pub fn refresh_token_ttl(mut self, ttl: Duration) -> Self {
        self.refresh_ttl = ttl;
        self
    }

    /// How long an authorization code can wait to be redeemed. Ten
    /// minutes by default.
    pub fn code_ttl(mut self, ttl: Duration) -> Self {
        self.code_ttl = ttl;
        self
    }

    /// Register a client
    pub async fn register_client(&self, config: ClientConfig) -> Result<()> {
        self.store.put_client(config).await
    }

    /// The registered client, if the secret matches (constant time).
    pub(super) async fn authenticate_client(&self, client_id: &str, secret: &str) -> Result<ClientConfig> {
        let client = self
            .store
            .get_client(client_id)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;
        if !secrets_match(&client.client_secret, secret) {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(client)
    }

    /// Handle an authorization request for a user who approved it, and
    /// return the code to send back to the client.
    pub async fn authorize(&self, req: AuthorizationRequest, user_id: String) -> Result<String> {
        let client = self
            .store
            .get_client(&req.client_id)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        if !client.redirect_uris.contains(&req.redirect_uri) {
            return Err(AuthError::InvalidCredentials);
        }

        let mut grant = AuthorizationCodeGrant::new(
            req.client_id.clone(),
            req.redirect_uri.clone(),
            self.code_ttl.as_secs(),
        );
        if let Some(challenge) = req.code_challenge {
            grant = grant.with_pkce(challenge);
        }

        self.store
            .put_code(IssuedCode {
                code_hash: token_hash(&grant.code),
                client_id: grant.client_id,
                redirect_uri: grant.redirect_uri,
                user_id,
                scope: req.scope,
                code_challenge: grant.code_challenge,
                expires_at: grant.expires_at,
            })
            .await?;
        Ok(grant.code)
    }

    /// Exchange authorization code for access token
    pub async fn exchange_code(&self, req: TokenRequest) -> Result<TokenResponse> {
        let code = req.code.ok_or(AuthError::InvalidToken)?;

        // taken out, so a code works once whatever happens next
        let grant = self
            .store
            .take_code(&token_hash(&code))
            .await?
            .ok_or(AuthError::InvalidToken)?;

        self.authenticate_client(&req.client_id, &req.client_secret).await?;

        // RFC 6749 4.1.3: the code belongs to the client it was issued to.
        if grant.client_id != req.client_id {
            return Err(AuthError::InvalidCredentials);
        }

        if let Some(redirect_uri) = req.redirect_uri {
            if grant.redirect_uri != redirect_uri {
                return Err(AuthError::InvalidCredentials);
            }
        }

        if now() >= grant.expires_at {
            return Err(AuthError::TokenExpired);
        }

        if let Some(challenge) = &grant.code_challenge {
            let verifier = req.code_verifier.ok_or(AuthError::InvalidToken)?;
            use sha2::{Digest, Sha256};
            let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(verifier.as_bytes()));
            if &computed != challenge {
                return Err(AuthError::InvalidToken);
            }
        }

        self.issue(grant.client_id, grant.user_id, grant.scope).await
    }
}

impl Default for OAuth2Provider {
    fn default() -> Self {
        Self::new()
    }
}

/// Compare secrets without leaking where they diverge. Length is compared
/// in the clear; that much is not useful the way a matching prefix is.
pub(super) fn secrets_match(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod secret_comparison {
    use super::secrets_match;

    #[test]
    fn it_matches_only_the_same_secret() {
        assert!(secrets_match("s3cret", "s3cret"));
        assert!(!secrets_match("s3cret", "s3crew"));
        assert!(!secrets_match("s3cret", "s3cre"));
        assert!(!secrets_match("", "x"));
        assert!(secrets_match("", ""));
    }
}
