//! Issuing, refreshing, introspecting and revoking the provider's tokens.

use serde::Serialize;
use uuid::Uuid;

use super::provider::{OAuth2Provider, TokenRequest, TokenResponse};
use super::store::{now, token_hash, IssuedToken};
use crate::{AuthError, Result};

/// What [`OAuth2Provider::introspect`] knows about a token, shaped like an
/// RFC 7662 response so it can be returned as JSON as it is.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
#[non_exhaustive]
pub struct Introspection {
    /// Whether the token is known, unexpired and not revoked. When it is
    /// `false` the other fields are empty.
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// The user the token was issued for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
    /// Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<u64>,
    /// `access_token` or `refresh_token`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
}

impl OAuth2Provider {
    /// Answer a token request by its `grant_type`: `authorization_code`
    /// or `refresh_token`. Anything else is `AuthError::TokenError`.
    pub async fn token(&self, req: TokenRequest) -> Result<TokenResponse> {
        match req.grant_type.as_str() {
            "authorization_code" => self.exchange_code(req).await,
            "refresh_token" => self.refresh(req).await,
            other => Err(AuthError::TokenError(format!("unsupported grant_type {other:?}"))),
        }
    }

    /// Swap a refresh token for a new access token and a new refresh
    /// token. The old pair stops working.
    ///
    /// The client must authenticate and be the one the token was issued
    /// to. An unknown, revoked or expired refresh token is
    /// `AuthError::InvalidToken`.
    pub async fn refresh(&self, req: TokenRequest) -> Result<TokenResponse> {
        let raw = req.refresh_token.as_deref().ok_or(AuthError::InvalidToken)?;
        self.authenticate_client(&req.client_id, &req.client_secret).await?;
        let old = self
            .store
            .token_by_refresh(&token_hash(raw))
            .await?
            .ok_or(AuthError::InvalidToken)?;
        if old.client_id != req.client_id {
            return Err(AuthError::InvalidToken);
        }
        if old.refresh_expires_at.is_none_or(|at| now() >= at) {
            self.store.delete_token(&old.id).await?;
            return Err(AuthError::InvalidToken);
        }
        self.store.delete_token(&old.id).await?;
        self.issue(old.client_id, old.user_id, old.scope).await
    }

    /// Look a token up, access or refresh. An unknown, expired or revoked
    /// token comes back with `active: false` rather than an error.
    ///
    /// Put the endpoint that calls this behind client authentication:
    /// it tells whoever asks who a token belongs to.
    pub async fn introspect(&self, token: &str) -> Result<Introspection> {
        let hash = token_hash(token);
        let now = now();
        if let Some(t) = self.store.token_by_access(&hash).await? {
            if now < t.access_expires_at {
                return Ok(describe(t.clone(), t.access_expires_at, "access_token"));
            }
        }
        if let Some(t) = self.store.token_by_refresh(&hash).await? {
            if let Some(exp) = t.refresh_expires_at.filter(|exp| now < *exp) {
                return Ok(describe(t, exp, "refresh_token"));
            }
        }
        Ok(Introspection::default())
    }

    /// Revoke a token (RFC 7009). Revoking either the access or the
    /// refresh token ends both.
    ///
    /// The client must authenticate. A token that is unknown, or belongs
    /// to another client, is left alone and still answers `Ok(())`, so the
    /// call reveals nothing about tokens the caller does not own.
    pub async fn revoke(&self, token: &str, client_id: &str, client_secret: &str) -> Result<()> {
        self.authenticate_client(client_id, client_secret).await?;
        let hash = token_hash(token);
        let found = match self.store.token_by_access(&hash).await? {
            Some(t) => Some(t),
            None => self.store.token_by_refresh(&hash).await?,
        };
        if let Some(t) = found.filter(|t| t.client_id == client_id) {
            self.store.delete_token(&t.id).await?;
        }
        Ok(())
    }

    /// Mint a token pair, store its hashes and return the raw values.
    pub(super) async fn issue(
        &self,
        client_id: String,
        user_id: String,
        scope: Option<String>,
    ) -> Result<TokenResponse> {
        let access = random_token();
        let refresh = random_token();
        let issued_at = now();
        self.store
            .put_token(IssuedToken {
                id: Uuid::new_v4().to_string(),
                access_hash: token_hash(&access),
                refresh_hash: Some(token_hash(&refresh)),
                client_id,
                user_id,
                scope: scope.clone(),
                issued_at,
                access_expires_at: issued_at + self.access_ttl.as_secs(),
                refresh_expires_at: Some(issued_at + self.refresh_ttl.as_secs()),
            })
            .await?;
        Ok(TokenResponse {
            access_token: access,
            token_type: "Bearer".to_string(),
            expires_in: self.access_ttl.as_secs(),
            refresh_token: Some(refresh),
            scope,
        })
    }
}

fn describe(t: IssuedToken, exp: u64, kind: &str) -> Introspection {
    Introspection {
        active: true,
        scope: t.scope,
        client_id: Some(t.client_id),
        sub: Some(t.user_id),
        exp: Some(exp),
        iat: Some(t.issued_at),
        token_type: Some(kind.to_string()),
    }
}

/// 256 random bits, URL-safe Base64.
fn random_token() -> String {
    use base64::Engine;
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}
