//! The provider's storage, introspection, revocation and refresh.

#![cfg(feature = "oauth2")]

use std::sync::Arc;
use std::time::Duration;
use toxi_auth::oauth2::provider::ClientConfig;
use toxi_auth::oauth2::{
    AuthorizationRequest, InMemoryOAuth2Store, OAuth2Provider, OAuth2Store, TokenRequest,
};
use toxi_auth::AuthError;

const CB: &str = "https://partner.example.com/cb";

async fn provider_with(store: Arc<dyn OAuth2Store>) -> OAuth2Provider {
    let provider = OAuth2Provider::with_store(store)
        .access_token_ttl(Duration::from_secs(600))
        .refresh_token_ttl(Duration::from_secs(86_400));
    for id in ["partner", "other"] {
        provider
            .register_client(ClientConfig {
                client_id: id.into(),
                client_secret: format!("{id}-secret"),
                redirect_uris: vec![CB.into()],
            })
            .await
            .unwrap();
    }
    provider
}

fn auth_request(scope: Option<&str>) -> AuthorizationRequest {
    AuthorizationRequest {
        client_id: "partner".into(),
        redirect_uri: CB.into(),
        response_type: "code".into(),
        scope: scope.map(str::to_string),
        state: None,
        code_challenge: None,
        code_challenge_method: None,
    }
}

fn token_request(grant: &str, code: Option<String>, refresh: Option<String>) -> TokenRequest {
    TokenRequest {
        grant_type: grant.into(),
        code,
        redirect_uri: Some(CB.into()),
        client_id: "partner".into(),
        client_secret: "partner-secret".into(),
        code_verifier: None,
        refresh_token: refresh,
    }
}

#[tokio::test]
async fn issued_tokens_introspect_refresh_and_revoke() {
    let store = Arc::new(InMemoryOAuth2Store::new());
    let provider = provider_with(store.clone()).await;

    let code = provider.authorize(auth_request(Some("read write")), "user-1".into()).await.unwrap();
    let issued = provider
        .token(token_request("authorization_code", Some(code), None))
        .await
        .unwrap();
    assert_eq!(issued.expires_in, 600);
    assert_eq!(issued.scope.as_deref(), Some("read write"));

    let info = provider.introspect(&issued.access_token).await.unwrap();
    assert!(info.active);
    assert_eq!(info.sub.as_deref(), Some("user-1"));
    assert_eq!(info.client_id.as_deref(), Some("partner"));
    assert_eq!(info.scope.as_deref(), Some("read write"));
    assert_eq!(info.token_type.as_deref(), Some("access_token"));
    assert!(info.exp.is_some());
    // a refresh token is not an access token
    let refresh = issued.refresh_token.clone().unwrap();
    assert_eq!(provider.introspect(&refresh).await.unwrap().token_type.as_deref(), Some("refresh_token"));
    assert!(!provider.introspect("made-up").await.unwrap().active);

    // a second provider over the same store sees the same tokens
    let twin = OAuth2Provider::with_store(store.clone());
    assert!(twin.introspect(&issued.access_token).await.unwrap().active);

    // refresh rotates both tokens
    let renewed = provider
        .token(token_request("refresh_token", None, Some(refresh.clone())))
        .await
        .unwrap();
    assert_ne!(renewed.access_token, issued.access_token);
    assert!(!provider.introspect(&issued.access_token).await.unwrap().active);
    assert!(matches!(
        provider.refresh(token_request("refresh_token", None, Some(refresh))).await,
        Err(AuthError::InvalidToken)
    ));
    assert_eq!(provider.introspect(&renewed.access_token).await.unwrap().sub.as_deref(), Some("user-1"));

    // another client cannot refresh or revoke it
    let mut stolen = token_request("refresh_token", None, renewed.refresh_token.clone());
    stolen.client_id = "other".into();
    stolen.client_secret = "other-secret".into();
    assert!(provider.refresh(stolen).await.is_err());
    provider.revoke(&renewed.access_token, "other", "other-secret").await.unwrap();
    assert!(provider.introspect(&renewed.access_token).await.unwrap().active);
    assert!(provider.revoke(&renewed.access_token, "partner", "wrong").await.is_err());

    // revoking either token ends the grant
    provider.revoke(renewed.refresh_token.as_deref().unwrap(), "partner", "partner-secret").await.unwrap();
    assert!(!provider.introspect(&renewed.access_token).await.unwrap().active);
    // unknown tokens revoke quietly
    provider.revoke("made-up", "partner", "partner-secret").await.unwrap();
}

#[tokio::test]
async fn expired_access_tokens_are_inactive() {
    let provider = OAuth2Provider::new().access_token_ttl(Duration::from_secs(0));
    provider
        .register_client(ClientConfig {
            client_id: "partner".into(),
            client_secret: "partner-secret".into(),
            redirect_uris: vec![CB.into()],
        })
        .await
        .unwrap();
    let code = provider.authorize(auth_request(None), "u".into()).await.unwrap();
    let issued = provider.exchange_code(token_request("authorization_code", Some(code), None)).await.unwrap();
    assert!(!provider.introspect(&issued.access_token).await.unwrap().active);
}

#[tokio::test]
async fn the_store_never_sees_raw_tokens() {
    let store = Arc::new(InMemoryOAuth2Store::new());
    let provider = provider_with(store.clone()).await;
    let code = provider.authorize(auth_request(None), "u".into()).await.unwrap();
    assert!(store.take_code(&code).await.unwrap().is_none(), "codes are stored hashed");
    let code = provider.authorize(auth_request(None), "u".into()).await.unwrap();
    let issued = provider.exchange_code(token_request("authorization_code", Some(code), None)).await.unwrap();
    assert!(store.token_by_access(&issued.access_token).await.unwrap().is_none());
}

#[tokio::test]
async fn unknown_grant_types_are_refused() {
    let provider = provider_with(Arc::new(InMemoryOAuth2Store::new())).await;
    assert!(provider.token(token_request("password", None, None)).await.is_err());
}
