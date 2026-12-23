use serde::{Deserialize, Serialize};
use url::Url;
use reqwest::Client;
use base64::{Engine as _, engine::general_purpose};
use crate::{AuthError, Result};

/// OAuth2 client configuration
#[derive(Clone, Debug)]
pub struct OAuth2Config {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: Option<String>,
    pub scopes: Vec<String>,
}

/// OAuth2 client
pub struct OAuth2Client {
    config: OAuth2Config,
    http_client: Client,
}

impl OAuth2Client {
    /// Create a new `OAuth2Client` from the given configuration.
    pub fn new(config: OAuth2Config) -> Self {
        Self {
            config,
            // GitHub's API refuses a request with no User-Agent, and
            // reqwest sends none of its own.
            http_client: Client::builder()
                .user_agent(concat!("toxi-auth/", env!("CARGO_PKG_VERSION")))
                .build()
                .unwrap_or_else(|_| Client::new()),
        }
    }

    /// Generate authorization URL with PKCE
    pub fn authorization_url(&self, state: &str, code_challenge: Option<&str>) -> Result<String> {
        let mut url = Url::parse(&self.config.authorization_endpoint)
            .map_err(|e| AuthError::HashError(e.to_string()))?;

        url.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("state", state)
            .append_pair("scope", &self.config.scopes.join(" "));

        if let Some(challenge) = code_challenge {
            url.query_pairs_mut()
                .append_pair("code_challenge", challenge)
                .append_pair("code_challenge_method", "S256");
        }

        Ok(url.to_string())
    }

    /// Exchange authorization code for access token with state validation
    pub async fn exchange_code_with_state(&self, code: &str, state: &str, expected_state: &str, code_verifier: Option<&str>) -> Result<TokenResponse> {
        if !states_match(state, expected_state) {
            return Err(AuthError::TokenError("Invalid OAuth2 state".to_string()));
        }
        self.exchange_code(code, code_verifier).await
    }

    /// Exchange authorization code for access token
    pub async fn exchange_code(&self, code: &str, code_verifier: Option<&str>) -> Result<TokenResponse> {
        let mut params = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.config.redirect_uri),
            ("client_id", &self.config.client_id),
            ("client_secret", &self.config.client_secret),
        ];

        if let Some(verifier) = code_verifier {
            params.push(("code_verifier", verifier));
        }

        let response = self.http_client
            .post(&self.config.token_endpoint)
            // GitHub answers a token request with form encoding unless the
            // client asks for JSON. Every other provider already sends it.
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&params)
            .send()
            .await
            .map_err(|e| AuthError::TokenError(e.to_string()))?;

        decode_token(response).await
    }

    /// Fetch any resource the access token is good for.
    ///
    /// Some providers keep parts of a profile behind a second endpoint.
    /// GitHub is the common one: `/user` reports `email: null` unless the
    /// address is public, and the verified list lives at `/user/emails`.
    pub async fn get_resource(&self, url: &str, access_token: &str) -> Result<serde_json::Value> {
        let response = self.http_client
            .get(url)
            .bearer_auth(access_token)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| AuthError::TokenError(e.to_string()))?;

        decode_userinfo(response).await
    }

    /// Get user info from the provider's userinfo endpoint
    pub async fn get_userinfo(&self, access_token: &str) -> Result<serde_json::Value> {
        let endpoint = self.config.userinfo_endpoint.as_ref()
            .ok_or_else(|| AuthError::TokenError("Userinfo endpoint not configured".to_string()))?;

        let response = self.http_client
            .get(endpoint)
            .bearer_auth(access_token)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| AuthError::TokenError(e.to_string()))?;

        decode_userinfo(response).await
    }

    /// Refresh access token
    pub async fn refresh_token(&self, refresh_token: &str) -> Result<TokenResponse> {
        let params = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", &self.config.client_id),
            ("client_secret", &self.config.client_secret),
        ];

        let response = self.http_client
            .post(&self.config.token_endpoint)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&params)
            .send()
            .await
            .map_err(|e| AuthError::TokenError(e.to_string()))?;

        let token_response = decode_token(response).await?;

        Ok(token_response)
    }
}

/// Response from an OAuth2 token endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// Compare the returned `state` against the one we issued without leaking
/// where they diverge. Length is compared in the clear, the way
/// `secrets_match` on the provider side does.
fn states_match(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Generate PKCE code verifier and challenge
pub fn generate_pkce() -> (String, String) {
    use rand::{Rng, distr::{Alphanumeric}};
    
    let verifier: String = rand::rng()
        .sample_iter(Alphanumeric)
        .take(128)
        .map(char::from)
        .collect();

    let challenge = general_purpose::URL_SAFE_NO_PAD.encode(
        ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref()
    );

    (verifier, challenge)
}

/// Read a token response, saying something useful when it is not what was
/// expected.
///
/// The body is never put in an error. A token endpoint answering in a
/// shape we cannot parse is most often answering correctly in the wrong
/// encoding, and that body holds the access token.
async fn decode_token(response: reqwest::Response) -> Result<TokenResponse> {
    let status = response.status();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("none")
        .to_string();

    let body = response
        .bytes()
        .await
        .map_err(|e| AuthError::TokenError(e.to_string()))?;

    if !status.is_success() {
        return Err(AuthError::TokenError(format!(
            "token endpoint answered {status}, content-type {content_type}, {} bytes",
            body.len()
        )));
    }

    serde_json::from_slice(&body).map_err(|e| {
        AuthError::TokenError(format!(
            "token endpoint answered {status} with content-type {content_type}, \
             {} bytes, which did not parse as a token: {e}",
            body.len()
        ))
    })
}

/// Read a userinfo response, saying what arrived when it is not JSON.
///
/// A refusal carries its body, because an endpoint that turns a request
/// down says why in there and that message is worth having. A success
/// that will not parse does not, because that body is the user's profile.
async fn decode_userinfo(response: reqwest::Response) -> Result<serde_json::Value> {
    let status = response.status();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("none")
        .to_string();

    let body = response
        .bytes()
        .await
        .map_err(|e| AuthError::TokenError(e.to_string()))?;

    if !status.is_success() {
        let said = String::from_utf8_lossy(&body);
        let said: String = said.chars().take(200).collect();
        return Err(AuthError::TokenError(format!(
            "userinfo endpoint answered {status}, content-type {content_type}: {said}"
        )));
    }

    serde_json::from_slice(&body).map_err(|e| {
        AuthError::TokenError(format!(
            "userinfo endpoint answered {status} with content-type {content_type}, \
             {} bytes, which did not parse: {e}",
            body.len()
        ))
    })
}

#[cfg(test)]
mod state_comparison {
    use super::*;

    #[test]
    fn it_matches_only_the_state_we_issued() {
        assert!(states_match("xyzzy", "xyzzy"));
        assert!(!states_match("xyzzy", "xyzzx"));
        assert!(!states_match("xyzzy", "xyzz"));
        assert!(!states_match("", "x"));
        assert!(states_match("", ""));
    }

    #[tokio::test]
    async fn a_mismatched_state_is_refused_before_the_code_is_sent() {
        let client = OAuth2Client::new(OAuth2Config {
            client_id: "id".into(),
            client_secret: "secret".into(),
            redirect_uri: "https://app.example/cb".into(),
            // Unroutable: reaching it at all means the state check let us past.
            authorization_endpoint: "http://127.0.0.1:1/authorize".into(),
            token_endpoint: "http://127.0.0.1:1/token".into(),
            userinfo_endpoint: None,
            scopes: vec![],
        });

        let err = client
            .exchange_code_with_state("code", "returned", "issued", None)
            .await
            .expect_err("a state that is not ours must not be exchanged");
        assert!(err.to_string().contains("Invalid OAuth2 state"), "{err}");
    }
}
