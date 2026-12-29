use toxi_core::{ToxiRequest, Result as ToxiResult, Error};
use std::sync::Arc;
use crate::api_key::ApiKey;
use crate::store::ApiKeyStore;

/// Middleware to authenticate requests using API keys
pub struct ApiKeyMiddleware {
    store: Arc<dyn ApiKeyStore>,
    allow_query_param: bool,
}

impl ApiKeyMiddleware {
    /// Create a new `ApiKeyMiddleware` over any [`ApiKeyStore`]: a toxi-db
    /// `Arc<dyn Database>` or `DbPool`, or your own type over another ORM.
    ///
    /// Keys are read from the `Authorization: Bearer` or `X-API-Key` header.
    pub fn new(store: impl ApiKeyStore + 'static) -> Self {
        Self { store: Arc::new(store), allow_query_param: false }
    }

    /// Also accept the key as an `api_key` query parameter.
    ///
    /// Discouraged. A key in the URL is written to access logs, proxy and CDN
    /// logs, browser history and the `Referer` header sent to third parties,
    /// and RFC 6750 2.3 deprecates it. Only for clients that cannot set a
    /// header, and treat such keys as disclosed.
    pub fn allow_query_param(mut self) -> Self {
        self.allow_query_param = true;
        self
    }
    
    /// Extract and verify API key from request
    pub async fn authenticate(&self, req: &mut ToxiRequest) -> ToxiResult<i64> {
        let key = self.extract_key(req)?;
        
        // Verify the key
        let api_key = ApiKey::verify_with(&*self.store, &key).await
            .map_err(|e| {
                log::error!("api key store: {e}");
                Error::InternalServerError("Database error".to_string())
            })?
            .ok_or_else(|| Error::Unauthorized("Invalid or expired API key".to_string()))?;
        
        // Store user_id in request extensions
        req.extensions_mut().insert(api_key.user_id);
        
        Ok(api_key.user_id)
    }
    
    /// Extract API key from the request headers, or the query string when
    /// that has been opted into.
    fn extract_key(&self, req: &ToxiRequest) -> ToxiResult<String> {
        // Try Authorization header first (Bearer token style)
        if let Some(auth_header) = req.headers().get("authorization") {
            if let Ok(auth_str) = auth_header.to_str() {
                if let Some(key) = auth_str.strip_prefix("Bearer ") {
                    return Ok(key.to_string());
                }
            }
        }
        
        // Try X-API-Key header
        if let Some(api_key_header) = req.headers().get("x-api-key") {
            if let Ok(key) = api_key_header.to_str() {
                return Ok(key.to_string());
            }
        }
        
        if self.allow_query_param {
            if let Some(query) = req.uri().query() {
                for param in query.split('&') {
                    if let Some((k, v)) = param.split_once('=') {
                        if k == "api_key" {
                            return Ok(v.to_string());
                        }
                    }
                }
            }
        }

        Err(Error::Unauthorized("API key required".to_string()))
    }
}
