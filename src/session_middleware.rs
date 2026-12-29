use toxi_core::{ToxiRequest, ToxiResponse, Error as CoreError};
use tower::{Service, Layer};
use std::task::{Context, Poll};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use cookie::{Cookie, SameSite};
use crate::session::SessionStore;

const SESSION_COOKIE_NAME: &str = "toxi_session";

/// Session middleware
#[derive(Clone)]
pub struct SessionMiddleware<S> {
    inner: S,
    store: Arc<dyn SessionStore>,
    cookie_secure: bool,
    cookie_http_only: bool,
    session_ttl_secs: u64,
}

impl<S> SessionMiddleware<S> {
    /// Create a new `SessionMiddleware`.
    pub fn new(
        inner: S,
        store: Arc<dyn SessionStore>,
        cookie_secure: bool,
        cookie_http_only: bool,
        session_ttl_secs: u64,
    ) -> Self {
        Self {
            inner,
            store,
            cookie_secure,
            cookie_http_only,
            session_ttl_secs,
        }
    }
}

impl<S> Service<ToxiRequest> for SessionMiddleware<S>
where
    S: Service<ToxiRequest> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Response: toxi_core::service::IntoServiceResponse,
    S::Error: Into<toxi_core::service::BoxError> + 'static,
{
    type Response = toxi_core::service::HttpResponse;
    type Error = CoreError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(toxi_core::service::into_error)
    }

    fn call(&mut self, req: ToxiRequest) -> Self::Future {
        // Extract session cookie
        let session_id = req
            .headers()
            .get("cookie")
            .and_then(|h| h.to_str().ok())
            .and_then(|cookies| {
                for cookie_str in cookies.split(';') {
                    if let Ok(cookie) = Cookie::parse(cookie_str.trim()) {
                        if cookie.name() == SESSION_COOKIE_NAME {
                            return Some(cookie.value().to_string());
                        }
                    }
                }
                None
            });

        let store = self.store.clone();
        let cookie_secure = self.cookie_secure;
        let cookie_http_only = self.cookie_http_only;
        let session_ttl_secs = self.session_ttl_secs;
        let mut inner = self.inner.clone();

        Box::pin(crate::middleware::outgoing(async move {
            // Try to load existing session
            let session = if let Some(sid) = session_id {
                store.get(&sid).await.ok().flatten()
            } else {
                None
            };

            let mut req = req;
            // The store hands out shared sessions, so attaching them to
            // the request costs reference counts rather than deep copies.
            if let Some(ref sess) = session {
                req.extensions_mut().insert(sess.clone());
                req.extensions_mut().insert(sess.user_id.clone());
                if let Ok(user_id) = sess.user_id.parse::<i64>() {
                    req.extensions_mut().insert(user_id);
                }
            }

            // an error still gets the refreshed cookie
            let mut response = match toxi_core::service::normalize(inner.call(req)).await {
                Ok(response) => response,
                Err(error) => into_response(error),
            };

            // If session was renewed or created, set cookie
            if let Some(sess) = session {
                if !sess.is_expired() {
                    let cookie = Cookie::build((SESSION_COOKIE_NAME, sess.id.clone()))
                        .secure(cookie_secure)
                        .http_only(cookie_http_only)
                        .same_site(SameSite::Lax)
                        .max_age(cookie::time::Duration::seconds(session_ttl_secs as i64))
                        .path("/")
                        .build();

                    if let Ok(cookie_val) = cookie.to_string().parse() {
                        response.headers_mut().insert("set-cookie", cookie_val);
                    }
                }
            }

            Ok(response)
        }))
    }
}

/// The response the server would send for `error`. The server then sees a
/// response, not an error, so a 5xx is logged here instead.
fn into_response(error: CoreError) -> ToxiResponse {
    if error.is_server_error() {
        let mut chain = String::new();
        let mut source = std::error::Error::source(&error);
        while let Some(cause) = source {
            chain.push_str("\n  caused by: ");
            chain.push_str(&cause.to_string());
            source = cause.source();
        }
        log::error!("{} {error}{chain}", error.status_code().as_u16());
    }
    ToxiResponse::from(error)
}

/// Layer for session middleware
pub struct SessionLayer {
    store: Arc<dyn SessionStore>,
    cookie_secure: bool,
    cookie_http_only: bool,
    session_ttl_secs: u64,
}

impl SessionLayer {
    /// Create a new `SessionLayer` with the given parameters.
    pub fn new(
        store: Arc<dyn SessionStore>,
        cookie_secure: bool,
        cookie_http_only: bool,
        session_ttl_secs: u64,
    ) -> Self {
        Self {
            store,
            cookie_secure,
            cookie_http_only,
            session_ttl_secs,
        }
    }

    /// Create a `SessionLayer` with secure cookies and a 1-hour TTL.
    pub fn with_defaults(store: Arc<dyn SessionStore>) -> Self {
        Self::new(store, true, true, 3600)
    }
}

impl<S> Layer<S> for SessionLayer {
    type Service = SessionMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SessionMiddleware::new(
            inner,
            self.store.clone(),
            self.cookie_secure,
            self.cookie_http_only,
            self.session_ttl_secs,
        )
    }
}
