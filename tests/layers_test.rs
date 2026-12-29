//! What AuthLayer and SessionLayer do to requests they turn away and to
//! errors from further in.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use toxi_auth::middleware::AuthLayer;
use toxi_auth::{InMemorySessionStore, SessionLayer, SessionStore};
use toxi_core::{Error, ToxiRequest, ToxiResponse};
use tower::{Layer, Service, ServiceExt};

#[derive(Clone)]
struct Inner(Option<fn() -> Error>);

impl Service<ToxiRequest> for Inner {
    type Response = ToxiResponse;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<ToxiResponse, Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: ToxiRequest) -> Self::Future {
        let fail = self.0;
        Box::pin(async move {
            match fail {
                Some(f) => Err(f()),
                None => Ok(ToxiResponse::text("reached")),
            }
        })
    }
}

fn auth() -> impl Service<ToxiRequest, Response = toxi_core::service::HttpResponse, Error = Error> {
    AuthLayer::new("a-test-secret-that-is-long-enough".to_string()).layer(Inner(None))
}

#[tokio::test]
async fn a_cors_preflight_passes_without_a_token() {
    let req = http::Request::builder()
        .method("OPTIONS")
        .uri("/private")
        .header("origin", "https://app.example")
        .header("access-control-request-method", "POST")
        .body(toxi_core::Body::empty())
        .unwrap();
    let res = auth().oneshot(req).await.expect("preflight was refused");
    assert_eq!(res.status(), 200);
}

#[tokio::test]
async fn a_plain_options_still_needs_a_token() {
    let req = http::Request::builder()
        .method("OPTIONS")
        .uri("/private")
        .body(toxi_core::Body::empty())
        .unwrap();
    let res = auth().oneshot(req).await.unwrap();
    assert_eq!(res.status(), 401);
}

#[tokio::test]
async fn a_missing_token_is_a_401_response_with_a_challenge() {
    let req = http::Request::builder()
        .uri("/private")
        .body(toxi_core::Body::empty())
        .unwrap();
    let res = auth().oneshot(req).await.expect("a 401 response, not an error");
    assert_eq!(res.status(), 401);
    assert_eq!(res.headers()["www-authenticate"], "Bearer");
}

#[tokio::test]
async fn the_session_cookie_is_refreshed_on_an_error_response() {
    let store = Arc::new(InMemorySessionStore::new());
    let session = toxi_auth::session::Session::new("42".to_string(), 3600);
    let id = session.id.clone();
    store.create(session).await.unwrap();

    let svc = SessionLayer::new(store, false, true, 3600)
        .layer(Inner(Some(|| Error::NotFound("gone".into()))));
    let req = http::Request::builder()
        .uri("/x")
        .header("cookie", format!("toxi_session={id}"))
        .body(toxi_core::Body::empty())
        .unwrap();
    let res = svc.oneshot(req).await.expect("an error response");
    assert_eq!(res.status(), 404);
    let cookie = res.headers()["set-cookie"].to_str().unwrap();
    assert!(cookie.starts_with(&format!("toxi_session={id}")), "{cookie}");
}
