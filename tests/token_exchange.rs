//! The token exchange against a server that behaves the way GitHub does.
//!
//! GitHub answers a token request with `application/x-www-form-urlencoded`
//! unless the client asks for JSON, so a client that does not send
//! `Accept` gets a body it cannot parse, for a perfectly good code.

#![cfg(feature = "oauth2")]

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use toxi_auth::oauth2::{OAuth2Client, OAuth2Config};

/// Answers like GitHub: JSON when asked for it, form encoding otherwise.
/// Records the request so the test can see what was sent.
async fn github_shaped() -> (String, Arc<Mutex<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(String::new()));
    let recorded = seen.clone();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            *recorded.lock().unwrap() = request.clone();

            let wants_json = request
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("accept:")
                    && l.to_ascii_lowercase().contains("application/json"));

            let (content_type, body) = if wants_json {
                ("application/json", r#"{"access_token":"gho_test","token_type":"bearer","scope":"user:email"}"#.to_string())
            } else {
                (
                    "application/x-www-form-urlencoded",
                    "access_token=gho_test&token_type=bearer&scope=user%3Aemail".to_string(),
                )
            };

            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.flush().await;
        }
    });

    (format!("http://{addr}/token"), seen)
}

fn config(token_endpoint: String) -> OAuth2Config {
    OAuth2Config {
        client_id: "Iv1.test".to_string(),
        client_secret: "secret".to_string(),
        redirect_uri: "http://localhost/callback".to_string(),
        authorization_endpoint: "http://localhost/authorize".to_string(),
        token_endpoint,
        userinfo_endpoint: None,
        scopes: vec!["user:email".to_string()],
    }
}

#[tokio::test]
async fn a_github_shaped_endpoint_returns_a_token() {
    let (endpoint, _seen) = github_shaped().await;
    let client = OAuth2Client::new(config(endpoint));

    let token = client
        .exchange_code("a_valid_code", None)
        .await
        .expect("a good code should produce a token");

    assert_eq!(token.access_token, "gho_test");
}

#[tokio::test]
async fn the_request_asks_for_json() {
    let (endpoint, seen) = github_shaped().await;
    let client = OAuth2Client::new(config(endpoint));

    let _ = client.exchange_code("a_valid_code", None).await;

    let request = seen.lock().unwrap().to_ascii_lowercase();
    assert!(
        request.contains("accept: application/json"),
        "the token request did not ask for json:\n{request}"
    );
}

/// When the body cannot be parsed, the error has to say enough to find the
/// cause, and has to say it without quoting a body that holds a token.
#[tokio::test]
async fn an_unparseable_body_is_described_but_not_quoted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let body = "access_token=gho_secret_value&token_type=bearer";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });

    let client = OAuth2Client::new(config(format!("http://{addr}/token")));
    let err = client
        .exchange_code("a_valid_code", None)
        .await
        .expect_err("form encoding is not a token")
        .to_string();

    assert!(err.contains("x-www-form-urlencoded"), "{err}");
    assert!(!err.contains("gho_secret_value"), "the token reached the error: {err}");
}

#[tokio::test]
async fn a_refusal_says_the_status() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await;
        }
    });

    let client = OAuth2Client::new(config(format!("http://{addr}/token")));
    let err = client
        .exchange_code("a_valid_code", None)
        .await
        .expect_err("401 is not a token")
        .to_string();

    assert!(err.contains("401"), "{err}");
}

/// GitHub refuses a request with no User-Agent, and reqwest sends none.
#[tokio::test]
async fn the_userinfo_request_names_itself_and_asks_for_json() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(String::new()));
    let recorded = seen.clone();

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            *recorded.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"login":"someone","id":1}"#;
            let _ = socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });

    let mut cfg = config("http://unused/token".to_string());
    cfg.userinfo_endpoint = Some(format!("http://{addr}/user"));
    let client = OAuth2Client::new(cfg);

    let info = client.get_userinfo("gho_test").await.expect("userinfo");
    assert_eq!(info["login"], "someone");

    let request = seen.lock().unwrap().to_ascii_lowercase();
    assert!(request.contains("user-agent:"), "no user-agent sent:\n{request}");
    assert!(request.contains("accept: application/json"), "{request}");
}

/// A refusal carries its reason, which is what makes it diagnosable.
#[tokio::test]
async fn a_refused_userinfo_says_why() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let body = "Request forbidden by administrative rules. Please make sure your request has a User-Agent header.";
            let _ = socket
                .write_all(
                    format!(
                        "HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });

    let mut cfg = config("http://unused/token".to_string());
    cfg.userinfo_endpoint = Some(format!("http://{addr}/user"));
    let client = OAuth2Client::new(cfg);

    let err = client.get_userinfo("gho_test").await.expect_err("403").to_string();
    assert!(err.contains("403"), "{err}");
    assert!(err.contains("User-Agent"), "the reason did not survive: {err}");
}
