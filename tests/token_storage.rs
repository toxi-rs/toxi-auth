//! What the tables hold after a token is issued.
//!
//! The point of a reset token, a verification token and a TOTP secret is
//! that holding one is enough to act. A read of the table must therefore
//! not hand over a working copy of any of them.

#![cfg(feature = "database")]

use toxi_auth::security::{email_verification, password_reset, two_factor, TotpCipher};
use toxi_db::sqlx::Row;
use toxi_db::Database;

async fn users_db() -> toxi_db::DbPool {
    let db = toxi_db::DbPool::connect("sqlite::memory:")
        .await
        .expect("connect");
    db.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, \
         verification_token VARCHAR(64), \
         email_verified INTEGER NOT NULL DEFAULT 0, \
         two_factor_secret VARCHAR(96), \
         two_factor_enabled INTEGER NOT NULL DEFAULT 0)",
    )
    .await
    .expect("create users");
    db.execute("INSERT INTO users (id) VALUES (1)")
        .await
        .expect("seed user");
    db.execute(
        "CREATE TABLE password_reset_tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, \
         user_id INTEGER NOT NULL, token VARCHAR(64) NOT NULL, \
         expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL)",
    )
    .await
    .expect("create password_reset_tokens");
    db
}

async fn column(db: &toxi_db::DbPool, sql: &str) -> String {
    let row = db.query_one(sql).await.expect("query").expect("a row");
    row.try_get::<String, _>(0).expect("a text column")
}

#[tokio::test]
async fn the_verification_row_does_not_hold_the_mailed_token() {
    let db = users_db().await;
    let token = email_verification::create_token(&db, 1)
        .await
        .expect("create token");

    let stored = column(&db, "SELECT verification_token FROM users WHERE id = 1").await;
    assert_ne!(stored, token, "the row holds the token itself");
    assert_eq!(stored.len(), 64);
    assert!(stored.chars().all(|c| c.is_ascii_hexdigit()));

    // And the stored value is not itself a token that works.
    assert!(
        !email_verification::verify_email(&db, &stored)
            .await
            .expect("verify"),
        "what the table holds verified an address"
    );
}

#[tokio::test]
async fn the_mailed_verification_token_still_works() {
    let db = users_db().await;
    let token = email_verification::create_token(&db, 1)
        .await
        .expect("create token");

    assert!(email_verification::verify_email(&db, &token)
        .await
        .expect("verify"));
    assert!(email_verification::is_verified(&db, 1)
        .await
        .expect("is_verified"));
    assert!(
        !email_verification::verify_email(&db, &token)
            .await
            .expect("verify again"),
        "the token is single use"
    );
}

#[tokio::test]
async fn the_reset_row_does_not_hold_the_mailed_token() {
    let db = users_db().await;
    let token = password_reset::create_token(&db, 1)
        .await
        .expect("create token");

    let stored = column(&db, "SELECT token FROM password_reset_tokens").await;
    assert_ne!(stored, token, "the row holds the token itself");
    assert_eq!(stored.len(), 64);

    assert_eq!(
        password_reset::verify_token(&db, &stored)
            .await
            .expect("verify"),
        None,
        "what the table holds reset a password"
    );
}

#[tokio::test]
async fn the_mailed_reset_token_still_verifies_and_consumes() {
    let db = users_db().await;
    let token = password_reset::create_token(&db, 1)
        .await
        .expect("create token");

    assert_eq!(
        password_reset::verify_token(&db, &token)
            .await
            .expect("verify"),
        Some(1)
    );
    password_reset::consume_token(&db, &token)
        .await
        .expect("consume");
    assert_eq!(
        password_reset::verify_token(&db, &token)
            .await
            .expect("verify after consume"),
        None
    );
}

#[tokio::test]
async fn the_users_row_does_not_hold_a_usable_totp_secret() {
    let db = users_db().await;
    let cipher = TotpCipher::new(&[3u8; 32]);
    let secret = two_factor::generate_secret();
    two_factor::enable(&db, 1, &secret, &cipher)
        .await
        .expect("enable");

    let stored = column(&db, "SELECT two_factor_secret FROM users WHERE id = 1").await;
    assert_ne!(stored, secret, "the row holds the secret itself");
    assert!(stored.len() <= 96, "it has to fit the column: {stored}");

    assert_eq!(
        two_factor::get_secret(&db, 1, &cipher)
            .await
            .expect("get_secret"),
        Some(secret)
    );
}

#[tokio::test]
async fn the_wrong_key_is_an_error_rather_than_two_factor_being_off() {
    let db = users_db().await;
    let secret = two_factor::generate_secret();
    two_factor::enable(&db, 1, &secret, &TotpCipher::new(&[3u8; 32]))
        .await
        .expect("enable");

    assert!(
        two_factor::get_secret(&db, 1, &TotpCipher::new(&[4u8; 32]))
            .await
            .is_err(),
        "the wrong key read as `None`, which waves the user through"
    );
}
