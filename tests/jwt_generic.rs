//! Verifying tokens into your own claims type, with your own validation.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use toxi_auth::jwt::{Algorithm, Validation};
use toxi_auth::{AuthError, JwtManager};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// What another service puts in its tokens: `id`, not `sub`, and no `exp`.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct WorkerClaims {
    id: String,
    team: String,
}

#[test]
fn a_token_with_id_and_no_exp_verifies_when_the_app_allows_it() {
    let jwt = JwtManager::new("secret".into());
    let token = jwt
        .generate_token(&WorkerClaims { id: "w-1".into(), team: "ops".into() })
        .unwrap();

    // the fixed Claims and the default rules still refuse it
    assert!(jwt.verify(&token).is_err());
    assert!(jwt.verify_as::<WorkerClaims>(&token, &jwt.validation()).is_err());

    let mut rules = jwt.validation();
    rules.required_spec_claims.clear();
    rules.validate_exp = false;
    let claims: WorkerClaims = jwt.verify_as(&token, &rules).unwrap();
    assert_eq!(claims, WorkerClaims { id: "w-1".into(), team: "ops".into() });
}

#[derive(Debug, Serialize, Deserialize)]
struct Scoped {
    sub: String,
    exp: u64,
    aud: String,
    iss: String,
}

#[test]
fn audience_and_issuer_are_checked_when_asked() {
    let jwt = JwtManager::new("secret".into());
    let token = jwt
        .generate_token(&Scoped {
            sub: "u".into(),
            exp: now() + 60,
            aud: "billing".into(),
            iss: "auth.example".into(),
        })
        .unwrap();

    let mut rules = Validation::new(Algorithm::HS256);
    rules.set_audience(&["billing"]);
    rules.set_issuer(&["auth.example"]);
    assert_eq!(jwt.verify_as::<Scoped>(&token, &rules).unwrap().sub, "u");

    rules.set_audience(&["shipping"]);
    assert!(matches!(
        jwt.verify_as::<Scoped>(&token, &rules),
        Err(AuthError::JwtError(_))
    ));
}

#[test]
fn expiry_still_applies_by_default() {
    let jwt = JwtManager::new("secret".into());
    let token = jwt
        .generate_token(&Scoped { sub: "u".into(), exp: now() - 3600, aud: "a".into(), iss: "i".into() })
        .unwrap();
    let mut rules = jwt.validation();
    rules.validate_aud = false;
    assert!(jwt.verify_as::<Scoped>(&token, &rules).is_err());
}

#[test]
fn verify_is_unchanged() {
    let jwt = JwtManager::new("secret".into());
    let token = jwt.generate_token(&toxi_auth::Claims::new("u-9".into(), 60)).unwrap();
    assert_eq!(jwt.verify(&token).unwrap().sub, "u-9");
    let claims: toxi_auth::Claims = jwt.verify_as(&token, &jwt.validation()).unwrap();
    assert_eq!(claims.sub, "u-9");
}
