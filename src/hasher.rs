use argon2::{
    password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier, SaltString},
    Argon2,
};
use crate::{AuthError, Result};

/// Argon2id hash of a throwaway password, at the same parameters `hash`
/// produces, so verifying against it costs what a real verification costs.
const DUMMY_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$S3ixV6ENKUdvjmXoRKKn+g$oPd34WfocpFOL0Ft5wVgLyX7HnPP+OokqcVX/cMuUmQ";

/// Password hasher utility
pub struct PasswordHasher;

impl PasswordHasher {
    /// Hash a password using Argon2id
    pub fn hash(password: &str) -> Result<String> {
        use argon2::password_hash::rand_core::OsRng;

        // A fresh random salt per password: a fixed salt makes identical
        // passwords hash identically and defeats the salt's purpose.
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        
        let password_hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| AuthError::HashError(e.to_string()))?
            .to_string();
        
        Ok(password_hash)
    }

    /// Verify a password against a hash
    pub fn verify(password: &str, hash: &str) -> Result<bool> {
        let parsed_hash = PasswordHash::new(hash)
            .map_err(|e| AuthError::HashError(e.to_string()))?;
        
        let argon2 = Argon2::default();
        
        match argon2.verify_password(password.as_bytes(), &parsed_hash) {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    /// Verify against a dummy hash and return false.
    ///
    /// For the branch of a login where the account does not exist: skipping
    /// the hash there answers in microseconds where a real account takes
    /// tens of milliseconds, which is the whole user list.
    pub fn verify_dummy(password: &str) -> Result<bool> {
        Self::verify(password, DUMMY_HASH)?;
        Ok(false)
    }
}

/// Hash a password
pub fn hash_password(password: &str) -> Result<String> {
    PasswordHasher::hash(password)
}

/// Verify a password
pub fn verify_password(password: &str, hash: &str) -> Result<bool> {
    PasswordHasher::verify(password, hash)
}

/// Verify a password against the stored hash, or against a dummy one when
/// the account was not found, so both answers take the same time.
pub fn verify_password_or_dummy(password: &str, hash: Option<&str>) -> Result<bool> {
    match hash {
        Some(hash) => PasswordHasher::verify(password, hash),
        None => PasswordHasher::verify_dummy(password),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn time(mut work: impl FnMut()) -> Duration {
        let start = Instant::now();
        work();
        start.elapsed()
    }

    #[test]
    fn an_unknown_user_costs_what_a_known_one_costs() {
        let hash = hash_password("correct horse").unwrap();
        let _ = verify_password("warmup", &hash).unwrap();

        let known = time(|| {
            assert!(!verify_password_or_dummy("wrong", Some(&hash)).unwrap());
        });
        let unknown = time(|| {
            assert!(!verify_password_or_dummy("wrong", None).unwrap());
        });

        assert!(
            unknown * 2 >= known,
            "no such user answered in {unknown:?} against {known:?} for a wrong password, \
             which hands out a list of valid addresses"
        );
    }

    #[test]
    fn test_hash_and_verify() {
        let password = "mysecretpassword";
        let hash = hash_password(password).unwrap();
        
        assert!(verify_password(password, &hash).unwrap());
        assert!(!verify_password("wrongpassword", &hash).unwrap());
    }
}
