//! Encryption at rest for the TOTP secret.
//!
//! A reset or verification token is checked by digest, so the row never
//! needs to hold the token itself. A TOTP secret is different: generating
//! the code to compare against needs the original twenty bytes back. So it
//! is encrypted rather than hashed, with a key the application holds and
//! the database does not.
//!
//! AES-256-GCM, a fresh random 96 bit nonce per write, stored as Base64 of
//! nonce followed by ciphertext and tag. A secret from
//! [`generate_secret`](super::two_factor::generate_secret) is 28
//! characters, so the sealed form is 12 + 28 + 16 = 56 bytes, which Base64
//! writes as 76 characters. Give the column `VARCHAR(96)`.
//!
//! ```rust
//! use toxi_auth::security::{two_factor, TotpCipher};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let key = [7u8; 32]; // from your secret store, not a literal
//! let cipher = TotpCipher::new(&key);
//!
//! let secret = two_factor::generate_secret();
//! let at_rest = cipher.seal(&secret)?;
//!
//! assert_ne!(at_rest, secret);
//! assert_eq!(at_rest.len(), 76);
//! assert_eq!(cipher.open(&at_rest)?, secret);
//! # Ok(())
//! # }
//! ```
//!
//! Two writes of the same secret give different ciphertext, because the
//! nonce is fresh each time. The column is therefore not something to
//! search or index on.
//!
//! # The key
//!
//! Thirty-two bytes from somewhere that is not the database holding the
//! column. Lose it and every enrolled user has to enrol again; leak it
//! next to a database dump and this bought nothing.

use crate::{AuthError, Result};
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};

/// Seals and opens a TOTP secret with one AES-256-GCM key.
pub struct TotpCipher {
    key: LessSafeKey,
}

impl std::fmt::Debug for TotpCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpCipher { .. }")
    }
}

impl TotpCipher {
    /// Build a cipher from a 32 byte key.
    pub fn new(key: &[u8; 32]) -> Self {
        // AES_256_GCM's key length is 32, so this cannot fail.
        let unbound = UnboundKey::new(&AES_256_GCM, key).expect("AES-256-GCM takes a 32 byte key");
        Self {
            key: LessSafeKey::new(unbound),
        }
    }

    /// Build a cipher from a 64 character hex key.
    ///
    /// # Errors
    ///
    /// When the string is not 64 hex characters.
    pub fn from_hex(key: &str) -> Result<Self> {
        let raw = hex::decode(key)
            .map_err(|e| AuthError::InvalidSecret(format!("the key is not hex: {e}")))?;
        let raw: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
            AuthError::InvalidSecret(format!("the key is {} bytes, not 32", v.len()))
        })?;
        Ok(Self::new(&raw))
    }

    /// Encrypt a secret for storage.
    pub fn seal(&self, secret: &str) -> Result<String> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        {
            use rand::Rng;
            rand::rng().fill(&mut nonce_bytes[..]);
        }

        let mut buffer = secret.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::empty(),
                &mut buffer,
            )
            .map_err(|_| AuthError::InvalidSecret("the secret could not be encrypted".into()))?;

        let mut out = Vec::with_capacity(NONCE_LEN + buffer.len());
        out.extend_from_slice(&nonce_bytes);
        out.append(&mut buffer);
        Ok(base64::engine::general_purpose::STANDARD.encode(out))
    }

    /// Decrypt a stored secret.
    ///
    /// # Errors
    ///
    /// When the column does not decrypt under this key: a wrong key, a
    /// value written by something else, or a tampered row.
    pub fn open(&self, stored: &str) -> Result<String> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(stored)
            .map_err(|e| AuthError::InvalidSecret(format!("the stored secret is not Base64: {e}")))?;
        if raw.len() <= NONCE_LEN {
            return Err(AuthError::InvalidSecret(
                "the stored secret is too short to hold a nonce".into(),
            ));
        }

        let (nonce_bytes, body) = raw.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| AuthError::InvalidSecret("the nonce is the wrong length".into()))?;

        let mut buffer = body.to_vec();
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut buffer,
            )
            .map_err(|_| {
                AuthError::InvalidSecret("the stored secret did not decrypt under this key".into())
            })?;

        String::from_utf8(plain.to_vec())
            .map_err(|e| AuthError::InvalidSecret(format!("the decrypted secret is not text: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::two_factor;

    fn cipher() -> TotpCipher {
        TotpCipher::new(&[9u8; 32])
    }

    #[test]
    fn a_sealed_secret_opens_back_to_itself() {
        let secret = two_factor::generate_secret();
        let sealed = cipher().seal(&secret).unwrap();
        assert_eq!(cipher().open(&sealed).unwrap(), secret);
    }

    /// The whole point: what the column holds is not the secret.
    #[test]
    fn the_stored_value_does_not_carry_the_secret() {
        let secret = two_factor::generate_secret();
        let sealed = cipher().seal(&secret).unwrap();

        assert_ne!(sealed, secret);
        assert!(!sealed.contains(secret.trim_end_matches('=')));
        assert!(!two_factor::verify_code(&sealed, "000000"));
    }

    /// The documented column has to hold what this writes.
    #[test]
    fn it_fits_the_documented_column() {
        let sealed = cipher().seal(&two_factor::generate_secret()).unwrap();
        assert_eq!(sealed.len(), 76);
        assert!(sealed.len() <= 96);
    }

    #[test]
    fn the_same_secret_seals_differently_every_time() {
        let secret = two_factor::generate_secret();
        let c = cipher();
        assert_ne!(c.seal(&secret).unwrap(), c.seal(&secret).unwrap());
    }

    #[test]
    fn another_key_does_not_open_it() {
        let sealed = cipher().seal(&two_factor::generate_secret()).unwrap();
        assert!(TotpCipher::new(&[1u8; 32]).open(&sealed).is_err());
    }

    #[test]
    fn a_tampered_row_is_refused() {
        let sealed = cipher().seal(&two_factor::generate_secret()).unwrap();
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(&sealed)
            .unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = base64::engine::general_purpose::STANDARD.encode(raw);
        assert!(cipher().open(&tampered).is_err());
    }

    #[test]
    fn a_hex_key_of_the_wrong_length_is_refused() {
        assert!(TotpCipher::from_hex("00").is_err());
        assert!(TotpCipher::from_hex("zz".repeat(32).as_str()).is_err());
        assert!(TotpCipher::from_hex(&"ab".repeat(32)).is_ok());
    }
}
