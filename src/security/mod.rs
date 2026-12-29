/// AES-256-GCM for the one secret here that has to be recoverable.
pub mod cipher;

pub use cipher::TotpCipher;

/// What goes in the column for a single-use token.
///
/// The token itself is 32 random bytes, so a plain SHA-256 is enough:
/// there is no password to grind and nothing to rainbow-table. This is the
/// same digest the session store and the API key store write.
///
/// The `database` helpers below store this. Over another ORM, store it
/// yourself and look tokens up by it:
///
/// ```rust
/// use toxi_auth::security::{password_reset, token_digest};
///
/// let token = password_reset::generate_token(); // mail this
/// let column = token_digest(&token);            // store this
/// assert_eq!(column, token_digest(&token));
/// assert_ne!(column, token);
/// ```
pub fn token_digest(token: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Email verification module
pub mod email_verification {
    use rand::Rng;
    #[cfg(feature = "database")]
    use toxi_db::sqlx::Row; // ✅ REQUIRED for try_get()

    /// Generate email verification token
    pub fn generate_token() -> String {
        let mut rng = rand::rng();
        let random_bytes: Vec<u8> = (0..32).map(|_| rng.random::<u8>()).collect();
        hex::encode(random_bytes)
    }
    
    /// Store a verification token for a user, and hand back the token.
    ///
    /// The row holds the SHA-256 of the token, so the returned string is
    /// the only copy. Mail it; it cannot be read back out.
    #[cfg(feature = "database")]
    pub async fn create_token<D: toxi_db::Database + ?Sized>(
        db: &D,
        user_id: i64,
    ) -> toxi_db::Result<String> {
        let token = generate_token();

        let query = toxi_db::query(
            "UPDATE users SET verification_token = ? WHERE id = ?"
        )
            .bind(super::token_digest(&token))
            .bind(user_id);
        db.execute_sql(query).await?;

        Ok(token)
    }

    /// Verify an email address with the token that was mailed out.
    ///
    /// Matched by digest against the stored column.
    #[cfg(feature = "database")]
    pub async fn verify_email<D: toxi_db::Database + ?Sized>(
        db: &D,
        token: &str,
    ) -> toxi_db::Result<bool> {
        let query = toxi_db::query(
            "UPDATE users SET email_verified = 1, verification_token = NULL
             WHERE verification_token = ?"
        )
            .bind(super::token_digest(token));
        let rows = db.execute_sql(query).await?;
        Ok(rows > 0)
    }
    
    /// Check if user email is verified
    #[cfg(feature = "database")]
    pub async fn is_verified<D: toxi_db::Database + ?Sized>(
        db: &D,
        user_id: i64,
    ) -> toxi_db::Result<bool> {
        let query = toxi_db::query(
            "SELECT email_verified FROM users WHERE id = ?"
        )
            .bind(user_id);
        let row = db.fetch_one_sql(query).await?;
        
        if let Some(row) = row {
            let verified: i64 = row.try_get("email_verified").unwrap_or(0);
            Ok(verified == 1)
        } else {
            Ok(false)
        }
    }
}

/// Password reset module
pub mod password_reset {
    use rand::Rng;
    #[cfg(feature = "database")]
    use toxi_db::sqlx::Row; // ✅ REQUIRED

    /// Generate password reset token
    pub fn generate_token() -> String {
        let mut rng = rand::rng();
        let random_bytes: Vec<u8> = (0..32).map(|_| rng.random::<u8>()).collect();
        hex::encode(random_bytes)
    }
    
    /// Create a password reset token, valid for an hour.
    ///
    /// `password_reset_tokens.token` holds the SHA-256 of the token, so
    /// the returned string is the only copy.
    #[cfg(feature = "database")]
    pub async fn create_token<D: toxi_db::Database + ?Sized>(
        db: &D,
        user_id: i64,
    ) -> toxi_db::Result<String> {
        let token = generate_token();
        let now = chrono::Utc::now().timestamp();
        let expires_at = now + 3600; // 1 hour
        
        let query = toxi_db::query(
            "INSERT INTO password_reset_tokens (user_id, token, expires_at, created_at)
             VALUES (?, ?, ?, ?)"
        )
            .bind(user_id)
            .bind(super::token_digest(&token))
            .bind(expires_at)
            .bind(now);
        db.execute_sql(query).await?;
        
        Ok(token)
    }
    
    /// Verify a reset token and return the user it belongs to.
    ///
    /// Matched by digest against the stored column.
    #[cfg(feature = "database")]
    pub async fn verify_token<D: toxi_db::Database + ?Sized>(
        db: &D,
        token: &str,
    ) -> toxi_db::Result<Option<i64>> {
        let now = chrono::Utc::now().timestamp();

        let query = toxi_db::query(
            "SELECT user_id FROM password_reset_tokens
             WHERE token = ? AND expires_at > ?"
        )
            .bind(super::token_digest(token))
            .bind(now);

        let row = db.fetch_one_sql(query).await?;
        
        if let Some(row) = row {
            // Not unwrap_or(0): a column that cannot be read is an error, and
            // treating it as user 0 hands the caller a valid reset for
            // whoever that is.
            let user_id: i64 = row.try_get("user_id")?;
            Ok(Some(user_id))
        } else {
            Ok(None)
        }
    }
    
    /// Consume (delete) reset token
    #[cfg(feature = "database")]
    pub async fn consume_token<D: toxi_db::Database + ?Sized>(
        db: &D,
        token: &str,
    ) -> toxi_db::Result<()> {
        let query = toxi_db::query(
            "DELETE FROM password_reset_tokens WHERE token = ?"
        )
            .bind(super::token_digest(token));
        db.execute_sql(query).await?;
        Ok(())
    }
    
    /// Clean up expired tokens
    #[cfg(feature = "database")]
    pub async fn cleanup_expired<D: toxi_db::Database + ?Sized>(
        db: &D,
    ) -> toxi_db::Result<()> {
        let now = chrono::Utc::now().timestamp();
        let query = toxi_db::query(
            "DELETE FROM password_reset_tokens WHERE expires_at < ?"
        )
            .bind(now);
        db.execute_sql(query).await?;
        Ok(())
    }
}

/// Two-Factor Authentication (TOTP) module
pub mod two_factor {
    use totp_rs::{TOTP, Algorithm};
    #[cfg(feature = "database")]
    use toxi_db::sqlx::Row; // ✅ REQUIRED
    use rand::Rng;

    /// Generate 2FA secret for user
    pub fn generate_secret() -> String {
        use base64::Engine;
        let mut rng = rand::rng();
        let random_bytes: Vec<u8> = (0..20).map(|_| rng.random::<u8>()).collect();
        base64::engine::general_purpose::STANDARD.encode(random_bytes)
    }
    
    /// Enable 2FA for a user, storing the secret encrypted.
    ///
    /// `users.two_factor_secret` holds the output of
    /// [`TotpCipher::seal`](super::TotpCipher::seal), so a read of the
    /// table on its own does not generate codes.
    #[cfg(feature = "database")]
    pub async fn enable<D: toxi_db::Database + ?Sized>(
        db: &D,
        user_id: i64,
        secret: &str,
        cipher: &super::TotpCipher,
    ) -> toxi_db::Result<()> {
        let sealed = cipher
            .seal(secret)
            .map_err(|e| toxi_db::sqlx::Error::Encode(Box::new(e)))?;

        let query = toxi_db::query(
            "UPDATE users SET two_factor_secret = ?, two_factor_enabled = 1
             WHERE id = ?"
        )
            .bind(sealed)
            .bind(user_id);
        db.execute_sql(query).await?;
        Ok(())
    }
    
    /// Disable 2FA for user
    #[cfg(feature = "database")]
    pub async fn disable<D: toxi_db::Database + ?Sized>(
        db: &D,
        user_id: i64,
    ) -> toxi_db::Result<()> {
        let query = toxi_db::query(
            "UPDATE users SET two_factor_secret = NULL, two_factor_enabled = 0
             WHERE id = ?"
        )
            .bind(user_id);
        db.execute_sql(query).await?;
        Ok(())
    }
    
    const STEP_SECS: u64 = 30;
    const SKEW_STEPS: u64 = 1;
    /// Drop spent attempt records once a guard holds at least this many.
    const PRUNE_THRESHOLD: usize = 1024;

    /// Verify TOTP code.
    ///
    /// No replay protection and no throttling: the same code is accepted for
    /// the whole skew window and attempts are unlimited. Use [`TotpGuard`]
    /// for anything a user logs in with.
    pub fn verify_code(secret: &str, code: &str) -> bool {
        matching_step(secret, code, now_secs()).is_some()
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// The counter step the code was generated for, within the skew window.
    fn matching_step(secret: &str, code: &str, now: u64) -> Option<u64> {
        use base64::Engine;
        use subtle::ConstantTimeEq;

        let secret_bytes = base64::engine::general_purpose::STANDARD.decode(secret).ok()?;
        let totp = TOTP::new(Algorithm::SHA1, 6, SKEW_STEPS as u8, STEP_SECS, secret_bytes).ok()?;

        let current = now / STEP_SECS;
        let first = current.saturating_sub(SKEW_STEPS);
        for step in first..=current + SKEW_STEPS {
            let expected = totp.generate(step * STEP_SECS);
            if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
                return Some(step);
            }
        }
        None
    }
    
    /// Get a user's 2FA secret, decrypted.
    ///
    /// `None` unless `two_factor_enabled` is 1 and the column holds
    /// something. A column that will not decrypt under `cipher` is an
    /// error, not a `None`: it means the wrong key, and treating that as
    /// "2FA is off" would wave the user straight through.
    #[cfg(feature = "database")]
    pub async fn get_secret<D: toxi_db::Database + ?Sized>(
        db: &D,
        user_id: i64,
        cipher: &super::TotpCipher,
    ) -> toxi_db::Result<Option<String>> {
        let query = toxi_db::query(
            "SELECT two_factor_secret, two_factor_enabled FROM users WHERE id = ?"
        )
            .bind(user_id);

        let row = db.fetch_one_sql(query).await?;
        
        if let Some(row) = row {
            let enabled: i64 = row.try_get("two_factor_enabled").unwrap_or(0);
            if enabled == 1 {
                let stored: String = row.try_get("two_factor_secret").unwrap_or_default();
                if !stored.is_empty() {
                    let secret = cipher
                        .open(&stored)
                        .map_err(|e| toxi_db::sqlx::Error::Decode(Box::new(e)))?;
                    return Ok(Some(secret));
                }
            }
        }
        
        Ok(None)
    }
    
    /// Outcome of a checked TOTP code.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CodeCheck {
        /// Valid, and this step had not been used before.
        Accepted,
        /// Not a valid code for any step in the window.
        Rejected,
        /// The step this code belongs to has already been used.
        Replayed,
        /// Too many attempts for this user in the current window.
        RateLimited,
    }

    /// Replay protection and attempt throttling for TOTP codes.
    ///
    /// State is per process, so a deployment running several processes needs
    /// one guard behind a shared store instead.
    pub struct TotpGuard {
        users: std::sync::Mutex<std::collections::HashMap<i64, Attempts>>,
        max_attempts: u32,
        window_secs: u64,
    }

    struct Attempts {
        last_step: u64,
        count: u32,
        window_start: u64,
    }

    impl Default for TotpGuard {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TotpGuard {
        /// A guard allowing five attempts per user per minute.
        pub fn new() -> Self {
            Self::with_limit(5, 60)
        }

        /// A guard with a custom attempt budget and window.
        pub fn with_limit(max_attempts: u32, window_secs: u64) -> Self {
            Self {
                users: std::sync::Mutex::new(std::collections::HashMap::new()),
                max_attempts,
                window_secs,
            }
        }

        /// Check a code for a user, counting the attempt and consuming the
        /// step it belongs to.
        pub fn check(&self, user_id: i64, secret: &str, code: &str) -> CodeCheck {
            let now = now_secs();
            let mut users = self.users.lock().unwrap_or_else(|e| e.into_inner());

            if users.len() >= PRUNE_THRESHOLD {
                let current = now / STEP_SECS;
                // Keep what still answers a replay or an open attempt window.
                users.retain(|_, a| {
                    a.last_step + SKEW_STEPS >= current
                        || now.saturating_sub(a.window_start) < self.window_secs
                });
            }

            let attempts = users.entry(user_id).or_insert(Attempts {
                last_step: 0,
                count: 0,
                window_start: now,
            });

            if now.saturating_sub(attempts.window_start) >= self.window_secs {
                attempts.window_start = now;
                attempts.count = 0;
            }
            if attempts.count >= self.max_attempts {
                return CodeCheck::RateLimited;
            }
            attempts.count += 1;

            let Some(step) = matching_step(secret, code, now) else {
                return CodeCheck::Rejected;
            };
            if step <= attempts.last_step {
                return CodeCheck::Replayed;
            }

            attempts.last_step = step;
            attempts.count = 0;
            CodeCheck::Accepted
        }
    }

    /// The `otpauth://` URI an authenticator app scans, for a secret from
    /// [`generate_secret`].
    ///
    /// The URI carries the secret in Base32, which is what the otpauth
    /// scheme defines and what every authenticator app reads. The secret
    /// this module stores and verifies against is Base64, so it is decoded
    /// and re-encoded here; both describe the same twenty random bytes.
    ///
    /// The algorithm, digit count and period are written out rather than
    /// left to the app's defaults, so the code it shows is the code
    /// [`verify_code`] and [`TotpGuard::check`] expect.
    ///
    /// # Errors
    ///
    /// When `secret` is not the Base64 [`generate_secret`] produces. A URI
    /// built from something else would scan and then never verify, so this
    /// is an error rather than a string nobody can use.
    ///
    /// ```rust
    /// use toxi_auth::security::two_factor;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let secret = two_factor::generate_secret();
    /// let uri = two_factor::generate_provisioning_uri(&secret, "ada@example.com", "Acme")?;
    ///
    /// assert!(uri.starts_with("otpauth://totp/Acme:ada%40example.com?"));
    /// assert!(uri.contains("algorithm=SHA1"));
    /// // store `secret`, render `uri` as a QR code
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate_provisioning_uri(
        secret: &str,
        account: &str,
        issuer: &str,
    ) -> crate::Result<String> {
        use base64::Engine;

        let raw = base64::engine::general_purpose::STANDARD
            .decode(secret)
            .map_err(|e| crate::AuthError::InvalidSecret(e.to_string()))?;
        if raw.is_empty() {
            return Err(crate::AuthError::InvalidSecret("the secret is empty".into()));
        }

        // RFC 4648 Base32, unpadded. Padding is legal in the URI but some
        // readers choke on the `=`, and no app needs it.
        let base32_secret =
            base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &raw);

        Ok(format!(
            "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period={}",
            urlencoding::encode(issuer),
            urlencoding::encode(account),
            base32_secret,
            urlencoding::encode(issuer),
            STEP_SECS,
        ))
    }
}

#[cfg(test)]
mod tests;
