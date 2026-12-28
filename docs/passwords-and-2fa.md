# Passwords, 2FA, and the token helpers

Password hashing and the TOTP maths need no features. The parts that read
or write rows are behind `database`.

## Hashing a password

```rust
use toxi_auth::{hash_password, verify_password};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let hash = hash_password("correct horse battery staple")?;

assert!(verify_password("correct horse battery staple", &hash)?);
assert!(!verify_password("wrong", &hash)?);

// A fresh salt per password, so two hashes of the same password differ.
assert_ne!(hash, hash_password("correct horse battery staple")?);
# Ok(())
# }
```

Argon2id at the `argon2` crate's default parameters, with a random salt
per password drawn from `OsRng`. `PasswordHasher::hash` and
`PasswordHasher::verify` are the same two functions as associated
functions.

`verify_password` returns `Ok(false)` for a wrong password and
`Err(AuthError::HashError)` when the stored string is not a valid hash.

The hash string records its own parameters and salt, so older hashes keep
working if the parameters change.

## Not leaking which accounts exist

If sign-in skips hashing for unknown addresses, it answers much faster,
and the timing reveals which accounts exist. `verify_password_or_dummy`
takes `Option<&str>` and, when it is `None`, does the same hashing work
before returning `false`:

```rust
use toxi_auth::verify_password_or_dummy;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let stored: Option<String> = None; // no such user
assert!(!verify_password_or_dummy("whatever", stored.as_deref())?);
# Ok(())
# }
```

Call it from your sign-in handler, and give the same answer for "no such
user" and "wrong password":

```rust
use toxi_auth::verify_password_or_dummy;

/// Both branches cost the same and say the same thing.
fn sign_in(stored_hash: Option<&str>, password: &str) -> Result<bool, String> {
    let ok = verify_password_or_dummy(password, stored_hash).map_err(|e| e.to_string())?;
    if ok {
        Ok(true)
    } else {
        Err("invalid email or password".to_string())
    }
}
```

## Two-factor, with TOTP

```rust
use toxi_auth::security::two_factor;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// 1. At enrolment: make a secret and show the QR code.
let secret = two_factor::generate_secret();
let uri = two_factor::generate_provisioning_uri(&secret, "ada@example.com", "Acme")?;

assert!(uri.starts_with("otpauth://totp/Acme:ada%40example.com?"));
assert!(uri.contains("algorithm=SHA1"));
assert!(uri.contains("digits=6"));
assert!(uri.contains("period=30"));

// 2. Store `secret` against the user. Render `uri` as a QR code.
# Ok(())
# }
```

`generate_secret` is 20 random bytes, Base64 encoded. Store that string;
`verify_code` and `TotpGuard` expect it. The URI encodes it as Base32 for
authenticator apps, with SHA-1, six digits and a thirty second period. A
secret not made by `generate_secret` returns `AuthError::InvalidSecret`.

### Checking a code

Use `TotpGuard`, not `verify_code`:

```rust
use toxi_auth::security::two_factor::{CodeCheck, TotpGuard};

# fn main() {
let guard = TotpGuard::new();              // 5 attempts per user per 60s
let custom = TotpGuard::with_limit(3, 30); // or your own budget

# let secret = toxi_auth::security::two_factor::generate_secret();
match guard.check(42, &secret, "000000") {
    CodeCheck::Accepted => { /* sign them in */ }
    CodeCheck::Rejected => { /* wrong code */ }
    CodeCheck::Replayed => { /* that code has already been used */ }
    CodeCheck::RateLimited => { /* too many tries */ }
}
# let _ = custom;
# }
```

What the guard does:

- **Stops reuse.** Each code works once per user.
- **Limits guessing.** Five attempts per user per minute by default. After
  that it answers `RateLimited`, even for a correct code.
- A successful check resets the attempt count.

Codes are accepted for the current 30 second step plus or minus one.

`verify_code(secret, code)` is the bare check with no reuse or rate
limits. Use it for tests or a second factor outside sign-in.

The guard's state lives in the process. With several processes, each has
its own, so keep the last used step in shared storage if that matters.

### Storing it

A TOTP secret is needed to check codes, so it is encrypted rather than
hashed, with a key your application holds. `TotpCipher` uses AES-256-GCM.

```rust
use toxi_auth::security::{two_factor, TotpCipher};
use toxi_db::Database;

async fn enrol(
    db: &impl Database,
    user_id: i64,
    secret: &str,
    cipher: &TotpCipher,
) -> toxi_db::Result<()> {
    two_factor::enable(db, user_id, secret, cipher).await?;
    let stored = two_factor::get_secret(db, user_id, cipher).await?; // None unless enabled
    two_factor::disable(db, user_id).await?;
    let _ = stored;
    Ok(())
}
```

These read and write `users.two_factor_secret` and
`users.two_factor_enabled`, and `get_secret` returns `None` unless
`two_factor_enabled` is `1` and the column holds something. A value that
does not decrypt with your key is an error.

The key is 32 bytes, from `TotpCipher::new(&[u8; 32])` or
`TotpCipher::from_hex`. Keep it outside the database. If it is lost, users
must enrol again.

The stored value is 76 characters, so make `two_factor_secret` a
`VARCHAR(96)`. It differs on every write, so do not index or search it.

## Email verification and password reset

Both behind `database`.

```rust
use toxi_auth::security::{email_verification, password_reset};

let token = email_verification::generate_token();
assert_eq!(token.len(), 64);
assert!(token.chars().all(|c| c.is_ascii_hexdigit()));

let reset = password_reset::generate_token();
assert_eq!(reset.len(), 64);
```

32 random bytes, hex encoded.

```rust
use toxi_auth::security::{email_verification, password_reset};
use toxi_db::Database;

async fn flows(db: &impl Database, user_id: i64) -> toxi_db::Result<()> {
    // Email verification: the token goes in users.verification_token.
    let token = email_verification::create_token(db, user_id).await?;
    let ok: bool = email_verification::verify_email(db, &token).await?;
    let verified: bool = email_verification::is_verified(db, user_id).await?;
    let _ = (ok, verified);

    // Password reset: rows in password_reset_tokens, valid for an hour.
    let token = password_reset::create_token(db, user_id).await?;
    if let Some(whose) = password_reset::verify_token(db, &token).await? {
        let _ = whose;
        // change the password, then:
        password_reset::consume_token(db, &token).await?;
    }
    password_reset::cleanup_expired(db).await?;
    Ok(())
}
```

The tables:

```sql
-- users, the columns these helpers touch
verification_token  VARCHAR(64)
email_verified      INTEGER NOT NULL DEFAULT 0
two_factor_secret   VARCHAR(96)
two_factor_enabled  INTEGER NOT NULL DEFAULT 0

CREATE TABLE password_reset_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER     NOT NULL,
    token       VARCHAR(64) NOT NULL,
    expires_at  INTEGER     NOT NULL,
    created_at  INTEGER     NOT NULL
)
```

Good to know:

- Tokens are stored as a SHA-256 hash. The string `create_token` returns
  is the only copy, so mail it straight away.
- `verify_token` does not consume the token. Call `consume_token` once the
  password is actually changed, or the token stays usable until it
  expires.
- `verify_email` updates by token and reports whether a row changed, so an
  unknown token is `Ok(false)` rather than an error.
- `create_token` for a password reset inserts a new row each time and does
  not invalidate earlier ones. Delete the user's outstanding tokens first
  if you want only the newest to work.
- `cleanup_expired` deletes rows past `expires_at`. Nothing calls it for
  you; run it from a scheduled job.
