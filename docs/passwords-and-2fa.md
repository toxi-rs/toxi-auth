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

`verify_password` answers `Ok(false)` for a wrong password and
`Err(AuthError::HashError)` for a stored string that is not a parseable
PHC hash, so the two cases are distinguishable: the first is a failed
sign-in, the second is bad data.

The hash is a self-describing PHC string carrying the algorithm, the
parameters and the salt, so raising the parameters later does not
invalidate what is stored. Old hashes keep verifying with the parameters
they were made with; rehash on a successful sign-in if you want to move
them forward.

## Not leaking which accounts exist

A sign-in that skips the hash when the address is unknown answers in
microseconds where a real account takes tens of milliseconds. That
difference is a list of your users, readable from outside.

`verify_password_or_dummy` takes `Option<&str>` and, when it is `None`,
verifies against a fixed Argon2id hash at the same parameters before
returning `false`:

```rust
use toxi_auth::verify_password_or_dummy;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let stored: Option<String> = None; // no such user
assert!(!verify_password_or_dummy("whatever", stored.as_deref())?);
# Ok(())
# }
```

Two things to be honest about. Nothing in this crate calls it, because
there is no sign-in function here to call it from: it is a helper you have
to reach for. And it only buys you anything if the rest of the handler is
shaped to match. A handler that returns early on an unknown address, or
that answers "no such user" and "wrong password" differently, still tells
the caller which addresses exist.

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

`generate_secret` is 20 random bytes, Base64 encoded. That Base64 is what
you store and what `verify_code` expects.

The URI carries the same twenty bytes as unpadded RFC 4648 Base32, which
is what the `otpauth` scheme defines and what every authenticator app
reads. Base64 and Base32 are different encodings of the same bytes, so the
two forms are not interchangeable and the conversion happens inside
`generate_provisioning_uri`. A secret that is not the Base64 this module
produces is `AuthError::InvalidSecret` rather than a URI that scans and
then never verifies.

The algorithm, digit count and period are written into the URI rather than
left to the app's defaults, so what the app shows is what the verifier
expects: SHA-1, six digits, thirty seconds.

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

What the guard adds over a bare verification:

- **Replay.** A code is valid for a 90 second window, so an intercepted
  one is usable until that window passes. The guard records the counter
  step a code belonged to and refuses anything at or below it, per user.
- **Guessing.** Six digits is a million possibilities, and a window holds
  three steps. Without a limit, that is reachable. The guard allows five
  attempts per user per minute by default, and answers `RateLimited`
  after that, including for a correct code.
- A successful check resets the attempt counter.

Code comparison is constant time, through `subtle::ConstantTimeEq`,
against each step in the window.

`verify_code(secret, code)` is the bare check: no replay protection, no
throttling, the same code accepted for the whole window, unlimited
attempts. It is there for a second factor on something that is not a
sign-in, and for tests.

The guard's state is a `HashMap` in the process, swept once it holds 1024
users. A deployment running several processes gets one guard per process,
and a code replayed against a different process will be accepted. If that
matters, keep the last used step in shared storage instead.

### Storing it

A TOTP secret cannot be hashed: verifying a code means generating it, and
that needs the original twenty bytes back. So it is encrypted instead,
with a key your application holds and the database does not.
`TotpCipher` is AES-256-GCM with a fresh 96 bit nonce per write.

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
`two_factor_enabled` is `1` and the column holds something. A column that
will not decrypt under the key you passed is an error rather than a
`None`, because the wrong key reading as "two-factor is off" waves the
user through.

The key is thirty-two bytes, from `TotpCipher::new(&[u8; 32])` or
`TotpCipher::from_hex`, and it belongs somewhere other than the database
holding the column. Lose it and every enrolled user enrols again; leak it
alongside a dump and the encryption bought nothing.

The sealed value is Base64 of nonce, ciphertext and tag, 76 characters
for a secret from `generate_secret`, so give `two_factor_secret` a
`VARCHAR(96)`. The same secret seals differently every time, so do not
search or index on that column.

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

32 random bytes, hex encoded, from the thread RNG.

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

Points worth knowing:

- Both kinds of token are stored as the SHA-256 of what was mailed out,
  and looked up by that digest, so the value in the row cannot be
  replayed. The string `create_token` returns is the only copy. The token
  is 32 random bytes, so a plain digest is enough: there is nothing to
  grind and nothing to rainbow-table. The column still holds 64
  characters.
- `verify_token` reads the user id with `try_get` and propagates a read
  failure as an error. It does not default, because a column that cannot
  be read defaulting to `0` is a valid reset token for whoever user 0 is.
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
