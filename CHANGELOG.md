# Changelog: `toxi-auth`

Per-crate history extracted from the monolith changelog
([toxi-rs/toxi-auth](https://github.com/toxi-rs/toxi-auth/blob/main/CHANGELOG.md)),
which remains the full documentation hub.

## 4.0.0 - 2026-12-18

### Security

- `two_factor::generate_provisioning_uri` wrote the Base64 secret into the `otpauth://` URI, which the scheme defines as Base32. An authenticator app scanned the QR code, read the characters as Base32, derived different bytes and generated codes that could never verify, so nobody could finish enrolling in two-factor at the moment they were trying to turn it on. The URI now carries the same twenty bytes in unpadded RFC 4648 Base32, and states the algorithm, digit count and period rather than leaving them to the app. Secrets already stored are unaffected: storage and verification were always Base64 and still are, so no migration is needed and existing enrolments keep working. Anyone who shipped two-factor on an earlier 4.0.0 build should expect users who never completed enrolment, and they can simply enrol again.

- Sessions never expired. Nothing called `Session::is_expired`, so a stolen cookie worked for as long as the process lived. Expired entries are refused and removed on read.
- Sessions are stored under a hash of the id, so reading the store no longer hands over usable ids.
- API keys are header-only. A key in a query string lands in access logs, referrers and proxy history. `allow_query_param()` restores it.
- `RequireRole::require` and `RequirePermission::require` refuse with 403 rather than returning a bool, so authorization is enforced by calling them rather than by remembering to test the answer. `check()` is still there, returns a bool and carries `#[must_use]`, but note that `#[must_use]` does not fire on `guard.check(&req).await?;`, because `?` consumes the `Result` and the bare `bool` it yields is not itself must-use. Use `require()`.
- `exchange_code` never compared the code's `client_id` to the client redeeming it, so a second client with a valid secret of its own could spend the first one's code.
- The OAuth client secret was compared with `!=`, which reports how much of a guess was right. Constant time now.
- A TOTP code could be replayed. A verified code consumes its step, and attempts are capped per user per window.
- `verify_password_or_dummy` hashes against a fixed dummy when there is no stored hash, so a sign-in for an unknown address takes the same time as one for a known address. This crate has no sign-in function of its own, so it is a helper callers have to reach for; nothing here calls it, and a caller that returns early on an unknown address still leaks which addresses exist.
- `verify_token` read the user id with `unwrap_or(0)`, so a column it could not read became a valid reset token for user 0.
- Password reset and email verification tokens were written to the database exactly as they were mailed out, so `SELECT token FROM password_reset_tokens` was a list of working password resets and `SELECT verification_token FROM users` a list of working verifications. Both columns now hold the SHA-256 of the token and both lookups match on that digest, the way the session store and the API key store already did. The string `create_token` returns stays the only usable copy. Column widths are unchanged: a 32 byte token in hex and its SHA-256 in hex are both 64 characters.
- TOTP secrets were stored as the Base64 that generates codes, so a read of `users` was a two-factor bypass for every enrolled user. A secret cannot be hashed, because verifying a code means generating it, so it is encrypted instead: `TotpCipher` is AES-256-GCM with a fresh 96 bit nonce per write, under a 32 byte key the application holds and the database does not. `two_factor::enable` and `get_secret` take `&TotpCipher`. A column that will not decrypt under the key given is an error rather than a `None`, because the wrong key reading as "two-factor is off" waves the user straight through.
- `OAuth2Client::exchange_code_with_state` compared the returned `state` with `!=`, which reports how much of a guess was right, while the provider side of the same crate already compared a client secret in constant time. Both are constant time now, with the length compared in the clear.

### Added

- `redis` and `oauth2` features, both on by default here.
- A `database` feature, on by default here, holding everything that reads a toxi-db database: `authorization`, `api_key`, `api_key_middleware`, the token stores in `security` and `Role::permissions` / `Role::has_permission`. With it off, toxi-db is not compiled at all and what is left is JWT, sessions in memory and Redis, OAuth2, Argon2 hashing, the `Role` and `Permission` types and the TOTP maths. Through the facade, `database` turns it on, so `toxi = "4"` is unchanged and `features = ["auth"]` without `database` is now a real build.

### Fixed

- The OAuth2 token exchange could not complete against GitHub. The request did not send `Accept: application/json`, and GitHub answers a token request with `application/x-www-form-urlencoded` unless it is asked for JSON, so the response was parsed as JSON and failed. Measured against a live deployment: every GitHub sign-in ended in `OAuth2 exchange failed: Token error: error decoding response body` and a 500, for a perfectly good authorization code. Both the exchange and the refresh now ask for JSON. A non-success status from a token endpoint is also reported as one rather than being handed to the parser, and a body that does not parse is described by its status, content type and length. The body itself is never put in the error, because a token endpoint answering in the wrong encoding is answering correctly, and that body holds the access token.

- The userinfo request carried no `User-Agent` and did not ask for JSON. GitHub's API refuses a request without a `User-Agent` and reqwest sends none of its own, so a sign-in that got past the token exchange failed at the profile lookup. The client now names itself, asks for JSON, and reports a refusal with its status and the reason the endpoint gave, which is the part worth reading. A success that does not parse is still described by content type and length only, because that body is the user's profile.


- The crate only built because something else in the graph turned on `rand_core`'s `getrandom`, which in practice meant toxi-db. On its own it failed with `no OsRng in the root` out of `hasher.rs`. `argon2` now asks for `std` itself.

### Documentation

- `docs/authorization.md` gives `Granted` the treatment it needs, because the `check` to `require` move is the likeliest upgrade stumble in this crate. It spells out why the attribute had to move onto a type: `#[must_use]` on a function marks the value returned, which for a `ToxiResult<bool>` is the `Result`, and `guard.check(&req).await?;` uses that `Result`, so the bare `bool` that `?` yields is dropped without a word. `Granted` carries the attribute itself and that line now warns with `unused 'Granted' that must be used`. `tests/granted_test.rs` pins the contract: `require` passes a holder and answers 403 naming the role, `check` answers either way, and a request with no user id in its extensions is 401 rather than 403.
- `docs/features.md`, `docs/jwt.md`, `docs/sessions.md`, `docs/api-keys.md`, `docs/oauth2.md` and `docs/passwords-and-2fa.md`, with the README reduced to a map over them and a table of what is hashed, what is constant-time and what is refused. Every example in all seven compiles, and the Redis session behaviour each one describes was checked against a live server: a 4.0.0 session is stored under the SHA-256 of its id with the hash in the record in place of the id, a 3.x session is invisible to a plain store, and `with_legacy_lookup` reads one, rewrites it under its hash, removes the old key and leaves it resolvable by the plain store.
- Where a JWT secret, an OAuth2 client secret or a Redis session URL appears, it comes from the environment through toxi-config rather than sitting in a file. A `toxi.toml` value can name the variable as `$NAME`, `${NAME}` or `${NAME:-default}`, so the shape of the configuration stays in the repository and the secret stays on the host, and a name with no value behind it stops the load instead of reaching the token endpoint as an empty string.
- Three things the token surface does that a caller has to plan around were undocumented: a JWT is HS256 with `exp` required and checked at 60 seconds of leeway while `nbf` is carried and not enforced, how reset and verification tokens sit in their columns, and how a TOTP secret does. Each is now stated where someone would look for it.

### Changed

- **Breaking:** `RequireRole::check` and `RequirePermission::check` return `Granted` rather than `bool`. `#[must_use]` on a `ToxiResult<bool>` is lost the moment `?` unwraps it, so `guard.check(&req).await?;` compiled silently and threw the answer away, which is the mistake the attribute was added to catch. `Granted` carries the attribute itself, so that line now warns. Call `.granted()` for the bool, or use `require()`.

- **Breaking:** sessions written by 3.x stop resolving, because of the hashed key. `RedisSessionStore::with_legacy_lookup` reads them once.
- **Breaking:** an API key in the query string is refused unless `allow_query_param()` is set.
- **Breaking:** without the `redis` feature there is no `RedisSessionStore` or `SessionManager::new_redis`, and without `oauth2` there is no `oauth2` module. The facade no longer turns either on with `auth`.
- **Breaking:** `two_factor::enable(db, user_id, secret)` and `two_factor::get_secret(db, user_id)` take a fourth and third argument, `&TotpCipher`. There is no plaintext path: an optional one is the one everybody leaves on.
- **Breaking:** `users.two_factor_secret` holds 76 characters rather than 28, so the column wants `VARCHAR(96)`. Secrets stored by an earlier 4.0.0 build do not decrypt and those users enrol again.
- The direct `sqlx` dependency is down to `derive`.
- `chrono` is optional and rides with the `database` feature, which is the only half of the crate that stamps a row.
- `security.rs` is `security/mod.rs` and `security/tests.rs`, so no file in the crate is over 500 lines.

## 3.2.1 - 2026-12-17

- Twenty-seven queries across sign-in, API keys, RBAC and email verification went through `execute_query` / `fetch_one` / `fetch_all`, which hand SQL to the backend untranslated. Every `?` placeholder in the auth layer would have failed on PostgreSQL. They go through `toxi_db::query` and the `_sql` methods now.
- The authorization service is tested against a real database rather than a mock whose `execute` returned `Ok(1)` for everything.

## 3.2.0 - 2026-09-28

- **toxi-auth** (`3.2.0`): password hashes use a fresh random salt per
  password. The previous fixed salt made identical passwords hash
  identically. Stored hashes remain verifiable; new hashes differ.
