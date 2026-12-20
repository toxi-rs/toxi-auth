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

### Added

- `redis` and `oauth2` features, both on by default here.
- A `database` feature, on by default here, holding everything that reads a toxi-db database: `authorization`, `api_key`, `api_key_middleware`, the token stores in `security` and `Role::permissions` / `Role::has_permission`. With it off, toxi-db is not compiled at all and what is left is JWT, sessions in memory and Redis, OAuth2, Argon2 hashing, the `Role` and `Permission` types and the TOTP maths. Through the facade, `database` turns it on, so `toxi = "4"` is unchanged and `features = ["auth"]` without `database` is now a real build.

### Fixed

- The crate only built because something else in the graph turned on `rand_core`'s `getrandom`, which in practice meant toxi-db. On its own it failed with `no OsRng in the root` out of `hasher.rs`. `argon2` now asks for `std` itself.

### Changed

- **Breaking:** `RequireRole::check` and `RequirePermission::check` return `Granted` rather than `bool`. `#[must_use]` on a `ToxiResult<bool>` is lost the moment `?` unwraps it, so `guard.check(&req).await?;` compiled silently and threw the answer away, which is the mistake the attribute was added to catch. `Granted` carries the attribute itself, so that line now warns. Call `.granted()` for the bool, or use `require()`.

- **Breaking:** sessions written by 3.x stop resolving, because of the hashed key. `RedisSessionStore::with_legacy_lookup` reads them once.
- **Breaking:** an API key in the query string is refused unless `allow_query_param()` is set.
- **Breaking:** without the `redis` feature there is no `RedisSessionStore` or `SessionManager::new_redis`, and without `oauth2` there is no `oauth2` module. The facade no longer turns either on with `auth`.
- The direct `sqlx` dependency is down to `derive`.

## 3.2.1 - 2026-12-17

- Twenty-seven queries across sign-in, API keys, RBAC and email verification went through `execute_query` / `fetch_one` / `fetch_all`, which hand SQL to the backend untranslated. Every `?` placeholder in the auth layer would have failed on PostgreSQL. They go through `toxi_db::query` and the `_sql` methods now.
- The authorization service is tested against a real database rather than a mock whose `execute` returned `Ok(1)` for everything.

## 3.2.0 - 2026-09-28

- **toxi-auth** (`3.2.0`): password hashes use a fresh random salt per
  password. The previous fixed salt made identical passwords hash
  identically. Stored hashes remain verifiable; new hashes differ.
