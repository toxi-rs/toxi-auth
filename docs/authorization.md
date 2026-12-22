# Authorization: roles, permissions and `Granted`

Behind the `database` feature. Everything here reads a `toxi-db`
`Database`, so the guards take one and the queries are translated for
whichever backend it is connected to.

## `require()` or `check()`

Two methods, and the difference is the whole design.

`require()` **enforces**. It returns `Ok(())` when the subject holds what
was asked for, and `Error::Forbidden` when it does not. Because the refusal
is the error, `?` propagates it and there is nothing to remember:

```rust
use std::sync::Arc;
use toxi_auth::{RequirePermission, RequireRole};
use toxi_core::{Result as ToxiResult, ToxiRequest};
use toxi_db::Database;

async fn delete_post(req: &ToxiRequest, db: Arc<dyn Database>) -> ToxiResult<&'static str> {
    RequireRole::new("editor", db.clone()).require(req).await?;
    RequirePermission::new("posts.delete", db).require(req).await?;
    Ok("deleted")
}
```

`check()` **answers**. It returns `Granted`, which you unwrap into a `bool`
when the point is to branch rather than refuse:

```rust
use std::sync::Arc;
use toxi_auth::RequirePermission;
use toxi_core::{Result as ToxiResult, ToxiRequest};
use toxi_db::Database;

async fn render(req: &ToxiRequest, db: Arc<dyn Database>) -> ToxiResult<&'static str> {
    let can_edit = RequirePermission::new("posts.edit", db).check(req).await?;
    Ok(if can_edit.granted() { "editor view" } else { "reader view" })
}
```

## Why `Granted` and not `bool`

`check` used to return `ToxiResult<bool>` with `#[must_use]` on it. The
attribute looks like it covers the case it was added for, and it does not.
`#[must_use]` on a function marks the returned value, which is the
`Result`. Writing

```text
guard.check(&req).await?;
```

uses that `Result`: `?` consumes it. What `?` yields is a bare `bool`, and
`bool` is not a must-use type, so dropping it warns about nothing. The line
reads like a check, compiles clean, and enforces nothing.

`Granted` is a one-field wrapper carrying the attribute itself:

```rust
# use toxi_auth::Granted;
# fn main() {}
// #[must_use = "this only reports whether it is held; use require() to refuse the request"]
// pub struct Granted(bool);
```

Because the attribute is on the type rather than on the `Result`, it
survives the `?` and the same line now warns. Three ways out, in order of
preference:

```rust
use std::sync::Arc;
use toxi_auth::RequireRole;
use toxi_core::{Result as ToxiResult, ToxiRequest};
use toxi_db::Database;

async fn three_ways(req: &ToxiRequest, db: Arc<dyn Database>) -> ToxiResult<()> {
    let guard = RequireRole::new("admin", db);

    // 1. You meant to refuse the request. Use require().
    guard.require(req).await?;

    // 2. You meant to branch. Take the bool out.
    let allowed: bool = guard.check(req).await?.granted();

    // 3. The same, through From.
    let also: bool = guard.check(req).await?.into();

    let _ = (allowed, also);
    Ok(())
}
```

`Granted` is `Copy`, `Clone`, `Debug`, `PartialEq` and `Eq`, so it compares
and prints like the bool it wraps.

### Upgrading

This is the one change in 4.0.0 most likely to stop a build. The fixes are
mechanical:

| 3.x | 4.0.0 |
|---|---|
| `guard.check(&req).await?;` | `guard.require(&req).await?;` |
| `if guard.check(&req).await? { .. }` | `if guard.check(&req).await?.granted() { .. }` |
| `let ok: bool = guard.check(&req).await?;` | `let ok: bool = guard.check(&req).await?.into();` |

A line of the first kind that the compiler now warns about is worth reading
twice before you reach for `.granted()`: it was not enforcing anything, so
the question is what it was supposed to do.

## Where the user id comes from

Both guards read an `i64` out of the request extensions:

```rust
# use toxi_core::ToxiRequest;
# fn example(req: &ToxiRequest) -> Option<i64> {
req.extensions().get::<i64>().copied()
# }
```

With nothing there, both answer `Error::Unauthorized("User not
authenticated")`. Two things in this crate put it there:

- `AuthMiddleware`, after verifying a JWT, inserts the `Claims` and, when
  `claims.sub` parses as an `i64`, the id as well. A subject that is not
  numeric leaves the claims in place and no id, so the guards will refuse.
- `ApiKeyMiddleware::authenticate`, after verifying a key, inserts the
  key's `user_id`.
- `SessionMiddleware` inserts the `Session`, the `user_id` as a `String`,
  and the same value as an `i64` when it parses.

A database error inside either guard is reported as
`Error::InternalServerError("Database error")`, without the underlying
message, so nothing about the schema reaches the client.

## The tables

`RequireRole` runs:

```sql
SELECT 1 FROM roles r
INNER JOIN user_roles ur ON r.id = ur.role_id
WHERE ur.user_id = ? AND r.name = ?
LIMIT 1
```

`RequirePermission` runs:

```sql
SELECT 1 FROM permissions p
INNER JOIN role_permissions rp ON p.id = rp.permission_id
INNER JOIN user_roles ur ON rp.role_id = ur.role_id
WHERE ur.user_id = ? AND p.name = ?
LIMIT 1
```

So the schema this crate expects is:

| Table | Columns it reads |
|---|---|
| `roles` | `id`, `name`, `description`, `created_at`, `updated_at` |
| `permissions` | `id`, `name`, `resource`, `action`, `description`, `created_at`, `updated_at` |
| `user_roles` | `user_id`, `role_id` |
| `role_permissions` | `role_id`, `permission_id` |

Permissions reach a user only through a role. There is no direct
user-to-permission grant.

The `description` columns are `Option<String>` on the structs and
everything else is required, which matters because `Role` and `Permission`
are read with `sqlx::FromRow` by column name: a `SELECT r.*` has to return
all five columns of `roles`, or the row fails to map.

## `AuthorizationService`

The same questions without a request, for code that already knows the user
id: background jobs, admin tooling, tests.

```rust
use std::sync::Arc;
use toxi_auth::AuthorizationService;
use toxi_db::Database;

async fn grant(db: Arc<dyn Database>) -> toxi_db::Result<()> {
    let auth = AuthorizationService::new(db);

    let is_admin: bool = auth.user_has_role(1, "admin").await?;
    let can: bool = auth.user_can(1, "posts.delete").await?;
    let roles = auth.user_roles(1).await?;
    let perms = auth.user_permissions(1).await?;

    auth.assign_role(1, 2).await?;
    auth.remove_role(1, 2).await?;

    let _ = (is_admin, can, roles, perms);
    Ok(())
}
```

These return plain `bool`, not `Granted`: there is no request to refuse, so
there is nothing for the wrapper to protect.

`assign_role` reads before it writes rather than relying on an upsert, so
it is portable across the three backends and assigning a role twice is not
an error. It is two statements and not atomic; a unique index on
`(user_id, role_id)` is what actually keeps the pair unique.

## `Role::permissions`

```rust
use toxi_auth::Role;
use toxi_db::Database;

async fn perms(db: &impl Database, role: &Role) -> toxi_db::Result<usize> {
    let all = role.permissions(db).await?;
    let can_delete = role.has_permission(db, "posts.delete").await?;
    let _ = can_delete;
    Ok(all.len())
}
```

`Permission::matches(resource, action)` compares the two columns, for code
that models permissions as a pair rather than by name. Nothing in the
guards uses it: they match on `name`.
