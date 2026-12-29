# Authorization: roles, permissions and `Granted`

The guards read from a `RoleStore`. With the `database` feature, a
`toxi-db` `Database` is one and works on SQLite, PostgreSQL and MySQL. On
any other data layer, implement `RoleStore` yourself: see
[Your own store](#your-own-store).

## `require()` or `check()`

`require()` **enforces**. It returns `Ok(())` when the user holds the role
or permission, and `Error::Forbidden` (403) when not, so `?` refuses the
request:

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

`Granted` is `#[must_use]`, so writing `guard.check(&req).await?;` on its
own gives a warning: use `require()` to refuse, or take the bool out.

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

### Upgrading from 3.x

| 3.x | 4.0.0 |
|---|---|
| `guard.check(&req).await?;` | `guard.require(&req).await?;` |
| `if guard.check(&req).await? { .. }` | `if guard.check(&req).await?.granted() { .. }` |
| `let ok: bool = guard.check(&req).await?;` | `let ok: bool = guard.check(&req).await?.into();` |

## Where the user id comes from

Both guards read an `i64` out of the request extensions:

```rust
# use toxi_core::ToxiRequest;
# fn example(req: &ToxiRequest) -> Option<i64> {
req.extensions().get::<i64>().copied()
# }
```

With nothing there, both answer `Error::Unauthorized("User not
authenticated")`. These put it there:

- `AuthMiddleware`, after verifying a JWT, inserts the `Claims` and, when
  `claims.sub` parses as an `i64`, the id as well. A subject that is not
  numeric leaves the claims in place and no id, so the guards will refuse.
- `ApiKeyMiddleware::authenticate`, after verifying a key, inserts the
  key's `user_id`.
- `SessionMiddleware` inserts the `Session`, the `user_id` as a `String`,
  and the same value as an `i64` when it parses.

A database error is reported as
`Error::InternalServerError("Database error")`, with no detail sent to the
client.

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

The `description` columns may be `NULL`; every other column is required.

## Your own store

`RoleStore` is two async methods. Implement it over whatever holds your
roles, a Diesel pool, a SeaORM connection, a plain sqlx pool or an HTTP
call, and hand it to the guards in place of the database:

```rust
use sqlx::SqlitePool;
use toxi_auth::{RequireRole, RoleStore, StoreResult};
use toxi_core::{Result as ToxiResult, ToxiRequest};

#[derive(Clone)]
struct Roles(SqlitePool);

#[async_trait::async_trait]
impl RoleStore for Roles {
    async fn has_role(&self, user_id: i64, role: &str) -> StoreResult<bool> {
        let hit: Option<i64> = sqlx::query_scalar(
            "select 1 from user_roles ur join roles r on r.id = ur.role_id \
             where ur.user_id = ? and r.name = ?",
        )
        .bind(user_id)
        .bind(role)
        .fetch_optional(&self.0)
        .await?;
        Ok(hit.is_some())
    }

    async fn has_permission(&self, user_id: i64, permission: &str) -> StoreResult<bool> {
        let _ = (user_id, permission);
        Ok(false)
    }
}

async fn admin_only(req: &ToxiRequest, roles: Roles) -> ToxiResult<&'static str> {
    RequireRole::new("admin", roles).require(req).await?;
    Ok("ok")
}
```

Any error type converts into `StoreError` with `?`. The guards log it and
answer `Error::InternalServerError("Database error")`. Your tables can be
shaped however you like; the SQL under [The tables](#the-tables) is only
what the toxi-db store runs.

## `AuthorizationService`

Behind `database`. The same questions without a request, for code that already knows the user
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

These return plain `bool`. Assigning a role twice is not an error. Add a
unique index on `user_roles (user_id, role_id)` to keep pairs unique under
concurrent writes.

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
that models permissions as a pair. The guards match on `name`.
