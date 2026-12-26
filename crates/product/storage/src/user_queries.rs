use crate::{
    ProductUserRecord, ensure_state_schema, open_live_state_reader, open_state_connection,
    sqlite_io_error,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use std::io;
use std::path::Path;

pub fn load_user_by_username(
    state: &Path,
    username: &str,
) -> io::Result<Option<ProductUserRecord>> {
    ensure_state_schema(state)?;
    load_user_by_username_without_schema_check(state, username)
}

pub fn load_user_by_username_without_schema_check(
    state: &Path,
    username: &str,
) -> io::Result<Option<ProductUserRecord>> {
    let conn = open_state_connection(state)?;
    query_user(
        &conn,
        "SELECT id, username, password_hash, jwt_secret, json_storage, avatar, name FROM users WHERE username = ?1",
        params![username],
    )
}

pub fn load_user_token_identity(state: &Path, username: &str) -> io::Result<Option<(i64, String)>> {
    open_live_state_reader(state, None)?
        .query_row(
            "SELECT id, jwt_secret FROM users WHERE username = ?1",
            params![username],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_io_error)
}

pub fn query_user<P>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> io::Result<Option<ProductUserRecord>>
where
    P: rusqlite::Params,
{
    #[cfg(any(test, feature = "test-support"))]
    USER_QUERY_COUNT.with(|count| count.set(count.get().saturating_add(1)));

    conn.query_row(sql, params, |row| {
        Ok(ProductUserRecord::new(
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get::<_, Option<String>>(4)?
                .unwrap_or_else(|| "{}".to_owned()),
            row.get(5)?,
            row.get(6)?,
        ))
    })
    .optional()
    .map_err(sqlite_io_error)
}

pub fn user_resource(user: &ProductUserRecord) -> Value {
    let mut map = Map::new();
    map.insert("username".to_owned(), json!(user.username()));
    if let Some(name) = user.name() {
        map.insert("name".to_owned(), json!(name));
    }
    if let Some(avatar) = user.avatar() {
        map.insert("avatar".to_owned(), json!(avatar));
    }
    Value::Object(map)
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../tests/support/user_queries/helpers.rs"]
mod test_support;
#[cfg(any(test, feature = "test-support"))]
use self::test_support::USER_QUERY_COUNT;
#[cfg(any(test, feature = "test-support"))]
pub use self::test_support::{
    load_user_by_id, reset_user_query_count_for_current_thread, user_query_count_for_current_thread,
};

pub fn update_user_profile(
    conn: &Connection,
    user: &mut ProductUserRecord,
    username: String,
    name: Option<String>,
    avatar: Option<String>,
) -> io::Result<()> {
    let updated = conn
        .execute(
            "UPDATE users SET username = ?1, name = ?2, avatar = ?3 WHERE id = ?4",
            params![username, name, avatar, user.id()],
        )
        .map_err(sqlite_io_error)?;
    if updated == 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, "user not found"));
    }
    user.set_username(username);
    user.set_name(name);
    user.set_avatar(avatar);
    Ok(())
}

pub fn update_user_credentials(
    conn: &Connection,
    id: i64,
    password_hash: &str,
    secret: &str,
) -> io::Result<()> {
    let updated = conn
        .execute(
            "UPDATE users SET password_hash = ?1, jwt_secret = ?2 WHERE id = ?3",
            params![password_hash, secret, id],
        )
        .map_err(sqlite_io_error)?;
    if updated == 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, "user not found"));
    }
    Ok(())
}
