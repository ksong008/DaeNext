use super::*;

thread_local! {
    pub(super) static USER_QUERY_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn reset_user_query_count_for_current_thread() {
    USER_QUERY_COUNT.set(0);
}

pub fn user_query_count_for_current_thread() -> usize {
    USER_QUERY_COUNT.get()
}

pub fn load_user_by_id(state: &Path, id: i64) -> io::Result<Option<ProductUserRecord>> {
    ensure_state_schema(state)?;
    let conn = open_state_connection(state)?;
    query_user(
        &conn,
        "SELECT id, username, password_hash, jwt_secret, json_storage, avatar, name FROM users WHERE id = ?1",
        params![id],
    )
}
