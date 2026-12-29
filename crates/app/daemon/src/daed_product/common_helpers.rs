use super::{AppState, HttpRequest, UserRecord, io, verify_token};

pub(super) fn authenticate_request(
    app: &AppState,
    request: &HttpRequest,
) -> io::Result<Option<UserRecord>> {
    let Some(token) = request_token(request) else {
        return Ok(None);
    };
    verify_token(&app.state, token)
}

pub(super) fn authenticate_user_id(
    app: &AppState,
    request: &HttpRequest,
) -> io::Result<Option<i64>> {
    let Some(token) = request_token(request) else {
        return Ok(None);
    };
    control_api::auth_crypto::verify_token_user_id(&app.state, token)
}

fn request_token(request: &HttpRequest) -> Option<&str> {
    request
        .headers
        .get("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            if request.method == "GET"
                && (request.path == "/api/events/runtime"
                    || (request.path == "/api/events/logs"
                        && !request.query.contains_key("generation")))
            {
                request
                    .query
                    .get("access_token")
                    .and_then(|values| values.first())
                    .map(String::as_str)
            } else {
                None
            }
        })
}
