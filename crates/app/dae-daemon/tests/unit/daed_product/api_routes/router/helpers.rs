use super::*;

pub(in crate::daed_product) fn route_request(
    app: &AppState,
    request: &HttpRequest,
) -> HttpResponse {
    route_request_with_context(app, request, ProductHttpRequestContext::default())
}
