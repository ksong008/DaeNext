pub use web_server::{ProductApiRoute, classify_product_api_route};

#[cfg(test)]
#[path = "../tests/unit/routes.rs"]
mod tests;
