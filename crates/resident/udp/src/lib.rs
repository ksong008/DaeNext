#![recursion_limit = "256"]

pub mod plan {
    // Preserve the public matrix paths without importing bindings through adapters.
    pub use adapters::adapter_matrix::*;
    pub use proxy_model::*;
}

mod udp;

pub use udp::*;
