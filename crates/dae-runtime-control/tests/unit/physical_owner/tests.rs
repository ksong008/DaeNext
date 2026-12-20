use super::*;

#[path = "tests/admission.rs"]
mod admission;
#[path = "tests/admission_async.rs"]
mod admission_async;
#[path = "tests/fixtures.rs"]
mod fixtures;
#[path = "tests/identity.rs"]
mod identity;
#[path = "tests/isolation.rs"]
mod isolation;
#[path = "tests/lifecycle.rs"]
mod lifecycle;
#[path = "tests/single_flight.rs"]
mod single_flight;
#[path = "tests/single_flight_terminal.rs"]
mod single_flight_terminal;
#[path = "tests/task_join.rs"]
mod task_join;
#[path = "tests/task_scope.rs"]
mod task_scope;
