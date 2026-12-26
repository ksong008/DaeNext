use super::*;

#[path = "physical_owner/admission.rs"]
mod admission;
#[path = "physical_owner/admission_async.rs"]
mod admission_async;
#[path = "physical_owner/fixtures.rs"]
mod fixtures;
#[path = "physical_owner/identity.rs"]
mod identity;
#[path = "physical_owner/isolation.rs"]
mod isolation;
#[path = "physical_owner/lifecycle.rs"]
mod lifecycle;
#[path = "physical_owner/single_flight.rs"]
mod single_flight;
#[path = "physical_owner/single_flight_terminal.rs"]
mod single_flight_terminal;
#[path = "physical_owner/task_join.rs"]
mod task_join;
#[path = "physical_owner/task_scope.rs"]
mod task_scope;
