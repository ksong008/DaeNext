use super::*;

#[path = "source_materialization/fixtures.rs"]
mod helpers;
use self::helpers::*;
#[path = "source_materialization/classified.rs"]
mod classified;
#[path = "source_materialization/failures.rs"]
mod failures;
#[path = "source_materialization/production.rs"]
mod production;
