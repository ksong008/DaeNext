use super::{AppliedRuntimeReload, CoordinatedRuntimeReloadError};

pub(in crate::daed_product) type RuntimeReconciler = control_api::runtime::ProductRuntimeReconciler<
    AppliedRuntimeReload,
    CoordinatedRuntimeReloadError,
>;
pub(in crate::daed_product) type RuntimeReconcileRequest =
    control_api::runtime::ProductRuntimeReconcileRequest<
        AppliedRuntimeReload,
        CoordinatedRuntimeReloadError,
    >;
pub(in crate::daed_product) type RuntimeReconcileAdmission =
    control_api::runtime::ProductRuntimeReconcileAdmission<
        AppliedRuntimeReload,
        CoordinatedRuntimeReloadError,
    >;

#[cfg(test)]
#[path = "../../tests/unit/daed_product/runtime_reconcile.rs"]
mod tests;
