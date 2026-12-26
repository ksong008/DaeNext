std::thread_local! {
    pub(super) static SOURCE_MATRIX_BUILDER_CALLS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
}

pub(super) fn reset_source_matrix_builder_calls() {
    SOURCE_MATRIX_BUILDER_CALLS.with(|calls| calls.set(0));
}

pub(super) fn source_matrix_builder_calls() -> usize {
    SOURCE_MATRIX_BUILDER_CALLS.with(std::cell::Cell::get)
}
