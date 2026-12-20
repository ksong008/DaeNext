thread_local! { pub(super) static BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
