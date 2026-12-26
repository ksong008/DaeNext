use super::*;

pub(crate) fn begin_password_execution_probe(password: &str) {
    password::begin_password_execution_probe(password);
}

pub(crate) fn finish_password_execution_probe() -> Vec<String> {
    password::finish_password_execution_probe()
}

pub(super) fn record_password_execution_thread(password: &str) {
    password::record_password_execution_thread(password);
}
