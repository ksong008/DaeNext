use super::*;

pub(super) fn spawn_resident_runtime_task<F>(
    name: &'static str,
    kind: &'static str,
    stack_bytes: Option<usize>,
    run: F,
) -> ResidentRuntimeTask
where
    F: FnOnce() + Send + 'static,
{
    dae_resident_runtime::spawn_resident_runtime_thread(
        name,
        kind,
        ResidentRuntimeTaskRole::Workload,
        stack_bytes,
        run,
    )
}

impl ResidentRuntimeOwner {
    pub(crate) fn spawn_thread<F>(&mut self, name: &'static str, kind: &'static str, run: F)
    where
        F: FnOnce() + Send + 'static,
    {
        self.tasks
            .push(spawn_resident_runtime_task(name, kind, None, run));
    }

    pub(super) fn shutdown_with_grace(&mut self, grace: Duration) -> Value {
        let workload = self.shutdown_workloads(grace);
        shutdown_resident_runtime_owner(self, workload, grace)
    }
}
