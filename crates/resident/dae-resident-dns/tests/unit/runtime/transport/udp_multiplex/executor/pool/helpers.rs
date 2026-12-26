use super::*;

impl ResidentDnsUdpActorPool {
    pub(in super::super) fn poison_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.runtime.lock().unwrap();
            panic!("injected UDP runtime poison");
        }));
    }
}
