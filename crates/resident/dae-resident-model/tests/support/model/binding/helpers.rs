use super::*;

impl ResidentProxyBinding {
    pub fn resident(
        plan: Arc<ResidentProxyPlan>,
        generation: OwnerGeneration,
    ) -> Result<Self, String> {
        if generation.get() == 0 {
            return Err("resident proxy binding generation must be nonzero".to_owned());
        }
        Self::new(plan, ResidentProxyBindingScope::Resident, generation)
    }

    pub fn with_control_socket_mark(mut self, mark: u32) -> Self {
        self.apply_control_socket_mark(mark);
        self
    }

    pub const fn scope(&self) -> ResidentProxyBindingScope {
        self.scope
    }

    pub const fn xhttp_reuse_policy(&self) -> ResidentXhttpReusePolicy {
        self.xhttp_reuse
    }
}
