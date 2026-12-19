pub(crate) use dae_resident_transport::{
    Hysteria2OwnerRegistryHandle, Hysteria2TransportLease, start_hysteria2_owner_registry,
    start_hysteria2_owner_registry_on,
};

#[cfg(test)]
#[path = "hysteria2_owner/tests.rs"]
mod tests;
