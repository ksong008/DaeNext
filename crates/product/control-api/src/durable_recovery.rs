use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecoveryOwner {
    SubscriptionPersistence,
    RuntimeMaterialization,
    GeodataGeneration,
}

impl RecoveryOwner {
    fn label(self) -> &'static str {
        match self {
            Self::SubscriptionPersistence => "subscription persistence",
            Self::RuntimeMaterialization => "runtime apply",
            Self::GeodataGeneration => "geodata update",
        }
    }
}

pub fn recover_product_durable_state(
    state: &Path,
    config_dir: &Path,
    geodata_paths: &geo_update::ProductGeodataPaths,
) -> Result<(), String> {
    let steps = [
        RecoveryOwner::SubscriptionPersistence,
        RecoveryOwner::RuntimeMaterialization,
        RecoveryOwner::GeodataGeneration,
    ];
    for owner in steps {
        let result = match owner {
            RecoveryOwner::SubscriptionPersistence => {
                ::subscription::recover_subscription_persist_transaction(state, config_dir)
                    .map_err(|error| error.to_string())
            }
            RecoveryOwner::RuntimeMaterialization => {
                config_apply::recover_runtime_apply_transaction(state, config_dir)
            }
            RecoveryOwner::GeodataGeneration => [
                geo_update::GeodataKind::Geosite,
                geo_update::GeodataKind::Geoip,
            ]
            .into_iter()
            .try_for_each(|kind| geodata_paths.recover(state, kind))
            .map_err(|error| error.to_string()),
        };
        result.map_err(|error| format!("recover interrupted {} failed: {error}", owner.label()))?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/durable_recovery.rs"]
mod tests;
