use super::*;
use crate::RuntimeMapProfile;

#[test]
fn configured_capacity_overrides_are_part_of_the_loaded_map_contract() {
    let overrides = RuntimeMapProfile::Balanced.max_entries_overrides();
    let loaded = map_catalog()
        .iter()
        .map(|spec| AyaLoadedMapSpec {
            name: spec.name.to_owned(),
            map_type: spec.map_type.to_owned(),
            key_size: spec.key_size,
            value_size: spec.value_size,
            max_entries: overrides
                .iter()
                .find_map(|(name, capacity)| (*name == spec.name).then_some(*capacity))
                .unwrap_or(spec.max_entries),
            flags: spec.flags,
            unsupported: false,
        })
        .collect::<Vec<_>>();

    assert!(loaded_map_spec_mismatches(&loaded, overrides).is_empty());
    let mismatches = loaded_map_spec_mismatches(&loaded, &[]);
    assert!(
        mismatches
            .iter()
            .any(|mismatch| mismatch.field == "maxEntries")
    );
}
