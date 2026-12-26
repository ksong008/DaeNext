use super::*;

#[test]
fn native_runtime_pin_pid_accepts_runtime_pin_names_only() {
    assert_eq!(
        native_runtime_pin_pid("dae-native-runtime-1234-0"),
        Some(1234)
    );
    assert_eq!(
        native_runtime_pin_pid("dae-native-runtime-98765-worker"),
        Some(98765)
    );
    assert_eq!(native_runtime_pin_pid("dae-native-runtime--0"), None);
    assert_eq!(native_runtime_pin_pid("dae-native-runtime-abcd-0"), None);
    assert_eq!(native_runtime_pin_pid("dae-native-runtime-1234"), None);
    assert_eq!(native_runtime_pin_pid("other-runtime-1234-0"), None);
}

#[test]
fn stale_owner_cleanup_requires_leftovers_and_only_dead_native_pins() {
    let stale = NativeRuntimePinDir {
        pid: 1,
        path: PathBuf::from("/tmp/dae-native-runtime-1-0"),
        stale: true,
        cleanup_pending: false,
    };
    assert!(!should_cleanup_stale_production_owner(
        &[format!("iface:{PRODUCTION_HOST_IFACE}")],
        &[NativeRuntimePinDir {
            pid: 4,
            path: PathBuf::from("/tmp/dae-native-runtime-4-0"),
            stale: true,
            cleanup_pending: true,
        }],
    ));
    let active = NativeRuntimePinDir {
        pid: 2,
        path: PathBuf::from("/tmp/dae-native-runtime-2-0"),
        stale: false,
        cleanup_pending: false,
    };

    assert!(!should_cleanup_stale_production_owner(&[], &[stale]));
    assert!(!should_cleanup_stale_production_owner(
        &[format!("iface:{PRODUCTION_HOST_IFACE}")],
        &[]
    ));
    assert!(should_cleanup_stale_production_owner(
        &[format!("netns:{PRODUCTION_NETNS}")],
        &[]
    ));
    assert!(!should_cleanup_stale_production_owner(
        &[format!("netns:{PRODUCTION_NETNS}")],
        &[active]
    ));
    assert!(should_cleanup_stale_production_owner(
        &[format!("iface:{PRODUCTION_HOST_IFACE}")],
        &[NativeRuntimePinDir {
            pid: 3,
            path: PathBuf::from("/tmp/dae-native-runtime-3-0"),
            stale: true,
            cleanup_pending: false,
        }]
    ));
}
