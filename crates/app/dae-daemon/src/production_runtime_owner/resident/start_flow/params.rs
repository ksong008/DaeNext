use super::*;

pub(super) fn prepare_param_images(
    options: &ProductionRuntimeOwnerOptions,
    path: &Path,
    ifindex: Option<u32>,
    peer_mac: Option<[u8; 6]>,
    netns_id: u32,
) -> (Value, NativeParamObjectPreparation) {
    let param_image = if options.native_ebpf_requested {
        json!({
            "status": "skipped",
            "path": path_string(path),
            "reason": "native Aya object is selected; external PARAM object image is not used by Rust resident",
            "source_object": path_string(&options.source_object),
        })
    } else {
        match (ifindex, peer_mac) {
            (Some(ifindex), Some(peer_mac)) => {
                write_param_image(options, path, ifindex, peer_mac, netns_id)
            }
            _ => json!({
                "status": "skipped",
                "path": path_string(path),
                "reason": "topology runtime PARAM values were not available",
            }),
        }
    };
    let native_preparation = match (ifindex, peer_mac) {
        (Some(ifindex), Some(peer_mac)) => {
            prepare_native_param_object(options, path, ifindex, peer_mac, netns_id)
        }
        _ => NativeParamObjectPreparation {
            selected_param_object: path.to_path_buf(),
            report: json!({
                "status": "skipped",
                "path": path_string(path),
                "reason": "topology runtime PARAM values were not available",
                "selected_param_object": path_string(path),
                "command_param_object": path_string(path),
            }),
            load_input: None,
        },
    };
    (param_image, native_preparation)
}
