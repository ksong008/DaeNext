use super::*;

const UDP_STATE_METRICS_MAP_NAME: &str = "udp_state_metrics";
const UDP_STATE_METRICS_KEY: u32 = 0;

pub fn read_aya_udp_state_metrics(
    loaded: &AyaUserspaceLoadedObject,
) -> Result<BpfUdpStateMetrics, String> {
    let map = loaded
        .ebpf
        .map(UDP_STATE_METRICS_MAP_NAME)
        .ok_or_else(|| format!("loaded object is missing {UDP_STATE_METRICS_MAP_NAME}"))?;
    let array = aya::maps::PerCpuArray::<_, BpfUdpStateMetrics>::try_from(map)
        .map_err(|err| format!("open {UDP_STATE_METRICS_MAP_NAME}: {err:?}"))?;
    let values = array
        .get(&UDP_STATE_METRICS_KEY, 0)
        .map_err(|err| format!("read {UDP_STATE_METRICS_MAP_NAME}: {err:?}"))?;
    Ok(sum_udp_state_metrics(values.iter()))
}

pub fn read_aya_udp_state_metrics_by_id(map_id: u32) -> Result<BpfUdpStateMetrics, String> {
    let fd = crate::open_map_fd(map_id)
        .map_err(|err| format!("open {UDP_STATE_METRICS_MAP_NAME} map id {map_id}: {err}"))?;
    let data = aya::maps::MapData::from_fd(fd)
        .map_err(|err| format!("open {UDP_STATE_METRICS_MAP_NAME}: {err:?}"))?;
    let map = aya::maps::Map::PerCpuArray(data);
    let array = aya::maps::PerCpuArray::<_, BpfUdpStateMetrics>::try_from(map)
        .map_err(|err| format!("open {UDP_STATE_METRICS_MAP_NAME}: {err:?}"))?;
    let values = array
        .get(&UDP_STATE_METRICS_KEY, 0)
        .map_err(|err| format!("read {UDP_STATE_METRICS_MAP_NAME}: {err:?}"))?;
    Ok(sum_udp_state_metrics(values.iter()))
}

fn sum_udp_state_metrics<'a>(
    values: impl IntoIterator<Item = &'a BpfUdpStateMetrics>,
) -> BpfUdpStateMetrics {
    values
        .into_iter()
        .fold(BpfUdpStateMetrics::default(), |mut total, value| {
            total.state_created_total = total
                .state_created_total
                .saturating_add(value.state_created_total);
            total.state_refresh_total = total
                .state_refresh_total
                .saturating_add(value.state_refresh_total);
            total.insert_failure_total = total
                .insert_failure_total
                .saturating_add(value.insert_failure_total);
            total.post_insert_lookup_failure_total = total
                .post_insert_lookup_failure_total
                .saturating_add(value.post_insert_lookup_failure_total);
            total.timer_init_failure_total = total
                .timer_init_failure_total
                .saturating_add(value.timer_init_failure_total);
            total.timer_callback_failure_total = total
                .timer_callback_failure_total
                .saturating_add(value.timer_callback_failure_total);
            total.timer_start_failure_total = total
                .timer_start_failure_total
                .saturating_add(value.timer_start_failure_total);
            total
        })
}

const TPROXY_METRICS_MAP_NAME: &str = "tproxy_metrics";
const TPROXY_METRICS_KEY: u32 = 0;

/// Read the summed tproxy redirect failure counters (sk_assign /
/// skb_store_bytes) from the loaded object's `tproxy_metrics` per-CPU array.
pub fn read_aya_tproxy_metrics(
    loaded: &AyaUserspaceLoadedObject,
) -> Result<BpfTproxyMetrics, String> {
    let map = loaded
        .ebpf
        .map(TPROXY_METRICS_MAP_NAME)
        .ok_or_else(|| format!("loaded object is missing {TPROXY_METRICS_MAP_NAME}"))?;
    let array = aya::maps::PerCpuArray::<_, BpfTproxyMetrics>::try_from(map)
        .map_err(|err| format!("open {TPROXY_METRICS_MAP_NAME}: {err:?}"))?;
    let values = array
        .get(&TPROXY_METRICS_KEY, 0)
        .map_err(|err| format!("read {TPROXY_METRICS_MAP_NAME}: {err:?}"))?;
    Ok(sum_tproxy_metrics(values.iter()))
}

/// Read the summed tproxy redirect failure counters by map id (used by the
/// daemon's runtime metrics view after the object is loaded and pinned).
pub fn read_aya_tproxy_metrics_by_id(map_id: u32) -> Result<BpfTproxyMetrics, String> {
    let fd = crate::open_map_fd(map_id)
        .map_err(|err| format!("open {TPROXY_METRICS_MAP_NAME} map id {map_id}: {err}"))?;
    let data = aya::maps::MapData::from_fd(fd)
        .map_err(|err| format!("open {TPROXY_METRICS_MAP_NAME}: {err:?}"))?;
    let map = aya::maps::Map::PerCpuArray(data);
    let array = aya::maps::PerCpuArray::<_, BpfTproxyMetrics>::try_from(map)
        .map_err(|err| format!("open {TPROXY_METRICS_MAP_NAME}: {err:?}"))?;
    let values = array
        .get(&TPROXY_METRICS_KEY, 0)
        .map_err(|err| format!("read {TPROXY_METRICS_MAP_NAME}: {err:?}"))?;
    Ok(sum_tproxy_metrics(values.iter()))
}

fn sum_tproxy_metrics<'a>(
    values: impl IntoIterator<Item = &'a BpfTproxyMetrics>,
) -> BpfTproxyMetrics {
    values
        .into_iter()
        .fold(BpfTproxyMetrics::default(), |mut total, value| {
            total.sk_assign_failure_total = total
                .sk_assign_failure_total
                .saturating_add(value.sk_assign_failure_total);
            total.redirect_prep_store_failure_total = total
                .redirect_prep_store_failure_total
                .saturating_add(value.redirect_prep_store_failure_total);
            total.redirect_restore_store_failure_total = total
                .redirect_restore_store_failure_total
                .saturating_add(value.redirect_restore_store_failure_total);
            total.redirect_track_update_failure_total = total
                .redirect_track_update_failure_total
                .saturating_add(value.redirect_track_update_failure_total);
            total.redirect_peer_lookup_miss_total = total
                .redirect_peer_lookup_miss_total
                .saturating_add(value.redirect_peer_lookup_miss_total);
            total.redirect_peer_abi_mismatch_total = total
                .redirect_peer_abi_mismatch_total
                .saturating_add(value.redirect_peer_abi_mismatch_total);
            total.redirect_return_lookup_miss_total = total
                .redirect_return_lookup_miss_total
                .saturating_add(value.redirect_return_lookup_miss_total);
            total.listener_not_ready_total = total
                .listener_not_ready_total
                .saturating_add(value.listener_not_ready_total);
            total.listener_lookup_miss_total = total
                .listener_lookup_miss_total
                .saturating_add(value.listener_lookup_miss_total);
            total.fragment_forward_miss_total = total
                .fragment_forward_miss_total
                .saturating_add(value.fragment_forward_miss_total);
            total.fragment_forward_expired_total = total
                .fragment_forward_expired_total
                .saturating_add(value.fragment_forward_expired_total);
            total.fragment_reply_miss_total = total
                .fragment_reply_miss_total
                .saturating_add(value.fragment_reply_miss_total);
            total.fragment_reply_expired_total = total
                .fragment_reply_expired_total
                .saturating_add(value.fragment_reply_expired_total);
            total.fragment_update_failure_total = total
                .fragment_update_failure_total
                .saturating_add(value.fragment_update_failure_total);
            total.redirect_return_abi_mismatch_total = total
                .redirect_return_abi_mismatch_total
                .saturating_add(value.redirect_return_abi_mismatch_total);
            total
        })
}

#[cfg(test)]
mod tproxy_tests {
    use super::*;
    #[test]
    fn all_redirect_counters_are_summed_per_cpu_with_saturation() {
        let value = BpfTproxyMetrics {
            sk_assign_failure_total: 1,
            redirect_prep_store_failure_total: 2,
            redirect_restore_store_failure_total: 3,
            redirect_track_update_failure_total: 4,
            redirect_peer_lookup_miss_total: 5,
            redirect_peer_abi_mismatch_total: 6,
            redirect_return_lookup_miss_total: 7,
            redirect_return_abi_mismatch_total: 8,
            listener_not_ready_total: 9,
            listener_lookup_miss_total: 10,
            fragment_forward_miss_total: 11,
            fragment_forward_expired_total: 12,
            fragment_reply_miss_total: 13,
            fragment_reply_expired_total: 14,
            fragment_update_failure_total: 15,
        };
        let total = sum_tproxy_metrics([&value, &value]);
        assert_eq!(total.sk_assign_failure_total, 2);
        assert_eq!(total.redirect_prep_store_failure_total, 4);
        assert_eq!(total.redirect_restore_store_failure_total, 6);
        assert_eq!(total.redirect_track_update_failure_total, 8);
        assert_eq!(total.redirect_peer_lookup_miss_total, 10);
        assert_eq!(total.redirect_peer_abi_mismatch_total, 12);
        assert_eq!(total.redirect_return_lookup_miss_total, 14);
        assert_eq!(total.redirect_return_abi_mismatch_total, 16);
        assert_eq!(total.listener_not_ready_total, 18);
        assert_eq!(total.listener_lookup_miss_total, 20);
        assert_eq!(total.fragment_forward_miss_total, 22);
        assert_eq!(total.fragment_forward_expired_total, 24);
        assert_eq!(total.fragment_reply_miss_total, 26);
        assert_eq!(total.fragment_reply_expired_total, 28);
        assert_eq!(total.fragment_update_failure_total, 30);
        let maximum = BpfTproxyMetrics {
            redirect_peer_lookup_miss_total: u64::MAX,
            ..Default::default()
        };
        assert_eq!(
            sum_tproxy_metrics([&maximum, &value]).redirect_peer_lookup_miss_total,
            u64::MAX
        );
    }
}
