use super::*;

std::thread_local! {
    pub(super) static GEODATA_STATUS_PARSE_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(in super::super) fn reset_geodata_status_parse_count() {
    GEODATA_STATUS_PARSE_COUNT.with(|count| count.set(0));
}

pub(in super::super) fn geodata_status_parse_count() -> usize {
    GEODATA_STATUS_PARSE_COUNT.with(std::cell::Cell::get)
}

pub(in super::super) fn geodata_status_for_dir(dir: &Path) -> io::Result<Value> {
    Ok(json!({
        "geosite": geodata_resource_status(dir, GeodataKind::Geosite),
        "geoip": geodata_resource_status(dir, GeodataKind::Geoip),
    }))
}
