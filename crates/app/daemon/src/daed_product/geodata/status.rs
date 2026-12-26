use super::{
    AppState, Arc, GeodataKind, GeodataStatusCache, Mutex, Path, ProductGeodataUpdateContext,
    Value, io, json,
};
use control_api::geodata::{
    GeodataResourceIdentity, GeodataStatusCacheEntry,
    geodata_resource_status as domain_geodata_resource_status,
};

const GEODATA_STATUS_STABILITY_ATTEMPTS: usize = 2;

pub(in crate::daed_product) fn geodata_status(app: &AppState) -> io::Result<Value> {
    for kind in [GeodataKind::Geosite, GeodataKind::Geoip] {
        match app.geodata_updates.acquire(kind) {
            Ok(lease) => {
                app.geodata_paths.recover(&app.state, kind)?;
                drop(lease);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    Ok(json!({
        "geosite": geodata_resource_status_cached(app, &app.geodata_paths.read_directory(GeodataKind::Geosite), GeodataKind::Geosite),
        "geoip": geodata_resource_status_cached(app, &app.geodata_paths.read_directory(GeodataKind::Geoip), GeodataKind::Geoip),
    }))
}

fn geodata_resource_status(dir: &Path, kind: GeodataKind) -> Value {
    #[cfg(test)]
    GEODATA_STATUS_PARSE_COUNT.with(|count| count.set(count.get().saturating_add(1)));
    domain_geodata_resource_status(dir, kind)
}

fn geodata_resource_status_cached(app: &AppState, dir: &Path, kind: GeodataKind) -> Value {
    for _ in 0..GEODATA_STATUS_STABILITY_ATTEMPTS {
        let Ok(identity_before) = GeodataResourceIdentity::capture(dir, kind) else {
            return geodata_resource_status(dir, kind);
        };
        if let Ok(cache) = app.geodata_status_cache.lock()
            && let Some(entry) = cache.entry(kind)
            && entry.matches(&identity_before)
        {
            return entry.value().clone();
        }

        let value = geodata_resource_status(dir, kind);
        let Ok(identity_after) = GeodataResourceIdentity::capture(dir, kind) else {
            return value;
        };
        if identity_before == identity_after {
            set_geodata_resource_status_cache_entry(
                &app.geodata_status_cache,
                kind,
                GeodataStatusCacheEntry::new(identity_after, value.clone()),
            );
            return value;
        }
    }
    geodata_resource_status(dir, kind)
}

fn set_geodata_resource_status_cache_entry(
    status_cache: &Arc<Mutex<GeodataStatusCache>>,
    kind: GeodataKind,
    entry: GeodataStatusCacheEntry,
) {
    let Ok(mut cache) = status_cache.lock() else {
        return;
    };
    cache.set_entry(kind, entry);
}

pub(super) fn update_geodata_resource_status_cache(
    context: &ProductGeodataUpdateContext,
    kind: GeodataKind,
    value: Value,
) {
    let Ok(entry) =
        GeodataStatusCacheEntry::capture(&context.paths.read_directory(kind), kind, value)
    else {
        return;
    };
    set_geodata_resource_status_cache_entry(&context.status_cache, kind, entry);
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/geodata/status/helpers.rs"]
mod test_helpers;
#[cfg(test)]
use self::test_helpers::GEODATA_STATUS_PARSE_COUNT;
#[cfg(test)]
pub(super) use self::test_helpers::{
    geodata_status_for_dir, geodata_status_parse_count, reset_geodata_status_parse_count,
};
