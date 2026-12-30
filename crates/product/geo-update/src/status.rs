use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use service_base::{product_civil_from_days, product_iso8601_utc};
use sha2::{Digest, Sha256};

use crate::GeodataKind;
use crate::file::{hex_encode, with_geodata_summary};

pub fn geodata_resource_status(dir: &Path, kind: GeodataKind) -> Value {
    match geodata_resource_status_result(dir, kind) {
        Ok(value) => value,
        Err(error) => geodata_resource_unavailable_status(kind, error),
    }
}

pub fn geodata_resource_status_result(dir: &Path, kind: GeodataKind) -> io::Result<Value> {
    let path = dir.join(kind.file_name());
    with_geodata_summary(kind, &path, |summary, bytes, metadata| {
        let sha256 = hex_encode(&Sha256::digest(bytes));
        geodata_resource_status_value(dir, kind, metadata, summary, sha256)
    })
}

pub fn geodata_resource_status_from_parts(
    dir: &Path,
    kind: GeodataKind,
    summary: geodata::GeoDataSummary,
    sha256: String,
) -> io::Result<Value> {
    let metadata = fs::metadata(dir.join(kind.file_name()))?;
    Ok(geodata_resource_status_value(
        dir, kind, &metadata, summary, sha256,
    ))
}

pub fn geodata_resource_status_from_staged_parts(
    path: &Path,
    kind: GeodataKind,
    summary: geodata::GeoDataSummary,
    sha256: String,
    version: &str,
) -> io::Result<Value> {
    if !is_valid_geodata_release_version(version) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid geodata release version: {version}"),
        ));
    }
    let metadata = fs::metadata(path)?;
    Ok(geodata_resource_status_value_with_version(
        kind, &metadata, summary, sha256, version,
    ))
}

fn geodata_resource_unavailable_status(kind: GeodataKind, error: io::Error) -> Value {
    let mut value = json!({
        "available": false,
        "version": "",
        "categoryCount": 0,
        "fileSize": 0,
        "sha256": null,
        "updatedAt": null,
        "lastError": error.to_string(),
    });
    if let Some(object) = value.as_object_mut() {
        match kind {
            GeodataKind::Geosite => {
                object.insert("ruleCount".to_owned(), json!(0));
            }
            GeodataKind::Geoip => {
                object.insert("cidrCount".to_owned(), json!(0));
            }
        }
    }
    value
}

fn geodata_resource_status_value(
    dir: &Path,
    kind: GeodataKind,
    metadata: &fs::Metadata,
    summary: geodata::GeoDataSummary,
    sha256: String,
) -> Value {
    let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let version =
        read_geodata_release_version(dir, kind).unwrap_or_else(|| system_time_date(modified));
    geodata_resource_status_value_with_version(kind, metadata, summary, sha256, &version)
}

fn geodata_resource_status_value_with_version(
    kind: GeodataKind,
    metadata: &fs::Metadata,
    summary: geodata::GeoDataSummary,
    sha256: String,
    version: &str,
) -> Value {
    let updated_at = system_time_iso8601(metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH));
    let mut value = json!({
        "available": true,
        "version": version,
        "categoryCount": summary.category_count,
        "fileSize": metadata.len(),
        "sha256": sha256,
        "updatedAt": updated_at,
        "lastError": null,
    });
    if let Some(object) = value.as_object_mut() {
        match kind {
            GeodataKind::Geosite => {
                object.insert("ruleCount".to_owned(), json!(summary.item_count));
            }
            GeodataKind::Geoip => {
                object.insert("cidrCount".to_owned(), json!(summary.item_count));
            }
        }
    }
    value
}

fn read_geodata_release_version(dir: &Path, kind: GeodataKind) -> Option<String> {
    // Package upgrades can replace the bundled data without replacing an
    // older, unowned version file. Only writable overlays own release tags.
    if dir == Path::new("/usr/share/daed")
        && geodata::paths::geodata_override_dir().as_deref() != Some(dir)
    {
        return None;
    }
    let value = fs::read_to_string(dir.join(kind.version_file_name())).ok()?;
    let value = value.trim();
    is_valid_geodata_release_version(value).then(|| value.to_owned())
}

pub fn is_valid_geodata_release_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn system_time_iso8601(time: SystemTime) -> String {
    let timestamp = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    product_iso8601_utc(timestamp)
}

fn system_time_date(time: SystemTime) -> String {
    let timestamp = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (timestamp as i64).div_euclid(86_400);
    let (year, month, day) = product_civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}
