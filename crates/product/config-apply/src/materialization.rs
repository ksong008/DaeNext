use std::fs;
use std::io;
use std::path::Path;
use std::time::Instant;

use config::Config;
use config::parser::parse_config;
use config::schema::build_config_owned;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use service_base::{SectionKind, hex_encode, path_string, product_now_text as now_text};
use sha2::{Digest, Sha256};
use storage::{
    RuntimeDesiredStateRevision, current_runtime_external_input_version,
    current_runtime_geodata_input_version, ensure_state_schema, open_state_connection,
    selected_section_raw, set_metadata, set_private_runtime_file_permissions, sqlite_io_error,
};

use crate::active_resources::{GroupFingerprints, RuntimeResources, runtime_resources};
use crate::{display_global_config_text, render_runtime_config};

mod snapshot_config;

pub const RUNTIME_ACTIVE_FINGERPRINT_METADATA_KEY: &str = "runtime_active_fingerprint";

pub fn build_runtime_config_from_content(content: &str) -> Result<Config, String> {
    let sections = parse_config(content).map_err(|err| err.to_string())?;
    build_config_owned(sections).map_err(|err| err.to_string())
}

#[derive(Clone, Debug)]
pub struct RuntimeMaterializationPlan {
    pub content: String,
    pub generated_at: String,
    pub config_id: i64,
    pub config_version: i64,
    pub dns_id: i64,
    pub dns_version: i64,
    pub routing_id: i64,
    pub routing_version: i64,
    pub group_version_sum: i64,
    pub group_ids: String,
    pub external_input_version: i64,
    pub geodata_input_version: i64,
    pub active_fingerprint: ActiveRuntimeFingerprint,
    pub group_count: usize,
    pub node_count: usize,
    pub timings: RuntimeMaterializationTimings,
}

impl RuntimeMaterializationPlan {
    pub fn desired_state_revision(&self) -> RuntimeDesiredStateRevision {
        RuntimeDesiredStateRevision::new(
            self.config_id,
            self.config_version,
            self.dns_id,
            self.dns_version,
            self.routing_id,
            self.routing_version,
            self.group_version_sum,
            self.group_ids.clone(),
            self.external_input_version,
            self.geodata_input_version,
        )
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RuntimeMaterializationTimings {
    pub snapshot_ns: u64,
    pub dependency_resolution_ns: u64,
    pub render_ns: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveRuntimeFingerprint(String);

impl ActiveRuntimeFingerprint {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn materialize_runtime(
    state: &Path,
    config_dir: Option<&Path>,
    dry: bool,
) -> io::Result<Value> {
    let plan = prepare_runtime_materialization_plan(state)?;
    if dry {
        Ok(plan.report(config_dir, true))
    } else {
        apply_runtime_materialization_plan(state, config_dir, &plan)
    }
}

pub fn prepare_runtime_materialization_plan(
    state: &Path,
) -> io::Result<RuntimeMaterializationPlan> {
    ensure_state_schema(state)?;
    let conn = open_state_connection(state)?;
    prepare_runtime_materialization_plan_with_connection(&conn)
}

pub fn prepare_runtime_materialization_plan_with_modified_state(
    state: &Path,
    running: bool,
) -> io::Result<(RuntimeMaterializationPlan, bool)> {
    let (inputs, modified) = prepare_runtime_inputs_with_modified_state(state, running)?;
    Ok((inputs.materialize()?, modified))
}

pub fn prepare_runtime_inputs_with_modified_state(
    state: &Path,
    running: bool,
) -> io::Result<(RuntimeInputs, bool)> {
    ensure_state_schema(state)?;
    let conn = open_state_connection(state)?;
    let started = Instant::now();
    let snapshot = conn.unchecked_transaction().map_err(sqlite_io_error)?;
    let mut inputs = RuntimeInputs::read(&snapshot)?;
    let modified = running && inputs.differs_from_active(&snapshot)?;
    snapshot.commit().map_err(sqlite_io_error)?;
    inputs.timings.snapshot_ns = elapsed_nanos(started);
    Ok((inputs, modified))
}

pub fn prepare_runtime_materialization_plan_with_connection(
    conn: &Connection,
) -> io::Result<RuntimeMaterializationPlan> {
    let started = Instant::now();
    let snapshot = conn.unchecked_transaction().map_err(sqlite_io_error)?;
    let mut inputs = RuntimeInputs::read(&snapshot)?;
    snapshot.commit().map_err(sqlite_io_error)?;
    inputs.timings.snapshot_ns = elapsed_nanos(started);
    inputs.materialize()
}

pub fn prepare_runtime_materialization_plan_from_snapshot(
    conn: &Connection,
) -> io::Result<RuntimeMaterializationPlan> {
    RuntimeInputs::read(conn)?.materialize()
}

pub struct RuntimeInputs {
    config: (i64, String, String, i64),
    dns: (i64, String, String, i64),
    routing: (i64, String, String, i64),
    resources: RuntimeResources,
    group_ids: String,
    external_input_version: i64,
    pub geodata_input_version: i64,
    pub active_fingerprint: ActiveRuntimeFingerprint,
    timings: RuntimeMaterializationTimings,
}

impl RuntimeInputs {
    /// Read all inputs through the caller's SQLite snapshot.
    pub fn read(conn: &Connection) -> io::Result<Self> {
        let config = required_selected_section_raw(conn, SectionKind::Config)?;
        let dns = required_selected_section_raw(conn, SectionKind::Dns)?;
        let routing = required_selected_section_raw(conn, SectionKind::Routing)?;
        let dependency_started = Instant::now();
        let resources = runtime_resources(conn, &routing.2, &dns.2)?;
        let dependency_resolution_ns = elapsed_nanos(dependency_started);
        let group_ids = resources
            .group_ids
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let external_input_version = current_runtime_external_input_version(conn)?;
        let geodata_input_version = current_runtime_geodata_input_version(conn)?;
        let active_fingerprint =
            active_runtime_fingerprint(&config, &dns, &routing, &resources, geodata_input_version)?;
        Ok(Self {
            config,
            dns,
            routing,
            resources,
            group_ids,
            external_input_version,
            geodata_input_version,
            active_fingerprint,
            timings: RuntimeMaterializationTimings {
                dependency_resolution_ns,
                ..RuntimeMaterializationTimings::default()
            },
        })
    }

    pub fn routing_version(&self) -> i64 {
        self.routing.3
    }

    pub fn invalid_group_names(&self) -> Vec<&str> {
        self.resources
            .groups
            .iter()
            .filter(|g| {
                let n = self.resources.node_tags(g).iter().len();
                n == 0 || (g.fixed && n != 1)
            })
            .map(|g| g.name.as_str())
            .collect()
    }

    pub fn desired_report(&self) -> Value {
        json!({
            "blockedGroups": self.invalid_group_names(),
            "config": {"id": self.config.0, "version": self.config.3},
            "dns": {"id": self.dns.0, "version": self.dns.3},
            "routing": {"id": self.routing.0, "version": self.routing.3},
            "groupVersionSum": self.resources.group_version_sum,
            "groupIds": self.group_ids,
            "externalInputVersion": self.external_input_version,
            "activeFingerprint": self.active_fingerprint.as_str(),
        })
    }

    pub fn differs_from_active(&self, conn: &Connection) -> io::Result<bool> {
        fingerprint_differs_from_active(conn, &self.active_fingerprint)
    }

    pub fn materialize(self) -> io::Result<RuntimeMaterializationPlan> {
        self.render().map(|(plan, _, _)| plan)
    }

    /// Only the leader of a changed reload (or a preview) needs a Config.
    pub fn prepare_reload(
        self,
    ) -> Result<(RuntimeMaterializationPlan, Config), crate::RuntimeReloadPrepareError> {
        use crate::RuntimeReloadPrepareError;
        let (plan, resources, header_len) = self
            .render()
            .map_err(|e| RuntimeReloadPrepareError::Materialize(e.to_string()))?;
        let config = snapshot_config::build(&plan.content, header_len, resources)
            .map_err(RuntimeReloadPrepareError::BuildConfig)?;
        Ok((plan, config))
    }

    fn render(self) -> io::Result<(RuntimeMaterializationPlan, RuntimeResources, usize)> {
        // A refresh can empty a valid binding. Fail before building or publishing
        // the replacement generation and identify every affected routing target.
        let empty = self
            .resources
            .groups
            .iter()
            .filter(|g| self.resources.node_tags(g).iter().len() == 0)
            .map(|g| format!("group {} has no matched nodes", g.name))
            .collect::<Vec<_>>();
        if !empty.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, empty.join(", ")));
        }
        let started = Instant::now();
        let generated_at = now_text();
        let (content, header_len) = crate::rendering::render_snapshot(
            &generated_at,
            display_global_config_text(&self.config.2),
            &self.dns.2,
            &self.routing.2,
            &self.resources,
        )?;
        let plan = RuntimeMaterializationPlan {
            content,
            generated_at,
            config_id: self.config.0,
            config_version: self.config.3,
            dns_id: self.dns.0,
            dns_version: self.dns.3,
            routing_id: self.routing.0,
            routing_version: self.routing.3,
            group_version_sum: self.resources.group_version_sum,
            group_ids: self.group_ids,
            external_input_version: self.external_input_version,
            geodata_input_version: self.geodata_input_version,
            active_fingerprint: self.active_fingerprint,
            group_count: self.resources.groups.len(),
            node_count: self.resources.nodes.len(),
            timings: RuntimeMaterializationTimings {
                render_ns: elapsed_nanos(started),
                ..self.timings
            },
        };
        Ok((plan, self.resources, header_len))
    }
}

fn active_runtime_fingerprint(
    config: &(i64, String, String, i64),
    dns: &(i64, String, String, i64),
    routing: &(i64, String, String, i64),
    resources: &RuntimeResources,
    geodata_input_version: i64,
) -> io::Result<ActiveRuntimeFingerprint> {
    let mut hasher = Sha256::new();
    for value in [&config.2, &dns.2, &routing.2] {
        update_fingerprint_part(&mut hasher, value.as_bytes());
    }
    let mut buffer = Vec::new();
    serde_json::to_writer(&mut buffer, &GroupFingerprints(resources)).map_err(io::Error::other)?;
    update_fingerprint_part(&mut hasher, &buffer);
    buffer.clear();
    serde_json::to_writer(&mut buffer, &resources.nodes).map_err(io::Error::other)?;
    update_fingerprint_part(&mut hasher, &buffer);
    update_fingerprint_part(&mut hasher, &geodata_input_version.to_le_bytes());
    Ok(ActiveRuntimeFingerprint(format!(
        "sha256:{}",
        hex_encode(&hasher.finalize())
    )))
}

fn update_fingerprint_part(hasher: &mut Sha256, value: &[u8]) {
    Digest::update(hasher, (value.len() as u64).to_le_bytes());
    Digest::update(hasher, value);
}

pub fn apply_runtime_materialization_plan(
    state: &Path,
    config_dir: Option<&Path>,
    plan: &RuntimeMaterializationPlan,
) -> io::Result<Value> {
    ensure_state_schema(state)?;
    let conn = open_state_connection(state)?;
    let output_path = config_dir.map(|dir| dir.join("runtime").join("generated.dae"));
    if let Some(path) = &output_path {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, &plan.content)?;
        set_private_runtime_file_permissions(path)?;
        set_metadata(state, "last_generated_config_path", &path_string(path))?;
    }
    set_metadata(state, "last_materialized_at", &plan.generated_at)?;
    conn.execute("DELETE FROM systems", [])
        .map_err(sqlite_io_error)?;
    conn.execute(
        "INSERT INTO systems(running, running_config_version, running_dns_version, running_routing_version, running_group_version_sum, running_group_ids, running_config_id, running_dns_id, running_routing_id, running_external_input_version)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            1_i64,
            plan.config_version,
            plan.dns_version,
            plan.routing_version,
            plan.group_version_sum,
            plan.group_ids,
            plan.config_id,
            plan.dns_id,
            plan.routing_id,
            plan.external_input_version,
        ],
    )
    .map_err(sqlite_io_error)?;
    set_metadata(state, "runtime_running", "true")?;
    set_metadata(
        state,
        RUNTIME_ACTIVE_FINGERPRINT_METADATA_KEY,
        plan.active_fingerprint.as_str(),
    )?;
    Ok(plan.report(config_dir, false))
}

impl RuntimeMaterializationPlan {
    pub fn report(&self, config_dir: Option<&Path>, dry: bool) -> Value {
        let output_path = config_dir.map(|dir| dir.join("runtime").join("generated.dae"));
        let mut report = Map::new();
        report.insert("filename".to_owned(), json!("generated.dae"));
        report.insert(
            "path".to_owned(),
            json!(output_path.as_ref().map(|path| path_string(path))),
        );
        report.insert("bytes".to_owned(), json!(self.content.len()));
        report.insert("contentIncluded".to_owned(), json!(dry));
        if dry {
            report.insert("content".to_owned(), json!(self.content));
        }
        report.insert("generatedAt".to_owned(), json!(self.generated_at));
        report.insert(
            "selected".to_owned(),
            json!({
                "configId": self.config_id,
                "dnsId": self.dns_id,
                "routingId": self.routing_id,
            }),
        );
        report.insert("groups".to_owned(), json!(self.group_count));
        report.insert("nodes".to_owned(), json!(self.node_count));
        report.insert(
            "activeFingerprint".to_owned(),
            json!(self.active_fingerprint.as_str()),
        );
        report.insert(
            "geodataInputVersion".to_owned(),
            json!(self.geodata_input_version),
        );
        report.insert(
            "timings".to_owned(),
            json!({
                "snapshotNs": self.timings.snapshot_ns,
                "dependencyResolutionNs": self.timings.dependency_resolution_ns,
                "renderNs": self.timings.render_ns,
            }),
        );
        Value::Object(report)
    }
}

fn elapsed_nanos(started: Instant) -> u64 {
    started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
}

fn required_selected_section_raw(
    conn: &Connection,
    kind: SectionKind,
) -> io::Result<(i64, String, String, i64)> {
    selected_section_raw(conn, kind)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no selected {} resource", kind.table()),
        )
    })
}

pub fn render_generated_config(
    generated_at: &str,
    config: Option<&(i64, String, String, i64)>,
    dns: Option<&(i64, String, String, i64)>,
    routing: Option<&(i64, String, String, i64)>,
    groups: &Value,
    nodes: &Value,
) -> io::Result<String> {
    render_runtime_config(
        generated_at,
        config.map(|(_, _, raw, _)| display_global_config_text(raw)),
        dns.map(|(_, _, raw, _)| raw.as_str()),
        routing.map(|(_, _, raw, _)| raw.as_str()),
        groups,
        nodes,
    )
}

pub fn runtime_modified(conn: &Connection, running: bool) -> io::Result<bool> {
    if !running {
        return Ok(false);
    }
    let snapshot = conn.unchecked_transaction().map_err(sqlite_io_error)?;
    let modified = if let Some(active_fingerprint) =
        metadata_value_from_connection(&snapshot, RUNTIME_ACTIVE_FINGERPRINT_METADATA_KEY)?
    {
        RuntimeInputs::read(&snapshot)?.active_fingerprint.as_str() != active_fingerprint
    } else {
        legacy_runtime_modified(&snapshot)?
    };
    snapshot.commit().map_err(sqlite_io_error)?;
    Ok(modified)
}

pub fn runtime_modified_with_prepared_plan(
    conn: &Connection,
    running: bool,
    plan: &RuntimeMaterializationPlan,
) -> io::Result<bool> {
    Ok(running && fingerprint_differs_from_active(conn, &plan.active_fingerprint)?)
}

fn fingerprint_differs_from_active(
    conn: &Connection,
    desired: &ActiveRuntimeFingerprint,
) -> io::Result<bool> {
    if let Some(active_fingerprint) =
        metadata_value_from_connection(conn, RUNTIME_ACTIVE_FINGERPRINT_METADATA_KEY)?
    {
        return Ok(desired.as_str() != active_fingerprint);
    }
    legacy_runtime_modified(conn)
}

pub fn metadata_value_from_connection(conn: &Connection, key: &str) -> io::Result<Option<String>> {
    conn.query_row(
        "SELECT value FROM daed_product_metadata WHERE key = ?1",
        params![key],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(sqlite_io_error)
}

fn legacy_runtime_modified(conn: &Connection) -> io::Result<bool> {
    let Some(config) = storage::selected_section_state(conn, SectionKind::Config)? else {
        return Ok(true);
    };
    let Some(dns) = storage::selected_section_state(conn, SectionKind::Dns)? else {
        return Ok(true);
    };
    let Some(routing) = storage::selected_section_state(conn, SectionKind::Routing)? else {
        return Ok(true);
    };
    let Some(running_state) = storage::running_runtime_state(conn)? else {
        return Ok(true);
    };

    Ok(running_state.config_id != Some(config.id)
        || running_state.config_version != config.version
        || running_state.dns_id != Some(dns.id)
        || running_state.dns_version != dns.version
        || running_state.routing_id != Some(routing.id)
        || running_state.routing_version != routing.version
        || running_state.group_version_sum != storage::group_version_sum(conn)?
        || running_state.group_ids != storage::group_ids_text(conn)?
        || running_state.external_input_version != current_runtime_external_input_version(conn)?)
}

#[cfg(test)]
#[path = "../tests/unit/materialization/helpers.rs"]
mod test_helpers;
