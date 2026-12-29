//! A group's source selection and shared predicate. Per-source filters only narrow it.
use crate::{
    name_filter::{CompiledNameFilter, Decision, NameFilter},
    sqlite_io_error,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
}
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Selected,
    All,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Preset {
    InfoNodes,
    HighMultiplier,
}
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GlobalExclude {
    #[serde(default)]
    presets: Vec<Preset>,
    #[serde(default)]
    regex: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PoolFilter {
    version: u8,
    rules: Vec<NameFilter>,
    #[serde(default)]
    global_exclude: GlobalExclude,
}
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pool {
    pub subscription_scope: Scope,
    #[serde(default)]
    pub excluded_subscription_ids: BTreeSet<i64>,
    #[serde(default)]
    pub node_filter: Option<PoolFilter>,
}
impl Pool {
    pub fn all(&self) -> bool {
        self.subscription_scope == Scope::All
    }
    pub fn parse(body: &Value) -> io::Result<Self> {
        let mut obj = json!({});
        for k in ["subscriptionScope", "excludedSubscriptionIds", "nodeFilter"] {
            if let Some(v) = body.get(k) {
                obj[k] = v.clone()
            }
        }
        if obj == json!({}) {
            return Ok(Self::default());
        }
        // Bound the tagged tree before serde recursively constructs any Clause.
        if let Some(rows) = obj["nodeFilter"]["rules"].as_array() {
            for condition in rows.iter().filter_map(|row| row.get("condition")) {
                crate::name_filter::check_depth(condition, 1)?;
            }
        }
        let mut pool: Self = serde_json::from_value(obj).map_err(invalid)?;
        if !pool.all() && !pool.excluded_subscription_ids.is_empty() {
            return Err(invalid("exclusions require all subscriptions"));
        }
        if let Some(f) = &mut pool.node_filter {
            if f.version != 1 || f.rules.len() > 16 {
                return Err(invalid(
                    "nodeFilter requires version 1 and at most 16 rules",
                ));
            }
            for rule in &mut f.rules {
                let mut doc = json!(rule);
                doc["version"] = json!(1);
                *rule = NameFilter::parse(&json!({"nameFilter":doc}))?;
                if *rule == NameFilter::default() {
                    return Err(invalid("empty filter row"));
                }
            }
            let global = &mut f.global_exclude;
            global.regex = global.regex.trim().to_owned();
            if global.presets.len() > 2
                || global.presets.len() == 2 && global.presets[0] == global.presets[1]
            {
                return Err(invalid("duplicate preset"));
            }
            if f.rules.is_empty() && global.regex.is_empty() && global.presets.is_empty() {
                return Err(invalid(
                    "empty nodeFilter: use null for unrestricted selection",
                ));
            }
        }
        Ok(pool)
    }
    pub fn compile(&self) -> io::Result<CompiledPool> {
        let Some(f) = &self.node_filter else {
            return Ok(CompiledPool::default());
        };
        let patterns = f
            .global_exclude
            .presets
            .iter()
            .map(|preset| match preset {
                Preset::InfoNodes => {
                    "(?i)(?:过期|到期|剩余|流量|维护|官网|网址|重置|套餐|订阅|通知)"
                }
                Preset::HighMultiplier => concat!(
                    r"(?i)(?:^|[^a-z0-9.])",
                    r"(?:[2-9][0-9]*(?:\.[0-9]+)?|1[0-9]+(?:\.[0-9]+)?|1\.0*[1-9][0-9]*)",
                    r"\s*[x×倍](?:[^a-z0-9]|$)"
                ),
            })
            .chain((!f.global_exclude.regex.is_empty()).then_some(f.global_exclude.regex.as_str()));
        let mut budget = crate::name_filter::Budget::default();
        let rules = f
            .rules
            .iter()
            .map(|r| r.compile_with(&mut budget))
            .collect::<io::Result<_>>()?;
        let exclude = patterns
            .map(|pattern| budget.pattern(pattern, "globalExclude"))
            .collect::<io::Result<_>>()?;
        Ok(CompiledPool { rules, exclude })
    }
    pub fn sources(
        &self,
        db: &Connection,
        explicit: &BTreeMap<i64, NameFilter>,
    ) -> io::Result<BTreeMap<i64, NameFilter>> {
        if !self.all() {
            return Ok(explicit.clone());
        }
        let mut sources = BTreeMap::new();
        let mut stmt = db
            .prepare("SELECT id FROM subscriptions ORDER BY id")
            .map_err(sqlite_io_error)?;
        for row in stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(sqlite_io_error)?
        {
            let id = row.map_err(sqlite_io_error)?;
            if !self.excluded_subscription_ids.contains(&id) {
                sources.insert(id, explicit.get(&id).cloned().unwrap_or_default());
            }
        }
        for sid in self.excluded_subscription_ids.iter().chain(explicit.keys()) {
            if !db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM subscriptions WHERE id=?1)",
                    [sid],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(sqlite_io_error)?
            {
                return Err(invalid(format!("unknown subscription {sid}")));
            }
        }
        Ok(sources)
    }
    pub fn read(db: &Connection, gid: i64) -> io::Result<Self> {
        db.query_row("SELECT subscription_scope, node_filter_json, (SELECT json_group_array(subscription_id) FROM group_subscription_exclusions WHERE group_id=g.id) FROM groups g WHERE id=?1",[gid],|r|Self::row(r,0)).map_err(sqlite_io_error)
    }
    pub fn row(row: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<Self> {
        let decode = |e: serde_json::Error| {
            rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, Box::new(e))
        };
        Ok(Self {
            subscription_scope: Scope::deserialize(Value::String(row.get(i)?)).map_err(decode)?,
            node_filter: row
                .get::<_, Option<String>>(i + 1)?
                .map(|s| serde_json::from_str(&s))
                .transpose()
                .map_err(decode)?,
            excluded_subscription_ids: serde_json::from_str(&row.get::<_, String>(i + 2)?)
                .map_err(decode)?,
        })
    }
    pub fn store(&self, db: &Connection, gid: i64) -> io::Result<()> {
        db.execute(
            "UPDATE groups SET subscription_scope=?1,node_filter_json=?2 WHERE id=?3",
            params![
                if self.all() { "all" } else { "selected" },
                self.node_filter.as_ref().map(|v| json!(v).to_string()),
                gid
            ],
        )
        .map_err(sqlite_io_error)?;
        db.execute(
            "DELETE FROM group_subscription_exclusions WHERE group_id=?1",
            [gid],
        )
        .map_err(sqlite_io_error)?;
        for sid in &self.excluded_subscription_ids {
            db.execute(
                "INSERT INTO group_subscription_exclusions(group_id,subscription_id) VALUES(?1,?2)",
                [gid, *sid],
            )
            .map_err(sqlite_io_error)?;
        }
        Ok(())
    }
    pub fn attach(&self, value: &mut Value) {
        if let (Some(o), Value::Object(p)) = (value.as_object_mut(), json!(self)) {
            o.extend(p)
        }
    }
}
#[derive(Default)]
pub struct CompiledPool {
    rules: Vec<CompiledNameFilter>,
    exclude: Vec<regex::Regex>,
}
impl CompiledPool {
    pub fn decide(&self, name: &str, protocol: &str, extra: &CompiledNameFilter) -> Decision {
        let mut pass = self.rules.is_empty();
        let mut excluded = false;
        for r in &self.rules {
            match r.decide(name, protocol) {
                Decision::Keep => {
                    pass = true;
                    break;
                }
                Decision::Excluded => excluded = true,
                Decision::Miss => (),
            }
        }
        if !pass {
            return if excluded {
                Decision::Excluded
            } else {
                Decision::Miss
            };
        }
        match extra.decide(name, protocol) {
            Decision::Keep if self.exclude.iter().any(|re| re.is_match(name)) => Decision::Excluded,
            other => other,
        }
    }
    pub fn matches_node(&self, node: &Value, extra: &CompiledNameFilter) -> bool {
        self.decide(
            node["name"].as_str().unwrap_or_default(),
            node["protocol"].as_str().unwrap_or_default(),
            extra,
        ) == Decision::Keep
    }
}

pub fn referenced(db: &Connection) -> io::Result<BTreeSet<String>> {
    use service_base::{
        SectionKind, product_referenced_group_names_from_routing, product_render_routing_section,
    };
    let Some((_, _, raw, _)) = crate::selected_section_raw(db, SectionKind::Routing)? else {
        return Ok(BTreeSet::new());
    };
    let mut names =
        product_referenced_group_names_from_routing(&product_render_routing_section(Some(&raw)))
            .unwrap_or_default();
    if let Some((_, _, dns, _)) = crate::selected_section_raw(db, SectionKind::Dns)? {
        names.extend(service_base::product_dns_egress_groups(&dns)?);
    }
    Ok(names)
}

/// Before first apply there may be no selected global/DNS section yet. Report
/// the same group scope as a full runtime snapshot without reading any nodes.
pub fn referenced_group_revision(db: &Connection) -> io::Result<(i64, String)> {
    let names = referenced(db)?;
    let mut ids = Vec::new();
    let mut sum = 0i64;
    if !names.is_empty() {
        let mut stmt = db
            .prepare("SELECT id,name,version FROM groups ORDER BY id")
            .map_err(sqlite_io_error)?;
        let mut rows = stmt.query([]).map_err(sqlite_io_error)?;
        while let Some(row) = rows.next().map_err(sqlite_io_error)? {
            let name: String = row.get(1).map_err(sqlite_io_error)?;
            if names.contains(&name) {
                ids.push(row.get::<_, i64>(0).map_err(sqlite_io_error)?.to_string());
                sum = sum.saturating_add(row.get(2).map_err(sqlite_io_error)?);
            }
        }
    }
    Ok((sum, ids.join(",")))
}
