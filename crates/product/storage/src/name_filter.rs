//! Canonical filter on a group/subscription binding. Match decoded names only.
use regex::{Regex, RegexBuilder};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::io;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameFilter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<Clause>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Clause {
    NameRegex(String),
    Protocol(String),
    All(Vec<Clause>),
    Any(Vec<Clause>),
    Not(Box<Clause>),
}

#[derive(Debug)]
pub struct CompiledNameFilter {
    include: Option<Regex>,
    exclude: Option<Regex>,
    condition: Option<Condition>,
    protocols: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Miss,
    Excluded,
    Keep,
}

#[derive(Debug)]
enum Condition {
    Pattern(Regex),
    Protocol(String),
    All(Vec<Condition>),
    Any(Vec<Condition>),
    Not(Box<Condition>),
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn normalized(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn protocol_name(value: &str) -> io::Result<String> {
    let s = value.trim().to_ascii_lowercase();
    if s.is_empty()
        || s.len() > 48
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.-_".contains(&b))
    {
        return Err(invalid("invalid protocol name"));
    }
    Ok(s)
}

pub(crate) fn check_depth(value: &Value, level: u8) -> io::Result<()> {
    if level > 4 {
        return Err(invalid("nameFilter.condition: maximum depth is 4"));
    }
    let (key, child) = value
        .as_object()
        .filter(|m| m.len() == 1)
        .and_then(|m| m.iter().next())
        .ok_or_else(|| invalid("expected one condition operator"))?;
    match key.as_str() {
        "not" => check_depth(child, level + 1)?,
        "any" | "all" => {
            let list = child
                .as_array()
                .filter(|xs| !xs.is_empty() && xs.len() <= 16)
                .ok_or_else(|| invalid("expected 1..16 conditions"))?;
            for v in list {
                check_depth(v, level + 1)?
            }
        }
        "protocol" | "nameRegex" if child.is_string() => {}
        _ => return Err(invalid("expected protocol, nameRegex, all, any or not")),
    }
    Ok(())
}

impl NameFilter {
    pub fn parse(value: &Value) -> io::Result<Self> {
        if !value.is_object() {
            return Err(invalid("expected a subscription binding"));
        }
        let legacy = match value.get("nameFilterRegex") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) => normalized(Some(raw)),
            _ => return Err(invalid("nameFilterRegex must be a string or null")),
        };
        if let Some(v) = value.get("nameFilter").filter(|v| !v.is_null()) {
            if legacy.is_some() {
                return Err(invalid("cannot mix nameFilterRegex and nameFilter"));
            }
            return Self::decode(v.clone());
        }
        Ok(Self {
            include: legacy,
            ..Self::default()
        })
    }

    fn decode(mut v: Value) -> io::Result<Self> {
        let fields = v
            .as_object_mut()
            .ok_or_else(|| invalid("nameFilter must be an object"))?;
        if fields.remove("version") != Some(json!(1)) || fields.is_empty() {
            return Err(invalid("nameFilter requires version 1 and a rule"));
        }
        if let Some(child) = fields.get("condition") {
            check_depth(child, 1)?;
        }
        let mut rule: Self =
            serde_json::from_value(v).map_err(|e| invalid(format!("nameFilter: {e}")))?;
        rule.include = normalized(rule.include.as_deref());
        rule.exclude = normalized(rule.exclude.as_deref());
        if rule.protocols.len() > 64 {
            return Err(invalid("maximum 64 protocols"));
        }
        for item in &mut rule.protocols {
            *item = protocol_name(item)?
        }
        rule.protocols.sort_unstable();
        rule.protocols.dedup();
        Ok(rule)
    }

    pub fn read(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Self> {
        let legacy = row.get::<_, Option<String>>(index)?;
        if let Some(s) = row.get::<_, Option<String>>(index + 1)? {
            return serde_json::from_str(&s)
                .map_err(io::Error::from)
                .and_then(Self::decode)
                .map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        index + 1,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                });
        }
        Ok(Self {
            include: normalized(legacy.as_deref()),
            ..Self::default()
        })
    }
    pub fn document(&self) -> Option<Value> {
        self.extended().then(|| {
            let mut v = json!(self);
            v["version"] = json!(1);
            v
        })
    }
    pub fn legacy(&self) -> Option<&str> {
        if self.extended() {
            None
        } else {
            self.include.as_deref()
        }
    }
    pub fn extended(&self) -> bool {
        self.exclude.is_some() || self.condition.is_some() || !self.protocols.is_empty()
    }

    pub fn binding(&self, id: i64) -> Value {
        let mut value = json!({"subscriptionId":id,"nameFilterRegex":self.legacy()});
        if let Some(v) = self.document() {
            value["nameFilter"] = v;
        }
        value
    }

    /// Callers validate the complete proposed group first, in the same transaction.
    pub fn store(&self, conn: &Connection, group: i64, id: i64) -> io::Result<()> {
        conn.execute(
            "INSERT INTO group_subscriptions
        (group_id,subscription_id,name_filter_regex,name_filter_json)
        VALUES(?1,?2,?3,?4) ON CONFLICT(group_id,subscription_id) DO UPDATE SET
        name_filter_regex=excluded.name_filter_regex,name_filter_json=excluded.name_filter_json",
            params![
                group,
                id,
                self.legacy(),
                self.document().map(|v| v.to_string())
            ],
        )
        .map_err(crate::sqlite_io_error)?;
        Ok(())
    }

    pub fn compile(&self) -> io::Result<CompiledNameFilter> {
        self.compile_with(&mut Budget::default())
    }
    pub(crate) fn compile_with(&self, budget: &mut Budget) -> io::Result<CompiledNameFilter> {
        let include = self
            .include
            .as_deref()
            .map(|s| budget.pattern(s, "nameFilterRegex"))
            .transpose()?;
        let exclude = self
            .exclude
            .as_deref()
            .map(|s| budget.pattern(s, "excludeNameRegex"))
            .transpose()?;
        let condition = self
            .condition
            .as_ref()
            .map(|v| budget.parse(v, 1, "nameFilter"))
            .transpose()?;
        Ok(CompiledNameFilter {
            include,
            exclude,
            condition,
            protocols: self.protocols.clone(),
        })
    }
}

#[derive(Default)]
pub(crate) struct Budget {
    leaves: usize,
    bytes: usize,
}

impl Budget {
    pub(crate) fn pattern(&mut self, s: &str, path: &str) -> io::Result<Regex> {
        self.leaves += 1;
        self.bytes += s.len();
        if self.leaves > 16 || self.bytes > 4096 || s.len() > 1024 || s.trim().is_empty() {
            return Err(invalid(format!(
                "{path}: require 1..1024 bytes per pattern, at most 16 patterns / 4096 bytes"
            )));
        }
        RegexBuilder::new(s)
            .size_limit(1024 * 1024)
            .dfa_size_limit(256 * 1024)
            .nest_limit(64)
            .build()
            .map_err(|err| invalid(format!("{path}: {err}")))
    }
    fn parse(&mut self, v: &Clause, depth: u8, path: &str) -> io::Result<Condition> {
        if depth > 4 {
            return Err(invalid("maximum depth is 4"));
        }
        match v {
            Clause::Protocol(s) => {
                self.leaves += 1;
                if self.leaves > 16 {
                    return Err(invalid("maximum 16 conditions"));
                }
                Ok(Condition::Protocol(protocol_name(s)?))
            }
            Clause::NameRegex(s) => Ok(Condition::Pattern(self.pattern(s, path)?)),
            Clause::Not(child) => Ok(Condition::Not(Box::new(self.parse(
                child,
                depth + 1,
                &format!("{path}.not"),
            )?))),
            Clause::All(items) | Clause::Any(items) => {
                let all = matches!(v, Clause::All(_));
                let op = if all { "all" } else { "any" };
                let children = items
                    .iter()
                    .enumerate()
                    .map(|(i, x)| self.parse(x, depth + 1, &format!("{path}.{op}[{i}]")))
                    .collect::<io::Result<Vec<_>>>()?;
                Ok(if all {
                    Condition::All(children)
                } else {
                    Condition::Any(children)
                })
            }
        }
    }
}
pub fn compile_pattern(s: &str) -> io::Result<Regex> {
    Budget::default().pattern(s, "nameFilterRegex")
}
impl Condition {
    fn matches(&self, name: &str, protocol: &str) -> bool {
        match self {
            Self::Protocol(p) => p.eq_ignore_ascii_case(protocol),
            Self::Pattern(re) => re.is_match(name),
            Self::All(items) => items.iter().all(|item| item.matches(name, protocol)),
            Self::Any(items) => items.iter().any(|item| item.matches(name, protocol)),
            Self::Not(inner) => !inner.matches(name, protocol),
        }
    }
}
impl CompiledNameFilter {
    pub fn decide(&self, name: &str, protocol: &str) -> Decision {
        if (!self.protocols.is_empty()
            && !self
                .protocols
                .iter()
                .any(|p| p.eq_ignore_ascii_case(protocol)))
            || self.include.as_ref().is_some_and(|r| !r.is_match(name))
            || self
                .condition
                .as_ref()
                .is_some_and(|c| !c.matches(name, protocol))
        {
            Decision::Miss
        } else if self.exclude.as_ref().is_some_and(|r| r.is_match(name)) {
            Decision::Excluded
        } else {
            Decision::Keep
        }
    }
    pub fn matches(&self, name: &str, protocol: &str) -> bool {
        self.decide(name, protocol) == Decision::Keep
    }
    pub fn matches_node(&self, node: &Value) -> bool {
        node["name"]
            .as_str()
            .is_some_and(|s| self.matches(s, node["protocol"].as_str().unwrap_or_default()))
    }
}
