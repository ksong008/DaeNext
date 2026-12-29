//! Verify static choices before accepting a refreshed node with a reused row id.
use crate::StableNodeKey;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io;
use storage::sqlite_io_error;

fn identity(link: &str, protocol: &str, address: &str) -> String {
    let stable = StableNodeKey::from_link(link);
    // Old SSR and chain rows had a synthetic address derived from the raw
    // payload. Their new key already covers the full endpoint of each hop.
    if link.starts_with("ssr://") || link.contains("->") {
        return digest(protocol, "", stable.as_str());
    }
    digest(protocol, address, stable.as_str())
}

fn snapshot_matches(
    stored: &str,
    current: &str,
    link: &str,
    protocol: &str,
    address: &str,
) -> bool {
    if stored == current {
        return true;
    }
    // Upgrade only if the stored digest verifies against the original row.
    // An older URL fragment before another hop could hide that hop entirely.
    (link.starts_with("ssr://")
        || link
            .rsplit_once("->")
            .is_some_and(|(prefix, _)| !prefix.contains('#')))
        && stored
            == digest(
                protocol,
                address,
                &stream::canonical_link_without_display_name(link),
            )
}

fn digest(protocol: &str, address: &str, stable: &str) -> String {
    let mut hash = Sha256::new();
    for field in [protocol, address, stable] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    format!("v1:{:x}", hash.finalize())
}

pub fn pin_selection(db: &Connection, gid: i64) -> io::Result<()> {
    let mut stmt = db
        .prepare(
            "SELECT n.id,n.link,n.protocol,n.address,n.subscription_id
        FROM group_nodes gn JOIN nodes n ON n.id=gn.node_id WHERE gn.group_id=?1",
        )
        .map_err(sqlite_io_error)?;
    let pins = stmt
        .query_map([gid], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                identity(
                    &r.get::<_, String>(1)?,
                    &r.get::<_, String>(2)?,
                    &r.get::<_, String>(3)?,
                ),
                r.get::<_, Option<i64>>(4)?,
            ))
        })
        .map_err(sqlite_io_error)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sqlite_io_error)?;
    if pins.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fixed group requires one direct node",
        ));
    }
    for (nid, digest, sid) in pins {
        db.execute("UPDATE group_nodes SET stable_identity=?1,source_subscription_id=?2,pending_warning=NULL WHERE group_id=?3 AND node_id=?4",params![digest,sid,gid,nid]).map_err(sqlite_io_error)?;
        db.execute("UPDATE groups SET fixed_issue=NULL WHERE id=?1", [gid])
            .map_err(sqlite_io_error)?;
    }
    Ok(())
}

// A caller without proof of a unique same-source name match is always strict.
pub fn verify_pin_change(
    db: &Connection,
    nid: i64,
    link: &str,
    protocol: &str,
    address: &str,
    ambiguous: bool,
) -> io::Result<()> {
    reconcile_pins(
        db,
        nid,
        link,
        protocol,
        address,
        if ambiguous {
            PinMatch::Ambiguous
        } else {
            PinMatch::Identity
        },
    )
    .map(|_| ())
}

pub(crate) enum PinMatch<'a> {
    Identity,
    UniqueName { source: i64, name: &'a str },
    Ambiguous,
    ConfirmedEdit,
}

struct Pin {
    gid: i64,
    follow: bool,

    snapshot: Option<String>,
    source: Option<i64>,
    current_source: Option<i64>,
    link: String,
    protocol: String,
    address: String,
    name: String,
}

pub struct FixedNodeUpdate {
    pub group_id: i64,
    pub node_id: i64,
    pub fields: Vec<&'static str>,
    pub important: bool,
}

// Only called by refresh after the entire batch has reserved unique identities,
// or by the node editor inside the same transaction as the confirmation check.
pub(crate) fn reconcile_pins(
    db: &Connection,
    nid: i64,
    link: &str,
    protocol: &str,
    address: &str,
    matched: PinMatch<'_>,
) -> io::Result<Vec<FixedNodeUpdate>> {
    let mut stmt = db
        .prepare_cached(
            "SELECT gn.group_id,g.fixed_follow,gn.stable_identity,
                gn.source_subscription_id,n.subscription_id,n.link,n.protocol,n.address,n.name
         FROM group_nodes gn JOIN groups g ON g.id=gn.group_id JOIN nodes n ON n.id=gn.node_id
         WHERE gn.node_id=?1 AND g.policy='fixed' AND g.fixed_issue IS NULL",
        )
        .map_err(sqlite_io_error)?;
    let pins = stmt
        .query_map([nid], |r| {
            Ok(Pin {
                gid: r.get(0)?,
                follow: r.get(1)?,
                snapshot: r.get(2)?,
                source: r.get(3)?,
                current_source: r.get(4)?,
                link: r.get(5)?,
                protocol: r.get(6)?,
                address: r.get(7)?,
                name: r.get(8)?,
            })
        })
        .map_err(sqlite_io_error)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sqlite_io_error)?;
    let mut updates = Vec::new();
    if pins.is_empty() {
        return Ok(updates);
    }
    let next = identity(link, protocol, address);
    for pin in pins {
        let gid = pin.gid;
        // A pre-v4 row without a digest is checked against the original node.
        let before = identity(&pin.link, &pin.protocol, &pin.address);
        let intact = pin.source == pin.current_source
            && pin.snapshot.as_ref().is_none_or(|s| {
                snapshot_matches(s, &before, &pin.link, &pin.protocol, &pin.address)
            });
        let may_follow = match matched {
            PinMatch::UniqueName { source, name } => {
                pin.follow
                    && !name.trim().is_empty()
                    && pin.name == name
                    && pin.source == Some(source)
            }
            PinMatch::ConfirmedEdit => true,
            _ => false,
        };
        let ambiguous = matches!(matched, PinMatch::Ambiguous);
        if !intact || ambiguous || (before != next && !may_follow) {
            db.execute(
                "DELETE FROM group_nodes WHERE group_id=?1 AND node_id=?2",
                [gid, nid],
            )
            .map_err(sqlite_io_error)?;
            db.execute(
                "UPDATE groups SET fixed_issue=?1 WHERE id=?2",
                params![
                    if ambiguous {
                        "ambiguous"
                    } else {
                        "identity_changed"
                    },
                    gid
                ],
            )
            .map_err(sqlite_io_error)?;
            continue;
        }
        // Manual edits were explicitly confirmed before writing the new link.
        if before != next && matches!(matched, PinMatch::UniqueName { .. }) {
            let fields = changed_fields(&pin, link, protocol);
            let important = fields.iter().any(|f| !matches!(*f, "address" | "port"));
            if important {
                db.execute(
                    "UPDATE group_nodes SET pending_warning=json_object(
                     'changeId',lower(hex(randomblob(16))),'updatedAt',?1,'changedFields',json(?2))
                     WHERE group_id=?3 AND node_id=?4",
                    params![
                        service_base::product_now_text(),
                        json!(fields).to_string(),
                        gid,
                        nid
                    ],
                )
                .map_err(sqlite_io_error)?;
            }
            updates.push(FixedNodeUpdate {
                group_id: gid,
                node_id: nid,
                fields,
                important,
            });
        }
        if pin.snapshot.as_deref() != Some(&next) {
            db.execute(
                "UPDATE group_nodes SET stable_identity=?1 WHERE group_id=?2 AND node_id=?3",
                params![next, gid, nid],
            )
            .map_err(sqlite_io_error)?;
        }
    }
    Ok(updates)
}

mod changes;
use changes::changed_fields;

/// Bind a manual decision to both link values and the current set of affected pins.
/// No raw endpoint or identity digest is returned to the browser.
pub fn confirm_pin_edit(
    db: &Connection,
    nid: i64,
    link: &str,
    protocol: &str,
    address: &str,
    confirmation: Option<&str>,
) -> io::Result<Option<Value>> {
    let mut stmt=db.prepare(
        "SELECT g.id,g.name,g.version,n.link,n.protocol,n.address,gn.source_subscription_id,n.subscription_id,gn.stable_identity
         FROM group_nodes gn JOIN groups g ON g.id=gn.group_id JOIN nodes n ON n.id=gn.node_id
         WHERE gn.node_id=?1 AND g.policy='fixed' AND g.fixed_issue IS NULL ORDER BY g.id"
    ).map_err(sqlite_io_error)?;
    let next = identity(link, protocol, address);
    let mut groups = vec![];
    let mut hash = Sha256::new();
    hash.update(nid.to_be_bytes());
    hash.update(storage::current_runtime_external_input_version(db)?.to_be_bytes());
    hash.update(link.as_bytes());
    let mut rows = stmt.query([nid]).map_err(sqlite_io_error)?;
    while let Some(row) = rows.next().map_err(sqlite_io_error)? {
        let old: String = row.get(3).map_err(sqlite_io_error)?;
        let old_protocol: String = row.get(4).map_err(sqlite_io_error)?;
        let old_address: String = row.get(5).map_err(sqlite_io_error)?;
        let before = identity(&old, &old_protocol, &old_address);
        if next == before {
            continue;
        }
        let source: Option<i64> = row.get(6).map_err(sqlite_io_error)?;
        let current: Option<i64> = row.get(7).map_err(sqlite_io_error)?;
        let snapshot: Option<String> = row.get(8).map_err(sqlite_io_error)?;
        if source != current
            || snapshot
                .is_some_and(|s| !snapshot_matches(&s, &before, &old, &old_protocol, &old_address))
        {
            return Ok(Some(
                json!({"error":"Fixed node changed. Select the node again."}),
            ));
        }
        hash.update(before.as_bytes());
        groups.push(json!({"id":row.get::<_,i64>(0).map_err(sqlite_io_error)?,
            "name":row.get::<_,String>(1).map_err(sqlite_io_error)?,
            "version":row.get::<_,i64>(2).map_err(sqlite_io_error)?}));
    }
    drop(rows);
    if groups.is_empty() {
        return Ok(
            confirmation.map(|_| json!({"error":"Selection changed. Refresh before editing."}))
        );
    }
    hash.update(json!(groups).to_string().as_bytes());
    let key = format!("{:x}", hash.finalize());
    if confirmation != Some(&key) {
        return Ok(Some(
            json!({"code":"fixed_node_edit","confirmation":key,"groups":groups,
            "error":"Confirm the new connection for the listed fixed groups."}),
        ));
    }
    reconcile_pins(db, nid, link, protocol, address, PinMatch::ConfirmedEdit)?;
    Ok(None)
}
