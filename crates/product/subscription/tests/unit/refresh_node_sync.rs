use super::*;

fn candidate(ip: u8, label: &str) -> PreparedSubscriptionNode {
    let link = format!("trojan://demo@192.0.2.{ip}:443#{label}");
    PreparedSubscriptionNode {
        parsed: crate::parse_node_link(&link, None),
        stored_link: link,
    }
}

#[test]
fn reserve_identity_before_name_fallback_in_both_orders() {
    for reversed in [false, true] {
        let db = Connection::open_in_memory().unwrap();
        storage::apply_state_schema(&db).unwrap();
        db.execute_batch(
            "INSERT INTO subscriptions(id,link) VALUES(1,'test');
            INSERT INTO groups(id,name,policy) VALUES(1,'pin','fixed'),(2,'pool','min');
            UPDATE groups SET subscription_scope='all' WHERE id=2;",
        )
        .unwrap();
        replace_prepared_subscription_nodes(&db, 1, &[candidate(1, "HK")]).unwrap();
        crate::apply_group_node_ids(&db, 1, &[1], true).unwrap();
        let mut incoming = [candidate(2, "HK"), candidate(1, "JP")];
        if reversed {
            incoming.reverse();
        }
        let result = replace_prepared_subscription_nodes(&db, 1, &incoming).unwrap();
        assert!(result.items.iter().all(|n| n["error"].is_null()));
        let pin = crate::get_group_value_with_conn(&db, 1).unwrap().unwrap();
        assert!(pin["fixedIssue"].is_null());
        assert_eq!(pin["nodes"][0]["id"], 1);
        assert_eq!(pin["nodes"][0]["name"], "JP");
        assert!(
            !replace_prepared_subscription_nodes(&db, 1, &incoming)
                .unwrap()
                .runtime_input_changed
        );
        // Taking another node's old name must not leave that other row orphaned.
        replace_prepared_subscription_nodes(&db, 1, &[candidate(1, "HK")]).unwrap();
        assert_eq!(existing_subscription_nodes(&db, 1).unwrap().len(), 1);
        assert_eq!(
            crate::get_group_value_with_conn(&db, 1).unwrap().unwrap()["nodes"][0]["id"],
            1
        );
    }
}

#[test]
fn direct_and_dynamic_memberships_increment_once_per_bulk_edit() {
    let db = Connection::open_in_memory().unwrap();
    storage::apply_state_schema(&db).unwrap();
    db.execute_batch("INSERT INTO subscriptions(id,link) VALUES(1,'test');
        INSERT INTO groups(id,name,policy) VALUES(1,'pin','fixed'),(2,'pool','min'),(3,'extra','min');
        UPDATE groups SET subscription_scope='all' WHERE id IN (2,3);").unwrap();
    replace_prepared_subscription_nodes(&db, 1, &[candidate(1, "HK"), candidate(2, "JP")]).unwrap();
    crate::apply_group_node_ids(&db, 1, &[1], true).unwrap();
    crate::apply_group_node_ids(&db, 2, &[1, 2], true).unwrap();
    db.execute("UPDATE groups SET version=0", []).unwrap();
    bump_group_versions_for_nodes(&db, &[1, 2].into()).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM groups WHERE version=1", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        3
    );
}

fn shared_pin_db() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    storage::apply_state_schema(&db).unwrap();
    db.execute_batch(
        "INSERT INTO subscriptions(id,link) VALUES(1,'fixture'),(2,'other');
        INSERT INTO groups(id,name,policy) VALUES(1,'strict','fixed'),(2,'follow','fixed');
        UPDATE groups SET fixed_follow=1 WHERE id=2;",
    )
    .unwrap();
    replace_prepared_subscription_nodes(&db, 1, &[candidate(1, "HK")]).unwrap();
    for gid in [1, 2] {
        crate::apply_group_node_ids(&db, gid, &[1], true).unwrap();
    }
    db
}

fn group(db: &Connection, id: i64) -> Value {
    crate::get_group_value_with_conn(db, id).unwrap().unwrap()
}

#[test]
fn only_opted_in_group_follows_unique_label_and_refreshes_the_pin() {
    let db = shared_pin_db();
    assert_eq!(group(&db, 1)["followSubscriptionUpdates"], false);
    let info = replace_prepared_subscription_nodes(&db, 1, &[candidate(2, "HK")]).unwrap();
    assert_eq!(group(&db, 1)["fixedIssue"], "identity_changed");
    assert_eq!(group(&db, 1)["nodes"], json!([]));
    let kept = group(&db, 2);
    assert_eq!(kept["nodes"][0]["id"], 1);
    assert!(kept["pendingWarning"].is_null());
    assert_eq!(info.fixed_updates.len(), 1);
    assert_eq!(info.fixed_updates[0].fields, ["address"]);
    assert!(!info.fixed_updates[0].important);
    let link = "socks5://fixture:secret@192.0.2.3:1080#HK";
    let changed = PreparedSubscriptionNode {
        parsed: crate::parse_node_link(link, None),
        stored_link: link.to_owned(),
    };
    let report = replace_prepared_subscription_nodes(&db, 1, &[changed]).unwrap();
    assert!(report.fixed_updates[0].important);
    let g = group(&db, 2);
    assert_eq!(g["nodes"][0]["id"], 1);
    let first = &g["pendingWarning"];
    assert!(first["changeId"].is_string());
    assert!(!first.to_string().contains("secret"));
    assert!(!first.to_string().contains("192.0.2"));
    let summary = crate::list_group_summaries_batched(&db, &Default::default()).unwrap();
    assert_eq!(summary["items"][1]["pendingWarning"], *first);
    replace_prepared_subscription_nodes(&db, 1, &[candidate(4, "HK")]).unwrap();
    let second = group(&db, 2)["pendingWarning"].clone();
    assert_ne!(first["changeId"], second["changeId"]);
    for ip in 5..=13 {
        replace_prepared_subscription_nodes(&db, 1, &[candidate(ip, "HK")]).unwrap();
        assert_eq!(group(&db, 2)["pendingWarning"], second);
    }
    replace_prepared_subscription_nodes(&db, 1, &[candidate(13, "Tokyo")]).unwrap();
    let renamed = group(&db, 2);
    assert_eq!(renamed["nodes"][0]["id"], 1);
    assert_eq!(renamed["pendingWarning"], second);
    db.execute("UPDATE groups SET fixed_follow=0", []).unwrap();
    replace_prepared_subscription_nodes(&db, 1, &[candidate(14, "Tokyo")]).unwrap();
    assert_eq!(group(&db, 2)["fixedIssue"], "identity_changed");
}

#[test]
fn following_never_crosses_sources_or_guesses_among_names() {
    for scenario in ["duplicate", "source", "invalid_snapshot", "missing"] {
        let db = shared_pin_db();
        let mut next = vec![candidate(2, "HK")];
        match scenario {
            "duplicate" => next.push(candidate(3, "HK")),
            "source" => {
                db.execute("UPDATE group_nodes SET source_subscription_id=2", [])
                    .unwrap();
            }
            "invalid_snapshot" => {
                db.execute("UPDATE group_nodes SET stable_identity='stale'", [])
                    .unwrap();
            }
            _ => next.clear(),
        }
        replace_prepared_subscription_nodes(&db, 1, &next).unwrap();
        let g = group(&db, 2);
        assert_eq!(g["nodes"], json!([]), "{scenario}");
        assert!(g["fixedIssue"].is_string(), "{scenario}");
        if scenario == "duplicate" {
            assert_eq!(g["fixedIssue"], "ambiguous");
        }
        assert!(g["pendingWarning"].is_null());
    }
}

#[test]
fn manual_edit_is_bound_to_new_value_and_affected_group_versions() {
    let db = shared_pin_db();
    let propose = |ip, token: Option<&str>| {
        let c = candidate(ip, "HK");
        crate::confirm_pin_edit(
            &db,
            1,
            &c.stored_link,
            &c.parsed.protocol,
            &c.parsed.address,
            token,
        )
        .unwrap()
    };
    let first = propose(2, None).unwrap();
    assert_eq!(first["groups"].as_array().unwrap().len(), 2);
    let key = first["confirmation"].as_str();
    assert!(propose(3, key).is_some());
    db.execute("UPDATE groups SET version=version+1 WHERE id=1", [])
        .unwrap();
    let second = propose(2, key).unwrap();
    assert!(group(&db, 1)["pendingWarning"].is_null());
    assert!(propose(2, second["confirmation"].as_str()).is_none());
    for gid in [1, 2] {
        assert!(group(&db, gid)["pendingWarning"].is_null());
    }
}

#[test]
fn failed_refresh_write_rolls_back_pending_warning_and_strict_invalidation() {
    let db = shared_pin_db();
    let old = [group(&db, 1), group(&db, 2)];
    db.execute_batch("CREATE TRIGGER reject_replacement BEFORE UPDATE ON nodes BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    let candidate = || {
        let link = "trojan://rotated@192.0.2.2:443#HK";
        PreparedSubscriptionNode {
            parsed: crate::parse_node_link(link, None),
            stored_link: link.into(),
        }
    };
    let report = replace_prepared_subscription_nodes(&db, 1, &[candidate()]).unwrap();
    assert!(!report.runtime_input_changed);
    assert!(report.fixed_updates.is_empty());
    assert_eq!(old, [group(&db, 1), group(&db, 2)]);
    db.execute_batch("DROP TRIGGER reject_replacement").unwrap();
    replace_prepared_subscription_nodes(&db, 1, &[candidate()]).unwrap();
    assert_eq!(group(&db, 2)["nodes"][0]["id"], 1);
    assert!(group(&db, 2)["pendingWarning"]["changeId"].is_string());
}

#[test]
fn encoded_and_nonstandard_links_distinguish_ports_from_simultaneous_auth_changes() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let vmess = |ip, port, id, path| {
        let data = json!({"ps":"HK","add":format!("192.0.2.{ip}"),"port":format!("{port}"),
            "id":id,"net":"ws","path":path});
        format!("vmess://{}", STANDARD.encode(data.to_string()))
    };
    let ss = |ip, port, password| {
        format!(
            "ss://{}#HK",
            STANDARD.encode(format!("aes-128-gcm:{password}@192.0.2.{ip}:{port}"))
        )
    };
    let hy = |ip, port, user| format!("hysteria2://{user}@192.0.2.{ip}:{port}-9000#HK");
    let mieru = |ip, port, password| {
        format!("mierus://demo:{password}@192.0.2.{ip}?port={port}&protocol=TCP#HK")
    };
    let first = "00000000-0000-4000-8000-000000000001";
    let second = "00000000-0000-4000-8000-000000000002";
    for [original, moved, rotated] in [
        [
            vmess(1, 443, first, "/a"),
            vmess(1, 8443, first, "/a"),
            vmess(2, 8443, second, "/b"),
        ],
        [ss(1, 443, "a"), ss(1, 8443, "a"), ss(2, 8443, "b")],
        [hy(1, 443, "a"), hy(1, 8443, "a"), hy(2, 8443, "b")],
        [mieru(1, 443, "a"), mieru(1, 8443, "a"), mieru(2, 8443, "b")],
    ] {
        let db = shared_pin_db();
        let update = |link: String| {
            let parsed = crate::parse_node_link(&link, None);
            assert_eq!(parsed.display_name, "HK");
            replace_prepared_subscription_nodes(
                &db,
                1,
                &[PreparedSubscriptionNode {
                    parsed,
                    stored_link: link,
                }],
            )
            .unwrap()
        };
        let is_vm = original.starts_with("vmess:");
        update(original);
        let prior = group(&db, 2)["pendingWarning"].clone();
        let report = update(moved);
        assert_eq!(report.fixed_updates[0].fields, ["port"]);
        assert!(!report.fixed_updates[0].important);
        assert_eq!(group(&db, 2)["pendingWarning"], prior);
        let report = update(rotated);
        let event = &report.fixed_updates[0];
        assert!(event.important);
        assert!(event.fields.contains(&"address") && event.fields.contains(&"auth"));
        if is_vm {
            assert!(event.fields.contains(&"parameters"));
        }
        let current = group(&db, 2)["pendingWarning"].clone();
        assert_ne!(current["changeId"], prior["changeId"]);
        assert_eq!(current["changedFields"], json!(event.fields));
    }
}

#[test]
fn ssr_and_chains_keep_pins_by_identity_then_by_unique_label() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
    fn ssr(name: &str, ip: u8, port: u16, auth: &str) -> String {
        let inner = format!(
            "192.0.2.{ip}:{port}:origin:aes-128-cfb:http_simple:{}/?remarks={}",
            BASE64.encode(auth),
            BASE64.encode(name)
        );
        format!("ssr://{}", BASE64.encode(inner))
    }
    fn chain(name: &str, ip: u8, port: u16, auth: &str) -> String {
        format!("socks5://foo:{auth}@192.0.2.{ip}:1080#parent -> http://192.0.2.1:{port}#{name}")
    }
    for make in [ssr, chain] {
        let db = shared_pin_db();
        let update = |name, ip, port, auth| {
            let link = make(name, ip, port, auth);
            let parsed = crate::parse_node_link(&link, None);
            assert_eq!(parsed.display_name, name);
            assert!(!parsed.address.contains(auth));
            replace_prepared_subscription_nodes(
                &db,
                1,
                &[PreparedSubscriptionNode {
                    parsed,
                    stored_link: link,
                }],
            )
            .unwrap()
        };
        update("HK", 2, 443, "fixture");
        for gid in [1, 2] {
            crate::apply_group_node_ids(&db, gid, &[1], true).unwrap();
        }
        assert!(update("JP", 2, 443, "fixture").fixed_updates.is_empty());
        for gid in [1, 2] {
            assert_eq!(group(&db, gid)["nodes"][0]["id"], 1);
        }
        let changed = update("JP", 3, 8443, "fixture");
        assert_eq!(group(&db, 1)["fixedIssue"], "identity_changed");
        assert_eq!(changed.fixed_updates[0].fields, ["address", "port"]);
        assert!(group(&db, 2)["pendingWarning"].is_null());
        update("JP", 4, 8443, "rotated");
        assert_eq!(
            group(&db, 2)["pendingWarning"]["changedFields"],
            json!(["address", "auth"])
        );
    }
}

#[test]
fn ordinary_urls_follow_ip_and_port_without_masking_auth_rotation() {
    let uid = "00000000-0000-4000-8000-000000000001";
    for scheme in [
        "socks",
        "socks5",
        "http",
        "https",
        "vless",
        "trojan",
        "trojan-go",
        "anytls",
        "hy2",
        "hysteria2",
        "tuic",
        "juicity",
        "shadowsocks",
    ] {
        let db = shared_pin_db();
        let update = |ip, port, auth| {
            let user = match scheme {
                "tuic" | "juicity" => format!("{uid}:{auth}"),
                "vless" => format!("00000000-0000-4000-8000-00000000000{auth}"),
                "shadowsocks" => format!("aes-128-gcm:{auth}"),
                _ => format!("{auth}"),
            };
            let query = match scheme {
                "trojan-go" => "?type=ws&path=%2Fx",
                "vless" => "?type=tcp&security=tls&encryption=none",
                _ => "",
            };
            let link = format!("{scheme}://{user}@192.0.2.{ip}:{port}{query}#HK");
            let parsed = crate::parse_node_link(&link, None);
            replace_prepared_subscription_nodes(
                &db,
                1,
                &[PreparedSubscriptionNode {
                    parsed,
                    stored_link: link,
                }],
            )
            .unwrap()
        };
        update(2, 443, 1);
        crate::apply_group_node_ids(&db, 2, &[1], true).unwrap();
        let report = update(3, 8443, 1);
        assert_eq!(
            report.fixed_updates[0].fields,
            ["address", "port"],
            "{scheme}"
        );
        assert!(group(&db, 2)["pendingWarning"].is_null(), "{scheme}");
        update(4, 8443, 2);
        assert_eq!(
            group(&db, 2)["pendingWarning"]["changedFields"],
            json!(["address", "auth"]),
            "{scheme}"
        );
    }
}
