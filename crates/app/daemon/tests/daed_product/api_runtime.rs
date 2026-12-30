use super::*;
#[test]
pub(super) fn daed_run_serves_minimal_api_and_static_webui() {
    let temp = temp_dir("run-api");
    let web = temp.join("web");
    fs::create_dir_all(&web).unwrap();
    fs::write(web.join("index.html"), "<!doctype html><title>daed</title>").unwrap();
    let port = free_port();
    let listen = loopback_listen_addr(port);
    let mut child = Command::new(binary())
        .args(["run", "-c"])
        .arg(&temp)
        .args(["--listen", &listen, "--web-root"])
        .arg(&web)
        .arg("--control")
        .arg(temp.join("control.sock"))
        .env("PRODUCT_RUNTIME_FAKE_START", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    wait_for_http(port, "/api/health", &mut child);

    let health = http_request(port, "GET", "/api/health", None, None);
    assert!(health.contains("200 OK"));
    assert!(health.contains("\"healthCheck\":1"));

    let status = http_request(port, "GET", "/api/auth/status", None, None);
    assert!(status.contains("\"numberUsers\":0"));

    let create = http_request(
        port,
        "POST",
        "/api/auth/users",
        Some(r#"{"username":"admin","password":"abc12345"}"#),
        None,
    );
    assert!(create.contains("201 Created"), "{create}");
    let token = json_body(&create)["token"].as_str().unwrap().to_owned();
    assert!(!token.is_empty());

    let me = http_request(port, "GET", "/api/user/me", None, Some(&token));
    assert!(me.contains("\"username\":\"admin\""), "{me}");

    let set_storage = http_request(
        port,
        "PUT",
        "/api/user/me/storage",
        Some(r#"{"paths":["ui.sidebar"],"values":["open"]}"#),
        Some(&token),
    );
    assert!(set_storage.contains("\"updated\":1"), "{set_storage}");

    let get_storage = http_request(
        port,
        "GET",
        "/api/user/me/storage?path=ui.sidebar",
        None,
        Some(&token),
    );
    assert!(
        get_storage.contains("\"values\":[\"open\"]"),
        "{get_storage}"
    );

    let index = http_request(port, "GET", "/", None, None);
    assert!(index.contains("<title>daed</title>"), "{index}");

    child.kill().unwrap();
    let _ = child.wait();
    fs::remove_dir_all(temp).unwrap();
}

#[test]
pub(super) fn daed_run_serves_product_resource_runtime_log_latency_and_bundle_surface() {
    let temp = temp_dir("run-product-api");
    let web = temp.join("web");
    fs::create_dir_all(&web).unwrap();
    fs::write(web.join("index.html"), "<!doctype html><title>daed</title>").unwrap();
    let port = free_port();
    let listen = loopback_listen_addr(port);
    let mut child = Command::new(binary())
        .args(["run", "-c"])
        .arg(&temp)
        .args(["--listen", &listen, "--web-root"])
        .arg(&web)
        .arg("--control")
        .arg(temp.join("control.sock"))
        .env("PRODUCT_RUNTIME_FAKE_START", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    wait_for_http(port, "/api/health", &mut child);

    let create = http_request(
        port,
        "POST",
        "/api/auth/users",
        Some(r#"{"username":"admin","password":"abc12345"}"#),
        None,
    );
    assert!(create.contains("201 Created"), "{create}");
    let token = json_body(&create)["token"].as_str().unwrap().to_owned();

    let (probe_port, probe_handle) = spawn_tcp_probe_server();
    let selected_subscription_node =
        loopback_http_fixture_url(probe_port, "/selected", Some("selected-sub-node"));
    let ignored_subscription_node =
        loopback_http_fixture_url(probe_port, "/ignored", Some("ignored-sub-node"));
    let subscription_source = format!(
        "{selected_subscription_node}\n\
         {ignored_subscription_node}\n"
    );
    let (subscription_port, subscription_handle) = spawn_text_server(&subscription_source);

    let config = http_request(
        port,
        "POST",
        "/api/configs",
        Some(r#"{"name":"global","global":"global {\n  log_level: \"info\"\n}"}"#),
        Some(&token),
    );
    assert!(config.contains("201 Created"), "{config}");
    let config_id = json_body(&config)["id"].as_i64().unwrap();
    let select_config = http_request(
        port,
        "POST",
        &format!("/api/configs/{config_id}/select"),
        Some("{}"),
        Some(&token),
    );
    assert!(
        select_config.contains("\"selected\":true"),
        "{select_config}"
    );

    let rejected = http_request(
        port,
        "POST",
        "/api/dns",
        Some(r#"{"name":"missing","dns":"upstream { secure: 'https://dns.example/dns-query' }"}"#),
        Some(&token),
    );
    assert!(
        rejected.contains("400 Bad Request") && rejected.contains("dns.bootstrap"),
        "{rejected}"
    );
    let accepted = http_request(
        port,
        "POST",
        "/api/dns",
        Some(
            r#"{"name":"secure","dns":"bootstrap: '[2001:db8::1]:53'\nupstream { secure: 'tls://dns.example' }"}"#,
        ),
        Some(&token),
    );
    assert!(
        accepted.contains("201 Created") && accepted.contains("[2001:db8::1]:53"),
        "{accepted}"
    );

    let dns = http_request(
        port,
        "POST",
        "/api/dns",
        Some(r#"{"name":"dns","dns":"dns {}"}"#),
        Some(&token),
    );
    let dns_id = json_body(&dns)["id"].as_i64().unwrap();
    let _ = http_request(
        port,
        "POST",
        &format!("/api/dns/{dns_id}/select"),
        Some("{}"),
        Some(&token),
    );

    let routing = http_request(
        port,
        "POST",
        "/api/routings",
        Some(r#"{"name":"routing","routing":"routing {\n  fallback: egress\n}"}"#),
        Some(&token),
    );
    let routing_id = json_body(&routing)["id"].as_i64().unwrap();
    let _ = http_request(
        port,
        "POST",
        &format!("/api/routings/{routing_id}/select"),
        Some("{}"),
        Some(&token),
    );

    let nodes = http_request(
        port,
        "POST",
        "/api/nodes",
        Some(&format!(
            r#"{{"args":[{{"link":"{}","tag":"n1"}}]}}"#,
            loopback_http_fixture_url(probe_port, "/node", Some("n1"))
        )),
        Some(&token),
    );
    let node_id = json_body(&nodes)["items"][0]["node"]["id"]
        .as_i64()
        .unwrap();
    let tag_node = http_request(
        port,
        "PUT",
        &format!("/api/nodes/{node_id}"),
        Some(r#"{"tag":"n1-renamed"}"#),
        Some(&token),
    );
    assert!(tag_node.contains("\"tag\":\"n1-renamed\""), "{tag_node}");
    let manual_runtime_tag = json_body(&tag_node)["runtimeTag"]
        .as_str()
        .unwrap()
        .to_owned();

    let subscription = http_request(
        port,
        "POST",
        "/api/subscriptions",
        Some(&format!(
            r#"{{"link":"{}","tag":"sub1"}}"#,
            loopback_http_fixture_url(subscription_port, "/sub", None)
        )),
        Some(&token),
    );
    assert!(subscription.contains("201 Created"), "{subscription}");
    assert!(
        subscription.contains("selected-sub-node") && subscription.contains("ignored-sub-node"),
        "subscription fetch did not import local node: {subscription}"
    );
    subscription_handle.join().unwrap();
    let subscription_id = json_body(&subscription)["subscription"]["id"]
        .as_i64()
        .unwrap();
    let tag_subscription = http_request(
        port,
        "PUT",
        &format!("/api/subscriptions/{subscription_id}"),
        Some(r#"{"tag":"sub-renamed"}"#),
        Some(&token),
    );
    assert!(
        tag_subscription.contains("\"tag\":\"sub-renamed\""),
        "{tag_subscription}"
    );
    let cron_subscription = http_request(
        port,
        "PUT",
        &format!("/api/subscriptions/{subscription_id}"),
        Some(r#"{"cronExp":"0 */2 * * *","cronEnable":false}"#),
        Some(&token),
    );
    assert!(
        cron_subscription.contains("\"tag\":\"sub-renamed\""),
        "{cron_subscription}"
    );
    let refreshed = http_request(
        port,
        "POST",
        &format!("/api/subscriptions/{subscription_id}/refresh"),
        Some("{}"),
        Some(&token),
    );
    assert!(
        refreshed.contains("\"status\":\"fetch_error\""),
        "{refreshed}"
    );

    let group = http_request(
        port,
        "POST",
        "/api/groups",
        Some(r#"{"name":"egress","policy":"min","policyParams":[{"key":"interval","val":"30s"}]}"#),
        Some(&token),
    );
    assert!(group.contains("201 Created"), "{group}");
    let group_id = json_body(&group)["id"].as_i64().unwrap();
    let bind_node = http_request(
        port,
        "POST",
        &format!("/api/groups/{group_id}/nodes"),
        Some(&format!(r#"{{"nodeIds":[{node_id}]}}"#)),
        Some(&token),
    );
    assert!(bind_node.contains("\"nodes\""), "{bind_node}");
    let bind_subscription = http_request(
        port,
        "POST",
        &format!("/api/groups/{group_id}/subscriptions"),
        Some(&format!(
            r#"{{"subscriptionIds":[{subscription_id}],"nameFilterRegex":"^selected-"}}"#
        )),
        Some(&token),
    );
    assert!(
        bind_subscription.contains("\"matchedCount\""),
        "{bind_subscription}"
    );

    let groups = json_body(&http_request(
        port,
        "GET",
        "/api/groups",
        None,
        Some(&token),
    ));
    assert_eq!(groups["items"][0]["policy"].as_str().unwrap(), "min");
    assert_eq!(
        groups["items"][0]["nodes"][0]["id"].as_i64().unwrap(),
        node_id
    );
    let subscription_binding = &groups["items"][0]["subscriptions"][0];
    assert_eq!(subscription_binding["matchedCount"].as_i64().unwrap(), 1);
    assert_eq!(
        subscription_binding["matchedNodes"][0]["name"]
            .as_str()
            .unwrap(),
        "selected-sub-node"
    );
    let selected_subscription_runtime_tag = subscription_binding["matchedNodes"][0]["runtimeTag"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        !subscription_binding["matchedNodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["name"].as_str() == Some("ignored-sub-node")),
        "{subscription_binding}"
    );

    let refresh = http_request(
        port,
        "POST",
        "/api/groups/health/refresh",
        Some(&format!(r#"{{"group_id":{group_id}}}"#)),
        Some(&token),
    );
    assert!(
        refresh.contains("503") && refresh.contains("health_unavailable"),
        "{refresh}"
    );
    for invalid in [
        "",
        "{",
        "{}",
        r#"{"scope":"all"}"#,
        r#"{"scope":"selected","client_request_id":"x","ids":[]}"#,
        r#"{"scope":"all","client_request_id":"x","ids":[1]}"#,
        r#"{"scope":"selected","client_request_id":"x","ids":[0,-1]}"#,
        r#"{"scope":"selected","client_request_id":"x","ids":[9999999]}"#,
    ] {
        let res = http_request(
            port,
            "POST",
            "/api/nodes/latencies",
            Some(invalid),
            Some(&token),
        );
        assert!(res.contains("400 Bad Request"), "{res}");
        if matches!(invalid, "" | "{}") {
            assert!(res.contains("Explicit scope required"), "{res}");
        }
    }
    let latency = http_request(
        port,
        "POST",
        "/api/nodes/latencies",
        Some(&format!(
            r#"{{"scope":"selected","client_request_id":"api-local","ids":[{node_id}]}}"#
        )),
        Some(&token),
    );
    let latency = json_body(&latency);
    assert_eq!(latency["items"].as_array().map(Vec::len), Some(0));
    let job_id = latency["job"]["id"].as_u64().unwrap();
    assert!(matches!(
        latency["job"]["status"].as_str(),
        Some("queued" | "running" | "completed")
    ));
    probe_handle.join().unwrap();
    let latency = wait_for_latency_result(port, &token, node_id);
    assert_eq!(latency["items"][0]["id"].as_i64().unwrap(), node_id);
    assert!(latency["items"][0]["alive"].as_bool().unwrap(), "{latency}");
    assert!(latency["items"][0]["latencyMs"].is_number(), "{latency}");
    assert!(latency["items"][0]["message"].is_null(), "{latency}");
    assert_eq!(latency["job"]["id"].as_u64().unwrap(), job_id);
    assert_eq!(latency["job"]["status"].as_str(), Some("completed"));
    let latency_job = json_body(&http_request(
        port,
        "GET",
        "/api/nodes/latencies/job",
        None,
        Some(&token),
    ));
    assert_eq!(latency_job["job"]["id"].as_u64().unwrap(), job_id);
    assert_eq!(latency_job["job"]["status"].as_str(), Some("completed"));
    assert_eq!(latency["ttl_sec"], 1800);
    assert!(latency["server_now"].as_u64().unwrap() > 0);
    let path = format!("/api/events/latency?job_id={job_id}&after_seq=1");
    assert!(http_request(port, "GET", &path, None, None).contains("401"));
    let stream = http_request(port, "GET", &path, None, Some(&token));
    assert!(
        stream.contains("latency.progress")
            && stream.contains("completed")
            && stream.contains("familyResults"),
        "{stream}"
    );
    assert!(!stream.contains("node_link"));
    let replay = json_body(&http_request(
        port,
        "POST",
        "/api/nodes/latencies",
        Some(&format!(
            r#"{{"scope":"selected","client_request_id":"api-local","ids":[{node_id},{node_id}]}}"#
        )),
        Some(&token),
    ));
    assert_eq!(replay["admission"], "existing");
    assert_eq!(replay["job"]["job_id"], job_id.to_string());
    for query in [
        format!("job_id={job_id}"),
        "client_request_id=api-local".into(),
    ] {
        let recovered = json_body(&http_request(
            port,
            "GET",
            &format!("/api/nodes/latencies/job?{query}"),
            None,
            Some(&token),
        ));
        assert_eq!(recovered["job"]["job_id"], job_id.to_string());
    }
    let conflict = http_request(
        port,
        "POST",
        "/api/nodes/latencies",
        Some(r#"{"scope":"all","client_request_id":"api-local"}"#),
        Some(&token),
    );
    assert!(conflict.contains("409 Conflict") && conflict.contains("request_id_conflict"));
    let stale_cancel = http_request(
        port,
        "DELETE",
        "/api/nodes/latencies/job",
        Some(&format!(r#"{{"job_id":"{}"}}"#, job_id.saturating_add(1))),
        Some(&token),
    );
    assert!(stale_cancel.contains("409 Conflict"), "{stale_cancel}");
    let terminal_cancel = json_body(&http_request(
        port,
        "DELETE",
        "/api/nodes/latencies/job",
        Some(&format!(r#"{{"job_id":"{job_id}"}}"#)),
        Some(&token),
    ));
    assert_eq!(terminal_cancel["job"]["id"].as_u64(), Some(job_id));
    assert_eq!(terminal_cancel["job"]["status"].as_str(), Some("completed"));

    let settings = http_request(
        port,
        "PATCH",
        "/api/logs/settings",
        Some(r#"{"maxEntries":500,"maxBytes":131072}"#),
        Some(&token),
    );
    let settings = json_body(&settings);
    assert_eq!(settings["maxEntries"].as_i64().unwrap(), 500);
    assert_eq!(settings["minMaxEntries"].as_i64().unwrap(), 500);

    let log_level = http_request(
        port,
        "PATCH",
        "/api/runtime/log-level",
        Some(r#"{"level":"debug"}"#),
        Some(&token),
    );
    assert!(log_level.contains("\"level\":\"debug\""), "{log_level}");

    let reload = http_request(
        port,
        "POST",
        "/api/runtime/reload",
        Some(r#"{"dry":false}"#),
        Some(&token),
    );
    let reload = json_body(&reload);
    assert_eq!(reload["applied"].as_i64(), Some(1), "{reload}");
    assert_eq!(reload["runtimeStarted"].as_bool(), Some(true), "{reload}");
    assert!(
        reload.get("runtime").is_none(),
        "reload response should not inline the full runtime report: {reload}"
    );
    assert!(
        reload.get("runtimeControl").is_none(),
        "runtime state is served by /api/general/state, not the reload response: {reload}"
    );
    assert!(temp.join("runtime/generated.dae").is_file());
    let generated = fs::read_to_string(temp.join("runtime/generated.dae")).unwrap();
    assert!(generated.contains("generated by Rust daed production local product surface"));
    assert!(generated.contains("node {"), "{generated}");
    assert!(generated.contains("group {"), "{generated}");
    let expected_filter =
        format!("filter: name('{manual_runtime_tag}', '{selected_subscription_runtime_tag}')");
    assert!(generated.contains(&expected_filter), "{generated}");
    assert!(!expected_filter.contains("n1-renamed"));
    assert!(!expected_filter.contains("selected-sub-node"));

    let state = http_request(port, "GET", "/api/general/state", None, Some(&token));
    assert!(state.contains("\"running\":true"), "{state}");
    assert!(
        state.contains("\"attachBackend\":\"fake-resident-runtime-test-only\""),
        "{state}"
    );
    let local_reload = Command::new(binary())
        .args(["reload", "--control"])
        .arg(temp.join("control.sock"))
        .output()
        .unwrap();
    assert!(
        local_reload.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&local_reload.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&local_reload.stdout).trim(), "OK");
    let overview = http_request(port, "GET", "/api/runtime/overview", None, Some(&token));
    assert!(overview.contains("\"rssBytes\""), "{overview}");
    assert!(overview.contains("\"runtime\""), "{overview}");
    let logs = http_request(port, "GET", "/api/logs?level=all", None, Some(&token));
    assert!(logs.contains("\"items\""), "{logs}");
    assert!(
        logs.contains("\"id\":1") && logs.contains("\"message\":\"[Reload] Finished\""),
        "{logs}"
    );
    let events = http_request_until(
        port,
        "GET",
        "/api/events/runtime",
        None,
        Some(&token),
        "event: runtime.overview",
    );
    assert!(events.contains("event: runtime.overview"), "{events}");
    let log_events = http_request_until(
        port,
        "GET",
        "/api/events/logs",
        None,
        Some(&token),
        "retry: 3000",
    );
    assert!(log_events.contains("retry: 3000"), "{log_events}");

    let bundle = json_body(&http_request(
        port,
        "GET",
        "/api/user/me/dae-bundle",
        None,
        Some(&token),
    ));
    assert_eq!(bundle["schemaVersion"].as_i64().unwrap(), 1);
    assert_eq!(bundle["groups"][0]["nodeIds"][0].as_i64().unwrap(), node_id);
    let import_bundle = http_request(
        port,
        "PUT",
        "/api/user/me/dae-bundle",
        Some(&bundle.to_string()),
        Some(&token),
    );
    assert!(
        import_bundle.contains("\"imported\":true"),
        "{import_bundle}"
    );

    let config_file = http_request(
        port,
        "GET",
        "/api/user/me/dae-config-file",
        None,
        Some(&token),
    );
    assert!(
        config_file.contains("\"filename\":\"generated.dae\""),
        "{config_file}"
    );
    let preview = http_request(
        port,
        "POST",
        "/api/user/me/dae-config-file/preview",
        Some(r#"{"content":"global {}\nrouting { fallback: direct }\ndns {}"}"#),
        Some(&token),
    );
    assert!(preview.contains("\"bundle\""), "{preview}");

    let delete_started = Instant::now();
    let deleted_subscription = http_request(
        port,
        "DELETE",
        "/api/subscriptions",
        Some(&format!(r#"{{"ids":[{subscription_id}]}}"#)),
        Some(&token),
    );
    let delete_elapsed = delete_started.elapsed();
    assert!(
        deleted_subscription.contains("200 OK"),
        "{deleted_subscription}"
    );
    let deleted_subscription = json_body(&deleted_subscription);
    assert_eq!(deleted_subscription["removed"].as_u64(), Some(1));
    assert_eq!(
        deleted_subscription["runtimeApplyRequested"].as_bool(),
        Some(true)
    );
    assert!(
        delete_elapsed < Duration::from_secs(2),
        "authenticated subscription delete response took {delete_elapsed:?}"
    );
    let subscriptions = json_body(&http_request(
        port,
        "GET",
        "/api/subscriptions",
        None,
        Some(&token),
    ));
    assert!(
        subscriptions["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|subscription| subscription["id"].as_i64() != Some(subscription_id))
    );
    eprintln!(
        "authenticated_subscription_delete elapsed_us={} runtime_reloaded={}",
        delete_elapsed.as_micros(),
        deleted_subscription["runtimeReloaded"]
    );

    let clear_logs = http_request(port, "DELETE", "/api/logs", Some("{}"), Some(&token));
    assert!(clear_logs.contains("\"cleared\":true"), "{clear_logs}");
    let stop = http_request(port, "POST", "/api/runtime/stop", Some("{}"), Some(&token));
    assert!(stop.contains("\"stopped\":true"), "{stop}");

    child.kill().unwrap();
    let _ = child.wait();
    fs::remove_dir_all(temp).unwrap();
}

fn wait_for_latency_result(port: u16, token: &str, node_id: i64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut last = Value::Null;
    while Instant::now() < deadline {
        let response = http_request(port, "GET", "/api/nodes/latencies", None, Some(token));
        let value = json_body(&response);
        let Some(items) = value["items"].as_array() else {
            last = value;
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        if items.iter().any(|item| {
            item["id"].as_i64() == Some(node_id)
                && item["alive"].as_bool() == Some(true)
                && item["latencyMs"].is_number()
        }) && value["job"]["status"].as_str() == Some("completed")
        {
            return value;
        }
        last = value;
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for latency result: {last}");
}

#[cfg(target_os = "linux")]
#[test]
fn geo_update_uses_running_image_after_package_replacement() {
    struct Service(Child, std::path::PathBuf);
    impl Drop for Service {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = fs::remove_dir_all(&self.1);
        }
    }
    let temp = temp_dir("geo");
    let exe = temp.join("daed");
    fs::copy(binary(), &exe).unwrap();
    let port = free_port();
    let child = Command::new(&exe)
        .args(["run", "--api-only", "-c"])
        .arg(&temp)
        .arg("--state")
        .arg(temp.join("daed.db"))
        .arg("--listen")
        .arg(loopback_listen_addr(port))
        .arg("--control")
        .arg(temp.join("control.sock"))
        .env("DAE_LOCATION_ASSET", &temp)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut service = Service(child, temp.clone());
    wait_for_http(port, "/api/health", &mut service.0);
    fs::remove_file(&exe).unwrap();
    fs::write(&exe, b"new package placeholder").unwrap();
    let account =
        serde_json::json!({"username":"geo-test","password":format!("test-{}",fastrand::u64(..))});
    let auth = json_body(&http_request(
        port,
        "POST",
        "/api/auth/users",
        Some(&account.to_string()),
        None,
    ));
    let token = Some(auth["token"].as_str().unwrap());
    let data = "\x0a\x0b\x0a\x02CN\x12\x05\x12\x03abc";
    let (server, handle) = spawn_text_server(data);
    let settings = serde_json::json!({"url":loopback_http_fixture_url(server,"/geosite.dat",None),"useProxy":false});
    let saved = http_request(
        port,
        "PATCH",
        "/api/geodata/geosite/settings",
        Some(&settings.to_string()),
        token,
    );
    assert!(saved.contains("200 OK"), "{saved}");
    let accepted = http_request(
        port,
        "POST",
        "/api/geodata/geosite/update?async=1",
        None,
        token,
    );
    assert!(accepted.contains("202 "), "{accepted}");
    let generation = json_body(&accepted)["generation"].as_u64().unwrap();
    let until = Instant::now() + Duration::from_secs(8);
    loop {
        let status = json_body(&http_request(
            port,
            "GET",
            "/api/geodata?progress=1",
            None,
            token,
        ));
        let job = &status["geosite"];
        assert_eq!(job["generation"], generation);
        if job["phase"] == "done" {
            assert_eq!(job["changed"], true);
            assert_eq!(job["bytes"], data.len());
            break;
        }
        assert!(job["phase"] != "failed" && Instant::now() < until, "{job}");
        thread::sleep(Duration::from_millis(25));
    }
    handle.join().unwrap();
    assert_eq!(fs::read(temp.join("geosite.dat")).unwrap(), data.as_bytes());
}
