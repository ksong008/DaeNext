use serde_json::{Value, json};

pub fn product_openapi_skeleton(version: &str) -> Value {
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "daed Rust native product API",
            "version": version,
        },
        "x-runtime-surface": "native-product",
        "x-runtime-state": "runtime-state",
        "paths": {
            "/api/health": {"get": {"summary": "health"}},
            "/api/auth/status": {"get": {"summary": "setup/auth status"}},
            "/api/user/me": {"get": {"summary": "current user"}, "patch": {"summary": "update current user"}},
            "/api/user/me/storage": {"get": {"summary": "read JSON storage"}, "put": {"summary": "write JSON storage"}, "delete": {"summary": "delete JSON storage"}},
            "/api/user/me/dae-bundle": {"get": {"summary": "export DAE bundle"}, "put": {"summary": "import DAE bundle"}},
            "/api/profiles/select": {"post": {"summary": "atomically select config, DNS, and routing resources"}},
            "/api/user/me/dae-config-file": {"get": {"summary": "export generated DAE config"}, "put": {"summary": "import DAE config"}},
            "/api/configs": {"get": {"summary": "list config resources"}, "post": {"summary": "create config resource"}},
            "/api/dns": {"get": {"summary": "list DNS resources"}, "post": {"summary": "create DNS resource"}},
            "/api/routings": {"get": {"summary": "list routing resources"}, "post": {"summary": "create routing resource"}},
            "/api/nodes": {"get": {"summary": "list nodes"}, "post": {"summary": "import nodes"}, "delete": {"summary": "delete nodes"}},
            "/api/subscriptions": {"get": {"summary": "list subscriptions"}, "post": {"summary": "import subscription"}, "delete": {"summary": "delete subscriptions"}},
            "/api/groups": {"get": {"summary": "list groups"}, "post": {"summary": "create group"}},
            "/api/groups/subscription-preview": {"post": {"summary": "preview subscription node-name filtering"}},
            "/api/groups/{id}/subscriptions": {"post":{"summary":"add subscription bindings"},"put":{"summary":"replace versioned subscription bindings"},"delete":{"summary":"remove subscription bindings"}},
            "/api/groups/{id}/fixed/ack": {"post":{"summary":"Acknowledge a pending fixed node warning by changeId", "responses":{"200":{"description":"Acknowledged"},"409":{"description":"Warning changed or cleared"}}}},
            "/api/groups/{id}/nodes": {"post": {"summary": "add group nodes"}, "put": {"summary": "atomically replace group nodes"}, "delete": {"summary": "delete group nodes"}},
            "/api/groups/health/refresh":{"post":{"summary":"Queue a group health round"}},
            "/api/nodes/latencies": {"get": {"summary": "list latency results"}, "post": {"summary": "enqueue latency test"}},
            "/api/nodes/latencies/job": {"get": {"summary": "current latency test job"}, "delete": {"summary": "cancel latency test job"}},
            "/api/runtime/reload": {"post": {"summary": "materialize and apply runtime state"}},
            "/api/runtime/stop": {"post": {"summary": "stop runtime owner state"}},
            "/api/runtime/overview": {"get": {"summary": "runtime overview"}},
            "/api/logs": {"get": {"summary": "list logs"}, "delete": {"summary": "clear logs"}},
            "/api/logs/settings": {"get": {"summary": "read log settings"}, "patch": {"summary": "update log settings"}},
            "/api/events/latency": {"get":{"summary":"manual latency SSE by job_id and after_seq"}},
            "/api/events/runtime": {"get": {"summary": "runtime SSE stream"}},
            "/api/events/logs": {"get": {"summary": "log SSE stream"}}
        }
    })
}

pub fn webui_route_audit_report() -> Value {
    audit_routes(&webui_route_patterns())
}

// A collection prefix by itself is not proof that a method or suffix exists.
fn supported(method: &str, path: &str) -> bool {
    use super::ProductApiRoute::*;
    let Some(path) = path.strip_prefix("/api/") else {
        return false;
    };
    let route = super::classify_product_api_route(method, &format!("/{path}"));
    let (prefix, suffix) = path.split_once('/').unwrap_or((path, ""));
    match route {
        NotFound => false,
        Sections | Nodes | Groups | Subscriptions => matches!(
            (prefix, suffix, method),
            (_, "", "GET" | "POST")
                | ("nodes" | "subscriptions", "", "DELETE")
                | (_, "{id}", "GET" | "PUT" | "PATCH" | "DELETE")
                | (
                    "configs" | "routings" | "dns",
                    "parsed" | "{id}/select",
                    "POST"
                )
                | ("nodes", "capabilities", "POST")
                | ("subscriptions", "{id}/nodes", "GET")
                | ("subscriptions", "{id}/refresh", "POST")
                | ("groups", "subscription-preview" | "{id}/fixed/ack", "POST")
                | ("groups", "{id}/nodes", "POST" | "PUT" | "DELETE")
                | ("groups", "{id}/subscriptions", "POST" | "PUT" | "DELETE")
        ),
        _ => true,
    }
}

fn audit_routes(expected: &[(&str, &str)]) -> Value {
    let mut missing = Vec::new();
    let mut covered = Vec::with_capacity(expected.len());
    let mut seen = std::collections::BTreeSet::new();
    for &(method, path) in expected {
        let ok = seen.insert((method, path)) && supported(method, path);
        if !ok {
            missing.push(json!({"method":method,"path":path,"reason":"unsupported-or-duplicate"}));
        }
        covered.push(json!({"method":method,"path":path,"covered":ok}));
    }
    for &(method, path) in super::routes::FIXED {
        if !seen.contains(&(method, path)) {
            missing.push(json!({"method":method,"path":path,"reason":"not-in-client-contract"}));
        }
    }
    // PUT is the client spelling of the PUT/PATCH aliases. Enumerate
    // accepted collection templates independently of the frozen UI list.
    for collection in [
        "configs",
        "dns",
        "routings",
        "groups",
        "nodes",
        "subscriptions",
    ] {
        for suffix in [
            "",
            "/{id}",
            "/parsed",
            "/{id}/select",
            "/capabilities",
            "/{id}/fixed/ack",
            "/{id}/nodes",
            "/{id}/refresh",
            "/subscription-preview",
            "/{id}/subscriptions",
        ] {
            let path = format!("/api/{collection}{suffix}");
            for method in ["GET", "POST", "PUT", "DELETE"] {
                if supported(method, &path) && !seen.contains(&(method, path.as_str())) {
                    missing.push(
                        json!({"method":method,"path":path,"reason":"not-in-client-contract"}),
                    );
                }
            }
        }
    }
    json!({
        "schemaVersion": 1,
        "workPackage": "runtime-state",
        "source": "daed/apps/web/src",
        "rustServer": "crates/app/daemon/src/daed_product.rs",
        "pass": missing.is_empty(),
        "missing": missing,
        "covered": covered,
        "notes": [
            "Dynamic id routes are audited as {id} patterns.",
            "EventSource routes support access_token query auth fallback.",
            "Tag-only node/subscription updates are covered by PUT dynamic routes."
        ]
    })
}

/// Frozen Web client contract, independent from the HTTP dispatcher.
pub fn webui_route_patterns() -> Vec<(&'static str, &'static str)> {
    vec![
        ("GET", "/api/health"),
        ("GET", "/api/auth/status"),
        ("POST", "/api/auth/users"),
        ("POST", "/api/auth/token"),
        ("GET", "/api/user/me"),
        ("PATCH", "/api/user/me"),
        ("POST", "/api/user/me/password"),
        ("GET", "/api/user/me/storage"),
        ("PUT", "/api/user/me/storage"),
        ("DELETE", "/api/user/me/storage"),
        ("POST", "/api/user/me/default-resources"),
        ("POST", "/api/profiles/select"),
        ("GET", "/api/user/me/dae-bundle"),
        ("PUT", "/api/user/me/dae-bundle"),
        ("GET", "/api/user/me/dae-config-file"),
        ("PUT", "/api/user/me/dae-config-file"),
        ("POST", "/api/user/me/dae-config-file/preview"),
        ("GET", "/api/general/state"),
        ("GET", "/api/general/interfaces"),
        ("GET", "/api/general/cache-stats"),
        ("GET", "/api/geodata"),
        ("GET", "/api/geodata/settings"),
        ("PATCH", "/api/geodata/geosite/settings"),
        ("PATCH", "/api/geodata/geoip/settings"),
        ("POST", "/api/geodata/geosite/update"),
        ("POST", "/api/geodata/geoip/update"),
        ("POST", "/api/ui/session"),
        ("POST", "/api/ui/session/close"),
        ("GET", "/api/runtime/overview"),
        ("POST", "/api/runtime/reload"),
        ("POST", "/api/runtime/stop"),
        ("GET", "/api/runtime/log-level"),
        ("PATCH", "/api/runtime/log-level"),
        ("GET", "/api/events/latency"),
        ("GET", "/api/events/runtime"),
        ("GET", "/api/events/logs"),
        ("GET", "/api/logs"),
        ("DELETE", "/api/logs"),
        ("GET", "/api/logs/settings"),
        ("PATCH", "/api/logs/settings"),
        ("GET", "/api/configs"),
        ("POST", "/api/configs"),
        ("POST", "/api/configs/parsed"),
        ("GET", "/api/configs/{id}"),
        ("PUT", "/api/configs/{id}"),
        ("DELETE", "/api/configs/{id}"),
        ("POST", "/api/configs/{id}/select"),
        ("GET", "/api/dns"),
        ("POST", "/api/dns"),
        ("POST", "/api/dns/parsed"),
        ("GET", "/api/dns/{id}"),
        ("PUT", "/api/dns/{id}"),
        ("DELETE", "/api/dns/{id}"),
        ("POST", "/api/dns/{id}/select"),
        ("GET", "/api/routings"),
        ("POST", "/api/routings"),
        ("POST", "/api/routings/parsed"),
        ("GET", "/api/routings/{id}"),
        ("PUT", "/api/routings/{id}"),
        ("DELETE", "/api/routings/{id}"),
        ("POST", "/api/routings/{id}/select"),
        ("GET", "/api/nodes"),
        ("POST", "/api/nodes"),
        ("DELETE", "/api/nodes"),
        ("GET", "/api/nodes/{id}"),
        ("PUT", "/api/nodes/{id}"),
        ("DELETE", "/api/nodes/{id}"),
        ("GET", "/api/nodes/latencies"),
        ("POST", "/api/groups/health/refresh"),
        ("POST", "/api/nodes/latencies"),
        ("GET", "/api/nodes/latencies/job"),
        ("DELETE", "/api/nodes/latencies/job"),
        ("POST", "/api/nodes/capabilities"),
        ("GET", "/api/subscriptions"),
        ("POST", "/api/subscriptions"),
        ("DELETE", "/api/subscriptions"),
        ("GET", "/api/subscriptions/{id}"),
        ("PUT", "/api/subscriptions/{id}"),
        ("DELETE", "/api/subscriptions/{id}"),
        ("GET", "/api/subscriptions/{id}/nodes"),
        ("POST", "/api/subscriptions/{id}/refresh"),
        ("GET", "/api/groups"),
        ("POST", "/api/groups"),
        ("POST", "/api/groups/subscription-preview"),
        ("GET", "/api/groups/{id}"),
        ("PUT", "/api/groups/{id}"),
        ("DELETE", "/api/groups/{id}"),
        ("POST", "/api/groups/{id}/fixed/ack"),
        ("POST", "/api/groups/{id}/nodes"),
        ("PUT", "/api/groups/{id}/nodes"),
        ("DELETE", "/api/groups/{id}/nodes"),
        ("POST", "/api/groups/{id}/subscriptions"),
        ("PUT", "/api/groups/{id}/subscriptions"),
        ("DELETE", "/api/groups/{id}/subscriptions"),
    ]
}

#[cfg(test)]
#[path = "../tests/unit/route_audit.rs"]
mod tests;
