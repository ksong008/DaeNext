#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProductApiRoute {
    Health,
    AuthStatus,
    CreateUser,
    IssueToken,
    UserMe,
    PatchUser,
    UpdatePassword,
    GetStorage,
    SetStorage,
    DeleteStorage,
    DefaultResources,
    SelectProfile,
    GetBundle,
    PutBundle,
    GetDaeConfigFile,
    PutDaeConfigFile,
    PreviewDaeConfigFile,
    GeneralState,
    GeneralCacheStats,
    GeneralInterfaces,
    GeodataStatus,
    GeodataSettings,
    SetGeositeSource,
    SetGeoipSource,
    UpdateGeosite,
    UpdateGeoip,
    RuntimeOverview,
    TouchUiSession,
    CloseUiSession,
    RuntimeReload,
    RuntimeStop,
    GetRuntimeLogLevel,
    SetRuntimeLogLevel,
    LatencyEvents,
    RuntimeEvents,
    LogEvents,
    Logs,
    ClearLogs,
    GetLogSettings,
    SetLogSettings,
    GetNodeLatencies,
    TestNodeLatencies,
    RefreshGroupHealth,
    GetNodeLatencyJob,
    CancelNodeLatencyJob,
    Sections,
    Nodes,
    Subscriptions,
    Groups,
    NotFound,
}

impl ProductApiRoute {
    pub fn requires_authentication(self) -> bool {
        !matches!(
            self,
            Self::Health | Self::AuthStatus | Self::CreateUser | Self::IssueToken
        )
    }
}

// Keep the fast exact match and the catalogue used by the independent client
// contract check in sync. Collection handlers retain their own 400/404/405s.
macro_rules! fixed_routes {
    ($(($method:literal, $path:literal) => $route:ident,)+) => {
        pub(crate) const FIXED: &[(&str, &str)] =
            &[$(($method, concat!("/api", $path)),)+];

        pub fn classify_product_api_route(method: &str, path: &str) -> ProductApiRoute {
            match (method, path) {
                $(($method, $path) => ProductApiRoute::$route,)+
                _ => collection(path),
            }
        }
    };
}
fixed_routes! {
        ("GET", "/health") => Health,
        ("GET", "/auth/status") => AuthStatus,
        ("POST", "/auth/users") => CreateUser,
        ("POST", "/auth/token") => IssueToken,
        ("GET", "/user/me") => UserMe,
        ("PATCH", "/user/me") => PatchUser,
        ("POST", "/user/me/password") => UpdatePassword,
        ("GET", "/user/me/storage") => GetStorage,
        ("PUT", "/user/me/storage") => SetStorage,
        ("DELETE", "/user/me/storage") => DeleteStorage,
        ("POST", "/user/me/default-resources") => DefaultResources,
        ("POST", "/profiles/select") => SelectProfile,
        ("GET", "/user/me/dae-bundle") => GetBundle,
        ("PUT", "/user/me/dae-bundle") => PutBundle,
        ("GET", "/user/me/dae-config-file") => GetDaeConfigFile,
        ("PUT", "/user/me/dae-config-file") => PutDaeConfigFile,
        ("POST", "/user/me/dae-config-file/preview") => PreviewDaeConfigFile,
        ("GET", "/general/state") => GeneralState,
        ("GET", "/general/cache-stats") => GeneralCacheStats,
        ("GET", "/general/interfaces") => GeneralInterfaces,
        ("GET", "/geodata") => GeodataStatus,
        ("GET", "/geodata/settings") => GeodataSettings,
        ("PATCH", "/geodata/geosite/settings") => SetGeositeSource,
        ("PATCH", "/geodata/geoip/settings") => SetGeoipSource,
        ("POST", "/geodata/geosite/update") => UpdateGeosite,
        ("POST", "/geodata/geoip/update") => UpdateGeoip,
        ("GET", "/runtime/overview") => RuntimeOverview,
        ("POST", "/ui/session") => TouchUiSession,
        ("POST", "/ui/session/close") => CloseUiSession,
        ("POST", "/runtime/reload") => RuntimeReload,
        ("POST", "/runtime/stop") => RuntimeStop,
        ("GET", "/runtime/log-level") => GetRuntimeLogLevel,
        ("PATCH", "/runtime/log-level") => SetRuntimeLogLevel,
        ("GET", "/events/latency") => LatencyEvents,
        ("GET", "/events/runtime") => RuntimeEvents,
        ("GET", "/events/logs") => LogEvents,
        ("GET", "/logs") => Logs,
        ("DELETE", "/logs") => ClearLogs,
        ("GET", "/logs/settings") => GetLogSettings,
        ("PATCH", "/logs/settings") => SetLogSettings,
        ("GET", "/nodes/latencies") => GetNodeLatencies,
        ("POST","/groups/health/refresh")=>RefreshGroupHealth,
        ("POST", "/nodes/latencies") => TestNodeLatencies,
        ("GET", "/nodes/latencies/job") => GetNodeLatencyJob,
        ("DELETE", "/nodes/latencies/job") => CancelNodeLatencyJob,
}

fn collection(path: &str) -> ProductApiRoute {
    match path {
        _ if collection_path(path, "/configs")
            || collection_path(path, "/dns")
            || collection_path(path, "/routings") =>
        {
            ProductApiRoute::Sections
        }
        _ if collection_path(path, "/nodes") => ProductApiRoute::Nodes,
        _ if collection_path(path, "/subscriptions") => ProductApiRoute::Subscriptions,
        _ if collection_path(path, "/groups") => ProductApiRoute::Groups,
        _ => ProductApiRoute::NotFound,
    }
}

fn collection_path(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}
