use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::*;

#[path = "cli/helpers.rs"]
mod helpers;
use helpers::*;

#[path = "cli/cli_surface.rs"]
mod cli_surface;
#[path = "cli/outbound_modern_transports.rs"]
mod outbound_modern_transports;
#[path = "cli/outbound_shadowsocks_trojan.rs"]
mod outbound_shadowsocks_trojan;
#[path = "cli/outbound_socks_http.rs"]
mod outbound_socks_http;
#[path = "cli/outbound_vmess_vless.rs"]
mod outbound_vmess_vless;
#[path = "cli/userspace_active_datapath.rs"]
mod userspace_active_datapath;
#[path = "cli/validate_export.rs"]
mod validate_export;
