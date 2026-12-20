use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::*;

#[path = "tests/helpers.rs"]
mod helpers;
use helpers::*;

#[path = "tests/cli_surface.rs"]
mod cli_surface;
#[path = "tests/outbound_modern_transports.rs"]
mod outbound_modern_transports;
#[path = "tests/outbound_shadowsocks_trojan.rs"]
mod outbound_shadowsocks_trojan;
#[path = "tests/outbound_socks_http.rs"]
mod outbound_socks_http;
#[path = "tests/outbound_vmess_vless.rs"]
mod outbound_vmess_vless;
#[path = "tests/userspace_active_datapath.rs"]
mod userspace_active_datapath;
#[path = "tests/validate_export.rs"]
mod validate_export;
