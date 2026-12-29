mod readiness;

use super::*;
use readiness::ControlStop;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};

const LOCAL_CONTROL_DIR_MODE: u32 = 0o700;
const LOCAL_CONTROL_SOCKET_MODE: u32 = 0o600;
const LOCAL_CONTROL_MAX_REQUEST_BYTES: u64 = 16 * 1024;
const LOCAL_CONTROL_SERVER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const LOCAL_CONTROL_SERVER_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const LOCAL_CONTROL_RELOAD_QUEUE_CAPACITY: usize = 1;

struct LocalControlReloadBusyReset(Arc<AtomicBool>);

impl Drop for LocalControlReloadBusyReset {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(in crate::daed_product) struct ProductLocalControlRuntime {
    socket_path: PathBuf,
    stop: Arc<ControlStop>,
    accept_join: Option<thread::JoinHandle<()>>,
    reload_sender: Option<SyncSender<UnixStream>>,
    reload_join: Option<thread::JoinHandle<()>>,
}

impl ProductLocalControlRuntime {
    pub(in crate::daed_product) fn shutdown(mut self) -> io::Result<()> {
        self.finish()
    }

    fn finish(&mut self) -> io::Result<()> {
        self.stop.wake();
        let accept = self
            .accept_join
            .take()
            .map(thread::JoinHandle::join)
            .transpose();
        self.reload_sender.take();
        let reload = self
            .reload_join
            .take()
            .map(thread::JoinHandle::join)
            .transpose();
        let removed = remove_owned_local_control_socket(&self.socket_path);
        accept.map_err(|_| io::Error::other("local control thread panicked"))?;
        reload.map_err(|_| io::Error::other("local control reload thread panicked"))?;
        removed
    }
}

impl Drop for ProductLocalControlRuntime {
    fn drop(&mut self) {
        if self.accept_join.is_some() || self.reload_join.is_some() {
            let _ = self.finish();
        }
    }
}

pub(in crate::daed_product) fn spawn_local_control_socket(
    app: Arc<AppState>,
) -> io::Result<ProductLocalControlRuntime> {
    let stop = Arc::new(ControlStop::new()?);
    let listener = bind_local_control_socket(&app.control_socket)?;
    let cleanup = std::mem::DropGuard::new(app.control_socket.clone(), |path| {
        let _ = remove_owned_local_control_socket(&path);
    });
    listener.set_nonblocking(true)?;
    app.shutdown.register_wake_hook(stop.clone());
    let reload_stop = Arc::clone(&stop);
    let accept_stop = Arc::clone(&stop);
    let (reload_sender, reload_receiver) =
        std::sync::mpsc::sync_channel(LOCAL_CONTROL_RELOAD_QUEUE_CAPACITY);
    let reload_busy = Arc::new(AtomicBool::new(false));
    let reload_app = Arc::clone(&app);
    let worker_reload_busy = Arc::clone(&reload_busy);
    let reload_join = thread::Builder::new()
        .name("daed-control-reload".to_owned())
        .stack_size(PRODUCT_HTTP_LOW_MEMORY_WORKER_STACK_BYTES_DEFAULT)
        .spawn(move || {
            while let Ok(mut stream) = reload_receiver.recv() {
                let _busy_reset = LocalControlReloadBusyReset(Arc::clone(&worker_reload_busy));
                let response = handle_local_control_reload(&reload_app);
                let _ = write_local_control_response(&reload_stop, &mut stream, response);
            }
        })?;
    let accept_reload_sender = reload_sender.clone();
    let accept_reload_busy = Arc::clone(&reload_busy);
    let accept_join = thread::Builder::new()
        .name("daed-control".to_owned())
        .stack_size(PRODUCT_HTTP_LOW_MEMORY_WORKER_STACK_BYTES_DEFAULT)
        .spawn(move || {
            local_control_accept_loop(
                listener,
                app,
                accept_reload_sender,
                accept_reload_busy,
                &accept_stop,
            )
        })?;
    Ok(ProductLocalControlRuntime {
        socket_path: std::mem::DropGuard::dismiss(cleanup),
        stop,
        accept_join: Some(accept_join),
        reload_sender: Some(reload_sender),
        reload_join: Some(reload_join),
    })
}

fn bind_local_control_socket(path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(LOCAL_CONTROL_DIR_MODE))?;
    }
    remove_stale_local_control_socket(path)?;
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(LOCAL_CONTROL_SOCKET_MODE))?;
    Ok(listener)
}

fn remove_stale_local_control_socket(path: &Path) -> io::Result<()> {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "control socket path exists and is not a socket: {}",
                path.display()
            ),
        ));
    }
    if UnixStream::connect(path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "control socket is already accepting connections: {}",
                path.display()
            ),
        ));
    }
    fs::remove_file(path)
}

fn remove_owned_local_control_socket(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(path),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn local_control_accept_loop(
    listener: UnixListener,
    app: Arc<AppState>,
    reload_sender: SyncSender<UnixStream>,
    reload_busy: Arc<AtomicBool>,
    stop: &ControlStop,
) {
    while !app.shutdown.is_requested() {
        if stop.wait(&listener, libc::POLLIN, None).is_err() {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if app.shutdown.is_requested() {
                    break;
                }
                if stream.set_nonblocking(true).is_ok() {
                    dispatch_local_control_stream(&app, stream, &reload_sender, &reload_busy, stop);
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

fn dispatch_local_control_stream(
    app: &AppState,
    mut stream: UnixStream,
    reload_sender: &SyncSender<UnixStream>,
    reload_busy: &AtomicBool,
    stop: &ControlStop,
) {
    if let Err(err) = ensure_local_control_peer_is_root(&stream) {
        let _ = write_local_control_response(
            stop,
            &mut stream,
            json!({"ok": false, "error": err.to_string()}),
        );
        return;
    }
    let request = match read_local_control_request(&mut stream, stop) {
        Ok(request) => request,
        Err(err) => {
            let _ = write_local_control_response(
                stop,
                &mut stream,
                json!({"ok": false, "error": err.to_string()}),
            );
            return;
        }
    };
    if request.get("op").and_then(Value::as_str) == Some(LOCAL_CONTROL_OP_RELOAD) {
        if reload_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let _ = write_local_control_response(
                stop,
                &mut stream,
                json!({"ok": false, "error": "another local-control reload is in progress"}),
            );
            return;
        }
        match reload_sender.try_send(stream) {
            Ok(()) => {}
            Err(TrySendError::Full(mut stream)) => {
                reload_busy.store(false, Ordering::Release);
                let _ = write_local_control_response(
                    stop,
                    &mut stream,
                    json!({"ok": false, "error": "another local-control reload is queued"}),
                );
            }
            Err(TrySendError::Disconnected(mut stream)) => {
                reload_busy.store(false, Ordering::Release);
                let _ = write_local_control_response(
                    stop,
                    &mut stream,
                    json!({"ok": false, "error": "local-control reload worker is unavailable"}),
                );
            }
        }
        return;
    }
    let response = handle_local_control_request(app, &request);
    let _ = write_local_control_response(stop, &mut stream, response);
}

fn handle_local_control_request(app: &AppState, request: &Value) -> Value {
    match request.get("op").and_then(Value::as_str) {
        Some(LOCAL_CONTROL_OP_STATUS) => handle_local_control_status(app),
        Some(LOCAL_CONTROL_OP_RELOAD) => handle_local_control_reload(app),
        Some(op) => {
            json!({"ok": false, "error": format!("unsupported local control operation: {op}")})
        }
        None => json!({"ok": false, "error": "missing local control operation"}),
    }
}

fn handle_local_control_status(app: &AppState) -> Value {
    let shutting_down = app.shutdown.is_requested();
    let product_ready = app.shutdown.is_ready();
    let runtime_running = app.runtime.is_running();
    let runtime_required = app.runtime.runtime_required_for_readiness();
    let ready = product_ready && (!runtime_required || runtime_running) && !shutting_down;
    json!({
        "ok": ready,
        "ready": ready,
        "productReady": product_ready,
        "shuttingDown": shutting_down,
        "runtimeRunning": runtime_running,
        "runtimeRequired": runtime_required,
        "contract": "local-control-readiness-v1",
    })
}

fn handle_local_control_reload(app: &AppState) -> Value {
    if app.shutdown.is_requested() {
        return json!({"ok": false, "error": "product shutdown is in progress"});
    }
    let reload_started_at = Instant::now();
    if !app.runtime.is_running() {
        if app.runtime.runtime_required_for_readiness() {
            return json!({
                "ok": false,
                "applied": false,
                "skipped": false,
                "runtimeRequired": true,
                "error": "runtime is required but not running",
            });
        }
        return json!({
            "ok": true,
            "applied": false,
            "skipped": true,
            "runtimeRequired": false,
            "reason": "runtime is stopped",
        });
    }
    match restore_runtime_from_state(
        &app.runtime,
        &app.state,
        Some(&app.config_dir),
        ProductRuntimeLifecycleLogMode::ReloadLocalControl,
    ) {
        Ok(report) => {
            let applied = report["applied"].as_bool().unwrap_or(true);
            let coalesced = report["coalesced"].as_bool().unwrap_or(false);
            let mut fields = BTreeMap::new();
            fields.insert("source".to_owned(), "local-control".to_owned());
            fields.insert("applied".to_owned(), applied.to_string());
            fields.insert("coalesced".to_owned(), coalesced.to_string());
            fields.insert(
                "elapsed".to_owned(),
                format!("{:?}", reload_started_at.elapsed()),
            );
            let _ = operation_log(
                &app.config_dir,
                &app.state,
                "reload_result",
                "info",
                "[Reload] Finished",
                fields,
            );
            json!({
                "ok": true,
                "applied": applied,
                "coalesced": coalesced,
                "skipped": !applied,
                "report": report
            })
        }
        Err(err) => {
            let mut fields = BTreeMap::new();
            fields.insert("source".to_owned(), "local-control".to_owned());
            fields.insert("error".to_owned(), err.clone());
            let _ = operation_log(
                &app.config_dir,
                &app.state,
                "reload_result",
                "error",
                "[Reload] Failed to reload",
                fields,
            );
            json!({"ok": false, "error": err})
        }
    }
}

fn read_local_control_request(stream: &mut UnixStream, stop: &ControlStop) -> io::Result<Value> {
    let deadline = Instant::now() + LOCAL_CONTROL_SERVER_READ_TIMEOUT;
    let mut bytes = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        stop.wait(stream, libc::POLLIN, Some(deadline))?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) if bytes.len() + n <= LOCAL_CONTROL_MAX_REQUEST_BYTES as usize => {
                bytes.extend_from_slice(&chunk[..n])
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "local control request exceeds the bounded message contract",
                ));
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    serde_json::from_str(text.trim()).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid local control request: {err}"),
        )
    })
}

fn write_local_control_response(
    stop: &ControlStop,
    stream: &mut UnixStream,
    response: Value,
) -> io::Result<()> {
    let bytes = bounded_local_control_response_bytes(response)?;
    let deadline = Instant::now() + LOCAL_CONTROL_SERVER_WRITE_TIMEOUT;
    let mut pending = bytes.as_slice();
    while !pending.is_empty() {
        stop.wait(stream, libc::POLLOUT, Some(deadline))?;
        match stream.write(pending) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => pending = &pending[n..],
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn bounded_local_control_response_bytes(response: Value) -> io::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&response).map_err(io::Error::other)?;
    if bytes.len() as u64 > LOCAL_CONTROL_MAX_RESPONSE_BYTES {
        bytes = serde_json::to_vec(&json!({
            "ok": false,
            "error": "local control response exceeds the bounded message contract",
        }))
        .map_err(io::Error::other)?;
    }
    bytes.push(b'\n');
    Ok(bytes)
}

fn ensure_local_control_peer_is_root(stream: &UnixStream) -> io::Result<()> {
    let uid = local_control_peer_uid(stream)?;
    if uid == 0 {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "local control socket requires uid 0",
    ))
}

fn local_control_peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut credentials = unsafe { std::mem::zeroed::<libc::ucred>() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut libc::c_void,
            &mut length,
        )
    };
    if status == 0 {
        Ok(credentials.uid)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/daed_product/local_control.rs"]
mod tests;
