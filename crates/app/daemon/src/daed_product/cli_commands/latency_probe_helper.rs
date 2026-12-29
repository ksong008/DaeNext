use super::{
    DaedProductOutput, LATENCY_PROBE_HELPER_MAX_IO_BYTES, Read, io,
    latency_probe_helper_response_from_request, latency_probe_helper_response_lines_from_request,
};

pub(crate) fn run_latency_probe_helper_command(args: &[String]) -> DaedProductOutput {
    if args != ["--stdin-json"] && args != ["--stdin-json-lines"] {
        return DaedProductOutput::usage(
            "latency-probe-helper requires --stdin-json or --stdin-json-lines",
        );
    }
    if let Err(err) = set_latency_probe_helper_task_comm() {
        return DaedProductOutput::error(format!("prepare latency probe helper identity: {err}"));
    }
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if args == ["--stdin-json-lines"]
        && let Err(err) = watch_sigterm(cancel.clone())
    {
        return DaedProductOutput::error(format!("prepare helper cancellation: {err}"));
    }
    let mut input = Vec::new();
    let mut stdin = io::stdin().take((LATENCY_PROBE_HELPER_MAX_IO_BYTES as u64) + 1);
    if let Err(err) = stdin.read_to_end(&mut input) {
        return DaedProductOutput::error(format!("read latency probe helper stdin: {err}"));
    }
    if args == ["--stdin-json-lines"] {
        let stdout = io::stdout();
        let mut writer = io::BufWriter::new(stdout.lock());
        return match latency_probe_helper_response_lines_from_request(&input, &mut writer, &cancel)
        {
            Ok(()) => DaedProductOutput::ok(String::new()),
            Err(err) => DaedProductOutput::error(format!("latency probe helper failed: {err}")),
        };
    }
    match latency_probe_helper_response_from_request(&input) {
        Ok(response) => DaedProductOutput::ok(format!("{response}\n")),
        Err(err) => DaedProductOutput::error(format!("latency probe helper failed: {err}")),
    }
}

// Called before spawning the helper runtime. SIGTERM can already be
// blocked and pending after exec from the daemon.
fn watch_sigterm(cancel: std::sync::Arc<std::sync::atomic::AtomicBool>) -> io::Result<()> {
    let mut set = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        // An ignored disposition survives exec. Block first so a pending
        // termination is delivered only to the dedicated sigwait thread.
        if libc::signal(libc::SIGTERM, libc::SIG_DFL) == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
    }
    std::thread::Builder::new()
        .name("probe-term".into())
        .spawn(move || {
            let mut signal = 0;
            if unsafe { libc::sigwait(&set, &mut signal) } == 0 {
                cancel.store(true, std::sync::atomic::Ordering::Release);
            }
        })?;
    Ok(())
}

fn set_latency_probe_helper_task_comm() -> io::Result<()> {
    let task_name =
        std::ffi::CString::new(crate::production_runtime_owner::RESIDENT_MANUAL_PROBE_TASK_NAME)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let status = unsafe {
        libc::prctl(
            libc::PR_SET_NAME,
            task_name.as_ptr() as libc::c_ulong,
            0,
            0,
            0,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
