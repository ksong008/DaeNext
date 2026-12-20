use super::*;

pub(super) enum ResidentDnsTcpBindAdmission {
    Accepted {
        stream: TokioTcpStream,
        peer: SocketAddr,
        permit: tokio::sync::OwnedSemaphorePermit,
        waited: bool,
    },
    Stopped,
}

pub(super) async fn accept_resident_dns_tcp_bind_connection_async<F>(
    listener: &TokioTcpListener,
    semaphore: &Arc<Semaphore>,
    tasks: &mut tokio::task::JoinSet<()>,
    stop: &SharedResidentStopSignal,
    on_wait: F,
) -> io::Result<ResidentDnsTcpBindAdmission>
where
    F: FnOnce(),
{
    let mut stop_listener = stop.listener();
    let (permit, waited) = match Arc::clone(semaphore).try_acquire_owned() {
        Ok(permit) => (permit, false),
        Err(tokio::sync::TryAcquireError::Closed) => {
            return Ok(ResidentDnsTcpBindAdmission::Stopped);
        }
        Err(tokio::sync::TryAcquireError::NoPermits) => {
            on_wait();
            let permit = loop {
                tokio::select! {
                    biased;
                    _ = stop_listener.cancelled() => {
                        return Ok(ResidentDnsTcpBindAdmission::Stopped);
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                    permit = Arc::clone(semaphore).acquire_owned() => match permit {
                        Ok(permit) => break permit,
                        Err(_) => return Ok(ResidentDnsTcpBindAdmission::Stopped),
                    }
                }
            };
            (permit, true)
        }
    };

    let (stream, peer) = loop {
        tokio::select! {
            biased;
            _ = stop_listener.cancelled() => {
                return Ok(ResidentDnsTcpBindAdmission::Stopped);
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => break accepted,
        }
    }?;
    stream.set_nodelay(true)?;
    Ok(ResidentDnsTcpBindAdmission::Accepted {
        stream,
        peer,
        permit,
        waited,
    })
}

#[cfg(test)]
#[path = "../../tests/unit/dns_listener/tcp_admission/tests.rs"]
mod tests;
