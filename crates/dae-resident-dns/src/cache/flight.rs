use super::*;

impl ResidentDnsFlightPermit<'_> {
    pub(crate) fn registered_leader(&self) -> bool {
        matches!(self.role, ResidentDnsFlightRole::Leader(..))
    }

    pub fn is_leader(&self) -> bool {
        matches!(
            self.role,
            ResidentDnsFlightRole::Leader(..) | ResidentDnsFlightRole::DetachedLeader
        )
    }

    pub async fn wait(
        &self,
        context: ProxyDnsRequestContext,
        request_id: u16,
    ) -> Result<Vec<u8>, String> {
        self.wait_recoverable(context, request_id)
            .await
            .map_err(|error| error.to_string())
    }

    pub async fn wait_recoverable(
        &self,
        context: ProxyDnsRequestContext,
        request_id: u16,
    ) -> Result<Vec<u8>, ResidentDnsFlightWaitError> {
        use ResidentDnsFlightWaitError::{Failed, LeaderTerminated};
        if self.is_leader() {
            return Err(Failed(
                "resident DNS flight leader cannot wait for itself".to_owned(),
            ));
        }
        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(outcome) = self.outcome().map_err(Failed)? {
                if outcome.leader_terminated {
                    return Err(LeaderTerminated);
                }
                return restore_flight_response_id(outcome, request_id).map_err(Failed);
            }
            context
                .run(
                    ProxyDnsRequestStage::Queued,
                    ProxyDnsRequestFailure::Cancelled,
                    async {
                        notified.await;
                        Ok::<(), std::convert::Infallible>(())
                    },
                )
                .await
                .map_err(|error| Failed(error.to_string()))?;
        }
    }

    pub fn publish(&mut self, result: Result<&[u8], &str>) -> Result<(), String> {
        if !self.is_leader() {
            return Err("resident DNS flight follower cannot publish".to_owned());
        }
        if self.published {
            return Err("resident DNS flight outcome was already published".to_owned());
        }
        // Registration and removal use the same lock. Once removed, no new
        // follower can join this state; existing followers may only disappear.
        self.remove_registry_entry();
        if self.state.followers.load(Ordering::Acquire) == 0 {
            self.published = true;
            return Ok(());
        }
        let bytes = match &result {
            Ok(response) => response.len(),
            Err(error) => error.len(),
        };
        let (result, retained) = match self.cache.flight_retained_budget.try_reserve(bytes) {
            Some(retained) => (
                result.map(Arc::<[u8]>::from).map_err(Arc::<str>::from),
                Some(retained),
            ),
            None => (
                Err(Arc::from(
                    "resident DNS flight retained response byte limit reached",
                )),
                None,
            ),
        };
        self.publish_outcome(Arc::new(ResidentDnsFlightOutcome {
            leader_terminated: false,
            result,
            _retained: retained,
        }))
    }

    pub(super) fn outcome(&self) -> Result<Option<Arc<ResidentDnsFlightOutcome>>, String> {
        self.state
            .outcome
            .lock()
            .map(|outcome| outcome.clone())
            .map_err(|_| "resident DNS flight outcome lock poisoned".to_owned())
    }

    fn publish_outcome(&mut self, outcome: Arc<ResidentDnsFlightOutcome>) -> Result<(), String> {
        let mut poisoned = false;
        {
            let mut current = match self.state.outcome.lock() {
                Ok(current) => current,
                Err(error) => {
                    poisoned = true;
                    error.into_inner()
                }
            };
            if current.is_some() && !poisoned {
                return Err("resident DNS flight outcome was already published".to_owned());
            }
            *current = if poisoned {
                Some(Arc::new(ResidentDnsFlightOutcome {
                    leader_terminated: false,
                    result: Err(Arc::from("resident DNS flight outcome lock poisoned")),
                    _retained: None,
                }))
            } else {
                Some(outcome)
            };
        }
        self.published = true;
        self.state.notify.notify_waiters();
        if poisoned {
            Err("resident DNS flight outcome lock poisoned".to_owned())
        } else {
            Ok(())
        }
    }

    fn remove_registry_entry(&self) {
        let ResidentDnsFlightRole::Leader(key, shard) = &self.role else {
            return;
        };
        let mut inflight = ResidentDnsRuntimeCache::lock_flights(shard);
        if inflight
            .get(key.as_ref())
            .is_some_and(|current| Arc::ptr_eq(current, &self.state))
        {
            inflight.remove(key.as_ref());
            self.cache
                .registered_flights
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

pub(super) fn restore_flight_response_id(
    outcome: Arc<ResidentDnsFlightOutcome>,
    request_id: u16,
) -> Result<Vec<u8>, String> {
    let response = outcome.result.as_ref().map_err(|error| error.to_string())?;
    if response.len() < 2 {
        return Err("resident DNS flight response is too short to restore request id".to_owned());
    }
    let mut response = response.to_vec();
    response[0..2].copy_from_slice(&request_id.to_be_bytes());
    Ok(response)
}

impl Drop for ResidentDnsFlightPermit<'_> {
    fn drop(&mut self) {
        if matches!(self.role, ResidentDnsFlightRole::Follower) {
            let _ =
                self.state
                    .followers
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |followers| {
                        Some(followers.saturating_sub(1))
                    });
        }
        if self.published || !matches!(self.role, ResidentDnsFlightRole::Leader(..)) {
            return;
        }
        // Remove the old identity before waking followers. They may immediately
        // elect one replacement, and this Drop must never erase that entry.
        self.remove_registry_entry();
        if self.state.followers.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut outcome = self
            .state
            .outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if outcome.is_none() {
            *outcome = Some(Arc::new(ResidentDnsFlightOutcome {
                leader_terminated: true,
                result: Err(Arc::<str>::from(
                    "resident DNS flight leader ended before publishing a result",
                )),
                _retained: None,
            }));
        }
        drop(outcome);
        self.state.notify.notify_waiters();
    }
}
