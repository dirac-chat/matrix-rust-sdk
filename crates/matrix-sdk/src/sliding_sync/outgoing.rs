// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

//! Sends what the end-to-end encryption has to send beside a sync loop.
//!
//! A key query, a claim of one-time keys or an upload can wait for the
//! homeserver for as long as it likes: it may be refused for minutes (a rate
//! limit), or get no answer until its own timeout. None of that may keep the
//! next sync from going out, or an answer already here from being handled:
//! the room keys and verification requests it carries would be late by as
//! much, with nothing to show for it.

use std::{sync::Arc, time::Duration};

use matrix_sdk_common::{
    executor::{AbortOnDrop, JoinHandleExt as _, spawn},
    sleep::sleep,
    timeout::timeout,
};
use tokio::sync::Notify;
use tracing::{Instrument, Span, warn};

use crate::{Client, Result};

/// How long a claim of one-time keys is waited for before the next: it holds
/// the lock that sharing room keys waits for.
const CLAIM_LIMIT: Duration = Duration::from_secs(60);

/// The wait before what a verification sends is tried again after a failure,
/// doubled each time, and how often.
const VERIFICATION_RETRY: Duration = Duration::from_secs(1);
const VERIFICATION_RETRIES: u32 = 4;

/// Lets `send` build and send requests while this process has the crypto store
/// to itself, as the sync loop has while it runs: another process on the same
/// store (the one that reads a push) would otherwise upload the same one-time
/// keys again before these are marked as sent. The lock is this process's, so
/// the loop does not wait for it.
async fn with_store<T>(client: &Client, send: impl AsyncFnOnce() -> Result<T>) -> Result<T> {
    let _store = client.encryption().spin_lock_store(Some(60000)).await?;
    send().await
}

/// Wakes the tasks of an [`Outgoing`].
#[derive(Clone)]
pub(super) struct Wake(Arc<[Arc<Notify>]>);

impl Wake {
    /// There may be something to send. Woken while it sends, a task looks
    /// again afterwards.
    pub(super) fn wake(&self) {
        for task in self.0.iter() {
            task.notify_one();
        }
    }
}

/// The tasks that send for one sync loop, each one request kind after the
/// other: none waits for another. They end when this is dropped.
pub(super) struct Outgoing {
    wake: Wake,
    _tasks: Vec<AbortOnDrop<()>>,
}

impl Outgoing {
    /// Starts the tasks: all of them for the loop with the end-to-end
    /// encryption extension (`everything`), else only the one for
    /// verifications in rooms, whose messages another loop carries.
    pub(super) fn start(client: &Client, everything: bool) -> Self {
        let mut wakes = Vec::new();
        let mut tasks = Vec::new();

        let wake = Arc::new(Notify::new());
        wakes.push(wake.clone());
        let verifying = client.clone();
        tasks.push(start(async move {
            loop {
                wake.notified().await;
                let mut wait = VERIFICATION_RETRY;
                for _ in 0..VERIFICATION_RETRIES {
                    let send =
                        async || verifying.send_outgoing_verification_requests(everything).await;
                    let sent =
                        if everything { with_store(&verifying, send).await } else { send().await };
                    let Err(error) = sent else { break };
                    warn!(?error, "Error while sending outgoing verification requests");
                    sleep(wait).await;
                    wait *= 2;
                }
            }
        }));

        if everything {
            let wake = Arc::new(Notify::new());
            wakes.push(wake.clone());
            let claimed = wake.clone();
            let sending = client.clone();
            tasks.push(start(async move {
                loop {
                    wake.notified().await;
                    let sent =
                        with_store(&sending, async || sending.send_outgoing_key_requests().await);
                    if let Err(error) = sent.await {
                        warn!(?error, "Error while sending outgoing E2EE requests");
                    }
                }
            }));

            // Sometimes one-time keys must be claimed to mend a broken Olm
            // session; what is then encrypted for it goes out with the rest.
            let wake = Arc::new(Notify::new());
            wakes.push(wake.clone());
            let claiming = client.clone();
            tasks.push(start(async move {
                loop {
                    wake.notified().await;
                    let claim = with_store(&claiming, async || {
                        Ok(timeout(claiming.claim_missing_one_time_keys(), CLAIM_LIMIT).await)
                    });
                    match claim.await {
                        Ok(Ok(Ok(true))) => claimed.notify_one(),
                        Ok(Ok(Ok(false))) => {}
                        Ok(Ok(Err(error))) | Err(error) => {
                            warn!(?error, "Error while claiming one-time keys");
                        }
                        Ok(Err(_)) => warn!("Claiming one-time keys got no answer"),
                    }
                }
            }));
        }

        Self { wake: Wake(wakes.into()), _tasks: tasks }
    }

    pub(super) fn waker(&self) -> Wake {
        self.wake.clone()
    }
}

#[cfg(not(target_family = "wasm"))]
fn start(task: impl Future<Output = ()> + Send + 'static) -> AbortOnDrop<()> {
    spawn(task.instrument(Span::current())).abort_on_drop()
}

#[cfg(target_family = "wasm")]
fn start(task: impl Future<Output = ()> + 'static) -> AbortOnDrop<()> {
    spawn(task.instrument(Span::current())).abort_on_drop()
}
