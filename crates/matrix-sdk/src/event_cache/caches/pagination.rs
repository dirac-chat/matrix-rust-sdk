// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2026 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The logic to paginate a cache (room, thread…) over the disk or the network.

use std::{
    pin::Pin,
    sync::{Arc, Weak},
    time::Duration,
};

use eyeball::{ObservableWriteGuard, SharedObservable};
use futures_util::{
    FutureExt as _,
    future::{Either, Shared, ready},
};
use matrix_sdk_base::{
    SendOutsideWasm, SyncOutsideWasm, event_cache::Event, executor::AbortOnDrop, timeout::timeout,
};
use matrix_sdk_common::executor::spawn;
use tracing::{debug, instrument, trace, warn};

use super::super::Result;

/// Type to run paginations.
#[derive(Clone, Debug)]
pub(in super::super) struct Pagination<C: SendOutsideWasm + 'static> {
    pub cache: C,
}

impl<C: SendOutsideWasm + 'static> Pagination<C> {
    /// Create a new [`Pagination`].
    pub fn new(cache: C) -> Self {
        Self { cache }
    }
}

impl<C> Pagination<C>
where
    C: Clone + PaginatedCache + SendOutsideWasm + 'static + SyncOutsideWasm,
{
    /// Starts a back-pagination for the requested number of events.
    ///
    /// This automatically takes care of waiting for a pagination token from
    /// sync, if we haven't done that before.
    ///
    /// It will run multiple back-paginations until one of these two conditions
    /// is met:
    ///
    /// - either we've reached the start of the timeline,
    /// - or we've obtained enough events to fulfill the requested number of
    ///   events.
    #[instrument(skip(self))]
    pub async fn run_backwards_until(
        &self,
        num_requested_events: u16,
    ) -> Result<BackPaginationOutcome> {
        let mut events = Vec::new();
        let mut from_network = false;

        loop {
            if let Some(outcome) = self.run_backwards_impl(num_requested_events).await? {
                events.extend(outcome.events);
                from_network |= outcome.from_network;

                if outcome.reached_start || events.len() >= num_requested_events as usize {
                    return Ok(BackPaginationOutcome {
                        reached_start: outcome.reached_start,
                        events,
                        from_network,
                    });
                }

                trace!(
                    "restarting back-pagination, because we haven't reached \
                     the start or obtained enough events yet"
                );
            }

            debug!("restarting back-pagination because of a timeline reset.");
        }
    }

    /// Run a single back-pagination for the requested number of events.
    ///
    /// This automatically takes care of waiting for a pagination token from
    /// sync, if we haven't done that before.
    #[instrument(skip(self))]
    pub async fn run_backwards_once(&self, batch_size: u16) -> Result<BackPaginationOutcome> {
        loop {
            if let Some(outcome) = self.run_backwards_impl(batch_size).await? {
                return Ok(outcome);
            }

            debug!("restarting back-pagination because of a timeline reset");
        }
    }

    /// Paginate from either the storage or the network, and let pagination
    /// status observers know about updates.
    ///
    /// Returns `Ok(None)` if the pagination token used during a network
    /// pagination has disappeared from the in-memory linked chunk after
    /// handling the response.
    // Implementation note: return a future instead of making the function
    // async, so as to not cause issues because the `cache` field is borrowed
    // across await points.
    fn run_backwards_impl(
        &self,
        batch_size: u16,
    ) -> impl Future<Output = Result<Option<BackPaginationOutcome>>> {
        // There is at least one gap that must be resolved; reach the network.
        // First, ensure there's no other ongoing back-pagination.
        let status_observable = self.cache.status();

        let mut status_guard = status_observable.write();

        match &*status_guard {
            SharedPaginationStatus::Idle { hit_timeline_start } => {
                if *hit_timeline_start {
                    // Force an extra notification for observers.
                    ObservableWriteGuard::set(
                        &mut status_guard,
                        SharedPaginationStatus::Idle { hit_timeline_start: true },
                    );

                    return Either::Left(ready(Ok(Some(BackPaginationOutcome {
                        reached_start: true,
                        events: Vec::new(),
                        from_network: false,
                    }))));
                }
            }

            SharedPaginationStatus::Paginating { shared_task: shared } => {
                // There was already a back-pagination request in progress; wait
                // for it to finish and return its result.
                //
                // Unless every caller of it has gone away meanwhile, and it is
                // being stopped: then a new one starts.
                if let Some(waiters) = shared.waiters.upgrade() {
                    let fut = shared.fut.clone();
                    drop(status_guard);
                    return Either::Right(waited(fut, waiters));
                }
            }
        }

        // The status to go back to when the pagination is stopped or fails.
        let prev_status = match &*status_guard {
            SharedPaginationStatus::Idle { .. } => status_guard.clone(),
            SharedPaginationStatus::Paginating { .. } => {
                SharedPaginationStatus::Idle { hit_timeline_start: false }
            }
        };

        // The callers waiting for this pagination: once none is left, it is
        // stopped, with its request.
        let waiters = Arc::new(Waiters {
            prev_status: prev_status.clone(),
            pagination_status: status_observable.clone(),
        });

        let reset_status_on_drop_guard = ResetStatusOnDrop {
            prev_status: Some(prev_status),
            pagination_status: status_observable.clone(),
            waiters: Arc::downgrade(&waiters),
        };

        let this = self.clone();
        let wanted = Arc::downgrade(&waiters);

        let fut: Pin<Box<dyn SharedPaginationFuture>> = Box::pin(async move {
            // Once a page starts changing the cache, the pagination holds its
            // waiters itself until it is over, so that it is never stopped
            // half-way.
            let mut finishing = None;
            match this.paginate_backwards_impl(batch_size, &wanted, &mut finishing).await? {
                Some(outcome) => {
                    // Back-pagination's over and successful, don't reset the
                    // status to the previous value; notify subscribers that
                    // pagination ended (unless it was stopped meanwhile, and the
                    // status is no longer this pagination's).
                    reset_status_on_drop_guard.settle(SharedPaginationStatus::Idle {
                        hit_timeline_start: outcome.reached_start,
                    });

                    Ok(Some(outcome))
                }

                None => Ok(None),
            }
        });

        let shared_task = fut.shared();

        // Start polling in the background, in a spawned task.
        let shared_task_clone = shared_task.clone();
        let join_handle = spawn(async move {
            if let Err(err) = shared_task_clone.await {
                warn!("event cache back-pagination failed: {err}");
            }
        });

        ObservableWriteGuard::set(
            &mut status_guard,
            SharedPaginationStatus::Paginating {
                shared_task: SharedPaginationTask {
                    fut: shared_task.clone(),
                    _join_handle: Arc::new(AbortOnDrop::new(join_handle)),
                    waiters: Arc::downgrade(&waiters),
                },
            },
        );

        // Release the shared lock before waiting for the task to complete.
        drop(status_guard);

        Either::Right(waited(shared_task, waiters))
    }

    /// Paginate from either the storage or the network.
    ///
    /// This method isn't concerned with setting the pagination status; only the
    /// caller is.
    ///
    /// Returns `Ok(None)` if the pagination token used during a network
    /// pagination has disappeared from the in-memory linked chunk after
    /// handling the response.
    ///
    /// Changed for Dirac: `wanted` are the waiters of this pagination. It can
    /// be stopped (once none is left) only while it changes nothing: before a
    /// chunk from the store, or a page from the network, starts changing the
    /// cache, it takes them into `finishing`, and an accepted page finishes
    /// whoever still waits. Without a waiter left it stops there.
    async fn paginate_backwards_impl(
        &self,
        batch_size: u16,
        wanted: &Weak<Waiters>,
        finishing: &mut Option<Arc<Waiters>>,
    ) -> Result<Option<BackPaginationOutcome>> {
        // A linked chunk might not be entirely loaded (if it's been
        // lazy-loaded). Try to load from disk/storage first, then from network
        // if disk/storage indicated there's no previous events chunk to load.

        loop {
            let Some(waiters) = wanted.upgrade() else {
                return Ok(None);
            };
            *finishing = Some(waiters);
            let loaded = self.cache.load_more_events_backwards().await?;
            if matches!(loaded, LoadMoreEventsBackwardsOutcome::Gap { .. }) {
                // Only a gap was found: nothing changed, and what follows (the
                // wait for a token, the request) can be stopped again.
                *finishing = None;
            }
            match loaded {
                LoadMoreEventsBackwardsOutcome::Gap {
                    prev_token,
                    waited_for_initial_prev_token,
                } => {
                    if prev_token.is_none() && !waited_for_initial_prev_token {
                        // We didn't reload a pagination token, and we haven't
                        // waited for one; wait and start over.

                        const DEFAULT_WAIT_FOR_TOKEN_DURATION: Duration = Duration::from_secs(3);

                        // Otherwise, wait for a notification that we received a
                        // previous-batch token.
                        trace!("waiting for a pagination token…");

                        let _ = timeout(
                            self.cache.wait_for_prev_token(),
                            DEFAULT_WAIT_FOR_TOKEN_DURATION,
                        )
                        .await;

                        trace!("done waiting");

                        self.cache.mark_has_waited_for_initial_prev_token().await?;

                        // Retry!
                        //
                        // Note: the next call to `load_more_events_backwards`
                        // should not return `WaitForInitialPrevToken` because
                        // we've just marked we've waited for the initial
                        // `prev_token`, so this is not an infinite loop.
                        //
                        // Note 2: not a recursive call, because recursive and
                        // async have a bad time together.
                        continue;
                    }

                    // We have a gap, so resolve it with a network
                    // back-pagination.
                    return self
                        .paginate_backwards_with_network(batch_size, prev_token, wanted, finishing)
                        .await;
                }

                LoadMoreEventsBackwardsOutcome::StartOfTimeline => {
                    return Ok(Some(BackPaginationOutcome {
                        reached_start: true,
                        events: vec![],
                        from_network: false,
                    }));
                }

                LoadMoreEventsBackwardsOutcome::Events { events, reached_start } => {
                    // An empty chunk reloaded from the store tells nothing:
                    // keep loading, otherwise callers would see no events and
                    // stop paginating, while there's more to load before it.
                    if events.is_empty() && !reached_start {
                        trace!("reloaded an empty chunk from the store, loading the previous one");
                        continue;
                    }

                    return Ok(Some(BackPaginationOutcome {
                        reached_start,
                        // This is a backwards pagination. `BackPaginationOutcome` expects
                        // events to be in “reverse order”.
                        events: events.into_iter().rev().collect(),
                        from_network: false,
                    }));
                }
            }
        }
    }

    /// Run a single pagination request to the server.
    ///
    /// Returns `Ok(None)` if the pagination token used during the request has
    /// disappeared from the in-memory linked chunk after handling the response.
    async fn paginate_backwards_with_network(
        &self,
        batch_size: u16,
        prev_token: Option<String>,
        wanted: &Weak<Waiters>,
        finishing: &mut Option<Arc<Waiters>>,
    ) -> Result<Option<BackPaginationOutcome>> {
        let Some((events, new_token)) =
            self.cache.paginate_backwards_with_network(batch_size, &prev_token).await?
        else {
            // Return an empty default response.
            return Ok(Some(BackPaginationOutcome {
                reached_start: false,
                events: Default::default(),
                from_network: false,
            }));
        };

        // Changed for Dirac: the page is accepted from here on, and finishes
        // (duplicates removed, gap replaced, the store written, the receipts,
        // the subscribers told) even when its last waiter goes meanwhile.
        let Some(waiters) = wanted.upgrade() else {
            return Ok(None);
        };
        *finishing = Some(waiters);

        self.cache.conclude_backwards_pagination_from_network(events, prev_token, new_token).await
    }
}

trait SharedPaginationFuture:
    Future<Output = Result<Option<BackPaginationOutcome>>> + SendOutsideWasm
{
}

impl<T: Future<Output = Result<Option<BackPaginationOutcome>>> + SendOutsideWasm>
    SharedPaginationFuture for T
{
}

/// State for having a pagination run in the background, and be awaited upon by
/// several tasks.
///
/// Such a pagination may be started automatically or manually. It's possible
/// for a manual caller to wait upon its completion, by awaiting the underlying
/// shared future.
#[derive(Clone)]
pub(in super::super) struct SharedPaginationTask {
    /// The shared future for a pagination request running in the background, so
    /// that multiple callers can await it.
    fut: Shared<Pin<Box<dyn SharedPaginationFuture>>>,

    /// The owned task that started the above future.
    _join_handle: Arc<AbortOnDrop<()>>,

    /// The callers waiting for it; see [`Waiters`].
    waiters: Weak<Waiters>,
}

impl SharedPaginationTask {
    /// Whether these are the waiters of this task.
    fn waited_by(&self, waiters: *const Waiters) -> bool {
        std::ptr::eq(self.waiters.as_ptr(), waiters)
    }
}

/// What every caller waiting for a pagination holds. When the last of them
/// goes away (each dropped the future it was given), nobody wants the
/// pagination any more: the status goes back to what it was, which drops the
/// task running it, and its request with it. Once a page is accepted, the
/// pagination holds them itself until it is over, so it is never stopped
/// half-way. A pagination started for the counts of a room, say, stops when
/// the room no longer needs it, instead of running on (and being tried again)
/// in the background.
struct Waiters {
    prev_status: SharedPaginationStatus,
    pagination_status: SharedObservable<SharedPaginationStatus>,
}

impl Drop for Waiters {
    fn drop(&mut self) {
        let mut status = self.pagination_status.write();
        let ours = matches!(
            &*status,
            SharedPaginationStatus::Paginating { shared_task } if shared_task.waited_by(self)
        );
        // What it replaces (the task) goes after the lock: dropping the task
        // may drop the pagination, whose guard takes the lock too.
        let replaced =
            ours.then(|| ObservableWriteGuard::set(&mut status, self.prev_status.clone()));
        drop(status);
        drop(replaced);
    }
}

/// The pagination's future, for one caller: holding it keeps the pagination
/// wanted.
fn waited(
    fut: Shared<Pin<Box<dyn SharedPaginationFuture>>>,
    waiters: Arc<Waiters>,
) -> impl Future<Output = Result<Option<BackPaginationOutcome>>> {
    fut.map(move |outcome| {
        drop(waiters);
        outcome
    })
}

#[derive(Clone)]
pub(in super::super) enum SharedPaginationStatus {
    /// No pagination is happening right now.
    Idle {
        /// Have we hit the start of the timeline, i.e. paginating wouldn't have
        /// any effect?
        hit_timeline_start: bool,
    },

    /// Pagination is already running in the background.
    Paginating { shared_task: SharedPaginationTask },
}

pub(in super::super) trait PaginatedCache {
    fn status(&self) -> &SharedObservable<SharedPaginationStatus>;

    fn load_more_events_backwards(
        &self,
    ) -> impl Future<Output = Result<LoadMoreEventsBackwardsOutcome>> + SendOutsideWasm;

    fn mark_has_waited_for_initial_prev_token(
        &self,
    ) -> impl Future<Output = Result<()>> + SendOutsideWasm;

    fn wait_for_prev_token(&self) -> impl Future<Output = ()> + SendOutsideWasm;

    fn paginate_backwards_with_network(
        &self,
        batch_size: u16,
        prev_token: &Option<String>,
    ) -> impl Future<Output = Result<Option<(Vec<Event>, Option<String>)>>> + SendOutsideWasm;

    fn conclude_backwards_pagination_from_network(
        &self,
        events: Vec<Event>,
        prev_token: Option<String>,
        new_token: Option<String>,
    ) -> impl Future<Output = Result<Option<BackPaginationOutcome>>> + SendOutsideWasm;
}

/// Status for the pagination on a cache.
#[derive(Debug, PartialEq, Clone, Copy)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PaginationStatus {
    /// No pagination is happening right now.
    Idle {
        /// Have we hit the start of the timeline, i.e. paginating wouldn't have
        /// any effect?
        hit_timeline_start: bool,
    },

    /// Pagination is already running in the background.
    Paginating,
}

/// Small RAII guard to reset the pagination status on drop, if not disarmed in
/// the meanwhile.
struct ResetStatusOnDrop {
    prev_status: Option<SharedPaginationStatus>,
    pagination_status: SharedObservable<SharedPaginationStatus>,
    /// The waiters of the pagination it belongs to: the status is reset only
    /// while it is still that pagination's, never over a newer one.
    waiters: Weak<Waiters>,
}

impl ResetStatusOnDrop {
    /// Sets the status the pagination ended with, while the status is still
    /// this pagination's, and makes the RAII guard have no effect.
    fn settle(mut self, ended: SharedPaginationStatus) {
        self.prev_status = Some(ended);
    }
}

impl Drop for ResetStatusOnDrop {
    fn drop(&mut self) {
        if let Some(prev) = self.prev_status.take() {
            let mut status = self.pagination_status.write();
            let ours = matches!(
                &*status,
                SharedPaginationStatus::Paginating { shared_task }
                    if shared_task.waited_by(self.waiters.as_ptr())
            );
            // What it replaces goes after the lock, as in `Waiters`.
            let replaced = ours.then(|| ObservableWriteGuard::set(&mut status, prev));
            drop(status);
            drop(replaced);
        }
    }
}

/// The result of a single back-pagination request.
#[derive(Clone, Debug)]
pub struct BackPaginationOutcome {
    /// Did the back-pagination reach the start of the timeline?
    pub reached_start: bool,

    /// All the events that have been returned in the back-pagination request.
    ///
    /// Events are presented in reverse order: the first element of the vec, if
    /// present, is the most "recent" event from the chunk (or technically, the
    /// last one in the topological ordering).
    pub events: Vec<Event>,

    /// Whether this was fulfilled from the network or the local store.
    pub from_network: bool,
}

/// Internal type to represent the output of
/// [`PaginatedCache::load_more_events_backwards`].
#[derive(Debug)]
pub(in super::super) enum LoadMoreEventsBackwardsOutcome {
    /// A gap has been inserted.
    Gap {
        /// The previous batch token to be used as the "end" parameter in the
        /// back-pagination request.
        prev_token: Option<String>,

        waited_for_initial_prev_token: bool,
    },

    /// The start of the timeline has been reached.
    StartOfTimeline,

    /// Events have been inserted.
    ///
    /// The resulting timeline diffs have already been sent to subscribers,
    /// while the state lock was held.
    Events { events: Vec<Event>, reached_start: bool },
}
