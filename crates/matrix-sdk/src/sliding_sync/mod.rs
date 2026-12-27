// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2022-2023 Benjamin Kampmann
// Copyright 2022 The Matrix.org Foundation C.I.C.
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
// See the License for that specific language governing permissions and
// limitations under the License.

#![doc = include_str!("README.md")]

mod builder;
mod cache;
mod client;
mod error;
mod health;
mod list;
#[cfg(feature = "e2e-encryption")]
mod outgoing;
#[cfg(target_family = "wasm")]
mod poll_slot;

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt::Debug,
    future::Future,
    pin::pin,
    sync::{
        Arc, RwLock as StdRwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_stream::stream;
pub use client::{Version, VersionBuilder};
use futures_core::stream::Stream;
use matrix_sdk_base::{MembershipTicket, RequestedRequiredStates};
#[cfg(feature = "e2e-encryption")]
use matrix_sdk_common::executor::JoinHandleExt as _;
use matrix_sdk_common::{executor::spawn, sleep::sleep, timer};
#[cfg(feature = "e2e-encryption")]
use ruma::{
    OneTimeKeyAlgorithm,
    api::error::{ErrorBody, StandardErrorBody},
};
use ruma::{
    OwnedRoomId, RoomId,
    api::{client::sync::sync_events::msc4186 as http, error::ErrorKind},
    assign,
};
use tokio::{
    select,
    sync::{
        Mutex as AsyncMutex, OwnedMutexGuard, RwLock as AsyncRwLock,
        broadcast::{Sender, error::RecvError},
        oneshot, watch,
    },
};
use tracing::{Instrument, Span, debug, error, info, instrument, trace, warn};

#[cfg(feature = "e2e-encryption")]
use self::outgoing::{Outgoing, Wake};
#[cfg(target_family = "wasm")]
pub use self::poll_slot::{
    set_browser_poll_foreground, start_browser_poll_scheduler, stop_browser_poll_scheduler,
};
pub use self::{
    builder::*,
    client::VersionBuilderError,
    error::*,
    health::{SyncFailure, SyncHealth, SyncPhase},
    list::*,
};
use self::{
    cache::restore_sliding_sync_state,
    client::SlidingSyncResponseProcessor,
    health::{ANSWER_MARGIN, AfterFailure, Event, Health, Network, PROOF_MARGIN},
};
use crate::{
    Client, HttpError, Result,
    client::SyncRenewed,
    config::RequestConfig,
    error::RetryKind,
    http_client::{Renewals, refusal, refused_for_a_while},
};

/// Changed for Dirac: how long a sync request the homeserver keeps refusing
/// for a while is sent again before the sync ends with the refusal
/// ([`RequestConfig::patient_with_refusals`]).
const SYNC_REFUSAL_PATIENCE: Duration = Duration::from_secs(30);

/// Changed for Dirac: who sends a sync request, and what that means for it.
#[derive(Clone)]
enum Driver {
    /// [`SlidingSync::sync_once`]: the request is sent again as its
    /// [`RequestConfig`] says, and the outgoing E2EE requests are sent, and
    /// waited for, around it.
    Once,
    /// A [`SlidingSync::sync`] loop: it plans its requests by its
    /// [`Health`], and sends them again itself.
    Loop {
        /// Whether this request follows an answered one.
        ongoing: bool,
        /// Whether the loop runs for as long as the app does
        /// ([`SlidingSync::sync_continuously`]) and goes on through any
        /// refusal, rather than for a few answers somebody waits for.
        continuous: bool,
        /// Sends the outgoing E2EE requests, when they are sent beside the
        /// loop ([`SlidingSync::sync_continuously`]).
        #[cfg(feature = "e2e-encryption")]
        outgoing: Option<Wake>,
    },
}

impl Driver {
    #[cfg(target_family = "wasm")]
    fn ongoing(&self) -> bool {
        matches!(self, Self::Loop { ongoing: true, .. })
    }

    fn is_loop(&self) -> bool {
        matches!(self, Self::Loop { .. })
    }

    fn is_continuous(&self) -> bool {
        matches!(self, Self::Loop { continuous: true, .. })
    }

    /// What sends the outgoing E2EE requests beside the loop, if anything.
    #[cfg(feature = "e2e-encryption")]
    fn outgoing(&self) -> Option<&Wake> {
        match self {
            Self::Loop { outgoing, .. } => outgoing.as_ref(),
            Self::Once => None,
        }
    }
}

/// Changed for Dirac: marks a loop's [`Health`] as stopped when the loop
/// ends, however it does.
struct Running<'a>(&'a Health);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.stopped();
    }
}

/// Changed for Dirac: whether a sync request that failed with `error` is
/// worth sending again at once: the connection or the homeserver failed,
/// rather than the request. A refusal that lasts has been waited for
/// already ([`RequestConfig::patient_with_refusals`]).
fn worth_sending_again(error: &crate::Error) -> bool {
    let crate::Error::Http(error) = error else { return false };
    !matches!(**error, HttpError::RefreshToken(_))
        && !refused_for_a_while(error)
        && matches!(error.retry_kind(), RetryKind::NetworkFailure | RetryKind::Transient { .. })
}

/// Changed for Dirac: waits until the sync loop may send its next request
/// ([`Health::hold`]). Another sync of this client that is answered meanwhile
/// shows that a refused one may be too: the syncs come back together. Never
/// both this and a pause ([`Health::pause`]): that one is for answers.
async fn hold_over(client: &Client, health: &Health) {
    if let Some(left) = health.pause() {
        sleep(left).await;
    }
    while let Some(left) = health.hold().left() {
        if health.hold().ends_with_an_answer() {
            select! {
                () = sleep(left) => {}
                () = client.next_sync_response() => health.woken(),
            }
        } else {
            sleep(left).await;
        }
    }
    // Waited for here as well, where the time does not count as the
    // homeserver's, and the request is made up after it.
    client.http_client().may_send("POST", &sync_url(client)).await;
}

/// Changed for Dirac: tells a sync loop when to leave its connection.
struct Leaving {
    renewed: watch::Receiver<SyncRenewed>,
    connections: watch::Receiver<Renewals>,
    /// What is known of `renewed`.
    before: SyncRenewed,
    /// The presence the last request was to carry.
    presence: ruma::presence::PresenceState,
}

impl Leaving {
    fn new(client: &Client) -> Self {
        let mut renewed = client.inner.sync_renewed.subscribe();
        let before = *renewed.borrow_and_update();
        let connections = client.inner.http_client.renewals();
        Self { renewed, connections, before, presence: client.sync_presence() }
    }

    /// How often the network changed so far, and whether it is gone since.
    fn network(&self) -> Network {
        let SyncRenewed { asked, lost, .. } = *self.renewed.borrow();
        Network { changes: asked, lost }
    }

    /// Tells only of what comes from now on. Returns whether there was
    /// something the next request is not to be late with.
    fn forget(&mut self, client: &Client) -> bool {
        let now = *self.renewed.borrow_and_update();
        let presence = client.sync_presence();
        self.connections.mark_unchanged();
        let changed = now != self.before || presence != self.presence;
        self.before = now;
        self.presence = presence;
        changed
    }

    /// Resolves when the request under way must be sent again over a new
    /// connection. After another request's silence, not when the one under way
    /// already asks for an answer at once: cutting it short again and again
    /// would keep a slow homeserver from ever answering. Once someone comes
    /// back to the app, only when it is a long poll, or when the loop waits
    /// before it asks again; once the syncs are wanted, only then. Says what
    /// happened. Nothing is lost when it is dropped and called again.
    async fn next(&mut self, health: &Health) -> Event {
        loop {
            let (changed, new_connections) = select! {
                biased;
                changed = self.renewed.changed() => (changed, false),
                // Renewed for another request, a push's for one.
                changed = self.connections.changed() => (changed, true),
            };
            if changed.is_err() {
                // The client is gone, and this loop with it.
                std::future::pending::<()>().await;
            }
            let now = *self.renewed.borrow_and_update();
            let before = std::mem::replace(&mut self.before, now);
            if now.asked != before.asked {
                return Event::NetworkChanged;
            }
            // A browser's page asks by itself for long polls to be left.
            let polls = cfg!(not(target_family = "wasm")) && health.long_polling();
            let waits = health.holding() || health.pause().is_some();
            if now.attended != before.attended && (waits || polls) {
                return Event::Attended;
            }
            if now.wanted != before.wanted && waits {
                return Event::Attended;
            }
            if (new_connections || now.silent != before.silent) && !health.proving() {
                return Event::NewConnection;
            }
        }
    }
}

/// Changed for Dirac: where the client's sync requests go, for the
/// homeserver's rate limit gate.
fn sync_url(client: &Client) -> url::Url {
    let mut url = client.homeserver();
    url.set_path("/sync");
    url
}

/// The Sliding Sync instance.
///
/// It is OK to clone this type as much as you need: cloning it is cheap.
#[derive(Clone, Debug)]
pub struct SlidingSync {
    /// The Sliding Sync data.
    inner: Arc<SlidingSyncInner>,
}

#[derive(Debug)]
pub(super) struct SlidingSyncInner {
    /// A unique identifier for this instance of sliding sync.
    ///
    /// Used to distinguish different connections to sliding sync.
    id: String,

    /// The HTTP Matrix client.
    client: Client,

    /// Long-polling timeout that appears in sliding sync request.
    poll_timeout: Duration,

    /// Extra duration for the sliding sync request to timeout. This is added to
    /// the [`Self::poll_timeout`].
    network_timeout: Duration,

    /// The storage key to keep this cache at and load it from.
    storage_key: String,

    /// Should this sliding sync instance try to restore its sync position from
    /// the database?
    ///
    /// Note: in non-cfg(e2e-encryption) builds, it's always set to false. We
    /// keep it even so, to avoid sparkling cfg statements everywhere throughout
    /// this file.
    share_pos: bool,

    /// Position markers.
    ///
    /// The `pos` marker represents a progression when exchanging requests and
    /// responses with the server: the server acknowledges the request by
    /// responding with a new `pos`. If the client sends two non-necessarily
    /// consecutive requests with the same `pos`, the server has to reply with
    /// the same identical response.
    ///
    /// `position` is behind a mutex so that a new request starts after the
    /// previous request trip has fully ended (successfully or not). This
    /// mechanism exists to wait for the response to be handled and to see the
    /// `position` being updated, before sending a new request.
    position: Arc<AsyncMutex<SlidingSyncPositionMarkers>>,

    /// Changed for Dirac: this sliding sync's own number among the client's
    /// streams, for ordering the account's own membership changes (see
    /// [`matrix_sdk_base::MembershipAction::crossed_by`]).
    stream: u64,

    /// The lists of this Sliding Sync instance.
    lists: AsyncRwLock<BTreeMap<String, SlidingSyncList>>,

    /// Room subscriptions, i.e. rooms that may be out-of-scope of all lists but
    /// one wants to receive updates.
    room_subscriptions: StdRwLock<BTreeMap<OwnedRoomId, http::request::RoomSubscription>>,

    /// The intended state of the extensions being supplied to sliding /sync
    /// calls.
    extensions: http::request::Extensions,

    /// Internal channel used to pass messages between Sliding Sync and other
    /// types.
    internal_channel: Sender<SlidingSyncInternalMessage>,

    /// Changed for Dirac: what the sync loop waits for, and since when.
    health: Health,

    /// Changed for Dirac: what the last request carried.
    carried: std::sync::Mutex<Carried>,

    /// Changed for Dirac: whether the sync loop may ask without a position
    /// ([`SlidingSync::may_start_over`]).
    may_start_over: watch::Sender<bool>,
}

impl SlidingSync {
    pub(super) fn new(inner: SlidingSyncInner) -> Self {
        Self { inner: Arc::new(inner) }
    }

    async fn cache_to_storage(&self, position: &SlidingSyncPositionMarkers) -> Result<()> {
        cache::store_sliding_sync_state(self, position).await
    }

    /// Create a new [`SlidingSyncBuilder`].
    pub fn builder(id: String, client: Client) -> Result<SlidingSyncBuilder, Error> {
        SlidingSyncBuilder::new(id, client)
    }

    /// Add a subscription for each room of `room_ids`, and keep the existing
    /// subscriptions to other rooms.
    ///
    /// If the associated `Room`s exist, they will be marked as members are
    /// missing, so that it ensures to re-fetch all members.
    ///
    /// A subscription to an already subscribed room only updates its
    /// `settings`, and only if they differ. In particular, its members are not
    /// marked as missing again.
    pub fn add_room_subscriptions(
        &self,
        room_ids: &[&RoomId],
        settings: Option<http::request::RoomSubscription>,
        cancel_in_flight_request: bool,
    ) {
        let subscriptions_have_changed = upsert_room_subscriptions(
            &mut self.inner.room_subscriptions.write().unwrap(),
            &self.inner.client,
            room_ids,
            settings,
            false,
        );

        if cancel_in_flight_request && subscriptions_have_changed {
            self.inner.cancel_in_flight_request();
        }
    }

    /// Remove the subscription of each room of `room_ids`.
    pub fn remove_room_subscriptions(&self, room_ids: &[&RoomId], cancel_in_flight_request: bool) {
        let mut room_subscriptions = self.inner.room_subscriptions.write().unwrap();
        let mut subscriptions_have_changed = false;

        for room_id in room_ids {
            if room_subscriptions.remove(*room_id).is_some() {
                subscriptions_have_changed = true;
            }
        }

        if cancel_in_flight_request && subscriptions_have_changed {
            self.inner.cancel_in_flight_request();
        }
    }

    /// Set the room subscriptions to exactly `room_ids`.
    ///
    /// This is similar to [`Self::reset_and_add_room_subscriptions`] but
    /// doesn't clear and then recreate all subscriptions. Instead, it will
    /// perform a delta-like update which involves:
    ///
    /// - refreshing the `settings` of existing subscriptions if the room is
    ///   contained in `room_ids`, and only if they differ
    /// - adding new subscriptions for rooms in `room_ids` that are currently
    ///   unsubscribed
    /// - removing existing subscriptions for rooms that are not contained in
    ///   `room_ids`
    ///
    /// Note that unlike [`Self::reset_and_add_room_subscriptions`], this method
    /// will not mark members as unsynced (which would cause them to be
    /// refetched) for subscriptions that already exist.
    pub fn set_room_subscriptions(
        &self,
        room_ids: &[&RoomId],
        settings: Option<http::request::RoomSubscription>,
        cancel_in_flight_request: bool,
    ) {
        self.set_subscriptions(room_ids, settings, cancel_in_flight_request, false);
    }

    /// Changed for Dirac: [`Self::set_room_subscriptions`] for rooms whose
    /// changes this sync brings already, by a list that has every room. Their
    /// members are not marked as missing: the lists that are there are as
    /// good as before, and an answer that skipped anything marks them itself.
    pub fn set_subscriptions_of_followed_rooms(
        &self,
        room_ids: &[&RoomId],
        settings: Option<http::request::RoomSubscription>,
        cancel_in_flight_request: bool,
    ) {
        self.set_subscriptions(room_ids, settings, cancel_in_flight_request, true);
    }

    fn set_subscriptions(
        &self,
        room_ids: &[&RoomId],
        settings: Option<http::request::RoomSubscription>,
        cancel_in_flight_request: bool,
        followed: bool,
    ) {
        let mut room_subscriptions = self.inner.room_subscriptions.write().unwrap();

        // Remove the subscriptions to the rooms that are not in `room_ids`
        // anymore.
        let number_of_subscriptions_before = room_subscriptions.len();
        room_subscriptions.retain(|room_id, _| room_ids.contains(&room_id.as_ref()));
        let a_subscription_has_been_removed =
            room_subscriptions.len() != number_of_subscriptions_before;

        // Add the subscriptions to the rooms that aren't subscribed yet, and
        // refresh the settings of the ones that already are.
        let a_subscription_has_been_added_or_updated = upsert_room_subscriptions(
            &mut room_subscriptions,
            &self.inner.client,
            room_ids,
            settings,
            followed,
        );

        // The in-flight request must be cancelled as soon as the set of
        // subscriptions has changed.
        if cancel_in_flight_request
            && (a_subscription_has_been_added_or_updated || a_subscription_has_been_removed)
        {
            self.inner.cancel_in_flight_request();
        }
    }

    /// Remove all the room subscriptions, then add a subscription for each room
    /// of `room_ids`.
    ///
    /// If the associated `Room`s exist, they will be marked as members are
    /// missing, so that it ensures to re-fetch all members.
    pub fn reset_and_add_room_subscriptions(
        &self,
        room_ids: &[&RoomId],
        settings: Option<http::request::RoomSubscription>,
        cancel_in_flight_request: bool,
    ) {
        let mut room_subscriptions = self.inner.room_subscriptions.write().unwrap();

        let a_subscription_has_been_removed = !room_subscriptions.is_empty();
        room_subscriptions.clear();

        let a_subscription_has_been_added = upsert_room_subscriptions(
            &mut room_subscriptions,
            &self.inner.client,
            room_ids,
            settings,
            false,
        );

        if cancel_in_flight_request
            && (a_subscription_has_been_added || a_subscription_has_been_removed)
        {
            self.inner.cancel_in_flight_request();
        }
    }

    /// Find a list by its name, and do something on it if it exists.
    pub async fn on_list<Function, FunctionOutput, R>(
        &self,
        list_name: &str,
        function: Function,
    ) -> Option<R>
    where
        Function: FnOnce(&SlidingSyncList) -> FunctionOutput,
        FunctionOutput: Future<Output = R>,
    {
        let lists = self.inner.lists.read().await;

        match lists.get(list_name) {
            Some(list) => Some(function(list).await),
            None => None,
        }
    }

    /// Add the list to the list of lists.
    ///
    /// As lists need to have a unique `.name`, if a list with the same name is
    /// found the new list will replace the old one and the return it or `None`.
    pub async fn add_list(
        &self,
        list_builder: SlidingSyncListBuilder,
    ) -> Result<Option<SlidingSyncList>> {
        let list = list_builder.build(self.inner.internal_channel.clone());

        let old_list = self.inner.lists.write().await.insert(list.name().to_owned(), list);

        self.inner.internal_channel_send_if_possible(
            SlidingSyncInternalMessage::SyncLoopSkipOverCurrentIteration,
        );

        Ok(old_list)
    }

    /// Add a list that will be cached and reloaded from the cache.
    ///
    /// This will raise an error if a storage key was not set, or if there was a
    /// I/O error reading from the cache.
    ///
    /// The rest of the semantics is the same as [`Self::add_list`].
    pub async fn add_cached_list(
        &self,
        mut list_builder: SlidingSyncListBuilder,
    ) -> Result<Option<SlidingSyncList>> {
        let _timer = timer!(format!("restoring (loading+processing) list {}", list_builder.name));

        list_builder.set_cached_and_reload(&self.inner.client, &self.inner.storage_key).await?;

        self.add_list(list_builder).await
    }

    /// Handle the HTTP response.
    #[instrument(skip_all)]
    async fn handle_response(
        &self,
        mut sliding_sync_response: http::Response,
        position: &mut SlidingSyncPositionMarkers,
        requested_required_states: RequestedRequiredStates,
    ) -> Result<UpdateSummary, crate::Error> {
        let pos = Some(sliding_sync_response.pos.clone());

        let must_process_rooms_response = self.must_process_rooms_response().await;
        // Changed for Dirac: stored with the rooms' part of the response.
        let global_account_data = must_process_rooms_response
            && !sliding_sync_response.extensions.account_data.global.is_empty();

        trace!(yes = must_process_rooms_response, "Must process rooms response?");

        // Transform a Sliding Sync Response to a `SyncResponse`.
        //
        // We may not need the `sync_response` in the future (once
        // `SyncResponse` will move to Sliding Sync, i.e. to `http::Response`),
        // but processing the `sliding_sync_response` is vital, so it must be
        // done somewhere; for now it happens here.

        let sync_response = {
            let _timer = timer!("response processor");

            let response_processor = {
                // Changed for Dirac: a response with rooms in it is taken in
                // once nobody reads what the responses applied, and before the
                // state store's lock is taken (a reader may wait for a
                // pagination that waits for that lock).
                let applying = if must_process_rooms_response {
                    Some(self.inner.client.applying_sync().await)
                } else {
                    None
                };

                // Take the lock to synchronise accesses to the state store, to
                // avoid concurrent sliding syncs overwriting each other's room
                // infos.
                let state_store_guard = {
                    let _timer = timer!("acquiring the `state_store_lock`");

                    self.inner.client.base_client().state_store_lock().lock().await
                };

                let mut response_processor =
                    SlidingSyncResponseProcessor::new(self.inner.client.clone(), applying);

                // Process thread subscriptions if they're available.
                //
                // It's important to do this _before_ handling the room
                // responses, so that notifications can be properly generated
                // based on the thread subscriptions, for the events in threads
                // we've subscribed to.
                if self.is_thread_subscriptions_enabled() {
                    response_processor
                        .handle_thread_subscriptions(
                            position.pos.as_deref(),
                            std::mem::take(
                                &mut sliding_sync_response.extensions.thread_subscriptions,
                            ),
                        )
                        .await?;
                }

                #[cfg(feature = "e2e-encryption")]
                if self.is_e2ee_enabled() {
                    response_processor
                        .handle_encryption(&sliding_sync_response.extensions, &state_store_guard)
                        .await?;

                    // Changed for Dirac: see the method.
                    let counts = &sliding_sync_response.extensions.e2ee.device_one_time_keys_count;
                    if position.pos.is_none()
                        && !counts.contains_key(&OneTimeKeyAlgorithm::SignedCurve25519)
                        && let Some(machine) = self.inner.client.olm_machine().await.as_ref()
                    {
                        machine.one_time_key_count_left_out().await?;
                    }
                }

                // Only handle the room's subsection of the response, if this
                // sliding sync was configured to do so.
                if must_process_rooms_response {
                    response_processor
                        .handle_room_response(
                            &sliding_sync_response,
                            &requested_required_states,
                            &state_store_guard,
                            position.first_sent,
                            self.inner.stream,
                        )
                        .await?;
                }

                response_processor
            };

            // Release the lock before calling event handlers
            response_processor.process_and_take_response().await?
        };

        debug!("Sliding Sync response has been handled by the client");
        trace!(?sync_response);

        let update_summary = {
            // Update the rooms.
            let updated_rooms = {
                let mut updated_rooms = Vec::with_capacity(
                    sliding_sync_response.rooms.len() + sync_response.rooms.joined.len(),
                );

                updated_rooms.extend(sliding_sync_response.rooms.keys().cloned());

                // There might be other rooms that were only mentioned in the
                // sliding sync extensions part of the response, and thus would
                // result in rooms present in the `sync_response.joined`. Mark
                // them as updated too.
                //
                // Since we've removed rooms that were in the room subsection
                // from `sync_response.rooms.joined`, the remaining ones aren't
                // already present in `updated_rooms` and wouldn't cause any
                // duplicates.
                updated_rooms.extend(sync_response.rooms.joined.keys().cloned());

                updated_rooms
            };

            // Update the lists.
            let updated_lists = {
                debug!(
                    lists = ?sliding_sync_response.lists,
                    "Update lists"
                );

                let mut updated_lists = Vec::with_capacity(sliding_sync_response.lists.len());
                let mut lists = self.inner.lists.write().await;

                // Iterate on known lists, not on lists in the response. Rooms
                // may have been updated that were not involved in any list
                // update.
                for (name, list) in lists.iter_mut() {
                    if let Some(updates) = sliding_sync_response.lists.get(name) {
                        let maximum_number_of_rooms: u32 =
                            updates.count.try_into().expect("failed to convert `count` to `u32`");

                        if list.update(Some(maximum_number_of_rooms))? {
                            updated_lists.push(name.clone());
                        }
                    } else if list.update(None)? {
                        updated_lists.push(name.clone());
                    }
                }

                // Report about unknown lists.
                for name in sliding_sync_response.lists.keys() {
                    if !lists.contains_key(name) {
                        error!("Response for list `{name}` - unknown to us; skipping");
                    }
                }

                updated_lists
            };

            UpdateSummary { lists: updated_lists, rooms: updated_rooms, global_account_data }
        };

        // Everything went well, we can update the position markers.
        //
        // Save the new position markers.
        debug!(previous_pos = position.pos, new_pos = pos, "Updating `pos`");

        position.pos = pos;
        position.first_sent = None;

        Ok(update_summary)
    }

    #[cfg(test)]
    async fn generate_sync_request(
        &self,
    ) -> Result<(http::Request, RequestConfig, OwnedMutexGuard<SlidingSyncPositionMarkers>)> {
        self.plan_sync_request(&Driver::Once).await
    }

    async fn plan_sync_request(
        &self,
        driver: &Driver,
    ) -> Result<(http::Request, RequestConfig, OwnedMutexGuard<SlidingSyncPositionMarkers>)> {
        // Collect requests for lists.
        let mut requests_lists = BTreeMap::new();

        let timeout = {
            let lists = self.inner.lists.read().await;

            // Start at `Default` in case there is zero list.
            let mut timeout = PollTimeout::Default;

            for (name, list) in lists.iter() {
                requests_lists.insert(name.clone(), list.next_request()?);
                timeout = timeout.min(list.requires_timeout());
            }

            timeout
        };

        // Collect the `pos`.
        //
        // Wait on the `position` mutex to be available. It means no request nor
        // response is running. The `position` mutex is released whether the
        // response has been fully handled successfully, in this case the `pos`
        // is updated, or the response handling has failed, in this case the
        // `pos` hasn't been updated and the same `pos` will be used for this
        // new request.
        let mut position_guard = {
            debug!("Waiting to acquire the `position` lock");

            let _timer = timer!("acquiring the `position` lock");

            self.inner.position.clone().lock_owned().await
        };

        debug!(pos = ?position_guard.pos, "Got a position");

        let to_device_enabled = self.inner.extensions.to_device.enabled;

        let restored_fields = if self.inner.share_pos || to_device_enabled {
            restore_sliding_sync_state(&self.inner.client, &self.inner.storage_key).await?
        } else {
            None
        };

        // Update pos: either the one restored from the database, if any and the
        // sliding sync was configured so, or read it from the memory cache.
        let pos = if self.inner.share_pos {
            if let Some(fields) = &restored_fields {
                // Override the memory one with the database one, for
                // consistency.
                if fields.pos != position_guard.pos {
                    info!(
                        "Pos from previous request ('{:?}') was different from \
                         pos in database ('{:?}').",
                        position_guard.pos, fields.pos
                    );
                    *position_guard = SlidingSyncPositionMarkers::restored(fields.pos.clone());
                }
                fields.pos.clone()
            } else {
                position_guard.pos.clone()
            }
        } else {
            position_guard.pos.clone()
        };

        // The time this position is first sent at, kept by every retry at it:
        // a response to it may have been put together before anything this
        // client did to its own memberships after that time.
        if position_guard.first_sent.is_none() {
            position_guard.first_sent =
                Some(self.inner.client.base_client().own_membership_ticket());
        }

        // When the client sends a request with no `pos`, MSC4186 returns no
        // device lists updates, as it only returns changes since the provided
        // `pos` (which is `null` in this case); this is in line with sync v2.
        //
        // Therefore, with MSC4186, the device list cache must be marked as to
        // be re-downloaded if the `since` token is `None`, otherwise it's easy
        // to miss device lists updates that happened between the previous
        // request and the new “initial” request.
        #[cfg(feature = "e2e-encryption")]
        if pos.is_none() && self.is_e2ee_enabled() {
            info!("Marking all tracked users as dirty");

            let olm_machine = self.inner.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
            olm_machine.mark_all_tracked_users_as_dirty().await?;
        }

        // Configure the timeout.
        //
        // The `timeout` query is necessary when all lists require it. Please
        // see [`SlidingSyncList::requires_timeout`].
        let timeout = match timeout {
            PollTimeout::None => None,
            PollTimeout::Some(timeout) => Some(Duration::from_secs(timeout.into())),
            PollTimeout::Default => Some(self.inner.poll_timeout),
        };
        // Changed for Dirac: a loop that must know whether the homeserver
        // answers does not ask it to wait.
        let timeout = if driver.is_loop() {
            timeout.map(|poll| self.inner.health.poll(poll))
        } else {
            timeout
        };
        let first = pos.is_none();

        Span::current()
            .record("pos", &pos)
            .record("timeout", timeout.map(|duration| duration.as_millis()));

        let mut request = assign!(http::Request::new(), {
            conn_id: Some(self.inner.id.clone()),
            pos,
            set_presence: self.inner.client.sync_presence(),
            timeout,
            lists: requests_lists,
        });

        // Add room subscriptions.
        request.room_subscriptions = self.inner.room_subscriptions.read().unwrap().clone();

        // Add extensions.
        request.extensions = self.inner.extensions.clone();

        // Override the to-device token if the extension is enabled.
        if to_device_enabled {
            request.extensions.to_device.since =
                restored_fields.and_then(|fields| fields.to_device_token);
        }

        *self.inner.carried.lock().unwrap() = Carried {
            pos: request.pos.clone(),
            #[cfg(feature = "e2e-encryption")]
            to_device: request.extensions.to_device.since.clone(),
        };

        // Configure long-polling. We need some time for the long-poll itself,
        // and extra time for the network delays.
        let whole = self.inner.poll_timeout + self.inner.network_timeout;
        let request_config = if driver.is_loop() {
            // Changed for Dirac: the loop gives a request up as soon as its
            // answer is overdue, and sends it again itself.
            let poll = timeout.unwrap_or_default();
            let margin = if first {
                // The answer may take the homeserver long to put together.
                whole.saturating_sub(poll)
            } else {
                let margin = if poll.is_zero() { PROOF_MARGIN } else { ANSWER_MARGIN };
                margin.min(self.inner.network_timeout)
            };
            let wait = self.inner.health.sent(poll, margin, first);
            // One refused for a while is sent again by a continuous loop as
            // well, to be answered at once instead of as the long poll it was.
            let patience =
                if driver.is_continuous() { Duration::ZERO } else { SYNC_REFUSAL_PATIENCE };
            RequestConfig::default()
                .timeout(wait)
                .retry_limit(1)
                .renewed_by_caller()
                .patient_with_refusals(patience)
        } else {
            // Changed for Dirac: a homeserver that refuses the sync for a
            // while (overloaded, limiting the rate) is reachable.
            RequestConfig::default()
                .timeout(whole)
                .retry_limit(3)
                .patient_with_refusals(SYNC_REFUSAL_PATIENCE)
        };

        Ok((
            // The request itself.
            request,
            request_config,
            position_guard,
        ))
    }

    /// Send a sliding sync request.
    ///
    /// This method contains the sending logic.
    async fn send_sync_request(
        &self,
        request: http::Request,
        request_config: RequestConfig,
        mut position_guard: OwnedMutexGuard<SlidingSyncPositionMarkers>,
        driver: &Driver,
        handling: Handling,
    ) -> Result<UpdateSummary> {
        debug!("Sending request");

        // Prepare the request.
        let requested_required_states = RequestedRequiredStates::from(&request);
        let asked_at = request.pos.clone();
        #[cfg(feature = "e2e-encryption")]
        let asked = crate::client::absence::Asked::new(&request);
        #[cfg(not(target_family = "wasm"))]
        let request = self.inner.client.send(request).with_request_config(request_config);
        #[cfg(target_family = "wasm")]
        let request = self.send_browser_sync(request, request_config, driver.ongoing());

        // Send the request and get a response with end-to-end encryption
        // support.
        //
        // Sending the `/sync` request out when end-to-end encryption is enabled
        // means that we need to also send out any outgoing e2ee related request
        // out coming from the `OlmMachine::outgoing_requests()` method.

        #[cfg(feature = "e2e-encryption")]
        let response = {
            if let Some(outgoing) = driver.outgoing() {
                // Changed for Dirac: sent beside the loop, which waits for
                // none of them.
                outgoing.wake();
                request.await?
            } else if self.is_e2ee_enabled() {
                // Here, we need to run 2 things:
                //
                // 1. Send the sliding sync request and get a response,
                // 2. Send the E2EE requests.
                //
                // We don't want to use a `join` or `try_join` because we want
                // to fail if and only if sending the sliding sync request
                // fails. Failing to send the E2EE requests should just result
                // in a log.
                //
                // We also want to give the priority to sliding sync request.
                // E2EE requests are sent concurrently to the sliding sync
                // request, but the priority is on waiting a sliding sync
                // response.
                //
                // If sending sliding sync request fails, the sending of E2EE
                // requests must be aborted as soon as possible.

                let client = self.inner.client.clone();
                let e2ee_uploads = spawn(
                    async move {
                        if let Err(error) = client.send_outgoing_requests().await {
                            error!(?error, "Error while sending outgoing E2EE requests");
                        }
                    }
                    .instrument(Span::current()),
                )
                // Ensure that the task is not running in detached mode. It is
                // aborted when it's dropped.
                .abort_on_drop();

                // Wait on the sliding sync request success or failure early.
                let response = request.await?;

                // At this point, if `request` has been resolved successfully,
                // we wait on `e2ee_uploads`. It did run concurrently, so it
                // should not be blocking for too long. Otherwise —if `request`
                // has failed— `e2ee_uploads` has been dropped, so aborted.
                e2ee_uploads.await.map_err(|error| Error::JoinError {
                    task_description: "e2ee_uploads".to_owned(),
                    error,
                })?;

                response
            } else {
                request.await?
            }
        };

        // Send the request and get a response _without_ end-to-end encryption
        // support.
        #[cfg(not(feature = "e2e-encryption"))]
        let response = request.await?;

        debug!("Received response");

        // At this point, the request has been sent, and a response has been
        // received.
        //
        // We must ensure the handling of the response cannot be stopped/
        // cancelled. It must be done entirely, otherwise we can have
        // corrupted/incomplete states for Sliding Sync and other parts of the
        // code.
        //
        // That's why we are running the handling of the response in a spawned
        // future that cannot be cancelled by anything.
        let this = self.clone();
        let driver = driver.clone();
        if driver.is_loop() {
            self.inner.health.position(asked_at.as_ref() != Some(&response.pos));
            self.inner.health.answered();
        }

        // Changed for Dirac: from here on, what the response brought is told of
        // also when the sync loop is asked to move on meanwhile.
        handling.started.store(true, Ordering::SeqCst);

        // Spawn a new future to ensure that the code inside this future cannot
        // be cancelled if this method is cancelled.
        let future = async move {
            debug!("Start handling response");
            #[cfg(feature = "e2e-encryption")]
            let told = crate::client::absence::Told::new(&response);

            // In case the task running this future is detached, we must ensure
            // responses are handled one at a time. At this point we still own
            // `position_guard`, so we're fine.

            // Handle the response.
            let updates = this
                .handle_response(response, &mut position_guard, requested_required_states)
                .await?;

            this.cache_to_storage(&position_guard).await?;

            // Release the position guard lock. It means that other responses
            // can be generated and then handled later.
            drop(position_guard);

            // Changed for Dirac: told here, where nothing cancels it. A loop
            // that went on meanwhile, with a request for something else, has
            // still heard from the homeserver.
            this.inner.client.inner.sync_beat.notify(usize::MAX);
            #[cfg(feature = "e2e-encryption")]
            this.inner.client.sync_told(asked, told);
            if driver.is_loop() {
                this.inner.health.handled();
            }
            // Whoever waits for no more than the handling.
            let _ = handling.done.send(updates.clone());

            // Handling the response can queue new E2EE requests (e.g. SAS
            // verification replies). Send them now, as `Client::sync_once`
            // does: the next request may long-poll for a while.
            //
            // Fixes https://github.com/element-hq/element-x-ios/issues/2428
            #[cfg(feature = "e2e-encryption")]
            if let Some(outgoing) = driver.outgoing() {
                outgoing.wake();
            } else if this.is_e2ee_enabled() {
                if let Err(error) = this.inner.client.send_outgoing_requests().await {
                    error!(?error, "Error while sending outgoing E2EE requests");
                }
            } else if let Err(error) =
                this.inner.client.send_outgoing_verification_requests(false).await
            {
                // Changed for Dirac: what a verification in a room sends by
                // itself on the events this connection carries would otherwise
                // wait for the connection with the E2EE extension to come back
                // from its long poll, up to its timeout at each step.
                error!(?error, "Error while sending outgoing verification requests");
            }

            debug!("Done handling response");

            Ok(updates)
        };

        spawn(future.instrument(Span::current())).await.map_err(|error| Error::JoinError {
            task_description: "handle_response".to_owned(),
            error,
        })?
    }

    /// Is the e2ee extension enabled for this sliding sync instance?
    #[cfg(feature = "e2e-encryption")]
    fn is_e2ee_enabled(&self) -> bool {
        self.inner.extensions.e2ee.enabled
    }

    /// Is the thread subscriptions extension enabled for this sliding sync
    /// instance?
    fn is_thread_subscriptions_enabled(&self) -> bool {
        self.inner.extensions.thread_subscriptions.enabled
    }

    #[cfg(not(feature = "e2e-encryption"))]
    fn is_e2ee_enabled(&self) -> bool {
        false
    }

    /// Should we process the room's subpart of a response?
    async fn must_process_rooms_response(&self) -> bool {
        // We consider that we must, if there's any room subscription or there's
        // any list.
        !self.inner.room_subscriptions.read().unwrap().is_empty()
            || !self.inner.lists.read().await.is_empty()
    }

    /// Changed for Dirac: waits until no response of this sliding sync is
    /// being taken in, also one whose request was canceled after it came
    /// (its taking in goes on by itself).
    pub async fn responses_taken_in(&self) {
        drop(self.inner.position.lock().await);
    }

    /// Send a single sliding sync request, and returns the response summary.
    ///
    /// Public for testing purposes only.
    #[doc(hidden)]
    #[instrument(skip_all, fields(conn_id = self.inner.id, pos, timeout))]
    pub async fn sync_once(&self) -> Result<UpdateSummary> {
        self.sync_iteration(Driver::Once, Handling::new().0).await
    }

    /// Changed for Dirac: how the sync loop ([`Self::sync`]) fares: what it
    /// waits for, and whether that is overdue.
    pub fn health(&self) -> SyncHealth {
        self.inner.health.get()
    }

    async fn sync_iteration(
        &self,
        mut driver: Driver,
        handling: Handling,
    ) -> Result<UpdateSummary> {
        let (request, request_config, position_guard) = self.plan_sync_request(&driver).await?;
        if let Driver::Loop { ongoing, .. } = &mut driver {
            *ongoing &= request.pos.is_some();
        }

        // Send the request. The sync beat is told where its answer is
        // handled.
        self.send_sync_request(request, request_config, position_guard, &driver, handling).await
    }

    /// Changed for Dirac: reserve browser connections for interactive work
    /// while the continuous room and encryption streams wait for updates.
    #[cfg(target_family = "wasm")]
    async fn send_browser_sync(
        &self,
        mut request: http::Request,
        request_config: RequestConfig,
        ongoing: bool,
    ) -> Result<http::Response> {
        let client = &self.inner.client;
        let origin = client.homeserver().origin().ascii_serialization();
        let mut sync_url = client.homeserver();
        sync_url.set_path("/sync");
        let timeout = request.timeout.unwrap_or_default().as_secs_f64() * 1000.0;
        match poll_slot::browser_poll_plan(&origin, timeout, ongoing).as_str() {
            "immediate" => {
                request.timeout = Some(Duration::ZERO);
                self.inner.health.not_held();
            }
            "limited" => loop {
                // The slot is taken, for as long as the poll may take, once
                // the homeserver takes requests: the wait for that is none of
                // the poll's.
                client.http_client().may_send("POST", &sync_url).await;
                self.inner.health.queued();
                let slot = poll_slot::PollSlot::acquire(&origin).await.ok_or_else(|| {
                    crate::HttpError::Transport("the browser poll scheduler stopped".to_owned())
                })?;
                let mut next = request.clone();
                if slot.short {
                    // As long as a turn in poll_slot.js.
                    next.timeout = Some(Duration::from_secs(5));
                }
                let poll = next.timeout.unwrap_or_default();
                let wait = self.inner.health.sent(poll, ANSWER_MARGIN, false);
                slot.needed_for(wait);
                let now = ruma::time::Instant::now();
                let request_config = request_config.timeout(wait).waits_until(now);
                select! {
                    biased;
                    response = client.send(next).with_request_config(request_config) => {
                        // It takes none anymore: the slot goes to others.
                        if !matches!(response, Err(crate::HttpError::HeldBack(_))) {
                            return Ok(response?);
                        }
                    }
                    // Finish any response already in hand. Otherwise dropping
                    // the HTTP future moves the poll out of the way. The same
                    // position and to-device token are used on its next grant.
                    () = slot.revoked() => {}
                }
            },
            _ => {}
        }
        Ok(client.send(request).with_request_config(request_config).await?)
    }

    /// Create a _new_ Sliding Sync sync loop.
    ///
    /// This method returns a `Stream`, which will send requests and will handle
    /// responses automatically. Lists and rooms are updated automatically.
    ///
    /// This function returns `Ok(…)` if everything went well, otherwise it will
    /// return `Err(…)`. An `Err` will _always_ lead to the `Stream`
    /// termination.
    #[allow(unknown_lints, clippy::let_with_type_underscore)] // triggered by instrument macro
    #[instrument(name = "sync_stream", skip_all, fields(conn_id = self.inner.id, with_e2ee = self.is_e2ee_enabled()))]
    pub fn sync(&self) -> impl Stream<Item = Result<UpdateSummary, crate::Error>> + '_ {
        self.sync_loop(false)
    }

    /// Changed for Dirac: [`Self::sync`] for a loop that runs for as long as
    /// the app does: what the end-to-end encryption has to send goes out
    /// beside it, and nothing of that (a key query that gets no answer, an
    /// upload the homeserver refuses for minutes) keeps the next sync, or an
    /// answer already here, waiting. A loop run for a few answers only should
    /// use [`Self::sync`], which sends all of it before the next answer is
    /// given.
    pub fn sync_continuously(
        &self,
    ) -> impl Stream<Item = Result<UpdateSummary, crate::Error>> + '_ {
        self.sync_loop(true)
    }

    fn sync_loop(
        &self,
        continuous: bool,
    ) -> impl Stream<Item = Result<UpdateSummary, crate::Error>> + '_ {
        debug!("Starting sync stream");

        let mut internal_channel_receiver = self.inner.internal_channel.subscribe();
        let mut leaving = Leaving::new(&self.inner.client);

        stream! {
            let _running = Running(&self.inner.health);
            #[cfg(feature = "e2e-encryption")]
            let outgoing =
                continuous.then(|| Outgoing::start(&self.inner.client, self.is_e2ee_enabled()));

            let mut ongoing = false;
            self.inner.health.started(continuous, leaving.network());
            loop {
                let driver = Driver::Loop {
                    ongoing,
                    continuous,
                    #[cfg(feature = "e2e-encryption")]
                    outgoing: outgoing.as_ref().map(Outgoing::waker),
                };
                debug!("Sync stream is running");

                // Changed for Dirac: a request that is to be sent again is
                // cancelled only while it waits for its response. The handling
                // of a response goes on by itself (see
                // [`Self::send_sync_request`]): dropping its result would keep
                // from the caller that a response was applied, and
                // `RoomListService` would still take the next one for the first
                // of its run.
                let (handling, mut handled) = Handling::new();
                let started = handling.started.clone();
                // Whether the loop is to move on, and whether `handled` can
                // still tell of the response.
                let mut move_on = false;
                let mut may_tell = true;
                let mut left: Option<Event> = None;
                // What came before this is in the request, which is sent
                // after it, and at once if there was something.
                if leaving.forget(&self.inner.client) {
                    self.inner.health.end_pause();
                }

                let update_summary = {
                    let mut iteration = pin!(async {
                        self.until_it_may_ask().await;
                        hold_over(&self.inner.client, &self.inner.health).await;
                        self.sync_iteration(driver, handling).await
                    });

                    loop {
                        select! {
                            biased;

                            internal_message = internal_channel_receiver.recv() => {
                                use SlidingSyncInternalMessage::*;

                                debug!(?internal_message, "Sync stream has received an internal message");

                                match internal_message {
                                    Err(RecvError::Closed) | Ok(SyncLoopStop) => break None,
                                    // Changed for Dirac: so many changes of
                                    // what is asked for that the oldest are
                                    // gone; the next request carries all of
                                    // them. It does not end the loop.
                                    Err(RecvError::Lagged(_)) | Ok(SyncLoopSkipOverCurrentIteration) => {
                                        move_on = true;
                                    }
                                }
                            }

                            // Changed for Dirac: the presence the requests carry
                            // changed; the request under way is sent again with it.
                            () = self.inner.client.inner.sync_presence_changed.notified() => {
                                debug!("Sync stream: the sync presence changed, sending again");
                                move_on = true;
                            }

                            // Changed for Dirac: the connection is to be left;
                            // the request under way is sent again over a new
                            // one, and answered at once.
                            event = leaving.next(&self.inner.health) => {
                                debug!("Sync stream: the connection was left, sending again");
                                self.inner.health.prove();
                                left = left.max(Some(event));
                                move_on = true;
                            }

                            // Only the handling is waited for, not what is sent
                            // after it.
                            updates = &mut handled, if move_on && may_tell => {
                                match updates {
                                    Ok(updates) => {
                                        break Some(Some(Ok(updates)));
                                    }
                                    // It failed: the iteration says how.
                                    Err(_) => may_tell = false,
                                }
                            }

                            update_summary = &mut iteration => break Some(Some(update_summary)),
                        }

                        // One the homeserver may be long at work on is
                        // waited for: it would go on beside the next.
                        if move_on
                            && !started.load(Ordering::SeqCst)
                            && !self.inner.health.must_finish(left == Some(Event::NetworkChanged))
                        {
                            break Some(None);
                        }
                    }
                };

                // Changed for Dirac: also when a response was handled first.
                if move_on {
                    self.inner.health.end_pause();
                }

                match update_summary {
                    // Asked to stop.
                    None => break,

                    // Nothing was received: send the request again.
                    Some(None) => {
                        ongoing = false;
                        if let Some(event) = left {
                            self.inner.health.left(event, leaving.network());
                        }
                        continue;
                    }

                    Some(Some(update_summary)) => {
                        match update_summary {
                            Ok(updates) => {
                                ongoing = !move_on;
                                yield Ok(updates);
                            }

                            // Here, errors we **cannot** ignore, and that must stop the sync loop.
                            Err(error) => {
                                // Changed for Dirac: who has a new device is
                                // not known until the next answer.
                                #[cfg(feature = "e2e-encryption")]
                                if self.is_e2ee_enabled() {
                                    self.inner.client.device_news_fail();
                                }
                                if error.client_api_error_kind() == Some(&ErrorKind::UnknownPos) {
                                    // The Sliding Sync session has expired. Let's reset `pos`.
                                    // Changed for Dirac: unless it is another one by now.
                                    if self.stands_where_it_was_sent().await {
                                        self.expire_session().await;
                                    }
                                }

                                #[cfg(feature = "e2e-encryption")]
                                if is_synapse_incompatible_token_error(&error)
                                    && let Some(olm_machine) = &*self.inner.client.olm_machine().await {
                                    // Just delete the token since that error should only happen
                                    // once when upgrading to Sliding Sync. Changed for Dirac: one
                                    // that comes without a token to delete is an error like any
                                    // other; asking again would only bring it back at once. A
                                    // token stored since the request was sent is not the one the
                                    // homeserver found fault with: it is kept, and asked with.
                                    let store = olm_machine.store();
                                    let refused =
                                        self.inner.carried.lock().unwrap().to_device.take();
                                    if let Ok(Some(stored)) = store.next_batch_token().await {
                                        if refused != Some(stored) {
                                            info!(
                                                "The to_device token changed meanwhile. \
                                                 Retrying with it."
                                            );
                                            continue;
                                        }
                                        if let Ok(()) = store.delete_next_batch_token().await {
                                            warn!("Outdated to_device token loaded from cache. Retrying without token.");
                                            continue;
                                        }
                                    }
                                }

                                // Changed for Dirac: a request that got no answer,
                                // or whose connection failed, is sent again.
                                // One refused is sent again for as long as it
                                // takes: whatever refuses it can be reached, and
                                // the loop, its position with it, goes on.
                                if continuous
                                    && let crate::Error::Http(http_error) = &error
                                    && let Some((status, asked)) = refusal(http_error)
                                {
                                    let hold = self.inner.health.refused(status, asked);
                                    warn!(status, ?hold, "A sync request was refused, sending it again");
                                    ongoing = false;
                                    continue;
                                }

                                if let crate::Error::Http(http_error) = &error
                                    && http_error.is_not_connected()
                                {
                                    self.inner.health.never_sent();
                                }
                                let failure = SyncFailure::of(&error);
                                let again = worth_sending_again(&error);
                                let next = self.inner.health.failed(failure, again);
                                if failure == SyncFailure::NoAnswer {
                                    // What the other loop waits for on the same
                                    // connection will not come either.
                                    self.inner.client.renew_sync_after_silence();
                                }
                                if let AfterFailure::Again(hold) = next {
                                    warn!(?error, ?hold, "A sync request failed, sending it again");
                                    ongoing = false;
                                    continue;
                                }

                                yield Err(error);

                                // Terminates the loop, and terminates the stream.
                                break;
                            }
                        }
                    }
                }
            }

            debug!("Sync stream has exited.");
        }
    }

    /// Force to stop the sync loop ([`Self::sync`]) if it's running.
    ///
    /// Usually, dropping the `Stream` returned by [`Self::sync`] should be
    /// enough to “stop” it, but depending of how this `Stream` is used, it
    /// might not be obvious to drop it immediately (thinking of using this API
    /// over FFI; the foreign-language might not be able to drop a value
    /// immediately). Thus, calling this method will ensure that the sync loop
    /// stops gracefully and as soon as it returns.
    pub fn stop_sync(&self) -> Result<()> {
        Ok(self.inner.internal_channel_send(SlidingSyncInternalMessage::SyncLoopStop)?)
    }

    /// Expire the current Sliding Sync session on the client-side.
    ///
    /// Expiring a Sliding Sync session means: resetting `pos`.
    ///
    /// This should only be used when it's clear that this session was about to
    /// expire anyways, and should be used only in very specific cases (e.g.
    /// multiple sliding syncs being run in parallel, and one of them has
    /// expired).
    ///
    /// This method **MUST** be called when the sync loop is stopped.
    #[doc(hidden)]
    pub async fn expire_session(&self) {
        if let Err(err) = self.try_expire_session().await {
            warn!("Failed to invalidate cached sliding sync state: {err}");
        }
    }

    /// Changed for Dirac: whether the sync loop may ask without a position,
    /// as it may by default: the homeserver then puts everything together
    /// from the start. A loop that has none and may not sends nothing
    /// ([`SyncHealth::lacks_position`]), until it may or is stopped.
    pub fn may_start_over(&self, may: bool) {
        self.inner.may_start_over.send_replace(may);
    }

    /// Changed for Dirac: waits until the loop has a position, or may ask
    /// without one.
    async fn until_it_may_ask(&self) {
        let mut may = self.inner.may_start_over.subscribe();

        while !*may.borrow_and_update() && self.position().await.is_none() {
            self.inner.health.lacks_position(true);
            // Never fails: `self` holds the sender.
            let _ = may.changed().await;
        }

        self.inner.health.lacks_position(false);
    }

    /// Changed for Dirac: whether the position is still the one the last
    /// request was sent at.
    async fn stands_where_it_was_sent(&self) -> bool {
        self.position().await == self.inner.carried.lock().unwrap().pos
    }

    /// Changed for Dirac: the position as it is now, also in the store where
    /// that is shared: another owner of it may have gone on meanwhile.
    async fn position(&self) -> Option<String> {
        let position = self.inner.position.lock().await;
        let stored = if self.inner.share_pos {
            restore_sliding_sync_state(&self.inner.client, &self.inner.storage_key)
                .await
                .ok()
                .flatten()
                .map(|fields| fields.pos)
        } else {
            None
        };
        stored.unwrap_or_else(|| position.pos.clone())
    }

    /// Changed for Dirac: [`Self::expire_session`], which fails when the reset
    /// `pos` could not be written to the stores. Everything in memory is reset
    /// all the same.
    ///
    /// This method **MUST** be called when the sync loop is stopped.
    #[doc(hidden)]
    pub async fn try_expire_session(&self) -> Result<()> {
        info!("Session expired; resetting `pos`");

        {
            let lists = self.inner.lists.read().await;

            for list in lists.values() {
                // Invalidate in-memory data that would be persisted on disk.
                list.set_maximum_number_of_rooms(None);
            }
        }

        // Remove the cached sliding sync state as well.
        let stored = {
            let mut position = self.inner.position.lock().await;

            // Invalidate in memory.
            position.pos = None;
            position.first_sent = None;

            // Propagate to disk. Note: this propagates both the sliding sync
            // state and the cached lists' state to disk.
            self.cache_to_storage(&position).await
        };

        {
            // Clear all room subscriptions: we don't want to resend all room
            // subscriptions when the session will restart.
            self.inner.room_subscriptions.write().unwrap().clear();
        }

        stored
    }
}

/// Changed for Dirac: what an iteration of the sync loop tells of the handling
/// of its response while the iteration itself still goes on.
struct Handling {
    /// Set once a response has been received: it is handled whatever happens to
    /// the iteration.
    started: Arc<AtomicBool>,
    /// Sent once the response has been handled. Dropped when that failed.
    done: oneshot::Sender<UpdateSummary>,
}

impl Handling {
    fn new() -> (Self, oneshot::Receiver<UpdateSummary>) {
        let (done, handled) = oneshot::channel();
        (Self { started: Arc::new(AtomicBool::new(false)), done }, handled)
    }
}

/// Identify whether an error indicates an invalid `next_batch` token.
///
/// Synapse uses different `to_device` tokens for Sliding Sync and sync v3. This
/// function matches the error that is returned if the sync v3 token is used
/// with the Sliding Sync API.
#[cfg(feature = "e2e-encryption")]
fn is_synapse_incompatible_token_error(error: &crate::Error) -> bool {
    let Some(ruma::api::error::Error {
        status_code: ::http::StatusCode::BAD_REQUEST,
        body: ErrorBody::Standard(StandardErrorBody { message, .. }),
        ..
    }) = error.as_client_api_error()
    else {
        return false;
    };

    message.starts_with("1 validation error for SlidingSyncBody")
        && message.contains("'extensions.to_device.since' is invalid")
        && message.contains("(should look like an int)")
}

/// Add a subscription for each room of `room_ids` that isn't subscribed yet,
/// and refresh the `settings` of the ones that already are.
///
/// It returns whether the set of subscriptions has changed, i.e. a subscription
/// has been added, or the settings of an existing one have been updated. It is
/// up to the caller to decide whether this warrants cancelling the in-flight
/// request: a caller can have other reasons to cancel it, e.g. having removed a
/// subscription.
///
/// The members of a room subscribed anew are marked as missing, unless the
/// rooms are `followed` ([`SlidingSync::set_subscriptions_of_followed_rooms`]).
fn upsert_room_subscriptions(
    room_subscriptions: &mut BTreeMap<OwnedRoomId, http::request::RoomSubscription>,
    client: &Client,
    room_ids: &[&RoomId],
    settings: Option<http::request::RoomSubscription>,
    followed: bool,
) -> bool {
    let settings = settings.unwrap_or_default();
    let mut subscriptions_have_changed = false;

    for room_id in room_ids {
        match room_subscriptions.entry((*room_id).to_owned()) {
            Entry::Vacant(entry) => {
                if !followed && let Some(room) = client.get_room(room_id) {
                    room.mark_members_missing();
                }

                entry.insert(settings.clone());

                subscriptions_have_changed = true;
            }

            // The room is already subscribed but its settings might need to be
            // refreshed
            Entry::Occupied(mut entry) => {
                if room_subscriptions_differ(entry.get(), &settings) {
                    entry.insert(settings.clone());

                    subscriptions_have_changed = true;
                }
            }
        }
    }

    subscriptions_have_changed
}

/// Compare two [`http::request::RoomSubscription`].
fn room_subscriptions_differ(
    left: &http::request::RoomSubscription,
    right: &http::request::RoomSubscription,
) -> bool {
    left.timeline_limit != right.timeline_limit || left.required_state != right.required_state
}

impl SlidingSyncInner {
    /// Send a message over the internal channel.
    #[instrument]
    fn internal_channel_send(&self, message: SlidingSyncInternalMessage) -> Result<(), Error> {
        self.internal_channel.send(message).map(|_| ()).map_err(|_| Error::InternalChannelIsBroken)
    }

    /// Send a message over the internal channel if there is a receiver, i.e. if
    /// the sync loop is running.
    #[instrument]
    fn internal_channel_send_if_possible(&self, message: SlidingSyncInternalMessage) {
        // If there is no receiver, the send will fail, but that's OK here.
        let _ = self.internal_channel.send(message);
    }

    /// Cancel the in-flight request (if any) so that the sync loop immediately
    /// starts a new iteration, with a fresh request.
    fn cancel_in_flight_request(&self) {
        self.internal_channel_send_if_possible(
            SlidingSyncInternalMessage::SyncLoopSkipOverCurrentIteration,
        );
    }
}

#[derive(Copy, Clone, Debug, PartialEq)]
enum SlidingSyncInternalMessage {
    /// Instruct the sync loop to stop.
    SyncLoopStop,

    /// Instruct the sync loop to skip over any remaining work in its iteration,
    /// and to jump to the next iteration.
    SyncLoopSkipOverCurrentIteration,
}

#[cfg(any(test, feature = "testing"))]
impl SlidingSync {
    /// Set a new value for `pos`.
    pub async fn set_pos(&self, new_pos: String) {
        let mut position_lock = self.inner.position.lock().await;
        position_lock.pos = Some(new_pos);
        position_lock.first_sent = None;
    }
}

/// Changed for Dirac: what the last request said of how far this sliding sync
/// is: what a homeserver finds fault with is that, not what is stored since.
#[derive(Debug, Default)]
pub(super) struct Carried {
    pos: Option<String>,
    #[cfg(feature = "e2e-encryption")]
    to_device: Option<String>,
}

#[derive(Clone, Debug)]
pub(super) struct SlidingSyncPositionMarkers {
    /// An ephemeral position in the current stream, as received from the
    /// previous `/sync` response, or `None` for the first request.
    pos: Option<String>,
    /// When a request was first sent at `pos`, on the clock of the client's
    /// own membership changes, or `None` if none was yet. A position restored
    /// from a store was sent at an unknown time, before everything.
    first_sent: Option<MembershipTicket>,
}

impl SlidingSyncPositionMarkers {
    /// The markers for a position restored from a store, or none.
    pub(super) fn restored(pos: Option<String>) -> Self {
        let first_sent = pos.is_some().then_some(MembershipTicket::EARLIEST);
        Self { pos, first_sent }
    }
}

/// A summary of the updates received after a sync (like in
/// [`SlidingSync::sync`]).
#[derive(Debug, Clone)]
pub struct UpdateSummary {
    /// The names of the lists that have seen an update.
    pub lists: Vec<String>,
    /// The rooms that have seen updates
    pub rooms: Vec<OwnedRoomId>,
    /// Changed for Dirac: this response carried global account data, and
    /// the client's store held it once the response was taken in.
    pub global_account_data: bool,
}

/// Define what kind of poll timeout [`SlidingSync`] must use.
///
/// [The spec says about `timeout`][spec]:
///
/// > How long to wait for new events […] If omitted the response is always
/// > returned immediately, even if there are no changes.
///
/// [spec]: https://github.com/matrix-org/matrix-spec-proposals/blob/erikj/sss/proposals/4186-simplified-sliding-sync.md#top-level
#[derive(Debug)]
pub enum PollTimeout {
    /// No `timeout` must be present.
    None,

    /// A `timeout=X` must be present, where `X` is in seconds and represents
    /// how long to wait for new events.
    Some(u32),

    /// A `timeout=X` must be present, where `X` is the default value passed to
    /// [`SlidingSyncBuilder::poll_timeout`].
    Default,
}

impl PollTimeout {
    /// Computes the smallest `PollTimeout` between two of them.
    ///
    /// The rules are the following:
    ///
    /// - `None` < `Some`,
    /// - `Some(x) < Some(y)` if and only if `x < y`,
    /// - `Some < Default`.
    ///
    /// The `Default` value is unknown at this step but is assumed to be the
    /// largest.
    fn min(self, left: Self) -> Self {
        match (self, left) {
            (Self::None, _) => Self::None,

            (Self::Some(_), Self::None) => Self::None,
            (Self::Some(right), Self::Some(left)) => Self::Some(right.min(left)),
            (Self::Some(right), Self::Default) => Self::Some(right),

            (Self::Default, Self::None) => Self::None,
            (Self::Default, Self::Some(left)) => Self::Some(left),
            (Self::Default, Self::Default) => Self::Default,
        }
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
#[allow(clippy::dbg_macro)]
mod tests {
    use std::{
        collections::BTreeMap,
        future::ready,
        ops::Not,
        pin::pin,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use assert_matches::assert_matches;
    use event_listener::Listener;
    use futures_util::{FutureExt, StreamExt, future::join_all};
    use matrix_sdk_base::{RequestedRequiredStates, RoomMemberships};
    use matrix_sdk_common::executor::spawn;
    use matrix_sdk_test::{User, async_test, event_factory::EventFactory};
    use ruma::{
        OwnedRoomId, assign,
        events::{direct::DirectEvent, room::member::MembershipState},
        owned_room_id,
        presence::PresenceState,
        profile::{
            AvatarUrl, DisplayName, ProfileFieldName, UserProfileChanges, UserProfileUpdate,
        },
        room_id,
        serde::Raw,
        uint,
    };
    use serde::Deserialize;
    use serde_json::json;
    use stream_assert::assert_pending;
    use wiremock::{
        Match, Mock, MockServer, Request, ResponseTemplate, http::Method, matchers::method,
    };

    use super::{
        SlidingSync, SlidingSyncBuilder, SlidingSyncInternalMessage, SlidingSyncList,
        SlidingSyncListBuilder, SlidingSyncMode, cache::restore_sliding_sync_state, http,
    };
    use crate::{
        Client, Result,
        test_utils::{logged_in_client, mocks::MatrixMockServer},
    };

    #[derive(Copy, Clone)]
    struct SlidingSyncMatcher;

    impl Match for SlidingSyncMatcher {
        fn matches(&self, request: &Request) -> bool {
            request.url.path() == "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync"
                && request.method == Method::POST
        }
    }

    async fn new_sliding_sync(
        lists: Vec<SlidingSyncListBuilder>,
    ) -> Result<(MockServer, SlidingSync)> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let mut sliding_sync_builder = client.sliding_sync("test-slidingsync")?;

        for list in lists {
            sliding_sync_builder = sliding_sync_builder.add_list(list);
        }

        let sliding_sync = sliding_sync_builder.build().await?;

        Ok((server, sliding_sync))
    }

    #[async_test]
    async fn test_subscribe_to_own_profile() {
        let client = logged_in_client(None).await;
        let own_user_id = client.user_id().expect("client should be logged in").to_owned();

        // Given a stored global profile for the current user, received through
        // a previous sync.
        let mut response = http::Response::new("0".to_owned());

        let mut profile_changes = UserProfileChanges::new();
        profile_changes.updated.insert(ProfileFieldName::DisplayName, json!("Example"));

        response
            .extensions
            .profiles
            .users
            .insert(own_user_id.clone(), UserProfileUpdate::Updated(profile_changes));
        client
            .process_sliding_sync_test_helper(&response, &RequestedRequiredStates::default())
            .await
            .expect("Failed to process sync");

        // Subscribing emits the currently stored value immediately.
        let stream = client.subscribe_to_own_profile().expect("client should be logged in");
        let mut stream = pin!(stream);

        let profile = stream.next().await.expect("should emit the initial profile");
        assert_eq!(profile.get_static::<DisplayName>().unwrap().as_deref(), Some("Example"));

        // An update for another user only is ignored: nothing is emitted.
        let mut response = http::Response::new("1".to_owned());

        let mut profile_changes = UserProfileChanges::new();
        profile_changes.updated.insert(ProfileFieldName::DisplayName, json!("Alice"));
        response
            .extensions
            .profiles
            .users
            .insert(User::Alice.into(), UserProfileUpdate::Updated(profile_changes));
        client
            .process_sliding_sync_test_helper(&response, &RequestedRequiredStates::default())
            .await
            .expect("Failed to process sync");

        assert_pending!(stream);

        // An update for the current user is emitted with the merged value.
        let mut response = http::Response::new("2".to_owned());

        let mut profile_changes = UserProfileChanges::new();
        profile_changes
            .updated
            .insert(ProfileFieldName::AvatarUrl, json!("mxc://example.org/avatar"));

        response
            .extensions
            .profiles
            .users
            .insert(own_user_id.clone(), UserProfileUpdate::Updated(profile_changes));
        client
            .process_sliding_sync_test_helper(&response, &RequestedRequiredStates::default())
            .await
            .expect("Failed to process sync");

        let profile = stream.next().await.expect("should emit the updated profile");
        assert_eq!(profile.get_static::<DisplayName>().unwrap().as_deref(), Some("Example"));
        assert_eq!(
            profile.get_static::<AvatarUrl>().unwrap().map(|url| url.to_string()).as_deref(),
            Some("mxc://example.org/avatar")
        );

        // Changed for Dirac: whoever is late misses updates, and has the newest
        // profile all the same, the next one as well.
        for round in 0..2 {
            let newest = format!("Example {round}");
            for position in 0..20 {
                let mut response = http::Response::new(format!("late-{round}-{position}"));
                let mut profile_changes = UserProfileChanges::new();
                profile_changes.updated.insert(ProfileFieldName::DisplayName, json!(newest));
                response
                    .extensions
                    .profiles
                    .users
                    .insert(own_user_id.clone(), UserProfileUpdate::Updated(profile_changes));
                client
                    .process_sliding_sync_test_helper(
                        &response,
                        &RequestedRequiredStates::default(),
                    )
                    .await
                    .expect("Failed to process sync");
            }
            let profile = stream.next().await.expect("missed updates are not the end");
            assert_eq!(profile.get_static::<DisplayName>().unwrap().as_deref(), Some(&*newest));
            // Those that were not missed.
            while let Some(Some(_)) = stream.next().now_or_never() {}
        }
    }

    #[async_test]
    async fn test_sliding_sync_request_uses_client_sync_presence() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![]).await?;
        let client = sliding_sync.inner.client.clone();

        {
            let (request, _, _position_guard) = sliding_sync.generate_sync_request().await?;

            assert_eq!(request.set_presence, PresenceState::Online);
        }

        client.set_presence(PresenceState::Unavailable, None, false).await?;

        {
            let (request, _, _position_guard) = sliding_sync.generate_sync_request().await?;

            assert_eq!(request.set_presence, PresenceState::Unavailable);
        }

        client.set_presence(PresenceState::Offline, None, false).await?;

        {
            let (request, _, _position_guard) = sliding_sync.generate_sync_request().await?;

            assert_eq!(request.set_presence, PresenceState::Offline);
        }

        Ok(())
    }

    // Changed for Dirac.
    #[async_test]
    async fn test_a_presence_change_sends_the_long_poll_again_at_once() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        // A request that says online is held, as a long poll would be; one
        // that says offline is answered at once.
        let _mock_guard = Mock::given(SlidingSyncMatcher)
            .respond_with(|request: &Request| {
                let offline =
                    request.url.query().is_some_and(|q| q.contains("set_presence=offline"));
                let response = ResponseTemplate::new(200).set_body_json(json!({
                    "pos": if offline { "offline" } else { "online" },
                    "lists": {},
                    "rooms": {}
                }));
                if offline { response } else { response.set_delay(Duration::from_secs(30)) }
            })
            .mount_as_scoped(&server)
            .await;

        let sliding_sync = client
            .sliding_sync("test")?
            .add_list(
                SlidingSyncList::builder("list")
                    .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
            )
            .build()
            .await?;

        let stream = sliding_sync.sync();
        let mut stream = pin!(stream);

        let changing = client.clone();
        spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            changing.set_presence(PresenceState::Offline, None, false).await.unwrap();
        });

        let answered = tokio::time::timeout(Duration::from_secs(10), stream.next())
            .await
            .expect("the request was sent again with the new presence");
        assert_matches!(answered, Some(Ok(_)));

        let sync_requests: Vec<_> = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|request| SlidingSyncMatcher.matches(request))
            .collect();
        assert_eq!(sync_requests.len(), 2);
        assert!(!sync_requests[0].url.query().unwrap_or_default().contains("set_presence"));
        assert!(sync_requests[1].url.query().unwrap_or_default().contains("set_presence=offline"));

        sliding_sync.stop_sync().unwrap();

        Ok(())
    }

    /// Changed for Dirac: a homeserver that answers the room list's sync at
    /// once, with the position it was asked with, as Synapse does for an
    /// invitation while it still writes elsewhere; from `news` on, in
    /// milliseconds since the first such request, with a new position, and
    /// then it holds what it is asked. When each request came, and what for.
    async fn repeating_homeserver(
        news: u64,
    ) -> (MockServer, SlidingSync, Arc<Mutex<Vec<(std::time::Instant, String)>>>) {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let asked: Arc<Mutex<Vec<(std::time::Instant, String)>>> = Default::default();
        Mock::given(SlidingSyncMatcher)
            .respond_with({
                let asked = asked.clone();
                move |request: &Request| {
                    let pos = request.url.query_pairs().find(|(key, _)| key == "pos");
                    let body = String::from_utf8(request.body.clone()).unwrap();
                    // With an event, for a test that looks into the handling.
                    let answer = |pos: &str| {
                        ResponseTemplate::new(200).set_body_json(json!({
                            "pos": pos,
                            "lists": {},
                            "rooms": { "!r0:bar.org": { "initial": true, "timeline": [{
                                "type": "m.room.message",
                                "event_id": "$event",
                                "sender": "@alice:bar.org",
                                "origin_server_ts": 1,
                                "content": { "msgtype": "m.text", "body": "hello" },
                            }] } },
                        }))
                    };
                    let Some((_, pos)) = pos else { return answer("lagging") };
                    let mut asked = asked.lock().unwrap();
                    asked.push((std::time::Instant::now(), body));
                    if pos != "lagging" {
                        return answer(&pos).set_delay(Duration::from_secs(30));
                    }
                    let lags = asked[0].0.elapsed() < Duration::from_millis(news);
                    answer(if lags { "lagging" } else { "news" })
                }
            })
            .mount(&server)
            .await;
        let sliding_sync = client
            .sliding_sync("test")
            .unwrap()
            .add_list(
                SlidingSyncList::builder("list")
                    .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
            )
            .build()
            .await
            .unwrap();
        (server, sliding_sync, asked)
    }

    // Changed for Dirac.
    #[async_test]
    async fn test_answers_repeated_at_once_are_not_asked_for_without_a_pause() {
        let (_server, sliding_sync, asked) = repeating_homeserver(1_000).await;
        let stream = sliding_sync.sync_continuously();
        let mut stream = pin!(stream);
        let mut answered = Vec::new();
        while let Ok(update) =
            tokio::time::timeout(Duration::from_millis(1_500), stream.next()).await
        {
            update.unwrap().unwrap();
            answered.push(std::time::Instant::now());
        }

        // Two at once, one after each pause until the news, and the long poll
        // after it. Without the pause it was hundreds.
        let asked = asked.lock().unwrap();
        assert!((4..=7).contains(&asked.len()), "{} requests in a second", asked.len());
        let gaps: Vec<_> = asked.windows(2).map(|two| two[1].0 - two[0].0).collect();
        assert!(gaps[0] < Duration::from_millis(150), "{gaps:?}");
        assert!(gaps[1] >= Duration::from_millis(240), "{gaps:?}");
        // The news came at most a pause late, and what follows it is asked for
        // at once.
        let news = *answered.last().unwrap() - asked[0].0;
        assert!(news < Duration::from_millis(1_400), "{news:?}");
        assert!(*gaps.last().unwrap() < Duration::from_millis(150), "{gaps:?}");
    }

    // Changed for Dirac: whatever makes the loop send again ends the pause:
    // while the loop waits, while the answer that began the pause is handled,
    // and while the caller has it.
    #[async_test]
    async fn test_a_pause_ends_when_something_else_is_asked_for() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Act {
            Nothing,
            OpensRoom(u32),
            ComesBack,
            WantsSync,
            Presence(bool),
        }

        async fn act(client: &Client, sliding_sync: &SlidingSync, act: Act) {
            match act {
                Act::Nothing => {}
                Act::OpensRoom(n) => {
                    let room_id = ruma::RoomId::parse(format!("!opened{n}:bar.org")).unwrap();
                    sliding_sync.add_room_subscriptions(&[&room_id], None, true);
                }
                Act::ComesBack => {
                    client.set_sync_attended(false);
                    client.set_sync_attended(true);
                }
                Act::WantsSync => client.want_sync(),
                Act::Presence(online) => {
                    let presence =
                        if online { PresenceState::Online } else { PresenceState::Unavailable };
                    client.set_presence(presence, None, false).await.unwrap();
                }
            }
        }

        let (_server, sliding_sync, asked) = repeating_homeserver(60_000).await;
        let client = sliding_sync.inner.client.clone();
        // What happens in the handling of the next answer, and when it was
        // over.
        let in_handling: Arc<Mutex<Option<Act>>> = Default::default();
        let handled: Arc<Mutex<Option<std::time::Instant>>> = Default::default();
        client.add_event_handler({
            let (in_handling, handled) = (in_handling.clone(), handled.clone());
            let (client, sliding_sync) = (client.clone(), sliding_sync.clone());
            move |_: ruma::events::room::message::SyncRoomMessageEvent| {
                let (in_handling, handled) = (in_handling.clone(), handled.clone());
                let (client, sliding_sync) = (client.clone(), sliding_sync.clone());
                async move {
                    let now = in_handling.lock().unwrap().take();
                    if let Some(now) = now {
                        act(&client, &sliding_sync, now).await;
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        *handled.lock().unwrap() = Some(std::time::Instant::now());
                    }
                }
            }
        });

        let stream = sliding_sync.sync_continuously();
        let mut stream = pin!(stream);
        for (round, moment) in ["waiting", "handling", "between"].into_iter().enumerate() {
            for what in [
                Act::Nothing,
                Act::OpensRoom(round as u32),
                Act::ComesBack,
                Act::WantsSync,
                Act::Presence(false),
                Act::Presence(true),
            ] {
                while sliding_sync.inner.health.pause().is_none() {
                    stream.next().await.unwrap().unwrap();
                }
                let acted = match moment {
                    "waiting" => {
                        let acting = async {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            act(&client, &sliding_sync, what).await;
                            std::time::Instant::now()
                        };
                        let (acted, answer) = tokio::join!(acting, stream.next());
                        answer.unwrap().unwrap();
                        acted
                    }
                    "handling" => {
                        *in_handling.lock().unwrap() = Some(what);
                        stream.next().await.unwrap().unwrap();
                        let acted = handled.lock().unwrap().take().unwrap();
                        stream.next().await.unwrap().unwrap();
                        acted
                    }
                    _ => {
                        act(&client, &sliding_sync, what).await;
                        let acted = std::time::Instant::now();
                        stream.next().await.unwrap().unwrap();
                        acted
                    }
                };
                let sent = asked.lock().unwrap().iter().find(|(at, _)| *at > acted).unwrap().0;
                let after = sent - acted;
                if what == Act::Nothing {
                    assert!(after > Duration::from_millis(150), "{moment}: paused for {after:?}");
                } else {
                    assert!(after < Duration::from_millis(120), "{moment} {what:?}: {after:?}");
                }
            }
        }
    }

    // Changed for Dirac: what a response brought is told of also when the
    // request was to be sent again while that response was being handled.
    #[async_test]
    async fn test_a_response_being_handled_is_told_of_when_the_loop_is_to_move_on() -> Result<()> {
        for by_presence in [true, false] {
            let server = MockServer::start().await;
            let client = logged_in_client(Some(server.uri())).await;

            // The first response comes at once, the next are held as a long
            // poll would be.
            let first = Arc::new(Mutex::new(true));
            let _mock_guard = Mock::given(SlidingSyncMatcher)
                .respond_with(move |_: &Request| {
                    if std::mem::take(&mut *first.lock().unwrap()) {
                        ResponseTemplate::new(200).set_body_json(json!({
                            "pos": "1",
                            "lists": {},
                            "rooms": { "!r0:bar.org": { "initial": true, "timeline": [{
                                "type": "m.room.message",
                                "event_id": "$event",
                                "sender": "@alice:bar.org",
                                "origin_server_ts": 1,
                                "content": { "msgtype": "m.text", "body": "hello" },
                            }] } },
                        }))
                    } else {
                        ResponseTemplate::new(200)
                            .set_body_json(json!({ "pos": "2", "lists": {}, "rooms": {} }))
                            .set_delay(Duration::from_secs(30))
                    }
                })
                .mount_as_scoped(&server)
                .await;

            // The handling of the first response waits here.
            let handling = Arc::new(tokio::sync::Notify::new());
            let go_on = Arc::new(tokio::sync::Notify::new());
            client.add_event_handler({
                let (handling, go_on) = (handling.clone(), go_on.clone());
                move |_: ruma::events::room::message::SyncRoomMessageEvent| {
                    let (handling, go_on) = (handling.clone(), go_on.clone());
                    async move {
                        handling.notify_one();
                        go_on.notified().await;
                    }
                }
            });

            let sliding_sync = client
                .sliding_sync("test")?
                .add_list(
                    SlidingSyncList::builder("list")
                        .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
                )
                .build()
                .await?;

            let stream = sliding_sync.sync();
            let mut stream = pin!(stream);

            let moving = sliding_sync.clone();
            spawn(async move {
                handling.notified().await;
                if by_presence {
                    client.set_presence(PresenceState::Offline, None, false).await.unwrap();
                } else {
                    moving
                        .inner
                        .internal_channel_send(
                            SlidingSyncInternalMessage::SyncLoopSkipOverCurrentIteration,
                        )
                        .unwrap();
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                go_on.notify_one();
            });

            let told = tokio::time::timeout(Duration::from_secs(10), stream.next())
                .await
                .expect("the response that was handled is told of");
            let summary = assert_matches!(told, Some(Ok(summary)) => summary);
            assert!(summary.rooms.contains(&owned_room_id!("!r0:bar.org")));

            sliding_sync.stop_sync().unwrap();
        }

        Ok(())
    }

    #[async_test]
    async fn test_add_room_subscriptions() -> Result<()> {
        let (server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo")
                .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
        ])
        .await?;

        let stream = sliding_sync.sync();
        let mut stream = pin!(stream);

        let room_id_0 = room_id!("!r0:bar.org");
        let room_id_1 = room_id!("!r1:bar.org");
        let room_id_2 = room_id!("!r2:bar.org");

        {
            let _mock_guard = Mock::given(SlidingSyncMatcher)
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "pos": "1",
                    "lists": {},
                    "rooms": {
                        room_id_0: {
                            "name": "Room #0",
                            "initial": true,
                        },
                        room_id_1: {
                            "name": "Room #1",
                            "initial": true,
                        },
                        room_id_2: {
                            "name": "Room #2",
                            "initial": true,
                        },
                    }
                })))
                .mount_as_scoped(&server)
                .await;

            let _ = stream.next().await.unwrap()?;
        }

        let room0 = sliding_sync.inner.client.get_room(room_id_0).unwrap();

        // Members aren't synced. We need to make them synced, so that we can
        // test that subscribing to a room make members not synced. That's a
        // desired feature.
        assert!(room0.are_members_synced().not());

        {
            struct MemberMatcher(OwnedRoomId);

            impl Match for MemberMatcher {
                fn matches(&self, request: &Request) -> bool {
                    request.url.path()
                        == format!("/_matrix/client/r0/rooms/{room_id}/members", room_id = self.0)
                        && request.method == Method::GET
                }
            }

            let _mock_guard = Mock::given(MemberMatcher(room_id_0.to_owned()))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "chunk": [],
                })))
                .mount_as_scoped(&server)
                .await;

            assert_matches!(room0.request_members().await, Ok(()));
        }

        // Members are now synced! We can start subscribing and see how it goes.
        assert!(room0.are_members_synced());

        sliding_sync.add_room_subscriptions(&[room_id_0, room_id_1], None, true);

        // OK, we have subscribed to some rooms. Let's check on `room0` if
        // members are now marked as not synced.
        assert!(room0.are_members_synced().not());

        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert!(room_subscriptions.contains_key(room_id_0));
            assert!(room_subscriptions.contains_key(room_id_1));
            assert!(!room_subscriptions.contains_key(room_id_2));
        }

        // Subscribing to the same room doesn't reset the member sync state.

        {
            struct MemberMatcher(OwnedRoomId);

            impl Match for MemberMatcher {
                fn matches(&self, request: &Request) -> bool {
                    request.url.path()
                        == format!("/_matrix/client/r0/rooms/{room_id}/members", room_id = self.0)
                        && request.method == Method::GET
                }
            }

            let _mock_guard = Mock::given(MemberMatcher(room_id_0.to_owned()))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "chunk": [],
                })))
                .mount_as_scoped(&server)
                .await;

            assert_matches!(room0.request_members().await, Ok(()));
        }

        // Members are synced, good, good.
        assert!(room0.are_members_synced());

        sliding_sync.add_room_subscriptions(&[room_id_0], None, false);

        // Members are still synced: because we have already subscribed to the
        // room, the members aren't marked as unsynced.
        assert!(room0.are_members_synced());

        Ok(())
    }

    #[async_test]
    async fn test_add_remove_and_reset_room_subscriptions() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo")
                .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
        ])
        .await?;

        let room_id_0 = room_id!("!r0:bar.org");
        let room_id_1 = room_id!("!r1:bar.org");
        let room_id_2 = room_id!("!r2:bar.org");
        let room_id_3 = room_id!("!r3:bar.org");

        // Initially empty.
        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert!(room_subscriptions.is_empty());
        }

        // Add 2 rooms.
        sliding_sync.add_room_subscriptions(&[room_id_0, room_id_1], Default::default(), false);

        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert_eq!(room_subscriptions.len(), 2);
            assert!(room_subscriptions.contains_key(room_id_0));
            assert!(room_subscriptions.contains_key(room_id_1));
        }

        // Remove 1 room.
        sliding_sync.remove_room_subscriptions(&[room_id_0], false);

        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert_eq!(room_subscriptions.len(), 1);
            assert!(room_subscriptions.contains_key(room_id_1));
        }

        // Add 2 rooms, but one already exists.
        sliding_sync.add_room_subscriptions(&[room_id_0, room_id_1], Default::default(), false);

        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert_eq!(room_subscriptions.len(), 2);
            assert!(room_subscriptions.contains_key(room_id_0));
            assert!(room_subscriptions.contains_key(room_id_1));
        }

        // Replace all rooms with 2 other rooms.
        sliding_sync.reset_and_add_room_subscriptions(
            &[room_id_2, room_id_3],
            Default::default(),
            false,
        );

        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert_eq!(room_subscriptions.len(), 2);
            assert!(room_subscriptions.contains_key(room_id_2));
            assert!(room_subscriptions.contains_key(room_id_3));
        }

        Ok(())
    }

    #[async_test]
    async fn test_set_room_subscriptions_refreshes_the_settings() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo")
                .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
        ])
        .await?;

        let room_id_0 = room_id!("!r0:bar.org");

        let settings = |timeline_limit: u32| {
            Some(assign!(http::request::RoomSubscription::default(), {
                timeline_limit: timeline_limit.into(),
            }))
        };
        let timeline_limit_of_room_0 = || {
            sliding_sync
                .inner
                .room_subscriptions
                .read()
                .unwrap()
                .get(room_id_0)
                .map(|subscription| subscription.timeline_limit)
        };

        let mut internal_channel = sliding_sync.inner.internal_channel.subscribe();

        // Subscribe for the first time.
        sliding_sync.set_room_subscriptions(&[room_id_0], settings(10), true);

        assert_eq!(timeline_limit_of_room_0(), Some(10u32.into()));
        assert_matches!(
            internal_channel.try_recv(),
            Ok(SlidingSyncInternalMessage::SyncLoopSkipOverCurrentIteration)
        );

        // Resubscribe with the same settings: nothing changes, no cancellation.
        sliding_sync.set_room_subscriptions(&[room_id_0], settings(10), true);

        assert_eq!(timeline_limit_of_room_0(), Some(10u32.into()));
        assert!(internal_channel.try_recv().is_err());

        // Resubscribe with new settings: they must be applied, and the
        // in-flight request must be cancelled so that they are sent right away.
        sliding_sync.set_room_subscriptions(&[room_id_0], settings(42), true);

        assert_eq!(timeline_limit_of_room_0(), Some(42u32.into()));
        assert_matches!(
            internal_channel.try_recv(),
            Ok(SlidingSyncInternalMessage::SyncLoopSkipOverCurrentIteration)
        );

        Ok(())
    }

    #[async_test]
    async fn test_set_room_subscriptions_cancels_the_in_flight_request() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo")
                .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
        ])
        .await?;

        let room_id_0 = room_id!("!r0:bar.org");
        let room_id_1 = room_id!("!r1:bar.org");

        let mut internal_channel = sliding_sync.inner.internal_channel.subscribe();

        // A first-ever subscription: nothing is removed, but a subscription is
        // added, so the in-flight request must be cancelled.
        sliding_sync.set_room_subscriptions(&[room_id_0], None, true);

        assert_matches!(
            internal_channel.try_recv(),
            Ok(SlidingSyncInternalMessage::SyncLoopSkipOverCurrentIteration)
        );

        // Resubscribing to the same room: nothing is added nor removed, no
        // cancellation.
        sliding_sync.set_room_subscriptions(&[room_id_0], None, true);

        assert!(internal_channel.try_recv().is_err());

        // A subscription is removed: the in-flight request must be cancelled.
        sliding_sync.set_room_subscriptions(&[room_id_1], None, true);

        assert_matches!(
            internal_channel.try_recv(),
            Ok(SlidingSyncInternalMessage::SyncLoopSkipOverCurrentIteration)
        );

        // Finally, no cancellation is asked: no cancellation happens.
        sliding_sync.set_room_subscriptions(&[room_id_0], None, false);

        assert!(internal_channel.try_recv().is_err());

        Ok(())
    }

    #[async_test]
    async fn test_reset_and_add_room_subscriptions_cancels_the_in_flight_request() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo")
                .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
        ])
        .await?;

        let room_id_0 = room_id!("!r0:bar.org");

        let mut internal_channel = sliding_sync.inner.internal_channel.subscribe();

        // Nothing is removed, nothing is added: no cancellation.
        sliding_sync.reset_and_add_room_subscriptions(&[], None, true);

        assert!(internal_channel.try_recv().is_err());

        // A subscription is added: the in-flight request must be cancelled.
        sliding_sync.reset_and_add_room_subscriptions(&[room_id_0], None, true);

        assert_matches!(
            internal_channel.try_recv(),
            Ok(SlidingSyncInternalMessage::SyncLoopSkipOverCurrentIteration)
        );

        // All the subscriptions are removed: the in-flight request must be
        // cancelled.
        sliding_sync.reset_and_add_room_subscriptions(&[], None, true);

        assert!(sliding_sync.inner.room_subscriptions.read().unwrap().is_empty());
        assert_matches!(
            internal_channel.try_recv(),
            Ok(SlidingSyncInternalMessage::SyncLoopSkipOverCurrentIteration)
        );

        // Finally, no cancellation is asked: no cancellation happens.
        sliding_sync.reset_and_add_room_subscriptions(&[room_id_0], None, false);

        assert!(internal_channel.try_recv().is_err());

        Ok(())
    }

    #[async_test]
    async fn test_set_room_subscriptions() -> Result<()> {
        let (server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo")
                .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
        ])
        .await?;

        let stream = sliding_sync.sync();
        let mut stream = pin!(stream);

        let room_id_0 = room_id!("!r0:bar.org");
        let room_id_1 = room_id!("!r1:bar.org");
        let room_id_2 = room_id!("!r2:bar.org");

        {
            let _mock_guard = Mock::given(SlidingSyncMatcher)
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "pos": "1",
                    "lists": {},
                    "rooms": {
                        room_id_0: {
                            "name": "Room #0",
                            "initial": true,
                        },
                        room_id_1: {
                            "name": "Room #1",
                            "initial": true,
                        },
                        room_id_2: {
                            "name": "Room #2",
                            "initial": true,
                        },
                    }
                })))
                .mount_as_scoped(&server)
                .await;

            let _ = stream.next().await.unwrap()?;
        }

        let room0 = sliding_sync.inner.client.get_room(room_id_0).unwrap();

        // Members aren't synced. We need to make them synced, so that we can
        // test that subscribing to a room make members not synced. That's a
        // desired feature.
        assert!(room0.are_members_synced().not());

        {
            struct MemberMatcher(OwnedRoomId);

            impl Match for MemberMatcher {
                fn matches(&self, request: &Request) -> bool {
                    request.url.path()
                        == format!("/_matrix/client/r0/rooms/{room_id}/members", room_id = self.0)
                        && request.method == Method::GET
                }
            }

            let _mock_guard = Mock::given(MemberMatcher(room_id_0.to_owned()))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "chunk": [],
                })))
                .mount_as_scoped(&server)
                .await;

            assert_matches!(room0.request_members().await, Ok(()));
        }

        // Members are now synced! We can start subscribing and see how it goes.
        assert!(room0.are_members_synced());

        sliding_sync.set_room_subscriptions(&[room_id_0, room_id_1], None, true);

        // OK, we have subscribed to some rooms. Let's check on `room0` if
        // members are now marked as not synced.
        assert!(room0.are_members_synced().not());

        // Both resubscribed rooms are subscribed.
        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert!(room_subscriptions.contains_key(room_id_0));
            assert!(room_subscriptions.contains_key(room_id_1));
            assert!(!room_subscriptions.contains_key(room_id_2));
        }

        // Subscribing to the same room doesn't reset the member sync state.

        {
            struct MemberMatcher(OwnedRoomId);

            impl Match for MemberMatcher {
                fn matches(&self, request: &Request) -> bool {
                    request.url.path()
                        == format!("/_matrix/client/r0/rooms/{room_id}/members", room_id = self.0)
                        && request.method == Method::GET
                }
            }

            let _mock_guard = Mock::given(MemberMatcher(room_id_0.to_owned()))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "chunk": [],
                })))
                .mount_as_scoped(&server)
                .await;

            assert_matches!(room0.request_members().await, Ok(()));
        }

        // Members are synced, good, good.
        assert!(room0.are_members_synced());

        sliding_sync.set_room_subscriptions(&[room_id_0], None, false);

        // Members are still synced: because we have already subscribed to the
        // room, the members aren't marked as unsynced.
        assert!(room0.are_members_synced());

        // Only the resubscribed room is subscribed.
        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert!(room_subscriptions.contains_key(room_id_0));
            assert!(!room_subscriptions.contains_key(room_id_1));
            assert!(!room_subscriptions.contains_key(room_id_2));
        }
        Ok(())
    }

    #[async_test]
    async fn test_room_subscriptions_are_reset_when_session_expires() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo")
                .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
        ])
        .await?;

        let room_id_0 = room_id!("!r0:bar.org");
        let room_id_1 = room_id!("!r1:bar.org");
        let room_id_2 = room_id!("!r2:bar.org");

        // Subscribe to two rooms.
        sliding_sync.add_room_subscriptions(&[room_id_0, room_id_1], None, false);

        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert!(room_subscriptions.contains_key(room_id_0));
            assert!(room_subscriptions.contains_key(room_id_1));
            assert!(room_subscriptions.contains_key(room_id_2).not());
        }

        // Subscribe to one more room.
        sliding_sync.add_room_subscriptions(&[room_id_2], None, false);

        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert!(room_subscriptions.contains_key(room_id_0));
            assert!(room_subscriptions.contains_key(room_id_1));
            assert!(room_subscriptions.contains_key(room_id_2));
        }

        // Suddenly, the session expires!
        sliding_sync.expire_session().await;

        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert!(room_subscriptions.is_empty());
        }

        // Subscribe to one room again.
        sliding_sync.add_room_subscriptions(&[room_id_2], None, false);

        {
            let room_subscriptions = sliding_sync.inner.room_subscriptions.read().unwrap();

            assert!(room_subscriptions.contains_key(room_id_0).not());
            assert!(room_subscriptions.contains_key(room_id_1).not());
            assert!(room_subscriptions.contains_key(room_id_2));
        }

        Ok(())
    }

    #[async_test]
    async fn test_add_list() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo")
                .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
        ])
        .await?;

        let _stream = sliding_sync.sync();
        let mut _stream = pin!(_stream);

        sliding_sync
            .add_list(
                SlidingSyncList::builder("bar")
                    .sync_mode(SlidingSyncMode::new_selective().range(50..=60)),
            )
            .await?;

        let lists = sliding_sync.inner.lists.read().await;

        assert!(lists.contains_key("foo"));
        assert!(lists.contains_key("bar"));

        // this test also ensures that Tokio is not panicking when calling
        // `add_list`.

        Ok(())
    }

    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_extensions_to_device_since_is_set() {
        use matrix_sdk_base::crypto::store::types::Changes;

        let client = logged_in_client(None).await;
        let sliding_sync = SlidingSyncBuilder::new("foo".to_owned(), client.clone())
            .unwrap()
            .with_to_device_extension(assign!(
                http::request::ToDevice::default(),
                {
                    enabled: true,
                }
            ))
            .build()
            .await
            .unwrap();

        // Test `SlidingSyncInner::extensions`.
        {
            let to_device = &sliding_sync.inner.extensions.to_device;

            assert!(to_device.enabled);
            assert!(to_device.since.is_none());
        }

        // Test `Request::extensions`.
        {
            let (request, _, _) = sliding_sync.generate_sync_request().await.unwrap();

            let to_device = &request.extensions.to_device;

            assert!(to_device.enabled);
            assert!(to_device.since.is_none());
        }

        // Define a `since` token.
        let since_token = "depuis".to_owned();

        {
            if let Some(olm_machine) = &*client.olm_machine().await {
                olm_machine
                    .store()
                    .save_changes(Changes {
                        next_batch_token: Some(since_token.clone()),
                        ..Default::default()
                    })
                    .await
                    .unwrap();
            } else {
                panic!("Where is the Olm machine?");
            }
        }

        // Test `Request::extensions` again.
        {
            let (request, _, _) = sliding_sync.generate_sync_request().await.unwrap();

            let to_device = &request.extensions.to_device;

            assert!(to_device.enabled);
            assert_eq!(to_device.since, Some(since_token));
        }
    }

    // Changed for Dirac: what the homeserver refuses is what the request
    // carried: a token or a position stored since, by another owner of the
    // store, is kept, and asked with next.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_what_was_stored_since_the_refused_request_is_kept() -> Result<()> {
        use matrix_sdk_base::crypto::store::types::Changes;

        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let olm = client.olm_machine().await.clone().unwrap();
        let store_token = async |token: &str| {
            let next_batch_token = Some(token.to_owned());
            olm.store().save_changes(Changes { next_batch_token, ..Default::default() }).await
        };
        store_token("another").await.unwrap();
        let sliding_sync = client
            .sliding_sync("test")?
            .share_pos()
            .with_to_device_extension(
                assign!(http::request::ToDevice::default(), { enabled: true }),
            )
            .build()
            .await?;
        let store_pos = async |pos: &str| {
            let position = super::SlidingSyncPositionMarkers::restored(Some(pos.to_owned()));
            sliding_sync.cache_to_storage(&position).await
        };
        store_pos("old").await?;

        let slow = Duration::from_millis(500);
        let refused = |errcode: &str, error: &str| {
            ResponseTemplate::new(400)
                .set_body_json(json!({ "errcode": errcode, "error": error }))
                .set_delay(slow)
        };
        let token_refused = refused(
            "M_INVALID_PARAM",
            "1 validation error for SlidingSyncBody\n'extensions.to_device.since' is invalid \
             (should look like an int)",
        );
        Mock::given(SlidingSyncMatcher)
            .respond_with(token_refused)
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(SlidingSyncMatcher)
            .respond_with(refused("M_UNKNOWN_POS", "unknown"))
            .mount(&server)
            .await;
        let syncs = async || {
            let mut requests = server.received_requests().await.unwrap();
            requests.retain(|request| SlidingSyncMatcher.matches(request));
            requests
        };
        let asked = async |count: usize| {
            while syncs().await.len() < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };

        let mut stream = pin!(sliding_sync.sync());
        let (answer, stored) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(20), stream.next()),
            async {
                asked(1).await;
                store_token("7").await.unwrap();
                asked(2).await;
                store_pos("new").await
            }
        );
        stored?;
        assert!(answer.expect("the sync should say that it failed").unwrap().is_err());

        let requests = syncs().await;
        let since = |n: usize| {
            requests[n].body_json::<serde_json::Value>().unwrap()["extensions"]["to_device"]
                ["since"]
                .clone()
        };
        assert_eq!((requests.len(), since(0), since(1)), (2, json!("another"), json!("7")));
        assert_eq!(olm.store().next_batch_token().await.unwrap().as_deref(), Some("7"));
        let (next, ..) = sliding_sync.generate_sync_request().await?;
        assert_eq!(next.pos.as_deref(), Some("new"));
        Ok(())
    }

    // Changed for Dirac: a loop that may not start over asks from the position
    // it has, and sends nothing without one: neither once the homeserver knows
    // it no more, nor when it is started without any. It goes on as soon as it
    // may, and ends when it is stopped.
    #[async_test]
    async fn test_a_loop_that_may_not_start_over_never_asks_without_a_position() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let sliding_sync = client.sliding_sync("test")?.build().await?;
        sliding_sync.inner.position.lock().await.pos = Some("old".to_owned());
        sliding_sync.may_start_over(false);

        Mock::given(SlidingSyncMatcher)
            .and(wiremock::matchers::query_param("pos", "old"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "errcode": "M_UNKNOWN_POS",
                "error": "unknown",
            })))
            .mount(&server)
            .await;
        Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "pos": "new" })))
            .with_priority(10)
            .mount(&server)
            .await;
        let asked = async || {
            let requests = server.received_requests().await.unwrap();
            let syncs = requests.iter().filter(|request| SlidingSyncMatcher.matches(request));
            syncs
                .map(|request| {
                    let mut query = request.url.query_pairs();
                    query.find(|(key, _)| key == "pos").map(|(_, pos)| pos.into_owned())
                })
                .collect::<Vec<_>>()
        };
        let waits = async || {
            while !sliding_sync.health().lacks_position {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let old = Some("old".to_owned());

        {
            let mut stream = pin!(sliding_sync.sync());
            stream.next().await.unwrap().unwrap_err();
            assert!(stream.next().await.is_none());
        }
        // Started again and stopped.
        {
            let mut stream = pin!(sliding_sync.sync());
            let stops = async {
                waits().await;
                sliding_sync.stop_sync()
            };
            let (answer, stopped) = tokio::join!(stream.next(), stops);
            stopped?;
            assert!(answer.is_none());
        }
        assert!(!sliding_sync.health().lacks_position);
        assert_eq!(asked().await, [old.clone()]);

        // And again, until it may.
        let mut stream = pin!(sliding_sync.sync());
        let may = async {
            waits().await;
            assert_eq!(asked().await, [old.clone()]);
            sliding_sync.may_start_over(true);
        };
        let (answer, ()) = tokio::join!(stream.next(), may);
        answer.unwrap()?;
        assert_eq!(asked().await, [old, None]);
        assert!(!sliding_sync.health().lacks_position);
        Ok(())
    }

    // Changed for Dirac: the homeserver that finds the to-device token to be
    // another sync's is asked once more without it, and not again and again
    // when it goes on saying so.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_an_incompatible_to_device_token_is_left_once() -> Result<()> {
        use matrix_sdk_base::crypto::store::types::Changes;

        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "errcode": "M_INVALID_PARAM",
                "error": "1 validation error for SlidingSyncBody\n'extensions.to_device.since' \
                          is invalid (should look like an int)",
            })))
            .mount(&server)
            .await;
        client
            .olm_machine()
            .await
            .as_ref()
            .unwrap()
            .store()
            .save_changes(Changes {
                next_batch_token: Some("another".to_owned()),
                ..Default::default()
            })
            .await
            .unwrap();
        let sliding_sync = client
            .sliding_sync("test")?
            .with_to_device_extension(
                assign!(http::request::ToDevice::default(), { enabled: true }),
            )
            .build()
            .await?;

        let mut stream = pin!(sliding_sync.sync());
        let answer = tokio::time::timeout(Duration::from_secs(20), stream.next())
            .await
            .expect("the sync should say that it failed");
        assert!(answer.unwrap().is_err());
        let since: Vec<_> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| SlidingSyncMatcher.matches(request))
            .map(|request| {
                let body: serde_json::Value = request.body_json().unwrap();
                body["extensions"]["to_device"]["since"].as_str().map(ToOwned::to_owned)
            })
            .collect();
        assert_eq!(since, [Some("another".to_owned()), None]);
        Ok(())
    }

    // With MSC4186, with the `e2ee` extension enabled, if a request has no
    // `pos`, all the tracked users by the `OlmMachine` must be marked as dirty,
    // i.e. `/key/query` requests must be sent. See the code to see the details.
    //
    // This test is asserting that.
    #[async_test]
    #[cfg(feature = "e2e-encryption")]
    async fn test_no_pos_with_e2ee_marks_all_tracked_users_as_dirty() -> anyhow::Result<()> {
        use matrix_sdk_base::crypto::types::requests::{AnyIncomingResponse, AnyOutgoingRequest};
        use matrix_sdk_test::ruma_response_from_json;
        use ruma::user_id;

        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let alice = user_id!("@alice:localhost");
        let bob = user_id!("@bob:localhost");
        let me = user_id!("@example:localhost");

        // Track and mark users are not dirty, so that we can check they are
        // “dirty” after that. Dirty here means that a `/key/query` must be
        // sent.
        {
            let olm_machine = client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().unwrap();

            olm_machine.update_tracked_users([alice, bob]).await?;

            // Assert requests.
            let outgoing_requests = olm_machine.outgoing_requests().await?;

            assert_eq!(outgoing_requests.len(), 2);
            assert_matches!(outgoing_requests[0].request(), AnyOutgoingRequest::KeysUpload(_));
            assert_matches!(outgoing_requests[1].request(), AnyOutgoingRequest::KeysQuery(_));

            // Fake responses.
            olm_machine
                .mark_request_as_sent(
                    outgoing_requests[0].request_id(),
                    AnyIncomingResponse::KeysUpload(&ruma_response_from_json(&json!({
                        "one_time_key_counts": {}
                    }))),
                )
                .await?;

            olm_machine
                .mark_request_as_sent(
                    outgoing_requests[1].request_id(),
                    AnyIncomingResponse::KeysQuery(&ruma_response_from_json(&json!({
                        "device_keys": {
                            alice: {},
                            bob: {},
                        }
                    }))),
                )
                .await?;

            // Once more.
            let outgoing_requests = olm_machine.outgoing_requests().await?;

            assert_eq!(outgoing_requests.len(), 1);
            assert_matches!(outgoing_requests[0].request(), AnyOutgoingRequest::KeysQuery(_));

            olm_machine
                .mark_request_as_sent(
                    outgoing_requests[0].request_id(),
                    AnyIncomingResponse::KeysQuery(&ruma_response_from_json(&json!({
                        "device_keys": {
                            me: {},
                        }
                    }))),
                )
                .await?;

            // No more.
            let outgoing_requests = olm_machine.outgoing_requests().await?;

            assert!(outgoing_requests.is_empty());
        }

        let sync = client
            .sliding_sync("test-slidingsync")?
            .add_list(SlidingSyncList::builder("new_list"))
            .with_e2ee_extension(assign!(http::request::E2EE::default(), { enabled: true }))
            .build()
            .await?;

        // First request: no `pos`.
        let (_request, _, _) = sync.generate_sync_request().await?;

        // Now, tracked users must be dirty.
        {
            let olm_machine = client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().unwrap();

            // Assert requests.
            let outgoing_requests = olm_machine.outgoing_requests().await?;

            assert_eq!(outgoing_requests.len(), 1);
            assert_matches!(
                outgoing_requests[0].request(),
                AnyOutgoingRequest::KeysQuery(request) => {
                    assert!(request.device_keys.contains_key(alice));
                    assert!(request.device_keys.contains_key(bob));
                    assert!(request.device_keys.contains_key(me));
                }
            );

            // Fake responses.
            olm_machine
                .mark_request_as_sent(
                    outgoing_requests[0].request_id(),
                    AnyIncomingResponse::KeysQuery(&ruma_response_from_json(&json!({
                        "device_keys": {
                            alice: {},
                            bob: {},
                            me: {},
                        }
                    }))),
                )
                .await?;
        }

        // Second request: with a `pos` this time.
        sync.set_pos("chocolat".to_owned()).await;

        let (_request, _, _) = sync.generate_sync_request().await?;

        // Tracked users are not marked as dirty.
        {
            let olm_machine = client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().unwrap();

            // Assert requests.
            let outgoing_requests = olm_machine.outgoing_requests().await?;

            assert!(outgoing_requests.is_empty());
        }

        Ok(())
    }

    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_e2ee_requests_are_sent_after_handling_response() -> Result<()> {
        let server = MockServer::start().await;

        // The response reports no one-time keys left, so handling it queues a
        // new `/keys/upload`.
        Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "pos": "0",
                "extensions": {
                    "e2ee": { "device_one_time_keys_count": { "signed_curve25519": 0 } },
                },
            })))
            .mount(&server)
            .await;

        // Once alongside the sync request, once after handling its response.
        Mock::given(method("POST"))
            .and(wiremock::matchers::path_regex("/keys/upload$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "one_time_key_counts": { "signed_curve25519": 50 },
            })))
            .expect(2)
            .mount(&server)
            .await;

        let client = logged_in_client(Some(server.uri())).await;
        let sliding_sync = client
            .sliding_sync("e2ee")?
            .with_e2ee_extension(assign!(http::request::E2EE::default(), { enabled: true}))
            .build()
            .await?;

        // A single iteration: the second upload must not wait for the next one.
        sliding_sync.sync_once().await?;
        server.verify().await;

        Ok(())
    }

    /// A count of one-time keys left out of a connection's first answer is
    /// asked for with an upload; in a later answer it means no change.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_key_count_left_out_is_asked_for_at_the_start_only() -> Result<()> {
        // The one-time keys in each upload over three syncs.
        let uploads = async |first_sync: serde_json::Value| -> Result<Vec<usize>> {
            let server = MockServer::start().await;
            let sync = |answer: serde_json::Value| {
                Mock::given(SlidingSyncMatcher)
                    .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            };
            sync(first_sync).up_to_n_times(1).mount(&server).await;
            sync(json!({ "pos": "1" })).mount(&server).await;
            let upload = |counts: serde_json::Value| {
                let answer = json!({ "one_time_key_counts": counts });
                Mock::given(method("POST"))
                    .and(wiremock::matchers::path_regex("/keys/upload$"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            };
            let all = json!({ "signed_curve25519": 50 });
            upload(all.clone()).up_to_n_times(1).mount(&server).await;
            upload(json!({})).up_to_n_times(1).mount(&server).await;
            upload(all).mount(&server).await;

            let client = logged_in_client(Some(server.uri())).await;
            let sliding_sync = client
                .sliding_sync("e2ee")?
                .with_e2ee_extension(assign!(http::request::E2EE::default(), { enabled: true}))
                .build()
                .await?;
            for _ in 0..3 {
                sliding_sync.sync_once().await?;
            }
            let requests = server.received_requests().await.unwrap();
            let uploads = requests.iter().filter(|r| r.url.path().ends_with("/keys/upload"));
            let keys = uploads.map(|request| {
                let body: serde_json::Value = request.body_json().unwrap();
                body["one_time_keys"].as_object().map_or(0, |keys| keys.len())
            });
            Ok(keys.collect())
        };

        assert_eq!(uploads(json!({ "pos": "0" })).await?, [50, 0, 50]);
        let counts = json!({ "device_one_time_keys_count": { "signed_curve25519": 50 } });
        let told = json!({ "pos": "0", "extensions": { "e2ee": counts } });
        assert_eq!(uploads(told).await?, [50]);

        Ok(())
    }

    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_sliding_sync_doesnt_remember_pos() -> Result<()> {
        let server = MockServer::start().await;

        #[derive(Deserialize)]
        struct PartialRequest {
            txn_id: Option<String>,
        }

        let server_pos = Arc::new(Mutex::new(0));
        let _mock_guard = Mock::given(SlidingSyncMatcher)
            .respond_with(move |request: &Request| {
                // Repeat the txn_id in the response, if set.
                let request: PartialRequest = request.body_json().unwrap();
                let pos = {
                    let mut pos = server_pos.lock().unwrap();
                    let prev = *pos;
                    *pos += 1;
                    prev
                };

                ResponseTemplate::new(200).set_body_json(json!({
                    "txn_id": request.txn_id,
                    "pos": pos.to_string(),
                }))
            })
            .mount_as_scoped(&server)
            .await;

        let client = logged_in_client(Some(server.uri())).await;

        let sliding_sync = client.sliding_sync("forgetful-sync")?.build().await?;

        // `pos` is `None` to start with.
        {
            assert!(sliding_sync.inner.position.lock().await.pos.is_none());

            let (request, _, _) = sliding_sync.generate_sync_request().await?;
            assert!(request.pos.is_none());
        }

        let sync = sliding_sync.sync();
        let mut sync = pin!(sync);

        // Sync goes well, and then the position is saved both into the internal
        // memory and the database.
        let next = sync.next().await;
        assert_matches!(next, Some(Ok(_update_summary)));

        assert_eq!(sliding_sync.inner.position.lock().await.pos.as_deref(), Some("0"));

        let restored_fields = restore_sliding_sync_state(&client, &sliding_sync.inner.storage_key)
            .await?
            .expect("must have restored fields");

        // While it has been saved into the database, it's not necessarily going
        // to be used later!
        assert_eq!(restored_fields.pos.as_deref(), Some("0"));

        // Now, even if we mess with the position stored in the database, the
        // sliding sync instance isn't configured to reload the stream position
        // from the database, so it won't be changed.
        {
            let other_sync = client.sliding_sync("forgetful-sync")?.build().await?;

            let mut position_guard = other_sync.inner.position.lock().await;
            position_guard.pos = Some("yolo".to_owned());

            other_sync.cache_to_storage(&position_guard).await?;
        }

        // It's still 0, not "yolo".
        {
            assert_eq!(sliding_sync.inner.position.lock().await.pos.as_deref(), Some("0"));
            let (request, _, _) = sliding_sync.generate_sync_request().await?;
            assert_eq!(request.pos.as_deref(), Some("0"));
        }

        // Recreating a sliding sync with the same ID doesn't preload the pos,
        // if not asked to.
        {
            let sliding_sync = client.sliding_sync("forgetful-sync")?.build().await?;
            assert!(sliding_sync.inner.position.lock().await.pos.is_none());
        }

        Ok(())
    }

    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_sliding_sync_does_remember_pos() -> Result<()> {
        let server = MockServer::start().await;

        #[derive(Deserialize)]
        struct PartialRequest {
            txn_id: Option<String>,
        }

        let server_pos = Arc::new(Mutex::new(0));
        let _mock_guard = Mock::given(SlidingSyncMatcher)
            .respond_with(move |request: &Request| {
                // Repeat the txn_id in the response, if set.
                let request: PartialRequest = request.body_json().unwrap();
                let pos = {
                    let mut pos = server_pos.lock().unwrap();
                    let prev = *pos;
                    *pos += 1;
                    prev
                };

                ResponseTemplate::new(200).set_body_json(json!({
                    "txn_id": request.txn_id,
                    "pos": pos.to_string(),
                }))
            })
            .mount_as_scoped(&server)
            .await;

        let client = logged_in_client(Some(server.uri())).await;

        let sliding_sync = client.sliding_sync("elephant-sync")?.share_pos().build().await?;

        // `pos` is `None` to start with.
        {
            let (request, _, _) = sliding_sync.generate_sync_request().await?;

            assert!(request.pos.is_none());
            assert!(sliding_sync.inner.position.lock().await.pos.is_none());
        }

        let sync = sliding_sync.sync();
        let mut sync = pin!(sync);

        // Sync goes well, and then the position is saved both into the internal
        // memory and the database.
        let next = sync.next().await;
        assert_matches!(next, Some(Ok(_update_summary)));

        assert_eq!(sliding_sync.inner.position.lock().await.pos, Some("0".to_owned()));

        let restored_fields = restore_sliding_sync_state(&client, &sliding_sync.inner.storage_key)
            .await?
            .expect("must have restored fields");

        // While it has been saved into the database, it's not necessarily going
        // to be used later!
        assert_eq!(restored_fields.pos.as_deref(), Some("0"));

        // Another process modifies the stream position under our feet...
        {
            let other_sync = client.sliding_sync("elephant-sync")?.build().await?;

            let mut position_guard = other_sync.inner.position.lock().await;
            position_guard.pos = Some("42".to_owned());

            other_sync.cache_to_storage(&position_guard).await?;
        }

        // It's alright, the next request will load it from the database.
        {
            let (request, _, _) = sliding_sync.generate_sync_request().await?;
            assert_eq!(request.pos.as_deref(), Some("42"));
            assert_eq!(sliding_sync.inner.position.lock().await.pos.as_deref(), Some("42"));
        }

        // Recreating a sliding sync with the same ID will reload it too.
        {
            let sliding_sync = client.sliding_sync("elephant-sync")?.share_pos().build().await?;
            assert_eq!(sliding_sync.inner.position.lock().await.pos.as_deref(), Some("42"));

            let (request, _, _) = sliding_sync.generate_sync_request().await?;
            assert_eq!(request.pos.as_deref(), Some("42"));
        }

        // Invalidating the session will remove the in-memory value AND the
        // database value.
        sliding_sync.expire_session().await;

        {
            assert!(sliding_sync.inner.position.lock().await.pos.is_none());

            let (request, _, _) = sliding_sync.generate_sync_request().await?;
            assert!(request.pos.is_none());
        }

        // And new sliding syncs with the same ID won't find it either.
        {
            let sliding_sync = client.sliding_sync("elephant-sync")?.share_pos().build().await?;
            assert!(sliding_sync.inner.position.lock().await.pos.is_none());

            let (request, _, _) = sliding_sync.generate_sync_request().await?;
            assert!(request.pos.is_none());
        }

        Ok(())
    }

    /// Changed for Dirac: a checked expiry resets the stored position, and
    /// says it did.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_try_expire_session_resets_the_stored_position() -> Result<()> {
        let server = MockServer::start().await;
        let _mock_guard = Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "pos": "7" })))
            .mount_as_scoped(&server)
            .await;

        let client = logged_in_client(Some(server.uri())).await;
        let sliding_sync = client
            .sliding_sync("elephant-sync")?
            .share_pos()
            .add_cached_list(SlidingSyncList::builder("all"))
            .await?
            .build()
            .await?;
        sliding_sync.sync_once().await?;
        let stored = restore_sliding_sync_state(&client, &sliding_sync.inner.storage_key)
            .await?
            .expect("must have restored fields");
        assert_eq!(stored.pos.as_deref(), Some("7"));

        sliding_sync.try_expire_session().await?;

        let stored = restore_sliding_sync_state(&client, &sliding_sync.inner.storage_key)
            .await?
            .expect("must have restored fields");
        assert_eq!(stored.pos, None);
        let again = client.sliding_sync("elephant-sync")?.share_pos().build().await?;
        assert!(again.inner.position.lock().await.pos.is_none());

        Ok(())
    }

    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_position_keeps_the_time_it_was_first_sent_at() -> Result<()> {
        let server = MockServer::start().await;

        let server_pos = Arc::new(Mutex::new(0));
        let _mock_guard = Mock::given(SlidingSyncMatcher)
            .respond_with(move |_: &Request| {
                let pos = {
                    let mut pos = server_pos.lock().unwrap();
                    let prev = *pos;
                    *pos += 1;
                    prev
                };
                ResponseTemplate::new(200).set_body_json(json!({ "pos": pos.to_string() }))
            })
            .mount_as_scoped(&server)
            .await;

        let client = logged_in_client(Some(server.uri())).await;
        let sliding_sync = client.sliding_sync("stamped-sync")?.share_pos().build().await?;

        // A request, and a retry at its position after a membership change of
        // this client's, keep the time the position was first sent at.
        let first = {
            let (_, _, position_guard) = sliding_sync.generate_sync_request().await?;
            position_guard.first_sent.expect("the request is stamped")
        };
        client.base_client().room_left(room_id!("!stamp:localhost")).await.unwrap();
        {
            let (_, _, position_guard) = sliding_sync.generate_sync_request().await?;
            assert_eq!(position_guard.first_sent, Some(first));
        }

        // A response moves the stream on: the next position is sent later.
        let sync = sliding_sync.sync();
        let mut sync = pin!(sync);
        assert_matches!(sync.next().await, Some(Ok(_)));
        assert_eq!(sliding_sync.inner.position.lock().await.first_sent, None);
        {
            let (_, _, position_guard) = sliding_sync.generate_sync_request().await?;
            assert!(position_guard.first_sent.expect("the request is stamped") > first);
        }

        // A position restored from the store was sent at a time unknown.
        {
            let restored = client.sliding_sync("stamped-sync")?.share_pos().build().await?;
            assert_eq!(restored.inner.position.lock().await.pos.as_deref(), Some("0"));
            let (_, _, position_guard) = restored.generate_sync_request().await?;
            assert_eq!(
                position_guard.first_sent,
                Some(matrix_sdk_base::MembershipTicket::EARLIEST)
            );
        }

        // So is one another process moved the stream to.
        {
            let other_sync = client.sliding_sync("stamped-sync")?.build().await?;
            let mut position_guard = other_sync.inner.position.lock().await;
            position_guard.pos = Some("42".to_owned());
            other_sync.cache_to_storage(&position_guard).await?;
        }
        {
            let (request, _, position_guard) = sliding_sync.generate_sync_request().await?;
            assert_eq!(request.pos.as_deref(), Some("42"));
            assert_eq!(
                position_guard.first_sent,
                Some(matrix_sdk_base::MembershipTicket::EARLIEST)
            );
        }

        Ok(())
    }

    #[async_test]
    async fn test_stop_sync_loop() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo")
                .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
        ])
        .await?;

        // Start the sync loop.
        let stream = sliding_sync.sync();
        let mut stream = pin!(stream);

        // The sync loop is actually running.
        assert!(stream.next().await.is_some());

        // Stop the sync loop.
        sliding_sync.stop_sync()?;

        // The sync loop is actually stopped.
        assert!(stream.next().await.is_none());

        // Start a new sync loop.
        let stream = sliding_sync.sync();
        let mut stream = pin!(stream);

        // The sync loop is actually running.
        assert!(stream.next().await.is_some());

        Ok(())
    }

    #[async_test]
    async fn test_process_read_receipts() -> Result<()> {
        let room = owned_room_id!("!pony:example.org");

        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let sliding_sync = client
            .sliding_sync("test")?
            .with_receipt_extension(
                assign!(http::request::Receipts::default(), { enabled: Some(true) }),
            )
            .add_list(
                SlidingSyncList::builder("all")
                    .sync_mode(SlidingSyncMode::new_selective().range(0..=100)),
            )
            .build()
            .await?;

        // Initial state.
        {
            let server_response = assign!(http::Response::new("0".to_owned()), {
                rooms: BTreeMap::from([(
                    room.clone(),
                    http::response::Room::default(),
                )])
            });

            let _summary = {
                let mut pos_guard = sliding_sync.inner.position.clone().lock_owned().await;
                sliding_sync
                    .handle_response(
                        server_response.clone(),
                        &mut pos_guard,
                        RequestedRequiredStates::default(),
                    )
                    .await?
            };
        }

        let server_response = assign!(http::Response::new("1".to_owned()), {
            extensions: assign!(http::response::Extensions::default(), {
                receipts: assign!(http::response::Receipts::default(), {
                    rooms: BTreeMap::from([
                        (
                            room.clone(),
                            Raw::from_json_string(
                                json!({
                                    "room_id": room,
                                    "type": "m.receipt",
                                    "content": {
                                        "$event:bar.org": {
                                            "m.read": {
                                                client.user_id().unwrap(): {
                                                    "ts": 1436451550,
                                                }
                                            }
                                        }
                                    }
                                })
                                .to_string(),
                            ).unwrap()
                        )
                    ])
                })
            })
        });

        let summary = {
            let mut pos_guard = sliding_sync.inner.position.clone().lock_owned().await;
            sliding_sync
                .handle_response(
                    server_response.clone(),
                    &mut pos_guard,
                    RequestedRequiredStates::default(),
                )
                .await?
        };

        assert!(summary.rooms.contains(&room));

        Ok(())
    }

    #[async_test]
    async fn test_process_marked_unread_room_account_data() -> Result<()> {
        let room_id = owned_room_id!("!unicorn:example.org");

        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        // Setup sliding sync with with one room and one list

        let sliding_sync = client
            .sliding_sync("test")?
            .with_account_data_extension(
                assign!(http::request::AccountData::default(), { enabled: Some(true) }),
            )
            .add_list(
                SlidingSyncList::builder("all")
                    .sync_mode(SlidingSyncMode::new_selective().range(0..=100)),
            )
            .build()
            .await?;

        // Initial state.
        {
            let server_response = assign!(http::Response::new("0".to_owned()), {
                rooms: BTreeMap::from([(
                    room_id.clone(),
                    http::response::Room::default(),
                )])
            });

            let _summary = {
                let mut pos_guard = sliding_sync.inner.position.clone().lock_owned().await;
                sliding_sync
                    .handle_response(
                        server_response.clone(),
                        &mut pos_guard,
                        RequestedRequiredStates::default(),
                    )
                    .await?
            };
        }

        // Simulate a response that only changes the marked unread state of the
        // room to true

        let server_response = make_mark_unread_response("1", room_id.clone(), true, false);

        let update_summary = {
            let mut pos_guard = sliding_sync.inner.position.clone().lock_owned().await;
            sliding_sync
                .handle_response(
                    server_response.clone(),
                    &mut pos_guard,
                    RequestedRequiredStates::default(),
                )
                .await?
        };

        // Check that the list list and entry received the update

        assert!(update_summary.rooms.contains(&room_id));

        let room = client.get_room(&room_id).unwrap();

        // Check the actual room data, this powers RoomInfo

        assert!(room.is_marked_unread());

        // Change it back to false and check if it updates

        let server_response = make_mark_unread_response("2", room_id.clone(), false, true);

        let mut pos_guard = sliding_sync.inner.position.clone().lock_owned().await;
        sliding_sync
            .handle_response(
                server_response.clone(),
                &mut pos_guard,
                RequestedRequiredStates::default(),
            )
            .await?;

        let room = client.get_room(&room_id).unwrap();

        assert!(!room.is_marked_unread());

        Ok(())
    }

    fn make_mark_unread_response(
        response_number: &str,
        room_id: OwnedRoomId,
        unread: bool,
        add_rooms_section: bool,
    ) -> http::Response {
        let rooms = if add_rooms_section {
            BTreeMap::from([(room_id.clone(), http::response::Room::default())])
        } else {
            BTreeMap::new()
        };

        let extensions = assign!(http::response::Extensions::default(), {
            account_data: assign!(http::response::AccountData::default(), {
                rooms: BTreeMap::from([
                    (
                        room_id,
                        vec![
                            Raw::from_json_string(
                                json!({
                                    "content": {
                                        "unread": unread
                                    },
                                    "type": "m.marked_unread"
                                })
                                .to_string(),
                            ).unwrap()
                        ]
                    )
                ])
            })
        });

        assign!(http::Response::new(response_number.to_owned()), { rooms: rooms, extensions: extensions })
    }

    #[async_test]
    async fn test_process_rooms_account_data() -> Result<()> {
        let room = owned_room_id!("!pony:example.org");

        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let sliding_sync = client
            .sliding_sync("test")?
            .with_account_data_extension(
                assign!(http::request::AccountData::default(), { enabled: Some(true) }),
            )
            .add_list(
                SlidingSyncList::builder("all")
                    .sync_mode(SlidingSyncMode::new_selective().range(0..=100)),
            )
            .build()
            .await?;

        // Initial state.
        {
            let server_response = assign!(http::Response::new("0".to_owned()), {
                rooms: BTreeMap::from([(
                    room.clone(),
                    http::response::Room::default(),
                )])
            });

            let _summary = {
                let mut pos_guard = sliding_sync.inner.position.clone().lock_owned().await;
                sliding_sync
                    .handle_response(
                        server_response.clone(),
                        &mut pos_guard,
                        RequestedRequiredStates::default(),
                    )
                    .await?
            };
        }

        let server_response = assign!(http::Response::new("1".to_owned()), {
            extensions: assign!(http::response::Extensions::default(), {
                account_data: assign!(http::response::AccountData::default(), {
                    rooms: BTreeMap::from([
                        (
                            room.clone(),
                            vec![
                                Raw::from_json_string(
                                    json!({
                                        "content": {
                                            "tags": {
                                                "u.work": {
                                                    "order": 0.9
                                                }
                                            }
                                        },
                                        "type": "m.tag"
                                    })
                                    .to_string(),
                                ).unwrap()
                            ]
                        )
                    ])
                })
            })
        });
        let summary = {
            let mut pos_guard = sliding_sync.inner.position.clone().lock_owned().await;
            sliding_sync
                .handle_response(
                    server_response.clone(),
                    &mut pos_guard,
                    RequestedRequiredStates::default(),
                )
                .await?
        };

        assert!(summary.rooms.contains(&room));

        Ok(())
    }

    #[async_test]
    #[cfg(feature = "e2e-encryption")]
    async fn test_process_only_encryption_events() -> Result<()> {
        use ruma::OneTimeKeyAlgorithm;

        let room = owned_room_id!("!croissant:example.org");

        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let server_response = assign!(http::Response::new("0".to_owned()), {
            rooms: BTreeMap::from([(
                room.clone(),
                assign!(http::response::Room::default(), {
                    name: Some("Croissants lovers".to_owned()),
                    timeline: Vec::new(),
                }),
            )]),

            extensions: assign!(http::response::Extensions::default(), {
                e2ee: assign!(http::response::E2EE::default(), {
                    device_one_time_keys_count: BTreeMap::from([(OneTimeKeyAlgorithm::SignedCurve25519, uint!(42))])
                }),
                to_device: Some(assign!(http::response::ToDevice::default(), {
                    next_batch: "to-device-token".to_owned(),
                })),
            })
        });

        // Don't process non-encryption events if the sliding sync is configured
        // for encryption only.

        let sliding_sync = client
            .sliding_sync("test")?
            .with_to_device_extension(
                assign!(http::request::ToDevice::default(), { enabled: true }),
            )
            .with_e2ee_extension(assign!(http::request::E2EE::default(), { enabled: true }))
            .build()
            .await?;

        {
            let mut position_guard = sliding_sync.inner.position.clone().lock_owned().await;

            sliding_sync
                .handle_response(
                    server_response.clone(),
                    &mut position_guard,
                    RequestedRequiredStates::default(),
                )
                .await?;
        }

        // E2EE has been properly handled.
        let uploaded_key_count = client.encryption().uploaded_key_count().await?;
        assert_eq!(uploaded_key_count, 42);

        {
            let olm_machine = &*client.olm_machine_for_testing().await;
            assert_eq!(
                olm_machine.as_ref().unwrap().store().next_batch_token().await?.as_deref(),
                Some("to-device-token")
            );
        }

        // Room events haven't.
        assert!(client.get_room(&room).is_none());

        // Conversely, only process room lists events if the sliding sync was
        // configured as so.
        let client = logged_in_client(Some(server.uri())).await;

        let sliding_sync = client
            .sliding_sync("test")?
            .add_list(SlidingSyncList::builder("thelist"))
            .build()
            .await?;

        {
            let mut position_guard = sliding_sync.inner.position.clone().lock_owned().await;

            sliding_sync
                .handle_response(
                    server_response.clone(),
                    &mut position_guard,
                    RequestedRequiredStates::default(),
                )
                .await?;
        }

        // E2EE response has been ignored.
        let uploaded_key_count = client.encryption().uploaded_key_count().await?;
        assert_eq!(uploaded_key_count, 0);

        {
            let olm_machine = &*client.olm_machine_for_testing().await;
            assert_eq!(
                olm_machine.as_ref().unwrap().store().next_batch_token().await?.as_deref(),
                None
            );
        }

        // The room is now known.
        assert!(client.get_room(&room).is_some());

        // And it's also possible to set up both.
        let client = logged_in_client(Some(server.uri())).await;

        let sliding_sync = client
            .sliding_sync("test")?
            .add_list(SlidingSyncList::builder("thelist"))
            .with_to_device_extension(
                assign!(http::request::ToDevice::default(), { enabled: true }),
            )
            .with_e2ee_extension(assign!(http::request::E2EE::default(), { enabled: true }))
            .build()
            .await?;

        {
            let mut position_guard = sliding_sync.inner.position.clone().lock_owned().await;

            sliding_sync
                .handle_response(
                    server_response.clone(),
                    &mut position_guard,
                    RequestedRequiredStates::default(),
                )
                .await?;
        }

        // E2EE has been properly handled.
        let uploaded_key_count = client.encryption().uploaded_key_count().await?;
        assert_eq!(uploaded_key_count, 42);

        {
            let olm_machine = &*client.olm_machine_for_testing().await;
            assert_eq!(
                olm_machine.as_ref().unwrap().store().next_batch_token().await?.as_deref(),
                Some("to-device-token")
            );
        }

        // The room is now known.
        assert!(client.get_room(&room).is_some());

        Ok(())
    }

    #[async_test]
    async fn test_lock_multiple_requests() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let pos = Arc::new(Mutex::new(0));
        let _mock_guard = Mock::given(SlidingSyncMatcher)
            .respond_with(move |_: &Request| {
                let mut pos = pos.lock().unwrap();
                *pos += 1;
                ResponseTemplate::new(200).set_body_json(json!({
                    "pos": pos.to_string(),
                    "lists": {},
                    "rooms": {}
                }))
            })
            .mount_as_scoped(&server)
            .await;

        let sliding_sync = client
            .sliding_sync("test")?
            .with_to_device_extension(
                assign!(http::request::ToDevice::default(), { enabled: true }),
            )
            .with_e2ee_extension(assign!(http::request::E2EE::default(), { enabled: true }))
            .build()
            .await?;

        // Spawn two requests in parallel. Before #2430, this lead to a deadlock
        // and the test would never terminate.
        let requests = join_all([sliding_sync.sync_once(), sliding_sync.sync_once()]);

        for result in requests.await {
            result?;
        }

        Ok(())
    }

    #[async_test]
    async fn test_aborted_request_doesnt_update_future_requests() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let pos = Arc::new(Mutex::new(0));
        let _mock_guard = Mock::given(SlidingSyncMatcher)
            .respond_with(move |_: &Request| {
                let mut pos = pos.lock().unwrap();
                *pos += 1;
                // Respond slowly enough that we can skip one iteration.
                ResponseTemplate::new(200)
                    .set_body_json(json!({
                        "pos": pos.to_string(),
                        "lists": {},
                        "rooms": {}
                    }))
                    .set_delay(Duration::from_secs(2))
            })
            .mount_as_scoped(&server)
            .await;

        let sliding_sync =
            client
                .sliding_sync("test")?
                .add_list(SlidingSyncList::builder("room-list").sync_mode(
                    SlidingSyncMode::new_growing(10).maximum_number_of_rooms_to_fetch(100),
                ))
                .add_list(
                    SlidingSyncList::builder("another-list")
                        .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
                )
                .build()
                .await?;

        let stream = sliding_sync.sync();
        let mut stream = pin!(stream);

        let cloned_sync = sliding_sync.clone();
        spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;

            cloned_sync
                .on_list("another-list", |list| {
                    list.set_sync_mode(SlidingSyncMode::new_selective().range(10..=20));
                    ready(())
                })
                .await;
        });

        assert_matches!(stream.next().await, Some(Ok(_)));

        sliding_sync.stop_sync().unwrap();

        assert_matches!(stream.next().await, None);

        let mut num_requests = 0;

        for request in server.received_requests().await.unwrap() {
            if !SlidingSyncMatcher.matches(&request) {
                continue;
            }

            let another_list_ranges = if num_requests == 0 {
                // First request
                json!([[0, 10]])
            } else {
                // Second request
                json!([[10, 20]])
            };

            num_requests += 1;
            assert!(num_requests <= 2, "more than one request hit the server");

            let json_value = serde_json::from_slice::<serde_json::Value>(&request.body).unwrap();

            if let Err(err) = assert_json_diff::assert_json_matches_no_panic(
                &json_value,
                &json!({
                    "conn_id": "test",
                    "lists": {
                        "room-list": {
                            "ranges": [[0, 9]],
                            "required_state": [
                                ["m.room.encryption", ""],
                                ["m.room.tombstone", ""]
                            ],
                        },
                        "another-list": {
                            "ranges": another_list_ranges,
                            "required_state": [
                                ["m.room.encryption", ""],
                                ["m.room.tombstone", ""]
                            ],
                        },
                    }
                }),
                assert_json_diff::Config::new(assert_json_diff::CompareMode::Inclusive),
            ) {
                dbg!(json_value);
                panic!("json differ: {err}");
            }
        }

        assert_eq!(num_requests, 2);

        Ok(())
    }

    #[async_test]
    async fn test_timeout_zero_list() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![]).await?;

        let (request, _, _) = sliding_sync.generate_sync_request().await?;

        // Zero list means sliding sync is fully loaded, so there is a timeout
        // to wait on new update to pop.
        assert!(request.timeout.is_some());

        Ok(())
    }

    #[async_test]
    async fn test_timeout_one_list() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo").sync_mode(SlidingSyncMode::new_growing(10)),
        ])
        .await?;

        let (request, _, _) = sliding_sync.generate_sync_request().await?;

        // The list does not require a timeout.
        assert!(request.timeout.is_none());

        // Simulate a response.
        {
            let server_response = assign!(http::Response::new("0".to_owned()), {
                lists: BTreeMap::from([(
                    "foo".to_owned(),
                    assign!(http::response::List::default(), {
                        count: uint!(7),
                    })
                 )])
            });

            let _summary = {
                let mut pos_guard = sliding_sync.inner.position.clone().lock_owned().await;
                sliding_sync
                    .handle_response(
                        server_response.clone(),
                        &mut pos_guard,
                        RequestedRequiredStates::default(),
                    )
                    .await?
            };
        }

        let (request, _, _) = sliding_sync.generate_sync_request().await?;

        // The list is now fully loaded, so it requires a timeout.
        assert!(request.timeout.is_some());

        Ok(())
    }

    #[async_test]
    async fn test_timeout_three_lists() -> Result<()> {
        let (_server, sliding_sync) = new_sliding_sync(vec![
            SlidingSyncList::builder("foo").sync_mode(SlidingSyncMode::new_growing(10)),
            SlidingSyncList::builder("bar").sync_mode(SlidingSyncMode::new_paging(10)),
            SlidingSyncList::builder("baz")
                .sync_mode(SlidingSyncMode::new_selective().range(0..=10)),
        ])
        .await?;

        let (request, _, _) = sliding_sync.generate_sync_request().await?;

        // Two lists don't require a timeout.
        assert!(request.timeout.is_none());

        // Simulate a response.
        {
            let server_response = assign!(http::Response::new("0".to_owned()), {
                lists: BTreeMap::from([(
                    "foo".to_owned(),
                    assign!(http::response::List::default(), {
                        count: uint!(7),
                    })
                 )])
            });

            let _summary = {
                let mut pos_guard = sliding_sync.inner.position.clone().lock_owned().await;
                sliding_sync
                    .handle_response(
                        server_response.clone(),
                        &mut pos_guard,
                        RequestedRequiredStates::default(),
                    )
                    .await?
            };
        }

        let (request, _, _) = sliding_sync.generate_sync_request().await?;

        // One don't require a timeout.
        assert!(request.timeout.is_none());

        // Simulate a response.
        {
            let server_response = assign!(http::Response::new("1".to_owned()), {
                lists: BTreeMap::from([(
                    "bar".to_owned(),
                    assign!(http::response::List::default(), {
                        count: uint!(7),
                    })
                 )])
            });

            let _summary = {
                let mut pos_guard = sliding_sync.inner.position.clone().lock_owned().await;
                sliding_sync
                    .handle_response(
                        server_response.clone(),
                        &mut pos_guard,
                        RequestedRequiredStates::default(),
                    )
                    .await?
            };
        }

        let (request, _, _) = sliding_sync.generate_sync_request().await?;

        // All lists require a timeout.
        assert!(request.timeout.is_some());

        Ok(())
    }

    #[async_test]
    async fn test_sync_beat_is_notified_on_sync_response() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let _mock_guard = Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "pos": "0",
                "lists": {},
                "rooms": {}
            })))
            .mount_as_scoped(&server)
            .await;

        let sliding_sync = client
            .sliding_sync("test")?
            .with_to_device_extension(
                assign!(http::request::ToDevice::default(), { enabled: true }),
            )
            .with_e2ee_extension(assign!(http::request::E2EE::default(), { enabled: true }))
            .build()
            .await?;

        let sliding_sync = Arc::new(sliding_sync);

        // Create the listener and perform a sync request
        let sync_beat_listener = client.inner.sync_beat.listen();
        sliding_sync.sync_once().await?;

        // The sync beat listener should be notified shortly after
        assert!(sync_beat_listener.wait_timeout(Duration::from_secs(1)).is_some());
        Ok(())
    }

    // Changed for Dirac: key requests that get no answer hold up neither the
    // answer already here nor the next request.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_continuous_sync_waits_for_no_key_request() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        // The first thing a new device sends is its keys.
        Mock::given(wiremock::matchers::path_regex("/keys/"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
            .mount(&server)
            .await;
        Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "pos": "0",
                "lists": {},
                "rooms": {}
            })))
            .mount(&server)
            .await;

        let sliding_sync = client
            .sliding_sync("test")?
            .with_to_device_extension(
                assign!(http::request::ToDevice::default(), { enabled: true }),
            )
            .with_e2ee_extension(assign!(http::request::E2EE::default(), { enabled: true }))
            .build()
            .await?;

        let mut sync = Box::pin(sliding_sync.sync_continuously());
        for _ in 0..3 {
            let answer = tokio::time::timeout(Duration::from_secs(20), sync.next()).await;
            assert_matches!(answer, Ok(Some(Ok(_))), "the sync goes on");
        }
        let requests = server.received_requests().await.unwrap();
        assert!(
            requests.iter().any(|request| request.url.path().contains("/keys/")),
            "a key request is under way"
        );
        assert!(sliding_sync.health().answered.is_some());
        drop(sync);
        assert_eq!(sliding_sync.health().phase, super::SyncPhase::Stopped);
        Ok(())
    }

    // Changed for Dirac: when someone comes back to the app, a long poll under
    // way is sent again to be answered at once, which shows whether the
    // connection still works; after that the polls are as long as ever.
    #[async_test]
    async fn test_coming_back_to_the_app_proves_the_connection_once() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let answer = || ResponseTemplate::new(200).set_body_json(json!({ "pos": "0" }));
        let polls = async || -> Vec<String> {
            let requests = server.received_requests().await.unwrap();
            let timeout = |request: &wiremock::Request| {
                let (_, timeout) = request.url.query_pairs().find(|(key, _)| key == "timeout")?;
                Some(timeout.into_owned())
            };
            requests.iter().filter_map(timeout).collect()
        };
        let sliding_sync = client.sliding_sync("test")?.build().await?;

        // Two answers, then a long poll nothing comes of.
        Mock::given(SlidingSyncMatcher)
            .respond_with(answer())
            .up_to_n_times(2)
            .mount(&server)
            .await;
        let silent = Mock::given(SlidingSyncMatcher)
            .respond_with(answer().set_delay(Duration::from_secs(60)))
            .mount_as_scoped(&server)
            .await;
        let mut sync = Box::pin(sliding_sync.sync());
        for _ in 0..2 {
            assert_matches!(sync.next().await, Some(Ok(_)));
        }
        let waiting = tokio::time::timeout(Duration::from_secs(1), sync.next()).await;
        assert!(waiting.is_err(), "nothing comes");
        assert_eq!(polls().await.last().unwrap(), "30000");
        drop(silent);

        Mock::given(SlidingSyncMatcher).respond_with(answer()).mount(&server).await;
        client.set_sync_attended(true);
        for _ in 0..2 {
            let answer = tokio::time::timeout(Duration::from_secs(5), sync.next()).await;
            assert_matches!(answer, Ok(Some(Ok(_))), "the long poll is left");
        }
        let polls = polls().await;
        let before = polls.len() - 2;
        assert_eq!(polls[before..], ["0", "30000"]);
        Ok(())
    }

    // Changed for Dirac: a request without a position is not sent beside one
    // the homeserver may be at work on, unless the network it went over is
    // gone: its answer cannot come anymore.
    #[async_test]
    async fn test_a_first_request_is_left_only_when_the_network_changed() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let sliding_sync = client.sliding_sync("test")?.build().await?;
        let silent = Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
            .mount_as_scoped(&server)
            .await;
        let asked = async || {
            let requests = server.received_requests().await.unwrap();
            requests.iter().filter(|request| SlidingSyncMatcher.matches(request)).count()
        };

        let mut sync = Box::pin(sliding_sync.sync_continuously());
        let waiting = tokio::time::timeout(Duration::from_secs(1), sync.next()).await;
        assert!(waiting.is_err(), "nothing comes");
        assert_eq!(asked().await, 1);
        // Another request got no answer, and someone comes back to the app.
        client.renew_sync_after_silence();
        client.set_sync_attended(true);
        let waiting = tokio::time::timeout(Duration::from_secs(1), sync.next()).await;
        assert!(waiting.is_err(), "nothing comes");
        assert_eq!(asked().await, 1, "it is not sent twice");
        drop(silent);

        Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "pos": "0" })))
            .mount(&server)
            .await;
        client.renew_sync();
        let answer = tokio::time::timeout(Duration::from_secs(10), sync.next()).await;
        assert_matches!(answer, Ok(Some(Ok(_))), "the lost request is left");
        Ok(())
    }

    // Changed for Dirac: while the loop leaves a homeserver alone that did not
    // answer, someone who comes back to the app does not wait for the end of
    // that.
    #[async_test]
    async fn test_coming_back_to_the_app_ends_the_wait_after_a_silence() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let sliding_sync = client.sliding_sync("test")?.build().await?;
        let answer = || ResponseTemplate::new(200).set_body_json(json!({ "pos": "0" }));
        Mock::given(SlidingSyncMatcher)
            .respond_with(answer())
            .up_to_n_times(1)
            .mount(&server)
            .await;
        // The proxy did not wait any longer for the homeserver.
        Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(504))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        Mock::given(SlidingSyncMatcher).respond_with(answer()).mount(&server).await;

        let mut sync = Box::pin(sliding_sync.sync_continuously());
        assert_matches!(sync.next().await, Some(Ok(_)));
        let waiting = tokio::time::timeout(Duration::from_secs(2), sync.next()).await;
        assert!(waiting.is_err(), "the homeserver is left alone for a while");
        client.set_sync_attended(true);
        // Refused once more: held again, for longer.
        let waiting = tokio::time::timeout(Duration::from_secs(2), sync.next()).await;
        assert!(waiting.is_err(), "the homeserver is left alone for longer");
        client.set_sync_attended(false);
        client.set_sync_attended(true);
        let answer = tokio::time::timeout(Duration::from_secs(2), sync.next()).await;
        assert_matches!(answer, Ok(Some(Ok(_))), "it is asked at once");
        Ok(())
    }

    // Changed for Dirac: a sync loop hears whether the network went or is
    // back.
    #[async_test]
    async fn test_a_sync_hears_that_the_network_is_gone() {
        let client = logged_in_client(None).await;
        let health = super::Health::new(Default::default(), true);
        let mut leaving = super::Leaving::new(&client);
        client.leave_lost_network();
        assert_eq!(leaving.next(&health).await, super::Event::NetworkChanged);
        assert_eq!(leaving.network(), super::Network { changes: 1, lost: true });
        client.renew_sync();
        assert_eq!(leaving.next(&health).await, super::Event::NetworkChanged);
        assert_eq!(leaving.network(), super::Network { changes: 2, lost: false });
    }

    // Changed for Dirac: a costly request under way is sent again once for a
    // loss of the network, whatever else is told of it until the network is
    // back, and the return.
    #[async_test]
    async fn test_a_costly_request_is_sent_again_once_for_a_loss_of_the_network() {
        let server = MockServer::start().await;
        let make = || Some(Default::default());
        let client = crate::test_utils::test_client_builder(Some(server.uri()))
            .renew_http_clients_with(make)
            .build()
            .await
            .unwrap();
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
            .mount(&server)
            .await;
        let asked = async |times: usize| {
            for _ in 0..200 {
                if server.received_requests().await.unwrap().len() == times {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Any more would come at once.
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(server.received_requests().await.unwrap().len(), times);
        };
        let request = ::http::Request::get(format!("{}/messages", server.uri()))
            .body(bytes::Bytes::new())
            .unwrap();
        let config = crate::config::RequestConfig::default().retry_limit(3).costly();
        let http_client = client.http_client().clone();
        let asking = spawn(async move { http_client.send_raw(request, Some(config)).await });
        asked(1).await;
        // The connections are not left twice within five seconds.
        let later = || tokio::time::sleep(Duration::from_millis(5_100));
        client.leave_lost_network();
        asked(2).await;
        later().await;
        client.leave_lost_network();
        asked(2).await;
        later().await;
        client.renew_sync();
        asked(2).await;
        // The next change is another.
        later().await;
        client.renew_sync();
        asked(3).await;
        asking.abort();
    }

    // Changed for Dirac: the wait before syncs that failed are started again
    // ends when someone comes back to the app, as when the network changed.
    #[async_test]
    async fn test_coming_back_to_the_app_ends_the_wait_before_a_restart() {
        let client = logged_in_client(None).await;
        let mut waiting = Box::pin(client.next_sync_renewal());
        client.renew_sync_after_silence();
        client.set_sync_attended(false);
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());
        client.set_sync_attended(true);
        assert!(futures_util::poll!(waiting.as_mut()).is_ready());
        let mut waiting = Box::pin(client.next_sync_renewal());
        client.renew_sync();
        assert!(futures_util::poll!(waiting.as_mut()).is_ready());
    }

    // Changed for Dirac: what waits for the next sync response hears it, and
    // only it.
    #[async_test]
    async fn test_next_sync_response_resolves_on_a_response_only() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let sliding_sync = Arc::new(client.sliding_sync("test")?.build().await?);

        let failing = Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(404))
            .mount_as_scoped(&server)
            .await;
        let next = client.next_sync_response();
        assert!(sliding_sync.sync_once().await.is_err());
        drop(failing);
        let mut next = Box::pin(next);
        assert!(futures_util::poll!(next.as_mut()).is_pending(), "a failed request is no response");

        let _answering = Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "pos": "0",
                "lists": {},
                "rooms": {}
            })))
            .mount_as_scoped(&server)
            .await;
        sliding_sync.sync_once().await?;
        tokio::time::timeout(Duration::from_secs(1), next).await.expect("the response is heard");
        Ok(())
    }

    #[async_test]
    async fn test_sync_beat_is_not_notified_on_sync_failure() -> Result<()> {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let _mock_guard = Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(404))
            .mount_as_scoped(&server)
            .await;

        let sliding_sync = client
            .sliding_sync("test")?
            .with_to_device_extension(
                assign!(http::request::ToDevice::default(), { enabled: true }),
            )
            .with_e2ee_extension(assign!(http::request::E2EE::default(), { enabled: true }))
            .build()
            .await?;

        let sliding_sync = Arc::new(sliding_sync);

        // Create the listener and perform a sync request
        let sync_beat_listener = client.inner.sync_beat.listen();
        let sync_result = sliding_sync.sync_once().await;
        assert!(sync_result.is_err());

        // The sync beat listener won't be notified in this case
        assert!(sync_beat_listener.wait_timeout(Duration::from_secs(1)).is_none());

        Ok(())
    }

    #[async_test]
    async fn test_state_store_lock_is_released_before_calling_handlers() -> Result<()> {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room_id = room_id!("!mu5hr00m:example.org");

        let _sync_mock_guard = Mock::given(SlidingSyncMatcher)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "pos": "0",
                "lists": {},
                "extensions": {
                    "account_data": {
                        "global": [
                            {
                                "type": "m.direct",
                                "content": {
                                    "@de4dlockh0lmes:example.org": [
                                        "!mu5hr00m:example.org"
                                    ]
                                }
                            }
                        ]
                    }
                },
                "rooms": {
                    room_id: {
                        "name": "Mario Bros Fanbase Room",
                        "initial": true,
                    },
                }
            })))
            .mount_as_scoped(server.server())
            .await;

        let f = EventFactory::new().room(room_id);

        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(r"/_matrix/client/v3/rooms/.*/members"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "chunk": [
                    f.member(User::Alice).membership(MembershipState::Join).into_raw_timeline(),
                ]
            })))
            .mount(server.server())
            .await;

        let (tx, rx) = tokio::sync::oneshot::channel();

        let tx = Arc::new(Mutex::new(Some(tx)));
        client.add_event_handler(move |_: DirectEvent, client: Client| async move {
            // Try to run a /members query while in a event handler.
            let members =
                client.get_room(room_id).unwrap().members(RoomMemberships::JOIN).await.unwrap();
            assert_eq!(members.len(), 1);
            tx.lock().unwrap().take().expect("sender consumed multiple times").send(()).unwrap();
        });

        let sliding_sync = client
            .sliding_sync("test")?
            .add_list(SlidingSyncList::builder("thelist"))
            .with_account_data_extension(
                assign!(http::request::AccountData::default(), { enabled: Some(true) }),
            )
            .build()
            .await?;

        tokio::time::timeout(Duration::from_secs(5), sliding_sync.sync_once())
            .await
            .expect("Sync did not complete in time")
            .expect("Sync failed");

        // Wait for the event handler to complete.
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("Event handler did not complete in time")
            .expect("Event handler failed");

        Ok(())
    }

    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_syncing_one_time_key_counts_updates() -> Result<()> {
        macro_rules! assert_key_count {
            ($client: ident, $count:literal) => {{
                let machine = $client.olm_machine().await;
                let uploaded_key_counts =
                    machine.as_ref().unwrap().uploaded_key_count().await.unwrap();
                assert_eq!(uploaded_key_counts, $count)
            }};
        }

        macro_rules! sync_with_key_count {
            ($client: ident, $server:ident, $count:literal) => {
                let count = Some($count);
                sync_with_key_count!($client, $server, count);
            };
            ($client: ident, $server:ident, $count:ident) => {{
                let count: Option<u32> = $count;

                let template = if let Some(count) = count {
                    ResponseTemplate::new(200).set_body_json(json!({
                                        "pos": "0",
                                        "lists": {},
                                        "extensions": {
                                            "e2ee": {
                                                "device_one_time_keys_count": {
                                                    "signed_curve25519": count,
                                                }
                                            }
                                        },
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                                        "pos": "0",
                                        "lists": {},
                                        "extensions": {
                                            "e2ee": {}
                                        },
                    }))
                };

                let _sync_mock_guard = Mock::given(SlidingSyncMatcher)
                    .respond_with(template)
                    .mount_as_scoped($server.server())
                    .await;

                let sliding_sync = $client
                    .sliding_sync("test")?
                    .with_e2ee_extension(
                        assign!(http::request::E2EE::default(), { enabled: true }),
                    )
                    .build()
                    .await?;

                tokio::time::timeout(Duration::from_secs(5), sliding_sync.sync_once())
                    .await
                    .expect("Sync did not complete in time")
                    .expect("Sync failed");
            }}
        }

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_upload_keys().ok_with_signed_curve_key_count(50).mock_once().mount().await;

        // In the beginning there were no uploaded keys.
        assert_key_count!(client, 0);

        // The first sync will upload 50 one-time keys.
        sync_with_key_count!(client, server, None);
        assert_key_count!(client, 50);

        // Syncing with no key count will not modify the local key count.
        sync_with_key_count!(client, server, None);
        assert_key_count!(client, 50);

        // Syncing with a key count, will update the key count.
        sync_with_key_count!(client, server, 10);
        assert_key_count!(client, 10);

        Ok(())
    }

    /// `pos` must never be persisted ahead of the event cache: if the process
    /// dies after `pos` is saved but before the events of the same response
    /// are in the event cache store, or if the store fails to write them, the
    /// server won't send these events again, and they're lost for good. See
    /// #5500.
    ///
    /// `pos` is only persisted with the `e2e-encryption` feature, as it lives
    /// in the crypto store (see `store_sliding_sync_state`).
    #[cfg(feature = "e2e-encryption")]
    mod pos_and_event_cache {
        use std::{pin::pin, time::Duration};

        use futures_util::StreamExt;
        use matrix_sdk_base::{
            event_cache::store::{ControlledMemoryStore, EventCacheStore},
            store::StoreConfig,
        };
        use matrix_sdk_common::{
            cross_process_lock::CrossProcessLockConfig, executor::spawn, sleep::sleep,
        };
        use matrix_sdk_test::{async_test, event_factory::EventFactory};
        use ruma::{OwnedEventId, RoomId, event_id, room_id, user_id};
        use serde_json::json;
        use tokio::time::timeout;
        use wiremock::{Mock, ResponseTemplate};

        use super::{SlidingSyncMatcher, restore_sliding_sync_state};
        use crate::{
            Client, Result, SlidingSyncList, sliding_sync::SlidingSync,
            test_utils::mocks::MatrixMockServer,
        };

        /// Create a client using the given event cache store, and a sliding
        /// sync whose next response carries a timeline event `$ev<i>` for
        /// each of the given rooms.
        async fn set_up(
            server: &MatrixMockServer,
            store: &ControlledMemoryStore,
            rooms: &[&RoomId],
        ) -> Result<(Client, SlidingSync)> {
            let store_config = StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                .event_cache_store(store.clone());
            let client = server
                .client_builder()
                .on_builder(|builder| builder.store_config(store_config))
                .build()
                .await;

            let rooms = rooms
                .iter()
                .enumerate()
                .map(|(i, room_id)| {
                    let f =
                        EventFactory::new().room(*room_id).sender(user_id!("@alice:example.org"));
                    let event_id = OwnedEventId::try_from(format!("$ev{i}")).unwrap();

                    (
                        room_id.to_string(),
                        json!({
                            "initial": true,
                            "timeline": [f.text_msg("hello").event_id(&event_id).into_raw_sync()],
                        }),
                    )
                })
                .collect::<serde_json::Map<_, _>>();

            Mock::given(SlidingSyncMatcher)
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "pos": "0",
                    "lists": {},
                    "rooms": rooms,
                })))
                .mount(server.server())
                .await;

            let sliding_sync = client
                .sliding_sync("pos-test")?
                .add_list(SlidingSyncList::builder("all"))
                .build()
                .await?;

            Ok((client, sliding_sync))
        }

        async fn persisted_pos(client: &Client, sliding_sync: &SlidingSync) -> Option<String> {
            restore_sliding_sync_state(client, &sliding_sync.inner.storage_key)
                .await
                .unwrap()
                .and_then(|fields| fields.pos)
        }

        #[async_test]
        async fn test_pos_is_persisted_after_the_event_cache() -> Result<()> {
            let server = MatrixMockServer::new().await;
            let store = ControlledMemoryStore::new();
            store.block_writes();

            let room_id = room_id!("!r0:example.org");
            let (client, sliding_sync) = set_up(&server, &store, &[room_id]).await?;

            let sync = spawn({
                let sliding_sync = sliding_sync.clone();
                async move { sliding_sync.sync_once().await }
            });

            // The event cache has started to write the events of the response…
            timeout(Duration::from_secs(5), store.wait_for_write_to_start())
                .await
                .expect("the event cache never wrote to its store");

            // … but hasn't finished. If the process was killed now, the `pos`
            // must still be the previous one. Leave some time to the sync to
            // (wrongly) persist it.
            sleep(Duration::from_millis(200)).await;
            assert!(!sync.is_finished(), "the sync must wait for the event cache store");
            assert_eq!(persisted_pos(&client, &sliding_sync).await, None);

            // Once the events are stored, the `pos` can be persisted.
            store.unblock_writes();
            timeout(Duration::from_secs(5), sync)
                .await
                .expect("the sync never finished after unblocking the store")
                .unwrap()?;

            assert!(store.find_event(room_id, event_id!("$ev0")).await?.is_some());
            assert_eq!(persisted_pos(&client, &sliding_sync).await.as_deref(), Some("0"));

            Ok(())
        }

        /// If the event cache fails to write the events of a response, the
        /// sync must fail and `pos` must not be persisted, otherwise the
        /// events are lost for good. See #7300.
        #[async_test]
        async fn test_pos_is_not_persisted_if_the_event_cache_fails() -> Result<()> {
            let server = MatrixMockServer::new().await;
            let store = ControlledMemoryStore::new();
            store.fail_writes();

            let (client, sliding_sync) =
                set_up(&server, &store, &[room_id!("!r0:example.org")]).await?;

            // The event cache can't store the events of the response, so the
            // sync must fail…
            assert!(sliding_sync.sync_once().await.is_err());

            // … and the `pos` must not move forward, so that the server sends
            // the events again.
            assert_eq!(persisted_pos(&client, &sliding_sync).await, None);
            assert_eq!(sliding_sync.inner.position.lock().await.pos, None);

            Ok(())
        }

        /// The app stops the sync service, then calls [`Client::pause`]. This
        /// shutdown sequence must let the response in flight be handled in
        /// full before the stores are closed: otherwise the handling fails
        /// half-way, and the response has to be replayed after
        /// [`Client::resume`].
        ///
        /// Whether `stop_sync` or `pause` does the waiting doesn't matter
        /// here, as long as the stores aren't closed under the response
        /// handling.
        #[async_test]
        #[ignore = "`stop_sync` doesn't wait for the response handling, see #7302"]
        async fn test_pause_after_stop_sync_lets_the_response_handling_finish() -> Result<()> {
            let room_a = room_id!("!a:example.org");
            let room_b = room_id!("!b:example.org");

            let server = MatrixMockServer::new().await;
            let store = ControlledMemoryStore::new();
            store.block_writes();

            let (client, sliding_sync) = set_up(&server, &store, &[room_a, room_b]).await?;

            // Run the sync loop until the stream ends, as the sync service
            // does.
            let sync_loop = spawn({
                let sliding_sync = sliding_sync.clone();
                async move {
                    let mut stream = pin!(sliding_sync.sync());

                    // Depending on how #7302 is fixed, the stream may or may
                    // not yield the summary of the response in flight
                    // before it ends. Both are fine; an error isn't.
                    while let Some(result) = stream.next().await {
                        result?;
                    }

                    Ok::<_, crate::Error>(())
                }
            });

            // The event cache is writing the first room's events, and is stuck.
            timeout(Duration::from_secs(5), store.wait_for_write_to_start())
                .await
                .expect("the event cache never wrote to its store");

            // The app shuts down: it stops the sync loop, as
            // `SyncService::stop` does, then pauses the client,
            // which closes the stores.
            let mut shutdown = spawn({
                let client = client.clone();
                let sliding_sync = sliding_sync.clone();
                async move {
                    sliding_sync.stop_sync()?;
                    sync_loop.await.unwrap().expect("the sync loop should stop, not fail");
                    client.pause().await
                }
            });

            // While the event cache is stuck, the shutdown must wait for it.
            assert!(
                timeout(Duration::from_millis(500), &mut shutdown).await.is_err(),
                "the stores were closed while the response was still being handled"
            );

            // Let the event cache go on: the shutdown can now finish.
            store.unblock_writes();
            timeout(Duration::from_secs(5), shutdown)
                .await
                .expect("the shutdown never finished")
                .unwrap()?;

            // All the events of the response are stored, and so is `pos`.
            assert!(store.find_event(room_a, event_id!("$ev0")).await?.is_some());
            assert!(store.find_event(room_b, event_id!("$ev1")).await?.is_some());
            assert_eq!(persisted_pos(&client, &sliding_sync).await.as_deref(), Some("0"));

            Ok(())
        }
    }
}
