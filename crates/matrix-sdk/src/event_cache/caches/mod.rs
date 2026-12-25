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

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    ops::Not,
    sync::{Arc, Mutex},
};

use aggregator::EphemeralEvents;
use eyeball::SharedObservable;
use eyeball_im::VectorDiff;
use matrix_sdk_base::{
    ThreadingSupport,
    event_cache::Event,
    linked_chunk::Position,
    sync::{JoinedRoomUpdate, LeftRoomUpdate, Timeline},
};
use matrix_sdk_common::serde_helpers::{extract_redaction_target, extract_thread_root};
use ruma::{
    EventId, OwnedEventId, RoomId, events::AnySyncTimelineEvent,
    room_version_rules::RoomVersionRules, serde::Raw,
};
use tokio::sync::{
    OnceCell, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock, broadcast::Sender, mpsc,
};

use self::{
    read_receipts::MaybeReceiptEventContent,
    room::RoomEventCacheUpdate,
    subscriber::AutoShrinkMessage,
    thread::{SummaryChange, ThreadEventCacheUpdate},
};
use super::{
    EventCacheError, EventsOrigin, Result, back_pagination_queue::BackPaginationQueue, states,
};
use crate::{client::WeakClient, room::WeakRoom};

mod aggregator;
pub mod event_focused;
pub mod event_linked_chunk;
pub mod pagination;
pub mod pinned_events;
mod read_receipts;
pub mod room;
pub mod subscriber;
pub mod thread;

/// Changed for Dirac: maximum number of idle, unsubscribed, unheld thread
/// caches retained in memory per room on native targets. Persisted thread
/// chunks remain in the store and reload cleanly on demand.
///
/// On WASM there is no cap, as rooms are never evicted there either: a thread
/// reloaded from IndexedDB costs a slow cold open, and the caches are kept
/// warm on purpose.
#[cfg(not(target_family = "wasm"))]
pub(super) const MAX_IDLE_THREADS_PER_ROOM: Option<usize> = Some(4);
#[cfg(target_family = "wasm")]
pub(super) const MAX_IDLE_THREADS_PER_ROOM: Option<usize> = None;

/// A type to hold all the caches for a given room.
#[derive(Debug)]
pub(super) struct Caches {
    /// The one and only [`RoomEventCache`].
    ///
    /// [`RoomEventCache`]: room::RoomEventCache
    pub room: room::RoomEventCache,

    /// All the lazily-loaded [`ThreadEventCache`].
    ///
    /// [`ThreadEventCache`]: thread::ThreadEventCache
    // An `Arc` is used to get an owned lock.
    pub threads: Arc<RwLock<HashMap<OwnedEventId, thread::ThreadEventCache>>>,

    /// Changed for Dirac: LRU access order of threads in [`Self::threads`]
    /// (front = least recently used, back = most recently used).
    thread_lru: Mutex<VecDeque<OwnedEventId>>,

    /// The one and only [`PinnedEventsCache`].
    ///
    /// [`PinnedEventsCache`]: pinned_events::PinnedEventsCache
    pub pinned_events: OnceCell<pinned_events::PinnedEventsCache>,

    /// All the lazily-loaded [`EventFocusedCache`].
    ///
    /// [`EventFocusedCache`]: event_focused::EventFocusedCache
    // An `Arc` is used to get an owned lock.
    pub event_focused:
        Arc<RwLock<HashMap<event_focused::EventFocusedCacheKey, event_focused::EventFocusedCache>>>,

    /// A weak reference lets the last caller cancel an unfinished request.
    focused_loads: event_focused::FocusLoads,

    /// Internals data, used to lazily create caches.
    internals: CachesInternals,
}

#[derive(Debug)]
struct CachesInternals {
    state: states::StateLock,
    auto_shrink_sender: mpsc::Sender<AutoShrinkMessage>,
    linked_chunk_update_sender: room::LinkedChunkUpdateSender,
    room_version_rules: RoomVersionRules,
}

impl Caches {
    /// Create a new [`Caches`].
    ///
    /// Changed for Dirac: `loaded_before` tells whether the room had its caches
    /// earlier, and lost them only to make place.
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        weak_client: &WeakClient,
        room_id: &RoomId,
        generic_update_sender: Sender<room::RoomEventCacheGenericUpdate>,
        linked_chunk_update_sender: room::LinkedChunkUpdateSender,
        auto_shrink_sender: mpsc::Sender<AutoShrinkMessage>,
        state: &states::StateLock,
        back_pagination_queue: Option<BackPaginationQueue>,
        loaded_before: bool,
    ) -> Result<Self> {
        let Some(client) = weak_client.get() else {
            return Err(EventCacheError::ClientDropped);
        };

        let weak_room = WeakRoom::new(weak_client.clone(), room_id.to_owned());

        let room = client
            .get_room(room_id)
            .ok_or_else(|| EventCacheError::RoomNotFound { room_id: room_id.to_owned() })?;
        let room_version_rules = room.clone_info().room_version_rules_or_default();

        let pagination_status = SharedObservable::new(pagination::SharedPaginationStatus::Idle {
            hit_timeline_start: false,
        });

        let enabled_thread_support =
            matches!(client.base_client().threading_support, ThreadingSupport::Enabled { .. });

        let update_sender = room::RoomEventCacheUpdateSender::new(generic_update_sender.clone());

        let own_user_id =
            client.user_id().expect("the user must be logged in, at this point").to_owned();

        // Computed while building the state: nothing may await once the state
        // is inserted, or a cancellation or error would leave it
        // inserted without its `Caches`, making every later attempt
        // fail.
        let mut timeline_is_not_empty = false;

        let room_state = state
            .try_insert_once_with(
                states::selectors::RoomStateSelector::new(room_id.to_owned()),
                async |store_guard| {
                    let room_state = room::RoomEventCacheState::new(
                        own_user_id.clone(),
                        room_id.to_owned(),
                        weak_room.clone(),
                        room_version_rules.clone(),
                        enabled_thread_support,
                        update_sender.clone(),
                        linked_chunk_update_sender.clone(),
                        store_guard,
                        pagination_status.clone(),
                        back_pagination_queue,
                    )
                    .await?;

                    timeline_is_not_empty =
                        room_state.room_linked_chunk().revents().next().is_some();

                    Ok(room_state)
                },
            )
            .await?;

        let room_event_cache = room::RoomEventCache::new(
            room_id.to_owned(),
            weak_room,
            own_user_id,
            room_state,
            pagination_status,
            auto_shrink_sender.clone(),
            update_sender,
        );

        // If at least one event has been loaded, it means there is a timeline.
        // Let's emit a generic update.
        //
        // Changed for Dirac: once, not each time a room that was unloaded is
        // loaded again (`EventCacheInner::evict_cold_rooms`). That changes
        // nothing in the room, and whoever reads a room because of an update
        // loads it: with more rooms than stay loaded, the updates and the
        // loads would go on forever.
        if timeline_is_not_empty && !loaded_before {
            let _ = generic_update_sender
                .send(room::RoomEventCacheGenericUpdate { room_id: room_id.to_owned() });
        }

        Ok(Self {
            room: room_event_cache,
            threads: Arc::new(RwLock::new(HashMap::new())),
            thread_lru: Mutex::new(VecDeque::new()),
            pinned_events: OnceCell::new(),
            focused_loads: Default::default(),
            event_focused: Arc::new(RwLock::new(HashMap::new())),
            internals: CachesInternals {
                state: state.clone(),
                auto_shrink_sender,
                linked_chunk_update_sender,
                room_version_rules,
            },
        })
    }

    /// Get the [`RoomEventCache`].
    ///
    /// [`RoomEventCache`]: room::RoomEventCache
    pub fn room(&self) -> &room::RoomEventCache {
        &self.room
    }

    /// Get or create a [`ThreadEventCache`].
    ///
    /// Note: it is impossible to know if `thread_id` represents a valid thread
    /// identifier. It means it's possible to create a [`ThreadEventCache`] for
    /// an event that is not a thread root.
    ///
    /// [`ThreadEventCache`]: thread::ThreadEventCache
    pub async fn thread(
        &self,
        thread_id: OwnedEventId,
    ) -> Result<
        OwnedRwLockReadGuard<
            HashMap<OwnedEventId, thread::ThreadEventCache>,
            thread::ThreadEventCache,
        >,
    > {
        Ok(
            match OwnedRwLockWriteGuard::try_downgrade_map(
                self.threads.clone().write_owned().await,
                |threads| threads.get(&thread_id),
            ) {
                // Thread exists.
                Ok(locked_cache) => {
                    self.touch_thread(&thread_id);
                    locked_cache
                }
                // Thread does not exist, let's create it.
                Err(mut threads) => {
                    let room = &self.room;
                    let cache = thread::ThreadEventCache::new(
                        room.room_id().to_owned(),
                        thread_id.clone(),
                        room.own_user_id().to_owned(),
                        self.internals.room_version_rules.clone(),
                        room.weak_room().to_owned(),
                        &self.internals.state,
                        self.internals.auto_shrink_sender.clone(),
                        room.update_sender().generic_update_sender().clone(),
                        self.internals.linked_chunk_update_sender.clone(),
                        room.update_sender().clone(),
                    )
                    .await?;

                    // Changed for Dirac: an ignored user's replies never
                    // show. The store can hold some from before they were
                    // ignored, when this thread was not loaded (and so not
                    // cleaned, see `EventCacheInner::apply_ignore_list_change`):
                    // they go from it before anyone sees the thread.
                    if let Some(room) = room.weak_room().get() {
                        let ignored = room.client().subscribe_to_ignore_user_list_changes().get();
                        cache.forget_senders(&ignored).await?;
                    }

                    threads.insert(thread_id.clone(), cache);
                    self.touch_thread(&thread_id);
                    if let Some(max) = MAX_IDLE_THREADS_PER_ROOM
                        && threads.len() > max
                    {
                        self.evict_idle_threads_locked(&mut threads, Some(&thread_id), max).await;
                    }

                    OwnedRwLockWriteGuard::downgrade_map(threads, |threads| {
                        threads.get(&thread_id).unwrap()
                    })
                }
            },
        )
    }

    /// Get or create a [`PinnedEventsCache`].
    ///
    /// [`PinnedEventsCache`]: pinned_events::PinnedEventsCache
    pub async fn pinned_events(&self) -> Result<&pinned_events::PinnedEventsCache> {
        self.pinned_events
            .get_or_try_init(|| {
                pinned_events::PinnedEventsCache::new(
                    self.room.weak_room(),
                    self.room.own_user_id().clone(),
                    self.internals.room_version_rules.clone(),
                    self.internals.linked_chunk_update_sender.clone(),
                    &self.internals.state,
                )
            })
            .await
    }

    /// Return an owned future. The caller must release the room map before
    /// polling it, including on a cache miss.
    pub(super) async fn prepare_focus(
        &self,
        focused_event_id: OwnedEventId,
        thread_mode: event_focused::EventFocusThreadMode,
        num_context_events: u16,
    ) -> Result<event_focused::FocusLoad> {
        self.evict_idle_event_focused(None).await;
        let key = event_focused::EventFocusedCacheKey {
            focused_event_id,
            thread_mode,
            num_context_events,
        };
        let room = self.room.weak_room().clone();
        let opened = self.event_focused.read().await.contains_key(&key);
        let (generation, started, held) = {
            let state = self.room.state().read().await?;
            let generation = state.focus_generation.clone();
            let started = generation.current();
            // What this device has around the event is shown at once.
            let held = if opened {
                Vec::new()
            } else {
                state
                    .held_around(&key.focused_event_id, usize::from(num_context_events) / 2)
                    .await?
            };
            (generation, started, held)
        };
        let state = self.internals.state.clone();
        let sender = self.internals.linked_chunk_update_sender.clone();
        let auto_shrink_sender = self.internals.auto_shrink_sender.clone();
        let published = self.event_focused.clone();
        Ok(self.focused_loads.get(
            key,
            held,
            started,
            generation,
            room,
            state,
            sender,
            auto_shrink_sender,
            published,
        ))
    }

    /// Changed for Dirac: record `thread_id` as most recently used.
    fn touch_thread(&self, thread_id: &EventId) {
        let mut lru = self.thread_lru.lock().unwrap();
        if lru.back().is_some_and(|id| id == thread_id) {
            return;
        }
        lru.retain(|id| id != thread_id);
        lru.push_back(thread_id.to_owned());
    }

    /// Changed for Dirac: evict idle, unsubscribed, unheld threads beyond
    /// [`MAX_IDLE_THREADS_PER_ROOM`], if there is a cap.
    pub(super) async fn evict_idle_threads(&self) {
        let Some(max) = MAX_IDLE_THREADS_PER_ROOM else {
            return;
        };
        let mut threads = self.threads.write().await;
        if threads.len() > max {
            self.evict_idle_threads_locked(&mut threads, None, max).await;
        }
    }

    async fn evict_idle_threads_locked(
        &self,
        threads: &mut HashMap<OwnedEventId, thread::ThreadEventCache>,
        keep_thread_id: Option<&EventId>,
        max: usize,
    ) {
        let candidates: Vec<OwnedEventId> = {
            let lru = self.thread_lru.lock().unwrap();
            let mut ordered: Vec<OwnedEventId> = lru
                .iter()
                .filter(|id| {
                    keep_thread_id.is_none_or(|keep| id.as_str() != keep.as_str())
                        && threads.get(*id).is_some_and(thread::ThreadEventCache::is_unreferenced)
                })
                .cloned()
                .collect();
            for (id, cache) in threads.iter() {
                if keep_thread_id.is_none_or(|keep| id.as_str() != keep.as_str())
                    && cache.is_unreferenced()
                    && !ordered.contains(id)
                {
                    ordered.push(id.clone());
                }
            }
            ordered
        };
        let keep = if keep_thread_id.is_some() { max.saturating_sub(1) } else { max };
        if candidates.len() <= keep {
            return;
        }
        let evicted = self
            .internals
            .state
            .remove_idle_threads(self.room.room_id(), &candidates, keep)
            .await;
        if !evicted.is_empty() {
            let mut lru = self.thread_lru.lock().unwrap();
            for id in evicted {
                threads.remove(&id);
                lru.retain(|entry| entry != &id);
            }
        }
    }

    /// Changed for Dirac: evict idle [`EventFocusedCache`] entries that have
    /// neither live external handles nor active update receivers.
    pub(super) async fn evict_idle_event_focused(
        &self,
        target: Option<&event_focused::EventFocusedCacheKey>,
    ) {
        let mut published = self.event_focused.write().await;
        if let Some(key) = target {
            if published.get(key).is_some_and(event_focused::EventFocusedCache::is_unreferenced)
                && self
                    .internals
                    .state
                    .remove_idle_event_focused(self.room.room_id(), key)
                    .await
            {
                published.remove(key);
            }
            return;
        }
        if published.is_empty() {
            return;
        }
        let candidates: Vec<_> = published
            .iter()
            .filter_map(|(k, v)| v.is_unreferenced().then(|| k.clone()))
            .collect();
        for key in candidates {
            if self
                .internals
                .state
                .remove_idle_event_focused(self.room.room_id(), &key)
                .await
            {
                published.remove(&key);
            }
        }
    }

    /// Changed for Dirac: quick handle-level check before taking the state
    /// write lock to evict a cold room from memory.
    #[cfg(not(target_family = "wasm"))]
    pub(super) fn is_eviction_candidate(&self) -> bool {
        if !self.room.is_unreferenced()
            || self.room.update_sender().room_receiver_count() > 0
            || self.focused_loads.has_active()
        {
            return false;
        }
        if self.pinned_events.get().is_some_and(|pinned| !pinned.is_unreferenced()) {
            return false;
        }
        let Ok(threads) = self.threads.try_read() else {
            return false;
        };
        if !threads.values().all(thread::ThreadEventCache::is_unreferenced) {
            return false;
        }
        let Ok(focused) = self.event_focused.try_read() else {
            return false;
        };
        focused.values().all(event_focused::EventFocusedCache::is_unreferenced)
    }

    /// Update all the event caches with a [`JoinedRoomUpdate`].
    pub(super) async fn handle_joined_room_update(&self, updates: JoinedRoomUpdate) -> Result<()> {
        let Self { room, pinned_events, internals, .. } = &self;

        // This method will compute a `JoinedRoomUpdate` for each cache. The
        // game is to avoid cloning useless data or to clone as few data as
        // possible. That's a fun game.
        let JoinedRoomUpdate {
            // Read receipts are computed by the Event Cache, see
            // [`read_receipts`], we don't need the server value.
            unread_notifications: _,
            // State-events are not stored in the Event Cache.
            state: _,

            // Extract the original timeline and ephemeral events as timeline
            // will be used by all caches, and ephemeral events by the room and
            // thread caches.
            timeline: original_timeline,
            ephemeral: original_ephemeral,

            // Extract other data, only useful for the room cache.
            account_data,
            ambiguity_changes,
            avatar_changes,
            goes_on_from,

            // The room cache looks for itself where the timeline joins what it
            // holds.
            goes_on: _,
        } = updates;

        self.evict_idle_event_focused(None).await;
        self.apply_redactions_to_focused_events(&original_timeline.events).await?;
        let mut deleted_replies = self.replies_deleted_by(&original_timeline.events).await?;

        // Deserialize ephemeral events and group their read receipts, in a
        // single pass.
        let EphemeralEvents {
            room_read_receipts,
            own_room_read_receipts,
            thread_read_receipts,
            own_thread_read_receipts,
        } = EphemeralEvents::from_sync(room.own_user_id(), original_ephemeral);

        let threads_with_gap;

        // Room.
        {
            let new_gap = room
                .handle_joined_room_update(
                    goes_on_from,
                    original_timeline.clone(),
                    own_room_read_receipts,
                    account_data,
                    ambiguity_changes,
                    avatar_changes,
                )
                .await?;
            threads_with_gap = self.take_in_room_gap(new_gap).await?;

            self.forward_sync_redactions_to_thread_echoes(&original_timeline.events).await;

            // Broadcast the read receipts, regardless of their user ids. These
            // will be later handled by other components, like the timeline.
            if let Some(event) = room_read_receipts {
                room.update_sender()
                    .send(RoomEventCacheUpdate::AddReadReceiptEvent { event }, None);
            }
        }

        // Threads.
        {
            let timeline_and_read_receipts_for_threads = {
                // To aggregate the timelines for threads, we need to lookup in
                // the room cache and the thread caches. We acquire a read lock
                // over all the caches, and select the room cache and thread
                // cache' states.
                let all_states_lock = states::CacheStateLock::new(
                    states::selectors::AllStatesSelector::new(room.room_id().to_owned()),
                    self.internals.state.clone(),
                );
                let all_states = all_states_lock.read().await?;

                aggregator::aggregate_timeline_and_read_receipts_for_threads(
                    &original_timeline,
                    own_thread_read_receipts,
                    all_states.threads(),
                    all_states.room(),
                    &internals.room_version_rules.redaction,
                )
                .await?
            };

            self.tell_threads_of_gap(threads_with_gap, &timeline_and_read_receipts_for_threads)
                .await?;

            for (thread_id, (timeline, read_receipts)) in timeline_and_read_receipts_for_threads {
                // Update the thread summary if and only if there are new
                // events.
                let has_new_timeline_events = timeline.events.is_empty().not();

                if has_new_timeline_events.not() && read_receipts.is_none() {
                    // There are no timeline or own read receipt updates, so
                    // there is nothing to do.
                    continue;
                }

                let thread = self.thread(thread_id).await?;
                let new_replies = thread.handle_joined_room_update(timeline, read_receipts).await?;

                if has_new_timeline_events {
                    let new_thread_summary = thread
                        .update_thread_summary(SummaryChange {
                            new_replies,
                            deleted_replies: deleted_replies
                                .remove(thread.thread_id())
                                .unwrap_or_default(),
                        })
                        .await?;

                    room.update_thread_summary(thread.thread_id(), new_thread_summary)?;
                }
            }

            // Broadcast the thread read receipts unconditionally, after the
            // timeline updates have been sent. A thread without a
            // cache has no subscribers, so there is no need to
            // create one.
            if !thread_read_receipts.is_empty() {
                let threads = self.threads.read().await;

                for (thread_id, event) in thread_read_receipts {
                    if let Some(thread) = threads.get(&thread_id) {
                        thread
                            .update_sender()
                            .send(ThreadEventCacheUpdate::AddReadReceiptEvent { event }, None);
                    }
                }
            }
        }

        // Pinned-events.
        if let Some(pinned_events) = pinned_events.get() {
            let timeline = aggregator::aggregate_timeline_for_pinned_events(
                &original_timeline,
                &pinned_events.state().read().await?.current_event_ids(),
                &internals.room_version_rules.redaction,
            );

            pinned_events.handle_joined_room_update(timeline).await?;
        }

        Ok(())
    }

    /// Update all the event caches with a [`LeftRoomUpdate`].
    pub(super) async fn handle_left_room_update(&self, updates: LeftRoomUpdate) -> Result<()> {
        let Self { room, pinned_events, internals, .. } = &self;

        // This method will compute a `JoinedRoomUpdate` for each cache. The
        // game is to avoid cloning useless data or to clone as few data as
        // possible. That's a fun game.
        let LeftRoomUpdate {
            // State-events are not stored in the Event Cache.
            state: _,
            // Account data are not used by any cache.
            account_data: _,

            // Extract the original timeline as it's going to be used by all caches.
            timeline: original_timeline,

            // Extract other data, only useful for the room cache.
            ambiguity_changes,
        } = updates;

        self.evict_idle_event_focused(None).await;
        self.apply_redactions_to_focused_events(&original_timeline.events).await?;

        let threads_with_gap;

        // Room.
        {
            let new_gap =
                room.handle_left_room_update(original_timeline.clone(), ambiguity_changes).await?;
            threads_with_gap = self.take_in_room_gap(new_gap).await?;
            self.forward_sync_redactions_to_thread_echoes(&original_timeline.events).await;
        }

        // Threads.
        {
            let timeline_and_read_receipts_for_threads = {
                // To aggregate the timelines for threads, we need to lookup in
                // the room cache and the thread caches. We acquire a read lock
                // over all the caches, and select the room cache and thread
                // cache' states.
                let all_caches_states_lock = states::CacheStateLock::new(
                    states::selectors::AllStatesSelector::new(room.room_id().to_owned()),
                    self.internals.state.clone(),
                );
                let all_caches_states = all_caches_states_lock.read().await?;

                aggregator::aggregate_timeline_and_read_receipts_for_threads(
                    &original_timeline,
                    BTreeMap::new(),
                    all_caches_states.threads(),
                    all_caches_states.room(),
                    &internals.room_version_rules.redaction,
                )
                .await?
            };

            self.tell_threads_of_gap(threads_with_gap, &timeline_and_read_receipts_for_threads)
                .await?;

            for (thread_id, (timeline, _read_receipts)) in timeline_and_read_receipts_for_threads {
                let thread = self.thread(thread_id).await?;
                thread.handle_left_room_update(timeline).await?;
            }
        }

        // Pinned-events.
        if let Some(pinned_events) = pinned_events.get() {
            let timeline = aggregator::aggregate_timeline_for_pinned_events(
                &original_timeline,
                &pinned_events.state().read().await?.current_event_ids(),
                &internals.room_version_rules.redaction,
            );

            pinned_events.handle_left_room_update(timeline).await?;
        }

        Ok(())
    }

    /// Changed for Dirac: a sync skipped a part of the room, the gap `token`:
    /// every loaded thread may miss replies there. Those that are not loaded
    /// take it in when they are, see [`super::thread_gaps`].
    ///
    /// Returns those that have it now, to be told of it
    /// ([`Self::tell_threads_of_gap`]) unless the sync brings them events too.
    async fn take_in_room_gap(
        &self,
        token: Option<String>,
    ) -> Result<Vec<thread::ThreadEventCache>> {
        let Some(token) = token else { return Ok(Vec::new()) };
        let mut with_gap = Vec::new();
        let mut result = Ok(());
        for thread in self.threads.read().await.values() {
            // One that fails keeps none of the others from knowing.
            match thread.take_in_room_gap(&token).await {
                Ok(true) => with_gap.push(thread.clone()),
                Ok(false) => {}
                Err(error) => result = Err(error),
            }
        }
        result.map(|()| with_gap)
    }

    async fn tell_threads_of_gap(
        &self,
        with_gap: Vec<thread::ThreadEventCache>,
        updated: &HashMap<OwnedEventId, (Timeline, MaybeReceiptEventContent)>,
    ) -> Result<()> {
        for thread in with_gap {
            if updated.get(thread.thread_id()).is_none_or(|(update, _)| update.events.is_empty()) {
                thread.tell_of_gap().await?;
            }
        }
        Ok(())
    }

    /// Changed for Dirac: how many replies of each thread the redactions among
    /// `events` delete, of those the room holds. Asked before the room applies
    /// them: a deleted reply no longer tells its thread.
    async fn replies_deleted_by(&self, events: &[Event]) -> Result<HashMap<OwnedEventId, u32>> {
        let rules = &self.internals.room_version_rules.redaction;
        let targets: Vec<_> = events
            .iter()
            .filter_map(|event| extract_redaction_target(event.raw(), rules))
            .collect();
        self.replies_of_threads(&targets).await
    }

    /// Changed for Dirac: how many of these events are replies of each thread.
    async fn replies_of_threads(
        &self,
        event_ids: &[OwnedEventId],
    ) -> Result<HashMap<OwnedEventId, u32>> {
        let mut replies = HashMap::new();
        if event_ids.is_empty() {
            return Ok(replies);
        }
        let state = self.room.state().read().await?;
        for event_id in event_ids {
            if let Some((_, event)) = state.find_event(event_id).await?
                && let Some(root) = extract_thread_root(event.raw())
            {
                *replies.entry(root).or_default() += 1;
            }
        }
        Ok(replies)
    }

    async fn apply_redactions_to_focused_events(&self, events: &[Event]) -> Result<()> {
        let focused = self.event_focused.read().await;
        if focused.is_empty() {
            return Ok(());
        }
        let rules = &self.internals.room_version_rules.redaction;
        let redactions: Vec<_> = events
            .iter()
            .filter_map(|event| extract_redaction_target(event.raw(), rules).map(|id| (id, event)))
            .collect();
        if !redactions.is_empty() {
            for cache in focused.values() {
                cache.apply_redactions(&redactions, rules).await?;
            }
        }
        // Changed for Dirac: a sync can bring a redacted copy of an event
        // without its redaction (a limited timeline, which skipped it): it
        // replaces the copy a focused timeline holds as well.
        #[cfg(feature = "e2e-encryption")]
        {
            let stripped: Vec<_> = events
                .iter()
                .filter(|event| super::redecryptor::is_redacted(event))
                .cloned()
                .map(super::redecryptor::MaybeResolvedEvent::Redacted)
                .collect();
            if !stripped.is_empty() {
                for cache in focused.values() {
                    cache.replace_in_memory_utds(&stripped).await?;
                }
            }
        }
        Ok(())
    }

    async fn forward_sync_redactions_to_thread_echoes(&self, events: &[Event]) {
        use super::persistence::{is_stripped_message, local_redaction};

        #[derive(serde::Deserialize)]
        struct RedactedUnsigned {
            redacted_because: Option<Raw<AnySyncTimelineEvent>>,
        }

        let rules = &self.internals.room_version_rules.redaction;
        let mut redactions = HashMap::new();
        for event in events {
            if let Some(target) = extract_redaction_target(event.raw(), rules) {
                redactions.insert(target, event.clone());
                continue;
            }
            // A limited sync can send just the stripped reply.
            let Some(target) = event.event_id() else { continue };
            let redaction = event
                .raw()
                .get_field::<RedactedUnsigned>("unsigned")
                .ok()
                .flatten()
                .and_then(|unsigned| unsigned.redacted_because);
            if redaction.is_some() || is_stripped_message(event) {
                redactions.entry(target.to_owned()).or_insert_with(|| {
                    if let Some(redaction) = redaction
                        && extract_redaction_target(&redaction, rules).as_deref() == Some(target)
                    {
                        Event::from_plaintext(redaction)
                    } else {
                        local_redaction(target, self.room.own_user_id())
                    }
                });
            }
        }
        self.forward_redactions_to_thread_echoes(redactions.into_iter()).await;
    }

    /// An open thread can have a sent echo before its cache has the reply.
    /// Room deletion can strip the only thread relation before sync routing
    /// sees it, so let subscribers match confirmed deletions by event ID.
    async fn forward_redactions_to_thread_echoes(
        &self,
        redactions: impl ExactSizeIterator<Item = (OwnedEventId, Event)>,
    ) {
        if redactions.len() == 0 {
            return;
        }
        let threads = self.threads.read().await;
        if threads.is_empty() {
            return;
        }
        let redactions: Arc<[_]> = redactions.collect();
        for thread in threads.values() {
            thread
                .update_sender()
                .send(ThreadEventCacheUpdate::RedactLocalEchoes(redactions.clone()), None);
        }
    }

    /// Changed for Dirac: applies the deletions of `targets`, events of this
    /// room learned to be redacted elsewhere than its sync (a fetch, a push,
    /// a page of history read for the search index), to every cache of the
    /// room, in memory and in the store, with a redaction made locally
    /// ([`persistence::local_redaction`]). Those of which the room cache
    /// holds no copy are kept as deleted
    /// ([`persistence::record_deleted_without_copy`]), so that no later write
    /// brings their content back once the deletion journal forgot them.
    #[cfg(feature = "e2e-encryption")]
    pub(super) async fn apply_known_redactions(
        &self,
        client: &crate::Client,
        targets: &[OwnedEventId],
    ) -> Result<()> {
        use super::{
            persistence::{local_redaction, record_deleted_without_copy},
            redecryptor::MaybeResolvedEvent,
        };

        let Some(sender) = client.user_id() else {
            return Ok(());
        };
        let room_id = self.room.room_id();
        let redactions: Vec<(OwnedEventId, Event)> = targets
            .iter()
            .map(|target| (target.clone(), local_redaction(target, sender)))
            .collect();
        let mut redacted = Vec::new();
        let mut deleted_replies = self.replies_of_threads(targets).await?;

        {
            let mut state = self.room.state().write().await?;
            let mut without_copy = Vec::new();
            let mut redacted_now = false;
            for (target, redaction) in &redactions {
                match state.apply_local_redaction(target, redaction).await? {
                    Some((event, now)) => {
                        redacted_now |= now;
                        redacted.push(MaybeResolvedEvent::Redacted(event));
                    }
                    None => without_copy.push(target.clone()),
                }
            }
            record_deleted_without_copy(client, room_id, &without_copy).await?;
            let diffs = state.room_linked_chunk_mut().updates_as_vector_diffs();
            if !diffs.is_empty() {
                state.update_sender.send(
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                        diffs,
                        origin: EventsOrigin::Cache,
                    }),
                    Some(room::RoomEventCacheGenericUpdate { room_id: room_id.to_owned() }),
                );
            } else if redacted_now {
                // They are only in the store: no view of the room shows them,
                // but whoever counts them has to know.
                let _ = state
                    .update_sender
                    .generic_update_sender()
                    .send(room::RoomEventCacheGenericUpdate { room_id: room_id.to_owned() });
            }
        }

        self.forward_redactions_to_thread_echoes(redactions.iter().cloned()).await;

        if !redacted.is_empty() {
            let threads = self.threads.read().await;
            for (thread_id, thread) in threads.iter() {
                if thread.replace_in_memory_utds(&redacted).await? {
                    let summary = thread
                        .update_thread_summary(SummaryChange {
                            deleted_replies: deleted_replies.remove(thread_id).unwrap_or_default(),
                            ..Default::default()
                        })
                        .await?;
                    self.room.update_thread_summary(thread_id, summary)?;
                }
            }
            drop(threads);
            if let Some(pinned_events) = self.pinned_events.get() {
                pinned_events.replace_in_memory_utds(&redacted).await?;
            }
        }

        // A focused timeline can hold an event the room cache does not:
        // each redacts its own copy.
        let rules = &self.internals.room_version_rules.redaction;
        let pairs: Vec<(OwnedEventId, &Event)> =
            redactions.iter().map(|(target, redaction)| (target.clone(), redaction)).collect();
        for cache in self.event_focused.read().await.values() {
            cache.apply_redactions(&pairs, rules).await?;
        }

        Ok(())
    }

    /// Get all in-memory events from all the event caches managed by this
    /// [`Caches`].
    ///
    /// Events can be duplicated if present in different event caches.
    #[cfg(feature = "e2e-encryption")]
    pub async fn all_in_memory_events(&self) -> Result<impl Iterator<Item = Event>> {
        // We have to fetch events from all the caches.
        //
        // The room cache contains all the room events + the thread events + the
        // pinned-events.
        let mut events = self.room.events().await?;

        // The last cache is the events from the event-focused cache.
        {
            let event_focused = self.event_focused.read().await;

            for event_focused in event_focused.values() {
                events.extend(event_focused.events().await?);
            }
        }

        Ok(events.into_iter())
    }

    /// Get all the events of this room saved in the store.
    #[cfg(feature = "experimental-search")]
    pub async fn stored_events(&self) -> Result<Vec<Event>> {
        let state = self.internals.state.read().await?;
        Ok(state.store.get_room_events(self.room.room_id(), None, None).await?)
    }

    /// Get all encrypted events from all the event caches managed by this
    /// [`Caches`].
    ///
    /// The `event_type` represents the type of the event to filter by. The
    /// `session_ids` are the unique IDs of the room keys that were used to
    /// encrypt the events.
    ///
    /// Changed for Dirac: several sessions are looked up together, so that a
    /// store that reads the whole room for any lookup reads it once for a
    /// batch of room keys, as a restored backup brings, not once per key.
    ///
    /// Events can be duplicated if present in different event caches.
    #[cfg(feature = "e2e-encryption")]
    pub async fn all_events_of_type(
        &self,
        event_type: Option<&str>,
        session_ids: &std::collections::BTreeSet<String>,
    ) -> Result<impl Iterator<Item = Event>> {
        if session_ids.is_empty() {
            return Ok(Vec::new().into_iter());
        }

        let in_sessions =
            |event: &Event| event.kind.session_id().is_some_and(|id| session_ids.contains(id));

        // All caches store their events in the store except one. Let's start by
        // looking inside the store.
        let mut events = {
            let state = self.internals.state.read().await?;

            state
                .store
                .get_room_events_of_sessions(self.room.room_id(), event_type, session_ids)
                .await?
        };

        // The only cache to not store its events is the event-focused cache.
        // Its events only live in memory.
        {
            let event_focused = self.event_focused.read().await;

            for event_focused in event_focused.values() {
                events.extend(
                    event_focused
                        .events()
                        .await?
                        .into_iter()
                        .filter(|event| {
                            event_type
                                .is_none_or(|ty| event.kind.event_type().as_deref() == Some(ty))
                        })
                        .filter(in_sessions),
                );
            }
        }

        Ok(events.into_iter())
    }
}

/// A diff update for an event cache timeline represented as a vector.
#[derive(Clone, Debug)]
pub struct TimelineVectorDiffs {
    /// New vector diff for the thread timeline.
    pub diffs: Vec<VectorDiff<Event>>,
    /// The origin that triggered this update.
    pub origin: EventsOrigin,
}

/// An enum representing where an event has been found.
#[derive(Debug)]
pub(super) enum EventLocation {
    /// Event lives in memory (and likely in the store!).
    Memory(Position),

    /// Event lives in the store only, it has not been loaded in memory yet.
    Store,
}

#[cfg(all(test, feature = "e2e-encryption", not(target_family = "wasm")))]
mod tests {
    use std::time::Duration;

    use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
    use ruma::{event_id, room_id, user_id};
    use strass::assert_let;

    use super::*;
    use crate::{
        event_cache::{
            caches::event_focused::EventFocusThreadMode, redecryptor::MaybeResolvedEvent,
        },
        test_utils::mocks::{MatrixMockServer, RoomContextResponseTemplate},
    };

    #[async_test]
    async fn test_a_redaction_between_room_resolution_and_cache_fanout_wins() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room_id = room_id!("!room:example.org");
        let target = event_id!("$deleted");
        let focus_only = event_id!("$focus-only");
        let f = EventFactory::new().room(room_id).sender(user_id!("@writer:example.org"));
        let original = f.text_msg("delete this").event_id(target);
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(f.room_pinned_events(vec![target.to_owned()]))
                    .add_timeline_event(f.text_msg("delete this").event_id(target)),
            )
            .await;
        server
            .mock_room_event_context()
            .match_event_id()
            .ok(RoomContextResponseTemplate::new(original.into())
                .events_before(vec![f.text_msg("delete this too").event_id(focus_only).into()]))
            .mount()
            .await;
        let cache = client.event_cache().unwrap();
        let (focus, _) =
            cache.event_focused(room_id, target, EventFocusThreadMode::Automatic, 1).await.unwrap();
        let caches = cache.inner.all_caches_for_room(room_id).await.unwrap();
        let pinned = caches.pinned_events().await.unwrap();
        let (initial, mut pinned_updates) = pinned.subscribe().await.unwrap();
        if initial.is_empty() {
            tokio::time::timeout(Duration::from_secs(2), pinned_updates.recv())
                .await
                .unwrap()
                .unwrap();
        }
        assert!(pinned.subscribe().await.unwrap().0.iter().any(|e| e.event_id() == Some(target)));

        let stale = caches.room.find_event(target).await.unwrap().unwrap();
        let prepared = [MaybeResolvedEvent::Resolved(stale)];

        // The resolver prepared its fan-out while the event was intact. The
        // room and pinned cache then receive the deletion from sync.
        let redaction = f.redaction(target).into_event();
        let mut update = JoinedRoomUpdate::default();
        update.timeline.events.push(redaction);
        update.timeline.events.push(f.redaction(focus_only).into_event());
        caches.handle_joined_room_update(update).await.unwrap();

        pinned.replace_in_memory_utds(&prepared).await.unwrap();
        focus.replace_in_memory_utds(&prepared).await.unwrap();
        for timeline in [pinned.subscribe().await.unwrap().0, focus.events().await.unwrap()] {
            let event = timeline.iter().find(|event| event.event_id() == Some(target)).unwrap();
            assert!(event.raw().deserialize().unwrap().is_redacted());
        }
        let _ = pinned
            .state()
            .write()
            .await
            .unwrap()
            .reload(states::ReloadPreprocessing::None)
            .await
            .unwrap();
        let reloaded = pinned.subscribe().await.unwrap().0;
        let event = reloaded.iter().find(|event| event.event_id() == Some(target)).unwrap();
        assert!(event.raw().deserialize().unwrap().is_redacted());
        let from_focus = focus.events().await.unwrap();
        let event = from_focus.iter().find(|event| event.event_id() == Some(focus_only)).unwrap();
        assert!(event.raw().deserialize().unwrap().is_redacted());
        let state = caches.room.state().read().await.unwrap();
        let kept = state.store.find_event(room_id, target).await.unwrap().unwrap();
        assert!(kept.raw().deserialize().unwrap().is_redacted());
    }
    /// Changed for Dirac: a deletion learned elsewhere than the room's sync
    /// reaches the room cache, its store, the pinned and focused timelines,
    /// and one of which no cache holds a copy is kept as deleted after the
    /// deletion journal forgot it.
    #[async_test]
    async fn test_a_deletion_learned_elsewhere_reaches_every_cache_and_outlives_the_journal() {
        use crate::event_cache::persistence::record_deleted_without_copy;

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room_id = room_id!("!room:example.org");
        let target = event_id!("$deleted");
        let focus_only = event_id!("$focus-only");
        let absent = event_id!("$never-cached");
        let kept_id = event_id!("$kept");
        let f = EventFactory::new().room(room_id).sender(user_id!("@writer:example.org"));
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(f.room_pinned_events(vec![target.to_owned()]))
                    .add_timeline_event(f.text_msg("delete this").event_id(target))
                    .add_timeline_event(f.text_msg("keep this").event_id(kept_id)),
            )
            .await;
        server
            .mock_room_event_context()
            .match_event_id()
            .ok(RoomContextResponseTemplate::new(f.text_msg("delete this").event_id(target).into())
                .events_before(vec![f.text_msg("delete this too").event_id(focus_only).into()]))
            .mount()
            .await;
        let cache = client.event_cache().unwrap();
        let (focus, _) =
            cache.event_focused(room_id, target, EventFocusThreadMode::Automatic, 1).await.unwrap();
        let caches = cache.inner.all_caches_for_room(room_id).await.unwrap();
        let pinned = caches.pinned_events().await.unwrap();
        let (initial, mut pinned_updates) = pinned.subscribe().await.unwrap();
        if initial.is_empty() {
            tokio::time::timeout(Duration::from_secs(2), pinned_updates.recv())
                .await
                .unwrap()
                .unwrap();
        }

        let (_, mut room_updates) = caches.room.subscribe().await.unwrap();

        cache
            .apply_known_redactions(
                room_id,
                &[target.to_owned(), focus_only.to_owned(), absent.to_owned()],
            )
            .await
            .unwrap();

        let redacted = |event: &Event| {
            event.raw().deserialize().unwrap().is_redacted()
                && !event.raw().json().get().contains("delete this")
        };
        let in_room = caches.room.find_event(target).await.unwrap().unwrap();
        assert!(redacted(&in_room));
        assert!(!redacted(&caches.room.find_event(kept_id).await.unwrap().unwrap()));
        assert_let!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(_)) =
                tokio::time::timeout(Duration::from_secs(2), room_updates.recv()).await.unwrap()
        );
        let pinned_now = pinned.subscribe().await.unwrap().0;
        assert!(redacted(pinned_now.iter().find(|e| e.event_id() == Some(target)).unwrap()));
        let focused_now = focus.events().await.unwrap();
        for id in [target, focus_only] {
            assert!(redacted(focused_now.iter().find(|e| e.event_id() == Some(id)).unwrap()));
        }
        {
            let state = caches.room.state().read().await.unwrap();
            let stored = state.store.find_event(room_id, target).await.unwrap().unwrap();
            assert!(redacted(&stored));
        }

        // The journal holds nothing of them: the record of the copies that
        // were not cached still refuses a write that would bring one back,
        // however many deletions without a copy come after.
        let later: Vec<OwnedEventId> =
            (0..10_001).map(|n| OwnedEventId::try_from(format!("$later-{n}")).unwrap()).collect();
        record_deleted_without_copy(&client, room_id, &later).await.unwrap();
        let mut state = caches.room.state().write().await.unwrap();
        for id in [absent, focus_only] {
            let echo = f.text_msg("back from an echo").event_id(id).into_event();
            assert!(state.would_overwrite_redaction(&echo).await.unwrap(), "{id}");
        }
        let other = f.text_msg("a new message").event_id(event_id!("$new")).into_event();
        assert!(!state.would_overwrite_redaction(&other).await.unwrap());
    }

    /// Changed for Dirac: a limited sync can bring the redacted copy of an
    /// event without its redaction; a focused timeline holding the original
    /// takes the redacted copy.
    #[async_test]
    async fn test_a_redacted_copy_from_sync_replaces_a_focused_copy() {
        use ruma::events::room::message::RedactedRoomMessageEventContent;

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room_id = room_id!("!room:example.org");
        let target = event_id!("$focused");
        let f = EventFactory::new().room(room_id).sender(user_id!("@writer:example.org"));
        server.sync_room(&client, JoinedRoomBuilder::new(room_id)).await;
        server
            .mock_room_event_context()
            .match_event_id()
            .ok(RoomContextResponseTemplate::new(
                f.text_msg("found by jumping to it").event_id(target).into(),
            ))
            .mount()
            .await;
        let cache = client.event_cache().unwrap();
        let (focus, _) =
            cache.event_focused(room_id, target, EventFocusThreadMode::Automatic, 1).await.unwrap();
        let caches = cache.inner.all_caches_for_room(room_id).await.unwrap();

        let mut update = JoinedRoomUpdate::default();
        update.timeline.limited = true;
        update.timeline.events.push(
            f.redacted(user_id!("@writer:example.org"), RedactedRoomMessageEventContent::new())
                .event_id(target)
                .into_event(),
        );
        caches.handle_joined_room_update(update).await.unwrap();

        let focused = focus.events().await.unwrap();
        let event = focused.iter().find(|e| e.event_id() == Some(target)).unwrap();
        assert!(event.raw().deserialize().unwrap().is_redacted());
        assert!(!event.raw().json().get().contains("found by jumping"));
    }

    /// Changed for Dirac: a thread write whose caller was cancelled runs on;
    /// a reload of the thread, after it was evicted as idle, waits for it, so
    /// that it holds every event and its next write fits with the store.
    #[async_test]
    async fn test_a_reloaded_thread_waits_for_a_write_left_running() {
        use futures_util::FutureExt as _;
        use matrix_sdk_base::{
            RoomState,
            event_cache::store::{EventCacheStoreLockGuard, EventCacheStoreLockState},
            sync::RoomUpdates,
        };

        let client = crate::test_utils::logged_in_client(None).await;
        let room_id = room_id!("!threads:saucisse.bzh");
        client.base_client().get_or_create_room(room_id, RoomState::Joined);
        let event_cache = client.event_cache().unwrap();
        let f = EventFactory::new().room(room_id).sender(user_id!("@alice:saucisse.bzh"));

        let sync = |events: Vec<matrix_sdk_base::event_cache::Event>| {
            let mut updates = RoomUpdates::default();
            updates.joined.insert(
                room_id.to_owned(),
                JoinedRoomUpdate {
                    timeline: Timeline { events, ..Default::default() },
                    ..Default::default()
                },
            );
            updates
        };

        let root = event_id!("$root");
        let (first, cancelled, last) =
            (event_id!("$first"), event_id!("$cancelled"), event_id!("$last"));
        event_cache
            .inner
            .handle_room_updates(sync(vec![
                f.text_msg("root").event_id(root).into(),
                f.text_msg("first").in_thread(root, root).event_id(first).into(),
            ]))
            .await
            .unwrap();

        // A write to the thread starts, and its caller stops waiting for it.
        let (thread, drop_handles) = event_cache.thread(room_id, root).await.unwrap();
        let timeline = Timeline {
            events: vec![f.text_msg("cancelled").in_thread(root, first).event_id(cancelled).into()],
            ..Default::default()
        };
        let caller = thread.handle_joined_room_update(timeline, MaybeReceiptEventContent::none());
        assert!(caller.now_or_never().is_none(), "the write should still be running");
        drop(thread);
        drop(drop_handles);

        let store = match client.event_cache_store().lock().await.unwrap() {
            EventCacheStoreLockState::Clean(guard) | EventCacheStoreLockState::Dirty(guard) => {
                guard
            }
        };
        assert!(
            EventCacheStoreLockGuard::pending_writes(&store).settled().now_or_never().is_none(),
            "the write of the cancelled caller should still be pending"
        );
        drop(store);

        // More threads open than the idle cap keeps: the thread is evicted.
        let others = [
            event_id!("$t1"),
            event_id!("$t2"),
            event_id!("$t3"),
            event_id!("$t4"),
            event_id!("$t5"),
        ];
        for other in others {
            event_cache.thread(room_id, other).await.unwrap();
        }
        {
            let caches = event_cache.inner.all_caches_for_room(room_id).await.unwrap();
            assert!(
                !caches.threads.read().await.contains_key(root),
                "the thread should be evicted"
            );
        }

        // Opened again, it holds every event the store got.
        let (thread, _drop_handles) = event_cache.thread(room_id, root).await.unwrap();
        let (events, _subscriber) = thread.subscribe().await.unwrap();
        for id in [first, cancelled] {
            assert!(events.iter().any(|event| event.event_id() == Some(id)), "{id} is missing");
        }

        // And the next sync writes to it.
        event_cache
            .inner
            .handle_room_updates(sync(vec![
                f.text_msg("last").in_thread(root, cancelled).event_id(last).into(),
            ]))
            .await
            .unwrap();
        let (events, _subscriber) = thread.subscribe().await.unwrap();
        for id in [first, cancelled, last] {
            let count =
                events.iter().filter(|event| event.event_id().as_deref() == Some(id)).count();
            assert_eq!(count, 1, "{id} should be there once");
        }
    }
}
