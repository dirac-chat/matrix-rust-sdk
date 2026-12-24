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

pub mod pagination;
mod state;
mod updates;

use std::{collections::BTreeMap, fmt, sync::Arc};

use eyeball::SharedObservable;
use matrix_sdk_base::{
    deserialized_responses::{AmbiguityChange, ThreadSummary},
    event_cache::{Event, thread::ThreadInfo},
    sync::Timeline,
};
use ruma::{
    EventId, OwnedEventId, OwnedMxcUri, OwnedRoomId, OwnedUserId, RoomId,
    events::{AnyRoomAccountDataEvent, relation::RelationType},
    serde::Raw,
};
use tokio::sync::{Notify, mpsc};
use tracing::{instrument, trace, warn};

use self::pagination::RoomPagination;
pub use self::{
    state::RoomEventCacheState,
    updates::{
        LinkedChunkUpdateSender, RoomEventCacheGapFilled, RoomEventCacheGenericUpdate,
        RoomEventCacheLinkedChunkUpdate, RoomEventCacheUpdate, RoomEventCacheUpdateSender,
    },
};
use super::{
    super::{
        EventsOrigin, Result,
        states::{CacheStateLock, StateLockWriteGuard, selectors::RoomStateSelector},
    },
    TimelineVectorDiffs,
    event_linked_chunk::{InnerGap, sort_positions_descending},
    pagination::SharedPaginationStatus,
    read_receipts::MaybeReceiptEventContent,
    subscriber::{AutoShrinkMessage, EventCacheHold, Subscriber},
};
use crate::room::WeakRoom;

/// The outcome of [`RoomEventCache::rfind_map_event_until_gap_by`].
#[derive(Debug)]
pub(crate) enum RFindMapOutcome<O> {
    /// An event matched the predicate.
    Found(O),

    /// No event matched before a gap: there may be more events to fetch.
    ReachedGap,

    /// No event matched, all the way to the start of the room.
    ReachedStart,

    /// No event matched within the maximum number of stored chunks to read.
    ReachedLimit,
}

/// A subset of an event cache, for a room.
///
/// Cloning is shallow, and thus is cheap to do.
#[derive(Clone)]
pub struct RoomEventCache {
    inner: Arc<RoomEventCacheInner>,
}

impl fmt::Debug for RoomEventCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomEventCache").finish_non_exhaustive()
    }
}

impl RoomEventCache {
    /// Create a new [`RoomEventCache`] using the given room and store.
    pub(super) fn new(
        room_id: OwnedRoomId,
        weak_room: WeakRoom,
        own_user_id: OwnedUserId,
        state: CacheStateLock<RoomStateSelector>,
        shared_pagination_status: SharedObservable<SharedPaginationStatus>,
        auto_shrink_sender: mpsc::Sender<AutoShrinkMessage>,
        update_sender: RoomEventCacheUpdateSender,
    ) -> Self {
        Self {
            inner: Arc::new(RoomEventCacheInner {
                room_id,
                weak_room,
                own_user_id,
                state,
                update_sender,
                pagination_batch_token_notifier: Notify::new(),
                auto_shrink_sender,
                shared_pagination_status,
            }),
        }
    }

    /// Get the room ID for this [`RoomEventCache`].
    pub fn room_id(&self) -> &RoomId {
        &self.inner.room_id
    }

    /// Get the owner of this [`RoomEventCache`].
    pub(super) fn own_user_id(&self) -> &OwnedUserId {
        &self.inner.own_user_id
    }

    /// Get the weak room of this [`RoomEventCache`].
    pub(super) fn weak_room(&self) -> &WeakRoom {
        &self.inner.weak_room
    }

    /// Read all current events.
    ///
    /// Use [`RoomEventCache::subscribe`] to get all current events, plus a
    /// subscriber.
    pub async fn events(&self) -> Result<Vec<Event>> {
        let state = self.inner.state.read().await?;

        Ok(state.room_linked_chunk().events().map(|(_position, item)| item.clone()).collect())
    }

    /// Subscribe to this room updates, after getting the initial list of
    /// events.
    ///
    /// Use [`RoomEventCache::events`] to get all current events without the
    /// subscriber. Creating, and especially dropping, a [`Subscriber`] isn't
    /// free, as it triggers side-effects.
    pub async fn subscribe(&self) -> Result<(Vec<Event>, Subscriber<RoomEventCacheUpdate>)> {
        let state = self.inner.state.read().await?;
        let events =
            state.room_linked_chunk().events().map(|(_position, item)| item.clone()).collect();

        let subscribers_handle = state.subscribers_handle();

        let subscriber = Subscriber::new(
            self.inner.update_sender.new_room_receiver(),
            AutoShrinkMessage::Room { room_id: self.inner.room_id.clone() },
            self.inner.auto_shrink_sender.clone(),
            subscribers_handle,
        );

        trace!("added a room event cache subscriber; new count: {}", subscribers_handle.count());

        Ok((events, subscriber))
    }

    /// Changed for Dirac: hold the room's loaded events while the returned
    /// value lives, for a room that is shown.
    ///
    /// A sync with a gap (a `limited` timeline with a previous-batch token)
    /// normally unloads every chunk but the last, which observers see as a
    /// clear followed by the newest events. While the room is held, the loaded
    /// events stay where they are instead, the gap is kept between them and
    /// the sync's events, and the holder fills it with
    /// [`RoomPagination::fill_gap_before`]. Once the last hold is gone, the
    /// next sync with a gap, or the last subscriber leaving, shrinks the room
    /// again.
    pub async fn hold(&self) -> Result<EventCacheHold> {
        let state = self.inner.state.read().await?;
        Ok(EventCacheHold::new(
            state.holds_handle().new_subscriber_handle(),
            AutoShrinkMessage::Room { room_id: self.inner.room_id.clone() },
            self.inner.auto_shrink_sender.clone(),
        ))
    }

    /// Changed for Dirac: whether the room is held, see
    /// [`RoomEventCache::hold`].
    pub(crate) async fn is_held(&self) -> Result<bool> {
        Ok(self.inner.state.read().await?.holds_handle().count() > 0)
    }

    /// Changed for Dirac: whether no external handle to this cache exists
    /// outside [`crate::event_cache::Caches`].
    #[cfg(not(target_family = "wasm"))]
    pub(in super::super) fn is_unreferenced(&self) -> bool {
        Arc::strong_count(&self.inner) == 1
    }

    /// Changed for Dirac: for a held room, after a change of the ignored
    /// users: the events of `senders` (newly ignored) go, from memory and from
    /// the store, in place; the others stay where they are. The room is
    /// cleared as every other room once the last hold is gone (see
    /// `EventCacheInner::apply_ignore_list_change`).
    pub(crate) async fn forget_senders(&self, senders: &[OwnedUserId]) -> Result<()> {
        let mut state = self.inner.state.write().await?;
        state.mark_stale_until_released();
        if senders.is_empty() {
            return Ok(());
        }
        let diffs = state.remove_events_of_senders(senders).await?;
        if !diffs.is_empty() {
            self.inner.update_sender.send(
                RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                    diffs,
                    origin: EventsOrigin::Cache,
                }),
                Some(RoomEventCacheGenericUpdate { room_id: self.inner.room_id.clone() }),
            );
        }
        Ok(())
    }

    /// Changed for Dirac: the gaps between the loaded events, oldest first,
    /// each with the events after it: what a held room shows as missing (see
    /// [`RoomEventCache::hold`]). A sync that leaves one after the newest
    /// event sends an update without diffs.
    pub async fn inner_gaps(&self) -> Result<Vec<InnerGap>> {
        let state = self.inner.state.read().await?;
        Ok(state.room_linked_chunk().inner_gaps())
    }

    /// Return a [`RoomPagination`] type useful for running back-pagination
    /// queries in the current room.
    pub fn pagination(&self) -> RoomPagination {
        RoomPagination::new(self.inner.clone())
    }

    /// Try to find a single event in this room, starting from the most recent
    /// event.
    ///
    /// The `predicate` receives the current event as its single argument.
    ///
    /// **Warning**! It looks into the loaded events from the in-memory linked
    /// chunk **only**. It doesn't look inside the storage.
    pub async fn rfind_map_event_in_memory_by<O, P>(&self, predicate: P) -> Result<Option<O>>
    where
        P: FnMut(&Event) -> Option<O>,
    {
        Ok(self.inner.state.read().await?.rfind_map_event_in_memory_by(predicate))
    }

    /// Changed for Dirac: search the recent room events in reverse, including
    /// stored chunks up to a gap or the supplied limit. This makes no requests
    /// to the homeserver and answers `None` when the cache cannot find a match.
    pub async fn rfind_map_event_in_cache_by<O, P>(
        &self,
        max_stored_chunks: usize,
        predicate: P,
    ) -> Result<Option<O>>
    where
        P: FnMut(&Event) -> Option<O>,
    {
        Ok(match self.rfind_map_event_until_gap_by(max_stored_chunks, predicate).await? {
            RFindMapOutcome::Found(value) => Some(value),
            _ => None,
        })
    }

    /// Try to find a single event in this room, starting from the most recent
    /// event, and carrying on in the storage until a gap or the start of the
    /// room.
    ///
    /// Contrary to [`Self::rfind_map_event_in_memory_by`], it also reads up to
    /// `max_stored_chunkds` stored chunks preceding the in-memory ones.
    pub(crate) async fn rfind_map_event_until_gap_by<O, P>(
        &self,
        max_stored_chunks: usize,
        predicate: P,
    ) -> Result<RFindMapOutcome<O>>
    where
        P: FnMut(&Event) -> Option<O>,
    {
        self.inner
            .state
            .read()
            .await?
            .rfind_map_event_until_gap_by(max_stored_chunks, predicate)
            .await
    }

    /// Try to find an event by ID in this room.
    ///
    /// It starts by looking into loaded events before looking inside the
    /// storage.
    pub async fn find_event(&self, event_id: &EventId) -> Result<Option<Event>> {
        Ok(self
            .inner
            .state
            .read()
            .await?
            .find_event(event_id)
            .await
            .ok()
            .flatten()
            .map(|(_loc, event)| event))
    }

    /// Changed for Dirac: whether the cache knows `event_id` deleted: it holds
    /// the event redacted, or its deletion was kept while no copy of it was
    /// held. A copy of the event found elsewhere (bundled with another event,
    /// kept from before) is then out of date.
    pub async fn knows_deleted(&self, event_id: &EventId) -> Result<bool> {
        use crate::event_cache::persistence::{cached_event_is_deleted, is_deleted_without_copy};

        // Unlike the best-effort public finder, an error here means that
        // a caller cannot yet decide whether the event has been deleted.
        let cached = self.inner.state.read().await?.find_event(event_id).await?;
        if cached.is_some_and(|(_, event)| cached_event_is_deleted(&event)) {
            return Ok(true);
        }
        let Some(room) = self.inner.weak_room.get() else { return Ok(false) };
        is_deleted_without_copy(&room.client(), room.room_id(), event_id).await
    }

    /// Changed for Dirac: whether the cache holds `event_id` in the room's
    /// timeline (in memory or in a stored chunk of it), and not only as an
    /// event kept on its own (a thread root's bundled latest reply, an event
    /// fetched by its ID). What came after an event of the timeline came with
    /// it, its edits included, gaps aside; an event kept on its own came
    /// alone.
    pub async fn holds_in_timeline(&self, event_id: &EventId) -> Result<bool> {
        let state = self.inner.state.read().await?;
        if state.room_linked_chunk().events().any(|(_, event)| event.event_id() == Some(event_id)) {
            return Ok(true);
        }
        Ok(!state
            .store
            .filter_duplicated_events(
                matrix_sdk_base::linked_chunk::LinkedChunkId::Room(self.room_id()),
                vec![event_id.to_owned()],
            )
            .await?
            .is_empty())
    }

    /// Changed for Dirac: use an event's current cached copy while preventing
    /// a concurrent cache write from changing it. The callback runs under the
    /// cache read lock and must not enter the cache again.
    pub async fn with_current_event<T>(
        &self,
        event_id: &EventId,
        use_event: impl FnOnce(Option<&Event>) -> T,
    ) -> Result<T> {
        let state = self.inner.state.read().await?;
        let current = state.find_event(event_id).await?;
        Ok(use_event(current.as_ref().map(|(_, event)| event)))
    }

    /// Try to find an event by ID in this room, along with its related events.
    ///
    /// You can filter which types of related events to retrieve using `filter`.
    /// `None` will retrieve related events of any type.
    ///
    /// The related events are sorted like this:
    ///
    /// - events saved out-of-band (with `RoomEventCache::save_events`) will be
    ///   located at the beginning of the array.
    /// - events present in the linked chunk (be it in memory or in the storage)
    ///   will be sorted according to their ordering in the linked chunk.
    pub async fn find_event_with_relations(
        &self,
        event_id: &EventId,
        filter: Option<Vec<RelationType>>,
    ) -> Result<Option<(Event, Vec<Event>)>> {
        // Search in all loaded or stored events.
        Ok(self
            .inner
            .state
            .read()
            .await?
            .find_event_with_relations(event_id, filter)
            .await
            .ok()
            .flatten())
    }

    /// Try to find the related events for an event by ID in this room.
    ///
    /// You can filter which types of related events to retrieve using `filter`.
    /// `None` will retrieve related events of any type.
    ///
    /// The related events are sorted like this:
    ///
    /// - events saved out-of-band (with `RoomEventCache::save_events`) will be
    ///   located at the beginning of the array.
    /// - events present in the linked chunk (be it in memory or in the storage)
    ///   will be sorted according to their ordering in the linked chunk.
    pub async fn find_event_relations(
        &self,
        event_id: &EventId,
        filter: Option<Vec<RelationType>>,
    ) -> Result<Vec<Event>> {
        // Search in all loaded or stored events.
        self.inner.state.read().await?.find_event_relations(event_id, filter.clone()).await
    }

    /// Return a reference to the state.
    pub(in super::super) fn state(&self) -> &CacheStateLock<RoomStateSelector> {
        &self.inner.state
    }

    /// Handle an update from a joined room.
    ///
    /// Changed for Dirac: returns the token of the gap the sync left, if any.
    /// `goes_on_from` is that of the update.
    #[instrument(skip_all, fields(room_id = %self.room_id()))]
    pub(super) async fn handle_joined_room_update(
        &self,
        goes_on_from: Option<OwnedEventId>,
        timeline: Timeline,
        read_receipts: MaybeReceiptEventContent,
        account_data: Vec<Raw<AnyRoomAccountDataEvent>>,
        ambiguity_changes: BTreeMap<OwnedEventId, AmbiguityChange>,
        avatar_changes: Option<BTreeMap<OwnedUserId, Option<OwnedMxcUri>>>,
    ) -> Result<Option<String>> {
        let new_gap = self
            .inner
            .handle_timeline(
                goes_on_from,
                timeline,
                read_receipts,
                ambiguity_changes,
                avatar_changes,
            )
            .await?;
        self.inner.handle_account_data(account_data);

        Ok(new_gap)
    }

    /// Handle an update from a left room.
    ///
    /// Changed for Dirac: returns the token of the gap the sync left, if any.
    #[instrument(skip_all, fields(room_id = %self.room_id()))]
    pub(super) async fn handle_left_room_update(
        &self,
        timeline: Timeline,
        ambiguity_changes: BTreeMap<OwnedEventId, AmbiguityChange>,
    ) -> Result<Option<String>> {
        self.inner
            .handle_timeline(
                None,
                timeline,
                MaybeReceiptEventContent::none(),
                ambiguity_changes,
                None,
            )
            .await
    }

    /// Changed for Dirac: stores what is known of a thread nothing is stored
    /// of, with the caches locked: a thread being loaded stores its own.
    /// Returns whether it did.
    pub(in super::super) async fn keep_new_thread_info(
        &self,
        thread_id: &EventId,
        info: &ThreadInfo,
    ) -> Result<bool> {
        let state = self.inner.state.write().await?;
        let room_id = self.room_id();
        if state.store.load_thread_info(room_id, thread_id, false).await?.is_some() {
            return Ok(false);
        }
        state.store.update_thread_info(room_id, thread_id, info).await?;
        Ok(true)
    }

    pub(in super::super) fn update_thread_summary(
        &self,
        thread_id: &EventId,
        new_thread_summary: ThreadSummary,
    ) -> Result<()> {
        // Nothing to do here apart of sending an update. The `ThreadSummary` is
        // stored inside `ThreadInfo` already, this cache doesn't need
        // to hold it.
        self.inner.update_sender.send(
            RoomEventCacheUpdate::UpdateThreadSummary {
                thread_root: thread_id.to_owned(),
                thread_summary: new_thread_summary,
            },
            Some(RoomEventCacheGenericUpdate { room_id: self.inner.room_id.clone() }),
        );

        Ok(())
    }

    /// Get a reference to the [`RoomEventCacheUpdateSender`].
    pub(in super::super) fn update_sender(&self) -> &RoomEventCacheUpdateSender {
        &self.inner.update_sender
    }

    /// Handle a single event from the `SendQueue`.
    pub(crate) async fn insert_sent_event_from_send_queue(&self, event: Event) -> Result<()> {
        self.inner.insert_sent_event_from_send_queue(event).await
    }

    /// Return a nice debug string (a vector of lines) for the linked chunk of
    /// events for this room.
    pub async fn debug_string(&self) -> Vec<String> {
        match self.inner.state.read().await {
            Ok(read_guard) => read_guard.room_linked_chunk().debug_string(),
            Err(err) => {
                warn!(?err, "Failed to obtain the read guard for the `RoomEventCache`");

                vec![]
            }
        }
    }
}

/// The (non-cloneable) details of the `RoomEventCache`.
pub(super) struct RoomEventCacheInner {
    /// The room id for this room.
    room_id: OwnedRoomId,

    weak_room: WeakRoom,

    /// The user's own user id.
    own_user_id: OwnedUserId,

    /// State for this room's cache.
    state: CacheStateLock<RoomStateSelector>,

    /// A notifier that we received a new pagination token.
    pagination_batch_token_notifier: Notify,

    shared_pagination_status: SharedObservable<SharedPaginationStatus>,

    /// Sender to the auto-shrink channel.
    ///
    /// See doc comment around [`EventCache::auto_shrink_linked_chunk_task`] for
    /// more details.
    auto_shrink_sender: mpsc::Sender<AutoShrinkMessage>,

    /// Update sender for this room.
    update_sender: RoomEventCacheUpdateSender,
}

impl RoomEventCacheInner {
    fn handle_account_data(&self, account_data: Vec<Raw<AnyRoomAccountDataEvent>>) {
        if account_data.is_empty() {
            return;
        }

        let mut handled_read_marker = false;

        trace!("Handling account data");

        for raw_event in account_data {
            match raw_event.deserialize() {
                Ok(AnyRoomAccountDataEvent::FullyRead(ev)) => {
                    // If duplicated, do not forward read marker multiple times
                    // to avoid clutter the update channel.
                    if handled_read_marker {
                        continue;
                    }

                    handled_read_marker = true;

                    // Propagate to observers. (We ignore the error if there
                    // aren't any.)
                    self.update_sender.send(
                        RoomEventCacheUpdate::MoveReadMarkerTo { event_id: ev.content.event_id },
                        None,
                    );
                }

                Ok(_) => {
                    // We're not interested in other room account data updates,
                    // at this point.
                }

                Err(e) => {
                    let event_type = raw_event.get_field::<String>("type").ok().flatten();
                    warn!(event_type, "Failed to deserialize account data: {e}");
                }
            }
        }
    }

    /// Handle a [`Timeline`], i.e. new events received by a sync for this room.
    async fn handle_timeline(
        &self,
        goes_on_from: Option<OwnedEventId>,
        timeline: Timeline,
        read_receipts: MaybeReceiptEventContent,
        ambiguity_changes: BTreeMap<OwnedEventId, AmbiguityChange>,
        avatar_changes: Option<BTreeMap<OwnedUserId, Option<OwnedMxcUri>>>,
    ) -> Result<Option<String>> {
        self.handle_timeline_inner(
            self.state.write().await?,
            goes_on_from,
            timeline,
            read_receipts,
            ambiguity_changes,
            avatar_changes,
        )
        .await
    }

    /// Handle a single event from the `SendQueue`.
    ///
    /// The event is inserted if and only if the cache is not empty.
    async fn insert_sent_event_from_send_queue(&self, mut event: Event) -> Result<()> {
        event.waiting_on_remote_echo = true;

        let state = self.state.write().await?;

        // Insert the event if the room is not empty, otherwise it can break the
        // pagination logic when detecting the start of the timeline because no
        // gap can be inserted properly: it is impossible to compute a
        // `prev_batch` token here.
        if state.room_linked_chunk().events().next().is_some()
            && !state.would_overwrite_redaction(&event).await?
        {
            self.handle_timeline_inner(
                state,
                None,
                Timeline { limited: false, prev_batch: None, events: vec![event] },
                MaybeReceiptEventContent::none(),
                BTreeMap::new(),
                None,
            )
            .await?;
        }

        Ok(())
    }

    async fn handle_timeline_inner(
        &self,
        mut state: StateLockWriteGuard<'_, RoomEventCacheState>,
        goes_on_from: Option<OwnedEventId>,
        timeline: Timeline,
        read_receipts: MaybeReceiptEventContent,
        ambiguity_changes: BTreeMap<OwnedEventId, AmbiguityChange>,
        avatar_changes: Option<BTreeMap<OwnedUserId, Option<OwnedMxcUri>>>,
    ) -> Result<Option<String>> {
        if timeline.events.is_empty()
            && timeline.prev_batch.is_none()
            && read_receipts.is_none()
            && ambiguity_changes.is_empty()
            && avatar_changes.as_ref().is_none_or(|avatars| avatars.is_empty())
        {
            return Ok(None);
        }

        trace!("adding new events");

        // Changed for Dirac: a sync that skipped events and brought none leaves
        // a held room with a gap after its newest event, which no diff tells.
        let only_skipped = timeline.events.is_empty() && state.is_held();

        let (new_gap, timeline_event_diffs) =
            state.handle_sync(goes_on_from.as_deref(), timeline, &read_receipts).await?;

        // Now that all events have been added, we can trigger the
        // `pagination_token_notifier`.
        if new_gap.is_some() {
            self.pagination_batch_token_notifier.notify_one();
        }

        // The order matters here: first send the timeline event diffs, then
        // only the related events (members, etc.). Read receipts are broadcast
        // by `Caches::handle_joined_room_update`, after this.
        //
        // The diffs must be sent while the state lock is still held: the
        // indices they carry are only valid if no other change to the linked
        // chunk is sent before them.
        //
        // Changed for Dirac: sent without diffs when only a gap is new, for the
        // holder to fill it.
        if !timeline_event_diffs.is_empty() || (only_skipped && new_gap.is_some()) {
            state.update_sender.send(
                RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                    diffs: timeline_event_diffs,
                    origin: EventsOrigin::Sync,
                }),
                Some(RoomEventCacheGenericUpdate { room_id: self.room_id.clone() }),
            );
        }

        if !ambiguity_changes.is_empty() || avatar_changes.as_ref().is_some_and(|c| !c.is_empty()) {
            self.update_sender.send(
                RoomEventCacheUpdate::UpdateMembers { ambiguity_changes, avatar_changes },
                None,
            );
        }

        // Changed for Dirac: the threads miss nothing where no event was
        // skipped.
        Ok(new_gap.filter(|gap| gap.skipped_events).map(|gap| gap.token))
    }
}

#[cfg(test)]
mod tests {
    use matrix_sdk_base::{RoomState, event_cache::Event};
    use matrix_sdk_test::{TestRoom, User, async_test, event_factory::EventFactory};
    use ruma::{
        event_id,
        events::{relation::RelationType, room::message::RoomMessageEventContentWithoutRelation},
    };

    use crate::test_utils::client::MockClientBuilder;

    #[async_test]
    async fn test_find_event_by_id_with_edit_relation() {
        let original_id = event_id!("$original");
        let related_id = event_id!("$related");
        let room_id = TestRoom::Default;
        let f = EventFactory::new().room(room_id).sender(User::Default);

        assert_relations(
            room_id,
            f.text_msg("Original event").event_id(original_id).into(),
            f.text_msg("* An edited event")
                .edit(
                    original_id,
                    RoomMessageEventContentWithoutRelation::text_plain("And edited event"),
                )
                .event_id(related_id)
                .into(),
            f,
        )
        .await;
    }

    #[async_test]
    async fn test_find_event_by_id_with_thread_reply_relation() {
        let original_id = event_id!("$original");
        let related_id = event_id!("$related");
        let room_id = TestRoom::Default;
        let f = EventFactory::new().room(room_id).sender(User::Default);

        assert_relations(
            room_id,
            f.text_msg("Original event").event_id(original_id).into(),
            f.text_msg("A reply").in_thread(original_id, related_id).event_id(related_id).into(),
            f,
        )
        .await;
    }

    #[async_test]
    async fn test_find_event_by_id_with_reaction_relation() {
        let original_id = event_id!("$original");
        let related_id = event_id!("$related");
        let room_id = TestRoom::Default;
        let f = EventFactory::new().room(room_id).sender(User::Default);

        assert_relations(
            room_id,
            f.text_msg("Original event").event_id(original_id).into(),
            f.reaction(original_id, ":D").event_id(related_id).into(),
            f,
        )
        .await;
    }

    #[async_test]
    async fn test_find_event_by_id_with_poll_response_relation() {
        let original_id = event_id!("$original");
        let related_id = event_id!("$related");
        let room_id = TestRoom::Default;
        let f = EventFactory::new().room(room_id).sender(User::Default);

        assert_relations(
            room_id,
            f.poll_start("Poll start event", "A poll question", vec!["An answer"])
                .event_id(original_id)
                .into(),
            f.poll_response(vec!["1"], original_id).event_id(related_id).into(),
            f,
        )
        .await;
    }

    #[async_test]
    async fn test_find_event_by_id_with_poll_end_relation() {
        let original_id = event_id!("$original");
        let related_id = event_id!("$related");
        let room_id = TestRoom::Default;
        let f = EventFactory::new().room(room_id).sender(User::Default);

        assert_relations(
            room_id,
            f.poll_start("Poll start event", "A poll question", vec!["An answer"])
                .event_id(original_id)
                .into(),
            f.poll_end("Poll ended", original_id).event_id(related_id).into(),
            f,
        )
        .await;
    }

    #[async_test]
    async fn test_find_event_by_id_with_filtered_relationships() {
        let original_id = event_id!("$original");
        let related_id = event_id!("$related");
        let associated_related_id = event_id!("$recursive_related");
        let room_id = TestRoom::Default;
        let event_factory = EventFactory::new().room(room_id).sender(User::Default);

        let original_event = event_factory.text_msg("Original event").event_id(original_id).into();
        let related_event = event_factory
            .text_msg("* Edited event")
            .edit(original_id, RoomMessageEventContentWithoutRelation::text_plain("Edited event"))
            .event_id(related_id)
            .into();
        let associated_related_event =
            event_factory.reaction(related_id, "🤡").event_id(associated_related_id).into();

        let client = MockClientBuilder::new(None).build().await;

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        let (room_event_cache, _drop_handles) =
            client.event_cache().unwrap().room(room_id.into()).await.unwrap();

        {
            let mut state = room_event_cache.inner.state.write().await.unwrap();

            // Save the original event.
            state.save_events([original_event]).await.unwrap();

            // Save the related event.
            state.save_events([related_event]).await.unwrap();

            // Save the associated related event, which redacts the related
            // event.
            state.save_events([associated_related_event]).await.unwrap();
        }

        let filter = Some(vec![RelationType::Replacement]);
        let (event, related_events) = room_event_cache
            .find_event_with_relations(original_id, filter)
            .await
            .expect("Failed to find the event with relations")
            .expect("Event has no relation");
        // Fetched event is the right one.
        let cached_event_id = event.event_id().unwrap();
        assert_eq!(cached_event_id, original_id);

        // There's only the edit event (an edit event can't have its own edit
        // event).
        assert_eq!(related_events.len(), 1);

        let related_event_id = related_events[0].event_id().unwrap();
        assert_eq!(related_event_id, related_id);

        // Now we'll filter threads instead, there should be no related events
        let filter = Some(vec![RelationType::Thread]);
        let (event, related_events) = room_event_cache
            .find_event_with_relations(original_id, filter)
            .await
            .expect("Failed to find the event with relations")
            .expect("Event has no relation");

        // Fetched event is the right one.
        let cached_event_id = event.event_id().unwrap();
        assert_eq!(cached_event_id, original_id);
        // No Thread related events found
        assert!(related_events.is_empty());
    }

    #[async_test]
    async fn test_find_event_by_id_with_recursive_relation() {
        let original_id = event_id!("$original");
        let related_id = event_id!("$related");
        let associated_related_id = event_id!("$recursive_related");
        let room_id = TestRoom::Default;
        let event_factory = EventFactory::new().room(room_id).sender(User::Default);

        let original_event = event_factory.text_msg("Original event").event_id(original_id).into();
        let related_event = event_factory
            .text_msg("* Edited event")
            .edit(original_id, RoomMessageEventContentWithoutRelation::text_plain("Edited event"))
            .event_id(related_id)
            .into();
        let associated_related_event =
            event_factory.reaction(related_id, "👍").event_id(associated_related_id).into();

        let client = MockClientBuilder::new(None).build().await;

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        let (room_event_cache, _drop_handles) =
            client.event_cache().unwrap().room(room_id.into()).await.unwrap();

        {
            let mut state = room_event_cache.inner.state.write().await.unwrap();

            // Save the original event.
            state.save_events([original_event]).await.unwrap();

            // Save the related event.
            state.save_events([related_event]).await.unwrap();

            // Save the associated related event, which redacts the related
            // event.
            state.save_events([associated_related_event]).await.unwrap();
        }

        let (event, related_events) = room_event_cache
            .find_event_with_relations(original_id, None)
            .await
            .expect("Failed to find the event with relations")
            .expect("Event has no relation");
        // Fetched event is the right one.
        let cached_event_id = event.event_id().unwrap();
        assert_eq!(cached_event_id, original_id);

        // There are both the related id and the associatively related id
        assert_eq!(related_events.len(), 2);

        let related_event_id = related_events[0].event_id().unwrap();
        assert_eq!(related_event_id, related_id);
        let related_event_id = related_events[1].event_id().unwrap();
        assert_eq!(related_event_id, associated_related_id);
    }

    async fn assert_relations(
        room_id: TestRoom,
        original_event: Event,
        related_event: Event,
        event_factory: EventFactory,
    ) {
        let client = MockClientBuilder::new(None).build().await;

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        let (room_event_cache, _drop_handles) =
            client.event_cache().unwrap().room(room_id.into()).await.unwrap();

        let original_event_id = original_event.event_id().unwrap().to_owned();
        let related_id = related_event.event_id().unwrap().to_owned();

        {
            let mut state = room_event_cache.inner.state.write().await.unwrap();

            // Save the original event.
            state.save_events([original_event]).await.unwrap();

            // Save an unrelated event to check it's not in the related events
            // list.
            let unrelated_id = event_id!("$2");
            state
                .save_events([event_factory
                    .text_msg("An unrelated event")
                    .event_id(unrelated_id)
                    .into()])
                .await
                .unwrap();

            // Save the related event.
            state.save_events([related_event]).await.unwrap();
        }

        let (event, related_events) = room_event_cache
            .find_event_with_relations(&original_event_id, None)
            .await
            .expect("Failed to find the event with relations")
            .expect("Event has no relation");
        // Fetched event is the right one.
        let cached_event_id = event.event_id().unwrap();
        assert_eq!(cached_event_id, original_event_id);

        // There is only the actually related event in the related ones
        let related_event_id = related_events[0].event_id().unwrap();
        assert_eq!(related_event_id, related_id);
    }
}

#[cfg(all(test, not(target_family = "wasm")))] // This uses the cross-process lock, so needs time support.
mod timed_tests {
    use std::{ops::Not, sync::Arc};

    use assert_matches::assert_matches;
    use eyeball_im::VectorDiff;
    use futures_util::FutureExt;
    use matrix_sdk_base::{
        RoomState,
        event_cache::{
            Event, Gap,
            store::{ControlledMemoryStore, EventCacheStore as _, MemoryStore},
        },
        linked_chunk::{
            ChunkContent, ChunkIdentifier, LinkedChunkId, Position, Update,
            lazy_loader::from_all_chunks,
        },
        store::StoreConfig,
        sync::Timeline,
    };
    use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
    use matrix_sdk_test::{TestRoom, User, async_test, event_factory::EventFactory};
    use ruma::{
        EventId, event_id,
        events::{AnySyncMessageLikeEvent, AnySyncTimelineEvent},
        room_id,
        serde::Raw,
        user_id,
    };
    use serde_json::json;
    use strass::assert_let;
    use tokio::task::yield_now;

    use super::{
        super::{
            super::{TimelineVectorDiffs, states::ReloadPreprocessing},
            pagination::LoadMoreEventsBackwardsOutcome,
        },
        MaybeReceiptEventContent, RoomEventCache, RoomEventCacheGenericUpdate,
        RoomEventCacheUpdate,
    };
    use crate::{assert_let_timeout, test_utils::client::MockClientBuilder};

    #[async_test]
    async fn test_write_to_storage() {
        let room_id = TestRoom::Default;
        let event_id_0 = event_id!("$ev0");
        let f = EventFactory::new().room(room_id).sender(User::Default);

        let event_cache_store = Arc::new(MemoryStore::new());

        let client = MockClientBuilder::new(None)
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("hodor"))
                        .event_cache_store(event_cache_store.clone()),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        // Propagate an update for a message and a prev-batch token.
        let timeline = Timeline {
            limited: true,
            prev_batch: Some("raclette".to_owned()),
            events: vec![f.text_msg("hey yo").event_id(event_id_0).into_event()],
        };

        room_event_cache
            .handle_joined_room_update(
                None,
                timeline,
                MaybeReceiptEventContent::none(),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();

        // Just checking the generic update is correct.
        assert_matches!(
            generic_stream.recv().await,
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) => {
                assert_eq!(expected_room_id, room_id);
            }
        );
        assert!(generic_stream.is_empty());

        // Check the storage.
        let linked_chunk = from_all_chunks::<3, _, _>(
            event_cache_store.load_all_chunks(LinkedChunkId::Room(room_id.into())).await.unwrap(),
        )
        .unwrap()
        .unwrap();

        assert_eq!(linked_chunk.chunks().count(), 2);

        let mut chunks = linked_chunk.chunks();

        // We start with the gap.
        assert_matches!(chunks.next().unwrap().content(), ChunkContent::Gap(gap) => {
            assert_eq!(gap.token, "raclette");
        });

        // Then we have the stored event.
        assert_matches!(chunks.next().unwrap().content(), ChunkContent::Items(events) => {
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].event_id(), Some(event_id_0));
        });

        // That's all, folks!
        assert!(chunks.next().is_none());
    }

    #[async_test]
    async fn test_write_to_storage_strips_bundled_relations() {
        let room_id = TestRoom::Default;
        let f = EventFactory::new().room(room_id).sender(User::Default);

        let event_cache_store = Arc::new(MemoryStore::new());

        let client = MockClientBuilder::new(None)
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("hodor"))
                        .event_cache_store(event_cache_store.clone()),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        // Propagate an update for a message with bundled relations.
        let ev = f
            .text_msg("hey yo")
            .sender(User::Alice)
            .with_bundled_edit(f.text_msg("Hello, Kind Sir").sender(User::Alice))
            .into_event();

        let timeline = Timeline { limited: false, prev_batch: None, events: vec![ev] };

        room_event_cache
            .handle_joined_room_update(
                None,
                timeline,
                MaybeReceiptEventContent::none(),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();

        // Just checking the generic update is correct.
        assert_matches!(
            generic_stream.recv().await,
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) => {
                assert_eq!(expected_room_id, room_id);
            }
        );
        assert!(generic_stream.is_empty());

        // The in-memory linked chunk keeps the bundled relation.
        {
            let events = room_event_cache.events().await.unwrap();

            assert_eq!(events.len(), 1);

            let ev = events[0].raw().deserialize().unwrap();
            assert_let!(
                AnySyncTimelineEvent::MessageLike(AnySyncMessageLikeEvent::RoomMessage(msg)) = ev
            );

            let original = msg.as_original().unwrap();
            assert_eq!(original.content.body(), "hey yo");
            assert!(original.unsigned.relations.replace.is_some());
        }

        // The one in storage does not.
        let linked_chunk = from_all_chunks::<3, _, _>(
            event_cache_store.load_all_chunks(LinkedChunkId::Room(room_id.into())).await.unwrap(),
        )
        .unwrap()
        .unwrap();

        assert_eq!(linked_chunk.chunks().count(), 1);

        let mut chunks = linked_chunk.chunks();
        assert_matches!(chunks.next().unwrap().content(), ChunkContent::Items(events) => {
            assert_eq!(events.len(), 1);

            let ev = events[0].raw().deserialize().unwrap();
            assert_let!(AnySyncTimelineEvent::MessageLike(AnySyncMessageLikeEvent::RoomMessage(msg)) = ev);

            let original = msg.as_original().unwrap();
            assert_eq!(original.content.body(), "hey yo");
            assert!(original.unsigned.relations.replace.is_none());
        });

        // That's all, folks!
        assert!(chunks.next().is_none());
    }

    #[async_test]
    async fn test_clear() {
        let room_id = TestRoom::Default;
        let f = EventFactory::new().room(room_id).sender(User::Default);

        let event_id1 = event_id!("$1");
        let event_id2 = event_id!("$2");

        let ev1 = f.text_msg("hello world").event_id(event_id1).into_event();
        let ev2 = f.text_msg("how's it going").event_id(event_id2).into_event();

        // Prefill the store with some data.
        let event_cache_store = Arc::new(MemoryStore::new());
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    // An empty items chunk.
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    // A gap chunk.
                    Update::NewGapChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        // Chunk IDs aren't supposed to be ordered, so use a
                        // random value here.
                        new: ChunkIdentifier::new(42),
                        next: None,
                        gap: Gap { token: "comté".to_owned() },
                    },
                    // Another items chunk, non-empty this time.
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(42)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(1), 0),
                        items: vec![ev1.clone()],
                    },
                    // And another items chunk, non-empty again.
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(1)),
                        new: ChunkIdentifier::new(2),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(2), 0),
                        items: vec![ev2.clone()],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("hodor"))
                        .event_cache_store(event_cache_store.clone()),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        let (items, mut stream) = room_event_cache.subscribe().await.unwrap();
        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        // The room knows about all cached events.
        {
            assert!(room_event_cache.find_event(event_id1).await.unwrap().is_some());
            assert!(room_event_cache.find_event(event_id2).await.unwrap().is_some());
        }

        // But only part of events are loaded from the store
        {
            // The room must contain only one event because only one chunk has
            // been loaded.
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].event_id().unwrap(), event_id2);

            assert!(stream.is_empty());
        }

        // Let's load more chunks to load all events.
        {
            room_event_cache.pagination().run_backwards_once(20).await.unwrap();

            assert_let_timeout!(
                Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                    stream.recv()
            );
            assert_eq!(diffs.len(), 1);
            assert_matches!(&diffs[0], VectorDiff::Insert { index: 0, value: event } => {
                // Here you are `event_id1`!
                assert_eq!(event.event_id().unwrap(), event_id1);
            });

            assert!(stream.is_empty());

            assert_let_timeout!(
                Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) =
                    generic_stream.recv()
            );
            assert_eq!(room_id, expected_room_id);
            assert!(generic_stream.is_empty());
        }

        // After clearing,…
        event_cache.clear_all_rooms().await.unwrap();

        //… we get an update that the content has been cleared.
        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                stream.recv()
        );
        assert_eq!(diffs.len(), 1);
        assert_let!(VectorDiff::Clear = &diffs[0]);

        // … same with a generic update.
        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: received_room_id }) = generic_stream.recv()
        );
        assert_eq!(received_room_id, room_id);
        assert!(generic_stream.is_empty());

        // Events are forgotten by the event cache, after clearing a room.
        assert!(room_event_cache.find_event(event_id1).await.unwrap().is_none());

        // And their presence in a linked chunk is forgotten.
        let items = room_event_cache.events().await.unwrap();
        assert!(items.is_empty());

        // The event cache store is fully empty.
        assert!(
            event_cache_store
                .load_all_chunks(LinkedChunkId::Room(room_id.into()))
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[async_test]
    async fn test_load_from_storage() {
        let room_id = TestRoom::Default;
        let f = EventFactory::new().room(room_id).sender(User::Default);

        let event_id1 = event_id!("$1");
        let event_id2 = event_id!("$2");

        let ev1 = f.text_msg("hello world").sender(User::Alice).event_id(event_id1).into_event();
        let ev2 = f.text_msg("how's it going").sender(User::Bob).event_id(event_id2).into_event();

        // Prefill the store with some data.
        let event_cache_store = Arc::new(MemoryStore::new());
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    // An empty items chunk.
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    // A gap chunk.
                    Update::NewGapChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        // Chunk IDs aren't supposed to be ordered, so use a
                        // random value here.
                        new: ChunkIdentifier::new(42),
                        next: None,
                        gap: Gap { token: "cheddar".to_owned() },
                    },
                    // Another items chunk, non-empty this time.
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(42)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(1), 0),
                        items: vec![ev1.clone()],
                    },
                    // And another items chunk, non-empty again.
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(1)),
                        new: ChunkIdentifier::new(2),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(2), 0),
                        items: vec![ev2.clone()],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("hodor"))
                        .event_cache_store(event_cache_store.clone()),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        // Let's check whether the generic updates are received for the
        // initialisation.
        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        // The room event cache has been loaded. A generic update must have been
        // triggered.
        assert_matches!(
            generic_stream.recv().await,
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) => {
                assert_eq!(room_id, expected_room_id);
            }
        );
        assert!(generic_stream.is_empty());

        let (items, mut stream) = room_event_cache.subscribe().await.unwrap();

        // The initial items contain one event because only the last chunk is
        // loaded by default.
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].event_id().unwrap(), event_id2);
        assert!(stream.is_empty());

        // The event cache knows only all events though, even if they aren't
        // loaded.
        assert!(room_event_cache.find_event(event_id1).await.unwrap().is_some());
        assert!(room_event_cache.find_event(event_id2).await.unwrap().is_some());

        // Let's paginate to load more events.
        room_event_cache.pagination().run_backwards_once(20).await.unwrap();

        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                stream.recv()
        );
        assert_eq!(diffs.len(), 1);
        assert_matches!(&diffs[0], VectorDiff::Insert { index: 0, value: event } => {
            assert_eq!(event.event_id().unwrap(), event_id1);
        });

        assert!(stream.is_empty());

        // A generic update is triggered too.
        assert_matches!(
            generic_stream.recv().await,
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) => {
                assert_eq!(expected_room_id, room_id);
            }
        );
        assert!(generic_stream.is_empty());

        // A new update with one of these events leads to deduplication.
        let timeline = Timeline { limited: false, prev_batch: None, events: vec![ev2] };

        room_event_cache
            .handle_joined_room_update(
                None,
                timeline,
                MaybeReceiptEventContent::none(),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();

        // Just checking the generic update is correct. There is a duplicate
        // event, so no generic changes whatsoever!
        assert!(generic_stream.recv().now_or_never().is_none());

        // The stream doesn't report these changes _yet_. Use the items vector
        // given when subscribing, to check that the items correspond to their
        // new positions. The duplicated item is removed (so it's not the first
        // element anymore), and it's added to the back of the list.
        let items = room_event_cache.events().await.unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].event_id().unwrap(), event_id1);
        assert_eq!(items[1].event_id().unwrap(), event_id2);
    }

    /// Back-paginating goes past an empty chunk reloaded from the store, and
    /// keeps paginating afterwards.
    #[async_test]
    async fn test_paginate_past_empty_stored_chunk() {
        let room_id = TestRoom::Default;
        let f = EventFactory::new().room(room_id).sender(User::Default);

        // Prefill the store with an items chunk, an empty items chunk, and
        // another items chunk.
        let event_cache_store = Arc::new(MemoryStore::new());
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(0), 0),
                        items: vec![f.text_msg("hello").event_id(event_id!("$0")).into_event()],
                    },
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(1)),
                        new: ChunkIdentifier::new(2),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(2), 0),
                        items: vec![f.text_msg("world").event_id(event_id!("$1")).into_event()],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("hodor"))
                        .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;
        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        let (room_event_cache, _drop_handles) =
            client.event_cache().unwrap().room(room_id.into()).await.unwrap();
        let pagination = room_event_cache.pagination();

        // The pagination goes past the empty chunk, and loads the event before
        // it.
        let outcome = pagination.run_backwards_once(20).await.unwrap();
        assert_eq!(outcome.events.len(), 1);
        assert_eq!(outcome.events[0].event_id().unwrap(), event_id!("$0"));
        assert!(outcome.reached_start);

        // Paginating again still works, and there's nothing left to load.
        let outcome = pagination.run_backwards_once(20).await.unwrap();
        assert!(outcome.events.is_empty());
        assert!(outcome.reached_start);

        let events = room_event_cache.events().await.unwrap();
        assert_eq!(events.len(), 2);
    }

    #[async_test]
    async fn test_load_from_storage_resilient_to_failure() {
        let room_id = TestRoom::Default;

        let event = EventFactory::new()
            .room(room_id)
            .sender(User::Default)
            .text_msg("foo")
            .event_id(event_id!("$42"))
            .into_event();

        // Prefill the store with invalid data: two chunks that form a cycle.
        let event_cache_store = Arc::new(MemoryStore::new());
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(0), 0),
                        items: vec![event],
                    },
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        new: ChunkIdentifier::new(1),
                        next: Some(ChunkIdentifier::new(0)),
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("holder"))
                        .event_cache_store(event_cache_store.clone()),
                )
            })
            .build()
            .await;

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let event_cache = client.event_cache().unwrap();

        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        let items = room_event_cache.events().await.unwrap();

        // Because the persisted content was invalid, the room store is reset:
        // there are no events in the cache.
        assert!(items.is_empty());

        // Storage doesn't contain anything. It would also be valid that it
        // contains a single initial empty items chunk.
        let raw_chunks =
            event_cache_store.load_all_chunks(LinkedChunkId::Room(room_id.into())).await.unwrap();
        assert!(raw_chunks.is_empty());
    }

    async fn sync_events(room_event_cache: &RoomEventCache, events: Vec<Event>) {
        room_event_cache
            .handle_joined_room_update(
                None,
                Timeline { limited: false, prev_batch: None, events },
                MaybeReceiptEventContent::none(),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();
    }

    async fn event_ids(room_event_cache: &RoomEventCache) -> Vec<String> {
        let events = room_event_cache.events().await.unwrap();
        events.iter().map(|event| event.event_id().unwrap().to_string()).collect()
    }

    #[async_test]
    async fn test_sync_of_sent_events_keeps_them_in_place() {
        let room_id = TestRoom::Default;
        let client = MockClientBuilder::new(None).build().await;
        let own_user_id = client.user_id().unwrap().to_owned();

        let event_cache = client.event_cache().unwrap();
        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        let f = EventFactory::new().room(room_id);
        let ev_x = f.text_msg("x").sender(User::Alice).event_id(event_id!("$x")).into_event();
        let ev_a = f.text_msg("a").sender(&own_user_id).event_id(event_id!("$a")).into_event();
        let ev_b = f.text_msg("b").sender(&own_user_id).event_id(event_id!("$b")).into_event();

        sync_events(&room_event_cache, vec![ev_x]).await;

        // The send queue eagerly inserts our sent events.
        room_event_cache.insert_sent_event_from_send_queue(ev_a.clone()).await.unwrap();
        room_event_cache.insert_sent_event_from_send_queue(ev_b).await.unwrap();

        let (_, mut stream) = room_event_cache.subscribe().await.unwrap();

        // Sync lags behind, and only returns `$a`: it's replaced in place.
        sync_events(&room_event_cache, vec![ev_a]).await;

        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                stream.recv()
        );
        assert_eq!(diffs.len(), 1);
        assert_let!(VectorDiff::Set { index: 1, .. } = &diffs[0]);

        assert_eq!(event_ids(&room_event_cache).await, ["$x", "$a", "$b"]);
    }

    #[async_test]
    async fn test_sync_inserts_new_events_before_unsynced_sent_events() {
        let room_id = TestRoom::Default;
        let client = MockClientBuilder::new(None).build().await;
        let own_user_id = client.user_id().unwrap().to_owned();

        let event_cache = client.event_cache().unwrap();
        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        let f = EventFactory::new().room(room_id);
        let theirs = |id: &str| {
            f.text_msg(id).sender(User::Alice).event_id(EventId::parse(id).unwrap()).into_event()
        };
        let ours = |id: &str| {
            f.text_msg(id).sender(&own_user_id).event_id(EventId::parse(id).unwrap()).into_event()
        };

        sync_events(&room_event_cache, vec![theirs("$x")]).await;

        // The send queue eagerly inserts our sent events.
        room_event_cache.insert_sent_event_from_send_queue(ours("$a")).await.unwrap();

        // A new event sent right before `$a` goes before it.
        sync_events(&room_event_cache, vec![theirs("$m"), ours("$a")]).await;
        assert_eq!(event_ids(&room_event_cache).await, ["$x", "$m", "$a"]);

        for id in ["$b", "$d"] {
            room_event_cache.insert_sent_event_from_send_queue(ours(id)).await.unwrap();
        }

        // New events sent right before and after `$b` go before it and before
        // `$d`, not synced yet.
        sync_events(&room_event_cache, vec![theirs("$l"), ours("$b"), theirs("$c")]).await;
        assert_eq!(event_ids(&room_event_cache).await, ["$x", "$m", "$a", "$l", "$b", "$c", "$d"]);

        // `$d` is synced along with an event we already had, and new events go
        // to the back again.
        sync_events(&room_event_cache, vec![theirs("$c"), ours("$d")]).await;
        sync_events(&room_event_cache, vec![theirs("$o")]).await;
        assert_eq!(
            event_ids(&room_event_cache).await,
            ["$x", "$m", "$a", "$l", "$b", "$c", "$d", "$o"]
        );
    }

    #[async_test]
    async fn test_gappy_sync_ignores_unsynced_sent_events_before_the_gap() {
        let room_id = TestRoom::Default;
        let client = MockClientBuilder::new(None).build().await;
        let own_user_id = client.user_id().unwrap().to_owned();

        let event_cache = client.event_cache().unwrap();
        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        let f = EventFactory::new().room(room_id);
        let ev_x = f.text_msg("x").sender(User::Alice).event_id(event_id!("$x")).into_event();
        let ev_a = f.text_msg("a").sender(&own_user_id).event_id(event_id!("$a")).into_event();
        let ev_y = f.text_msg("y").sender(User::Alice).event_id(event_id!("$y")).into_event();
        let ev_w = f.text_msg("w").sender(User::Alice).event_id(event_id!("$w")).into_event();
        let ev_b = f.text_msg("b").sender(&own_user_id).event_id(event_id!("$b")).into_event();
        let ev_v = f.text_msg("v").sender(User::Alice).event_id(event_id!("$v")).into_event();
        let ev_u = f.text_msg("u").sender(User::Alice).event_id(event_id!("$u")).into_event();

        sync_events(&room_event_cache, vec![ev_x]).await;
        room_event_cache.insert_sent_event_from_send_queue(ev_a).await.unwrap();

        // A gappy sync never returns `$a`.
        room_event_cache
            .handle_joined_room_update(
                None,
                Timeline { limited: true, prev_batch: Some("gap".to_owned()), events: vec![ev_y] },
                MaybeReceiptEventContent::none(),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();

        // `$a` is before the gap: new events don't go before it anymore.
        sync_events(&room_event_cache, vec![ev_w]).await;
        assert_eq!(event_ids(&room_event_cache).await, ["$y", "$w"]);

        // The gappy sync skipped `$b` too, but its send response arrives after
        // it: sync never returns it either.
        room_event_cache.insert_sent_event_from_send_queue(ev_b).await.unwrap();

        // A sync built before the send response may miss `$b`, but the next one
        // would have returned it: new events go to the back again.
        sync_events(&room_event_cache, vec![ev_v]).await;
        sync_events(&room_event_cache, vec![ev_u]).await;
        assert_eq!(event_ids(&room_event_cache).await, ["$y", "$w", "$v", "$b", "$u"]);
    }

    /// Changed for Dirac: a limited sync that starts with a loaded event of
    /// someone else leaves no gap, and closes one after that event. What it
    /// brings goes before the events we sent that it does not return yet, and
    /// the one it returns stays in place.
    #[async_test]
    async fn test_limited_sync_that_joins_goes_before_unsynced_sent_events() {
        let room_id = TestRoom::Default;
        let client = MockClientBuilder::new(None).build().await;
        let own_user_id = client.user_id().unwrap().to_owned();

        let event_cache = client.event_cache().unwrap();
        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        let f = EventFactory::new().room(room_id);
        let theirs = |id: &str| {
            f.text_msg(id).sender(User::Alice).event_id(EventId::parse(id).unwrap()).into_event()
        };
        let ours = |id: &str| {
            f.text_msg(id).sender(&own_user_id).event_id(EventId::parse(id).unwrap()).into_event()
        };
        let limited = async |events: Vec<Event>| {
            room_event_cache
                .handle_joined_room_update(
                    None,
                    Timeline { limited: true, prev_batch: Some("gap".to_owned()), events },
                    MaybeReceiptEventContent::none(),
                    Default::default(),
                    Default::default(),
                    Default::default(),
                )
                .await
                .unwrap();
        };

        sync_events(&room_event_cache, vec![theirs("$x")]).await;
        for id in ["$a", "$b"] {
            room_event_cache.insert_sent_event_from_send_queue(ours(id)).await.unwrap();
        }

        // The sync started again: it repeats `$x`, and returns `$a` only.
        limited(vec![theirs("$x"), theirs("$m"), ours("$a")]).await;
        assert_eq!(event_ids(&room_event_cache).await, ["$x", "$m", "$a", "$b"]);
        let state = room_event_cache.inner.state.read().await.unwrap();
        assert!(state.room_linked_chunk().rchunks().all(|chunk| chunk.is_items()));
        drop(state);

        // The next one returns `$b`, after one more by someone else.
        limited(vec![theirs("$m"), ours("$a"), theirs("$n"), ours("$b"), theirs("$o")]).await;
        assert_eq!(event_ids(&room_event_cache).await, ["$x", "$m", "$a", "$n", "$b", "$o"]);
    }

    /// Added for Dirac: a limited timeline that starts with a loaded event
    /// leaves no gap, also where that is an own one, if one that came from a
    /// sync follows it there: someone else's, or the one the sync goes on
    /// from. An own event alone proves nothing: it may have been sent after
    /// events that are still unknown.
    #[async_test]
    async fn test_a_limited_sync_joins_the_events_it_repeats() {
        let own_user_id = MockClientBuilder::new(None).build().await.user_id().unwrap().to_owned();
        let event = |id: &str| {
            let f = EventFactory::new().room(TestRoom::Default);
            let message = f.text_msg(id).event_id(EventId::parse(id).unwrap());
            match id.starts_with("$own") {
                true => message.sender(&own_user_id).into_event(),
                false => message.sender(User::Alice).into_event(),
            }
        };

        // With a gap, whether newer events than the held ones may be missing.
        for (synced, sent, timeline, goes_on_from, leaves_gap, skipped) in [
            (vec!["$own1", "$a"], None, vec!["$own1", "$a", "$new"], None, false, false),
            (vec!["$a", "$own1", "$b"], None, vec!["$own1", "$b", "$new"], None, false, false),
            (vec!["$b", "$a"], None, vec!["$own0", "$a", "$new"], None, true, false),
            (vec!["$own1", "$own2"], None, vec!["$own1", "$own2", "$new"], None, true, true),
            (
                vec!["$own1", "$own2"],
                None,
                vec!["$own1", "$own2", "$new"],
                Some("$own2"),
                false,
                false,
            ),
            (vec!["$own1"], None, vec!["$own1", "$new"], Some("$own1"), false, false),
            (vec!["$own1"], None, vec!["$own0", "$own1", "$new"], Some("$own1"), true, false),
            (vec!["$a"], Some("$own1"), vec!["$own1", "$new"], None, true, true),
            (vec!["$a"], Some("$own1"), vec!["$own1", "$new"], Some("$own1"), true, true),
            (vec!["$a"], None, vec!["$b", "$new"], None, true, true),
        ] {
            let client = MockClientBuilder::new(None).build().await;
            let event_cache = client.event_cache().unwrap();
            let room_id = TestRoom::Default;
            client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
            let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();
            // The gap stays loaded.
            let _hold = room_event_cache.hold().await.unwrap();
            sync_events(&room_event_cache, synced.iter().map(|id| event(id)).collect()).await;
            if let Some(sent) = sent {
                room_event_cache.insert_sent_event_from_send_queue(event(sent)).await.unwrap();
            }

            let told = room_event_cache
                .handle_joined_room_update(
                    goes_on_from.map(|id: &str| EventId::parse(id).unwrap()),
                    Timeline {
                        limited: true,
                        prev_batch: Some("gap".to_owned()),
                        events: timeline.iter().map(|id| event(id)).collect(),
                    },
                    MaybeReceiptEventContent::none(),
                    Default::default(),
                    Default::default(),
                    Default::default(),
                )
                .await
                .unwrap();
            let what =
                format!("{synced:?}, sent {sent:?}, then {timeline:?} from {goes_on_from:?}");
            let state = room_event_cache.inner.state.read().await.unwrap();
            let has_gap = state.room_linked_chunk().rchunks().any(|chunk| chunk.is_gap());
            assert_eq!((has_gap, told.is_some()), (leaves_gap, skipped), "{what}");
        }
    }

    #[async_test]
    async fn test_reload_forgets_unsynced_sent_events() {
        let room_id = TestRoom::Default;
        let client = MockClientBuilder::new(None).build().await;
        let own_user_id = client.user_id().unwrap().to_owned();

        let event_cache = client.event_cache().unwrap();
        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        let f = EventFactory::new().room(room_id);
        let ev_x = f.text_msg("x").sender(User::Alice).event_id(event_id!("$x")).into_event();
        let ev_a = f.text_msg("a").sender(&own_user_id).event_id(event_id!("$a")).into_event();
        let ev_c = f.text_msg("c").sender(User::Alice).event_id(event_id!("$c")).into_event();

        sync_events(&room_event_cache, vec![ev_x.clone()]).await;
        room_event_cache.insert_sent_event_from_send_queue(ev_a.clone()).await.unwrap();

        // Everything is forgotten, and sync delivers `$a` again as a new event.
        let _ = room_event_cache
            .inner
            .state
            .write()
            .await
            .unwrap()
            .reload(ReloadPreprocessing::ForgetAll)
            .await
            .unwrap();
        sync_events(&room_event_cache, vec![ev_x, ev_a]).await;

        // `$a` isn't one of our unsynced sent events anymore: it stays in
        // place.
        sync_events(&room_event_cache, vec![ev_c]).await;
        assert_eq!(event_ids(&room_event_cache).await, ["$x", "$a", "$c"]);
    }

    #[async_test]
    async fn test_no_useless_gaps() {
        let room_id = TestRoom::Default;

        let client = MockClientBuilder::new(None).build().await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();
        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        let f = EventFactory::new().room(room_id).sender(User::Alice);

        // Propagate an update including a limited timeline with one message and
        // a prev-batch token.
        room_event_cache
            .handle_joined_room_update(
                None,
                Timeline {
                    limited: true,
                    prev_batch: Some("raclette".to_owned()),
                    events: vec![f.text_msg("hey yo").into_event()],
                },
                MaybeReceiptEventContent::none(),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();

        // Just checking the generic update is correct.
        assert_matches!(
            generic_stream.recv().await,
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) => {
                assert_eq!(expected_room_id, room_id);
            }
        );
        assert!(generic_stream.is_empty());

        {
            let state = room_event_cache.inner.state.read().await.unwrap();

            let mut num_gaps = 0;
            let mut num_events = 0;

            for c in state.room_linked_chunk().chunks() {
                match c.content() {
                    ChunkContent::Items(items) => num_events += items.len(),
                    ChunkContent::Gap(_) => num_gaps += 1,
                }
            }

            // The limited sync unloads the chunk, so it will appear as if there
            // are only the events.
            assert_eq!(num_gaps, 0);
            assert_eq!(num_events, 1);
        }

        // But if I manually reload more of the chunk, the gap will be present.
        assert_matches!(
            room_event_cache.pagination().load_more_events_backwards().await.unwrap(),
            LoadMoreEventsBackwardsOutcome::Gap { .. }
        );

        {
            let state = room_event_cache.inner.state.read().await.unwrap();

            let mut num_gaps = 0;
            let mut num_events = 0;

            for c in state.room_linked_chunk().chunks() {
                match c.content() {
                    ChunkContent::Items(items) => num_events += items.len(),
                    ChunkContent::Gap(_) => num_gaps += 1,
                }
            }

            // The gap must have been stored.
            assert_eq!(num_gaps, 1);
            assert_eq!(num_events, 1);
        }

        // Now, propagate an update for another message, but the timeline isn't
        // limited this time.
        room_event_cache
            .handle_joined_room_update(
                None,
                Timeline {
                    limited: false,
                    prev_batch: Some("fondue".to_owned()),
                    events: vec![f.text_msg("sup").into_event()],
                },
                MaybeReceiptEventContent::none(),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();

        // Just checking the generic update is correct.
        assert_matches!(
            generic_stream.recv().await,
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) => {
                assert_eq!(expected_room_id, room_id);
            }
        );
        assert!(generic_stream.is_empty());

        {
            let state = room_event_cache.inner.state.read().await.unwrap();

            let mut num_gaps = 0;
            let mut num_events = 0;

            for c in state.room_linked_chunk().chunks() {
                match c.content() {
                    ChunkContent::Items(items) => num_events += items.len(),
                    ChunkContent::Gap(gap) => {
                        assert_eq!(gap.token, "raclette");
                        num_gaps += 1;
                    }
                }
            }

            // There's only the previous gap, no new ones.
            assert_eq!(num_gaps, 1);
            assert_eq!(num_events, 2);
        }
    }

    #[async_test]
    async fn test_shrink_to_last_chunk() {
        let room_id = TestRoom::Default;

        let f = EventFactory::new().room(room_id);

        let evid1 = event_id!("$1");
        let evid2 = event_id!("$2");

        let ev1 = f.text_msg("hello world").sender(User::Alice).event_id(evid1).into_event();
        let ev2 = f.text_msg("howdy").sender(User::Bob).event_id(evid2).into_event();

        // Fill the event cache store with an initial linked chunk with 2 events
        // chunks.
        let event_cache_store = MemoryStore::new();
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(0), 0),
                        items: vec![ev1],
                    },
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(1), 0),
                        items: vec![ev2],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(move |builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                        holder_name: "foo".to_owned(),
                    })
                    .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        // Sanity check: lazily loaded, so only includes one item at start.
        let (events, mut stream) = room_event_cache.subscribe().await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_id(), Some(evid2));
        assert!(stream.is_empty());

        // Changed for Dirac: the earlier event can be placed against the
        // newer one without loading it into the in-memory timeline.
        let mut saw_newer = false;
        assert_eq!(
            room_event_cache
                .rfind_map_event_in_cache_by(1, |event| {
                    let id = event.event_id()?;
                    saw_newer |= id == evid2;
                    (id == evid1).then_some(saw_newer)
                })
                .await
                .unwrap(),
            Some(true),
        );

        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        // Force loading the full linked chunk by back-paginating.
        let outcome = room_event_cache.pagination().run_backwards_once(20).await.unwrap();
        assert_eq!(outcome.events.len(), 1);
        assert_eq!(outcome.events[0].event_id(), Some(evid1));
        assert!(outcome.reached_start);

        // We also get an update about the loading from the store.
        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                stream.recv()
        );
        assert_eq!(diffs.len(), 1);
        assert_matches!(&diffs[0], VectorDiff::Insert { index: 0, value } => {
            assert_eq!(value.event_id(), Some(evid1));
        });

        assert!(stream.is_empty());

        // Same for the generic update.
        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) = generic_stream.recv()
        );
        assert_eq!(expected_room_id, room_id);
        assert!(generic_stream.is_empty());

        // Shrink the linked chunk to the last chunk.
        room_event_cache
            .inner
            .state
            .reload_no_preprocessing()
            .await
            .expect("shrinking should succeed");

        // We receive updates about the changes to the linked chunk.
        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                stream.recv()
        );
        assert_eq!(diffs.len(), 2);
        assert_matches!(&diffs[0], VectorDiff::Clear);
        assert_matches!(&diffs[1], VectorDiff::Append { values} => {
            assert_eq!(values.len(), 1);
            assert_eq!(values[0].event_id(), Some(evid2));
        });

        assert!(stream.is_empty());

        // A generic update has been received.
        assert_let_timeout!(Ok(RoomEventCacheGenericUpdate { .. }) = generic_stream.recv());
        assert!(generic_stream.is_empty());

        // When reading the events, we do get only the last one.
        let events = room_event_cache.events().await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_id(), Some(evid2));

        // But if we back-paginate, we don't need access to network to find out
        // about the previous event.
        let outcome = room_event_cache.pagination().run_backwards_once(20).await.unwrap();
        assert_eq!(outcome.events.len(), 1);
        assert_eq!(outcome.events[0].event_id(), Some(evid1));
        assert!(outcome.reached_start);
    }

    #[async_test]
    async fn test_shrink_when_loading_the_last_chunk_fails() {
        let room_id = TestRoom::Default;

        let f = EventFactory::new().room(room_id);

        let ev1 =
            f.text_msg("hello world").sender(User::Alice).event_id(event_id!("$1")).into_event();
        let ev2 = f.text_msg("howdy").sender(User::Bob).event_id(event_id!("$2")).into_event();

        // Fill the event cache store with an initial linked chunk with 2 events
        // chunks.
        let event_cache_store = ControlledMemoryStore::new();
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(0), 0),
                        items: vec![ev1],
                    },
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(1), 0),
                        items: vec![ev2],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder({
                let event_cache_store = event_cache_store.clone();

                move |builder| {
                    builder.store_config(
                        StoreConfig::new(CrossProcessLockConfig::multi_process("hodor"))
                            .event_cache_store(event_cache_store),
                    )
                }
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        let events = room_event_cache.events().await.unwrap();
        assert_eq!(events.len(), 1);

        // Shrink while loading the last chunk fails: the chunks' metadata are
        // loaded, but the storage is then cleared.
        event_cache_store.fail_next_last_chunk_load();
        room_event_cache
            .inner
            .state
            .reload_no_preprocessing()
            .await
            .expect("shrinking should succeed");

        // Reading the events lazily creates a new first chunk.
        assert!(room_event_cache.events().await.unwrap().is_empty());

        event_cache_store.stop_failing_next_last_chunk_load();

        // Shrinking again must not panic: the order tracker must not have kept
        // the metadata of the chunks that have been cleared.
        room_event_cache
            .inner
            .state
            .reload_no_preprocessing()
            .await
            .expect("shrinking should succeed");

        assert!(room_event_cache.events().await.unwrap().is_empty());
    }

    #[async_test]
    async fn test_a_room_without_chunks_does_not_load_its_last_chunk() {
        let room_id = room_id!("!galette:saucisse.bzh");

        // The store holds no chunk of the room. Loading its last chunk would
        // fail, and so would clearing the room after that failure.
        let event_cache_store = ControlledMemoryStore::new();
        event_cache_store.fail_next_last_chunk_load();
        event_cache_store.fail_writes();

        let client = MockClientBuilder::new(None)
            .on_builder({
                let event_cache_store = event_cache_store.clone();

                move |builder| {
                    builder
                        .store_config(
                            StoreConfig::new(CrossProcessLockConfig::multi_process("hodor"))
                                .event_cache_store(event_cache_store),
                        )
                        .exclusive_store_access(true)
                }
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id, RoomState::Joined);

        // The chunks' metadata say there is none, and no other client writes
        // the store: the last chunk is not loaded.
        let (room_event_cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
        assert!(room_event_cache.events().await.unwrap().is_empty());
    }

    #[async_test]
    async fn test_room_ordering() {
        let room_id = TestRoom::Default;

        let f = EventFactory::new().room(room_id).sender(User::Alice);

        let evid1 = event_id!("$1");
        let evid2 = event_id!("$2");
        let evid3 = event_id!("$3");

        let ev1 = f.text_msg("hello world").event_id(evid1).into_event();
        let ev2 = f.text_msg("howdy").sender(User::Bob).event_id(evid2).into_event();
        // Changed for Dirac: sent by the own user, so that the limited sync
        // below that starts with it still has a gap (an own event may have
        // come from the send queue, see `handle_sync`).
        let ev3 = f.text_msg("yo").sender(User::Default).event_id(evid3).into_event();

        // Fill the event cache store with an initial linked chunk with 2 events
        // chunks.
        let event_cache_store = MemoryStore::new();
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(0), 0),
                        items: vec![ev1, ev2],
                    },
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(1), 0),
                        items: vec![ev3.clone()],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(move |builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                        holder_name: "foo".to_owned(),
                    })
                    .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let event_cache = client.event_cache().unwrap();

        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        // Initially, the linked chunk only contains the last chunk, so only ev3
        // is loaded.
        {
            let state = room_event_cache.inner.state.read().await.unwrap();
            let room_linked_chunk = state.room_linked_chunk();

            // But we can get the order of ev1.
            assert_eq!(
                room_linked_chunk.event_order(Position::new(ChunkIdentifier::new(0), 0)),
                Some(0)
            );

            // And that of ev2 as well.
            assert_eq!(
                room_linked_chunk.event_order(Position::new(ChunkIdentifier::new(0), 1)),
                Some(1)
            );

            // ev3, which is loaded, also has a known ordering.
            let mut events = room_linked_chunk.events();
            let (pos, ev) = events.next().unwrap();
            assert_eq!(pos, Position::new(ChunkIdentifier::new(1), 0));
            assert_eq!(ev.event_id(), Some(evid3));
            assert_eq!(room_linked_chunk.event_order(pos), Some(2));

            // No other loaded events.
            assert!(events.next().is_none());
        }

        // Force loading the full linked chunk by back-paginating.
        let outcome = room_event_cache.pagination().run_backwards_once(20).await.unwrap();
        assert!(outcome.reached_start);

        // All events are now loaded, so their order is precisely their
        // enumerated index in a linear iteration.
        {
            let state = room_event_cache.inner.state.read().await.unwrap();
            let room_linked_chunk = state.room_linked_chunk();

            for (i, (pos, _)) in room_linked_chunk.events().enumerate() {
                assert_eq!(room_linked_chunk.event_order(pos), Some(i));
            }
        }

        // Handle a gappy sync with two events (including one duplicate, so
        // deduplication kicks in), so that the linked chunk is shrunk to the
        // last chunk, and that the linked chunk only contains the last two
        // events.
        let evid4 = event_id!("$4");
        room_event_cache
            .handle_joined_room_update(
                None,
                Timeline {
                    limited: true,
                    prev_batch: Some("fondue".to_owned()),
                    events: vec![ev3, f.text_msg("sup").event_id(evid4).into_event()],
                },
                MaybeReceiptEventContent::none(),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();

        {
            let state = room_event_cache.inner.state.read().await.unwrap();
            let room_linked_chunk = state.room_linked_chunk();

            // After the shrink, only evid3 and evid4 are loaded.
            let mut events = room_linked_chunk.events();

            let (pos, ev) = events.next().unwrap();
            assert_eq!(ev.event_id(), Some(evid3));
            assert_eq!(room_linked_chunk.event_order(pos), Some(2));

            let (pos, ev) = events.next().unwrap();
            assert_eq!(ev.event_id(), Some(evid4));
            assert_eq!(room_linked_chunk.event_order(pos), Some(3));

            // No other loaded events.
            assert!(events.next().is_none());

            // But we can still get the order of previous events.
            assert_eq!(
                room_linked_chunk.event_order(Position::new(ChunkIdentifier::new(0), 0)),
                Some(0)
            );
            assert_eq!(
                room_linked_chunk.event_order(Position::new(ChunkIdentifier::new(0), 1)),
                Some(1)
            );

            // ev3 doesn't have an order with its previous position, since it's
            // been deduplicated.
            assert_eq!(
                room_linked_chunk.event_order(Position::new(ChunkIdentifier::new(1), 0)),
                None
            );
        }
    }

    #[async_test]
    async fn test_auto_shrink_after_all_subscribers_are_gone() {
        let room_id = TestRoom::Default;

        let f = EventFactory::new().room(room_id);

        let evid1 = event_id!("$1");
        let evid2 = event_id!("$2");

        let ev1 = f.text_msg("hello world").sender(User::Alice).event_id(evid1).into_event();
        let ev2 = f.text_msg("howdy").sender(User::Bob).event_id(evid2).into_event();

        // Fill the event cache store with an initial linked chunk with 2 events
        // chunks.
        let event_cache_store = MemoryStore::new();
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(0), 0),
                        items: vec![ev1],
                    },
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(1), 0),
                        items: vec![ev2],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(move |builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                        holder_name: "foo".to_owned(),
                    })
                    .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        // Sanity check: lazily loaded, so only includes one item at start.
        let (events1, mut stream1) = room_event_cache.subscribe().await.unwrap();
        assert_eq!(events1.len(), 1);
        assert_eq!(events1[0].event_id(), Some(evid2));
        assert!(stream1.is_empty());

        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        // Force loading the full linked chunk by back-paginating.
        let outcome = room_event_cache.pagination().run_backwards_once(20).await.unwrap();
        assert_eq!(outcome.events.len(), 1);
        assert_eq!(outcome.events[0].event_id(), Some(evid1));
        assert!(outcome.reached_start);

        // We also get an update about the loading from the store. Ignore it,
        // for this test's sake.
        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                stream1.recv()
        );
        assert_eq!(diffs.len(), 1);
        assert_matches!(&diffs[0], VectorDiff::Insert { index: 0, value } => {
            assert_eq!(value.event_id(), Some(evid1));
        });

        assert!(stream1.is_empty());

        assert_let_timeout!(
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) = generic_stream.recv()
        );
        assert_eq!(expected_room_id, room_id);
        assert!(generic_stream.is_empty());

        // Have another subscriber. Since it's not the first one, and the
        // previous one loaded some more events, the second subscribers sees
        // them all.
        let (events2, stream2) = room_event_cache.subscribe().await.unwrap();
        assert_eq!(events2.len(), 2);
        assert_eq!(events2[0].event_id(), Some(evid1));
        assert_eq!(events2[1].event_id(), Some(evid2));
        assert!(stream2.is_empty());

        // Grab a receiver for testing no diffs is sent.
        let subscriber = {
            let state = room_event_cache.inner.state.read().await.unwrap();
            state.update_sender.new_room_receiver()
        };

        // Drop the first stream, and wait a bit.
        drop(stream1);
        yield_now().await;

        // The second stream remains undisturbed.
        assert!(stream2.is_empty());

        // Now drop the second stream, and wait a bit.
        drop(stream2);
        yield_now().await;

        // The linked chunk must have auto-shrunk by now.

        {
            // Check the inner state: there's no more shared auto-shrinker.
            let state = room_event_cache.inner.state.read().await.unwrap();
            assert_eq!(state.subscribers_handle().count(), 0);

            // No diff is sent when the linked chunk has auto-shrunk.
            assert!(subscriber.is_empty());
            assert!(generic_stream.is_empty());
        }

        // Getting the events will only give us the latest chunk.
        let events3 = room_event_cache.events().await.unwrap();
        assert_eq!(events3.len(), 1);
        assert_eq!(events3[0].event_id(), Some(evid2));
    }

    #[async_test]
    async fn test_rfind_map_event_in_memory_by() {
        let user_id = User::Default;
        let room_id = TestRoom::Default;

        let event_factory = EventFactory::new().room(room_id);

        let event_id_0 = event_id!("$ev0");
        let event_id_1 = event_id!("$ev1");
        let event_id_2 = event_id!("$ev2");
        let event_id_3 = event_id!("$ev3");

        let event_0 =
            event_factory.text_msg("hello").sender(User::Bob).event_id(event_id_0).into_event();
        let event_1 =
            event_factory.text_msg("world").sender(User::Alice).event_id(event_id_1).into_event();
        let event_2 =
            event_factory.text_msg("!").sender(User::Alice).event_id(event_id_2).into_event();
        let event_3 =
            event_factory.text_msg("eh!").sender(user_id).event_id(event_id_3).into_event();

        // Fill the event cache store with an initial linked chunk of 2 chunks,
        // and 4 events.
        let event_cache_store = MemoryStore::new();
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(0), 0),
                        items: vec![event_3],
                    },
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(1), 0),
                        items: vec![event_0, event_1, event_2],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(move |builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                        holder_name: "foo".to_owned(),
                    })
                    .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;

        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
        let event_cache = client.event_cache().unwrap();
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();

        // Look for an event from Bob: it must be `event_0`.
        assert_matches!(
            room_event_cache
                .rfind_map_event_in_memory_by(|event| {
                    (event.sender().is_some_and(|sender| sender == User::Bob)).then(|| event.event_id().map(ToOwned::to_owned))
                })
                .await,
            Ok(Some(event_id)) => {
                assert_eq!(event_id.as_deref(), Some(event_id_0));
            }
        );

        // Look for an event from Alice: it must be `event_2`, right before
        // `event_1` because events are looked for in reverse order.
        assert_matches!(
            room_event_cache
                .rfind_map_event_in_memory_by(|event| {
                    (event.sender().is_some_and(|sender| sender == User::Alice)).then(|| event.event_id().map(ToOwned::to_owned))
                })
                .await,
            Ok(Some(event_id)) => {
                assert_eq!(event_id.as_deref(), Some(event_id_2));
            }
        );

        // Look for an event that is inside the storage, but not loaded.
        assert!(
            room_event_cache
                .rfind_map_event_in_memory_by(|event| {
                    event
                        .sender()
                        .is_some_and(|sender| sender == user_id)
                        .then(|| event.event_id().map(ToOwned::to_owned))
                })
                .await
                .unwrap()
                .is_none()
        );

        // Look for an event that doesn't exist.
        assert!(
            room_event_cache.rfind_map_event_in_memory_by(|_| None::<()>).await.unwrap().is_none()
        );
    }

    #[async_test]
    async fn test_reload_when_dirty() {
        let user_id = User::Default;
        let room_id = TestRoom::Default;

        let event_factory = EventFactory::new().room(room_id).sender(user_id);

        let ev_id_0 = event_id!("$ev_0");
        let ev_id_1 = event_id!("$ev_1");

        let ev_0 = event_factory.text_msg("comté").event_id(ev_id_0).into_event();
        let ev_1 = event_factory.text_msg("morbier").event_id(ev_id_1).into_event();

        // Add events to the storage (shared by the two clients!).
        let event_cache_store = MemoryStore::new();
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id.into()),
                vec![
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(0), 0),
                        items: vec![ev_0],
                    },
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(1), 0),
                        items: vec![ev_1],
                    },
                ],
            )
            .await
            .unwrap();

        // Client for the process 0.
        let client_p0 = MockClientBuilder::new(None)
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("process #0"))
                        .event_cache_store(event_cache_store.clone()),
                )
            })
            .build()
            .await;

        // Client for the process 1.
        let client_p1 = MockClientBuilder::new(None)
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("process #1"))
                        .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;

        // Subscribe the event caches, and create the room.
        let (room_event_cache_p0, room_event_cache_p1) = {
            client_p0.base_client().get_or_create_room(room_id.into(), RoomState::Joined);
            client_p1.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

            let (room_event_cache_p0, _drop_handles) =
                client_p0.event_cache().unwrap().room(room_id.into()).await.unwrap();
            let (room_event_cache_p1, _drop_handles) =
                client_p1.event_cache().unwrap().room(room_id.into()).await.unwrap();

            (room_event_cache_p0, room_event_cache_p1)
        };

        // Okay. We are ready for the test!
        //
        // First off, let's check `room_event_cache_p0` has access to the first
        // event loaded in-memory, then do a pagination, and see more events.
        let mut updates_stream_p0 = {
            let room_event_cache = &room_event_cache_p0;

            let (initial_updates, mut updates_stream) =
                room_event_cache_p0.subscribe().await.unwrap();

            // Initial updates contain `ev_id_1` only.
            assert_eq!(initial_updates.len(), 1);
            assert_eq!(initial_updates[0].event_id(), Some(ev_id_1));
            assert!(updates_stream.is_empty());

            // `ev_id_1` must be loaded in memory.
            assert!(event_loaded(room_event_cache, ev_id_1).await);

            // `ev_id_0` must NOT be loaded in memory.
            assert!(event_loaded(room_event_cache, ev_id_0).await.not());

            // Load one more event with a backpagination.
            room_event_cache.pagination().run_backwards_once(1).await.unwrap();

            // A new update for `ev_id_0` must be present.
            assert_matches!(
                updates_stream.recv().await.unwrap(),
                RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                    assert_eq!(diffs.len(), 1, "{diffs:#?}");
                    assert_matches!(
                        &diffs[0],
                        VectorDiff::Insert { index: 0, value: event } => {
                            assert_eq!(event.event_id(), Some(ev_id_0));
                        }
                    );
                }
            );

            // `ev_id_0` must now be loaded in memory.
            assert!(event_loaded(room_event_cache, ev_id_0).await);

            updates_stream
        };

        // Second, let's check `room_event_cache_p1` has the same accesses.
        let mut updates_stream_p1 = {
            let room_event_cache = &room_event_cache_p1;
            let (initial_updates, mut updates_stream) =
                room_event_cache_p1.subscribe().await.unwrap();

            // Initial updates contain `ev_id_1` only.
            assert_eq!(initial_updates.len(), 1);
            assert_eq!(initial_updates[0].event_id(), Some(ev_id_1));
            assert!(updates_stream.is_empty());

            // `ev_id_1` must be loaded in memory.
            assert!(event_loaded(room_event_cache, ev_id_1).await);

            // `ev_id_0` must NOT be loaded in memory.
            assert!(event_loaded(room_event_cache, ev_id_0).await.not());

            // Load one more event with a backpagination.
            room_event_cache.pagination().run_backwards_once(1).await.unwrap();

            // A new update for `ev_id_0` must be present.
            assert_matches!(
                updates_stream.recv().await.unwrap(),
                RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                    assert_eq!(diffs.len(), 1, "{diffs:#?}");
                    assert_matches!(
                        &diffs[0],
                        VectorDiff::Insert { index: 0, value: event } => {
                            assert_eq!(event.event_id(), Some(ev_id_0));
                        }
                    );
                }
            );

            // `ev_id_0` must now be loaded in memory.
            assert!(event_loaded(room_event_cache, ev_id_0).await);

            updates_stream
        };

        // Do this a couple times, for the fun.
        for _ in 0..3 {
            // Third, because `room_event_cache_p1` has locked the store, the
            // lock is dirty for `room_event_cache_p0`, so it will shrink to its
            // last chunk!
            {
                let room_event_cache = &room_event_cache_p0;
                let updates_stream = &mut updates_stream_p0;

                // `ev_id_1` must be loaded in memory, just like before.
                assert!(event_loaded(room_event_cache, ev_id_1).await);

                // However, `ev_id_0` must NOT be loaded in memory. It WAS
                // loaded, but the state has been reloaded to its last chunk.
                assert!(event_loaded(room_event_cache, ev_id_0).await.not());

                // The reload can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 2, "{diffs:#?}");
                        assert_matches!(&diffs[0], VectorDiff::Clear);
                        assert_matches!(
                            &diffs[1],
                            VectorDiff::Append { values: events } => {
                                assert_eq!(events.len(), 1);
                                assert_eq!(events[0].event_id(), Some(ev_id_1));
                            }
                        );
                    }
                );

                // Load one more event with a backpagination.
                room_event_cache.pagination().run_backwards_once(1).await.unwrap();

                // `ev_id_0` must now be loaded in memory.
                assert!(event_loaded(room_event_cache, ev_id_0).await);

                // The pagination can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 1, "{diffs:#?}");
                        assert_matches!(
                            &diffs[0],
                            VectorDiff::Insert { index: 0, value: event } => {
                                assert_eq!(event.event_id(), Some(ev_id_0));
                            }
                        );
                    }
                );
            }

            // Fourth, because `room_event_cache_p0` has locked the store again,
            // the lock is dirty for `room_event_cache_p1` too!, so it will
            // shrink to its last chunk!
            {
                let room_event_cache = &room_event_cache_p1;
                let updates_stream = &mut updates_stream_p1;

                // `ev_id_1` must be loaded in memory, just like before.
                assert!(event_loaded(room_event_cache, ev_id_1).await);

                // However, `ev_id_0` must NOT be loaded in memory. It WAS
                // loaded, but the state has shrunk to its last chunk.
                assert!(event_loaded(room_event_cache, ev_id_0).await.not());

                // The reload can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 2, "{diffs:#?}");
                        assert_matches!(&diffs[0], VectorDiff::Clear);
                        assert_matches!(
                            &diffs[1],
                            VectorDiff::Append { values: events } => {
                                assert_eq!(events.len(), 1);
                                assert_eq!(events[0].event_id(), Some(ev_id_1));
                            }
                        );
                    }
                );

                // Load one more event with a backpagination.
                room_event_cache.pagination().run_backwards_once(1).await.unwrap();

                // `ev_id_0` must now be loaded in memory.
                assert!(event_loaded(room_event_cache, ev_id_0).await);

                // The pagination can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 1, "{diffs:#?}");
                        assert_matches!(
                            &diffs[0],
                            VectorDiff::Insert { index: 0, value: event } => {
                                assert_eq!(event.event_id(), Some(ev_id_0));
                            }
                        );
                    }
                );
            }
        }

        // Repeat that with an explicit read lock (so that we don't rely on
        // `event_loaded` to trigger the dirty detection).
        for _ in 0..3 {
            {
                let room_event_cache = &room_event_cache_p0;
                let updates_stream = &mut updates_stream_p0;

                let guard = room_event_cache.inner.state.read().await.unwrap();

                // Guard is kept alive, to ensure we can have multiple read
                // guards alive with a shared access. See
                // `RoomEventCacheStateLock::read` to learn more.

                // The lock is no longer marked as dirty, it's been cleaned.
                assert!(guard.is_dirty().not());

                // The reload can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 2, "{diffs:#?}");
                        assert_matches!(&diffs[0], VectorDiff::Clear);
                        assert_matches!(
                            &diffs[1],
                            VectorDiff::Append { values: events } => {
                                assert_eq!(events.len(), 1);
                                assert_eq!(events[0].event_id(), Some(ev_id_1));
                            }
                        );
                    }
                );

                assert!(event_loaded(room_event_cache, ev_id_1).await);
                assert!(event_loaded(room_event_cache, ev_id_0).await.not());

                // Ensure `guard` is alive up to this point (in case this test
                // is refactored, I want to make this super explicit).
                //
                // We drop need to drop it before the pagination because the
                // pagination needs to obtain a write lock.
                drop(guard);

                room_event_cache.pagination().run_backwards_once(1).await.unwrap();
                assert!(event_loaded(room_event_cache, ev_id_0).await);

                // The pagination can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 1, "{diffs:#?}");
                        assert_matches!(
                            &diffs[0],
                            VectorDiff::Insert { index: 0, value: event } => {
                                assert_eq!(event.event_id(), Some(ev_id_0));
                            }
                        );
                    }
                );
            }

            {
                let room_event_cache = &room_event_cache_p1;
                let updates_stream = &mut updates_stream_p1;

                let guard = room_event_cache.inner.state.read().await.unwrap();

                // Guard is kept alive, to ensure we can have multiple read
                // guards alive with a shared access.

                // The lock is no longer marked as dirty, it's been cleaned.
                assert!(guard.is_dirty().not());

                // The reload can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 2, "{diffs:#?}");
                        assert_matches!(&diffs[0], VectorDiff::Clear);
                        assert_matches!(
                            &diffs[1],
                            VectorDiff::Append { values: events } => {
                                assert_eq!(events.len(), 1);
                                assert_eq!(events[0].event_id(), Some(ev_id_1));
                            }
                        );
                    }
                );

                assert!(event_loaded(room_event_cache, ev_id_1).await);
                assert!(event_loaded(room_event_cache, ev_id_0).await.not());

                // Ensure `guard` is alive up to this point (in case this test
                // is refactored, I want to make this super explicit).
                //
                // We drop need to drop it before the pagination because the
                // pagination needs to obtain a write lock.
                drop(guard);

                room_event_cache.pagination().run_backwards_once(1).await.unwrap();
                assert!(event_loaded(room_event_cache, ev_id_0).await);

                // The pagination can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 1, "{diffs:#?}");
                        assert_matches!(
                            &diffs[0],
                            VectorDiff::Insert { index: 0, value: event } => {
                                assert_eq!(event.event_id(), Some(ev_id_0));
                            }
                        );
                    }
                );
            }
        }

        // Repeat that with an explicit write lock.
        for _ in 0..3 {
            {
                let room_event_cache = &room_event_cache_p0;
                let updates_stream = &mut updates_stream_p0;

                let guard = room_event_cache.inner.state.write().await.unwrap();

                // The lock is no longer marked as dirty, it's been cleaned.
                assert!(guard.is_dirty().not());

                // The reload can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 2, "{diffs:#?}");
                        assert_matches!(&diffs[0], VectorDiff::Clear);
                        assert_matches!(
                            &diffs[1],
                            VectorDiff::Append { values: events } => {
                                assert_eq!(events.len(), 1);
                                assert_eq!(events[0].event_id(), Some(ev_id_1));
                            }
                        );
                    }
                );

                // Guard isn't kept alive, otherwise `event_loaded` couldn't run
                // because it needs to obtain a read lock.
                drop(guard);

                assert!(event_loaded(room_event_cache, ev_id_1).await);
                assert!(event_loaded(room_event_cache, ev_id_0).await.not());

                room_event_cache.pagination().run_backwards_once(1).await.unwrap();
                assert!(event_loaded(room_event_cache, ev_id_0).await);

                // The pagination can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 1, "{diffs:#?}");
                        assert_matches!(
                            &diffs[0],
                            VectorDiff::Insert { index: 0, value: event } => {
                                assert_eq!(event.event_id(), Some(ev_id_0));
                            }
                        );
                    }
                );
            }

            {
                let room_event_cache = &room_event_cache_p1;
                let updates_stream = &mut updates_stream_p1;

                let guard = room_event_cache.inner.state.write().await.unwrap();

                // The lock is no longer marked as dirty, it's been cleaned.
                assert!(guard.is_dirty().not());

                // The reload can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 2, "{diffs:#?}");
                        assert_matches!(&diffs[0], VectorDiff::Clear);
                        assert_matches!(
                            &diffs[1],
                            VectorDiff::Append { values: events } => {
                                assert_eq!(events.len(), 1);
                                assert_eq!(events[0].event_id(), Some(ev_id_1));
                            }
                        );
                    }
                );

                // Guard isn't kept alive, otherwise `event_loaded` couldn't run
                // because it needs to obtain a read lock.
                drop(guard);

                assert!(event_loaded(room_event_cache, ev_id_1).await);
                assert!(event_loaded(room_event_cache, ev_id_0).await.not());

                room_event_cache.pagination().run_backwards_once(1).await.unwrap();
                assert!(event_loaded(room_event_cache, ev_id_0).await);

                // The pagination can be observed via the updates too.
                assert_matches!(
                    updates_stream.recv().await.unwrap(),
                    RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) => {
                        assert_eq!(diffs.len(), 1, "{diffs:#?}");
                        assert_matches!(
                            &diffs[0],
                            VectorDiff::Insert { index: 0, value: event } => {
                                assert_eq!(event.event_id(), Some(ev_id_0));
                            }
                        );
                    }
                );
            }
        }
    }

    #[async_test]
    async fn test_load_when_dirty() {
        let room_id_0 = TestRoom::Default;
        let room_id_1 = TestRoom::Other;

        // The storage shared by the two clients.
        let event_cache_store = MemoryStore::new();

        // Client for the process 0.
        let client_p0 = MockClientBuilder::new(None)
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("process #0"))
                        .event_cache_store(event_cache_store.clone()),
                )
            })
            .build()
            .await;

        // Client for the process 1.
        let client_p1 = MockClientBuilder::new(None)
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("process #1"))
                        .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;

        // Subscribe the event caches, and create the room.
        let (room_event_cache_0_p0, room_event_cache_0_p1) = {
            client_p0.base_client().get_or_create_room(room_id_0.into(), RoomState::Joined);
            client_p0.base_client().get_or_create_room(room_id_1.into(), RoomState::Joined);

            client_p1.base_client().get_or_create_room(room_id_0.into(), RoomState::Joined);
            client_p1.base_client().get_or_create_room(room_id_1.into(), RoomState::Joined);

            let (room_event_cache_0_p0, _drop_handles) =
                client_p0.event_cache().unwrap().room(room_id_0.into()).await.unwrap();
            let (room_event_cache_0_p1, _drop_handles) =
                client_p1.event_cache().unwrap().room(room_id_0.into()).await.unwrap();

            (room_event_cache_0_p0, room_event_cache_0_p1)
        };

        // Let's make the cross-process lock over the store dirty.
        {
            drop(room_event_cache_0_p0.inner.state.read().await.unwrap());
            drop(room_event_cache_0_p1.inner.state.read().await.unwrap());
        }

        // Create the `RoomEventCache` for `room_id_1`. During its creation, the
        // cross-process lock over the store MUST be dirty, which makes no
        // difference as a clean one: the state is just loaded, not reloaded.
        let (room_event_cache_1_p0, _) =
            client_p0.event_cache().unwrap().room(room_id_1.into()).await.unwrap();

        // Check the lock isn't dirty because it's been cleared.
        {
            let guard = room_event_cache_1_p0.inner.state.read().await.unwrap();
            assert!(guard.is_dirty().not());
        }

        // The only way to test this behaviour is to see that the dirty block in
        // `RoomEventCacheStateLock` is covered by this test.
    }

    /// Syncs `events` into `room_event_cache`, as a limited timeline when
    /// `prev_batch` is given.
    async fn sync(
        room_event_cache: &RoomEventCache,
        events: Vec<matrix_sdk_base::event_cache::Event>,
        prev_batch: Option<&str>,
    ) -> crate::event_cache::Result<()> {
        room_event_cache
            .handle_joined_room_update(
                None,
                Timeline {
                    limited: prev_batch.is_some(),
                    prev_batch: prev_batch.map(ToOwned::to_owned),
                    events,
                },
                MaybeReceiptEventContent::none(),
                Vec::new(),
                Default::default(),
                Default::default(),
            )
            .await
            .map(|_| ())
    }

    #[async_test]
    async fn test_a_room_out_of_step_with_the_store_is_reloaded_after_a_limited_sync() {
        let room_id = room_id!("!galette:saucisse.bzh");
        let f = EventFactory::new().room(room_id).sender(user_id!("@ben:saucisse.bzh"));
        let ev_a = f.text_msg("a").event_id(event_id!("$a")).into_event();
        let ev_b = f.text_msg("b").event_id(event_id!("$b")).into_event();
        let ev_c = f.text_msg("c").event_id(event_id!("$c")).into_event();

        let event_cache_store = ControlledMemoryStore::new();
        let (_client, room_event_cache, _drop_handles) =
            client_with_room(&event_cache_store, room_id, true).await;

        // `$a` is in memory and in the store.
        sync(&room_event_cache, vec![ev_a.clone()], None).await.unwrap();

        // `$a` comes again with `$b`, but the store fails: `$a` has left the
        // memory, not the store.
        event_cache_store.fail_writes();
        sync(&room_event_cache, vec![ev_a, ev_b], None).await.unwrap_err();
        event_cache_store.stop_failing_writes();

        let (events, mut stream) = room_event_cache.subscribe().await.unwrap();
        assert!(events.is_empty(), "{events:?}");

        // A limited sync: though nothing is in memory, the room is not known to
        // be in step with the store, so its last chunk is reloaded from there,
        // as for any room that held something before.
        sync(&room_event_cache, vec![ev_c], Some("prev")).await.unwrap();

        assert_let_timeout!(
            Ok(RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. })) =
                stream.recv()
        );
        assert_matches!(&diffs[0], VectorDiff::Clear, "{diffs:?}");
    }

    /// A client whose event cache store is `event_cache_store`, with the room
    /// `room_id`, and that room's event cache. `exclusive_store_access` says
    /// whether the client is built as the only user of its stores.
    async fn client_with_room(
        event_cache_store: &ControlledMemoryStore,
        room_id: &ruma::RoomId,
        exclusive_store_access: bool,
    ) -> (crate::Client, RoomEventCache, Arc<crate::event_cache::EventCacheDropHandles>) {
        let client = MockClientBuilder::new(None)
            .on_builder({
                let event_cache_store = event_cache_store.clone();
                move |builder| {
                    builder
                        .store_config(
                            StoreConfig::new(CrossProcessLockConfig::multi_process("hodor"))
                                .event_cache_store(event_cache_store),
                        )
                        .exclusive_store_access(exclusive_store_access)
                }
            })
            .build()
            .await;
        client.base_client().get_or_create_room(room_id, RoomState::Joined);
        let (room_event_cache, drop_handles) =
            client.event_cache().unwrap().room(room_id).await.unwrap();
        (client, room_event_cache, drop_handles)
    }

    #[async_test]
    async fn test_the_first_sync_of_an_empty_room_is_deduplicated_without_the_store() {
        let room_id = room_id!("!galette:saucisse.bzh");
        let f = EventFactory::new().room(room_id).sender(user_id!("@ben:saucisse.bzh"));
        let ev_a = f.text_msg("a").event_id(event_id!("$a")).into_event();
        let ev_b = f.text_msg("b").event_id(event_id!("$b")).into_event();

        let event_cache_store = ControlledMemoryStore::new();
        let (_client, room_event_cache, _drop_handles) =
            client_with_room(&event_cache_store, room_id, true).await;

        // The store would fail if asked for duplicates: the first sync of a
        // room that holds nothing does not ask it, and still drops the
        // duplicates among its own events.
        event_cache_store.fail_duplicate_lookups();
        sync(&room_event_cache, vec![ev_a.clone(), ev_b.clone(), ev_a.clone()], Some("prev"))
            .await
            .unwrap();

        let (events, _stream) = room_event_cache.subscribe().await.unwrap();
        let ids = events.iter().filter_map(|event| event.event_id()).collect::<Vec<_>>();
        assert_eq!(ids, [event_id!("$a"), event_id!("$b")]);

        // Now that the room holds events, the next sync asks the store.
        sync(&room_event_cache, vec![ev_b], None).await.unwrap_err();
    }

    #[async_test]
    async fn test_without_exclusive_store_access_the_first_sync_asks_the_store() {
        let room_id = room_id!("!galette:saucisse.bzh");
        let f = EventFactory::new().room(room_id).sender(user_id!("@ben:saucisse.bzh"));
        let ev_a = f.text_msg("a").event_id(event_id!("$a")).into_event();

        let event_cache_store = ControlledMemoryStore::new();
        let (_client, room_event_cache, _drop_handles) =
            client_with_room(&event_cache_store, room_id, false).await;

        // Another client may have written the store: even the first sync of a
        // room that holds nothing in memory asks it.
        event_cache_store.fail_duplicate_lookups();
        sync(&room_event_cache, vec![ev_a], Some("prev")).await.unwrap_err();
        assert_eq!(event_cache_store.calls_to("filter_duplicated_events"), 1);
    }

    #[async_test]
    async fn test_a_replay_after_a_failed_write_is_still_a_duplicate() {
        let room_id = room_id!("!galette:saucisse.bzh");
        let f = EventFactory::new().room(room_id).sender(user_id!("@ben:saucisse.bzh"));
        let ev_a = f.text_msg("a").event_id(event_id!("$a")).into_event();
        let ev_b = f.text_msg("b").event_id(event_id!("$b")).into_event();

        let event_cache_store = ControlledMemoryStore::new();
        let (_client, room_event_cache, _drop_handles) =
            client_with_room(&event_cache_store, room_id, true).await;

        // `$a` is in memory and in the store.
        sync(&room_event_cache, vec![ev_a.clone()], None).await.unwrap();

        // `$a` comes again with `$b`, but the store fails: `$a` has left the
        // memory, not the store, and nothing is left in memory.
        event_cache_store.fail_writes();
        sync(&room_event_cache, vec![ev_a.clone(), ev_b], None).await.unwrap_err();
        event_cache_store.stop_failing_writes();

        let (events, stream) = room_event_cache.subscribe().await.unwrap();
        assert!(events.is_empty(), "{events:?}");

        // `$a` comes once more: the room is not known to be in step with the
        // store, which is asked, and knows `$a`. Nothing is added.
        sync(&room_event_cache, vec![ev_a], None).await.unwrap();
        assert!(stream.is_empty());

        let chunks = event_cache_store.load_all_chunks(LinkedChunkId::Room(room_id)).await.unwrap();
        let stored = chunks
            .iter()
            .flat_map(|chunk| match &chunk.content {
                ChunkContent::Items(events) => events.clone(),
                ChunkContent::Gap(_) => Vec::new(),
            })
            .filter_map(|event| event.event_id().map(ToOwned::to_owned))
            .collect::<Vec<_>>();
        assert_eq!(stored, [event_id!("$a").to_owned()]);
    }

    #[async_test]
    async fn test_a_replay_after_a_cancelled_write_is_still_a_duplicate() {
        let room_id = room_id!("!galette:saucisse.bzh");
        let f = EventFactory::new().room(room_id).sender(user_id!("@ben:saucisse.bzh"));
        let ev_a = f.text_msg("a").event_id(event_id!("$a")).into_event();
        let ev_b = f.text_msg("b").event_id(event_id!("$b")).into_event();

        let event_cache_store = ControlledMemoryStore::new();
        let (_client, room_event_cache, _drop_handles) =
            client_with_room(&event_cache_store, room_id, true).await;

        // `$a` is in memory and in the store.
        sync(&room_event_cache, vec![ev_a.clone()], None).await.unwrap();
        // What the first sync's writes left noted.
        event_cache_store.wait_for_write_to_start().await;
        event_cache_store.wait_for_write_to_finish().await;

        // `$a` comes again with `$b`. The sync is cancelled while its write
        // waits on the store, and the write, which goes on without it, fails
        // after: `$a` has left the memory, not the store.
        event_cache_store.block_writes();
        event_cache_store.fail_writes();
        let cancelled = matrix_sdk_common::executor::spawn({
            let room_event_cache = room_event_cache.clone();
            let events = vec![ev_a.clone(), ev_b];
            async move { sync(&room_event_cache, events, None).await }
        });
        event_cache_store.wait_for_write_to_start().await;
        cancelled.abort();
        assert!(cancelled.await.is_err(), "the sync was cancelled");
        event_cache_store.unblock_writes();
        event_cache_store.wait_for_write_to_finish().await;
        event_cache_store.stop_failing_writes();

        let (events, stream) = room_event_cache.subscribe().await.unwrap();
        assert!(events.is_empty(), "{events:?}");

        // `$a` comes once more: the room was left out of step with the store,
        // which is asked, and knows `$a`. Nothing is added.
        sync(&room_event_cache, vec![ev_a], None).await.unwrap();
        assert!(stream.is_empty());

        let chunks = event_cache_store.load_all_chunks(LinkedChunkId::Room(room_id)).await.unwrap();
        let stored = chunks
            .iter()
            .flat_map(|chunk| match &chunk.content {
                ChunkContent::Items(events) => events.clone(),
                ChunkContent::Gap(_) => Vec::new(),
            })
            .filter_map(|event| event.event_id().map(ToOwned::to_owned))
            .collect::<Vec<_>>();
        assert_eq!(stored, [event_id!("$a").to_owned()]);
    }

    #[async_test]
    async fn test_a_reload_waits_for_the_write_a_cancelled_sync_left() {
        let room_id = room_id!("!galette:saucisse.bzh");
        let f = EventFactory::new().room(room_id).sender(user_id!("@ben:saucisse.bzh"));
        let ev_a = f.text_msg("a").event_id(event_id!("$a")).into_event();

        let event_cache_store = ControlledMemoryStore::new();
        let (_client, room_event_cache, _drop_handles) =
            client_with_room(&event_cache_store, room_id, true).await;

        // The first sync of `$a` is cancelled while its write waits on the
        // store; the write goes on without it, and will succeed.
        event_cache_store.block_writes();
        let cancelled = matrix_sdk_common::executor::spawn({
            let room_event_cache = room_event_cache.clone();
            let events = vec![ev_a.clone()];
            async move { sync(&room_event_cache, events, None).await }
        });
        event_cache_store.wait_for_write_to_start().await;
        cancelled.abort();
        assert!(cancelled.await.is_err(), "the sync was cancelled");

        // The room shrinks, as when its last subscriber goes, before the write
        // commits. Read before it, the store would hold nothing, and the room
        // would be taken for holding nothing too.
        let shrink = matrix_sdk_common::executor::spawn({
            let room_event_cache = room_event_cache.clone();
            async move {
                let mut state = room_event_cache.inner.state.write().await.unwrap();
                state.auto_shrink_if_no_subscribers().await.map(|_| ())
            }
        });
        matrix_sdk_common::sleep::sleep(std::time::Duration::from_millis(100)).await;
        event_cache_store.unblock_writes();
        shrink.await.unwrap().unwrap();

        // The reload waited for the write: `$a` is in memory as in the store,
        // and when it comes again it is a duplicate.
        let (events, stream) = room_event_cache.subscribe().await.unwrap();
        let ids = events.iter().filter_map(|event| event.event_id()).collect::<Vec<_>>();
        assert_eq!(ids, [event_id!("$a")]);
        sync(&room_event_cache, vec![ev_a], None).await.unwrap();
        assert!(stream.is_empty());

        let chunks = event_cache_store.load_all_chunks(LinkedChunkId::Room(room_id)).await.unwrap();
        let stored = chunks
            .iter()
            .flat_map(|chunk| match &chunk.content {
                ChunkContent::Items(events) => events.clone(),
                ChunkContent::Gap(_) => Vec::new(),
            })
            .filter_map(|event| event.event_id().map(ToOwned::to_owned))
            .collect::<Vec<_>>();
        assert_eq!(stored, [event_id!("$a").to_owned()]);
    }

    #[async_test]
    async fn test_forgetting_a_room_waits_for_the_write_a_cancelled_sync_left() {
        let room_id = room_id!("!galette:saucisse.bzh");
        let f = EventFactory::new().room(room_id).sender(user_id!("@ben:saucisse.bzh"));
        let ev_a = f.text_msg("a").event_id(event_id!("$a")).into_event();

        // Without the option: the wait is not one of its shortcuts.
        let event_cache_store = ControlledMemoryStore::new();
        let (client, room_event_cache, _drop_handles) =
            client_with_room(&event_cache_store, room_id, false).await;

        // The sync of `$a` is cancelled while its write waits on the store;
        // the write goes on without it, and will succeed.
        event_cache_store.block_writes();
        let cancelled = matrix_sdk_common::executor::spawn({
            let room_event_cache = room_event_cache.clone();
            let events = vec![ev_a];
            async move { sync(&room_event_cache, events, None).await }
        });
        event_cache_store.wait_for_write_to_start().await;
        cancelled.abort();
        assert!(cancelled.await.is_err(), "the sync was cancelled");

        // The room is forgotten before the write commits. Cleared before it,
        // the store would get `$a` back.
        let forget = matrix_sdk_common::executor::spawn({
            let client = client.clone();
            async move { client.event_cache().unwrap().forget_room(room_id).await }
        });
        matrix_sdk_common::sleep::sleep(std::time::Duration::from_millis(100)).await;
        event_cache_store.unblock_writes();
        forget.await.unwrap().unwrap();
        // The write has ended by now, before the clear or after it.
        event_cache_store.wait_for_write_to_finish().await;

        let chunks = event_cache_store.load_all_chunks(LinkedChunkId::Room(room_id)).await.unwrap();
        assert!(chunks.is_empty(), "the forgotten room's events came back: {chunks:?}");
    }

    #[async_test]
    async fn test_forgetting_a_room_keeps_the_others_to_be_reloaded() {
        let room_id_0 = room_id!("!raclette:patate.ch");
        let room_id_1 = room_id!("!morbiflette:patate.ch");
        let event_id = event_id!("$ev_0");
        let event = EventFactory::new()
            .room(room_id_0)
            .sender(user_id!("@mnt_io:matrix.org"))
            .text_msg("comté")
            .event_id(event_id)
            .into_event();

        // The storage shared by the two clients.
        let event_cache_store = MemoryStore::new();

        let client = |name: &'static str| {
            let event_cache_store = event_cache_store.clone();
            MockClientBuilder::new(None)
                .on_builder(move |builder| {
                    builder.store_config(
                        StoreConfig::new(CrossProcessLockConfig::multi_process(name))
                            .event_cache_store(event_cache_store),
                    )
                })
                .build()
        };
        let client_p0 = client("process #0").await;
        let client_p1 = client("process #1").await;

        for client in [&client_p0, &client_p1] {
            client.base_client().get_or_create_room(room_id_0, RoomState::Joined);
            client.base_client().get_or_create_room(room_id_1, RoomState::Joined);
        }

        // The process 0 knows both rooms; it knows no event of the first.
        let (room_event_cache_0_p0, _drop_handles) =
            client_p0.event_cache().unwrap().room(room_id_0).await.unwrap();
        let (_room_event_cache_1_p0, _drop_handles) =
            client_p0.event_cache().unwrap().room(room_id_1).await.unwrap();
        assert!(event_loaded(&room_event_cache_0_p0, event_id).await.not());

        // The process 1 receives an event of the first room.
        let (room_event_cache_0_p1, _drop_handles) =
            client_p1.event_cache().unwrap().room(room_id_0).await.unwrap();
        room_event_cache_0_p1
            .handle_joined_room_update(
                None,
                Timeline { limited: false, prev_batch: None, events: vec![event] },
                MaybeReceiptEventContent::none(),
                Vec::new(),
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();

        // The process 0 forgets the second room: its lock was dirty, but the
        // first room has not been reloaded, so it still is.
        client_p0.event_cache().unwrap().forget_room(room_id_1).await.unwrap();

        // The first room is reloaded when next used, and has the event.
        assert!(event_loaded(&room_event_cache_0_p0, event_id).await);
    }

    #[async_test]
    async fn test_uniq_read_marker() {
        let client = MockClientBuilder::new(None).build().await;
        let room_id = TestRoom::Default;
        client.base_client().get_or_create_room(room_id.into(), RoomState::Joined);

        let event_cache = client.event_cache().unwrap();

        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();
        let (room_event_cache, _drop_handles) = event_cache.room(room_id.into()).await.unwrap();
        let (events, mut stream) = room_event_cache.subscribe().await.unwrap();

        assert!(events.is_empty());

        // When sending multiple times the same read marker event,…
        let read_marker_event = Raw::from_json_string(
            json!({
                "content": {
                    "event_id": "$crepe:saucisse.bzh"
                },
                "room_id": room_id,
                "type": "m.fully_read"
            })
            .to_string(),
        )
        .unwrap();
        let account_data = vec![read_marker_event; 100];

        room_event_cache
            .handle_joined_room_update(
                None,
                Default::default(),
                MaybeReceiptEventContent::none(),
                account_data,
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();

        // … there's only one read marker update.
        assert_matches!(
            stream.recv().await.unwrap(),
            RoomEventCacheUpdate::MoveReadMarkerTo { .. }
        );

        assert!(stream.recv().now_or_never().is_none());

        // None, because an account data doesn't trigger a generic update.
        assert!(generic_stream.recv().now_or_never().is_none());
    }

    async fn event_loaded(room_event_cache: &RoomEventCache, event_id: &EventId) -> bool {
        room_event_cache
            .rfind_map_event_in_memory_by(|event| {
                (event.event_id() == Some(event_id)).then_some(())
            })
            .await
            .unwrap()
            .is_some()
    }
}
