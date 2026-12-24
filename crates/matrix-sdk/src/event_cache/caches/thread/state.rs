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

use std::iter::empty;

use eyeball::{AsyncLock, ObservableWriteGuard, SharedObservable};
use eyeball_im::VectorDiff;
use matrix_sdk_base::{
    apply_redaction, check_validity_of_replacement_events,
    deserialized_responses::ThreadSummary,
    event_cache::{
        Event, Gap,
        store::EventCacheStoreLockGuard,
        thread::{CountedReplies, ThreadInfo},
    },
    linked_chunk::{
        ChunkContent, ChunkIdentifierGenerator, LinkedChunkId, OwnedLinkedChunkId, Position,
        Update, lazy_loader,
    },
    serde_helpers::{extract_redaction_target, extract_thread_root},
    sync::Timeline,
};
use matrix_sdk_common::executor::spawn;
use ruma::{
    EventId, OwnedEventId, OwnedRoomId, OwnedUserId,
    events::{
        receipt::ReceiptEventContent, relation::RelationType,
        room::redaction::SyncRoomRedactionEvent,
    },
    room_version_rules::RoomVersionRules,
};
use tracing::{debug, error, instrument, trace};

#[cfg(feature = "e2e-encryption")]
use super::super::super::redecryptor::MaybeResolvedEvent;
use super::{
    super::{
        super::{
            EventCacheError, Result, bundles,
            deduplicator::{DeduplicationOutcome, filter_duplicate_events},
            media::{forget_media_in, forget_media_of_redacted},
            persistence::{
                cached_event_is_deleted, find_event, find_event_with_relations, keep_push_actions,
                load_linked_chunk_metadata, record_deleted_without_copy, send_updates_to_store,
                would_overwrite_redaction,
            },
            states::{ReloadPreprocessing, StateLockReadGuard, StateLockWriteGuard},
            thread_gaps,
        },
        EventLocation,
        event_linked_chunk::{EventLinkedChunk, sort_positions_descending},
        read_receipts::{
            MaybeReceiptEventContent, ThreadReadReceiptEventFilter, compute_unread_counts,
        },
        subscriber::SubscribersHandle,
    },
    ThreadEventCacheUpdateSender,
};
#[cfg(feature = "e2e-encryption")]
use crate::event_cache::redecryptor;
use crate::{event_cache::caches::room::LinkedChunkUpdateSender, room::WeakRoom};

/// Changed for Dirac: what changed in a thread since its replies were last
/// counted, see [`StateLockWriteGuard::update_thread_summary`].
#[derive(Debug, Default)]
pub struct SummaryChange {
    /// The replies a sync brought that the thread did not hold, oldest first.
    pub new_replies: Vec<OwnedEventId>,
    /// How many of its replies were deleted.
    pub deleted_replies: u32,
}

pub struct ThreadEventCacheState {
    /// The room owning this thread.
    pub room_id: OwnedRoomId,

    /// The ID of the thread root event, which is the first event in the thread
    /// (and eventually the first in the linked chunk).
    pub thread_id: OwnedEventId,

    /// A weak reference to the actual room.
    weak_room: WeakRoom,

    /// The user's own user id.
    pub own_user_id: OwnedUserId,

    /// The rules for the version of this room.
    room_version_rules: RoomVersionRules,

    /// The linked chunk for this thread.
    pub(super) thread_linked_chunk: EventLinkedChunk,

    /// The information related to this thread, [`ThreadInfo`].
    pub thread_info: SharedObservable<ThreadInfo, AsyncLock>,

    /// A clone of [`super::ThreadEventCacheInner::update_sender`].
    ///
    /// This is used only by the [`LockedThreadEventCacheState::read`] and
    /// [`LockedThreadEventCacheState::write`] when the state must be reset.
    pub update_sender: ThreadEventCacheUpdateSender,

    /// A sender for the globally observable linked chunk updates that happened
    /// during a sync or a back-pagination.
    ///
    /// See also [`super::super::EventCacheInner::linked_chunk_update_sender`].
    linked_chunk_update_sender: LinkedChunkUpdateSender,

    /// Have we ever waited for a previous-batch-token to come from sync, in the
    /// context of pagination? We do this at most once per room/thread (?), the
    /// first time we try to run backward pagination. We reset that upon
    /// clearing the timeline events.
    waited_for_initial_prev_token: bool,

    /// A handle for subscribers.
    subscribers_handle: SubscribersHandle,

    /// Changed for Dirac: a handle for the holds on the loaded events, taken
    /// while the thread is shown (see `ThreadEventCache::hold`). A held thread
    /// keeps them over a sync with a gap.
    holds_handle: SubscribersHandle,
}

impl ThreadEventCacheState {
    /// Changed for Dirac: whether this thread state has no active subscribers
    /// and no active holds.
    pub(in crate::event_cache) fn is_idle(&self) -> bool {
        self.subscribers_handle.count() == 0 && self.holds_handle.count() == 0
    }
    /// Create a new state, or reload it from storage if it's been enabled.
    ///
    /// Not all events are going to be loaded. Only a portion of them. The
    /// [`EventLinkedChunk`] relies on a [`LinkedChunk`] to store all events.
    /// Only the last chunk will be loaded. It means the events are loaded from
    /// the most recent to the oldest. To load more events, see
    /// [`ThreadPagination`].
    ///
    /// [`LinkedChunk`]: matrix_sdk_common::linked_chunk::LinkedChunk
    /// [`ThreadPagination`]: super::pagination::ThreadPagination
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        room_id: OwnedRoomId,
        thread_id: OwnedEventId,
        weak_room: WeakRoom,
        own_user_id: OwnedUserId,
        room_version_rules: RoomVersionRules,
        store_guard: EventCacheStoreLockGuard,
        update_sender: ThreadEventCacheUpdateSender,
        linked_chunk_update_sender: LinkedChunkUpdateSender,
    ) -> Result<Self> {
        let linked_chunk_id = LinkedChunkId::Thread(&room_id, &thread_id);

        // Changed for Dirac: what is loaded is taken as in step with the
        // store, as for a room: a write that an earlier state of this thread
        // left running (its caller cancelled, then the thread evicted as
        // idle) is waited for first. Otherwise the reload misses what it
        // brings and its chunk identifiers can collide with the late write's.
        EventCacheStoreLockGuard::pending_writes(&store_guard).settled().await;

        // Load the thread info.
        //
        // It will register the thread in the list of threads. It does nothing
        // regarding events or linked chunks.
        let mut thread_info = store_guard
            .load_thread_info(&room_id, &thread_id, true)
            .await?
            .expect("The default `ThreadInfo` has been created, it cannot be `None`");

        // Changed for Dirac: events stored before the thread kept the gaps of
        // its room may miss some without a trace: they are read again.
        if !thread_info.follows_gaps {
            store_guard.handle_linked_chunk_updates(linked_chunk_id, vec![Update::Clear]).await?;
            thread_info.follows_gaps = true;
            store_guard.update_thread_info(&room_id, &thread_id, &thread_info).await?;
        }

        // Load the full linked chunk's metadata, so as to feed the order
        // tracker.
        //
        // If loading the full linked chunk failed, we'll clear the event cache,
        // as it indicates that at some point, there's some malformed data.
        let mut full_linked_chunk_metadata =
            match load_linked_chunk_metadata(&store_guard, linked_chunk_id).await {
                Ok(metas) => metas,
                Err(err) => {
                    error!("error when loading a linked chunk's metadata from the store: {err}");

                    // Try to clear storage for this thread.
                    store_guard
                        .handle_linked_chunk_updates(linked_chunk_id, vec![Update::Clear])
                        .await?;

                    // Restart with an empty linked chunk.
                    None
                }
            };

        let linked_chunk = match store_guard
            .load_last_chunk(linked_chunk_id)
            .await
            .map_err(EventCacheError::from)
            .and_then(|(last_chunk, chunk_identifier_generator)| {
                lazy_loader::from_last_chunk(last_chunk, chunk_identifier_generator)
                    .map_err(EventCacheError::from)
            }) {
            Ok(linked_chunk) => linked_chunk,
            Err(err) => {
                error!("error when loading a linked chunk's latest chunk from the store: {err}");

                // The metadata no longer reflects the storage, which is about
                // to be cleared. Drop it, so that the order
                // tracker doesn't start from a stale state.
                full_linked_chunk_metadata = None;

                // Try to clear storage for this thread.
                store_guard
                    .handle_linked_chunk_updates(linked_chunk_id, vec![Update::Clear])
                    .await?;

                None
            }
        };

        let mut state = ThreadEventCacheState {
            room_id,
            thread_id,
            weak_room,
            own_user_id,
            room_version_rules,
            thread_linked_chunk: EventLinkedChunk::with_initial_linked_chunk(
                linked_chunk,
                full_linked_chunk_metadata,
            ),
            thread_info: SharedObservable::new_async(thread_info),
            update_sender,
            linked_chunk_update_sender,
            waited_for_initial_prev_token: false,
            subscribers_handle: SubscribersHandle::default(),
            holds_handle: SubscribersHandle::default(),
        };

        // Changed for Dirac: what syncs skipped of the room while the thread
        // was not loaded.
        if let Some(token) = thread_gaps::load(&state.weak_room).await?.token {
            state.take_in_room_gap(&token, &store_guard).await?;
        }
        state.load_before_last_gap(&store_guard).await;
        // Nobody observes the thread yet.
        let _ = state.thread_linked_chunk.updates_as_vector_diffs();

        Ok(state)
    }

    /// Changed for Dirac: takes in that a sync skipped a part of the room, the
    /// gap `token`: what it skipped of the thread is missing after the events
    /// held so far. A thread that holds no event misses nothing: it is read
    /// from its end.
    ///
    /// Returns whether the thread has a new gap.
    pub async fn take_in_room_gap(
        &mut self,
        token: &str,
        store: &EventCacheStoreLockGuard,
    ) -> Result<bool> {
        if self.thread_info.read().await.room_gap.as_deref() == Some(token) {
            return Ok(false);
        }

        let has_new_gap = self.thread_linked_chunk.chunks().any(|chunk| {
            matches!(chunk.content(), ChunkContent::Items(events) if !events.is_empty())
                || chunk.lazy_previous().is_some()
        });
        if has_new_gap {
            self.thread_linked_chunk.push_gap(Gap { token: token.to_owned() });
            // Nothing is known between this gap and one before it.
            self.thread_linked_chunk.remove_gaps_followed_by_a_gap();
            self.propagate_changes(store).await?;
        }

        // After the gap is stored: a gap taken in twice costs a request, one
        // forgotten would cost the replies.
        let mut thread_info = self.thread_info.write().await;
        ObservableWriteGuard::update(&mut thread_info, |info| {
            info.room_gap = Some(token.to_owned());
        });
        store.update_thread_info(&self.room_id, &self.thread_id, &thread_info).await?;

        Ok(has_new_gap)
    }

    /// Changed for Dirac: loads the events before a gap after the newest
    /// stored event, when none is loaded, so that the thread shows what it
    /// holds.
    async fn load_before_last_gap(&mut self, store: &EventCacheStoreLockGuard) {
        while self.thread_linked_chunk.last_chunk_as_gap().is_some()
            && self.thread_linked_chunk.events().next().is_none()
        {
            let linked_chunk_id = LinkedChunkId::Thread(&self.room_id, &self.thread_id);
            let first = self.thread_linked_chunk.first_chunk().identifier();
            match store.load_previous_chunk(linked_chunk_id, first).await {
                Ok(Some(previous)) => {
                    if let Err(error) = self.thread_linked_chunk.insert_new_chunk_as_first(previous)
                    {
                        error!(%error, "a thread's stored chunk does not fit before its last gap");
                        return;
                    }
                    // It comes from the store.
                    let _ = self.thread_linked_chunk.store_updates().take();
                }
                Ok(None) => return,
                // A pagination tries again, and tells of the error.
                Err(error) => {
                    error!(%error, "could not load the chunk before a thread's last gap");
                    return;
                }
            }
        }
    }

    /// If storage is enabled, unload all the chunks, then reloads only the last
    /// one.
    ///
    /// If storage's enabled, return a diff update that starts with a clear of
    /// all events; as a result, the caller may override any pending diff
    /// updates with the result of this function.
    ///
    /// Otherwise, returns `None`.
    #[instrument(skip(self, store))]
    async fn shrink_to_last_reloaded_chunk(
        &mut self,
        store: &EventCacheStoreLockGuard,
    ) -> Result<()> {
        // Attempt to load the last chunk.
        let linked_chunk_id = LinkedChunkId::Thread(&self.room_id, &self.thread_id);

        let mut full_linked_chunk_metadata =
            match load_linked_chunk_metadata(store, linked_chunk_id).await {
                Ok(metas) => metas,
                Err(err) => {
                    error!("error when reloading a linked chunk's metadata from the store: {err}");

                    // Try to clear storage for this thread.
                    store.handle_linked_chunk_updates(linked_chunk_id, vec![Update::Clear]).await?;

                    // Restart with an empty linked chunk.
                    None
                }
            };

        let (last_chunk, chunk_identifier_generator) =
            match store.load_last_chunk(linked_chunk_id).await {
                Ok(pair) => pair,

                Err(err) => {
                    // If loading the last chunk failed, clear the entire linked
                    // chunk.
                    error!("error when reloading a linked chunk from memory: {err}");

                    // The metadata no longer reflects the storage, which is
                    // about to be cleared. Drop it, so that the order tracker
                    // doesn't start from a stale state.
                    full_linked_chunk_metadata = None;

                    // Clear storage for this thread.
                    store.handle_linked_chunk_updates(linked_chunk_id, vec![Update::Clear]).await?;

                    // Restart with an empty linked chunk.
                    (None, ChunkIdentifierGenerator::new_from_scratch())
                }
            };

        debug!("unloading the linked chunk, and resetting it to its last chunk");

        // Remove all the chunks from the linked chunks, except for the last
        // one, and updates the chunk identifier generator.
        if let Err(err) = self.thread_linked_chunk.shrink_to_last_reloaded_chunk(
            last_chunk,
            chunk_identifier_generator,
            full_linked_chunk_metadata,
        ) {
            error!("error when replacing the linked chunk: {err}");

            self.thread_linked_chunk.reset();
            self.propagate_changes(store).await?;

            // Reset the pagination state too: pretend we never waited for the
            // initial prev-batch token, and indicate that we're not at the
            // start of the timeline, since we don't know about that anymore.
            self.waited_for_initial_prev_token = false;

            return Ok(());
        }

        self.load_before_last_gap(store).await;

        Ok(())
    }

    pub async fn propagate_changes(&mut self, store: &EventCacheStoreLockGuard) -> Result<()> {
        let updates = self.thread_linked_chunk.store_updates().take();

        self.send_updates_to_store(updates, store).await
    }

    async fn send_updates_to_store(
        &mut self,
        updates: Vec<Update<Event, Gap>>,
        store: &EventCacheStoreLockGuard,
    ) -> Result<()> {
        let linked_chunk_id =
            OwnedLinkedChunkId::Thread(self.room_id.clone(), self.thread_id.clone());

        send_updates_to_store(store, linked_chunk_id, &self.linked_chunk_update_sender, updates)
            .await
    }
}

impl<'a> StateLockReadGuard<'a, ThreadEventCacheState> {
    /// Return a read-only reference to the underlying thread linked chunk.
    pub fn thread_linked_chunk(&self) -> &EventLinkedChunk {
        &self.state.thread_linked_chunk
    }

    /// Return a reference to subscribers handle.
    pub fn subscribers_handle(&self) -> &SubscribersHandle {
        &self.state.subscribers_handle
    }

    /// Changed for Dirac: see `ThreadEventCache::hold`.
    pub fn holds_handle(&self) -> &SubscribersHandle {
        &self.state.holds_handle
    }

    /// See documentation of [`find_event`].
    #[cfg(test)]
    pub(in super::super) async fn find_event(
        &self,
        event_id: &EventId,
    ) -> Result<Option<(EventLocation, Event)>> {
        find_event(event_id, &self.room_id, &self.thread_linked_chunk, &self.store).await
    }

    /// See documentation of [`find_event_with_relations`].
    pub async fn find_event_with_relations(
        &self,
        event_id: &EventId,
        filters: Option<Vec<RelationType>>,
    ) -> Result<Option<(Event, Vec<Event>)>> {
        find_event_with_relations(
            event_id,
            &self.room_id,
            filters,
            &self.thread_linked_chunk,
            &self.store,
        )
        .await
    }
}

impl<'a> StateLockWriteGuard<'a, ThreadEventCacheState> {
    /// Return a read-only reference to the underlying thread linked chunk.
    pub fn thread_linked_chunk(&self) -> &EventLinkedChunk {
        &self.state.thread_linked_chunk
    }

    /// Return a mutable reference to the underlying thread linked chunk.
    pub fn thread_linked_chunk_mut(&mut self) -> &mut EventLinkedChunk {
        &mut self.state.thread_linked_chunk
    }

    /// Get the `waited_for_initial_prev_token` value.
    pub fn waited_for_initial_prev_token(&self) -> bool {
        self.state.waited_for_initial_prev_token
    }

    /// Get the `waited_for_initial_prev_token` value.
    pub fn waited_for_initial_prev_token_mut(&mut self) -> &mut bool {
        &mut self.state.waited_for_initial_prev_token
    }

    /// Reload the thread: only the last events will be reloaded, shrinking the
    /// in-memory size of the cache.
    ///
    /// If `preprocessing` is set to [`ReloadPreprocessing::ForgetAll`], all
    /// events will be erased before reloaded.
    #[must_use = "Propagate `VectorDiff` updates via `TimelineVectorDiffs`"]
    pub async fn reload(
        &mut self,
        preprocessing: ReloadPreprocessing,
    ) -> Result<(Vec<VectorDiff<Event>>, ThreadSummary)> {
        match preprocessing {
            ReloadPreprocessing::ForgetAll => {
                // Clear the `LinkedChunk` and broadcast the updates to the
                // store.

                self.thread_linked_chunk_mut().reset();
                self.state.propagate_changes(&self.store).await?;

                // Reset the pagination state too: pretend we never waited for
                // the initial prev-batch token, and indicate that we're not at
                // the start of the timeline, since we don't know about that
                // anymore.
                *self.waited_for_initial_prev_token_mut() = false;

                // Changed for Dirac: nor what was counted in it.
                self.keep_summary(None, 0, None).await?;
            }

            ReloadPreprocessing::None => {}
        }

        self.state.shrink_to_last_reloaded_chunk(&self.store).await?;

        let thread_summary = self.update_thread_summary(SummaryChange::default()).await?;

        Ok((self.thread_linked_chunk_mut().updates_as_vector_diffs(), thread_summary))
    }

    /// Takes in the events a sync brought of the thread.
    ///
    /// Changed for Dirac: returns the replies new to the thread too, oldest
    /// first.
    #[must_use = "Propagate `VectorDiff` updates via `TimelineVectorDiffs`"]
    pub async fn handle_sync(
        &mut self,
        mut timeline: Timeline,
        read_receipts: &MaybeReceiptEventContent,
    ) -> Result<(bool, Vec<VectorDiff<Event>>, Vec<OwnedEventId>)> {
        // Changed for Dirac: a thread that holds events already has the gap
        // this sync left, if it left one (see `take_in_room_gap`); without one
        // it follows on from what it holds. The homeservers send a token with
        // every answer. One that holds none is read back from here.
        if self.state.thread_linked_chunk.events().next().is_some() {
            timeline.prev_batch = None;
        }
        let follows_gap = self.state.thread_linked_chunk.last_chunk_as_gap().is_some();
        let prev_batch_token = &timeline.prev_batch;

        let DeduplicationOutcome {
            all_events: events,
            in_memory_duplicated_event_ids,
            in_store_duplicated_event_ids,
            non_empty_all_duplicates: all_duplicates,
            media_of_redacted,
        } = filter_duplicate_events(
            &self.state.own_user_id,
            &self.store,
            LinkedChunkId::Thread(&self.state.room_id, &self.state.thread_id),
            &self.state.thread_linked_chunk,
            timeline.events,
        )
        .await?;
        // Changed for Dirac: a deleted copy brought by this sync takes the
        // media of the copy it replaces out of the media store.
        forget_media_in(&self.state.weak_room, media_of_redacted).await;

        if all_duplicates {
            // If all events are duplicates, we don't need to do anything;
            // ignore the new events.
            //
            // We might have a new read receipt, though! If that's the case,
            // handle it for unread counts tracking.
            //
            // Post-process the ephemeral events.
            self.post_process_upserted_events(empty(), read_receipts.as_ref()).await?;

            return Ok((false, Vec::new(), Vec::new()));
        }

        let new_replies = events
            .iter()
            .filter(|event| {
                extract_thread_root(event.raw()).as_ref() == Some(&self.state.thread_id)
            })
            .filter_map(|event| event.event_id().map(ToOwned::to_owned))
            .filter(|event_id| {
                !in_memory_duplicated_event_ids
                    .iter()
                    .chain(&in_store_duplicated_event_ids)
                    .any(|(known, _)| known == event_id)
            })
            .collect();

        let has_new_gap = prev_batch_token.is_some();

        // If we've never waited for an initial previous-batch token, and we've
        // now inserted a gap, no need to wait for a previous-batch token later.
        if !self.state.waited_for_initial_prev_token && has_new_gap {
            self.state.waited_for_initial_prev_token = true;
        }

        // Remove the old duplicated events.
        //
        // We don't have to worry about the removals can change the position of
        // the existing events, because we are pushing all _new_ `events` at the
        // back.
        self.remove_events(in_memory_duplicated_event_ids, in_store_duplicated_event_ids).await?;

        self.state.thread_linked_chunk.push_live_events(
            prev_batch_token.as_ref().map(|prev_token| Gap { token: prev_token.clone() }),
            &events,
        );
        // Changed for Dirac: as in the room, the later gap reaches what is
        // missing before the earlier.
        if has_new_gap {
            self.state.thread_linked_chunk.remove_gaps_followed_by_a_gap();
        }

        // Update the store.
        self.state.propagate_changes(&self.store).await?;

        // Post-process newly inserted events.
        self.post_process_upserted_events(events.iter(), read_receipts.as_ref()).await?;

        // Changed for Dirac: a held thread keeps its loaded events, and the
        // gap between them and the new ones; its back-pagination takes the
        // newest gap first.
        if timeline.limited && (has_new_gap || follows_gap) && self.state.holds_handle.count() == 0
        {
            // If there was a previous batch token for a limited timeline,
            // unload the chunks so it only contains the last one; otherwise,
            // there might be a valid gap in between, and observers may not
            // render it (yet).
            //
            // We must do this _after_ persisting these events to storage.
            self.state.shrink_to_last_reloaded_chunk(&self.store).await?;
        }

        let timeline_event_diffs = self.state.thread_linked_chunk.updates_as_vector_diffs();

        Ok((has_new_gap, timeline_event_diffs, new_replies))
    }

    /// Post-process newly inserted or updated events.
    pub(super) async fn post_process_upserted_events<'i, I>(
        &mut self,
        events: I,
        receipt_event: Option<&ReceiptEventContent>,
    ) -> Result<()>
    where
        I: Iterator<Item = &'i Event>,
    {
        #[cfg(feature = "e2e-encryption")]
        let room = self.state.weak_room.get();

        for event in events {
            // Handle redaction.
            self.maybe_apply_new_redaction(event).await?;
            // Changed for Dirac: a bundled edit known deleted goes from the
            // copy that carries it.
            self.drop_deleted_bundled_edits(event).await?;
            bundles::record_carriers(&self.store, &self.state.weak_room, event).await?;

            // Save a bundled thread event, if there was one.
            #[cfg_attr(not(feature = "e2e-encryption"), allow(unused_mut))]
            if let Some(mut bundled_thread) = event.bundled_latest_thread_event() {
                if would_overwrite_redaction(&self.store, &self.state.weak_room, &bundled_thread)
                    .await?
                {
                    continue;
                }
                // Attempt to decrypt the bundled thread event in place. No-op
                // if unencrypted or we know concretely why it
                // can't be decrypted.
                #[cfg(feature = "e2e-encryption")]
                redecryptor::try_decrypt_in_place(&mut bundled_thread, room.as_ref()).await;
                if let Some(without) = bundles::without_deleted_bundled_edits(
                    &self.store,
                    &self.state.weak_room,
                    &bundled_thread,
                )
                .await?
                {
                    bundled_thread = without;
                }
                bundles::record_carriers(&self.store, &self.state.weak_room, &bundled_thread)
                    .await?;
                keep_push_actions(&self.store, &self.state.weak_room, &mut bundled_thread).await?;
                self.save_events([bundled_thread]).await?;
            }
        }

        self.update_read_receipts(receipt_event).await?;

        Ok(())
    }

    /// Update read receipts for all events in the thread, based on the current
    /// state of the in-memory linked chunk.
    pub async fn update_read_receipts(
        &mut self,
        receipt_event: Option<&ReceiptEventContent>,
    ) -> Result<()> {
        let Some(room) = self.state.weak_room.get() else {
            debug!("can't update read receipts: client's closing");
            return Ok(());
        };

        let prev_read_receipts = self.state.thread_info.read().await.read_receipts.clone();
        let mut read_receipts = prev_read_receipts.clone();

        let client = room.client();
        let event_filter = ThreadReadReceiptEventFilter::new(&self.state, client.state_store());

        compute_unread_counts(
            &self.state.own_user_id,
            receipt_event,
            &self.state.thread_linked_chunk,
            &event_filter,
            &mut read_receipts,
            None,
        )
        .await;

        if prev_read_receipts != read_receipts {
            // The read receipt has changed!
            //
            // Changed for Dirac: a failed save is an error, so the sync
            // response that brought this is not taken in whole.
            if let Err(error) = self
                .update_thread_info(|thread_info| {
                    thread_info.read_receipts = read_receipts;
                })
                .await
            {
                error!(?self.state.room_id, ?self.state.thread_id, ?error, "Failed to update the `ThreadInfo`");
                return Err(error);
            }
        }

        Ok(())
    }

    /// Changed for Dirac: whether every event of the thread is loaded, from its
    /// root to its newest, with no gap.
    fn holds_whole_thread(&self) -> bool {
        let chunk = self.thread_linked_chunk();
        chunk.first_chunk().is_definitive_head()
            && chunk.rgap().is_none()
            && chunk
                .events()
                .next()
                .is_some_and(|(_, first)| first.event_id() == Some(&self.state.thread_id))
    }

    /// Update the [`ThreadSummary`] for this thread, and return a copy of it.
    ///
    /// Changed for Dirac: the replies the store holds are all of them only
    /// once the whole thread is loaded. Until then the count known so far (what
    /// the homeserver counted, see [`Self::take_count`]) stands, and `change`
    /// is added to it.
    pub(super) async fn update_thread_summary(
        &mut self,
        change: SummaryChange,
    ) -> Result<ThreadSummary> {
        // Read the latest number of thread replies from the store.
        //
        // Implementation note: since this is based on the `m.relates_to`
        // field, and that field can only be present on room messages, we
        // don't have to worry about filtering out aggregation events (like
        // reactions/edits/etc.). Pretty neat, huh?
        let num_held = self
            .store
            .find_event_relations(&self.room_id, &self.thread_id, Some(&[RelationType::Thread]))
            .await?
            .len();
        let num_held = u32::try_from(num_held).unwrap_or(u32::MAX);

        let whole = self.holds_whole_thread();
        let known = self.state.thread_info.read().await.clone();
        let mut counted = known.counted.clone();
        let num_replies = if whole {
            num_held
        } else {
            if let Some(counted) = &mut counted {
                counted.replies = counted.replies.saturating_sub(change.deleted_replies);
            }
            // The homeserver counted the replies up to the latest it told of:
            // when that one comes in, only those after it are new to the count.
            let recounted = counted.as_ref().and_then(|counted| {
                let at =
                    change.new_replies.iter().position(|id| Some(id) == counted.latest.as_ref())?;
                Some((counted.replies, change.new_replies.len() - at - 1))
            });
            let (base, new) = recounted.unwrap_or((
                known.number_of_replies.saturating_sub(change.deleted_replies),
                change.new_replies.len(),
            ));
            base.saturating_add(u32::try_from(new).unwrap_or(u32::MAX)).max(num_held)
        };

        // Find the latest event ID, if and only if we consider there is at
        // least 1 reply.
        //
        // This last check is important: all in-thread events can be redacted,
        // so `num_replies` would be zero, and in that case, we don't want to
        // spend time trying to find the `latest_event_id`.
        let latest_event_id = if num_replies > 0 {
            // Find the last non-edit, non-redaction, non-redacted event.
            //
            // TODO(@hywan): This is inefficient. We are bending the
            // `LatestEvent` API here. Ultimately, we want to delegate the
            // computation of `ThreadSummary` to `LatestEvent` instead of
            // committing crimes like these ones.
            let mut latest_event_id = self
                .thread_linked_chunk()
                .revents()
                .find(|(_position, event)| {
                    crate::latest_events::filter_timeline_event(
                        event,
                        None,
                        &self.state.own_user_id,
                        None,
                    )
                    .is_break()
                })
                .and_then(|(_position, event)| event.event_id().map(ToOwned::to_owned));

            // If there's an edit to the latest event in the thread, use the
            // latest edit event ID as the latest event ID for the thread
            // summary.
            //
            // TODO(@hywan): This is one of the inefficiency I am talking about
            // above.
            if let Some(event_id) = &mut latest_event_id
                && let Some((original_event, edits)) = self
                    .find_event_with_relations(event_id, Some(vec![RelationType::Replacement]))
                    .await?
            {
                let latest_valid_edit = edits.into_iter().rfind(|edit| {
                    let original_json = original_event.raw();
                    let original_encryption_info = original_event.encryption_info();
                    let replacement_json = edit.raw();
                    let replacement_encryption_info = edit.encryption_info();

                    check_validity_of_replacement_events(
                        original_json,
                        original_encryption_info.map(|v| &**v),
                        replacement_json,
                        replacement_encryption_info.map(|v| &**v),
                    )
                    .is_ok()
                });

                if let Some(latest_valid_edit) = latest_valid_edit {
                    latest_event_id = latest_valid_edit.event_id().map(ToOwned::to_owned);
                }
            }

            // Changed for Dirac: what is known to be later than everything
            // loaded (a gap follows it), or is all that is known, stays.
            if let Some(latest) = &known.latest_event
                && (latest_event_id.is_none()
                    || self.thread_linked_chunk().last_chunk_as_gap().is_some())
                && self
                    .find_event(latest)
                    .await?
                    .is_none_or(|(_, event)| !cached_event_is_deleted(&event))
            {
                latest_event_id = Some(latest.clone());
            }

            latest_event_id
        } else {
            None
        };

        if whole {
            counted =
                Some(CountedReplies { replies: num_replies, latest: latest_event_id.clone() });
        }
        self.keep_summary(latest_event_id, num_replies, counted).await
    }

    /// Changed for Dirac: the summary after older replies came in, if that
    /// changed it.
    pub(super) async fn changed_summary(&mut self) -> Result<Option<ThreadSummary>> {
        let known = self.state.thread_info.read().await.clone();
        let summary = self.update_thread_summary(SummaryChange::default()).await?;
        Ok((summary.num_replies != known.number_of_replies
            || summary.latest_reply != known.latest_event)
            .then_some(summary))
    }

    async fn keep_summary(
        &mut self,
        latest_reply: Option<OwnedEventId>,
        num_replies: u32,
        counted: Option<CountedReplies>,
    ) -> Result<ThreadSummary> {
        self.update_thread_info(|thread_info| {
            thread_info.latest_event = latest_reply.clone();
            thread_info.number_of_replies = num_replies;
            thread_info.counted = counted;
        })
        .await?;

        Ok(ThreadSummary { latest_reply, num_replies })
    }

    /// Changed for Dirac: takes in what the homeserver counted in the thread.
    ///
    /// `fresh` tells that it was counted just now. Otherwise it is from a copy
    /// of the root that may be older than what is known: it is taken only if
    /// nothing was counted before.
    ///
    /// Returns the summary, if it changed.
    pub(super) async fn take_count(
        &mut self,
        told: &ThreadSummary,
        fresh: bool,
    ) -> Result<Option<ThreadSummary>> {
        let known = self.state.thread_info.read().await.clone();
        if self.holds_whole_thread() || (!fresh && known.counted.is_some()) {
            return Ok(None);
        }

        // The replies loaded after the latest the homeserver counted came in
        // since.
        let mut after = 0;
        let mut holds_latest = false;
        for (_, event) in self.thread_linked_chunk().revents() {
            if event.event_id() == told.latest_reply.as_deref() {
                holds_latest = true;
                break;
            }
            if extract_thread_root(event.raw()).as_ref() == Some(&self.state.thread_id) {
                after += 1;
            }
        }

        let (mut num_replies, latest) = if holds_latest {
            let latest = if after > 0 { known.latest_event.clone() } else { None };
            (told.num_replies.saturating_add(after), latest.or_else(|| told.latest_reply.clone()))
        } else if told.latest_reply.is_some() && self.is_newer(told, &known).await? {
            (told.num_replies, told.latest_reply.clone())
        } else {
            // It tells of a time before the newest reply loaded here.
            (
                told.num_replies.max(known.number_of_replies),
                known.latest_event.clone().or_else(|| told.latest_reply.clone()),
            )
        };
        if !fresh {
            num_replies = num_replies.max(known.number_of_replies);
        }

        let counted =
            CountedReplies { replies: told.num_replies, latest: told.latest_reply.clone() };
        let changed = num_replies != known.number_of_replies || latest != known.latest_event;
        let summary = self.keep_summary(latest, num_replies, Some(counted)).await?;
        Ok(changed.then_some(summary))
    }

    /// Whether the latest reply `told` is newer than the one known, by the time
    /// they were sent: no order tells it of a reply that is not loaded.
    async fn is_newer(&self, told: &ThreadSummary, known: &ThreadInfo) -> Result<bool> {
        let Some(known) = &known.latest_event else { return Ok(true) };
        let Some(told) = &told.latest_reply else { return Ok(false) };
        let Some((_, known)) = self.find_event(known).await? else { return Ok(true) };
        if cached_event_is_deleted(&known) {
            return Ok(true);
        }
        let Some((_, told)) = self.find_event(told).await? else { return Ok(true) };
        Ok(told.timestamp_raw() >= known.timestamp_raw())
    }

    /// Update the [`ThreadInfo`].
    ///
    /// No updates is emitted.
    async fn update_thread_info<F>(&mut self, update: F) -> Result<()>
    where
        F: FnOnce(&mut ThreadInfo),
    {
        let mut thread_info = self.state.thread_info.write().await;

        ObservableWriteGuard::update(&mut thread_info, update);

        Ok(self
            .store
            .update_thread_info(&self.state.room_id, &self.state.thread_id, &thread_info)
            .await?)
    }

    /// If the given event is a redaction, try to retrieve the
    /// to-be-redacted event in the chunk, and replace it by the
    /// redacted form.
    #[instrument(skip_all)]
    async fn maybe_apply_new_redaction(&mut self, event: &Event) -> Result<()> {
        let Some(event_id) =
            extract_redaction_target(event.raw(), &self.room_version_rules.redaction)
        else {
            return Ok(());
        };

        // Replace the redacted event by a redacted form, if we knew about it.
        // Changed for Dirac: the copies known to carry it bundled drop it,
        // also when the cache does not hold the event itself.
        self.drop_edit_from_carriers(&event_id).await?;

        let Some((location, mut target_event)) = self.find_event(&event_id).await? else {
            trace!("redacted event is missing from the linked chunk");
            return Ok(());
        };

        // Changed for Dirac: read before the redaction removes it.
        let replaced = bundles::replaced_event(&target_event);

        let target_event_raw = target_event.raw();

        // Don't redact already redacted events.
        if let Ok(deserialized) = target_event_raw.deserialize()
            && deserialized.is_redacted()
        {
            return Ok(());
        }

        if let Some(redacted_event) = apply_redaction(
            target_event_raw,
            event.raw().cast_ref_unchecked::<SyncRoomRedactionEvent>(),
            &self.room_version_rules.redaction,
        ) {
            // It's safe to cast `redacted_event` here:
            //
            // - either the event was an `AnyTimelineEvent` cast to
            //   `AnySyncTimelineEvent` when calling .raw(), so it's still one
            //   under the hood.
            // - or it wasn't, and it's a plain `AnySyncTimelineEvent` in this
            //   case.
            let before = target_event.clone();
            target_event.replace_raw(redacted_event.cast_unchecked());

            self.replace_event_at(location, target_event.clone()).await?;
            // Changed for Dirac: its media leave the media store.
            forget_media_of_redacted(&self.state.weak_room, &before, &target_event).await;
        }

        if let Some(replaced) = replaced {
            self.drop_bundled_edit(&replaced, &event_id).await?;
        }
        Ok(())
    }

    /// Changed for Dirac: drops the redacted edit `edit_id` where the cache
    /// holds it bundled: with the event it replaces, and with that event's
    /// thread root, whose bundled latest reply it may be.
    async fn drop_bundled_edit(&mut self, replaced: &EventId, edit_id: &EventId) -> Result<()> {
        let Some((location, event)) = self.find_event(replaced).await? else {
            return Ok(());
        };
        let root = extract_thread_root(event.raw());
        if let Some(without) = bundles::without_bundled_edit(&event, edit_id) {
            self.replace_event_at(location, without).await?;
        }
        if let Some(root) = root
            && let Some((location, event)) = self.find_event(&root).await?
            && let Some(without) = bundles::without_bundled_edit(&event, edit_id)
        {
            self.replace_event_at(location, without).await?;
        }
        Ok(())
    }

    /// Changed for Dirac: drops the deleted edit `edit_id` from the copies the
    /// state store says carry it bundled ([`bundles::record_carriers`]), and
    /// keeps its deletion for a copy that comes later.
    async fn drop_edit_from_carriers(&mut self, edit_id: &EventId) -> Result<()> {
        let carriers = bundles::carriers(&self.state.weak_room, edit_id).await?;
        if carriers.is_empty() {
            return Ok(());
        }
        for carrier in &carriers {
            if let Some((location, event)) = self.find_event(carrier).await?
                && let Some(without) = bundles::without_bundled_edit(&event, edit_id)
            {
                self.replace_event_at(location, without).await?;
            }
        }
        if let Some(room) = self.state.weak_room.get() {
            record_deleted_without_copy(&room.client(), room.room_id(), &[edit_id.to_owned()])
                .await?;
        }
        Ok(())
    }

    /// Changed for Dirac: drops the bundled edits of `event` that the cache
    /// knows deleted from the copy it holds.
    async fn drop_deleted_bundled_edits(&mut self, event: &Event) -> Result<()> {
        if !bundles::may_carry_edits(event) {
            return Ok(());
        }
        let Some(event_id) = event.event_id() else { return Ok(()) };
        if let Some(without) =
            bundles::without_deleted_bundled_edits(&self.store, &self.state.weak_room, event)
                .await?
            && let Some((location, _)) = self.find_event(&event_id).await?
        {
            self.replace_event_at(location, without).await?;
        }
        Ok(())
    }

    /// See documentation of [`find_event`].
    pub(super) async fn find_event(
        &self,
        event_id: &EventId,
    ) -> Result<Option<(EventLocation, Event)>> {
        find_event(event_id, &self.room_id, &self.thread_linked_chunk, &self.store).await
    }

    /// See documentation of [`find_event_with_relations`].
    pub async fn find_event_with_relations(
        &self,
        event_id: &EventId,
        filters: Option<Vec<RelationType>>,
    ) -> Result<Option<(Event, Vec<Event>)>> {
        find_event_with_relations(
            event_id,
            &self.room_id,
            filters,
            &self.thread_linked_chunk,
            &self.store,
        )
        .await
    }

    /// Replaces a single event, be it saved in memory or in the store.
    ///
    /// If it was saved in memory, this will emit a notification to observers
    /// that a single item has been replaced. Otherwise, such a notification is
    /// not emitted, because observers are unlikely to observe the store updates
    /// directly.
    pub async fn replace_event_at(
        &mut self,
        location: EventLocation,
        new_event: Event,
    ) -> Result<()> {
        match location {
            EventLocation::Memory(position) => {
                self.state
                    .thread_linked_chunk
                    .replace_event_at(position, new_event)
                    .expect("should have been a valid position of an item");
                // We just changed the in-memory representation; synchronize
                // this with the store.
                self.state.propagate_changes(&self.store).await?;
            }
            EventLocation::Store => {
                self.save_events([new_event]).await?;
            }
        }

        Ok(())
    }

    /// Save events into the database, without notifying observers.
    pub async fn save_events(&mut self, events: impl IntoIterator<Item = Event>) -> Result<()> {
        let store = self.store.clone();
        let room_id = self.state.room_id.clone();
        let events = events.into_iter().collect::<Vec<_>>();

        // Spawn a task so the save is uninterrupted by task cancellation.
        spawn(async move {
            for event in events {
                store.save_event(&room_id, event).await?;
            }

            Result::Ok(())
        })
        .await
        .expect("joining failed")?;

        Ok(())
    }

    /// Changed for Dirac: removes the events of `senders`, loaded or only
    /// stored, from memory and from the store, and returns the diffs of the
    /// loaded ones.
    #[must_use = "Propagate `VectorDiff` updates via `ThreadEventCacheUpdate`"]
    pub async fn remove_events_of_senders(
        &mut self,
        senders: &[OwnedUserId],
    ) -> Result<Vec<VectorDiff<Event>>> {
        let of = |event: &Event| event.sender().is_some_and(|sender| senders.contains(&sender));
        let in_memory: Vec<(OwnedEventId, Position)> = self
            .state
            .thread_linked_chunk
            .events()
            .filter(|(_, event)| of(event))
            .filter_map(|(position, event)| Some((event.event_id()?.to_owned(), position)))
            .collect();
        let loaded: std::collections::HashSet<_> =
            self.state.thread_linked_chunk.chunks().map(|chunk| chunk.identifier()).collect();
        let mut in_store = Vec::new();
        let linked_chunk_id = LinkedChunkId::Thread(&self.state.room_id, &self.state.thread_id);
        for chunk in self.store.load_all_chunks(linked_chunk_id).await? {
            if loaded.contains(&chunk.identifier) {
                continue;
            }
            if let ChunkContent::Items(events) = &chunk.content {
                for (index, event) in events.iter().enumerate() {
                    if let Some(event_id) = event.event_id().filter(|_| of(event)) {
                        in_store
                            .push((event_id.to_owned(), Position::new(chunk.identifier, index)));
                    }
                }
            }
        }
        self.remove_events(in_memory, in_store).await?;
        Ok(self.state.thread_linked_chunk.updates_as_vector_diffs())
    }

    /// Remove events by their position, in `EventLinkedChunk`.
    ///
    /// This method is purposely isolated because it must ensure that positions
    /// are sorted appropriately or it can be disastrous.
    #[instrument(skip_all)]
    pub async fn remove_events(
        &mut self,
        in_memory_events: Vec<(OwnedEventId, Position)>,
        in_store_events: Vec<(OwnedEventId, Position)>,
    ) -> Result<()> {
        // In-store events.
        if !in_store_events.is_empty() {
            let mut positions = in_store_events
                .into_iter()
                .map(|(_event_id, position)| position)
                .collect::<Vec<_>>();

            sort_positions_descending(&mut positions);

            let updates =
                positions.into_iter().map(|pos| Update::RemoveItem { at: pos }).collect::<Vec<_>>();

            self.apply_store_only_updates(updates).await?;
        }

        // In-memory events.
        if in_memory_events.is_empty() {
            // Nothing else to do, return early.
            return Ok(());
        }

        // `remove_events_by_position` is responsible of sorting positions.
        self.state
            .thread_linked_chunk
            .remove_events_by_position(
                in_memory_events.into_iter().map(|(_event_id, position)| position).collect(),
            )
            .expect("failed to remove an event");

        self.state.propagate_changes(&self.store).await
    }

    /// Automatically shrink the thread if there are no more subscribers, as
    /// indicated by the atomic number of active subscribers.
    #[must_use = "Propagate `VectorDiff` updates via `ThreadEventCacheUpdate`"]
    pub async fn auto_shrink_if_no_subscribers(
        &mut self,
    ) -> Result<Option<Vec<VectorDiff<Event>>>> {
        let number_of_subscribers = self.state.subscribers_handle.count();

        trace!(number_of_subscribers, "received request to auto-shrink");

        if number_of_subscribers == 0 {
            // There is no more subscribers listening to this cache, we can
            // shrink the state to its last chunk to save memory.
            //
            // In theory, between the condition (`… == 0`) and this instruction,
            // a new subscriber could be created, creating a race, except that
            // this method takes a `&mut`, ensuring an exclusive access to the
            // state, ensuring no other subscribers can be created.
            self.state.shrink_to_last_reloaded_chunk(&self.store).await?;

            Ok(Some(self.state.thread_linked_chunk.updates_as_vector_diffs()))
        } else {
            Ok(None)
        }
    }

    /// Apply some updates that are effective only on the store itself.
    ///
    /// This method should be used only for updates that happen _outside_ the
    /// in-memory linked chunk. Such updates must be applied onto the ordering
    /// tracker as well as to the persistent storage.
    async fn apply_store_only_updates(&mut self, updates: Vec<Update<Event, Gap>>) -> Result<()> {
        self.state.thread_linked_chunk.order_tracker.map_updates(&updates);
        self.state.send_updates_to_store(updates, &self.store).await
    }

    /// Try to locate the events in the linked chunk corresponding to the given
    /// list of resolved events, and replace them, while alerting observers
    /// about the update.
    #[cfg(feature = "e2e-encryption")]
    #[must_use = "Propagate `VectorDiff` updates via `TimelineVectorDiffs`"]
    pub(in super::super) fn replace_in_memory_utds(
        &mut self,
        resolved_events: &[MaybeResolvedEvent],
    ) -> Result<Option<Vec<VectorDiff<Event>>>> {
        Ok(if self.thread_linked_chunk_mut().replace_utds(resolved_events) {
            Some(self.thread_linked_chunk_mut().updates_as_vector_diffs())
        } else {
            None
        })
    }
}
