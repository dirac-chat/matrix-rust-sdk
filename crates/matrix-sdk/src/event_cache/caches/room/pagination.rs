// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2024 The Matrix.org Foundation C.I.C.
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

//! The [`RoomPagination`] type makes it possible to paginate a
//! [`RoomEventCache`].
//!
//! [`RoomEventCache`]: super::super::super::RoomEventCache

use std::{
    collections::HashSet,
    fmt,
    iter::empty,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use eyeball::{SharedObservable, Subscriber};
use futures_core::{Stream, ready};
use matrix_sdk_base::{
    event_cache::{Event, Gap},
    linked_chunk::{ChunkContent, LinkedChunkId, Position, Update},
};
use matrix_sdk_common::executor::spawn;
use pin_project_lite::pin_project;
use ruma::{OwnedEventId, api::Direction};
use tracing::{error, trace};

pub use super::super::pagination::PaginationStatus;
use super::{
    super::{
        super::{
            EventCacheError, EventsOrigin, Result, RoomEventCacheGenericUpdate,
            deduplicator::{DeduplicationOutcome, filter_duplicate_events},
            media::forget_media_in,
            thread_gaps,
        },
        TimelineVectorDiffs,
        pagination::{
            BackPaginationOutcome, LoadMoreEventsBackwardsOutcome, PaginatedCache, Pagination,
        },
    },
    RoomEventCacheInner, RoomEventCacheUpdate,
};
use crate::{
    event_cache::caches::pagination::SharedPaginationStatus,
    room::{Messages, MessagesOptions},
};

pin_project! {
    /// A subscriber to a [`PaginationStatus`].
    ///
    /// This is a manual implementation of a map function on top of an internal
    /// type representing a [`PaginationStatus`].
    pub struct PaginationStatusSubscriber {
        #[pin]
        subscriber: Subscriber<SharedPaginationStatus>,
    }
}

#[cfg(not(tarpaulin_include))]
impl fmt::Debug for PaginationStatusSubscriber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaginationStatusSubscriber").finish_non_exhaustive()
    }
}

impl PaginationStatusSubscriber {
    fn map(from: SharedPaginationStatus) -> PaginationStatus {
        match from {
            SharedPaginationStatus::Idle { hit_timeline_start } => {
                PaginationStatus::Idle { hit_timeline_start }
            }
            SharedPaginationStatus::Paginating { .. } => PaginationStatus::Paginating,
        }
    }

    pub fn get(&self) -> PaginationStatus {
        Self::map(self.subscriber.get())
    }

    pub async fn next(&mut self) -> Option<PaginationStatus> {
        self.subscriber.next().await.map(Self::map)
    }

    pub fn next_now(&mut self) -> PaginationStatus {
        Self::map(self.subscriber.next_now())
    }
}

impl Stream for PaginationStatusSubscriber {
    type Item = PaginationStatus;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(ready!(self.project().subscriber.as_mut().poll_next(cx)).map(Self::map))
    }
}

/// Changed for Dirac: the identifiers of events a page brought again.
fn event_ids<'a>(
    duplicates: impl IntoIterator<Item = &'a (OwnedEventId, Position)>,
) -> HashSet<OwnedEventId> {
    duplicates.into_iter().map(|(event_id, _)| event_id.clone()).collect()
}

/// Changed for Dirac: how many chunks [`RoomPagination::fill_left_out`] loads
/// from the store at most to find the gap.
const LEFT_OUT_LOADS: usize = 8;

/// Changed for Dirac: what [`RoomPagination::fill_gap_before`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapFill {
    /// There was no gap before the event (any more): nothing was asked.
    NoGap,
    /// Events came in, and the gap, smaller, is still before them.
    Narrowed,
    /// The gap is gone: the events before and after it are joined.
    Closed,
}

/// An API object to run pagination queries on a [`RoomEventCache`].
///
/// Can be created with [`RoomEventCache::pagination()`].
///
/// [`RoomEventCache`]: super::super::super::RoomEventCache
/// [`RoomEventCache::pagination()`]: super::super::super::RoomEventCache::pagination
#[allow(missing_debug_implementations)]
#[derive(Clone)]
pub struct RoomPagination(Pagination<Arc<RoomEventCacheInner>>);

impl RoomPagination {
    /// Construct a new [`RoomPagination`].
    pub(super) fn new(cache: Arc<RoomEventCacheInner>) -> Self {
        Self(Pagination::new(cache))
    }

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
    pub async fn run_backwards_until(
        &self,
        num_requested_events: u16,
    ) -> Result<BackPaginationOutcome> {
        self.0.run_backwards_until(num_requested_events).await
    }

    /// Run a single back-pagination for the requested number of events.
    ///
    /// This automatically takes care of waiting for a pagination token from
    /// sync, if we haven't done that before.
    pub async fn run_backwards_once(&self, batch_size: u16) -> Result<BackPaginationOutcome> {
        self.0.run_backwards_once(batch_size).await
    }

    /// Changed for Dirac: fill, with one request to the homeserver, the gap
    /// nearest before `event_id` among the loaded events: see
    /// [`RoomPagination::fill_gap`].
    pub async fn fill_gap_before(
        &self,
        event_id: &ruma::EventId,
        batch_size: u16,
    ) -> Result<GapFill> {
        let cache = &self.0.cache;

        let token = {
            let state = cache.state.read().await?;
            let mut token = None;
            let mut found = false;
            'chunks: for chunk in state.room_linked_chunk().chunks() {
                match chunk.content() {
                    ChunkContent::Gap(gap) => token = Some(gap.token.clone()),
                    ChunkContent::Items(events) => {
                        if events.iter().any(|event| event.event_id() == Some(event_id)) {
                            found = true;
                            break 'chunks;
                        }
                    }
                }
            }
            match (found, token) {
                (true, Some(token)) => token,
                _ => return Ok(GapFill::NoGap),
            }
        };

        self.fill_gap(&token, batch_size).await
    }

    /// Changed for Dirac: fill, with one request to the homeserver, the gap
    /// with this token: a gap a held room kept after a sync (see
    /// [`super::RoomEventCache::hold`] and
    /// [`super::RoomEventCache::inner_gaps`]).
    ///
    /// The events are asked for backwards from the gap, so they come in just
    /// before the events after it, and the gap, with the homeserver's next
    /// token, stays before them, until they reach an event loaded before the
    /// gap: then the gap is gone. Loaded events never move: a batch that
    /// reaches one is cut there, as everything older is loaded already.
    ///
    /// Dropping the future stops the request; an answer that arrived is always
    /// taken in whole (the store written, the observers told).
    pub async fn fill_gap(&self, token: &str, batch_size: u16) -> Result<GapFill> {
        let cache = &self.0.cache;

        let Some(room) = cache.weak_room.get() else {
            // The client is shutting down.
            return Ok(GapFill::NoGap);
        };
        let mut options = MessagesOptions::new(Direction::Backward).from(Some(token));
        options.limit = batch_size.into();
        let response = room
            .messages(options)
            .await
            .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;

        let taken_in = spawn(Self::take_in(cache.clone(), token.to_owned(), response, None));
        match taken_in.await {
            Ok(filled) => filled,
            // The runtime is shutting down.
            Err(err) if err.is_cancelled() => Ok(GapFill::NoGap),
            Err(err) => panic!("taking in a gap's events panicked: {err}"),
        }
    }

    /// Changed for Dirac: fill, with one request to the homeserver, the gap a
    /// sync left right before the newest events of a room that is not held:
    /// what it left out of a room nobody looks at. `None`, and nothing asked,
    /// when the room is held (its holder fills its gaps), when no such gap is
    /// there (none was left, or it is filled), when more than `max_after`
    /// events came after it, when the first event after it is older than
    /// `since` (what it left out is older still), or when nothing is stored
    /// before it: then the gap is the room's history, not what a sync left
    /// out. Unless `any`, the gap must be the one the last sync with a gap
    /// left: not one a back-pagination left where it reached known events,
    /// nor one narrowed (by a page that did not reach far enough), nor an
    /// older one.
    ///
    /// The gap is loaded from the store first, as a back-pagination does, and
    /// the page is cut where it reaches the newest event stored before the
    /// gap: the gap then closes, and no loaded or stored event moves. A page
    /// that does not reach it leaves a narrower gap, which another call fills.
    ///
    /// Dropping the future stops the request; an answer that arrived is always
    /// taken in whole (the store written, the observers told).
    pub async fn fill_left_out(
        &self,
        batch_size: u16,
        max_after: usize,
        since: Option<ruma::MilliSecondsSinceUnixEpoch>,
        any: bool,
    ) -> Result<Option<GapFill>> {
        let cache = &self.0.cache;
        let Some((token, before)) = Self::left_out_gap(cache, max_after, since).await? else {
            return Ok(None);
        };
        if !any && thread_gaps::load(&cache.weak_room).await?.token.as_ref() != Some(&token) {
            return Ok(None);
        }
        let Some(room) = cache.weak_room.get() else {
            // The client is shutting down.
            return Ok(None);
        };
        let mut options = MessagesOptions::new(Direction::Backward).from(Some(token.as_str()));
        options.limit = batch_size.into();
        // One request: what it fails with is the caller's to judge (a wait
        // the homeserver asks for, say).
        options.request_config = Some(room.client().request_config().disable_retry());
        let response = room
            .messages(options)
            .await
            .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;

        let taken_in = spawn(Self::take_in(cache.clone(), token, response, Some(before)));
        match taken_in.await {
            Ok(filled) => filled.map(Some),
            // The runtime is shutting down.
            Err(err) if err.is_cancelled() => Ok(None),
            Err(err) => panic!("taking in a gap's events panicked: {err}"),
        }
    }

    /// The gap [`RoomPagination::fill_left_out`] fills, with the newest event
    /// stored before it, loaded into memory from the store if it is not there.
    async fn left_out_gap(
        cache: &Arc<RoomEventCacheInner>,
        max_after: usize,
        since: Option<ruma::MilliSecondsSinceUnixEpoch>,
    ) -> Result<Option<(String, OwnedEventId)>> {
        // A room that is not held is unloaded to its last chunk by a sync with
        // a gap, and the gap is the chunk stored before it; more chunks only
        // if more events came after it than fit in one. Empty chunks aside,
        // a few loads reach past `max_after`.
        for _ in 0..LEFT_OUT_LOADS {
            {
                let state = cache.state.write().await?;
                if state.is_held() {
                    return Ok(None);
                }
                let linked_chunk = state.room_linked_chunk();
                if linked_chunk.events().count() > max_after {
                    return Ok(None);
                }
                if let Some((gap_id, gap)) = linked_chunk.front_gap() {
                    let first_after = linked_chunk.events().next().map(|(_, event)| event);
                    if let (Some(since), Some(first_after)) = (since, first_after)
                        && first_after.timestamp().is_some_and(|ts| ts < since)
                    {
                        return Ok(None);
                    }
                    let before = state
                        .store
                        .load_previous_chunk(LinkedChunkId::Room(&state.state.room_id), gap_id)
                        .await?
                        .and_then(|chunk| match chunk.content {
                            ChunkContent::Items(events) => events
                                .last()
                                .and_then(|event| event.event_id())
                                .map(ToOwned::to_owned),
                            ChunkContent::Gap(_) => None,
                        });
                    return Ok(before.map(|before| (gap.token, before)));
                }
            }
            match cache.load_more_events_backwards().await? {
                LoadMoreEventsBackwardsOutcome::Gap { prev_token: Some(_), .. }
                | LoadMoreEventsBackwardsOutcome::Events { .. } => {}
                LoadMoreEventsBackwardsOutcome::Gap { prev_token: None, .. }
                | LoadMoreEventsBackwardsOutcome::StartOfTimeline => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Puts the events the homeserver answered with in the place of the gap
    /// with this token.
    /// `stop_at`, an event stored before the gap that need not be loaded,
    /// cuts the page as a loaded one does.
    async fn take_in(
        cache: Arc<RoomEventCacheInner>,
        token: String,
        response: Messages,
        stop_at: Option<OwnedEventId>,
    ) -> Result<GapFill> {
        let mut state = cache.state.write().await?;

        // The gap may have been filled or dropped meanwhile.
        let Some(gap_id) = state.room_linked_chunk().chunk_identifier(|chunk| {
            matches!(chunk.content(), ChunkContent::Gap(Gap { token: gap_token }) if *gap_token == token)
        }) else {
            return Ok(GapFill::NoGap);
        };

        // Newest first. Cut at the first one loaded already: from there on,
        // the events are those before the gap.
        let mut events = response.chunk;
        let mut closed = response.end.is_none();
        let loaded = |event: &Event| {
            event.event_id().is_some_and(|id| {
                stop_at.as_deref() == Some(id) || state.room_linked_chunk().find_event(id).is_some()
            })
        };
        if let Some(at) = events.iter().position(loaded) {
            events.truncate(at);
            closed = true;
        }

        // What is left is not loaded; some of it may be stored only (an older
        // part of the room the held room did not load), which goes from the
        // store, as for any back-pagination.
        let DeduplicationOutcome {
            all_events: events,
            in_memory_duplicated_event_ids,
            in_store_duplicated_event_ids,
            non_empty_all_duplicates: _,
            media_of_redacted,
        } = filter_duplicate_events(
            &state.state.own_user_id,
            &state.store,
            LinkedChunkId::Room(&state.state.room_id),
            state.room_linked_chunk(),
            events,
        )
        .await?;
        // A deleted copy takes the media of the copy it replaces out of the
        // media store, as in any back-pagination.
        forget_media_in(&cache.weak_room, media_of_redacted).await;
        debug_assert!(in_memory_duplicated_event_ids.is_empty());
        let known = event_ids(&in_store_duplicated_event_ids);
        state.remove_events(Vec::new(), in_store_duplicated_event_ids).await?;

        let topo_ordered_events = events.iter().rev().cloned().collect::<Vec<_>>();
        let new_gap = if closed { None } else { response.end.map(|token| Gap { token }) };
        let _ = state.room_linked_chunk_mut().push_backwards_pagination_events(
            Some(gap_id),
            new_gap,
            &topo_ordered_events,
        );
        state.propagate_changes().await?;
        state.post_process_upserted_events(topo_ordered_events.iter(), None).await?;

        let timeline_event_diffs = state.room_linked_chunk_mut().updates_as_vector_diffs();
        state.tell_of_filled_gap(&topo_ordered_events, &known, stop_at.is_some());
        if !timeline_event_diffs.is_empty() {
            cache.update_sender.send(
                RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                    diffs: timeline_event_diffs,
                    origin: EventsOrigin::Pagination,
                }),
                Some(RoomEventCacheGenericUpdate { room_id: cache.room_id.clone() }),
            );
        }

        Ok(if closed { GapFill::Closed } else { GapFill::Narrowed })
    }

    /// Returns a subscriber to the pagination status.
    pub fn status(&self) -> PaginationStatusSubscriber {
        PaginationStatusSubscriber { subscriber: self.0.cache.status().subscribe() }
    }

    #[cfg(test)]
    pub(super) async fn load_more_events_backwards(
        &self,
    ) -> Result<LoadMoreEventsBackwardsOutcome> {
        self.0.cache.load_more_events_backwards().await
    }
}

impl PaginatedCache for Arc<RoomEventCacheInner> {
    fn status(&self) -> &SharedObservable<SharedPaginationStatus> {
        &self.shared_pagination_status
    }

    async fn load_more_events_backwards(&self) -> Result<LoadMoreEventsBackwardsOutcome> {
        let mut state = self.state.write().await?;

        // If the first in-memory chunk is a gap, don't load more events, and let
        // the caller resolve the gap.
        //
        // Changed for Dirac: the gap before every loaded event, not the newest
        // one: a held room keeps gaps between its loaded events (see
        // `RoomEventCache::hold`), which `RoomPagination::fill_gap_before`
        // fills, and a back-pagination goes on from the oldest loaded event.
        if let Some(prev_token) = state.room_linked_chunk().front_gap().map(|(_, gap)| gap.token) {
            return Ok(LoadMoreEventsBackwardsOutcome::Gap {
                prev_token: Some(prev_token),
                waited_for_initial_prev_token: state.waited_for_initial_prev_token(),
            });
        }

        let prev_first_chunk = state.room_linked_chunk().first_chunk();

        // The first chunk is not a gap, we can load its previous chunk.
        let linked_chunk_id = LinkedChunkId::Room(&state.state.room_id);
        let new_first_chunk = match state
            .store
            .load_previous_chunk(linked_chunk_id, prev_first_chunk.identifier())
            .await
        {
            Ok(Some(new_first_chunk)) => {
                // All good, let's continue with this chunk.
                new_first_chunk
            }

            Ok(None) => {
                // If we never received events for this room, this means we've
                // never received a sync for that room, because every room must
                // have _at least_ a room creation event. Otherwise, we have
                // reached the start of the timeline.

                if state.room_linked_chunk().events().next().is_some() {
                    // If there's at least one event, this means we've reached
                    // the start of the timeline, since the chunk is fully
                    // loaded.
                    trace!("chunk is fully loaded and non-empty: reached_start=true");
                    return Ok(LoadMoreEventsBackwardsOutcome::StartOfTimeline);
                }

                // Otherwise, start back-pagination from the end of the room.
                return Ok(LoadMoreEventsBackwardsOutcome::Gap {
                    prev_token: None,
                    waited_for_initial_prev_token: state.waited_for_initial_prev_token(),
                });
            }

            Err(err) => {
                error!("error when loading the previous chunk of a linked chunk: {err}");

                // Clear storage for this room.
                state
                    .store
                    .handle_linked_chunk_updates(linked_chunk_id, vec![Update::Clear])
                    .await?;

                // Return the error.
                return Err(err.into());
            }
        };

        let chunk_content = new_first_chunk.content.clone();

        // We've reached the start on disk, if and only if, there was no chunk
        // prior to the one we just loaded.
        //
        // This value is correct, if and only if, it is used for a chunk content
        // of kind `Items`.
        let reached_start = new_first_chunk.previous.is_none();

        if let Err(err) = state.room_linked_chunk_mut().insert_new_chunk_as_first(new_first_chunk) {
            error!("error when inserting the previous chunk into its linked chunk: {err}");

            // Clear storage for this room.
            state
                .store
                .handle_linked_chunk_updates(
                    LinkedChunkId::Room(&state.state.room_id),
                    vec![Update::Clear],
                )
                .await?;

            // Return the error.
            return Err(err.into());
        }

        // ⚠️ Let's not propagate the updates to the store! We already have
        // these data in the store! Let's drain them.
        let _ = state.room_linked_chunk_mut().store_updates().take();

        // However, we want to get updates as `VectorDiff`s.
        let timeline_event_diffs = state.room_linked_chunk_mut().updates_as_vector_diffs();

        Ok(match chunk_content {
            ChunkContent::Gap(gap) => {
                trace!("reloaded chunk from disk (gap)");

                LoadMoreEventsBackwardsOutcome::Gap {
                    prev_token: Some(gap.token),
                    waited_for_initial_prev_token: state.waited_for_initial_prev_token(),
                }
            }

            ChunkContent::Items(events) => {
                trace!(?reached_start, "reloaded chunk from disk ({} items)", events.len());

                // Run the post-processing: no event, no receipt event, but a
                // new event might be acknowledged by a pending receipt, in that
                // case, we want to recompute the read receipts!
                state
                    .post_process_upserted_events(
                        // We don't want to post-process these events: they
                        // are coming from the cache, they have been
                        // post-processed already!
                        empty(),
                        // A back-pagination can't include new read receipt
                        // events, as those are ephemeral events not included in
                        // /messages responses, so we can safely set the receipt
                        // event to None here.
                        //
                        // Note: read receipts may be updated anyhow in the
                        // post-processing step, as the back-pagination may have
                        // revealed the event pointed to by the latest read
                        // receipt.
                        None,
                    )
                    .await?;

                // Send the diffs while the state lock is still held: the
                // indices they carry are only valid if no other change to the
                // linked chunk is sent before them.
                if !timeline_event_diffs.is_empty() {
                    state.update_sender.send(
                        RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                            diffs: timeline_event_diffs,
                            origin: EventsOrigin::Cache,
                        }),
                        Some(RoomEventCacheGenericUpdate { room_id: self.room_id.clone() }),
                    );
                }

                LoadMoreEventsBackwardsOutcome::Events { events, reached_start }
            }
        })
    }

    async fn mark_has_waited_for_initial_prev_token(&self) -> Result<()> {
        *self.state.write().await?.waited_for_initial_prev_token_mut() = true;

        Ok(())
    }

    async fn wait_for_prev_token(&self) {
        self.pagination_batch_token_notifier.notified().await
    }

    async fn paginate_backwards_with_network(
        &self,
        batch_size: u16,
        prev_token: &Option<String>,
    ) -> Result<Option<(Vec<Event>, Option<String>)>> {
        let Some(room) = self.weak_room.get() else {
            // The client is shutting down.
            return Ok(None);
        };

        let mut options = MessagesOptions::new(Direction::Backward).from(prev_token.as_deref());
        options.limit = batch_size.into();

        let response = room
            .messages(options)
            .await
            .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;

        Ok(Some((response.chunk, response.end)))
    }

    async fn conclude_backwards_pagination_from_network(
        &self,
        events: Vec<Event>,
        prev_token: Option<String>,
        mut new_token: Option<String>,
    ) -> Result<Option<BackPaginationOutcome>> {
        let mut state = self.state.write().await?;

        // Check that the previous token still exists; otherwise it's a sign
        // that the room's timeline has been cleared.
        let prev_gap_id = if let Some(token) = prev_token {
            // Find the corresponding gap in the in-memory linked chunk.
            let gap_chunk_id = state.room_linked_chunk().chunk_identifier(|chunk| {
                    matches!(chunk.content(), ChunkContent::Gap(Gap { token: prev_token }) if *prev_token == token)
                });

            if gap_chunk_id.is_none() {
                // We got a previous-batch token from the linked chunk _before_
                // running the request, but it is missing _after_ completing the
                // request.
                //
                // It may be a sign the linked chunk has been reset, but it's
                // fine!
                return Ok(None);
            }

            gap_chunk_id
        } else if state.room_linked_chunk().chunks().any(|chunk| chunk.is_gap())
            || state
                .store
                .load_previous_chunk(
                    LinkedChunkId::Room(&state.state.room_id),
                    state.room_linked_chunk().first_chunk().identifier(),
                )
                .await?
                .is_some()
        {
            // Changed for Dirac: asked from the end of the room, which held
            // nothing then (no sync had brought a token in time). A sync with
            // a gap came meanwhile, loaded or stored only (a room that is not
            // held keeps its last chunk loaded alone): its events are newer
            // than the gap, and the answer, older than what the gap stands
            // for or part of it, does not go before them. The pagination
            // starts over from the gap.
            return Ok(None);
        } else {
            None
        };

        // Changed for Dirac: whether events are stored before the gap, loaded
        // or not: then a sync left out what fills it, and it is told of.
        let mut stored_before = false;
        let mut before = prev_gap_id;
        for _ in 0..LEFT_OUT_LOADS {
            let Some(id) = before else { break };
            let previous = state
                .store
                .load_previous_chunk(LinkedChunkId::Room(&state.state.room_id), id)
                .await?;
            match previous {
                Some(chunk) => match chunk.content {
                    ChunkContent::Items(events) if events.is_empty() => {
                        before = Some(chunk.identifier);
                    }
                    ChunkContent::Items(_) => {
                        stored_before = true;
                        break;
                    }
                    ChunkContent::Gap(_) => break,
                },
                None => break,
            }
        }

        let DeduplicationOutcome {
            all_events: mut events,
            in_memory_duplicated_event_ids,
            in_store_duplicated_event_ids,
            non_empty_all_duplicates: all_duplicates,
            media_of_redacted,
        } = filter_duplicate_events(
            &state.state.own_user_id,
            &state.store,
            LinkedChunkId::Room(&state.state.room_id),
            state.room_linked_chunk(),
            events,
        )
        .await?;
        // Changed for Dirac: a deleted copy in this page takes the media of
        // the copy it replaces out of the media store.
        forget_media_in(&self.weak_room, media_of_redacted).await;

        // If not all the events have been back-paginated, we need to remove the
        // previous ones, otherwise we can end up with misordered events.
        //
        // Consider the following scenario:
        //
        // - sync returns [D, E, F]
        // - then sync returns [] with a previous batch token PB1, so the
        //   internal linked chunk state is [D, E, F, PB1].
        // - back-paginating with PB1 may return [A, B, C, D, E, F].
        //
        // Only inserting the new events when replacing PB1 would result in a
        // timeline ordering of [D, E, F, A, B, C], which is incorrect. So we do
        // have to remove all the events, in case this happens (see also #4746).

        let known =
            event_ids(in_memory_duplicated_event_ids.iter().chain(&in_store_duplicated_event_ids));
        if !all_duplicates {
            // Let's forget all the previous events.
            state
                .remove_events(in_memory_duplicated_event_ids, in_store_duplicated_event_ids)
                .await?;
        } else {
            // All new events are duplicated, they can all be ignored.
            events.clear();
            // The gap can be ditched too, as it won't be useful to backpaginate
            // any further.
            new_token = None;
        }

        // `/messages` has been called with `dir=b` (backwards), so the events
        // are in the inverted order; reorder them.
        let topo_ordered_events = events.iter().rev().cloned().collect::<Vec<_>>();

        let new_gap = new_token.as_ref().map(|prev_token| Gap { token: prev_token.clone() });
        let reached_start = state.room_linked_chunk_mut().push_backwards_pagination_events(
            prev_gap_id,
            new_gap,
            &topo_ordered_events,
        );

        // Update the store.
        state.propagate_changes().await?;

        // Run the post-processing: new events have been inserted, no receipt
        // event, but a new event might be acknowledged by a pending receipt, in
        // that case, we want to recompute the read receipts!
        state
            .post_process_upserted_events(
                // We do want to post-processed these events: they are coming
                // from the network, they have NOT been post-processed already!
                topo_ordered_events.iter(),
                // A back-pagination can't include new read receipt events, as
                // those are ephemeral events not included in /messages
                // responses, so we can safely set the receipt event to None
                // here.
                //
                // Note: read receipts may be updated anyhow in the
                // post-processing step, as the back-pagination may have
                // revealed the event pointed to by the latest read receipt.
                None,
            )
            .await?;

        let timeline_event_diffs = state.room_linked_chunk_mut().updates_as_vector_diffs();
        // Changed for Dirac: what a sync left out is told of.
        if prev_gap_id.is_some() {
            state.tell_of_filled_gap(&topo_ordered_events, &known, stored_before);
        }

        if !timeline_event_diffs.is_empty() {
            self.update_sender.send(
                RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                    diffs: timeline_event_diffs,
                    origin: EventsOrigin::Pagination,
                }),
                Some(RoomEventCacheGenericUpdate { room_id: self.room_id.clone() }),
            );
        }

        Ok(Some(BackPaginationOutcome { events, reached_start, from_network: true }))
    }
}

impl fmt::Debug for RoomPagination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("RoomPagination").finish_non_exhaustive()
    }
}
