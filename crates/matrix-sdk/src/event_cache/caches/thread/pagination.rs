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
    collections::{HashMap, HashSet},
    fmt,
    iter::empty,
    sync::Arc,
};

use eyeball::SharedObservable;
use matrix_sdk_base::{
    event_cache::{Event, Gap},
    linked_chunk::{ChunkContent, LinkedChunkId, Update},
};
use matrix_sdk_common::executor::spawn;
use ruma::{EventId, api::Direction};
use tracing::{error, trace};

use super::{
    super::{
        super::{
            EventCacheError, EventsOrigin, Result, TimelineVectorDiffs,
            deduplicator::{DeduplicationOutcome, filter_duplicate_events},
            media::forget_deleted,
        },
        pagination::{
            BackPaginationOutcome, LoadMoreEventsBackwardsOutcome, PaginatedCache, Pagination,
            SharedPaginationStatus,
        },
        room::{RoomEventCacheGenericUpdate, pagination::GapFill},
    },
    ThreadEventCacheInner,
    updates::ThreadEventCacheUpdate,
};
use crate::room::{IncludeRelations, Relations, RelationsOptions};

/// Intermediate type because the `ThreadEventCache` state doesn't provide all
/// the feature for the moment.
// TODO: Remove this intermediate type.
#[derive(Clone)]
struct ThreadEventCacheWrapper {
    cache: Arc<ThreadEventCacheInner>,

    // Threads do not support pagination status for the moment but we need one,
    // so let's use a dummy one for now.
    dummy_pagination_status: SharedObservable<SharedPaginationStatus>,
}

/// An API object to run pagination queries on a `ThreadEventCache`.
#[allow(missing_debug_implementations)]
pub struct ThreadPagination(Pagination<ThreadEventCacheWrapper>);

impl ThreadPagination {
    /// Construct a new [`ThreadPagination`].
    pub(super) fn new(cache: Arc<ThreadEventCacheInner>) -> Self {
        Self(Pagination::new(ThreadEventCacheWrapper {
            cache,
            dummy_pagination_status: SharedObservable::new(SharedPaginationStatus::Idle {
                hit_timeline_start: false,
            }),
        }))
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
    /// nearest before `event_id` among the loaded events, or with no event the
    /// gap after the newest: see [`ThreadPagination::fill_gap`].
    pub async fn fill_gap_before(
        &self,
        event_id: Option<&EventId>,
        batch_size: u16,
    ) -> Result<GapFill> {
        let token = {
            let state = self.0.cache.cache.state.read().await?;
            let chunk = state.thread_linked_chunk();
            match event_id {
                None => chunk.last_chunk_as_gap().map(|(_, gap)| gap.token),
                Some(event_id) => {
                    let mut token = None;
                    let mut found = false;
                    for chunk in chunk.chunks() {
                        match chunk.content() {
                            ChunkContent::Gap(gap) => token = Some(gap.token.clone()),
                            ChunkContent::Items(events) => {
                                if events.iter().any(|event| event.event_id() == Some(event_id)) {
                                    found = true;
                                    break;
                                }
                            }
                        }
                    }
                    token.filter(|_| found)
                }
            }
        };

        match token {
            Some(token) => self.fill_gap(&token, batch_size).await,
            None => Ok(GapFill::NoGap),
        }
    }

    /// Changed for Dirac: fill, with one request to the homeserver, the gap
    /// with this token: what a sync skipped of the room may hold events of the
    /// thread.
    ///
    /// The thread's relations are asked for backwards from the gap. The events
    /// come in before those after the gap, and the gap, with the homeserver's
    /// next token, stays before them, until they reach an event the thread held
    /// before the gap: then the gap is gone. Loaded events never move.
    ///
    /// Dropping the future stops the request; an answer that arrived is always
    /// taken in whole (the store written, the observers told).
    pub async fn fill_gap(&self, token: &str, batch_size: u16) -> Result<GapFill> {
        let cache = &self.0.cache.cache;

        let Some(room) = cache.weak_room.get() else {
            // The client is shutting down.
            return Ok(GapFill::NoGap);
        };
        let response = room
            .relations(
                cache.thread_id.clone(),
                relations_before(Some(token.to_owned()), batch_size),
            )
            .await
            .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;

        let taken_in = spawn(take_in(cache.clone(), token.to_owned(), response));
        match taken_in.await {
            Ok(filled) => filled,
            // The runtime is shutting down.
            Err(err) if err.is_cancelled() => Ok(GapFill::NoGap),
            Err(err) => panic!("taking in a thread gap's events panicked: {err}"),
        }
    }
}

/// The events of a thread before `from`, newest first.
fn relations_before(from: Option<String>, batch_size: u16) -> RelationsOptions {
    RelationsOptions {
        from,
        dir: Direction::Backward,
        limit: Some(batch_size.into()),
        include_relations: IncludeRelations::AllRelations,
        recurse: true,
    }
}

/// Changed for Dirac: puts the events the homeserver answered with in the place
/// of the gap with this token.
async fn take_in(
    cache: Arc<ThreadEventCacheInner>,
    token: String,
    response: Relations,
) -> Result<GapFill> {
    let Some(room) = cache.weak_room.get() else {
        // The client is shutting down.
        return Ok(GapFill::NoGap);
    };
    let mut state = cache.state.write().await?;

    // The gap may have been filled or dropped meanwhile.
    let Some(gap_id) = state.thread_linked_chunk().chunk_identifier(|chunk| {
        matches!(chunk.content(), ChunkContent::Gap(Gap { token: gap_token }) if *gap_token == token)
    }) else {
        return Ok(GapFill::NoGap);
    };

    let DeduplicationOutcome {
        all_events: mut events,
        in_memory_duplicated_event_ids,
        in_store_duplicated_event_ids,
        non_empty_all_duplicates: _,
        media_of_redacted,
    } = filter_duplicate_events(
        &state.own_user_id,
        &state.store,
        LinkedChunkId::Thread(&state.room_id, &state.thread_id),
        state.thread_linked_chunk(),
        response.chunk,
    )
    .await?;
    // A deleted copy takes the media of the copy it replaces out of the media
    // store, as in any back-pagination.
    forget_deleted(&room, media_of_redacted).await;

    // Where the events held already are: after the gap, right before it (since
    // the gap before, if any), or further back, loaded or only stored.
    let mut chunks_after = HashSet::new();
    let mut chunks_before = HashSet::new();
    let mut passed_gap = false;
    for chunk in state.thread_linked_chunk().rchunks() {
        if chunk.identifier() == gap_id {
            passed_gap = true;
        } else if !passed_gap {
            chunks_after.insert(chunk.identifier());
        } else if chunk.is_gap() {
            break;
        } else {
            chunks_before.insert(chunk.identifier());
        }
    }
    let held: HashMap<_, _> = in_memory_duplicated_event_ids
        .into_iter()
        .chain(in_store_duplicated_event_ids)
        .map(|(event_id, position)| (event_id, position.chunk_identifier()))
        .collect();
    let held_in = |event: &Event| event.event_id().and_then(|event_id| held.get(event_id));

    // Newest first. Events the thread does not hold are missing down to the
    // first it held before the gap. Further down, one between two events held
    // right before the gap is missing too: a homeserver can put an event that
    // arrived late before older ones. What is older than all of those was not
    // read yet, or is missing in a gap before.
    let reached = events
        .iter()
        .position(|event| held_in(event).is_some_and(|chunk_id| !chunks_after.contains(chunk_id)));
    if let Some(reached) = reached {
        let last = events
            .iter()
            .rposition(|event| {
                held_in(event).is_some_and(|chunk_id| chunks_before.contains(chunk_id))
            })
            .unwrap_or(reached);
        events.truncate(last.max(reached));
    }
    events.retain(|event| held_in(event).is_none());
    let closed = reached.is_some() || response.next_batch_token.is_none();

    let topo_ordered_events = events.into_iter().rev().collect::<Vec<_>>();
    let new_gap = if closed { None } else { response.next_batch_token.map(|token| Gap { token }) };
    let _ = state.thread_linked_chunk_mut().push_backwards_pagination_events(
        Some(gap_id),
        new_gap,
        &topo_ordered_events,
    );
    let store = state.store.clone();
    state.state.propagate_changes(&store).await?;
    state.post_process_upserted_events(topo_ordered_events.iter(), None).await?;

    let diffs = state.thread_linked_chunk_mut().updates_as_vector_diffs();
    // Without diffs too: an observer that shows the gap takes it away.
    state.update_sender.send(
        ThreadEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
            diffs,
            origin: EventsOrigin::Pagination,
        }),
        Some(RoomEventCacheGenericUpdate { room_id: cache.room_id.clone() }),
    );

    let summary = state.changed_summary().await?;
    drop(state);
    if let Some(summary) = summary {
        cache.tell_of_summary(summary);
    }

    Ok(if closed { GapFill::Closed } else { GapFill::Narrowed })
}

impl PaginatedCache for ThreadEventCacheWrapper {
    fn status(&self) -> &SharedObservable<SharedPaginationStatus> {
        &self.dummy_pagination_status
    }

    async fn load_more_events_backwards(&self) -> Result<LoadMoreEventsBackwardsOutcome> {
        let mut state = self.cache.state.write().await?;

        // If the first in-memory chunk is a gap, don't load more events, and
        // let the caller resolve the gap.
        //
        // Changed for Dirac: the gap before every loaded event, not the newest
        // one: those between loaded events are filled by
        // `ThreadPagination::fill_gap_before`, and a back-pagination goes on
        // from the oldest loaded event.
        if let Some((_, Gap { token: prev_token })) = state.thread_linked_chunk().front_gap() {
            trace!(%prev_token, "thread chunk starts with a gap");

            return Ok(LoadMoreEventsBackwardsOutcome::Gap {
                prev_token: Some(prev_token),
                waited_for_initial_prev_token: state.waited_for_initial_prev_token(),
            });
        }

        let prev_first_chunk = state.thread_linked_chunk().first_chunk();

        // The first chunk is not a gap, we can load its previous chunk.
        let linked_chunk_id = LinkedChunkId::Thread(&state.room_id, &state.thread_id);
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
                // No previous chunk in the store.
                //
                // If the first in-memory event is the thread root, it's all
                // good, we have effectively reached the start of the thread.
                if let Some((_pos, first_event)) = state.thread_linked_chunk().events().next()
                    && self.cache.thread_id
                        == first_event.event_id().expect("Stored events all have an ID")
                {
                    trace!("thread chunk is fully loaded and non-empty: reached_start=true");

                    return Ok(LoadMoreEventsBackwardsOutcome::StartOfTimeline);
                }

                // Otherwise, start back-pagination from the end of the thread.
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

        if let Err(err) = state.thread_linked_chunk_mut().insert_new_chunk_as_first(new_first_chunk)
        {
            error!("error when inserting the previous chunk into its linked chunk: {err}");

            // Clear storage for this thread.
            state
                .store
                .handle_linked_chunk_updates(
                    LinkedChunkId::Thread(&state.room_id, &state.thread_id),
                    vec![Update::Clear],
                )
                .await?;

            // Return the error.
            return Err(err.into());
        }

        // ⚠️ Let's not propagate the updates to the store! We already have
        // these data in the store! Let's drain them.
        let _ = state.thread_linked_chunk_mut().store_updates().take();

        // However, we want to get updates as `VectorDiff`s.
        let timeline_event_diffs = state.thread_linked_chunk_mut().updates_as_vector_diffs();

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
                        // /relations responses, so we can safely set the
                        // receipt event to None here.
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
                        ThreadEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                            diffs: timeline_event_diffs,
                            origin: EventsOrigin::Cache,
                        }),
                        Some(RoomEventCacheGenericUpdate { room_id: self.cache.room_id.clone() }),
                    );
                }

                LoadMoreEventsBackwardsOutcome::Events { events, reached_start }
            }
        })
    }

    async fn mark_has_waited_for_initial_prev_token(&self) -> Result<()> {
        *self.cache.state.write().await?.waited_for_initial_prev_token_mut() = true;

        Ok(())
    }

    async fn wait_for_prev_token(&self) {
        self.cache.pagination_batch_token_notifier.notified().await
    }

    async fn paginate_backwards_with_network(
        &self,
        batch_size: u16,
        prev_token: &Option<String>,
    ) -> Result<Option<(Vec<Event>, Option<String>)>> {
        let Some(room) = self.cache.weak_room.get() else {
            // The client is shutting down.
            return Ok(None);
        };

        let options = relations_before(prev_token.clone(), batch_size);

        let response = room
            .relations(self.cache.thread_id.clone(), options)
            .await
            .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;

        Ok(Some((response.chunk, response.next_batch_token)))
    }

    async fn conclude_backwards_pagination_from_network(
        &self,
        mut events: Vec<Event>,
        prev_token: Option<String>,
        mut new_token: Option<String>,
    ) -> Result<Option<BackPaginationOutcome>> {
        let Some(room) = self.cache.weak_room.get() else {
            // The client is shutting down.
            return Ok(None);
        };

        // The thread root event is **NOT** part of the `/relations` response.
        // However, we want the thread root event to be part of the thread
        // itself. It's easier in a lot of situations. Let's load it if
        // necessary.
        //
        // It is necessary to load the thread root event when `new_token` is
        // `None`, i.e. when we've reached the start of the thread usually.
        //
        // We must do this dance before acquiring the state lock because
        // `Room::load_or_fetch_event` is hitting the state lock too.
        if new_token.is_none() {
            events.push(
                room.load_or_fetch_event(&self.cache.thread_id, None)
                    .await
                    .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?,
            );
        }

        let mut state = self.cache.state.write().await?;

        // Check that the previous token still exists; otherwise it's a sign
        // that the thread's timeline has been cleared.
        let prev_gap_id = if let Some(token) = prev_token {
            // Find the corresponding gap in the in-memory linked chunk.
            let gap_chunk_id = state.thread_linked_chunk().chunk_identifier(|chunk| {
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
        } else if state.thread_linked_chunk().chunks().any(|chunk| chunk.is_gap())
            || state
                .store
                .load_previous_chunk(
                    LinkedChunkId::Thread(&state.room_id, &state.thread_id),
                    state.thread_linked_chunk().first_chunk().identifier(),
                )
                .await?
                .is_some()
        {
            // Changed for Dirac: asked from the end of the thread, which held
            // nothing before its loaded replies then. A gap came meanwhile,
            // loaded or stored only, with the replies after it: the answer
            // does not go before them. The pagination starts over from the
            // gap.
            return Ok(None);
        } else {
            None
        };

        let DeduplicationOutcome {
            all_events: mut events,
            in_memory_duplicated_event_ids,
            in_store_duplicated_event_ids,
            non_empty_all_duplicates: all_duplicates,
            media_of_redacted,
        } = filter_duplicate_events(
            &state.own_user_id,
            &state.store,
            LinkedChunkId::Thread(&state.room_id, &state.thread_id),
            state.thread_linked_chunk(),
            events,
        )
        .await?;
        // Changed for Dirac: a deleted copy in this page takes the media of
        // the copy it replaces out of the media store, and so does every
        // event the page tells deleted.
        forget_deleted(&room, media_of_redacted).await;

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
            //
            // Changed for Dirac: unless nothing older is held, and the thread
            // does not start with its root: there is more before what is known.
            let chunk = state.thread_linked_chunk();
            let knows_start = !chunk.first_chunk().is_definitive_head()
                || chunk
                    .events()
                    .next()
                    .is_some_and(|(_, first)| first.event_id() == Some(&self.cache.thread_id));
            if knows_start {
                new_token = None;
            }
        }

        // `/relations` has been called with `dir=b` (backwards), so the events
        // are in the inverted order; reorder them.
        let topo_ordered_events = events.iter().rev().cloned().collect::<Vec<_>>();

        let new_gap = new_token.map(|prev_token| Gap { token: prev_token });
        let reached_start = state.thread_linked_chunk_mut().push_backwards_pagination_events(
            prev_gap_id,
            new_gap,
            &topo_ordered_events,
        );

        // Update the store.
        state.state.propagate_changes(&state.store).await?;

        // Run the post-processing: new events have been inserted, no receipt
        // event, but a new event might be acknowledged by a pending receipt, in
        // that case, we want to recompute the read receipts!
        state
            .post_process_upserted_events(
                // We do want to post-processed these events: they are coming
                // from the network, they have NOT been post-processed already!
                topo_ordered_events.iter(),
                // A back-pagination can't include new read receipt events, as
                // those are ephemeral events not included in /relations
                // responses, so we can safely set the receipt event to None
                // here.
                //
                // Note: read receipts may be updated anyhow in the
                // post-processing step, as the back-pagination may have
                // revealed the event pointed to by the latest read receipt.
                None,
            )
            .await?;

        // Notify observers about the updates.
        let timeline_event_diffs = state.thread_linked_chunk_mut().updates_as_vector_diffs();

        if !timeline_event_diffs.is_empty() {
            state.update_sender.send(
                ThreadEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                    diffs: timeline_event_diffs,
                    origin: EventsOrigin::Pagination,
                }),
                Some(RoomEventCacheGenericUpdate { room_id: state.room_id.clone() }),
            );
        }

        // Changed for Dirac: the thread holds more of its replies now, maybe
        // all.
        if let Some(summary) = state.changed_summary().await? {
            self.cache.tell_of_summary(summary);
        }

        Ok(Some(BackPaginationOutcome { reached_start, events, from_network: true }))
    }
}

impl fmt::Debug for ThreadPagination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("ThreadPagination").finish_non_exhaustive()
    }
}
