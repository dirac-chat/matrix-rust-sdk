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

//! Event-focused timeline cache.
//!
//! This module provides [`EventFocusedCache`], a cache for an event-focused
//! timeline (e.g., for permalinks). It handles:
//! - Initialization from a focused event via `/context`.
//! - Changed for Dirac: an event this device already has is shown at once, with
//!   the loaded events next to it; what `/context` answers is merged into it.
//! - Thread detection (if the focused event is in a thread).
//! - Forward and backward pagination.
//! - In-memory storage, as these linked chunks are meant to be short-lived.
//!
//! Pagination tokens are stored as Gap items in the linked chunk:
//! - Backward token: Gap at the front of the linked chunk.
//! - Forward token: Gap at the back of the linked chunk.
//!
//! This allows pagination to resume at any point, and supports a future use
//! case where we'd want to persist these caches on disk (e.g., for permalinks
//! to work across sessions).

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use futures_util::{
    FutureExt,
    future::{Shared, WeakShared},
};
use matrix_sdk_base::{
    apply_redaction,
    deserialized_responses::TimelineEvent,
    event_cache::{Event, Gap, store::EventCacheStoreLockGuard},
    linked_chunk::OwnedLinkedChunkId,
};
use matrix_sdk_common::{
    BoxFuture, executor::spawn, linked_chunk::ChunkIdentifier, serde_helpers::extract_thread_root,
};
use ruma::{
    EventId, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UInt, api::Direction,
    events::room::redaction::SyncRoomRedactionEvent, room_version_rules::RedactionRules,
};
use tokio::sync::{
    RwLock,
    broadcast::{Receiver, Sender},
    mpsc,
};
use tracing::{debug, instrument, trace};

#[cfg(feature = "e2e-encryption")]
use super::super::{
    persistence::would_overwrite_redaction,
    redecryptor::{MaybeResolvedEvent, is_redacted, late_verification_event},
};
use super::{
    super::{
        EventCacheError, EventsOrigin, Result, RoomEventCacheLinkedChunkUpdate, bundles,
        media::forget_media_of_redacted,
        persistence::{cached_event_is_deleted, known_deletions, local_redaction},
        states::{CacheStateLock, StateLock, selectors::EventFocusedStateSelector},
    },
    TimelineVectorDiffs,
    event_linked_chunk::EventLinkedChunk,
    subscriber::AutoShrinkMessage,
};
use crate::{
    Room,
    event_cache::caches::room::LinkedChunkUpdateSender,
    paginators::{
        PaginationResult, PaginationToken, PaginationTokens, Paginator, StartFromResult,
        thread::PaginableThread,
    },
    room::{IncludeRelations, MessagesOptions, RelationsOptions, WeakRoom},
};

/// Options for controlling the behaviour of an `EventFocusedCache` when the
/// focused event may be part of a thread, or a thread's root.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum EventFocusThreadMode {
    /// Force the timeline represented by the linked chunk to only include
    /// threaded events.
    ///
    /// When the focused event is part of a thread, the linked chunk will be
    /// focused on that thread's root. Otherwise, the linked chunk will treat
    /// the target event itself as the thread root. Threaded events will never
    /// be hidden.
    ForceThread,

    /// Automatically determine if the target event is part of a thread or not.
    ///
    /// If the event is part of a thread, the linked chunk will be filtered to
    /// on-thread events.
    Automatic,
}

/// The mode of pagination for an event-focused linked chunk.
#[derive(Debug, Clone)]
pub(crate) enum EventFocusedPaginationMode {
    /// Standard room pagination (for all events as for an unthreaded/main room
    /// linked chunk).
    Room { hide_thread_events: bool },

    /// Threaded pagination (the focused event is part of a thread).
    Thread {
        /// The root event ID of the thread.
        thread_root: OwnedEventId,
    },
}

pub struct EventFocusedCacheState {
    /// The room owning this event-focused cache.
    room: WeakRoom,

    /// The focused event ID.
    focused_event_id: OwnedEventId,

    /// The pagination mode (room or thread).
    pagination_mode: EventFocusedPaginationMode,

    /// The linked chunk for this event-focused cache.
    chunk: EventLinkedChunk,

    generation: FocusGeneration,
    loaded_at: usize,

    /// Changed for Dirac: whether `/context` has answered. Until then this
    /// holds only what this device had, and no gaps: neither end is reached.
    answered: bool,

    /// The thread mode.
    thread_mode: EventFocusThreadMode,

    /// A sender of timeline updates.
    pub update_sender: EventFocusedCacheUpdateSender,

    /// A sender for globally observable linked chunk updates.
    linked_chunk_update_sender: LinkedChunkUpdateSender,
}

impl EventFocusedCacheState {
    fn new(
        room: WeakRoom,
        key: &EventFocusedCacheKey,
        generation: FocusGeneration,
        loaded_at: usize,
        linked_chunk_update_sender: LinkedChunkUpdateSender,
    ) -> Self {
        Self {
            room,
            focused_event_id: key.focused_event_id.clone(),
            pagination_mode: EventFocusedPaginationMode::Room { hide_thread_events: false },
            chunk: EventLinkedChunk::new(),
            generation,
            loaded_at,
            answered: false,
            thread_mode: key.thread_mode,
            update_sender: Sender::new(32),
            linked_chunk_update_sender,
        }
    }

    /// Changed for Dirac: takes in what this device had around the event,
    /// before `/context` has answered.
    fn take_in_held(&mut self, events: Vec<Event>) {
        let tokens =
            PaginationTokens { previous: PaginationToken::None, next: PaginationToken::None };
        let held = StartFromResult { events, has_prev: true, has_next: true };
        self.take_in_context(held, tokens);
    }

    /// Changed for Dirac: asks `/context` for the focused event, and holds no
    /// lock while it waits for the answer.
    async fn fetch_context(
        room: Room,
        focused_event_id: &EventId,
        num_context_events: u16,
    ) -> Result<(StartFromResult, PaginationTokens)> {
        trace!(num_context_events, "fetching event with context via /context");

        let paginator = Paginator::new(room);
        let result = paginator.start_from(focused_event_id, UInt::from(num_context_events)).await?;

        Ok((result, paginator.tokens()))
    }

    /// Changed for Dirac: takes in what `/context` answered. The caller then
    /// sets [`Self::answered`].
    fn take_in_context(&mut self, result: StartFromResult, tokens: PaginationTokens) {
        let thread_mode = self.thread_mode;

        // Changed for Dirac: what this device had was in a thread. It stays
        // one when the answer has the event deleted, and so without its
        // relation: the room's messages do not belong among the thread's.
        let held_root = match &self.pagination_mode {
            EventFocusedPaginationMode::Thread { thread_root } if !self.answered => {
                Some(thread_root.clone())
            }
            _ => None,
        };

        // Detect if the focused event is part of a thread.
        let thread_root = held_root.or_else(|| match thread_mode {
            EventFocusThreadMode::ForceThread => {
                // Try to extract a thread root from the focused event, first.
                let focused_event = result
                    .events
                    .iter()
                    .find(|event| event.event_id() == Some(&self.focused_event_id));

                // If the focused event has a thread root, use it.
                let mut thread_root =
                    focused_event.and_then(|event| extract_thread_root(event.raw()));

                // If there's no thread root, consider that the focused event
                // itself is the thread root.
                if thread_root.is_none() {
                    thread_root = Some(self.focused_event_id.clone());
                }

                trace!("force thread mode enabled, treating focused event as thread root");
                thread_root
            }

            EventFocusThreadMode::Automatic => {
                trace!(
                    "automatic thread mode enabled, checking if focused event is part of a thread"
                );
                result
                    .events
                    .iter()
                    .find(|event| event.event_id() == Some(&self.focused_event_id))
                    .and_then(|event| extract_thread_root(event.raw()))
            }
        });

        if let Some(root_id) = thread_root {
            trace!(thread_root = %root_id, "focused event is part of a thread, setting up thread pagination");

            // Check if the thread root is included in the response. Start from
            // the beginning, since it's more likely to be around there, in that
            // case.
            let includes_root =
                result.events.iter().any(|event| event.event_id() == Some(&root_id));

            self.pagination_mode =
                EventFocusedPaginationMode::Thread { thread_root: root_id.clone() };

            // Filter events to only include those in the thread. Changed for
            // Dirac: also those shown already, which may be deleted by now.
            let thread_events = result
                .events
                .into_iter()
                .filter(|event| {
                    extract_thread_root(event.raw()).as_ref() == Some(&root_id)
                        || event.event_id() == Some(&root_id)
                        || event.event_id().is_some_and(|id| self.chunk.find_event(id).is_some())
                })
                .collect();

            // Determine backward token (only if we don't have the thread root).
            let backward_token = if includes_root {
                // We have the root, no need for backward pagination.
                None
            } else {
                tokens.previous.into_token()
            };

            // Forward token.
            let forward_token = tokens.next.into_token();

            self.add_initial_events_with_gaps(thread_events, backward_token, forward_token);
        } else {
            trace!("focused event is not part of a thread, setting up room pagination");

            let backward_token = tokens.previous.into_token();
            let forward_token = tokens.next.into_token();

            let hide_thread_events =
                matches!(thread_mode, EventFocusThreadMode::Automatic) && thread_root.is_none();

            self.pagination_mode = EventFocusedPaginationMode::Room { hide_thread_events };

            let events = if hide_thread_events {
                result
                    .events
                    .into_iter()
                    .filter(|event| extract_thread_root(event.raw()).is_none())
                    .collect()
            } else {
                result.events
            };

            self.add_initial_events_with_gaps(events, backward_token, forward_token);
        }

        self.propagate_changes();
    }

    /// Add initial events to the chunk, with gaps for pagination tokens.
    fn add_initial_events_with_gaps(
        &mut self,
        events: Vec<TimelineEvent>,
        prev_gap_token: Option<String>,
        next_gap_token: Option<String>,
    ) {
        // A refresh may cover only a small part of an already paged
        // timeline. Keep its outer gaps and merge by ID, including senders
        // that are no longer ignored. Never reset a subscriber's rows.
        //
        // The first answer after what this device had brings the outer gaps,
        // and newer copies of the events: with edits this device never saw.
        if self.chunk.events().next().is_some() {
            let first_answer = !self.answered;
            let mut next = None;
            for event in events.into_iter().rev() {
                let Some(id) = event.event_id().map(ToOwned::to_owned) else { continue };
                if let Some((position, previous)) = self.chunk.find_event(&id) {
                    if !cached_event_is_deleted(&previous)
                        && (cached_event_is_deleted(&event)
                            || first_answer && !(is_utd(&event) && !is_utd(&previous)))
                    {
                        self.chunk.replace_event_at(position, event).expect("known event");
                    }
                    next = Some(position);
                } else {
                    let position = next.unwrap_or_else(|| {
                        let mut last = self.chunk.revents().next().expect("nonempty").0;
                        last.increment_index();
                        last
                    });
                    self.chunk.insert_events_at(position, vec![event]).expect("known position");
                    next = self.chunk.find_event(&id).map(|(position, _)| position);
                }
            }
            if first_answer {
                if let Some(token) = prev_gap_token {
                    self.chunk.push_gap_front(Gap { token });
                }
                if let Some(token) = next_gap_token {
                    self.chunk.push_gap(Gap { token });
                }
            }
            return;
        }
        self.chunk.reset();

        // Insert backward gap at the back if we have a token, and the events
        // themselves.
        self.chunk
            .push_live_events(prev_gap_token.map(|prev_token| Gap { token: prev_token }), &events);

        // Insert forward gap at back if we have a token.
        if let Some(next_token) = next_gap_token {
            trace!("inserting forward pagination gap at back");
            self.chunk.push_gap(Gap { token: next_token });
        }
    }

    /// Propagate changes to the linked chunk update sender.
    fn propagate_changes(&mut self) {
        let updates = self.chunk.store_updates().take();
        if !updates.is_empty() {
            self.linked_chunk_update_sender.send(RoomEventCacheLinkedChunkUpdate {
                updates,
                linked_chunk_id: OwnedLinkedChunkId::EventFocused(
                    self.room.room_id().to_owned(),
                    self.focused_event_id.clone(),
                ),
            });
        }
    }

    /// Notify subscribers of timeline updates.
    fn notify_subscribers(&mut self, origin: EventsOrigin) {
        let diffs = self.chunk.updates_as_vector_diffs();
        if !diffs.is_empty() {
            let _ = self.update_sender.send(TimelineVectorDiffs { diffs, origin });
        }
    }

    /// Changed for Dirac: a page without the events held already: what this
    /// device had may reach further than what `/context` answered. One the
    /// page has as deleted is deleted here too.
    fn without_held(&mut self, events: Vec<Event>) -> Vec<Event> {
        let mut new = Vec::with_capacity(events.len());
        for event in events {
            match event.event_id().and_then(|event_id| self.chunk.find_event(event_id)) {
                None => new.push(event),
                Some((position, held)) => {
                    if cached_event_is_deleted(&event) && !cached_event_is_deleted(&held) {
                        self.chunk.replace_event_at(position, event).expect("known event");
                    }
                }
            }
        }
        new
    }

    /// Return the first chunk as a gap, if it's one.
    fn first_chunk_as_gap(&self) -> Option<(ChunkIdentifier, Gap)> {
        self.chunk.first_chunk_as_gap()
    }

    /// Return the last chunk as a gap, if it's one.
    fn last_chunk_as_gap(&self) -> Option<(ChunkIdentifier, Gap)> {
        self.chunk.last_chunk_as_gap()
    }

    /// Paginate backwards in this event-focused linked chunk.
    ///
    /// This finds the gap at the front of the linked chunk, fetches older
    /// events, replaces the gap with the events, and inserts a new gap if there
    /// are more events to fetch.
    ///
    /// Changed for Dirac: the request is made by
    /// [`EventFocusedCache::paginate_backwards`], with no lock held; this
    /// takes in its answer, if the gap it filled is still there.
    fn take_in_backwards(
        &mut self,
        requested: ChunkIdentifier,
        token: &str,
        fetched: (Vec<Event>, Option<String>),
    ) -> PaginationResult {
        let Some((gap_id, gap)) = self.first_chunk_as_gap() else {
            // Another pagination filled the gap meanwhile.
            return PaginationResult { events: Vec::new(), hit_end_of_timeline: true };
        };
        if gap_id != requested || gap.token != token {
            // Another pagination went further meanwhile.
            return PaginationResult { events: Vec::new(), hit_end_of_timeline: false };
        }
        let (mut events, new_token) = fetched;

        // Events are in the reverse order, per the API contracts defined in the
        // two fetch methods.
        events.reverse();

        let hit_end = new_token.is_none();
        let new_gap = new_token.map(|t| Gap { token: t });

        let hide_thread_events = match &self.pagination_mode {
            EventFocusedPaginationMode::Room { hide_thread_events } => *hide_thread_events,
            EventFocusedPaginationMode::Thread { .. } => false,
        };

        let events = if hide_thread_events {
            events.into_iter().filter(|event| extract_thread_root(event.raw()).is_none()).collect()
        } else {
            events
        };

        let events = self.without_held(events);

        // Replace the gap and insert the new events.
        self.chunk.push_backwards_pagination_events(Some(gap_id), new_gap, &events);

        self.propagate_changes();
        self.notify_subscribers(EventsOrigin::Pagination);

        PaginationResult { events, hit_end_of_timeline: hit_end }
    }

    /// Fetch events for backward room pagination (returns events and optional
    /// next token).
    ///
    /// Returns the events in the same ordering as the one received by the
    /// server, i.e., newest to oldest.
    async fn fetch_room_backwards(
        room: &Room,
        num_events: u16,
        token: &str,
    ) -> Result<(Vec<Event>, Option<String>)> {
        let mut options = MessagesOptions::backward().from(token);
        options.limit = UInt::from(num_events);

        let messages = room
            .messages(options)
            .await
            .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;

        Ok((messages.chunk, messages.end))
    }

    /// Fetch events for backward thread pagination.
    ///
    /// Returns the events in the same ordering as the one received by the
    /// server, i.e., newest to oldest.
    async fn fetch_thread_backwards(
        room: &Room,
        num_events: u16,
        token: &str,
        thread_root: OwnedEventId,
    ) -> Result<(Vec<Event>, Option<String>)> {
        let options = RelationsOptions {
            from: Some(token.to_owned()),
            dir: Direction::Backward,
            limit: Some(UInt::from(num_events)),
            include_relations: IncludeRelations::AllRelations,
            recurse: true,
        };

        let mut result = room
            .relations(thread_root.clone(), options)
            .await
            .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;

        // If we hit the end (no more token), load the thread root event.
        if result.next_batch_token.is_none() {
            let root_event = room
                .load_event(&thread_root)
                .await
                .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;
            result.chunk.push(root_event);
        }

        Ok((result.chunk, result.next_batch_token))
    }

    /// Paginate forwards in this event-focused timeline.
    ///
    /// This finds the gap at the back of the linked chunk, fetches newer
    /// events, replaces the gap with the events, and inserts a new gap if there
    /// are more events to fetch.
    ///
    /// Changed for Dirac: the request is made by
    /// [`EventFocusedCache::paginate_forwards`], with no lock held; this takes
    /// in its answer, if the gap it filled is still there.
    fn take_in_forwards(
        &mut self,
        requested: ChunkIdentifier,
        token: &str,
        fetched: (Vec<Event>, Option<String>),
    ) -> PaginationResult {
        let Some((gap_id, gap)) = self.last_chunk_as_gap() else {
            // Another pagination filled the gap meanwhile.
            return PaginationResult { events: Vec::new(), hit_end_of_timeline: true };
        };
        if gap_id != requested || gap.token != token {
            // Another pagination went further meanwhile.
            return PaginationResult { events: Vec::new(), hit_end_of_timeline: false };
        }
        let (events, new_token) = fetched;

        let hit_end = new_token.is_none();
        let new_gap = new_token.map(|t| Gap { token: t });

        let hide_thread_events = match &self.pagination_mode {
            EventFocusedPaginationMode::Room { hide_thread_events } => *hide_thread_events,
            EventFocusedPaginationMode::Thread { .. } => false,
        };

        let events = if hide_thread_events {
            events.into_iter().filter(|event| extract_thread_root(event.raw()).is_none()).collect()
        } else {
            events
        };

        let events = self.without_held(events);

        // Replace the gap and insert new events.
        self.chunk.push_forwards_pagination_events(Some(gap_id), new_gap, &events);

        self.propagate_changes();
        self.notify_subscribers(EventsOrigin::Pagination);

        PaginationResult { events, hit_end_of_timeline: hit_end }
    }

    /// Fetch events for forward room pagination.
    async fn fetch_room_forwards(
        room: &Room,
        num_events: u16,
        token: &str,
    ) -> Result<(Vec<Event>, Option<String>)> {
        let mut options = MessagesOptions::new(Direction::Forward);
        options = options.from(Some(token));
        options.limit = UInt::from(num_events);

        let messages = room
            .messages(options)
            .await
            .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;

        Ok((messages.chunk, messages.end))
    }

    /// Fetch events for forward thread pagination.
    async fn fetch_thread_forwards(
        room: &Room,
        num_events: u16,
        token: &str,
        thread_root: OwnedEventId,
    ) -> Result<(Vec<Event>, Option<String>)> {
        let options = RelationsOptions {
            from: Some(token.to_owned()),
            dir: Direction::Forward,
            limit: Some(UInt::from(num_events)),
            include_relations: IncludeRelations::AllRelations,
            recurse: true,
        };

        let result = room
            .relations(thread_root, options)
            .await
            .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;

        Ok((result.chunk, result.next_batch_token))
    }
}

/// The room advances this under the state write lock, even when the only
/// interested party is an unpublished context. A forgotten room's generation
/// is never shared with a new room of the same ID.
#[derive(Clone, Debug, Default)]
pub(in crate::event_cache) struct FocusGeneration(Arc<AtomicUsize>);

/// Whether the event is still encrypted.
fn is_utd(event: &Event) -> bool {
    matches!(
        event.kind,
        matrix_sdk_base::deserialized_responses::TimelineEventKind::UnableToDecrypt { .. }
    )
}

struct PageRequest {
    room: Room,
    token: String,
    mode: EventFocusedPaginationMode,
    generation: FocusGeneration,
    started: usize,
    gap_id: ChunkIdentifier,
}

impl FocusGeneration {
    pub(in crate::event_cache) fn advance(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn current(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    fn check(&self, started: usize) -> Result<()> {
        if self.current() != started {
            return Err(EventCacheError::FocusInvalidated);
        }
        Ok(())
    }
}

type Request = BoxFuture<'static, Result<EventFocusedCache>>;
pub(in crate::event_cache) type FocusLoad = Shared<Request>;
type Published = Arc<RwLock<HashMap<EventFocusedCacheKey, EventFocusedCache>>>;

#[derive(Default, Debug)]
pub(super) struct FocusLoads(Mutex<HashMap<EventFocusedCacheKey, (usize, WeakShared<Request>)>>);

impl FocusLoads {
    /// Changed for Dirac: whether any focus load is currently in flight.
    #[cfg(not(target_family = "wasm"))]
    pub(super) fn has_active(&self) -> bool {
        self.0
            .lock()
            .unwrap()
            .values()
            .any(|(_, weak)| weak.upgrade().is_some_and(|load| load.peek().is_none()))
    }

    /// `held` is what this device had around the event at `held_at`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn get(
        &self,
        key: EventFocusedCacheKey,
        held: Vec<Event>,
        held_at: usize,
        generation: FocusGeneration,
        room: WeakRoom,
        state: StateLock,
        sender: LinkedChunkUpdateSender,
        auto_shrink_sender: mpsc::Sender<AutoShrinkMessage>,
        published: Published,
    ) -> FocusLoad {
        let mut loads = self.0.lock().unwrap();
        let started = generation.current();
        loads.retain(|_, (epoch, weak)| {
            *epoch == started && weak.upgrade().is_some_and(|load| load.peek().is_none())
        });
        if let Some((_, weak)) = loads.get(&key)
            && let Some(load) = weak.upgrade()
        {
            return load;
        }

        let request_key = key.clone();
        let request: Request = Box::pin(async move {
            let key = request_key;
            let existing = published.read().await.get(&key).cloned();
            generation.check(started)?;
            if let Some(cache) = &existing {
                let current = cache.inner.state.read().await?;
                generation.check(started)?;
                if !current.answered {
                    drop(current);
                    cache.ask();
                    return Ok(cache.clone());
                }
                if current.loaded_at == started {
                    return Ok(cache.clone());
                }
            }

            // What this device has is shown at once, and `/context` fills in
            // around it. Known deletions and ignored senders come first, as
            // for an answer; without the event itself there is nothing to
            // show before the answer.
            let mut held = held;
            if existing.is_none() && held_at == started && !held.is_empty() {
                let mut caches = published.write().await;
                let selector =
                    EventFocusedStateSelector::new(room.room_id().to_owned(), key.clone());
                let inserted = state
                    .try_insert_once_with(selector, async |store| {
                        generation.check(started)?;
                        reconcile(&store, &room, &mut held).await?;
                        if !held.iter().any(|event| event.event_id() == Some(&key.focused_event_id))
                        {
                            return Err(EventCacheError::FocusInvalidated);
                        }
                        let mut current = EventFocusedCacheState::new(
                            room.clone(),
                            &key,
                            generation.clone(),
                            started,
                            sender.clone(),
                        );
                        current.take_in_held(held);
                        // The first subscriber receives these in its snapshot.
                        let _ = current.chunk.updates_as_vector_diffs();
                        Ok(current)
                    })
                    .await;
                match inserted {
                    Ok(inner) => {
                        let cache = EventFocusedCache::new(&room, &key, inner, auto_shrink_sender);
                        caches.insert(key, cache.clone());
                        drop(caches);
                        cache.ask();
                        return Ok(cache);
                    }
                    Err(EventCacheError::FocusInvalidated) => generation.check(started)?,
                    Err(error) => return Err(error),
                }
            }

            let (mut context, tokens) = EventFocusedCacheState::fetch_context(
                room.get().ok_or(EventCacheError::ClientDropped)?,
                &key.focused_event_id,
                key.num_context_events,
            )
            .await?;

            // No map, state or store lock spans the fetch. Only publish after
            // all fallible work, with no suspension between state and handle.
            let mut caches = published.write().await;
            if let Some(cache) = existing {
                let mut current = cache.inner.state.write().await?;
                generation.check(started)?;
                reconcile(&current.store, &room, &mut context.events).await?;
                current.take_in_context(context, tokens);
                current.loaded_at = started;
                current.notify_subscribers(EventsOrigin::Cache);
                drop(current);
                return Ok(cache);
            }
            let selector = EventFocusedStateSelector::new(room.room_id().to_owned(), key.clone());
            let inner = state
                .try_insert_once_with(selector, async |store| {
                    generation.check(started)?;
                    reconcile(&store, &room, &mut context.events).await?;
                    let mut current = EventFocusedCacheState::new(
                        room.clone(),
                        &key,
                        generation,
                        started,
                        sender,
                    );
                    current.take_in_context(context, tokens);
                    current.answered = true;
                    // The first subscriber receives these in its snapshot.
                    let _ = current.chunk.updates_as_vector_diffs();
                    Ok(current)
                })
                .await?;
            let cache = EventFocusedCache::new(&room, &key, inner, auto_shrink_sender);
            caches.insert(key, cache.clone());
            Ok(cache)
        });
        let load = request.shared();
        loads.insert(key, (started, load.downgrade().expect("unpolled load")));
        load
    }
}

/// Check the local deletion records and current ignore list at commit, for
/// both context and pages. Even a target absent from every cache may have
/// been deleted since the request went out.
async fn reconcile(
    store: &EventCacheStoreLockGuard,
    weak: &WeakRoom,
    events: &mut Vec<Event>,
) -> Result<()> {
    let room = weak.get().ok_or(EventCacheError::ClientDropped)?;
    let client = room.client();
    let sender = client.user_id().ok_or(EventCacheError::ClientDropped)?;
    let rules = room.redaction_rules();
    let deleted = known_deletions(store, &room, events).await?;
    let mut kept = Vec::with_capacity(events.len());
    for mut event in events.drain(..) {
        let Some(id) = event.event_id() else { continue };
        if !cached_event_is_deleted(&event) && deleted.contains(id) {
            let redaction = local_redaction(id, sender);
            let Some(raw) = apply_redaction(
                event.raw(),
                redaction.raw().cast_ref_unchecked::<SyncRoomRedactionEvent>(),
                &rules,
            ) else {
                continue;
            };
            event.replace_raw(raw.cast_unchecked());
        } else if bundles::may_carry_edits(&event)
            && let Some(clean) = bundles::without_deleted_bundled_edits(store, weak, &event).await?
        {
            event = clean;
        }
        kept.push(event);
    }
    let ignored = client.subscribe_to_ignore_user_list_changes().get();
    kept.retain(|event| !event.sender().is_some_and(|sender| ignored.contains(&sender)));
    *events = kept;
    Ok(())
}

struct EventFocusedCacheInner {
    room_id: OwnedRoomId,
    key: EventFocusedCacheKey,
    state: CacheStateLock<EventFocusedStateSelector>,
    auto_shrink_sender: mpsc::Sender<AutoShrinkMessage>,

    /// Held while `/context` is asked for what this device had: whoever waits
    /// for it finds the answer taken in, and asks nothing again.
    asking: tokio::sync::Mutex<()>,
}

/// A cache for an event-focused timeline.
///
/// This represents a timeline centred around a specific event (e.g., from a
/// permalink), supporting both forward and backward pagination. The focused
/// event may be part of a thread, in which case pagination will use the
/// `/relations` API instead of `/messages`.
///
/// Pagination tokens are stored as Gap items in the linked chunk itself:
///
/// - A gap at the **front** (first position) contains the backward pagination
///   token.
/// - A gap at the **back** (last position) contains the forward pagination
///   token.
///
/// This is a shallow data structure, and can be cloned cheaply.
#[derive(Clone)]
pub struct EventFocusedCache {
    inner: Arc<EventFocusedCacheInner>,
}

impl Drop for EventFocusedCache {
    fn drop(&mut self) {
        // Changed for Dirac: when the last external handle drops, only the
        // cache map's own entry remains (strong_count == 2 -> 1); ask the
        // auto-shrink task to evict it if it has no remaining receivers.
        if Arc::strong_count(&self.inner) == 2 {
            let _ = self.inner.auto_shrink_sender.try_send(AutoShrinkMessage::EventFocused {
                room_id: self.inner.room_id.clone(),
                key: self.inner.key.clone(),
            });
        }
    }
}

impl EventFocusedCache {
    fn new(
        room: &WeakRoom,
        key: &EventFocusedCacheKey,
        state: CacheStateLock<EventFocusedStateSelector>,
        auto_shrink_sender: mpsc::Sender<AutoShrinkMessage>,
    ) -> Self {
        Self {
            inner: Arc::new(EventFocusedCacheInner {
                room_id: room.room_id().to_owned(),
                key: key.clone(),
                state,
                auto_shrink_sender,
                asking: Default::default(),
            }),
        }
    }

    /// Asks `/context` in the background, for a timeline that shows what this
    /// device had. If that fails, the next pagination asks again.
    fn ask(&self) {
        let cache = self.clone();
        spawn(async move {
            if let Err(error) = cache.answer().await {
                debug!(%error, "could not load the events around a held one");
            }
        });
    }

    /// Waits for what `/context` answers to be in this timeline, asking for
    /// it unless that is under way. Returns whether it was not in it before.
    async fn answer(&self) -> Result<bool> {
        if self.inner.state.read().await?.answered {
            return Ok(false);
        }
        let _asking = self.inner.asking.lock().await;
        // The room may change meanwhile, the ignored users say: what was
        // asked before that is asked again.
        for _ in 0..3 {
            let (room, generation, started) = {
                let state = self.inner.state.read().await?;
                if state.answered {
                    return Ok(true);
                }
                let room = state.room.get().ok_or(EventCacheError::ClientDropped)?;
                (room, state.generation.clone(), state.generation.current())
            };
            let key = &self.inner.key;
            let (mut context, tokens) = EventFocusedCacheState::fetch_context(
                room,
                &key.focused_event_id,
                key.num_context_events,
            )
            .await?;

            let mut state = self.inner.state.write().await?;
            if generation.check(started).is_err() {
                continue;
            }
            reconcile(&state.store, &state.room, &mut context.events).await?;
            state.take_in_context(context, tokens);
            state.answered = true;
            state.loaded_at = started;
            state.notify_subscribers(EventsOrigin::Pagination);
            return Ok(true);
        }
        Err(EventCacheError::FocusInvalidated)
    }

    /// Changed for Dirac: whether no external handle to this cache exists
    /// outside the room's `event_focused` map.
    pub(in super::super) fn is_unreferenced(&self) -> bool {
        Arc::strong_count(&self.inner) == 1
    }

    /// Get the room ID of this cache.
    pub fn room_id(&self) -> &RoomId {
        &self.inner.room_id
    }

    /// Read all current events.
    ///
    /// Use [`EventFocusedCache::subscribe`] to get all current events, plus a
    /// subscriber.
    pub async fn events(&self) -> Result<Vec<Event>> {
        let state = self.inner.state.read().await?;

        Ok(state.chunk.events().map(|(_position, item)| item.clone()).collect())
    }

    /// Subscribe to updates from this event-focused timeline.
    pub async fn subscribe(&self) -> Result<(Vec<Event>, Receiver<TimelineVectorDiffs>)> {
        let state = self.inner.state.read().await?;
        let events = state.chunk.events().map(|(_position, item)| item.clone()).collect();
        let recv = state.update_sender.subscribe();
        Ok((events, recv))
    }

    /// Check if we've hit the start of the timeline (no more backward
    /// pagination possible).
    pub async fn hit_timeline_start(&self) -> Result<bool> {
        let state = self.inner.state.read().await?;
        Ok(state.answered && state.first_chunk_as_gap().is_none())
    }

    /// Check if we've hit the end of the timeline (no more forward pagination
    /// possible).
    pub async fn hit_timeline_end(&self) -> Result<bool> {
        let state = self.inner.state.read().await?;
        Ok(state.answered && state.last_chunk_as_gap().is_none())
    }

    /// Changed for Dirac: what a pagination needs to ask the homeserver,
    /// read under the lock, which the request itself never holds.
    async fn pagination_request(&self, backwards: bool) -> Result<Option<PageRequest>> {
        let state = self.inner.state.read().await?;
        let room = state.room.get().ok_or(EventCacheError::ClientDropped)?;
        let gap = if backwards { state.first_chunk_as_gap() } else { state.last_chunk_as_gap() };
        Ok(gap.map(|(gap_id, gap)| PageRequest {
            room,
            token: gap.token,
            mode: state.pagination_mode.clone(),
            generation: state.generation.clone(),
            started: state.generation.current(),
            gap_id,
        }))
    }

    /// Paginate backwards in this event-focused timeline, be it room or thread
    /// pagination depending on the mode.
    #[instrument(skip(self), fields(room_id = %self.room_id()))]
    pub async fn paginate_backwards(&self, num_events: u16) -> Result<PaginationResult> {
        // Changed for Dirac: the events around a held one are its first page.
        if self.answer().await? {
            return Ok(PaginationResult {
                events: Vec::new(),
                hit_end_of_timeline: self.hit_timeline_start().await?,
            });
        }
        let Some(PageRequest { room, token, mode, generation, started, gap_id }) =
            self.pagination_request(true).await?
        else {
            // No gap at front means we've already hit the start of the
            // timeline.
            trace!("no front gap found, already at timeline start");
            return Ok(PaginationResult { events: Vec::new(), hit_end_of_timeline: true });
        };
        trace!(?token, "paginating backwards with token from front gap");

        let mut fetched = match mode {
            EventFocusedPaginationMode::Room { .. } => {
                EventFocusedCacheState::fetch_room_backwards(&room, num_events, &token).await?
            }
            EventFocusedPaginationMode::Thread { thread_root } => {
                EventFocusedCacheState::fetch_thread_backwards(
                    &room,
                    num_events,
                    &token,
                    thread_root,
                )
                .await?
            }
        };

        let mut state = self.inner.state.write().await?;
        generation.check(started)?;
        reconcile(&state.store, &state.room, &mut fetched.0).await?;
        Ok(state.take_in_backwards(gap_id, &token, fetched))
    }

    /// Paginate forwards in this event-focused timeline, be it room or thread
    /// pagination depending on the mode.
    #[instrument(skip(self), fields(room_id = %self.room_id()))]
    pub async fn paginate_forwards(&self, num_events: u16) -> Result<PaginationResult> {
        // Changed for Dirac: the events around a held one are its first page.
        if self.answer().await? {
            return Ok(PaginationResult {
                events: Vec::new(),
                hit_end_of_timeline: self.hit_timeline_end().await?,
            });
        }
        let Some(PageRequest { room, token, mode, generation, started, gap_id }) =
            self.pagination_request(false).await?
        else {
            // No gap at back means we've already hit the end of the timeline.
            trace!("no back gap found, already at timeline end");
            return Ok(PaginationResult { events: Vec::new(), hit_end_of_timeline: true });
        };
        trace!(?token, "paginating forwards with token from back gap");

        let mut fetched = match mode {
            EventFocusedPaginationMode::Room { .. } => {
                EventFocusedCacheState::fetch_room_forwards(&room, num_events, &token).await?
            }
            EventFocusedPaginationMode::Thread { thread_root } => {
                EventFocusedCacheState::fetch_thread_forwards(
                    &room,
                    num_events,
                    &token,
                    thread_root,
                )
                .await?
            }
        };

        let mut state = self.inner.state.write().await?;
        generation.check(started)?;
        reconcile(&state.store, &state.room, &mut fetched.0).await?;
        Ok(state.take_in_forwards(gap_id, &token, fetched))
    }

    /// Get the thread root event ID if this linked chunk is in thread mode.
    pub async fn thread_root(&self) -> Result<Option<OwnedEventId>> {
        Ok(match &self.inner.state.read().await?.pagination_mode {
            EventFocusedPaginationMode::Thread { thread_root } => Some(thread_root.clone()),
            _ => None,
        })
    }

    /// Apply live redactions to events already in this focused timeline.
    pub(super) async fn apply_redactions(
        &self,
        redactions: &[(OwnedEventId, &Event)],
        rules: &RedactionRules,
    ) -> Result<()> {
        let mut state = self.inner.state.write().await?;
        let mut changed = false;
        for (target, redaction) in redactions {
            let Some((position, mut event)) = state.chunk.find_event(target) else {
                continue;
            };
            if event.raw().deserialize().is_ok_and(|event| event.is_redacted()) {
                continue;
            }
            if let Some(raw) = apply_redaction(
                event.raw(),
                redaction.raw().cast_ref_unchecked::<SyncRoomRedactionEvent>(),
                rules,
            ) {
                let before = event.clone();
                event.replace_raw(raw.cast_unchecked());
                // Changed for Dirac: its media leave the media store.
                forget_media_of_redacted(&state.room, &before, &event).await;
                state.chunk.replace_event_at(position, event).expect("event position is valid");
                changed = true;
            }
        }
        if changed {
            state.propagate_changes();
            state.notify_subscribers(EventsOrigin::Sync);
        }
        Ok(())
    }

    /// Changed for Dirac: the events of `senders` (newly ignored) go from this
    /// timeline, in place, as a fresh `/context` would no longer return them;
    /// see `RoomEventCache::forget_senders`. The linked chunk is all in
    /// memory, so nothing is left in the store to look for.
    pub(crate) async fn forget_senders(&self, senders: &[OwnedUserId]) -> Result<()> {
        if senders.is_empty() {
            return Ok(());
        }
        let mut state = self.inner.state.write().await?;
        let gone: Vec<_> = state
            .chunk
            .events()
            .filter(|(_, event)| event.sender().is_some_and(|sender| senders.contains(&sender)))
            .map(|(position, _)| position)
            .collect();
        if gone.is_empty() {
            return Ok(());
        }
        state.chunk.remove_events_by_position(gone).expect("event positions are valid");
        state.propagate_changes();
        state.notify_subscribers(EventsOrigin::Cache);
        Ok(())
    }

    /// Try to locate the events in the linked chunk corresponding to the given
    /// list of resolved events, and replace them, while alerting observers
    /// about the update.
    #[cfg(feature = "e2e-encryption")]
    pub(in super::super) async fn replace_in_memory_utds(
        &self,
        resolved_events: &[MaybeResolvedEvent],
    ) -> Result<Vec<OwnedEventId>> {
        use matrix_sdk_base::deserialized_responses::TimelineEventKind;

        let mut state = self.inner.state.write().await?;

        let current =
            state.chunk.current_resolutions(&state.store, self.room_id(), resolved_events).await?;
        let newly_decrypted = current
            .iter()
            .filter_map(MaybeResolvedEvent::as_resolved)
            .filter_map(Event::event_id)
            .filter(|id| {
                state.chunk.find_event(id).is_some_and(|(_, original)| {
                    matches!(original.kind, TimelineEventKind::UnableToDecrypt { .. })
                })
            })
            .map(ToOwned::to_owned)
            .collect();

        if state.chunk.replace_utds(&current) {
            state.propagate_changes();
            state.notify_subscribers(EventsOrigin::Cache);
        }

        Ok(newly_decrypted)
    }

    /// Admit a verification from a focused-only event after it was decrypted.
    /// Check the current copy and the journal while holding the cache lock.
    #[cfg(feature = "e2e-encryption")]
    pub(in super::super) async fn admit_late_verification(&self, id: &EventId) -> Result<()> {
        use matrix_sdk_base::deserialized_responses::TimelineEventKind;

        let state = self.inner.state.read().await?;
        let Some((_, event)) = state.chunk.find_event(id) else { return Ok(()) };
        let TimelineEventKind::Decrypted(decrypted) = &event.kind else { return Ok(()) };
        if !is_redacted(&event)
            && let Some(message) = late_verification_event(&decrypted.event)
            && let Some(room) = state.room.get()
            && !would_overwrite_redaction(&state.store, &state.room, &event).await?
            && let Err(error) = room
                .client()
                .encryption()
                .receive_late_verification_event(
                    &message,
                    event.encryption_info().map(Arc::as_ref),
                    false,
                )
                .await
        {
            tracing::warn!(?error, "Failed to take in a focused verification event decrypted late");
        }
        Ok(())
    }
}

#[cfg(not(tarpaulin_include))]
impl std::fmt::Debug for EventFocusedCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventFocusedCache").finish_non_exhaustive()
    }
}

/// Key for the event-focused caches.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct EventFocusedCacheKey {
    /// The event ID that the cache is focused on.
    pub focused_event_id: OwnedEventId,
    /// The thread mode for this cache.
    pub thread_mode: EventFocusThreadMode,
    /// Number of events requested around the target.
    pub num_context_events: u16,
}

/// A small type to send updates in all channels.
pub type EventFocusedCacheUpdateSender = Sender<TimelineVectorDiffs>;
