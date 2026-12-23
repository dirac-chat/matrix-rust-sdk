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

use std::{collections::BTreeSet, fmt, sync::Arc};

use async_trait::async_trait;
use matrix_sdk_common::{
    AsyncTraitDeps,
    cross_process_lock::CrossProcessLockGeneration,
    linked_chunk::{
        ChunkIdentifier, ChunkIdentifierGenerator, ChunkMetadata, LinkedChunkId, Position,
        RawChunk, Update,
    },
};
use ruma::{EventId, OwnedEventId, RoomId, events::relation::RelationType};

use super::{
    super::{Event, Gap, thread::ThreadInfo},
    EventCacheStoreError,
};

/// A default capacity for linked chunks, when manipulating in conjunction with
/// an `EventCacheStore` implementation.
// TODO: move back?
pub const DEFAULT_CHUNK_CAPACITY: usize = 128;

/// An abstract trait that can be used to implement different store backends for
/// the event cache of the SDK.
#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
pub trait EventCacheStore: AsyncTraitDeps {
    /// The error type used by this event cache store.
    type Error: fmt::Debug + Into<EventCacheStoreError>;

    /// Try to take a lock using the given store.
    async fn try_take_leased_lock(
        &self,
        lease_duration_ms: u32,
        key: &str,
        holder: &str,
    ) -> Result<Option<CrossProcessLockGeneration>, Self::Error>;

    /// An [`Update`] reflects an operation that has happened inside a linked
    /// chunk. The linked chunk is used by the event cache to store the events
    /// in-memory. This method aims at forwarding this update inside this store.
    async fn handle_linked_chunk_updates(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        updates: Vec<Update<Event, Gap>>,
    ) -> Result<(), Self::Error>;

    /// Return all the raw components of a linked chunk, so the caller may
    /// reconstruct the linked chunk later.
    #[doc(hidden)]
    async fn load_all_chunks(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<Vec<RawChunk<Event, Gap>>, Self::Error>;

    /// Load all of the chunks' metadata for the given [`LinkedChunkId`].
    ///
    /// Chunks are unordered, and there's no guarantee that the chunks would
    /// form a valid linked chunk after reconstruction.
    async fn load_all_chunks_metadata(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<Vec<ChunkMetadata>, Self::Error>;

    /// Load the last chunk of the `LinkedChunk` holding all events of the room
    /// identified by `room_id`.
    ///
    /// This is used to iteratively load events for the `EventCache`.
    async fn load_last_chunk(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<(Option<RawChunk<Event, Gap>>, ChunkIdentifierGenerator), Self::Error>;

    /// Load the chunk before the chunk identified by `before_chunk_identifier`
    /// of the `LinkedChunk` holding all events of the room identified by
    /// `room_id`
    ///
    /// This is used to iteratively load events for the `EventCache`.
    async fn load_previous_chunk(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        before_chunk_identifier: ChunkIdentifier,
    ) -> Result<Option<RawChunk<Event, Gap>>, Self::Error>;

    /// Load the [`ThreadInfo`] associated to `room_id` and `thread_id`.
    ///
    /// If `insert_default_if_missing` is `true`, this method **must create and
    /// insert** the `ThreadInfo` if it doesn't exist. Consequently, in this
    /// context, this method is also a way to remember a thread, and will
    /// always return `Some(_)`.
    ///
    /// It does nothing regarding events or linked chunks. This is important if
    /// one wants to list all threads, or remove specific events or linked
    /// chunks.
    async fn load_thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        insert_default_if_missing: bool,
    ) -> Result<Option<ThreadInfo>, Self::Error>;

    /// Update the [`ThreadInfo`] associated to `room_id` and `thread_id`.
    ///
    /// If it does not exist, this method **must fail**! Normally, the
    /// `ThreadInfo` must be created automatically with
    /// [`Self::load_thread_info`], so it must always exist.
    async fn update_thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        thread_info: &ThreadInfo,
    ) -> Result<(), Self::Error>;

    /// Clear persisted events for all the rooms if `room_id` is `None`, or a
    /// single room otherwise.
    ///
    /// This will empty and remove all the linked chunks stored previously,
    /// using the above [`Self::handle_linked_chunk_updates`] methods. It _also_
    /// deletes all the events' content.
    ///
    /// ⚠ This is meant only for super specific use cases, where there shouldn't
    /// be any live in-memory linked chunks. In general, prefer using
    /// `EventCache::clear_all_rooms()` from the common SDK crate.
    async fn clear_all_events(&self, room_id: Option<&RoomId>) -> Result<(), Self::Error>;

    /// Given a set of event IDs, return the duplicated events along with their
    /// position if there are any.
    async fn filter_duplicated_events(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        events: Vec<OwnedEventId>,
    ) -> Result<Vec<(OwnedEventId, Position)>, Self::Error>;

    /// Find an event by its ID in a room.
    ///
    /// This method must return events saved either in any linked chunks, _or_
    /// events saved "out-of-band" with the [`Self::save_event`] method.
    async fn find_event(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
    ) -> Result<Option<Event>, Self::Error>;

    /// Find all the events (alongside their position in the room's linked
    /// chunk, if available) that relate to a given event.
    ///
    /// The only events which don't have a position are those which have been
    /// saved out-of-band using [`Self::save_event`].
    ///
    /// Note: it doesn't process relations recursively: for instance, if
    /// requesting only thread events, it will NOT return the aggregated events
    /// affecting the returned events. It is the responsibility of the caller to
    /// do so, if needed.
    ///
    /// An additional filter can be provided to only retrieve related events for
    /// a certain relationship.
    ///
    /// This method must return events saved either in any linked chunks, _or_
    /// events saved "out-of-band" with the [`Self::save_event`] method.
    async fn find_event_relations(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
        filter: Option<&[RelationType]>,
    ) -> Result<Vec<(Event, Option<Position>)>, Self::Error>;

    /// Find all events in a room whose timestamp is strictly older than
    /// `cutoff_ms` milliseconds since the Unix epoch.
    ///
    /// Returns each event once, ordered by timestamp from oldest to newest.
    /// Events in any linked chunk and events saved out-of-band are included.
    async fn find_events_before_timestamp(
        &self,
        room_id: &RoomId,
        cutoff_ms: u64,
    ) -> Result<Vec<Event>, Self::Error>;

    /// Find all events in a room whose timestamp is strictly older than
    /// `cutoff_ms` milliseconds since the Unix epoch, and whose `state_key`
    /// matches `state_key`.
    ///
    /// If `state_key` is `Some`, only events with exactly this `state_key` are
    /// returned (an empty `state_key` is a valid value, and is different from
    /// a missing one). If it's `None`, only events without a `state_key`, i.e.
    /// non-state events, are returned.
    ///
    /// Returns each event once, ordered by timestamp from oldest to newest.
    /// Events in any linked chunk and events saved out-of-band are included.
    async fn find_events_with_state_key_before_timestamp(
        &self,
        room_id: &RoomId,
        state_key: Option<String>,
        cutoff_ms: u64,
    ) -> Result<Vec<Event>, Self::Error>;

    /// Get all events in this room.
    ///
    /// This method must return events saved either in any linked chunks, _or_
    /// events saved "out-of-band" with the [`Self::save_event`] method.
    async fn get_room_events(
        &self,
        room_id: &RoomId,
        event_type: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Vec<Event>, Self::Error>;

    /// Changed for Dirac: get the events of this room encrypted with any of
    /// `session_ids`, as [`Self::get_room_events`] gets those of one.
    ///
    /// By default, one call of [`Self::get_room_events`] per session, which
    /// suits a store that finds the events of a session by an index. A store
    /// that reads every event of the room for any lookup reads them once
    /// here, so that the many room keys a restored backup brings for a room
    /// do not each cost a read of the whole room.
    async fn get_room_events_of_sessions(
        &self,
        room_id: &RoomId,
        event_type: Option<&str>,
        session_ids: &BTreeSet<String>,
    ) -> Result<Vec<Event>, Self::Error> {
        events_of_sessions_one_by_one(session_ids, |session_id| {
            self.get_room_events(room_id, event_type, Some(session_id))
        })
        .await
    }

    /// Save an event, that might or might not be part of an existing linked
    /// chunk.
    ///
    /// If the event has no event id, it will not be saved, and the function
    /// must return an Ok result early.
    ///
    /// If the event was already stored with the same id, it must be replaced,
    /// without causing an error.
    async fn save_event(&self, room_id: &RoomId, event: Event) -> Result<(), Self::Error>;

    /// Close the store, releasing all held resources (database connections,
    /// file descriptors, file locks).
    ///
    /// In-flight operations complete before this method returns. After it
    /// returns, operations will fail until [`Self::reopen()`] is called.
    async fn close(&self) -> Result<(), Self::Error>;

    /// Reopen the store after a [`Self::close()`], re-acquiring database
    /// connections.
    async fn reopen(&self) -> Result<(), Self::Error>;

    /// Perform database optimizations if any are available, i.e. vacuuming in
    /// SQLite.
    ///
    /// **Warning:** this was added to check if SQLite fragmentation was the
    /// source of performance issues, **DO NOT use in production**.
    #[doc(hidden)]
    async fn optimize(&self) -> Result<(), Self::Error>;

    /// Returns the size of the store in bytes, if known.
    async fn get_size(&self) -> Result<Option<usize>, Self::Error>;
}

/// Changed for Dirac: the events of each of `session_ids`, looked up one
/// session at a time by `lookup`. A session whose lookup fails is left out,
/// so that the others of its room are still found; only when every lookup
/// fails is the last failure returned.
pub(crate) async fn events_of_sessions_one_by_one<'a, E, F, Fut>(
    session_ids: &'a BTreeSet<String>,
    lookup: F,
) -> Result<Vec<Event>, E>
where
    E: fmt::Debug,
    F: Fn(&'a str) -> Fut,
    Fut: Future<Output = Result<Vec<Event>, E>>,
{
    let mut events = Vec::new();
    let mut answered = false;

    for (index, session_id) in session_ids.iter().enumerate() {
        match lookup(session_id).await {
            Ok(of_session) => {
                events.extend(of_session);
                answered = true;
            }
            // Not kept across the next lookup: a store's error need not be
            // sendable between threads.
            Err(error) if !answered && index + 1 == session_ids.len() => return Err(error),
            Err(error) => {
                tracing::warn!(session_id, ?error, "Could not read the events of a session");
            }
        }
    }

    Ok(events)
}

#[repr(transparent)]
struct EraseEventCacheStoreError<T>(T);

#[cfg(not(tarpaulin_include))]
impl<T: fmt::Debug> fmt::Debug for EraseEventCacheStoreError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
impl<T: EventCacheStore> EventCacheStore for EraseEventCacheStoreError<T> {
    type Error = EventCacheStoreError;

    async fn try_take_leased_lock(
        &self,
        lease_duration_ms: u32,
        key: &str,
        holder: &str,
    ) -> Result<Option<CrossProcessLockGeneration>, Self::Error> {
        self.0.try_take_leased_lock(lease_duration_ms, key, holder).await.map_err(Into::into)
    }

    async fn handle_linked_chunk_updates(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        updates: Vec<Update<Event, Gap>>,
    ) -> Result<(), Self::Error> {
        self.0.handle_linked_chunk_updates(linked_chunk_id, updates).await.map_err(Into::into)
    }

    async fn load_all_chunks(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<Vec<RawChunk<Event, Gap>>, Self::Error> {
        self.0.load_all_chunks(linked_chunk_id).await.map_err(Into::into)
    }

    async fn load_all_chunks_metadata(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<Vec<ChunkMetadata>, Self::Error> {
        self.0.load_all_chunks_metadata(linked_chunk_id).await.map_err(Into::into)
    }

    async fn load_last_chunk(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<(Option<RawChunk<Event, Gap>>, ChunkIdentifierGenerator), Self::Error> {
        self.0.load_last_chunk(linked_chunk_id).await.map_err(Into::into)
    }

    async fn load_previous_chunk(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        before_chunk_identifier: ChunkIdentifier,
    ) -> Result<Option<RawChunk<Event, Gap>>, Self::Error> {
        self.0
            .load_previous_chunk(linked_chunk_id, before_chunk_identifier)
            .await
            .map_err(Into::into)
    }

    async fn load_thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        insert_default_if_missing: bool,
    ) -> Result<Option<ThreadInfo>, Self::Error> {
        self.0
            .load_thread_info(room_id, thread_id, insert_default_if_missing)
            .await
            .map_err(Into::into)
    }

    async fn update_thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        thread_info: &ThreadInfo,
    ) -> Result<(), Self::Error> {
        self.0.update_thread_info(room_id, thread_id, thread_info).await.map_err(Into::into)
    }

    async fn clear_all_events(&self, room_id: Option<&RoomId>) -> Result<(), Self::Error> {
        self.0.clear_all_events(room_id).await.map_err(Into::into)
    }

    async fn filter_duplicated_events(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        events: Vec<OwnedEventId>,
    ) -> Result<Vec<(OwnedEventId, Position)>, Self::Error> {
        self.0.filter_duplicated_events(linked_chunk_id, events).await.map_err(Into::into)
    }

    async fn find_event(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
    ) -> Result<Option<Event>, Self::Error> {
        self.0.find_event(room_id, event_id).await.map_err(Into::into)
    }

    async fn find_event_relations(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
        filter: Option<&[RelationType]>,
    ) -> Result<Vec<(Event, Option<Position>)>, Self::Error> {
        self.0.find_event_relations(room_id, event_id, filter).await.map_err(Into::into)
    }

    async fn find_events_before_timestamp(
        &self,
        room_id: &RoomId,
        cutoff_ms: u64,
    ) -> Result<Vec<Event>, Self::Error> {
        self.0.find_events_before_timestamp(room_id, cutoff_ms).await.map_err(Into::into)
    }

    async fn find_events_with_state_key_before_timestamp(
        &self,
        room_id: &RoomId,
        state_key: Option<String>,
        cutoff_ms: u64,
    ) -> Result<Vec<Event>, Self::Error> {
        self.0
            .find_events_with_state_key_before_timestamp(room_id, state_key, cutoff_ms)
            .await
            .map_err(Into::into)
    }

    async fn get_room_events(
        &self,
        room_id: &RoomId,
        event_type: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Vec<Event>, Self::Error> {
        self.0.get_room_events(room_id, event_type, session_id).await.map_err(Into::into)
    }

    async fn get_room_events_of_sessions(
        &self,
        room_id: &RoomId,
        event_type: Option<&str>,
        session_ids: &BTreeSet<String>,
    ) -> Result<Vec<Event>, Self::Error> {
        self.0
            .get_room_events_of_sessions(room_id, event_type, session_ids)
            .await
            .map_err(Into::into)
    }

    async fn save_event(&self, room_id: &RoomId, event: Event) -> Result<(), Self::Error> {
        self.0.save_event(room_id, event).await.map_err(Into::into)
    }

    async fn close(&self) -> Result<(), Self::Error> {
        self.0.close().await.map_err(Into::into)
    }

    async fn reopen(&self) -> Result<(), Self::Error> {
        self.0.reopen().await.map_err(Into::into)
    }

    async fn optimize(&self) -> Result<(), Self::Error> {
        self.0.optimize().await.map_err(Into::into)?;
        Ok(())
    }

    async fn get_size(&self) -> Result<Option<usize>, Self::Error> {
        Ok(self.0.get_size().await.map_err(Into::into)?)
    }
}

/// A type-erased [`EventCacheStore`].
pub type DynEventCacheStore = dyn EventCacheStore<Error = EventCacheStoreError>;

/// A type that can be type-erased into `Arc<dyn EventCacheStore>`.
///
/// This trait is not meant to be implemented directly outside
/// `matrix-sdk-base`, but it is automatically implemented for everything that
/// implements `EventCacheStore`.
pub trait IntoEventCacheStore {
    #[doc(hidden)]
    fn into_event_cache_store(self) -> Arc<DynEventCacheStore>;
}

impl IntoEventCacheStore for Arc<DynEventCacheStore> {
    fn into_event_cache_store(self) -> Arc<DynEventCacheStore> {
        self
    }
}

impl<T> IntoEventCacheStore for T
where
    T: EventCacheStore + Sized + 'static,
{
    fn into_event_cache_store(self) -> Arc<DynEventCacheStore> {
        Arc::new(EraseEventCacheStoreError(self))
    }
}

// Turns a given `Arc<T>` into `Arc<DynEventCacheStore>` by attaching the
// `EventCacheStore` impl vtable of `EraseEventCacheStoreError<T>`.
impl<T> IntoEventCacheStore for Arc<T>
where
    T: EventCacheStore + 'static,
{
    fn into_event_cache_store(self) -> Arc<DynEventCacheStore> {
        let ptr: *const T = Arc::into_raw(self);
        let ptr_erased = ptr as *const EraseEventCacheStoreError<T>;
        // SAFETY: EraseEventCacheStoreError is repr(transparent) so T and
        // EraseEventCacheStoreError<T> have the same layout and ABI
        unsafe { Arc::from_raw(ptr_erased) }
    }
}

/// Changed for Dirac.
#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use matrix_sdk_test::async_test;
    use ruma::room_id;

    use super::events_of_sessions_one_by_one;
    use crate::event_cache::store::integration_tests::make_encrypted_test_event;

    /// A session whose events cannot be read leaves the others of its room
    /// found; only when none can be read is the failure returned.
    #[async_test]
    async fn test_a_session_that_cannot_be_read_leaves_the_others() {
        let room_id = room_id!("!r0:matrix.org");
        let sessions = BTreeSet::from(["broken".to_owned(), "sound".to_owned()]);
        let lookup = |session_id: &str| {
            let found =
                (session_id == "sound").then(|| make_encrypted_test_event(room_id, "sound"));
            async move { found.map(|event| vec![event]).ok_or("unreadable") }
        };

        let events = events_of_sessions_one_by_one(&sessions, lookup).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind.session_id(), Some("sound"));

        let only_broken = BTreeSet::from(["broken".to_owned()]);
        assert_eq!(
            events_of_sessions_one_by_one(&only_broken, lookup).await.unwrap_err(),
            "unreadable"
        );
    }
}
