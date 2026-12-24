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
    sync::Arc,
};

use matrix_sdk_base::{
    deserialized_responses::TimelineEventKind,
    event_cache::{Event, Gap, store::EventCacheStoreLockGuard},
    executor::spawn,
    linked_chunk::{ChunkMetadata, LinkedChunkId, OwnedLinkedChunkId, Update},
    store::redaction_targets::{REDACTION_TARGETS_CAP, RedactionTargetKind},
};
use ruma::{
    EventId, OwnedEventId, RoomId, UserId,
    events::{MessageLikeEventType, relation::RelationType},
    serde::Raw,
};
use serde_json::value::RawValue;
use tracing::trace;

use super::{
    EventCacheError, Result,
    caches::{
        EventLocation, event_linked_chunk::EventLinkedChunk, room::RoomEventCacheLinkedChunkUpdate,
    },
};
use crate::{Client, event_cache::caches::room::LinkedChunkUpdateSender, room::WeakRoom};

/// A homeserver can return the stripped copy of a message without
/// `unsigned.redacted_because`. Recognize only message types whose original
/// content cannot be empty.
pub(super) fn is_stripped_message(event: &Event) -> bool {
    matches!(
        event.raw().get_field::<MessageLikeEventType>("type"),
        Ok(Some(
            MessageLikeEventType::RoomMessage
                | MessageLikeEventType::RoomEncrypted
                | MessageLikeEventType::Sticker
        ))
    ) && event
        .raw()
        .get_field::<&RawValue>("content")
        .ok()
        .flatten()
        .and_then(|value| value.get().strip_prefix('{')?.strip_suffix('}'))
        .is_some_and(|fields| fields.trim().is_empty())
}

pub(super) fn cached_event_is_deleted(event: &Event) -> bool {
    event.raw().deserialize().is_ok_and(|event| event.is_redacted()) || is_stripped_message(event)
}

/// Changed for Dirac: check whether a synthetic echo or retained bundle would
/// restore a deleted event. Call while holding the cache write lock. The
/// journal also covers a redaction received before its target was cached.
pub(super) async fn would_overwrite_redaction(
    store: &EventCacheStoreLockGuard,
    room: &WeakRoom,
    event: &Event,
) -> Result<bool> {
    let Some(event_id) = event.event_id() else { return Ok(false) };
    if cached_event_is_deleted(event) {
        return Ok(false);
    }
    let room_id = room.room_id();
    if store.find_event(room_id, event_id).await?.as_ref().is_some_and(cached_event_is_deleted) {
        return Ok(true);
    }
    let Some(room) = room.get() else { return Ok(false) };
    if is_deleted_without_copy(&room.client(), room_id, event_id).await? {
        return Ok(true);
    }
    let journal = room.client().redaction_targets();
    if journal.pending().is_some_and(|pending| !pending.holds(room_id)) {
        return Ok(false);
    }
    let pending = journal
        .read(REDACTION_TARGETS_CAP)
        .await
        .map_err(|error| EventCacheError::RedactionTargets(Arc::new(error)))?;
    Ok(pending.into_iter().any(|target| match target.kind {
        RedactionTargetKind::Everything => true,
        RedactionTargetKind::Room => target.room_id.as_deref() == Some(room_id),
        RedactionTargetKind::Event(id) => {
            target.room_id.as_deref() == Some(room_id) && id == event_id
        }
    }))
}

/// Changed for Dirac: what the push rules make of an event is worked out as the
/// event comes in, and a copy of it bundled with another event says nothing of
/// it: before the copy is saved over the event, it takes that over. What was
/// made of an event that could not be read says nothing of the text: with a
/// copy that can be, it is worked out anew.
pub(super) async fn keep_push_actions(
    store: &EventCacheStoreLockGuard,
    room: &WeakRoom,
    copy: &mut Event,
) -> Result<()> {
    if copy.push_actions().is_none()
        && let Some(event_id) = copy.event_id()
        && let Some(stored) = store.find_event(room.room_id(), event_id).await?
        && let Some(actions) = stored.push_actions()
    {
        let mut actions = actions.to_vec();
        if stored.kind.is_utd()
            && !copy.kind.is_utd()
            && let Some(room) = room.get()
            && let Ok(Some(context)) = room.push_context_internal(false).await
        {
            actions = context.for_event(copy.raw()).await;
        }
        copy.set_push_actions(actions);
    }
    Ok(())
}

/// Specific deletions that apply to an incoming focused context or page.
/// Read the journal once for the whole batch, under the cache write lock.
/// Room-wide entries (for example an unfinished fetch) do not say which
/// events were deleted.
pub(super) async fn known_deletions(
    store: &EventCacheStoreLockGuard,
    room: &crate::Room,
    events: &[Event],
) -> Result<HashSet<OwnedEventId>> {
    let client = room.client();
    let room_id = room.room_id();
    let rules = room.redaction_rules();
    let mut deleted = HashSet::new();
    for event in events {
        if let Some(target) =
            matrix_sdk_common::serde_helpers::extract_redaction_target(event.raw(), &rules)
        {
            deleted.insert(target);
        }
        let Some(id) = event.event_id() else { continue };
        if cached_event_is_deleted(event)
            || store.find_event(room_id, id).await?.as_ref().is_some_and(cached_event_is_deleted)
            || is_deleted_without_copy(&client, room_id, id).await?
        {
            deleted.insert(id.to_owned());
        }
    }
    let journal = client.redaction_targets();
    if journal.pending().is_none_or(|pending| pending.holds(room_id)) {
        for target in journal
            .read(REDACTION_TARGETS_CAP)
            .await
            .map_err(|error| EventCacheError::RedactionTargets(Arc::new(error)))?
        {
            if target.room_id.as_deref() == Some(room_id)
                && let RedactionTargetKind::Event(id) = target.kind
            {
                deleted.insert(id);
            }
        }
    }
    Ok(deleted)
}

fn deleted_without_copy_key(room_id: &RoomId, event_id: &EventId) -> Vec<u8> {
    format!("dirac.deleted_without_copy:{room_id}:{event_id}").into_bytes()
}

/// Changed for Dirac: whether the deletion of `event_id` of `room_id` was
/// applied while no cache held a copy of it ([`record_deleted_without_copy`]).
pub(super) async fn is_deleted_without_copy(
    client: &Client,
    room_id: &RoomId,
    event_id: &EventId,
) -> Result<bool> {
    Ok(client
        .state_store()
        .get_custom_value(&deleted_without_copy_key(room_id, event_id))
        .await
        .map_err(|error| EventCacheError::RedactionTargets(Arc::new(error)))?
        .is_some())
}

/// Changed for Dirac: keeps, in the state store, that these events of
/// `room_id` were deleted while no cache held a copy of them. The cached
/// copy of a deleted event, redacted, says it was deleted; these have none,
/// and the deletion journal forgets an event once its consumers applied it,
/// so a write that would bring one back later (an echo, a bundled event) is
/// refused on this record ([`would_overwrite_redaction`]). One entry per
/// event, kept as long as the account's stores.
pub(super) async fn record_deleted_without_copy(
    client: &Client,
    room_id: &RoomId,
    event_ids: &[OwnedEventId],
) -> Result<()> {
    let store = client.state_store();
    for event_id in event_ids {
        store
            .set_custom_value_no_read(&deleted_without_copy_key(room_id, event_id), vec![1])
            .await
            .map_err(|error| EventCacheError::RedactionTargets(Arc::new(error)))?;
    }
    Ok(())
}

/// Changed for Dirac: a redaction of `target` made locally, for a deletion
/// learned elsewhere than the room's sync, which says only which event it
/// redacts: what `redacted_because` holds of a copy redacted with it.
pub(super) fn local_redaction(target: &EventId, sender: &UserId) -> Event {
    let event_id = format!("$dirac-deleted-{}", target.as_str().trim_start_matches('$'));
    let json = serde_json::json!({
        "type": "m.room.redaction",
        "event_id": event_id,
        "sender": sender,
        "origin_server_ts": 0,
        "redacts": target,
        "content": { "redacts": target },
    });
    Event::from_plaintext(Raw::from_json(
        serde_json::value::to_raw_value(&json).expect("a redaction serializes"),
    ))
}

/// Load a linked chunk's full metadata, making sure the chunks are correct
/// according to their links.
///
/// Returns `None` if there's no such linked chunk in the store, or an error if
/// the linked chunk is malformed.
pub(super) async fn load_linked_chunk_metadata(
    store_guard: &EventCacheStoreLockGuard,
    linked_chunk_id: LinkedChunkId<'_>,
) -> Result<Option<Vec<ChunkMetadata>>> {
    let mut all_chunks = store_guard
        .load_all_chunks_metadata(linked_chunk_id)
        .await
        .map_err(EventCacheError::from)?;

    if all_chunks.is_empty() {
        // There are no chunks, so there's nothing to do.
        return Ok(None);
    }

    // Transform the vector into a hashmap, for quick lookup of the
    // predecessors.
    let chunk_map: HashMap<_, _> = all_chunks.iter().map(|meta| (meta.identifier, meta)).collect();

    // Find a last chunk.
    let mut iter = all_chunks.iter().filter(|meta| meta.next.is_none());
    let Some(last) = iter.next() else {
        return Err(EventCacheError::InvalidLinkedChunkMetadata {
            details: "no last chunk found".to_owned(),
        });
    };

    // There must at most one last chunk.
    if let Some(other_last) = iter.next() {
        return Err(EventCacheError::InvalidLinkedChunkMetadata {
            details: format!(
                "chunks {} and {} both claim to be last chunks",
                last.identifier.index(),
                other_last.identifier.index()
            ),
        });
    }

    // Rewind the chain back to the first chunk, and do some checks at the same
    // time.
    let mut seen = HashSet::new();
    let mut current = last;
    loop {
        // If we've already seen this chunk, there's a cycle somewhere.
        if !seen.insert(current.identifier) {
            return Err(EventCacheError::InvalidLinkedChunkMetadata {
                details: format!(
                    "cycle detected in linked chunk at {}",
                    current.identifier.index()
                ),
            });
        }

        let Some(prev_id) = current.previous else {
            // If there's no previous chunk, we're done.
            if seen.len() != all_chunks.len() {
                return Err(EventCacheError::InvalidLinkedChunkMetadata {
                    details: format!(
                        "linked chunk likely has multiple components: {} chunks seen through the chain of predecessors, but {} expected",
                        seen.len(),
                        all_chunks.len()
                    ),
                });
            }
            break;
        };

        // If the previous chunk is not in the map, then it's unknown and
        // missing.
        let Some(pred_meta) = chunk_map.get(&prev_id) else {
            return Err(EventCacheError::InvalidLinkedChunkMetadata {
                details: format!(
                    "missing predecessor {} chunk for {}",
                    prev_id.index(),
                    current.identifier.index()
                ),
            });
        };

        // If the previous chunk isn't connected to the next, then the link is
        // invalid.
        if pred_meta.next != Some(current.identifier) {
            return Err(EventCacheError::InvalidLinkedChunkMetadata {
                details: format!(
                    "chunk {}'s next ({:?}) doesn't match the current chunk ({})",
                    pred_meta.identifier.index(),
                    pred_meta.next.map(|chunk_id| chunk_id.index()),
                    current.identifier.index()
                ),
            });
        }

        current = *pred_meta;
    }

    // At this point, `current` is the identifier of the first chunk.
    //
    // Reorder the resulting vector, by going through the chain of `next` links,
    // and swapping items into their final position.
    //
    // Invariant in this loop: all items in [0..i[ are in their final, correct
    // position.
    let mut current = current.identifier;

    for i in 0..all_chunks.len() {
        // Find the target metadata.
        let j = all_chunks
            .iter()
            .rev()
            .position(|meta| meta.identifier == current)
            .map(|j| all_chunks.len() - 1 - j)
            .expect("the target chunk must be present in the metadata");

        if i != j {
            all_chunks.swap(i, j);
        }

        if let Some(next) = all_chunks[i].next {
            current = next;
        }
    }

    Ok(Some(all_chunks))
}

/// Propagate linked chunk updates to the store and to the linked chunk update
/// observers.
pub(super) async fn send_updates_to_store(
    store: &EventCacheStoreLockGuard,
    linked_chunk_id: OwnedLinkedChunkId,
    linked_chunk_update_sender: &LinkedChunkUpdateSender,
    mut updates: Vec<Update<Event, Gap>>,
) -> Result<()> {
    if updates.is_empty() {
        return Ok(());
    }

    // Strip relations from updates which insert or replace items.
    //
    // The reason we're doing this, is that consumers of the event cache might
    // look into bundled relations, and assume they're up to date. If we were to
    // keep the relations in the events, when storing them, then it could be
    // that they become outdated (as soon as a new relation comes over sync), so
    // we'd need to update the bundled relations in this case, which would have
    // a non-negligible cost, as we'd need to look up related events for each
    // forwarded to a listener.
    //
    // As a result, we choose to strip bundled relations from events when we
    // forward them to the store, and consumers have to explicitly ask for
    // relations.
    for update in updates.iter_mut() {
        match update {
            Update::PushItems { items, .. } => strip_relations_from_events(items),
            Update::ReplaceItem { item, .. } => strip_relations_from_event(item),
            // Other update kinds don't involve adding new events.
            Update::NewItemsChunk { .. }
            | Update::NewGapChunk { .. }
            | Update::RemoveChunk(_)
            | Update::RemoveItem { .. }
            | Update::DetachLastItems { .. }
            | Update::StartReattachItems
            | Update::EndReattachItems
            | Update::Clear => {}
        }
    }

    // Spawn a task to make sure that all the changes are effectively forwarded
    // to the store, even if the call to this method gets aborted.
    //
    // The store cross-process locking involves an actual mutex, which ensures
    // that storing updates happens in the expected order.

    let store = store.clone();
    let cloned_updates = updates.clone();
    let cloned_linked_chunk_id = linked_chunk_id.clone();

    // Counted as pending until it ends, cancelled caller or not: a reload
    // waits for it before it reads the store.
    let pending = EventCacheStoreLockGuard::pending_writes(&store).start().await;

    let joined = spawn(async move {
        trace!(updates = ?cloned_updates, "sending linked chunk updates to the store");

        let result = store
            .handle_linked_chunk_updates(cloned_linked_chunk_id.as_ref(), cloned_updates)
            .await;
        drop(pending);
        result?;
        trace!("linked chunk updates applied");

        Result::Ok(())
    })
    .await;
    match joined {
        Ok(result) => result?,
        // Changed for Dirac: the runtime ended and cancelled the write (a
        // test's at its end): not a fault, so no panic. Nothing waits for it
        // there; the caller gets an error.
        Err(error) if error.is_cancelled() => {
            trace!("the runtime ended before the linked chunk updates were stored");
            return Err(EventCacheError::WriteCancelled);
        }
        // A panic of the write stays one.
        #[cfg(not(target_family = "wasm"))]
        Err(error) => std::panic::resume_unwind(error.into_panic()),
        #[cfg(target_family = "wasm")]
        Err(_) => panic!("the write of linked chunk updates panicked"),
    }

    // Forward that the store got updated to observers.
    linked_chunk_update_sender.send(RoomEventCacheLinkedChunkUpdate { linked_chunk_id, updates });

    Ok(())
}

/// Strips the bundled relations from a collection of events.
fn strip_relations_from_events(items: &mut [Event]) {
    for ev in items.iter_mut() {
        strip_relations_from_event(ev);
    }
}

/// Strips the bundled relations from an event, if they were present.
fn strip_relations_from_event(ev: &mut Event) {
    match &mut ev.kind {
        TimelineEventKind::Decrypted(decrypted) => {
            // Remove all information about encryption info for the bundled
            // events.
            decrypted.unsigned_encryption_info = None;

            // Remove the `unsigned`/`m.relations` field, if needs be.
            strip_relations_if_present(&mut decrypted.event);
        }

        TimelineEventKind::UnableToDecrypt { event, .. }
        | TimelineEventKind::PlainText { event } => {
            strip_relations_if_present(event);
        }
    }
}

/// Removes the bundled relations from an event, if they were present.
///
/// Only replaces the present if it contained bundled relations.
fn strip_relations_if_present<T>(event: &mut Raw<T>) {
    // We're going to get rid of the `unsigned`/`m.relations` field, if it's
    // present. Use a closure that returns an option so we can quickly
    // short-circuit.
    let mut closure = || -> Option<()> {
        let mut val: serde_json::Value = event.deserialize_as().ok()?;
        let unsigned = val.get_mut("unsigned")?;
        let unsigned_obj = unsigned.as_object_mut()?;
        if unsigned_obj.remove("m.relations").is_some() {
            *event = Raw::new(&val).ok()?.cast_unchecked();
        }
        None
    };
    let _ = closure();
}

/// Find a single event, first in-memory, then in-store.
pub async fn find_event(
    event_id: &EventId,
    room_id: &RoomId,
    event_linked_chunk: &EventLinkedChunk,
    store: &EventCacheStoreLockGuard,
) -> Result<Option<(EventLocation, Event)>> {
    // There are supposedly fewer events loaded in memory than in the store.
    // Let's start by looking up in the `EventLinkedChunk`.
    for (position, event) in event_linked_chunk.revents() {
        if event.event_id() == Some(event_id) {
            return Ok(Some((EventLocation::Memory(position), event.clone())));
        }
    }

    Ok(store.find_event(room_id, event_id).await?.map(|event| (EventLocation::Store, event)))
}

/// Find an event and all its relations in the persisted storage.
///
/// This goes straight to the database, as a simplification; we don't expect to
/// need to have to look up in memory events, or that all the related events are
/// actually loaded.
///
/// The related events are sorted like this:
///
/// - events saved out-of-band with `save_events` (if this method exists on the
///   cache calling this function) will be located at the beginning of the
///   array.
/// - events present in the linked chunk (be it in memory or in the database)
///   will be sorted according to their ordering in the linked chunk.
pub async fn find_event_with_relations(
    event_id: &EventId,
    room_id: &RoomId,
    filters: Option<Vec<RelationType>>,
    event_linked_chunk: &EventLinkedChunk,
    store: &EventCacheStoreLockGuard,
) -> Result<Option<(Event, Vec<Event>)>> {
    // First, hit storage to get the target event and its related events.
    let found = store.find_event(room_id, event_id).await?;

    let Some(target) = found else {
        // We haven't found the event: return early.
        return Ok(None);
    };

    // Then, find the transitive closure of all the related events.
    let related =
        find_event_relations(event_id, room_id, filters, event_linked_chunk, store).await?;

    Ok(Some((target, related)))
}

/// Find all relations for an event in the persisted storage.
///
/// This goes straight to the database, as a simplification; we don't expect to
/// need to have to look up in memory events, or that all the related events are
/// actually loaded.
///
/// The related events are sorted like this:
///
/// - events saved out-of-band with `save_events` (if this method exists on the
///   cache calling this function) will be located at the beginning of the
///   array.
/// - events present in the linked chunk (be it in memory or in the database)
///   will be sorted according to their ordering in the linked chunk.
pub async fn find_event_relations(
    event_id: &EventId,
    room_id: &RoomId,
    filters: Option<Vec<RelationType>>,
    event_linked_chunk: &EventLinkedChunk,
    store: &EventCacheStoreLockGuard,
) -> Result<Vec<Event>> {
    // Initialize the stack with all the related events, to find the transitive
    // closure of all the related events.
    let mut related = store.find_event_relations(room_id, event_id, filters.as_deref()).await?;
    let mut stack = related
        .iter()
        .filter_map(|(event, _pos)| event.event_id().map(ToOwned::to_owned))
        .collect::<Vec<_>>();

    // Also keep track of already seen events, in case there's a loop in the
    // relation graph.
    let mut already_seen = HashSet::new();
    already_seen.insert(event_id.to_owned());

    let mut num_iters = 1;

    // Find the related event for each previously-related event.
    while let Some(event_id) = stack.pop() {
        if !already_seen.insert(event_id.clone()) {
            // Skip events we've already seen.
            continue;
        }

        let other_related =
            store.find_event_relations(room_id, &event_id, filters.as_deref()).await?;

        stack.extend(
            other_related
                .iter()
                .filter_map(|(event, _pos)| event.event_id().map(ToOwned::to_owned)),
        );
        related.extend(other_related);

        num_iters += 1;
    }

    trace!(num_related = %related.len(), num_iters, "computed transitive closure of related events");

    // Sort the results by their positions in the linked chunk, if available.
    //
    // If an event doesn't have a known position, it goes to the start of the
    // array.
    related.sort_by(|(_, lhs), (_, rhs)| {
        use std::cmp::Ordering;

        match (lhs, rhs) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (Some(lhs), Some(rhs)) => {
                let lhs = event_linked_chunk.event_order(*lhs);
                let rhs = event_linked_chunk.event_order(*rhs);

                // The events should have a definite position, but in the case
                // they don't, still consider that not having a position means
                // you'll end at the start of the array.
                match (lhs, rhs) {
                    (None, None) => Ordering::Equal,
                    (None, Some(_)) => Ordering::Less,
                    (Some(_), None) => Ordering::Greater,
                    (Some(lhs), Some(rhs)) => lhs.cmp(&rhs),
                }
            }
        }
    });

    // Keep only the events, not their positions.
    let related = related.into_iter().map(|(event, _pos)| event).collect();

    Ok(related)
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use std::{
        pin::pin,
        task::{Context, Poll},
    };

    use matrix_sdk_base::{
        event_cache::store::EventCacheStoreLockGuard,
        linked_chunk::{ChunkIdentifier, OwnedLinkedChunkId, Update},
    };
    use matrix_sdk_common::cross_process_lock::MappedCrossProcessLockState;
    use ruma::owned_room_id;

    use super::send_updates_to_store;
    use crate::{
        event_cache::{EventCacheError, caches::room::LinkedChunkUpdateSender},
        test_utils::logged_in_client,
    };

    /// Changed for Dirac: a write of the event cache that its runtime
    /// cancels as it ends is an error for the caller, not a panic.
    #[test]
    fn a_write_cancelled_by_the_runtime_ending_is_no_panic() {
        let setup = tokio::runtime::Runtime::new().unwrap();
        let store: EventCacheStoreLockGuard = setup.block_on(async {
            let client = logged_in_client(None).await;
            match client.event_cache_store().lock().await.unwrap() {
                MappedCrossProcessLockState::Clean(store)
                | MappedCrossProcessLockState::Dirty(store) => store,
            }
        });
        let sender = LinkedChunkUpdateSender::new(
            #[cfg(feature = "experimental-search")]
            tokio::sync::mpsc::unbounded_channel().0,
        );
        let updates = vec![Update::NewItemsChunk {
            previous: None,
            new: ChunkIdentifier::new(0),
            next: None,
        }];
        let id = OwnedLinkedChunkId::Room(owned_room_id!("!hall:localhost"));

        // The write is spawned on a runtime that never runs it, and ends.
        let ending = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let mut write = pin!(send_updates_to_store(&store, id, &sender, updates));
        let mut context = Context::from_waker(std::task::Waker::noop());
        {
            let _inside = ending.enter();
            assert!(write.as_mut().poll(&mut context).is_pending());
        }
        drop(ending);
        let Poll::Ready(result) = write.as_mut().poll(&mut context) else {
            panic!("the write still waits after its runtime ended");
        };
        assert!(matches!(result, Err(EventCacheError::WriteCancelled)), "{result:?}");
    }
}
