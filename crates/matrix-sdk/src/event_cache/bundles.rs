// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2026 Marduk Institute, LLC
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

//! Edits a homeserver bundled with an event, kept only while they stand.
//!
//! A homeserver bundles an event's latest edit with it
//! (`unsigned.m.relations.m.replace`), and a thread root's latest reply
//! with the root, that reply with its own latest edit. The cache keeps the
//! event as it came, so a bundled edit outlives its deletion: a timeline built
//! again from the cache would show the deleted text. A bundled edit is
//! dropped from every copy the cache holds once the edit is known deleted:
//! when the deletion is applied, and when a copy that still carries it
//! arrives later. For a bundled edit the cache does not hold as an event of
//! its own, the state store keeps which events carry it, so that its
//! deletion finds them.

use std::sync::Arc;

use matrix_sdk_base::{
    event_cache::{Event, store::EventCacheStoreLockGuard},
    serde_helpers::extract_relation,
    store::redaction_targets::{REDACTION_TARGETS_CAP, RedactionTargetKind},
};
use ruma::{
    EventId, OwnedEventId, RoomId,
    events::{AnySyncTimelineEvent, relation::RelationType},
    serde::Raw,
};
use serde_json::Value;

use super::{EventCacheError, Result, persistence::is_deleted_without_copy};
use crate::{Client, room::WeakRoom};

const EDIT: &str = "/unsigned/m.relations/m.replace";
const THREAD_LATEST_EDIT: &str =
    "/unsigned/m.relations/m.thread/latest_event/unsigned/m.relations/m.replace";

/// The event an edit replaces, read from the edit before it is redacted.
pub(super) fn replaced_event(edit: &Event) -> Option<OwnedEventId> {
    match extract_relation(edit.raw())? {
        (RelationType::Replacement, id) => Some(id),
        _ => None,
    }
}

/// The edits bundled with an event: its own, and its bundled latest thread
/// reply's.
fn bundled_edits(json: &Value) -> impl Iterator<Item = (&'static str, &Value)> {
    [EDIT, THREAD_LATEST_EDIT].into_iter().filter_map(|path| Some((path, json.pointer(path)?)))
}

/// Removes the bundled edit at `path` (one of [`EDIT`] and
/// [`THREAD_LATEST_EDIT`]).
fn remove(json: &mut Value, path: &str) {
    let (relations, _) = path.rsplit_once('/').expect("a path with a parent");
    if let Some(relations) = json.pointer_mut(relations).and_then(Value::as_object_mut) {
        relations.remove("m.replace");
    }
}

fn with_json(event: &Event, json: &Value) -> Option<Event> {
    let raw = Raw::<AnySyncTimelineEvent>::from_json(serde_json::value::to_raw_value(json).ok()?);
    let mut event = event.clone();
    event.replace_raw(raw.cast_unchecked());
    Some(event)
}

/// The event without the bundled edit `edit_id`, if it carries it.
pub(super) fn without_bundled_edit(event: &Event, edit_id: &EventId) -> Option<Event> {
    let mut json = event.raw().deserialize_as_unchecked::<Value>().ok()?;
    let paths: Vec<_> = bundled_edits(&json)
        .filter(|(_, edit)| edit.get("event_id").and_then(Value::as_str) == Some(edit_id.as_str()))
        .map(|(path, _)| path)
        .collect();
    if paths.is_empty() {
        return None;
    }
    for path in paths {
        remove(&mut json, path);
    }
    with_json(event, &json)
}

/// Whether the edit `edit_id` is known deleted: the cache holds it redacted,
/// its deletion was kept while no cache held a copy, or the deletion journal
/// names it. A journal entry for the whole room (a
/// fetch in flight, or targets compacted) says nothing about this edit: the
/// edit stays, as dropping it would show older text in its place.
async fn known_deleted(
    store: &EventCacheStoreLockGuard,
    room: &WeakRoom,
    edit_id: &EventId,
) -> Result<bool> {
    let room_id = room.room_id();
    if store
        .find_event(room_id, edit_id)
        .await?
        .is_some_and(|held| held.raw().deserialize().is_ok_and(|held| held.is_redacted()))
    {
        return Ok(true);
    }
    let Some(room) = room.get() else { return Ok(false) };
    if is_deleted_without_copy(&room.client(), room_id, edit_id).await? {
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
    Ok(pending.into_iter().any(|target| {
        target.room_id.as_deref() == Some(room_id)
            && matches!(target.kind, RedactionTargetKind::Event(id) if id == edit_id)
    }))
}

/// Whether `event` may carry a bundled edit: a cheap look before parsing.
pub(super) fn may_carry_edits(event: &Event) -> bool {
    event.raw().json().get().contains("\"m.replace\"")
}

fn carriers_key(room_id: &RoomId, edit_id: &EventId) -> Vec<u8> {
    format!("dirac.bundled_edit:{room_id}:{edit_id}").into_bytes()
}

fn store_error(error: matrix_sdk_base::StoreError) -> EventCacheError {
    EventCacheError::RedactionTargets(Arc::new(error))
}

/// The events the state store says carry the edit `edit_id` bundled.
pub(super) async fn carriers(room: &WeakRoom, edit_id: &EventId) -> Result<Vec<OwnedEventId>> {
    let Some(room) = room.get() else { return Ok(Vec::new()) };
    let key = carriers_key(room.room_id(), edit_id);
    let value = room.client().state_store().get_custom_value(&key).await.map_err(store_error)?;
    Ok(value
        .and_then(|value| matrix_sdk_common::serde_helpers::from_json_slice(&value).ok())
        .unwrap_or_default())
}

/// Keeps in the state store that `event` carries its bundled edits, for those
/// the cache does not hold as events of their own: a deletion of such an edit
/// finds the copies to drop it from by this record. One entry per edit.
pub(super) async fn record_carriers(
    store: &EventCacheStoreLockGuard,
    room: &WeakRoom,
    event: &Event,
) -> Result<()> {
    if !may_carry_edits(event) {
        return Ok(());
    }
    let (Some(event_id), Ok(json)) =
        (event.event_id(), event.raw().deserialize_as_unchecked::<Value>())
    else {
        return Ok(());
    };
    let Some(client): Option<Client> = room.get().map(|room| room.client()) else {
        return Ok(());
    };
    for (_, edit) in bundled_edits(&json) {
        let Some(edit_id) =
            edit.get("event_id").and_then(Value::as_str).and_then(|id| EventId::parse(id).ok())
        else {
            continue;
        };
        if store.find_event(room.room_id(), &edit_id).await?.is_some() {
            continue;
        }
        let mut known = carriers(room, &edit_id).await?;
        if known.iter().any(|known| known == event_id) {
            continue;
        }
        known.push(event_id.to_owned());
        let Ok(value) = serde_json::to_vec(&known) else { continue };
        client
            .state_store()
            .set_custom_value_no_read(&carriers_key(room.room_id(), &edit_id), value)
            .await
            .map_err(store_error)?;
    }
    Ok(())
}

/// The event without the bundled edits the cache knows deleted (it holds
/// them redacted, or the deletion journal names them), if it carries any.
pub(super) async fn without_deleted_bundled_edits(
    store: &EventCacheStoreLockGuard,
    room: &WeakRoom,
    event: &Event,
) -> Result<Option<Event>> {
    let Ok(mut json) = event.raw().deserialize_as_unchecked::<Value>() else {
        return Ok(None);
    };
    let mut deleted = Vec::new();
    for (path, edit) in bundled_edits(&json) {
        let Some(edit_id) =
            edit.get("event_id").and_then(Value::as_str).and_then(|id| EventId::parse(id).ok())
        else {
            continue;
        };
        if known_deleted(store, room, &edit_id).await? {
            deleted.push(path);
        }
    }
    if deleted.is_empty() {
        return Ok(None);
    }
    for path in deleted {
        remove(&mut json, path);
    }
    Ok(with_json(event, &json))
}

#[cfg(test)]
mod tests {
    use matrix_sdk_base::event_cache::Event;
    use ruma::{event_id, serde::Raw};
    use serde_json::{Value, json};

    use super::{replaced_event, without_bundled_edit};

    fn event(json: Value) -> Event {
        Event::from_plaintext(Raw::from_json_string(json.to_string()).unwrap())
    }

    fn edit(id: &str, target: &str) -> Value {
        json!({
            "type": "m.room.message", "event_id": id, "sender": "@writer:example.org",
            "origin_server_ts": 2,
            "content": {
                "msgtype": "m.text", "body": "* edited",
                "m.new_content": { "msgtype": "m.text", "body": "edited" },
                "m.relates_to": { "rel_type": "m.replace", "event_id": target },
            },
        })
    }

    #[test]
    fn a_bundled_edit_is_dropped_by_its_id_directly_and_in_a_thread_summary() {
        let reply = json!({
            "type": "m.room.message", "event_id": "$reply", "sender": "@writer:example.org",
            "origin_server_ts": 1,
            "content": {
                "msgtype": "m.text", "body": "as sent",
                "m.relates_to": { "rel_type": "m.thread", "event_id": "$root" },
            },
            "unsigned": { "m.relations": { "m.replace": edit("$edit", "$reply") } },
        });
        assert_eq!(replaced_event(&event(edit("$edit", "$reply"))).unwrap(), "$reply");
        assert!(without_bundled_edit(&event(reply.clone()), event_id!("$other")).is_none());
        let stripped = without_bundled_edit(&event(reply.clone()), event_id!("$edit")).unwrap();
        let stripped: Value = stripped.raw().deserialize_as_unchecked().unwrap();
        assert!(stripped.pointer("/unsigned/m.relations/m.replace").is_none());
        assert_eq!(stripped["content"]["body"], "as sent");

        let root = json!({
            "type": "m.room.message", "event_id": "$root", "sender": "@writer:example.org",
            "origin_server_ts": 0, "content": { "msgtype": "m.text", "body": "root" },
            "unsigned": { "m.relations": { "m.thread": {
                "latest_event": reply, "count": 1, "current_user_participated": true,
            } } },
        });
        let stripped = without_bundled_edit(&event(root), event_id!("$edit")).unwrap();
        let stripped: Value = stripped.raw().deserialize_as_unchecked().unwrap();
        assert!(
            stripped
                .pointer(
                    "/unsigned/m.relations/m.thread/latest_event/unsigned/m.relations/m.replace"
                )
                .is_none()
        );
        assert_eq!(
            stripped["unsigned"]["m.relations"]["m.thread"]["latest_event"]["event_id"],
            "$reply"
        );
    }
}
