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

//! The media of a deleted event leaves the media store.
//!
//! The media store is keyed by the media's `mxc://` URI alone, and a redacted
//! copy of an event no longer names its media. So the URIs are read from the
//! copy the cache held before the deletion was applied to it, and every
//! format kept of each (the file and its thumbnails) is removed.

use std::collections::BTreeSet;

use matrix_sdk_base::event_cache::Event;
use ruma::{OwnedMxcUri, events::AnySyncTimelineEvent, serde::Raw};
use serde_json::Value;
use tracing::warn;

use crate::{Client, room::WeakRoom};

/// The `mxc://` URIs `event` names as media: `url` and `thumbnail_url`
/// anywhere in its content, which covers an encrypted file's `file.url`
/// and `thumbnail_file.url`, the new content of an edit, and an edit the
/// homeserver bundled with it.
pub fn media_uris(event: &Raw<AnySyncTimelineEvent>) -> BTreeSet<OwnedMxcUri> {
    let mut uris = BTreeSet::new();
    let Ok(json) = event.deserialize_as_unchecked::<Value>() else {
        return uris;
    };
    for at in ["/content", "/unsigned/m.relations/m.replace/content"] {
        if let Some(content) = json.pointer(at) {
            collect(content, &mut uris);
        }
    }
    uris
}

fn collect(value: &Value, uris: &mut BTreeSet<OwnedMxcUri>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                match value {
                    Value::String(uri)
                        if (key == "url" || key == "thumbnail_url")
                            && uri.starts_with("mxc://") =>
                    {
                        uris.insert(OwnedMxcUri::from(uri.as_str()));
                    }
                    _ => collect(value, uris),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect(item, uris)),
        _ => {}
    }
}

/// Removes from the media store what `before`, a copy the cache held, names,
/// once `after`, the copy that takes its place, is redacted and `before` was
/// not.
pub(super) async fn forget_media_of_redacted(room: &WeakRoom, before: &Event, after: &Event) {
    if is_redacted(before.raw()) || !is_redacted(after.raw()) {
        return;
    }
    forget_media_in(room, media_uris(before.raw())).await;
}

/// [`forget_media`] with the client of `room`, if it still runs.
pub(super) async fn forget_media_in(room: &WeakRoom, uris: BTreeSet<OwnedMxcUri>) {
    if uris.is_empty() {
        return;
    }
    if let Some(room) = room.get() {
        forget_media(&room.client(), uris).await;
    }
}

/// Removes every format of these media from the media store, and keeps a
/// fetch already under way from storing them again. A failure is logged: the
/// store's own retention removes them later.
pub async fn forget_media(client: &Client, uris: impl IntoIterator<Item = OwnedMxcUri>) {
    if let Err(error) = client.media().forget_deleted_media(uris).await {
        warn!(%error, "could not remove the media of a deleted event");
    }
}

/// Whether `event` is the redacted form of an event.
pub(super) fn is_redacted(event: &Raw<AnySyncTimelineEvent>) -> bool {
    event.get_field::<Value>("unsigned").ok().flatten().is_some_and(|unsigned| {
        unsigned.get("redacted_because").is_some_and(|because| !because.is_null())
    }) || event.deserialize().is_ok_and(|event| event.is_redacted())
}

#[cfg(test)]
mod tests {
    use matrix_sdk_test::async_test;
    use ruma::{mxc_uri, serde::Raw};
    use serde_json::json;

    use super::media_uris;

    #[async_test]
    async fn test_the_media_an_event_names_are_found_where_they_are() {
        let event: Raw<_> = Raw::new(&json!({
            "type": "m.room.message", "event_id": "$m", "sender": "@a:x", "origin_server_ts": 1,
            "content": {
                "msgtype": "m.image", "body": "a.png", "url": "mxc://x/plain",
                "info": { "thumbnail_url": "mxc://x/thumb",
                          "thumbnail_file": { "url": "mxc://x/sealed-thumb" } },
                "file": { "url": "mxc://x/sealed" },
                "m.new_content": { "msgtype": "m.image", "url": "mxc://x/edited" },
            },
            "unsigned": { "m.relations": { "m.replace": {
                "content": { "m.new_content": { "url": "mxc://x/bundled" } },
            } } },
        }))
        .unwrap()
        .cast_unchecked();
        let uris: Vec<_> = media_uris(&event).into_iter().collect();
        assert_eq!(
            uris,
            [
                mxc_uri!("mxc://x/bundled"),
                mxc_uri!("mxc://x/edited"),
                mxc_uri!("mxc://x/plain"),
                mxc_uri!("mxc://x/sealed"),
                mxc_uri!("mxc://x/sealed-thumb"),
                mxc_uri!("mxc://x/thumb"),
            ]
        );
        // An avatar, or text that looks like a URI, is no media of the event.
        let event: Raw<_> = Raw::new(&json!({
            "type": "m.room.message", "event_id": "$t", "sender": "@a:x", "origin_server_ts": 1,
            "content": { "msgtype": "m.text", "body": "mxc://x/said", "avatar_url": "mxc://x/a" },
        }))
        .unwrap()
        .cast_unchecked();
        assert!(media_uris(&event).is_empty());
    }
}
