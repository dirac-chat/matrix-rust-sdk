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

//! The media of a deleted event leave the media store, whichever way the
//! deletion is learned.

use std::time::Duration;

use matrix_sdk::{
    Client,
    media::{MediaFormat, MediaRequestParameters, MediaThumbnailSettings},
    test_utils::mocks::{MatrixMockServer, RoomMessagesResponseTemplate},
};
use matrix_sdk_base::media::store::IgnoreMediaRetentionPolicy;
use matrix_sdk_test::{JoinedRoomBuilder, LeftRoomBuilder, async_test};
use ruma::{
    OwnedEventId, OwnedMxcUri, RoomId,
    events::{AnySyncTimelineEvent, AnyTimelineEvent, room::MediaSource},
    owned_event_id, room_id,
    serde::Raw,
    uint,
};
use serde_json::{Value, json};
use tokio::{spawn, time::sleep};
use wiremock::ResponseTemplate;

const SENDER: &str = "@sender:example.org";

/// An image event of `room_id`; `sealed` gives it the encrypted form a
/// decrypted event of an encrypted room has (`file`, `thumbnail_file`).
fn image(room_id: &RoomId, id: &str, sealed: bool) -> Value {
    let (file, thumb) = (uri(id, "file"), uri(id, "thumb"));
    let content = if sealed {
        json!({
            "msgtype": "m.image", "body": "picture.png",
            "file": encrypted_file(&file),
            "info": { "mimetype": "image/png", "thumbnail_file": encrypted_file(&thumb) },
        })
    } else {
        json!({
            "msgtype": "m.image", "body": "picture.png", "url": file,
            "info": { "mimetype": "image/png", "thumbnail_url": thumb },
        })
    };
    json!({
        "type": "m.room.message", "event_id": format!("${id}"), "room_id": room_id,
        "sender": SENDER, "origin_server_ts": 1_000, "content": content,
    })
}

/// The copy of `image` the homeserver serves once it is redacted.
fn redacted(room_id: &RoomId, id: &str) -> Value {
    json!({
        "type": "m.room.message", "event_id": format!("${id}"), "room_id": room_id,
        "sender": SENDER, "origin_server_ts": 1_000, "content": {},
        "unsigned": { "redacted_because": {
            "type": "m.room.redaction", "event_id": format!("$redacts-{id}"), "room_id": room_id,
            "sender": SENDER, "origin_server_ts": 2_000, "content": {},
            "redacts": format!("${id}"),
        } },
    })
}

fn redaction(room_id: &RoomId, id: &str) -> Value {
    json!({
        "type": "m.room.redaction", "event_id": format!("$redacts-{id}"), "room_id": room_id,
        "sender": SENDER, "origin_server_ts": 2_000, "content": { "redacts": format!("${id}") },
        "redacts": format!("${id}"),
    })
}

fn text(room_id: &RoomId, id: &str) -> Value {
    json!({
        "type": "m.room.message", "event_id": format!("${id}"), "room_id": room_id,
        "sender": SENDER, "origin_server_ts": 3_000,
        "content": { "msgtype": "m.text", "body": "words" },
    })
}

fn uri(id: &str, what: &str) -> String {
    format!("mxc://media.example.org/{id}-{what}")
}

fn encrypted_file(url: &str) -> Value {
    json!({
        "url": url, "v": "v2", "iv": "aW52ZW50ZWQtaXYtMDAwMA",
        "key": { "kty": "oct", "key_ops": ["encrypt", "decrypt"], "alg": "A256CTR",
                 "k": "aW52ZW50ZWQta2V5LWZvci1hLWRlbGV0ZWQtZmlsZSE", "ext": true },
        "hashes": { "sha256": "aW52ZW50ZWQtaGFzaC1vZi1hLWRlbGV0ZWQtZmlsZSE" },
    })
}

fn sync_event(value: Value) -> Raw<AnySyncTimelineEvent> {
    Raw::new(&value).unwrap().cast_unchecked()
}

fn page_event(value: Value) -> Raw<AnyTimelineEvent> {
    Raw::new(&value).unwrap().cast_unchecked()
}

fn source(id: &str, what: &str, sealed: bool) -> MediaSource {
    let url = OwnedMxcUri::from(uri(id, what));
    if sealed {
        MediaSource::Encrypted(Box::new(
            serde_json::from_value(encrypted_file(url.as_str())).unwrap(),
        ))
    } else {
        MediaSource::Plain(url)
    }
}

/// What a client keeps of the media of `image(id)`: the file, a thumbnail
/// the homeserver made of it, and the thumbnail the sender attached.
fn requests(id: &str, sealed: bool) -> Vec<MediaRequestParameters> {
    vec![
        MediaRequestParameters { source: source(id, "file", sealed), format: MediaFormat::File },
        MediaRequestParameters {
            source: source(id, "file", sealed),
            format: MediaFormat::Thumbnail(MediaThumbnailSettings::new(uint!(96), uint!(96))),
        },
        MediaRequestParameters { source: source(id, "thumb", sealed), format: MediaFormat::File },
    ]
}

async fn keep_media(client: &Client, id: &str, sealed: bool) {
    let store = client.media_store().lock().await.unwrap();
    for request in requests(id, sealed) {
        store
            .add_media_content(&request, b"pixels".to_vec(), IgnoreMediaRetentionPolicy::No)
            .await
            .unwrap();
    }
}

async fn kept(client: &Client, id: &str, sealed: bool) -> usize {
    let store = client.media_store().lock().await.unwrap();
    let mut kept = 0;
    for request in requests(id, sealed) {
        if store.get_media_content(&request).await.unwrap().is_some() {
            kept += 1;
        }
    }
    kept
}

/// Waits until none of the media of `image(id)` is kept.
async fn wait_gone(client: &Client, id: &str, sealed: bool, what: &str) {
    for _ in 0..100 {
        if kept(client, id, sealed).await == 0 {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("{what}: {} media of the deleted event are still kept", kept(client, id, sealed).await);
}

/// The room's cache holds the image events `ids`, and the client keeps all
/// their media.
async fn setup(ids: &[(&str, bool)]) -> (MatrixMockServer, Client, &'static RoomId) {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!pictures:example.org");
    fill(&server, &client, room_id, ids).await;
    (server, client, room_id)
}

/// `room_id`'s cache holds the image events `ids`, and the client keeps all
/// their media.
async fn fill(server: &MatrixMockServer, client: &Client, room_id: &RoomId, ids: &[(&str, bool)]) {
    server.sync_joined_room(client, room_id).await;
    let (room_cache, _drop) = client.event_cache().unwrap().room(room_id).await.unwrap();
    let mut room = JoinedRoomBuilder::new(room_id);
    for (id, sealed) in ids {
        room = room.add_timeline_event(sync_event(image(room_id, id, *sealed)));
        keep_media(client, id, *sealed).await;
    }
    server.sync_room(client, room).await;
    for _ in 0..100 {
        if room_cache.events().await.unwrap().len() == ids.len() {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(room_cache.events().await.unwrap().len(), ids.len());
}

#[async_test]
async fn test_a_redaction_synced_takes_the_media_of_its_event_out_of_the_media_store() {
    let (server, client, room_id) =
        setup(&[("plain", false), ("sealed", true), ("kept", false)]).await;
    assert_eq!(kept(&client, "plain", false).await, 3);

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(sync_event(redaction(room_id, "plain")))
                .add_timeline_event(sync_event(redaction(room_id, "sealed"))),
        )
        .await;

    wait_gone(&client, "plain", false, "plain").await;
    wait_gone(&client, "sealed", true, "encrypted").await;
    assert_eq!(kept(&client, "kept", false).await, 3, "the media of another event are kept");
}

#[async_test]
async fn test_a_redacted_copy_synced_takes_the_media_of_the_copy_it_replaces() {
    let (server, client, room_id) = setup(&[("plain", false), ("sealed", true)]).await;

    // A limited sync skips the redactions and brings the redacted copies.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .set_timeline_limited()
                .set_timeline_prev_batch("before")
                .add_timeline_event(sync_event(redacted(room_id, "plain")))
                .add_timeline_event(sync_event(redacted(room_id, "sealed")))
                .add_timeline_event(sync_event(text(room_id, "later"))),
        )
        .await;

    wait_gone(&client, "plain", false, "plain").await;
    wait_gone(&client, "sealed", true, "encrypted").await;
}

#[async_test]
async fn test_a_redacted_copy_in_a_page_of_history_takes_the_media_of_the_copy_it_replaces() {
    let (server, client, room_id) = setup(&[("plain", false), ("sealed", true)]).await;
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .set_timeline_limited()
                .set_timeline_prev_batch("before")
                .add_timeline_event(sync_event(text(room_id, "later"))),
        )
        .await;
    let (room_cache, _drop) = client.event_cache().unwrap().room(room_id).await.unwrap();

    server
        .mock_room_messages()
        .ok(RoomMessagesResponseTemplate::default().events(vec![
            page_event(text(room_id, "between")),
            page_event(redacted(room_id, "sealed")),
            page_event(redacted(room_id, "plain")),
        ]))
        .mount()
        .await;
    for _ in 0..4 {
        if kept(&client, "plain", false).await + kept(&client, "sealed", true).await == 0 {
            break;
        }
        room_cache.pagination().run_backwards_once(20).await.unwrap();
    }

    wait_gone(&client, "plain", false, "plain").await;
    wait_gone(&client, "sealed", true, "encrypted").await;
}

#[async_test]
async fn test_a_deletion_learned_elsewhere_takes_the_media_of_its_event() {
    let (_server, client, room_id) = setup(&[("plain", false), ("sealed", true)]).await;

    client
        .event_cache()
        .unwrap()
        .apply_known_redactions(room_id, &[owned_event_id!("$plain"), owned_event_id!("$sealed")])
        .await
        .unwrap();

    wait_gone(&client, "plain", false, "plain").await;
    wait_gone(&client, "sealed", true, "encrypted").await;
}

#[async_test]
async fn test_leaving_a_room_takes_the_media_of_its_events() {
    let (server, client, room_id) = setup(&[("plain", false), ("sealed", true)]).await;
    let other = room_id!("!other:example.org");
    fill(&server, &client, other, &[("elsewhere", false)]).await;

    // The account leaves: by its own act, another device's, a kick or a ban.
    let leave = json!({
        "type": "m.room.member", "event_id": "$left", "room_id": room_id,
        "sender": "@example:localhost", "state_key": "@example:localhost",
        "origin_server_ts": 4_000, "content": { "membership": "leave" },
    });
    server
        .sync_room(&client, LeftRoomBuilder::new(room_id).add_timeline_event(sync_event(leave)))
        .await;

    wait_gone(&client, "plain", false, "plain").await;
    wait_gone(&client, "sealed", true, "encrypted").await;
    assert_eq!(kept(&client, "elsewhere", false).await, 3, "another room keeps its media");
}

#[async_test]
async fn test_leaving_a_room_takes_its_media_also_when_no_sync_tells_of_it() {
    let (server, client, room_id) = setup(&[("plain", false), ("sealed", true)]).await;
    let other = room_id!("!other:example.org");
    fill(&server, &client, other, &[("elsewhere", false)]).await;
    server.mock_room_leave().ok(room_id).mount().await;

    // Some homeservers never send the leave in a sync.
    client.get_room(room_id).unwrap().leave().await.unwrap();

    assert_eq!(kept(&client, "plain", false).await, 0, "plain");
    assert_eq!(kept(&client, "sealed", true).await, 0, "encrypted");
    assert_eq!(kept(&client, "elsewhere", false).await, 3, "another room keeps its media");
}

#[async_test]
async fn test_forgetting_a_room_takes_the_media_of_its_events() {
    let (server, client, room_id) = setup(&[("plain", false), ("sealed", true)]).await;
    let other = room_id!("!other:example.org");
    fill(&server, &client, other, &[("elsewhere", false)]).await;

    client.event_cache().unwrap().forget_room(room_id).await.unwrap();

    assert_eq!(kept(&client, "plain", false).await, 0, "plain");
    assert_eq!(kept(&client, "sealed", true).await, 0, "encrypted");
    assert_eq!(kept(&client, "elsewhere", false).await, 3, "another room keeps its media");
}

#[async_test]
async fn test_a_fetch_begun_before_the_deletion_does_not_keep_the_media() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let slow = || {
        ResponseTemplate::new(200)
            .set_body_raw(b"pixels".to_vec(), "image/png")
            .set_delay(Duration::from_millis(300))
    };
    server.mock_media_download().respond_with(slow()).mount().await;
    server.mock_authed_media_download().respond_with(slow()).mount().await;
    let request = requests("late", false)[0].clone();

    let fetch = spawn({
        let client = client.clone();
        async move { client.media().get_media_content(&request, true).await }
    });
    sleep(Duration::from_millis(100)).await;
    client.media().forget_deleted_media([OwnedMxcUri::from(uri("late", "file"))]).await.unwrap();
    let content = fetch.await.unwrap().unwrap();

    assert_eq!(content, b"pixels", "the answer still carries the file");
    assert_eq!(kept(&client, "late", false).await, 0, "the file is not kept");
    // Other media are kept as before.
    let other = &requests("other", false)[0];
    client.media().get_media_content(other, true).await.unwrap();
    assert_eq!(kept(&client, "other", false).await, 1);
}

/// The client keeps the media of `image(id)`, noted as fetched for that
/// event of `room_id` (`Some`) or for the room itself (`None`), while its
/// cache holds no copy of the event.
async fn keep_noted(client: &Client, room_id: &RoomId, id: &str, sealed: bool, for_event: bool) {
    keep_media(client, id, sealed).await;
    let event_id = OwnedEventId::try_from(format!("${id}")).unwrap();
    for request in requests(id, sealed) {
        client
            .media()
            .note_media_owner(&request.source, room_id, for_event.then_some(&*event_id))
            .await
            .unwrap();
    }
}

#[async_test]
async fn test_a_redaction_synced_takes_the_media_noted_for_an_event_the_cache_does_not_hold() {
    let (server, client, room_id) = setup(&[("cached", false)]).await;
    keep_noted(&client, room_id, "plain", false, true).await;
    keep_noted(&client, room_id, "sealed", true, true).await;
    keep_noted(&client, room_id, "kept", false, true).await;

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(sync_event(redaction(room_id, "plain")))
                .add_timeline_event(sync_event(redaction(room_id, "sealed"))),
        )
        .await;

    wait_gone(&client, "plain", false, "plain").await;
    wait_gone(&client, "sealed", true, "encrypted").await;
    assert_eq!(kept(&client, "kept", false).await, 3, "the media of another event are kept");
}

#[async_test]
async fn test_a_redacted_event_in_a_page_of_history_takes_the_media_noted_for_it() {
    let (server, client, room_id) = setup(&[("cached", false)]).await;
    keep_noted(&client, room_id, "plain", false, true).await;
    keep_noted(&client, room_id, "sealed", true, true).await;
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .set_timeline_limited()
                .set_timeline_prev_batch("before")
                .add_timeline_event(sync_event(text(room_id, "later"))),
        )
        .await;
    let (room_cache, _drop) = client.event_cache().unwrap().room(room_id).await.unwrap();

    // The page brings the events already deleted, never seen before.
    server
        .mock_room_messages()
        .ok(RoomMessagesResponseTemplate::default().events(vec![
            page_event(text(room_id, "between")),
            page_event(redacted(room_id, "sealed")),
            page_event(redacted(room_id, "plain")),
        ]))
        .mount()
        .await;
    for _ in 0..4 {
        if kept(&client, "plain", false).await + kept(&client, "sealed", true).await == 0 {
            break;
        }
        room_cache.pagination().run_backwards_once(20).await.unwrap();
    }

    wait_gone(&client, "plain", false, "plain").await;
    wait_gone(&client, "sealed", true, "encrypted").await;
}

#[async_test]
async fn test_a_deletion_learned_elsewhere_takes_the_media_noted_for_its_event() {
    let (_server, client, room_id) = setup(&[("cached", false)]).await;
    keep_noted(&client, room_id, "plain", false, true).await;
    keep_noted(&client, room_id, "sealed", true, true).await;

    client
        .event_cache()
        .unwrap()
        .apply_known_redactions(room_id, &[owned_event_id!("$plain"), owned_event_id!("$sealed")])
        .await
        .unwrap();

    wait_gone(&client, "plain", false, "plain").await;
    wait_gone(&client, "sealed", true, "encrypted").await;
}

#[async_test]
async fn test_media_noted_for_an_event_deleted_before_are_not_kept() {
    let (server, client, room_id) = setup(&[("cached", false)]).await;
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(sync_event(redaction(room_id, "plain"))),
        )
        .await;
    for _ in 0..100 {
        if client.media().is_deleted_event(room_id, &owned_event_id!("$plain")) {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }

    // A copy shown before the deletion asks for its media afterwards.
    keep_noted(&client, room_id, "plain", false, true).await;

    assert_eq!(kept(&client, "plain", false).await, 0, "the media of a deleted event are kept");
}

#[async_test]
async fn test_leaving_a_room_takes_the_media_noted_in_it() {
    let (server, client, room_id) = setup(&[("cached", false)]).await;
    keep_noted(&client, room_id, "plain", false, true).await;
    keep_noted(&client, room_id, "avatar", false, false).await;
    let other = room_id!("!other:example.org");
    fill(&server, &client, other, &[("cached-elsewhere", false)]).await;
    keep_noted(&client, other, "elsewhere", false, true).await;

    let leave = json!({
        "type": "m.room.member", "event_id": "$left", "room_id": room_id,
        "sender": "@example:localhost", "state_key": "@example:localhost",
        "origin_server_ts": 4_000, "content": { "membership": "leave" },
    });
    server
        .sync_room(&client, LeftRoomBuilder::new(room_id).add_timeline_event(sync_event(leave)))
        .await;

    wait_gone(&client, "plain", false, "noted for an event").await;
    wait_gone(&client, "avatar", false, "noted for the room").await;
    assert_eq!(kept(&client, "elsewhere", false).await, 3, "another room keeps its media");
}
