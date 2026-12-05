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

//! A raw message-like event sent into an encrypted room is encrypted, except
//! for the types that go out as given: a reaction, a redaction (the spec has
//! no encrypted form of it, and the homeserver must see it to apply it) and
//! content that is already encrypted (a second pass would wrap it in an
//! envelope its readers would not open). The same holds for the send queue,
//! which sends through the same path.

#![cfg(feature = "e2e-encryption")]

use std::time::Duration;

use matrix_sdk::{Room, test_utils::mocks::MatrixMockServer};
use matrix_sdk_test::{
    JoinedRoomBuilder, TestDevice, User, async_test, event_factory::EventFactory,
};
use ruma::{RoomVersionId, serde::Raw};
use serde_json::{Value, json};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{body_json, body_partial_json, method, path_regex},
};

fn send_path(event_type: &str) -> String {
    format!(r"^/_matrix/client/v3/rooms/.*/send/{event_type}/.*$")
}

/// An encrypted room Alice is in, with what sharing a room key needs.
async fn encrypted_room() -> (MatrixMockServer, Room) {
    let alice_user_id = User::Alice;
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    server.mock_room_state_encryption().encrypted().mount().await;

    let alice = server
        .client_builder_for_crypto_end_to_end(alice_user_id.into(), TestDevice::Default.into())
        .build()
        .await;
    let f = EventFactory::new().sender(alice_user_id).default_room();
    let room = server
        .sync_room(
            &alice,
            JoinedRoomBuilder::default()
                .add_state_event(f.create(alice_user_id, RoomVersionId::V11))
                .add_state_event(f.room_encryption()),
        )
        .await;
    server.mock_get_members().ok(vec![f.member(alice_user_id).into_raw()]).mount().await;
    (server, room)
}

fn redaction() -> Value {
    json!({ "redacts": "$target:localhost", "reason": "spam" })
}

fn envelope() -> Value {
    json!({
        "algorithm": "m.megolm.v1.aes-sha2",
        "ciphertext": "AwgAEnACgAkLmt6qF84IK++J7UDH2Za1YVchHyprqTqsg2yyOwAtHaZTwyNg37afzg8f3r9IsN9r4RNFg7MaZencUJe4qvELiDiopUjy5wYVDAtqdBzer5bWRD9ldxp1FLgbQvBcjkkywYjCsmsq6+hArLd9oAQZnGKn/qLsK+5uNX3PaWzDRC9wZPQvWYYPCTov3jCwXKTPsLKIiTrcCXDqMvnn8m+T3zF/I2zqxg158tnUwWWIw51UO",
        "device_id": "RJYKSTBOIE",
        "sender_key": "IlRMeOPX2e0MurIyfWEucYBRVOEEUMrOHqn/8mLqMjA",
        "session_id": "/2KM+DNuI1MUXVNXbCVNJrxAO1hrjEa2zYEuD8JhHXg",
    })
}

/// A sent event that reaches the homeserver with this type and exactly this
/// content, as `send` hands it over.
async fn expect_as_given(server: &MatrixMockServer, event_type: &str, content: Value) {
    Mock::given(method("PUT"))
        .and(path_regex(send_path(event_type)))
        .and(body_json(content))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$sent:localhost" })),
        )
        .expect(1)
        .mount(server.server())
        .await;
}

#[async_test]
async fn test_raw_redaction_in_encrypted_room_goes_out_as_a_redaction() {
    let (server, room) = encrypted_room().await;
    expect_as_given(&server, "m.room.redaction", redaction()).await;

    let response = room.send_raw("m.room.redaction", redaction()).await.unwrap();
    assert_eq!(response.response.event_id, "$sent:localhost");
}

#[async_test]
async fn test_raw_encrypted_content_is_not_encrypted_again() {
    let (server, room) = encrypted_room().await;
    expect_as_given(&server, "m.room.encrypted", envelope()).await;

    let response = room.send_raw("m.room.encrypted", envelope()).await.unwrap();
    assert_eq!(response.response.event_id, "$sent:localhost");
}

#[async_test]
async fn test_other_raw_events_in_encrypted_room_are_still_encrypted() {
    let (server, room) = encrypted_room().await;
    // A custom type, and a message that carries a `redacts` key: only the
    // type decides, never the content.
    Mock::given(method("PUT"))
        .and(path_regex(send_path("m.room.encrypted")))
        .and(body_partial_json(json!({ "algorithm": "m.megolm.v1.aes-sha2" })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$sent:localhost" })),
        )
        .expect(2)
        .mount(server.server())
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(send_path("(org.example.custom|m.room.message)")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$no:localhost" })),
        )
        .expect(0)
        .mount(server.server())
        .await;

    room.send_raw("org.example.custom", json!({ "secret": "never in the clear" })).await.unwrap();
    room.send_raw("m.room.message", json!({ "msgtype": "m.text", "body": "hi", "redacts": "$x" }))
        .await
        .unwrap();
}

#[async_test]
async fn test_send_queue_sends_raw_redactions_and_envelopes_as_given() {
    let (server, room) = encrypted_room().await;
    expect_as_given(&server, "m.room.redaction", redaction()).await;
    expect_as_given(&server, "m.room.encrypted", envelope()).await;

    let queue = room.send_queue();
    let (_, mut updates) = queue.subscribe().await.unwrap();
    for (event_type, content) in
        [("m.room.redaction", redaction()), ("m.room.encrypted", envelope())]
    {
        let content = Raw::from_json_string(content.to_string()).unwrap();
        queue.send_raw(content, event_type.to_owned()).await.unwrap();
    }

    // Both are sent, in order; the mocks above check what went out.
    let mut sent = 0;
    while sent < 2 {
        let update = tokio::time::timeout(Duration::from_secs(10), updates.recv())
            .await
            .expect("the queue sends both events")
            .unwrap();
        if matches!(update, matrix_sdk::send_queue::RoomSendQueueUpdate::SentEvent { .. }) {
            sent += 1;
        }
    }
}
