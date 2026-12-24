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

// Changed for Dirac: a widget is given the room state it missed because the
// updates of its room came faster than the driver took them.

use std::time::Duration;

use matrix_sdk_base::sync::{JoinedRoomUpdate, State};
use matrix_sdk_common::{executor::spawn, timeout::timeout};
use matrix_sdk_test::{
    JoinedRoomBuilder, SyncResponseBuilder, User, async_test, event_factory::EventFactory,
};
use ruma::{events::AnySyncStateEvent, serde::Raw};
use serde_json::{Value as JsonValue, json};

use super::{Capabilities, CapabilitiesProvider, WidgetDriver, WidgetDriverHandle, WidgetSettings};
use crate::{sync::RoomUpdate, test_utils::mocks::MatrixMockServer};

struct GrantAll;

impl CapabilitiesProvider for GrantAll {
    async fn acquire_capabilities(&self, capabilities: Capabilities) -> Capabilities {
        capabilities
    }
}

/// The next message to the widget with this action.
async fn message(handle: &WidgetDriverHandle, action: &str) -> JsonValue {
    let next = async {
        loop {
            let message = handle.recv().await.expect("the driver runs");
            let message: JsonValue = serde_json::from_str(&message).unwrap();
            if message["action"] == action {
                return message;
            }
        }
    };
    let waited = timeout(next, Duration::from_secs(5)).await;
    waited.unwrap_or_else(|_| panic!("the widget was sent no {action}"))
}

#[async_test]
async fn test_state_missed_in_a_burst_reaches_the_widget() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let f = EventFactory::new().sender(User::Bob);
    let name = |name: &str| -> Raw<AnySyncStateEvent> { f.room_name(name).into() };
    let with_name = |name| JoinedRoomBuilder::default().add_state_event(name);
    let room = server.sync_room(&client, with_name(name("before"))).await;

    let settings = WidgetSettings::new("call".to_owned(), false, "https://foo.bar/widget").unwrap();
    let (driver, handle) = WidgetDriver::new(settings);
    let running = spawn(driver.run(room.clone(), GrantAll));

    let asked = message(&handle, "capabilities").await;
    let answer = json!({
        "api": "toWidget",
        "widgetId": "call",
        "requestId": asked["requestId"],
        "action": "capabilities",
        "data": {},
        "response": { "capabilities": ["org.matrix.msc2762.receive.state_event:m.room.name#"] },
    });
    assert!(handle.send(answer.to_string()));
    let update = message(&handle, "update_state").await;
    assert_eq!(update["data"]["state"][0]["content"]["name"], "before");

    // The name changes: it is stored, and told to the widget's driver, along
    // with so many other updates that the driver, which gets no turn in
    // between, is left with none that holds the name.
    let mut response =
        SyncResponseBuilder::new().add_joined_room(with_name(name("after"))).build_sync_response();
    response.next_batch = "after".to_owned();
    client.base_client().receive_sync_response(response).await.unwrap();
    let updates = client.inner.room_update_channels.lock().unwrap()[room.room_id()].clone();
    let tell = |state| {
        let updates = JoinedRoomUpdate { state: State::Before(state), ..Default::default() };
        RoomUpdate::Joined { room: room.clone(), updates }
    };
    let _ = updates.send(tell(vec![name("after")]));
    for _ in 0..20 {
        let _ = updates.send(tell(Vec::new()));
    }

    let update = message(&handle, "update_state").await;
    assert_eq!(update["data"]["state"][0]["content"]["name"], "after");

    // And the driver goes on from there.
    let _ = updates.send(tell(vec![name("later")]));
    let update = message(&handle, "update_state").await;
    assert_eq!(update["data"]["state"][0]["content"]["name"], "later");
    running.abort();
}
