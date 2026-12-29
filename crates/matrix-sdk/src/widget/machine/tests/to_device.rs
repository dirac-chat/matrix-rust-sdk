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

use std::time::Duration;

use ruma::owned_room_id;
use serde_json::{Value as JsonValue, json};
use strass::assert_let;
use uuid::Uuid;

use super::{WIDGET_ID, parse_msg};
use crate::widget::machine::{
    Action, IncomingMessage, MatrixDriverRequestData, WidgetMachine,
    incoming::MatrixDriverResponse,
    pending::{PendingRequests, RequestLimits},
};

/// A machine whose widget may send to-device messages, with those limits for
/// the requests that wait for the driver.
fn machine(max_pending_requests: usize, response_timeout: Duration) -> WidgetMachine {
    let room_id = owned_room_id!("!a98sd12bjh:example.org");
    let (mut machine, actions) = WidgetMachine::new(WIDGET_ID.to_owned(), room_id, false);

    let [action]: [Action; 1] = actions.try_into().unwrap();
    assert_let!(Action::SendToWidget(msg) = action);
    let (_, request_id) = parse_msg(&msg);
    let actions = machine.process(IncomingMessage::WidgetMessage(json_string!({
        "api": "toWidget",
        "widgetId": WIDGET_ID,
        "requestId": request_id,
        "action": "capabilities",
        "data": {},
        "response": { "capabilities": ["org.matrix.msc3819.send.to_device:my.type"] },
    })));

    let [action]: [Action; 1] = actions.try_into().unwrap();
    assert_let!(
        Action::MatrixDriverRequest {
            request_id,
            data: MatrixDriverRequestData::AcquireCapabilities(data)
        } = action
    );
    machine.process(IncomingMessage::MatrixDriverResponse {
        request_id,
        response: Ok(MatrixDriverResponse::CapabilitiesAcquired(data.desired_capabilities)),
    });
    machine.pending_matrix_driver_requests =
        PendingRequests::new(RequestLimits { max_pending_requests, response_timeout });
    machine
}

/// The widget sends a to-device message as its request `id`.
fn send(machine: &mut WidgetMachine, id: &str) -> Action {
    let actions = machine.process(IncomingMessage::WidgetMessage(json_string!({
        "api": "fromWidget",
        "widgetId": WIDGET_ID,
        "requestId": id,
        "action": "send_to_device",
        "data": {
            "type": "my.type",
            "encrypted": true,
            "messages": { "@bob:example.org": { "BOBDEVICE": { "index": 0 } } },
        },
    })));
    let [action]: [Action; 1] = actions.try_into().unwrap();
    action
}

fn asked(action: Action) -> Uuid {
    assert_let!(
        Action::MatrixDriverRequest {
            request_id,
            data: MatrixDriverRequestData::SendToDeviceEvent(_)
        } = action
    );
    request_id
}

fn answered(action: Action) -> (JsonValue, String) {
    assert_let!(Action::SendToWidget(msg) = action);
    parse_msg(&msg)
}

#[test]
fn test_what_became_of_a_message_is_told_however_late() {
    // Every request is too old at once.
    let mut machine = machine(15, Duration::ZERO);
    let failed = asked(send(&mut machine, "failed"));
    let sent = asked(send(&mut machine, "sent"));

    let mut actions = machine.process(IncomingMessage::MatrixDriverResponse {
        request_id: failed,
        response: Err(crate::Error::UnknownError("not sent".into())),
    });
    let (msg, id) = answered(actions.remove(0));
    assert_eq!(id, "failed");
    assert_eq!(msg["response"]["error"]["message"], "not sent");
    assert!(msg["data"]["messages"]["@bob:example.org"]["BOBDEVICE"].is_object());

    let mut actions = machine.process(IncomingMessage::MatrixDriverResponse {
        request_id: sent,
        response: Ok(MatrixDriverResponse::ToDeviceSent(Default::default())),
    });
    let (msg, id) = answered(actions.remove(0));
    assert_eq!(id, "sent");
    assert_eq!(msg["response"], json!({}));
}

#[test]
fn test_a_message_too_many_is_answered() {
    let mut machine = machine(2, Duration::from_secs(10));
    let first = asked(send(&mut machine, "first"));
    asked(send(&mut machine, "second"));

    let (msg, id) = answered(send(&mut machine, "third"));
    assert_eq!(id, "third");
    assert!(msg["response"]["error"]["message"].is_string(), "{msg}");

    // There is room again once one is answered.
    machine.process(IncomingMessage::MatrixDriverResponse {
        request_id: first,
        response: Ok(MatrixDriverResponse::ToDeviceSent(Default::default())),
    });
    asked(send(&mut machine, "fourth"));
}
