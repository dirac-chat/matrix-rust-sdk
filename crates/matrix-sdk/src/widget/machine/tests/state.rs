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

// Changed for Dirac: room state whose changes were missed is read again.

use std::time::Duration;

use ruma::{events::AnyStateEvent, owned_room_id, serde::Raw};
use serde_json::json;
use strass::assert_let;
use uuid::Uuid;

use super::{WIDGET_ID, parse_msg};
use crate::widget::machine::{
    Action, IncomingMessage, MatrixDriverRequestData, WidgetMachine,
    incoming::MatrixDriverResponse,
    pending::{PendingRequests, RequestLimits},
};

fn name(name: &str) -> Vec<Raw<AnyStateEvent>> {
    let event = json!({
        "type": "m.room.name",
        "state_key": "",
        "event_id": "$name",
        "sender": "@alice:example.org",
        "origin_server_ts": 1_000,
        "room_id": "!a98sd12bjh:example.org",
        "content": { "name": name },
    });
    vec![serde_json::from_value(event).unwrap()]
}

/// A machine whose widget may read the name and the topic of the room, and the
/// two reads of them it begins with.
fn machine() -> (WidgetMachine, Vec<Uuid>) {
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
        "response": { "capabilities": [
            "org.matrix.msc2762.receive.state_event:m.room.name#",
            "org.matrix.msc2762.receive.state_event:m.room.topic#",
        ] },
    })));

    let [action]: [Action; 1] = actions.try_into().unwrap();
    assert_let!(
        Action::MatrixDriverRequest {
            request_id,
            data: MatrixDriverRequestData::AcquireCapabilities(data)
        } = action
    );
    let mut actions = machine.process(IncomingMessage::MatrixDriverResponse {
        request_id,
        response: Ok(MatrixDriverResponse::CapabilitiesAcquired(data.desired_capabilities)),
    });

    // Subscribed first, told of the capabilities last.
    assert_let!(Action::Subscribe = actions.remove(0));
    assert_let!(Some(Action::SendToWidget(_)) = actions.pop());
    (machine, reads(actions))
}

/// The IDs of `actions`, which all read state.
fn reads(actions: Vec<Action>) -> Vec<Uuid> {
    let read = |action: Action| {
        assert_let!(
            Action::MatrixDriverRequest {
                request_id,
                data: MatrixDriverRequestData::ReadState(_)
            } = action
        );
        request_id
    };
    actions.into_iter().map(read).collect()
}

fn answer(
    machine: &mut WidgetMachine,
    request_id: Uuid,
    state: Vec<Raw<AnyStateEvent>>,
) -> Vec<Action> {
    let response = Ok(MatrixDriverResponse::StateRead(state));
    machine.process(IncomingMessage::MatrixDriverResponse { request_id, response })
}

/// The names in the state update `action` pushes to the widget.
fn pushed(action: &Action) -> Vec<String> {
    assert_let!(Action::SendToWidget(msg) = action);
    let (msg, _) = parse_msg(msg);
    assert_eq!(msg["action"], "update_state");
    let state = msg["data"]["state"].as_array().unwrap();
    state.iter().map(|event| event["content"]["name"].as_str().unwrap().to_owned()).collect()
}

#[test]
fn test_missed_state_is_read_again() {
    let (mut machine, initial) = machine();
    assert_eq!(initial.len(), 2);
    assert!(answer(&mut machine, initial[0], name("first")).is_empty());
    let actions = answer(&mut machine, initial[1], Vec::new());
    assert_eq!(actions.iter().map(pushed).collect::<Vec<_>>(), [["first"]]);

    let again = reads(machine.process(IncomingMessage::StateUpdatesMissed));
    assert_eq!(again.len(), 2);

    // A change told while it is read comes after it, as it may be newer.
    assert!(machine.process(IncomingMessage::StateUpdateReceived(name("third"))).is_empty());
    assert!(answer(&mut machine, again[0], name("second")).is_empty());
    let actions = answer(&mut machine, again[1], Vec::new());
    assert_eq!(actions.iter().map(pushed).collect::<Vec<_>>(), [["second"], ["third"]]);

    // And it is read once only.
    let actions = machine.process(IncomingMessage::StateUpdateReceived(name("fourth")));
    assert_eq!(actions.iter().map(pushed).collect::<Vec<_>>(), [["fourth"]]);
}

#[test]
fn test_state_missed_while_it_is_read_is_read_once_more_after_that() {
    let (mut machine, initial) = machine();
    assert!(machine.process(IncomingMessage::StateUpdatesMissed).is_empty());
    assert!(answer(&mut machine, initial[0], name("first")).is_empty());
    assert!(machine.process(IncomingMessage::StateUpdatesMissed).is_empty());

    let mut actions = answer(&mut machine, initial[1], Vec::new());
    assert_eq!(pushed(&actions.remove(0)), ["first"]);
    let again = reads(actions);
    assert_eq!(again.len(), 2);

    assert!(answer(&mut machine, again[0], name("second")).is_empty());
    let actions = answer(&mut machine, again[1], Vec::new());
    assert_eq!(actions.iter().map(pushed).collect::<Vec<_>>(), [["second"]]);
}

#[test]
fn test_state_read_later_than_the_limit_is_still_pushed() {
    let (mut machine, initial) = machine();
    answer(&mut machine, initial[0], Vec::new());
    answer(&mut machine, initial[1], Vec::new());

    // From here on every request is too old at once.
    machine.pending_matrix_driver_requests = PendingRequests::new(RequestLimits {
        max_pending_requests: 15,
        response_timeout: Duration::ZERO,
    });
    let again = reads(machine.process(IncomingMessage::StateUpdatesMissed));
    assert!(machine.process(IncomingMessage::StateUpdateReceived(name("second"))).is_empty());
    assert!(answer(&mut machine, again[0], name("first")).is_empty());
    let actions = answer(&mut machine, again[1], Vec::new());
    assert_eq!(actions.iter().map(pushed).collect::<Vec<_>>(), [["first"], ["second"]]);
}

#[test]
fn test_missed_state_waits_for_room_among_the_requests() {
    let (mut machine, initial) = machine();
    answer(&mut machine, initial[0], Vec::new());
    answer(&mut machine, initial[1], Vec::new());

    // One place is left, for two reads.
    machine.pending_matrix_driver_requests = PendingRequests::new(RequestLimits {
        max_pending_requests: 2,
        response_timeout: Duration::from_secs(10),
    });
    let actions = machine.process(IncomingMessage::WidgetMessage(json_string!({
        "api": "fromWidget",
        "widgetId": WIDGET_ID,
        "requestId": "openid-request-id",
        "action": "get_openid",
        "data": {},
    })));
    assert_let!(Some(Action::MatrixDriverRequest { request_id, .. }) = actions.last());
    assert!(machine.process(IncomingMessage::StateUpdatesMissed).is_empty());

    let mut actions = machine.process(IncomingMessage::MatrixDriverResponse {
        request_id: *request_id,
        response: Err(crate::Error::UnknownError("refused".into())),
    });
    assert_let!(Action::SendToWidget(_) = actions.remove(0));
    assert_eq!(reads(actions).len(), 2);
}
