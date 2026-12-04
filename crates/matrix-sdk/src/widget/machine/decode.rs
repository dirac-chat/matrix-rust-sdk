// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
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

//! A widget's request as the driver reads it, for a host that decides on a
//! request before the driver runs it: one reading, the driver's own, so that
//! what the host checks is what the driver does.

use std::collections::BTreeMap;

use ruma::{
    OwnedMxcUri, OwnedRoomId, OwnedServerName, OwnedUserId,
    api::client::delayed_events::update_delayed_event::UpdateAction,
    events::AnyToDeviceEventContent, serde::Raw, to_device::DeviceIdOrAllDevices,
};
use serde_json::value::RawValue as RawJsonValue;

use super::{
    MatrixDriverRequestData, PARENT_DELAY_NOT_SUPPORTED,
    driver_req::{
        RtcLivekitDelegateDelayedLeaveRequest, RtcLivekitGetTokenRequest, SendEventRequest,
        SendToDeviceRequest, UpdateDelayedEventRequest,
    },
    from_widget::FromWidgetRequest,
    incoming::{IncomingWidgetMessage, IncomingWidgetMessageKind},
};

/// A request of the widget, read as the driver reads it.
#[derive(Clone, Debug)]
pub struct Decoded {
    /// The widget the request names.
    pub widget_id: String,
    /// The request's ID.
    pub request_id: String,
    /// What the request asks for.
    pub action: WidgetAction,
}

/// What a request of the widget asks for, as the driver would run it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum WidgetAction {
    /// `send_event`: an event, now or delayed.
    SendEvent(SendEvent),
    /// `send_to_device`.
    SendToDevice(SendToDevice),
    /// `update_delayed_event` (MSC4157).
    UpdateDelayedEvent(UpdateDelayedEvent),
    /// `rtc_livekit_get_token` (MSC4533).
    LivekitToken(Livekit),
    /// `rtc_livekit_delegate_delayed_leave` (MSC4533): `delay_id` is set.
    LivekitHandover(Livekit),
    /// `get_rtc_transports` (MSC4515).
    GetRtcTransports,
    /// `download_file` (MSC4039).
    DownloadFile {
        /// The file.
        content_uri: OwnedMxcUri,
    },
    /// `read_events` (MSC2876).
    ReadEvents {
        /// The event type read.
        event_type: String,
    },
    /// A request that reads or sends nothing in the room: the API versions,
    /// the content loaded notice, an OpenID token.
    Other,
}

/// A `send_event` request.
#[derive(Clone, Debug)]
pub struct SendEvent {
    /// The event type.
    pub event_type: String,
    /// The state key, for a state event.
    pub state_key: Option<String>,
    /// The content, as the widget wrote it.
    pub content: Box<RawJsonValue>,
    /// The delay in milliseconds, for a delayed event.
    pub delay: Option<u64>,
}

/// A `send_to_device` request.
#[derive(Clone, Debug)]
pub struct SendToDevice {
    /// The message type.
    pub event_type: String,
    /// The messages, per user and device.
    pub messages:
        BTreeMap<OwnedUserId, BTreeMap<DeviceIdOrAllDevices, Raw<AnyToDeviceEventContent>>>,
    /// Whether the widget asked for them to be encrypted.
    pub encrypted: bool,
}

/// An `update_delayed_event` request.
#[derive(Clone, Debug)]
pub struct UpdateDelayedEvent {
    /// The delayed event.
    pub delay_id: String,
    /// What is done with it.
    pub action: UpdateAction,
}

/// A LiveKit token request, or the hand-over of a delayed leave.
#[derive(Clone, Debug)]
pub struct Livekit {
    /// The server a token is asked from; the homeserver's own when `None`.
    /// A hand-over names none.
    pub server_name: Option<OwnedServerName>,
    /// The SFU's address.
    pub url: String,
    /// The room.
    pub room_id: OwnedRoomId,
    /// The slot.
    pub slot_id: String,
    /// The member.
    pub member_id: String,
    /// The delayed leave handed over.
    pub delay_id: Option<String>,
}

/// Reads a message of the widget as the driver reads it: `Err` for one the
/// driver would not run, with the reason.
pub fn decode(raw: &str) -> Result<Decoded, String> {
    let message = serde_json::from_str::<IncomingWidgetMessage>(raw)
        .map_err(|error| format!("not a message of the widget API: {error}"))?;
    let IncomingWidgetMessageKind::Request(request) = message.kind else {
        return Err("not a request of the widget".to_owned());
    };
    let request = request
        .deserialize()
        .map_err(|error| format!("not a request the driver knows: {error}"))?;
    let action = match request {
        FromWidgetRequest::SendEvent(request) => {
            if request.names_parent_delay {
                return Err(PARENT_DELAY_NOT_SUPPORTED.to_owned());
            }
            WidgetAction::SendEvent(request.into())
        }
        FromWidgetRequest::SendToDevice(request) => WidgetAction::SendToDevice(request.into()),
        FromWidgetRequest::DelayedEventUpdate(request) => {
            WidgetAction::UpdateDelayedEvent(request.into())
        }
        FromWidgetRequest::RtcLivekitGetToken(request) => {
            WidgetAction::LivekitToken(request.into())
        }
        FromWidgetRequest::RtcLivekitDelegateDelayedLeave(request) => {
            WidgetAction::LivekitHandover(request.into())
        }
        FromWidgetRequest::GetRtcTransports {} => WidgetAction::GetRtcTransports,
        FromWidgetRequest::DownloadFile(request) => {
            WidgetAction::DownloadFile { content_uri: request.content_uri }
        }
        FromWidgetRequest::ReadEvent(request) => {
            WidgetAction::ReadEvents { event_type: request.event_type }
        }
        FromWidgetRequest::SupportedApiVersions {}
        | FromWidgetRequest::ContentLoaded {}
        | FromWidgetRequest::GetOpenId {} => WidgetAction::Other,
    };
    Ok(Decoded { widget_id: message.widget_id, request_id: message.request_id, action })
}

impl From<SendEventRequest> for SendEvent {
    fn from(request: SendEventRequest) -> Self {
        Self {
            event_type: request.event_type,
            state_key: request.state_key,
            content: request.content,
            delay: request.delay,
        }
    }
}

impl From<SendToDeviceRequest> for SendToDevice {
    fn from(request: SendToDeviceRequest) -> Self {
        Self {
            event_type: request.event_type,
            messages: request.messages,
            encrypted: request.encrypted,
        }
    }
}

impl From<UpdateDelayedEventRequest> for UpdateDelayedEvent {
    fn from(request: UpdateDelayedEventRequest) -> Self {
        Self { delay_id: request.delay_id, action: request.action }
    }
}

impl From<RtcLivekitGetTokenRequest> for Livekit {
    fn from(request: RtcLivekitGetTokenRequest) -> Self {
        Self {
            server_name: request.server_name,
            url: request.url,
            room_id: request.room_id,
            slot_id: request.slot_id,
            member_id: request.member_id,
            delay_id: None,
        }
    }
}

impl From<RtcLivekitDelegateDelayedLeaveRequest> for Livekit {
    fn from(request: RtcLivekitDelegateDelayedLeaveRequest) -> Self {
        Self {
            server_name: None,
            url: request.url,
            room_id: request.room_id,
            slot_id: request.slot_id,
            member_id: request.member_id,
            delay_id: Some(request.delay_id),
        }
    }
}

/// The action a queued driver request runs, for the driver's action check:
/// `None` for one that sends nothing the check decides on.
pub(crate) fn queued(data: &MatrixDriverRequestData) -> Option<WidgetAction> {
    Some(match data {
        MatrixDriverRequestData::SendEvent(request) => {
            WidgetAction::SendEvent(request.clone().into())
        }
        MatrixDriverRequestData::SendToDeviceEvent(request) => {
            WidgetAction::SendToDevice(request.clone().into())
        }
        MatrixDriverRequestData::UpdateDelayedEvent(request) => {
            WidgetAction::UpdateDelayedEvent(request.clone().into())
        }
        MatrixDriverRequestData::RtcLivekitGetToken(request) => {
            WidgetAction::LivekitToken(request.clone().into())
        }
        MatrixDriverRequestData::RtcLivekitDelegateDelayedLeave(request) => {
            WidgetAction::LivekitHandover(request.clone().into())
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use strass::assert_let;

    use super::*;

    fn request(action: &str, data: serde_json::Value) -> String {
        serde_json::json!({
            "api": "fromWidget", "widgetId": "w", "requestId": "r",
            "action": action, "data": data,
        })
        .to_string()
    }

    #[test]
    fn a_send_naming_a_parent_delay_is_refused_whatever_it_holds() {
        for parent in [serde_json::json!("d1"), serde_json::Value::Null] {
            let raw = request(
                "send_event",
                serde_json::json!({
                    "type": "org.matrix.msc3401.call.member", "state_key": "_k",
                    "content": {}, "parent_delay_id": parent,
                }),
            );
            assert_eq!(decode(&raw).unwrap_err(), PARENT_DELAY_NOT_SUPPORTED);
        }
        let raw = request(
            "send_event",
            serde_json::json!({ "type": "m.reaction", "content": {}, "delay": 5 }),
        );
        assert_let!(WidgetAction::SendEvent(sent) = decode(&raw).unwrap().action);
        assert_eq!(sent.delay, Some(5));
    }

    #[test]
    fn a_handover_names_no_server_whatever_the_widget_wrote() {
        let raw = request(
            "org.matrix.msc4533.rtc_livekit_delegate_delayed_leave",
            serde_json::json!({
                "url": "wss://sfu.example", "room_id": "!r:example.org", "slot_id": "m.call#ROOM",
                "member_id": "@a:example.org:D", "delay_id": "d1", "server_name": "elsewhere.example",
            }),
        );
        assert_let!(WidgetAction::LivekitHandover(handover) = decode(&raw).unwrap().action);
        assert_eq!(handover.server_name, None);
        assert_eq!(handover.delay_id.as_deref(), Some("d1"));
    }

    #[test]
    fn what_the_driver_cannot_read_is_refused() {
        assert!(decode("[1,2]").is_err());
        assert!(decode(&request("send_event", serde_json::json!(["x"]))).is_err());
        let answer = serde_json::json!({
            "api": "toWidget", "widgetId": "w", "requestId": "r", "action": "x",
            "data": {}, "response": {},
        });
        assert!(decode(&answer.to_string()).is_err());
    }
}
