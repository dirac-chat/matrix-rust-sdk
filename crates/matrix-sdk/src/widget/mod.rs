// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2023 The Matrix.org Foundation C.I.C.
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

#![allow(rustdoc::private_intra_doc_links)]
#![doc = include_str!("README.md")]

use std::{
    fmt,
    pin::pin,
    sync::atomic::{AtomicU64, Ordering::SeqCst},
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use matrix_sdk_common::executor::spawn;
use ruma::{
    MilliSecondsSinceUnixEpoch, TransactionId,
    api::client::delayed_events::{DelayParameters, update_delayed_event::UpdateAction},
};
use serde::de::{self, Deserialize, Deserializer, Visitor};
use tokio::sync::{
    Mutex,
    mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    watch,
};
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{debug, info, warn};

use self::{
    machine::{
        Action, IncomingMessage, MatrixDriverRequestData, MatrixDriverResponse, SendEventRequest,
        WidgetMachine,
    },
    matrix::{MatrixDriver, StateUpdate},
};
use crate::{Result, room::Room, widget::machine::DownloadFileResponse};

mod capabilities;
mod filter;
mod machine;
mod matrix;
mod settings;

pub use crate::encryption::{CheckedRecipients, RecipientCheck, StillHolds};

/// Changed for Dirac: a widget's request read as the driver reads it
/// ([`request::decode`]).
pub mod request {
    pub use super::machine::decode::{
        Decoded, Livekit, SendEvent, SendToDevice, UpdateDelayedEvent, WidgetAction, decode,
    };
}

/// Changed for Dirac: decides on an action of the widget right before the
/// driver runs it ([`WidgetDriver::with_action_check`]): `Err` refuses it,
/// with the reason the widget is answered.
#[cfg(not(target_family = "wasm"))]
pub type ActionCheck = std::sync::Arc<
    dyn Fn(request::WidgetAction) -> matrix_sdk_common::BoxFuture<'static, Result<(), String>>
        + Send
        + Sync,
>;
/// Changed for Dirac: decides on an action of the widget right before the
/// driver runs it ([`WidgetDriver::with_action_check`]): `Err` refuses it,
/// with the reason the widget is answered.
#[cfg(target_family = "wasm")]
pub type ActionCheck = std::sync::Arc<
    dyn Fn(request::WidgetAction) -> matrix_sdk_common::BoxFuture<'static, Result<(), String>>,
>;

pub use self::{
    capabilities::{Capabilities, CapabilitiesProvider},
    filter::{Filter, MessageLikeEventFilter, StateEventFilter, ToDeviceEventFilter},
    settings::{
        ClientProperties, EncryptionSystem, Intent, VirtualElementCallWidgetConfig,
        VirtualElementCallWidgetProperties, WidgetSettings,
    },
};

/// Changed for Dirac: how long a request of the widget may take to be
/// answered once the driver takes it up, the host's check included: under the
/// time the driver keeps it waiting for its answer, and under the widget's own
/// patience (ten seconds in the widget API), so that the widget always hears
/// what became of it. An action cut short there may still have reached the
/// homeserver.
const REQUEST_DEADLINE: Duration = Duration::from_secs(9);
/// Changed for Dirac: the answer to a request that ran past its deadline.
pub(crate) const TOO_LATE: &str =
    "the request took too long and was given up; it may still have been applied";

/// Changed for Dirac: the types of the event that rings a room's members for a
/// call (MSC4075).
const RING_TYPES: [&str; 2] = ["org.matrix.msc4075.rtc.notification", "m.rtc.notification"];
/// Changed for Dirac: the longest a ring is of use, whatever lifetime it names.
const LONGEST_RING: Duration = Duration::from_secs(120);
/// Changed for Dirac: how long one try to send a ring waits for the
/// homeserver, and the pauses between two.
const RING_TRY: Duration = Duration::from_secs(15);
const RING_PAUSE: Duration = Duration::from_millis(500);
const RING_LONGEST_PAUSE: Duration = Duration::from_secs(5);

/// Changed for Dirac: how much longer a request of the widget is of use, if it
/// is a ring that says so: until its `lifetime` after its `sender_ts` is over.
fn ring_of_use(data: &MatrixDriverRequestData) -> Option<Duration> {
    #[derive(serde::Deserialize)]
    struct Ring {
        lifetime: u64,
        sender_ts: Option<u64>,
    }
    let MatrixDriverRequestData::SendEvent(request) = data else {
        return None;
    };
    if !RING_TYPES.contains(&request.event_type.as_str())
        || request.state_key.is_some()
        || request.delay.is_some()
    {
        return None;
    }
    let ring: Ring = serde_json::from_str(request.content.get()).ok()?;
    let now = u64::from(MilliSecondsSinceUnixEpoch::now().0);
    let ends = ring.sender_ts.unwrap_or(now).saturating_add(ring.lifetime);
    Some(Duration::from_millis(ends.saturating_sub(now)).min(LONGEST_RING))
}

/// Changed for Dirac: the types of the event with a device's membership of a
/// call (MSC4143, which is empty once the device left).
const CALL_MEMBER_TYPES: [&str; 2] = ["org.matrix.msc3401.call.member", "m.call.member"];

/// Changed for Dirac: whether the widget asks to leave its call with this
/// message: it empties its membership at once, or has the homeserver send the
/// leave it scheduled, which is what Element Call tries first.
fn asks_to_leave(message: &str) -> bool {
    use request::WidgetAction;
    match request::decode(message).map(|request| request.action) {
        Ok(WidgetAction::SendEvent(sent)) => {
            CALL_MEMBER_TYPES.contains(&sent.event_type.as_str())
                && sent.state_key.is_some()
                && sent.delay.is_none()
                && serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(
                    sent.content.get(),
                )
                .is_ok_and(|content| content.is_empty())
        }
        Ok(WidgetAction::UpdateDelayedEvent(update)) => update.action == UpdateAction::Send,
        _ => false,
    }
}

/// An object that handles all interactions of a widget living inside a webview
/// or iframe with the Matrix world.
pub struct WidgetDriver {
    settings: WidgetSettings,

    /// Raw incoming messages from the widget (normally formatted as JSON).
    ///
    /// These can be both requests and responses.
    from_widget_rx: UnboundedReceiver<String>,

    /// Raw outgoing messages from the client (SDK) to the widget (normally
    /// formatted as JSON).
    ///
    /// These can be both requests and responses.
    to_widget_tx: UnboundedSender<String>,

    /// Drop guard for an event handler forwarding all events from the Matrix
    /// room to the widget.
    ///
    /// Only set if a subscription happened ([`Action::Subscribe`]).
    event_forwarding_guard: Option<DropGuard>,

    /// Changed for Dirac: the devices the widget's to-device messages may
    /// go to, asked as they are sent ([`Self::with_recipient_check`]).
    recipients: Option<RecipientCheck>,

    /// Changed for Dirac: decides on each action right before it runs
    /// ([`Self::with_action_check`]).
    actions: Option<ActionCheck>,
}

/// A handle that encapsulates the communication between a widget driver and the
/// corresponding widget (inside a webview or iframe).
#[derive(Debug)]
pub struct WidgetDriverHandle {
    /// Raw incoming messages from the widget driver to the widget (normally
    /// formatted as JSON).
    ///
    /// These can be both requests and responses. Users of this API should not
    /// care what's what though because they are only supposed to forward
    /// messages between the webview / iframe, and the SDK's widget driver.
    to_widget_rx: Mutex<UnboundedReceiver<String>>,

    /// Raw outgoing messages from the widget to the widget driver (normally
    /// formatted as JSON).
    ///
    /// These can be both requests and responses. Users of this API should not
    /// care what's what though because they are only supposed to forward
    /// messages between the webview / iframe, and the SDK's widget driver.
    from_widget_tx: UnboundedSender<String>,
}

impl fmt::Debug for WidgetDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WidgetDriver")
            .field("settings", &self.settings)
            .field("recipients_checked", &self.recipients.is_some())
            .finish_non_exhaustive()
    }
}

impl WidgetDriverHandle {
    /// Receive a message from the widget driver.
    ///
    /// The message must be passed on to the widget.
    ///
    /// Returns `None` if the widget driver is no longer running.
    ///
    /// Despite this method takes a shared reference to `self` with `&self`,
    /// there is an inner lock around the receiver. They can be only one
    /// receiver at a time. Be aware if `recv` is waiting in a loop for example.
    /// This design addresses one particular need where `WidgetDriverHandle`
    /// lives inside an `Arc` to be cloned and passed in 2 tasks: one calling
    /// `send`, one calling `recv`. In that case, there is no conflict.
    pub async fn recv(&self) -> Option<String> {
        self.to_widget_rx.lock().await.recv().await
    }

    /// Send a message from the widget to the widget driver.
    ///
    /// Returns `false` if the widget driver is no longer running.
    pub fn send(&self, message: String) -> bool {
        self.from_widget_tx.send(message).is_ok()
    }
}

impl WidgetDriver {
    /// Creates a new `WidgetDriver` and a corresponding set of channels to let
    /// the widget (inside a webview or iframe) communicate with it.
    pub fn new(settings: WidgetSettings) -> (Self, WidgetDriverHandle) {
        let (from_widget_tx, from_widget_rx) = unbounded_channel();
        let (to_widget_tx, to_widget_rx) = unbounded_channel();

        let driver = Self {
            settings,
            from_widget_rx,
            to_widget_tx,
            event_forwarding_guard: None,
            recipients: None,
            actions: None,
        };
        let channels =
            WidgetDriverHandle { from_widget_tx, to_widget_rx: Mutex::new(to_widget_rx) };

        (driver, channels)
    }

    /// Changed for Dirac: narrows every to-device message of the widget to
    /// the devices `check` keeps, asked right before the message is
    /// encrypted and again before each attempt to send it, and refuses to
    /// send any in the clear.
    pub fn with_recipient_check(mut self, check: RecipientCheck) -> Self {
        self.recipients = Some(check);
        self
    }

    /// Changed for Dirac: asks `check` about every event, to-device message,
    /// delayed event update, LiveKit token request and delayed leave
    /// hand-over right before the driver runs it, after it waited its turn
    /// in the driver's queue. A refused one is answered to the widget as an
    /// error and nothing of it is sent.
    pub fn with_action_check(mut self, check: ActionCheck) -> Self {
        self.actions = Some(check);
        self
    }

    /// Run client widget API state machine in a given joined `room` forever.
    ///
    /// The function returns once the widget is disconnected or any terminal
    /// error occurs.
    #[expect(clippy::result_unit_err)]
    pub async fn run(
        self,
        room: Room,
        capabilities_provider: impl CapabilitiesProvider,
    ) -> Result<(), ()> {
        // Create a channel so that we can conveniently send all messages to it.
        //
        // It will receive:
        //
        // - all incoming messages from the widget
        // - all responses from the Matrix driver
        // - all events from the Matrix driver, if subscribed
        let (incoming_msg_tx, incoming_msg_rx) = unbounded_channel();

        // Forward all of the incoming messages from the widget. TODO: This
        // spawns a detached task, it would be nice to have an owner for this
        // task. One way to achieve this if `WidgetDriver::run()` returns a
        // handle that we can drop which will clean up the task and the
        // channels. It's not too bad, since canelling `run()` will drop the
        // sender this task listens which finishes the task.

        // Changed for Dirac: how often the widget asked to leave its call,
        // counted as it asks, though other requests may be before that one.
        let (leaves_asked, leaves) = watch::channel(0_u64);
        spawn({
            let incoming_msg_tx = incoming_msg_tx.clone();
            let mut from_widget_rx = self.from_widget_rx;

            async move {
                while let Some(msg) = from_widget_rx.recv().await {
                    if asks_to_leave(&msg) {
                        leaves_asked.send_modify(|asked| *asked += 1);
                    }
                    let _ = incoming_msg_tx.send(IncomingMessage::WidgetMessage(msg));
                }
            }
        });

        // Create the widget API machine. The widget machine will process
        // messages it receives from the widget and convert it into actions the
        // `MatrixDriver` will then execute on.
        let (mut widget_machine, initial_actions) = WidgetMachine::new(
            self.settings.widget_id().to_owned(),
            room.room_id().to_owned(),
            self.settings.init_on_content_load(),
        );

        let matrix_driver = MatrixDriver::new(room.clone(), self.recipients.clone());

        // Changed for Dirac: of the times the widget asked to leave, those
        // whose turn has come.
        let leaves_taken = AtomicU64::new(0);

        // Convert the incoming message receiver into a stream of actions.
        let stream = UnboundedReceiverStream::new(incoming_msg_rx).flat_map(|message| {
            if matches!(&message, IncomingMessage::WidgetMessage(raw) if asks_to_leave(raw)) {
                leaves_taken.fetch_add(1, SeqCst);
            }
            tokio_stream::iter(widget_machine.process(message))
        });

        // Let's combine our set of initial actions with the stream of received
        // actions.
        let mut combined = tokio_stream::iter(initial_actions).chain(stream);

        let to_widget_tx = self.to_widget_tx;
        let mut event_forwarding_guard = self.event_forwarding_guard;
        let actions = self.actions;

        // Changed for Dirac: the rings on their way, beside the other actions,
        // which run one after the other. They end with this driver, and once
        // the widget asks to leave the call: it may stay after that, such as
        // to show what went wrong.
        let mut rings = FuturesUnordered::new();

        // Let's now process all actions we receive forever.
        loop {
            let action = tokio::select! {
                action = combined.next() => match action {
                    Some(action) => action,
                    None => break,
                },
                Some(()) = rings.next(), if !rings.is_empty() => continue,
            };
            let action = match action {
                Action::MatrixDriverRequest { request_id, data } => match ring_of_use(&data) {
                    Some(of_use) => {
                        // A leave asked for since the ring was counts too.
                        let (mut leaves, before) = (leaves.clone(), leaves_taken.load(SeqCst));
                        let left = async move {
                            let _ = leaves.wait_for(|asked| *asked != before).await;
                        };
                        rings.push(Self::ring(
                            &matrix_driver,
                            &incoming_msg_tx,
                            actions.as_ref(),
                            request_id,
                            data,
                            of_use,
                            left,
                        ));
                        continue;
                    }
                    None => Action::MatrixDriverRequest { request_id, data },
                },
                action => action,
            };
            let mut acting = pin!(Self::process_action(
                &to_widget_tx,
                &mut event_forwarding_guard,
                &matrix_driver,
                &incoming_msg_tx,
                &capabilities_provider,
                actions.as_ref(),
                action,
            ));
            loop {
                tokio::select! {
                    done = &mut acting => {
                        done?;
                        break;
                    }
                    Some(()) = rings.next(), if !rings.is_empty() => {}
                }
            }
        }

        Ok(())
    }

    /// Changed for Dirac: sends a ring of the widget until it is out, refused
    /// for good, no longer `of_use`, or the widget `left` the call, always
    /// under one transaction ID, so that the room gets it once. The widget
    /// sends it a single time and is answered like for any request: by the
    /// deadline, with an error if the ring is not out by then, which it may
    /// still be later.
    async fn ring(
        matrix_driver: &MatrixDriver,
        incoming_msg_tx: &UnboundedSender<IncomingMessage>,
        actions: Option<&ActionCheck>,
        request_id: uuid::Uuid,
        data: MatrixDriverRequestData,
        of_use: Duration,
        left: impl Future<Output = ()>,
    ) {
        let answer = |response| {
            let _ = incoming_msg_tx
                .send(IncomingMessage::MatrixDriverResponse { request_id, response });
        };
        let too_late = || crate::Error::UnknownError(TOO_LATE.into());
        let sending = matrix_sdk_common::timeout::timeout(
            Self::send_ring(matrix_driver, actions, data),
            of_use,
        );
        let mut sending = pin!(async {
            tokio::select! {
                biased;
                () = left => Ok(Err(crate::Error::UnknownError("the call was left".into()))),
                sent = sending => sent,
            }
        });
        match matrix_sdk_common::timeout::timeout(&mut sending, REQUEST_DEADLINE).await {
            Ok(sent) => answer(sent.unwrap_or_else(|_| Err(too_late()))),
            Err(_) => {
                answer(Err(too_late()));
                match sending.await {
                    Ok(Ok(_)) => info!("A call's ring went out late"),
                    Ok(Err(error)) => warn!(%error, "A call's ring was not sent"),
                    Err(_) => warn!("A call's ring was not sent while it was of use"),
                }
            }
        }
    }

    /// Changed for Dirac: tries to send a ring until the homeserver has it or
    /// refuses it, each time after the host decided on it anew.
    async fn send_ring(
        matrix_driver: &MatrixDriver,
        actions: Option<&ActionCheck>,
        data: MatrixDriverRequestData,
    ) -> Result<MatrixDriverResponse> {
        let queued = machine::decode::queued(&data);
        let MatrixDriverRequestData::SendEvent(request) = data else {
            return Err(crate::Error::UnknownError("not a ring".into()));
        };
        let txn_id = TransactionId::new();
        let mut pause = RING_PAUSE;
        loop {
            if let (Some(check), Some(queued)) = (actions, &queued)
                && let Err(reason) = check(queued.clone()).await
            {
                return Err(crate::Error::UnknownError(reason.into()));
            }
            let sent = matrix_driver.send_ring(&request, &txn_id, RING_TRY).await;
            let error = match sent {
                Ok(response) => return Ok(MatrixDriverResponse::EventSent(response)),
                Err(error) => error,
            };
            if error.is_refusal() {
                return Err(error);
            }
            let wait = matrix_driver.asked_to_wait(&error).unwrap_or_default().max(pause);
            debug!(%error, ?wait, "A call's ring did not go out, trying again");
            matrix_sdk_common::sleep::sleep(wait).await;
            pause = (pause * 2).min(RING_LONGEST_PAUSE);
        }
    }

    /// Changed for Dirac: runs a request of the widget for the driver,
    /// after the host decided on it as it is about to run, not only when the
    /// widget asked for it ([`Self::with_action_check`]).
    async fn run_request(
        matrix_driver: &MatrixDriver,
        capabilities_provider: &impl CapabilitiesProvider,
        actions: Option<&ActionCheck>,
        data: MatrixDriverRequestData,
    ) -> Result<MatrixDriverResponse> {
        let refused = match (actions, machine::decode::queued(&data)) {
            (Some(check), Some(queued)) => check(queued).await.err(),
            _ => None,
        };
        if let Some(reason) = refused {
            return Err(crate::Error::UnknownError(reason.into()));
        }
        match data {
            MatrixDriverRequestData::AcquireCapabilities(cmd) => {
                let obtained = capabilities_provider
                    .acquire_capabilities(cmd.desired_capabilities)
                    .await;
                Ok(MatrixDriverResponse::CapabilitiesAcquired(obtained))
            }

            MatrixDriverRequestData::GetOpenId => {
                matrix_driver.get_open_id().await.map(MatrixDriverResponse::OpenIdReceived)
            }

            MatrixDriverRequestData::ReadEvents(cmd) => matrix_driver
                .read_events(cmd.event_type.into(), cmd.state_key, cmd.limit)
                .await
                .map(MatrixDriverResponse::EventsRead),

            MatrixDriverRequestData::ReadState(cmd) => matrix_driver
                .read_state(cmd.event_type.into(), &cmd.state_key)
                .await
                .map(MatrixDriverResponse::StateRead),

            #[cfg(feature = "unstable-msc4354")]
            MatrixDriverRequestData::ReadStickyEvents => {
                Ok(MatrixDriverResponse::EventsRead(matrix_driver.read_sticky_events()))
            }

            MatrixDriverRequestData::SendEvent(req) => {
                let SendEventRequest {
                    event_type,
                    state_key,
                    content,
                    delay,
                    #[cfg(feature = "unstable-msc4354")]
                    sticky_duration_ms,
                    names_parent_delay: _,
                } = req;
                // The widget api action does not use the unstable
                // prefix: `org.matrix.msc4140.delay` so we cannot use
                // the `DelayParameters` here and need to convert
                // manually.
                let delay_event_parameter = delay.map(|d| DelayParameters::Timeout {
                    timeout: Duration::from_millis(d),
                });
                matrix_driver
                    .send(
                        event_type.into(),
                        state_key,
                        content,
                        delay_event_parameter,
                        #[cfg(feature = "unstable-msc4354")]
                        sticky_duration_ms.map(Duration::from_millis),
                    )
                    .await
                    .map(MatrixDriverResponse::EventSent)
            }

            MatrixDriverRequestData::UpdateDelayedEvent(req) => matrix_driver
                .update_delayed_event(req.delay_id, req.action)
                .await
                .map(MatrixDriverResponse::DelayedEventUpdated),

            MatrixDriverRequestData::SendToDeviceEvent(send_to_device_request) => {
                matrix_driver
                    .send_to_device(
                        send_to_device_request.event_type.into(),
                        send_to_device_request.messages,
                        send_to_device_request.encrypted,
                        send_to_device_request.not_after,
                    )
                    .await
                    .map(MatrixDriverResponse::ToDeviceSent)
            }
            MatrixDriverRequestData::DownloadFile(req) => matrix_driver
                .download_attachment(req.content_uri)
                .await
                .map(|file_data_base64| {
                    MatrixDriverResponse::FileDownloaded(DownloadFileResponse {
                        file_data_base64,
                    })
                }),

            MatrixDriverRequestData::GetRtcTransports => matrix_driver
                .get_rtc_transports()
                .await
                .map(MatrixDriverResponse::RtcTransportsReceived),

            MatrixDriverRequestData::RtcLivekitGetToken(req) => matrix_driver
                .get_rtc_livekit_token(req)
                .await
                .map(MatrixDriverResponse::RtcLivekitTokenReceived),

            MatrixDriverRequestData::RtcLivekitDelegateDelayedLeave(req) => matrix_driver
                .delegate_rtc_livekit_delayed_leave(req)
                .await
                .map(MatrixDriverResponse::RtcLivekitDelayedLeaveDelegated),
        }
    }

    /// Process a single [`Action`].
    async fn process_action(
        to_widget_tx: &UnboundedSender<String>,
        event_forwarding_guard: &mut Option<DropGuard>,
        matrix_driver: &MatrixDriver,
        incoming_msg_tx: &UnboundedSender<IncomingMessage>,
        capabilities_provider: &impl CapabilitiesProvider,
        actions: Option<&ActionCheck>,
        action: Action,
    ) -> Result<(), ()> {
        match action {
            Action::SendToWidget(msg) => {
                to_widget_tx.send(msg).map_err(|_| ())?;
            }

            Action::MatrixDriverRequest { request_id, data } => {
                // Changed for Dirac: answered by its deadline, whatever the
                // action does. Capabilities wait for whoever grants them.
                let bounded = !matches!(data, MatrixDriverRequestData::AcquireCapabilities(_));
                let run = Self::run_request(matrix_driver, capabilities_provider, actions, data);
                let response = if bounded {
                    matrix_sdk_common::timeout::timeout(run, REQUEST_DEADLINE)
                        .await
                        .unwrap_or_else(|_| Err(crate::Error::UnknownError(TOO_LATE.into())))
                } else {
                    run.await
                };

                // Forward the Matrix driver response to the incoming message
                // stream.
                incoming_msg_tx
                    .send(IncomingMessage::MatrixDriverResponse { request_id, response })
                    .map_err(|_| ())?;
            }

            Action::Subscribe => {
                // Only subscribe if we are not already subscribed.
                if event_forwarding_guard.is_some() {
                    return Ok(());
                }

                let (stop_forwarding, guard) = {
                    let token = CancellationToken::new();
                    (token.child_token(), token.drop_guard())
                };

                event_forwarding_guard.replace(guard);

                let mut events = matrix_driver.events();
                let mut state_updates = matrix_driver.state_updates();
                let to_device_events = matrix_driver.to_device_events();
                let incoming_msg_tx = incoming_msg_tx.clone();

                spawn(async move {
                    let mut to_device_events = pin!(to_device_events);

                    loop {
                        tokio::select! {
                            _ = stop_forwarding.cancelled() => {
                                // Upon cancellation, stop this task.
                                return;
                            }

                            Some(event) = events.recv() => {
                                // Forward all events to the incoming messages stream.
                                let _ = incoming_msg_tx.send(IncomingMessage::MatrixEventReceived(event));
                            }

                            Ok(update) = state_updates.recv() => {
                                // Forward all state updates to the incoming messages stream.
                                let _ = incoming_msg_tx.send(match update {
                                    StateUpdate::Changed(state) => IncomingMessage::StateUpdateReceived(state),
                                    StateUpdate::Missed => IncomingMessage::StateUpdatesMissed,
                                });
                            }

                            Some(event) = to_device_events.next() => {
                                // Forward all events to the incoming messages stream.
                                let _ = incoming_msg_tx.send(IncomingMessage::ToDeviceReceived(event));
                            }
                        }
                    }
                });
            }

            Action::Unsubscribe => {
                event_forwarding_guard.take();
            }
        }

        Ok(())
    }
}

// TODO: Decide which module this type should live in
#[derive(Clone, Debug)]
pub(crate) enum StateKeySelector {
    Key(String),
    Any,
}

impl<'de> Deserialize<'de> for StateKeySelector {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StateKeySelectorVisitor;

        impl Visitor<'_> for StateKeySelectorVisitor {
            type Value = StateKeySelector;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a string or `true`")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v {
                    Ok(StateKeySelector::Any)
                } else {
                    Err(E::invalid_value(de::Unexpected::Bool(v), &self))
                }
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.visit_string(v.to_owned())
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StateKeySelector::Key(v))
            }
        }

        deserializer.deserialize_any(StateKeySelectorVisitor)
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod missed_state_tests;

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use serde_json::json;

    use super::StateKeySelector;

    #[test]
    fn state_key_selector_from_true() {
        let state_key = serde_json::from_value(json!(true)).unwrap();
        assert_matches!(state_key, StateKeySelector::Any);
    }

    #[test]
    fn state_key_selector_from_string() {
        let state_key = serde_json::from_value(json!("test")).unwrap();
        assert_matches!(state_key, StateKeySelector::Key(k) if k == "test");
    }

    #[test]
    fn state_key_selector_from_false() {
        let result = serde_json::from_value::<StateKeySelector>(json!(false));
        assert_matches!(result, Err(e) if e.is_data());
    }

    #[test]
    fn state_key_selector_from_number() {
        let result = serde_json::from_value::<StateKeySelector>(json!(5));
        assert_matches!(result, Err(e) if e.is_data());
    }
}
