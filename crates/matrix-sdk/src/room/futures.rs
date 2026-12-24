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

//! Named futures returned from methods on types in [the `room` module][super].

#![deny(unreachable_pub)]

#[cfg(feature = "experimental-encrypted-state-events")]
use std::borrow::Borrow;
use std::{
    fmt::Debug,
    future::IntoFuture,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use eyeball::SharedObservable;
#[cfg(feature = "e2e-encryption")]
use futures_util::FutureExt as _;
use matrix_sdk_base::{deserialized_responses::EncryptionInfo, store::LocalMediaStatus};
use matrix_sdk_common::{SendOutsideWasm, SyncOutsideWasm, boxed_into_future};
use mime::Mime;
#[cfg(feature = "e2e-encryption")]
use ruma::events::MessageLikeEventType;
#[cfg(feature = "unstable-msc4354")]
use ruma::events::sticky::StickyDurationMs;
#[cfg(doc)]
use ruma::events::{MessageLikeUnsigned, SyncMessageLikeEvent};
#[cfg(feature = "experimental-encrypted-state-events")]
use ruma::events::{StateEventContent, StateEventType};
use ruma::{
    OwnedTransactionId, TransactionId,
    api::{
        OutgoingRequest,
        client::{
            delayed_events::send_delayed_event, message::send_message_event,
            state::send_state_event,
        },
        error::FromHttpResponseError,
        path_builder::PathBuilder,
    },
    assign,
    events::{AnyMessageLikeEventContent, AnyStateEventContent, MessageLikeEventContent},
    serde::Raw,
    time::Instant,
};
#[cfg(feature = "e2e-encryption")]
use tracing::warn;
use tracing::{Instrument, Span, info, trace};

use super::Room;
use crate::{
    Client, HttpError, HttpResult, Result, TransmissionProgress,
    attachment::AttachmentConfig,
    client::futures::SendRequest,
    config::RequestConfig,
    http_client::{DispatchGuard, SupportedAuthScheme, SupportedPathBuilder},
    utils::{IntoRawMessageLikeEventContent, IntoRawStateEventContent},
};
#[cfg(feature = "e2e-encryption")]
use crate::{client::absence::Waits, http_client::DispatchTicket};

/// The result of the [`Room::send`] future
#[derive(Debug)]
pub struct SendMessageLikeEventResult {
    /// The response
    pub response: send_message_event::v3::Response,
    /// The encryption info, if the event was encrypted
    pub encryption_info: Option<EncryptionInfo>,
}

/// Future returned by [`Room::send`].
#[allow(missing_debug_implementations)]
pub struct SendMessageLikeEvent<'a> {
    room: &'a Room,
    event_type: String,
    content: serde_json::Result<serde_json::Value>,
    transaction_id: Option<OwnedTransactionId>,
    request_config: Option<RequestConfig>,
    #[cfg(feature = "unstable-msc4354")]
    sticky_duration: Option<StickyDurationMs>,
}

impl<'a> SendMessageLikeEvent<'a> {
    pub(crate) fn new(room: &'a Room, content: impl MessageLikeEventContent) -> Self {
        let event_type = content.event_type().to_string();
        let content = serde_json::to_value(&content);
        Self {
            room,
            event_type,
            content,
            transaction_id: None,
            request_config: None,
            #[cfg(feature = "unstable-msc4354")]
            sticky_duration: None,
        }
    }

    /// Make this event sticky for `duration`, clamped to one hour.
    ///
    /// Note that if the homeserver doesn't support sticky events, it will
    /// ignore the duration and send the event unsticky. Server support can
    /// be checked with [`Client::supports_sticky_events`].
    ///
    /// [`Client::supports_sticky_events`]: crate::Client::supports_sticky_events
    #[cfg(feature = "unstable-msc4354")]
    pub fn with_sticky_duration(mut self, duration: Duration) -> Self {
        self.sticky_duration = Some(crate::utils::sticky_duration_ms(duration));
        self
    }

    /// Set a transaction ID for this event.
    ///
    /// Since sending message-like events always requires a transaction ID, one
    /// is generated if this method is not called.
    ///
    /// The transaction ID is a locally-unique ID describing a message
    /// transaction with the homeserver.
    ///
    /// - On the sending side, this field is used for re-trying earlier failed
    ///   transactions. Subsequent messages _must never_ re-use an earlier
    ///   transaction ID.
    /// - On the receiving side, the field is used for recognizing our own
    ///   messages when they arrive down the sync: the server includes the ID in
    ///   the [`MessageLikeUnsigned`] field `transaction_id` of the
    ///   corresponding [`SyncMessageLikeEvent`], but only for the _sending_
    ///   device. Other devices will not see it. This is then used to ignore
    ///   events sent by our own device and/or to implement local echo.
    pub fn with_transaction_id(mut self, txn_id: OwnedTransactionId) -> Self {
        self.transaction_id = Some(txn_id);
        self
    }

    /// Assign a given [`RequestConfig`] to configure how this request should
    /// behave with respect to the network.
    pub fn with_request_config(mut self, request_config: RequestConfig) -> Self {
        self.request_config = Some(request_config);
        self
    }
}

impl<'a> IntoFuture for SendMessageLikeEvent<'a> {
    type Output = Result<SendMessageLikeEventResult>;
    boxed_into_future!(extra_bounds: 'a);

    fn into_future(self) -> Self::IntoFuture {
        let Self {
            room,
            event_type,
            content,
            transaction_id,
            request_config,
            #[cfg(feature = "unstable-msc4354")]
            sticky_duration,
        } = self;
        Box::pin(async move {
            let content = content?;
            let future =
                assign!(room.send_raw(&event_type, content), { transaction_id, request_config });
            #[cfg(feature = "unstable-msc4354")]
            let future = assign!(future, { sticky_duration });
            future.await
        })
    }
}

/// Future returned by [`Room::send_raw`].
#[allow(missing_debug_implementations)]
pub struct SendRawMessageLikeEvent<'a> {
    room: &'a Room,
    event_type: &'a str,
    content: Raw<AnyMessageLikeEventContent>,
    tracing_span: Span,
    transaction_id: Option<OwnedTransactionId>,
    request_config: Option<RequestConfig>,
    #[cfg(feature = "unstable-msc4354")]
    sticky_duration: Option<StickyDurationMs>,
    /// Changed for Dirac: see [`SendRawMessageLikeEvent::with_local_media`].
    local_media: LocalMediaStatus,
    /// Changed for Dirac: see [`SendRawMessageLikeEvent::held_briefly`].
    held_briefly: bool,
    /// Changed for Dirac: see [`SendRawMessageLikeEvent::noting_dispatch`].
    dispatched: Option<Arc<AtomicBool>>,
}

impl<'a> SendRawMessageLikeEvent<'a> {
    /// Changed for Dirac: what the media the event refers to went up as,
    /// when this client uploaded it: an event that must go encrypted is not
    /// sent with media that went up unencrypted, nor with unencrypted media
    /// whose upload is [`LocalMediaStatus::Unknown`] (fails with
    /// [`crate::EncryptionHold::Reattach`]). By default the event refers to
    /// no media this client uploaded for it.
    pub fn with_local_media(mut self, local_media: LocalMediaStatus) -> Self {
        self.local_media = local_media;
        self
    }

    /// Changed for Dirac: gives up after a few tries at once, rather than two
    /// minutes, when the event cannot be handed over as it was prepared
    /// (nothing is sent then; fails with [`crate::EncryptionHold::Waiting`]),
    /// and at once when the homeserver asks for a longer wait: for a caller
    /// that tries again itself.
    pub fn held_briefly(mut self) -> Self {
        self.held_briefly = true;
        self
    }

    /// Changed for Dirac: sets `dispatched` once the homeserver may have the
    /// event, whatever became of it: a later try may still be refused here.
    pub(crate) fn noting_dispatch(mut self, dispatched: Arc<AtomicBool>) -> Self {
        self.dispatched = Some(dispatched);
        self
    }

    pub(crate) fn new(
        room: &'a Room,
        event_type: &'a str,
        content: impl IntoRawMessageLikeEventContent,
    ) -> Self {
        let content = content.into_raw_message_like_event_content();
        Self {
            room,
            event_type,
            content,
            tracing_span: Span::current(),
            transaction_id: None,
            request_config: None,
            #[cfg(feature = "unstable-msc4354")]
            sticky_duration: None,
            local_media: LocalMediaStatus::NotUploaded,
            held_briefly: false,
            dispatched: None,
        }
    }

    /// Make this event sticky for `duration`, clamped to one hour.
    ///
    /// Note that if the homeserver doesn't support sticky events, it will
    /// ignore the duration and send the event unsticky. Server support can
    /// be checked with [`Client::supports_sticky_events`].
    ///
    /// [`Client::supports_sticky_events`]: crate::Client::supports_sticky_events
    #[cfg(feature = "unstable-msc4354")]
    pub fn with_sticky_duration(mut self, duration: Duration) -> Self {
        self.sticky_duration = Some(crate::utils::sticky_duration_ms(duration));
        self
    }

    /// Set a transaction ID for this event.
    ///
    /// Since sending message-like events always requires a transaction ID, one
    /// is generated if this method is not called.
    ///
    /// - On the sending side, this field is used for re-trying earlier failed
    ///   transactions. Subsequent messages _must never_ re-use an earlier
    ///   transaction ID.
    /// - On the receiving side, the field is used for recognizing our own
    ///   messages when they arrive down the sync: the server includes the ID in
    ///   the [`MessageLikeUnsigned`] field `transaction_id` of the
    ///   corresponding [`SyncMessageLikeEvent`], but only for the _sending_
    ///   device. Other devices will not see it. This is then used to ignore
    ///   events sent by our own device and/or to implement local echo.
    pub fn with_transaction_id(mut self, txn_id: &TransactionId) -> Self {
        self.transaction_id = Some(txn_id.to_owned());
        self
    }

    /// Assign a given [`RequestConfig`] to configure how this request should
    /// behave with respect to the network.
    pub fn with_request_config(mut self, request_config: RequestConfig) -> Self {
        self.request_config = Some(request_config);
        self
    }

    /// Send the event as a delayed event ([MSC4140]) instead of sending it
    /// right away.
    ///
    /// The homeserver holds on to the event and only distributes it to the room
    /// once `delay` elapses. Until then the event can be cancelled, restarted
    /// or sent immediately with [`Client::update_delayed_event`], using the
    /// `delay_id` from the response.
    ///
    /// The event is prepared exactly like an immediate one: in particular it
    /// is encrypted if the room is encrypted. Note that this happens when the
    /// event is *scheduled*: the room key is shared with the members of the
    /// room at that point, so a member joining before the delay elapses won't
    /// be able to decrypt the event, and restarting the delay does not
    /// re-encrypt it.
    ///
    /// A sticky duration set beforehand with `with_sticky_duration`
    /// ([MSC4354]) is kept: the event becomes sticky once the homeserver sends
    /// it.
    ///
    /// [MSC4140]: https://github.com/matrix-org/matrix-spec-proposals/pull/4140
    /// [MSC4354]: https://github.com/matrix-org/matrix-spec-proposals/pull/4354
    /// [`Client::update_delayed_event`]: crate::Client::update_delayed_event
    pub fn into_delayed(self, delay: Duration) -> SendDelayedRawMessageLikeEvent<'a> {
        SendDelayedRawMessageLikeEvent { inner: self, delay }
    }
}

impl<'a> IntoFuture for SendRawMessageLikeEvent<'a> {
    type Output = Result<SendMessageLikeEventResult>;
    boxed_into_future!(extra_bounds: 'a);

    fn into_future(self) -> Self::IntoFuture {
        let Self {
            room,
            event_type,
            content,
            tracing_span,
            transaction_id,
            request_config,
            #[cfg(feature = "unstable-msc4354")]
            sticky_duration,
            local_media,
            held_briefly,
            dispatched,
        } = self;

        let fut = async move {
            let (response, encryption_info) = prepare_and_send(
                room,
                event_type,
                content,
                transaction_id,
                request_config,
                local_media,
                held_briefly,
                dispatched.as_ref(),
                |txn_id, event_type, content| {
                    let request = send_message_event::v3::Request::new_raw(
                        room.room_id().to_owned(),
                        txn_id,
                        event_type.into(),
                        content,
                    );
                    #[cfg(feature = "unstable-msc4354")]
                    let request = assign!(request, { sticky_duration_ms: sticky_duration });
                    Ok(request)
                },
            )
            .await?;

            Span::current().record("event_id", tracing::field::debug(&response.event_id));
            info!("Sent event in room");

            Ok(SendMessageLikeEventResult { response, encryption_info })
        };

        Box::pin(fut.instrument(tracing_span))
    }
}

/// Future returned by [`SendRawMessageLikeEvent::into_delayed`].
#[allow(missing_debug_implementations)]
pub struct SendDelayedRawMessageLikeEvent<'a> {
    inner: SendRawMessageLikeEvent<'a>,
    delay: Duration,
}

impl<'a> SendDelayedRawMessageLikeEvent<'a> {
    /// Set a transaction ID for this event.
    ///
    /// See [`SendRawMessageLikeEvent::with_transaction_id`].
    pub fn with_transaction_id(mut self, txn_id: &TransactionId) -> Self {
        self.inner = self.inner.with_transaction_id(txn_id);
        self
    }

    /// Assign a given [`RequestConfig`] to configure how this request should
    /// behave with respect to the network.
    pub fn with_request_config(mut self, request_config: RequestConfig) -> Self {
        self.inner = self.inner.with_request_config(request_config);
        self
    }
}

impl<'a> IntoFuture for SendDelayedRawMessageLikeEvent<'a> {
    type Output = Result<send_delayed_event::msc4140::Response>;
    boxed_into_future!(extra_bounds: 'a);

    fn into_future(self) -> Self::IntoFuture {
        let Self {
            inner:
                SendRawMessageLikeEvent {
                    room,
                    event_type,
                    content,
                    tracing_span,
                    transaction_id,
                    request_config,
                    #[cfg(feature = "unstable-msc4354")]
                    sticky_duration,
                    local_media,
                    held_briefly,
                    dispatched,
                },
            delay,
        } = self;

        let fut = async move {
            let (response, _) = prepare_and_send(
                room,
                event_type,
                content,
                transaction_id,
                request_config,
                local_media,
                held_briefly,
                dispatched.as_ref(),
                |txn_id, event_type, content| {
                    let request = send_delayed_event::msc4140::Request::new_raw(
                        event_type.into(),
                        room.room_id().to_owned(),
                        txn_id,
                        delay,
                        None,
                        content.cast(),
                    )?;
                    #[cfg(feature = "unstable-msc4354")]
                    let request = assign!(request, { sticky_duration_ms: sticky_duration });
                    Ok(request)
                },
            )
            .await?;

            info!(delay_id = response.delay_id, "Scheduled delayed event in room");

            Ok(response)
        };

        Box::pin(fut.instrument(tracing_span))
    }
}

/// A message-like event that is ready to be handed to the homeserver.
struct PreparedMessageLikeEvent<'a> {
    /// The type to send, `m.room.encrypted` if the content was encrypted.
    event_type: &'a str,
    content: Raw<AnyMessageLikeEventContent>,
    /// The encryption info, if the content was encrypted.
    encryption_info: Option<EncryptionInfo>,
    /// Changed for Dirac: whether it goes in plaintext because the room is
    /// not encrypted.
    plain: bool,
    /// Changed for Dirac: checked by the transport right before the event
    /// goes: whether it may still go in plaintext, or whether what it was
    /// encrypted by still holds. None for what goes as it was given.
    guard: Option<DispatchGuard>,
}

/// Changed for Dirac: how often an event is prepared because it could not go
/// as prepared before, when its sender tries again itself
/// ([`SendRawMessageLikeEvent::held_briefly`]).
const PREPARED_AT_MOST: usize = 5;

/// Changed for Dirac: the longest wait asked for by the homeserver that is
/// waited out before an event is sent again for such a sender.
const WAITED_BRIEFLY: Duration = Duration::from_secs(5);

/// Changed for Dirac: the tries of what could not be handed to the transport
/// as it was prepared, so that nothing of it was sent, or was refused by the
/// homeserver for a while. They are bounded by the time they take together,
/// from the first refusal on, apart from the tries of what may have arrived.
pub(super) struct Unsent {
    client: Client,
    /// How often the homeserver may refuse it ([`RequestConfig::retry_limit`]).
    limit: Option<usize>,
    refusals: usize,
    since: Option<Instant>,
    tries: u32,
}

impl Unsent {
    /// As long as the homeserver gets to answer a message.
    const AT_MOST: Duration = Duration::from_secs(120);
    const LONGEST_PAUSE: Duration = Duration::from_secs(10);

    pub(super) fn new(client: &Client, config: &RequestConfig) -> Self {
        let limit = config.retry_limit;
        Self { client: client.clone(), limit, refusals: 0, since: None, tries: 0 }
    }

    /// Waits before the next try, for as long as the homeserver `asked` at
    /// least, or says at once that there is none. The wait ends with the
    /// client's requests ([`HttpClient::end_requests`]).
    ///
    /// [`HttpClient::end_requests`]: crate::HttpClient::end_requests
    pub(super) async fn again(&mut self, asked: Option<Duration>) -> bool {
        if asked.is_some() {
            self.refusals += 1;
            if self.limit.is_some_and(|limit| self.refusals >= limit) {
                return false;
            }
        }
        let asked = asked.unwrap_or_default();
        let since = *self.since.get_or_insert_with(Instant::now);
        if since.elapsed() + asked >= Self::AT_MOST {
            return false;
        }
        // The first is at once: having had to wait on the way is no trouble.
        let pause = match self.tries {
            0 => Duration::ZERO,
            tries => Duration::from_millis(500).saturating_mul(1 << (tries - 1).min(16)),
        };
        let pause = pause.min(Self::LONGEST_PAUSE).max(asked);
        self.tries += 1;
        if pause.is_zero() {
            return true;
        }
        let held = HttpError::held_back(pause);
        let config = RequestConfig::new();
        self.client.http_client().wait_to_send_again(&held, &config, 1, Instant::now()).await
    }
}

/// Changed for Dirac: prepares a message-like event and sends the request
/// `request` makes of it. What goes was decided, and encrypted with a key that
/// is valid, at the moment it is handed to the transport: an event that had to
/// wait on the way there (for the rate limit, while the device slept), and one
/// that is to be sent again (after a failure, a token refresh, over new
/// connections), is prepared anew, from the same content and under the same
/// transaction ID. In plaintext it is not sent again after a failure, other
/// than a refusal that says how long to wait: whoever sends it decides that.
#[allow(clippy::too_many_arguments)]
async fn prepare_and_send<'a, R, T>(
    room: &Room,
    event_type: &'a str,
    content: Raw<AnyMessageLikeEventContent>,
    transaction_id: Option<OwnedTransactionId>,
    request_config: Option<RequestConfig>,
    local_media: LocalMediaStatus,
    held_briefly: bool,
    dispatched: Option<&Arc<AtomicBool>>,
    request: impl Fn(OwnedTransactionId, &str, Raw<AnyMessageLikeEventContent>) -> Result<R>,
) -> Result<(T, Option<EncryptionInfo>)>
where
    R: OutgoingRequest + Clone + Debug,
    R::Authentication: SupportedAuthScheme,
    R::PathBuilder: SupportedPathBuilder,
    for<'b> <R::PathBuilder as PathBuilder>::Input<'b>: SendOutsideWasm + SyncOutsideWasm,
    HttpError: From<FromHttpResponseError<R::EndpointError>>,
    SendRequest<R>: IntoFuture<Output = HttpResult<T>>,
{
    let txn_id = transaction_id.unwrap_or_else(TransactionId::new);
    Span::current().record("transaction_id", tracing::field::debug(&txn_id));
    let config = request_config.unwrap_or_else(|| room.client.request_config());

    let first_sent = Instant::now();
    let mut waits_until = None;
    let (mut held, mut unsent, mut failures, mut refreshed) =
        (0, Unsent::new(&room.client, &config), 0, false);
    loop {
        let prepared = prepare_message_like_event(
            room,
            event_type,
            content.clone(),
            local_media,
            &mut waits_until,
        )
        .await;
        let PreparedMessageLikeEvent { event_type, content, encryption_info, plain, guard } =
            match prepared {
                Ok(prepared) => prepared,
                // A wait its check gave back, now that the room's lock is free.
                // The send queue keeps the event, and the wait.
                Err(error) => {
                    let asked = room.asked_to_wait(&error);
                    if !held_briefly && asked.is_some() && unsent.again(asked).await {
                        continue;
                    }
                    return Err(error);
                }
            };
        let config = if plain { config.no_replay() } else { config };
        let guarded = guard.is_some();
        let had_it = dispatched.is_some_and(|dispatched| dispatched.load(Ordering::SeqCst));
        let guard = match dispatched {
            Some(dispatched) => noting_dispatch(guard, dispatched),
            None => guard,
        };
        let sent = match plain.then(|| room.check_plain_dispatch()) {
            // As when the transport's guard refuses it.
            Some(Err(crate::Error::EncryptionHeld(_))) => Err(HttpError::DispatchRefused),
            Some(Err(error)) => return Err(error),
            _ => {
                room.client
                    .send(request(txn_id.clone(), event_type, content)?)
                    .with_request_config(config)
                    .with_dispatch_guard(guard)
                    .await
            }
        };
        let error = match sent {
            Ok(response) => return Ok((response, encryption_info)),
            Err(error) => error,
        };
        #[cfg(feature = "e2e-encryption")]
        if matches!(error.retry_kind(), crate::error::RetryKind::NetworkFailure) {
            room.client.message_not_out();
        }
        // This try alone: what the transport sends again by itself may have
        // arrived before.
        if let Some(dispatched) = dispatched
            && guarded
            && !had_it
            && error.had_no_effect()
        {
            dispatched.store(false, Ordering::SeqCst);
        }
        let asked = error.asked_to_wait();
        let again = match &error {
            HttpError::DispatchRefused => {
                held += 1;
                if held_briefly { held < PREPARED_AT_MOST } else { unsent.again(None).await }
            }
            HttpError::RefreshedNotReplayed => !std::mem::replace(&mut refreshed, true),
            // The transport sends any other again itself.
            _ if !guarded => false,
            _ if asked.is_some() && !held_briefly => unsent.again(asked).await,
            _ if plain || asked.is_some_and(|asked| asked > WAITED_BRIEFLY) => false,
            _ => {
                failures += 1;
                let http_client = room.client.http_client();
                http_client.wait_to_send_again(&error, &config, failures, first_sent).await
            }
        };
        if !again {
            return Err(error.into());
        }
        trace!(%error, "Preparing the event again");
    }
}

/// Changed for Dirac: `guard`, which also sets `dispatched` when it lets the
/// event go. That it is refused afterwards does not say that it never left: the
/// connections may have been renewed under it.
fn noting_dispatch(
    guard: Option<DispatchGuard>,
    dispatched: &Arc<AtomicBool>,
) -> Option<DispatchGuard> {
    let Some(guard) = guard else {
        dispatched.store(true, Ordering::SeqCst);
        return None;
    };
    let dispatched = dispatched.clone();
    Some(Arc::new(move || {
        let ticket = guard()?;
        dispatched.store(true, Ordering::SeqCst);
        Some(ticket)
    }))
}

/// The steps shared by every way of sending a message-like event: check that
/// the room is joined, and encrypt the content if the room is encrypted.
#[cfg_attr(
    not(feature = "e2e-encryption"),
    allow(unused_mut, unused_variables, clippy::unused_async)
)]
async fn prepare_message_like_event<'a>(
    room: &Room,
    mut event_type: &'a str,
    mut content: Raw<AnyMessageLikeEventContent>,
    local_media: LocalMediaStatus,
    waits_until: &mut Option<Instant>,
) -> Result<PreparedMessageLikeEvent<'a>> {
    room.ensure_room_joined()?;

    #[cfg(not(feature = "e2e-encryption"))]
    trace!("Sending plaintext event to room because we don't have encryption support.");

    #[cfg(feature = "e2e-encryption")]
    let mut encryption_info: Option<EncryptionInfo> = None;
    #[cfg(not(feature = "e2e-encryption"))]
    let encryption_info: Option<EncryptionInfo> = None;

    #[cfg(not(feature = "e2e-encryption"))]
    let plain = false;
    #[cfg(feature = "e2e-encryption")]
    let mut plain = false;
    #[allow(unused_mut)]
    let mut guard: Option<DispatchGuard> = None;

    // Changed for Dirac: decided for this event alone (see
    // `Room::encryption_state_for_sending`).
    #[cfg(feature = "e2e-encryption")]
    let (state, plain_decided) = room.decide_sending_encryption().await?;
    #[cfg(feature = "e2e-encryption")]
    if state != super::SendingEncryption::ConfirmedPlain {
        Span::current().record("is_room_encrypted", true);
        // Reactions are currently famously not encrypted, skip encrypting
        // them until they are.
        //
        // Changed for Dirac: nor are a redaction, which the spec has no
        // encrypted form of and which the homeserver must see as one to apply
        // it, or content that is already encrypted, which a second pass would
        // wrap in another envelope its readers would not open. A raw event of
        // either type goes out as given.
        if matches!(
            MessageLikeEventType::from(event_type),
            MessageLikeEventType::Reaction
                | MessageLikeEventType::RoomRedaction
                | MessageLikeEventType::RoomEncrypted
        ) {
            trace!("Sending plaintext event because of the event type.");
        } else {
            trace!(
                room_id = ?room.room_id(),
                "Sending encrypted event because the room is encrypted.",
            );

            // Changed for Dirac: a file this client uploaded unencrypted,
            // before the room was known to need encryption, is never
            // published in an encrypted event: it is attached again. One
            // whose upload is not known (queued by an older version) counts
            // as unencrypted when the event refers to unencrypted media.
            let reattach = match local_media {
                LocalMediaStatus::Clear => true,
                LocalMediaStatus::Unknown => {
                    let value: serde_json::Value = serde_json::from_str(content.json().get())?;
                    crate::client::refers_to_unencrypted_media(&value)
                }
                LocalMediaStatus::NotUploaded | LocalMediaStatus::Encrypted => false,
            };
            if reattach {
                return Err(crate::Error::EncryptionHeld(crate::EncryptionHold::Reattach));
            }

            let waits = Waits::Message(Instant::now());
            // Changed for Dirac: before the room's lock, see
            // `Client::was_away()`.
            room.catch_up_after_absence().await?;

            // Changed for Dirac: the room's lock is held from the check of
            // the room until the event is encrypted, and the event is
            // encrypted only with the key the check left, while what it went
            // by still holds (see `Readiness::holds()`); otherwise the check
            // runs again. A key changed or invalidated meanwhile, or a member,
            // device or setting that changed, is never encrypted for.
            let _ready = room.client.room_encryption_ready_lock(room.room_id()).await;
            // What a verification goes by reaches also someone whose identity
            // was replaced: it is the way to verify the new one.
            let verifies = continues_verification(event_type, &content);
            // The crypto store's lease, checked against the store's
            // generation, is held from the check through the encryption: no
            // other owner of the store changes the key or the devices in
            // between.
            let _store = room.client.encryption().spin_lock_store(Some(60000)).await?;
            let mut attempts = 0;
            // Changed for Dirac: one budget for all the checks of this
            // attempt.
            let budget = CheckBudget::new(room, waits_until, waits);
            let (result, readiness, decided) = loop {
                attempts += 1;
                let decided = room.client.http_client().deciding();
                // A check whose room changed while it shared the key (a
                // device deleted, the history visibility changed) leaves no
                // key to encrypt with: it runs again, and collects again.
                let readiness = match ensure_ready_locked(room, &budget, verifies).await {
                    Ok(Some(readiness)) => readiness,
                    Ok(None) | Err(crate::Error::RoomKeyRecipientsUnsettled) if attempts < 3 => {
                        continue;
                    }
                    Ok(None) => return Err(crate::Error::RoomKeyRecipientsUnsettled),
                    Err(error) => return Err(error),
                };
                let olm = room.client.olm_machine().await.clone();
                let olm = olm.as_ref().expect("Olm machine wasn't started");
                let encrypted = match readiness.session_id.as_deref() {
                    Some(session_id) if readiness.holds(room, olm).await => olm
                        .encrypt_room_event_raw_with(
                            room.room_id(),
                            session_id,
                            event_type,
                            &content,
                        )
                        .await
                        .ok(),
                    _ => None,
                };
                // After the encryption the key may have reached its limit of
                // messages: that is for its next use, not for this message.
                if let Some(result) = encrypted
                    && readiness.still_holds_after_encrypting(room, olm).await
                {
                    break (result, readiness, decided.answered());
                }
                if attempts >= 3 {
                    return Err(crate::Error::RoomKeyRecipientsUnsettled);
                }
                tracing::debug!(
                    attempts,
                    "What the room's check went by changed before the event was encrypted, checking again"
                );
            };
            content = result.content.cast();
            encryption_info = Some(result.encryption_info);
            event_type = "m.room.encrypted";
            let room = room.clone();
            guard = Some(Arc::new(move || {
                (decided.holds() && readiness.holds_now(&room)).then(DispatchTicket::uncounted)
            }));
        }
    } else {
        Span::current().record("is_room_encrypted", false);
        trace!("Sending plaintext event because the room is NOT encrypted.");
        plain = true;
        guard = Some(room.plain_dispatch_guard(plain_decided));
    }

    Ok(PreparedMessageLikeEvent { event_type, content, encryption_info, plain, guard })
}

/// Future returned by [`Room::send_attachment`].
#[allow(missing_debug_implementations)]
pub struct SendAttachment<'a> {
    room: &'a Room,
    filename: String,
    content_type: &'a Mime,
    data: Vec<u8>,
    config: AttachmentConfig,
    tracing_span: Span,
    send_progress: SharedObservable<TransmissionProgress>,
    store_in_cache: bool,
}

impl<'a> SendAttachment<'a> {
    pub(crate) fn new(
        room: &'a Room,
        filename: String,
        content_type: &'a Mime,
        data: Vec<u8>,
        config: AttachmentConfig,
    ) -> Self {
        Self {
            room,
            filename,
            content_type,
            data,
            config,
            tracing_span: Span::current(),
            send_progress: Default::default(),
            store_in_cache: false,
        }
    }

    /// Replace the default `SharedObservable` used for tracking upload
    /// progress.
    pub fn with_send_progress_observable(
        mut self,
        send_progress: SharedObservable<TransmissionProgress>,
    ) -> Self {
        self.send_progress = send_progress;
        self
    }

    /// Whether the sent attachment should be stored in the cache or not.
    ///
    /// If set to true, then retrieving the data for the attachment will result
    /// in a cache hit immediately after upload.
    pub fn store_in_cache(mut self) -> Self {
        self.store_in_cache = true;
        self
    }
}

impl<'a> IntoFuture for SendAttachment<'a> {
    type Output = Result<send_message_event::v3::Response>;
    boxed_into_future!(extra_bounds: 'a);

    fn into_future(self) -> Self::IntoFuture {
        let Self {
            room,
            filename,
            content_type,
            data,
            config,
            tracing_span,
            send_progress,
            store_in_cache,
        } = self;
        let fut = async move {
            room.prepare_and_send_attachment(
                filename,
                content_type,
                data,
                config,
                send_progress,
                store_in_cache,
            )
            .await
        };

        Box::pin(fut.instrument(tracing_span))
    }
}

/// Future returned by [`Room::send_state_event_raw`].
#[allow(missing_debug_implementations)]
pub struct SendRawStateEvent<'a> {
    room: &'a Room,
    event_type: &'a str,
    state_key: &'a str,
    content: Raw<AnyStateEventContent>,
    tracing_span: Span,
    request_config: Option<RequestConfig>,
}

impl<'a> SendRawStateEvent<'a> {
    pub(crate) fn new(
        room: &'a Room,
        event_type: &'a str,
        state_key: &'a str,
        content: impl IntoRawStateEventContent,
    ) -> Self {
        let content = content.into_raw_state_event_content();
        Self {
            room,
            event_type,
            state_key,
            content,
            tracing_span: Span::current(),
            request_config: None,
        }
    }

    /// Assign a given [`RequestConfig`] to configure how this request should
    /// behave with respect to the network.
    pub fn with_request_config(mut self, request_config: RequestConfig) -> Self {
        self.request_config = Some(request_config);
        self
    }

    /// Send the state event as a delayed event ([MSC4140]) instead of sending
    /// it right away.
    ///
    /// The homeserver holds on to the event and only distributes it to the room
    /// once `delay` elapses. Until then the event can be cancelled, restarted
    /// or sent immediately with [`Client::update_delayed_event`], using the
    /// `delay_id` from the response.
    ///
    /// The event is prepared exactly like an immediate one: in particular,
    /// with the `experimental-encrypted-state-events` feature, it is encrypted
    /// if the room has encrypted state. Note that this happens when the event
    /// is *scheduled*, and restarting the delay does not re-encrypt it.
    ///
    /// [MSC4140]: https://github.com/matrix-org/matrix-spec-proposals/pull/4140
    /// [`Client::update_delayed_event`]: crate::Client::update_delayed_event
    pub fn into_delayed(self, delay: Duration) -> SendDelayedRawStateEvent<'a> {
        SendDelayedRawStateEvent { inner: self, delay }
    }

    /// Determines whether the inner state event should be encrypted before
    /// sending.
    ///
    /// This method checks two conditions:
    ///
    /// 1. Whether the room supports encrypted state events, by inspecting the
    ///    room's encryption state.
    /// 2. Whether the event type is considered "critical" or excluded from
    ///    encryption under MSC4362.
    ///
    /// # Returns
    ///
    /// Returns `true` if the event should be encrypted, otherwise returns
    /// `false`.
    #[cfg(feature = "experimental-encrypted-state-events")]
    fn should_encrypt(room: &Room, event_type: &str) -> bool {
        if !room.encryption_state().is_state_encrypted() {
            trace!("Sending plaintext event as the room does NOT support encrypted state events.");
            return false;
        }

        // Check the event is not critical.
        if matches!(
            StateEventType::from(event_type),
            StateEventType::RoomCreate
                | StateEventType::RoomMember
                | StateEventType::RoomJoinRules
                | StateEventType::RoomPowerLevels
                | StateEventType::RoomThirdPartyInvite
                | StateEventType::RoomHistoryVisibility
                | StateEventType::RoomGuestAccess
                | StateEventType::RoomEncryption
                | StateEventType::SpaceChild
                | StateEventType::SpaceParent
        ) {
            trace!("Sending plaintext event as its type is excluded from encryption.");
            return false;
        }

        true
    }
}

impl<'a> IntoFuture for SendRawStateEvent<'a> {
    type Output = Result<send_state_event::v3::Response>;
    boxed_into_future!(extra_bounds: 'a);

    fn into_future(self) -> Self::IntoFuture {
        let Self { room, event_type, state_key, content, tracing_span, request_config } = self;

        let fut = async move {
            let PreparedStateEvent { event_type, state_key, content } =
                prepare_state_event(room, event_type, state_key, content).await?;

            let request = send_state_event::v3::Request::new_raw(
                room.room_id().to_owned(),
                event_type.into(),
                state_key,
                content,
            );

            let response = room.client.send(request).with_request_config(request_config).await?;

            Span::current().record("event_id", tracing::field::debug(&response.event_id));
            info!("Sent event in room");

            Ok(response)
        };

        Box::pin(fut.instrument(tracing_span))
    }
}

/// Future returned by [`SendRawStateEvent::into_delayed`].
#[allow(missing_debug_implementations)]
pub struct SendDelayedRawStateEvent<'a> {
    inner: SendRawStateEvent<'a>,
    delay: Duration,
}

impl<'a> SendDelayedRawStateEvent<'a> {
    /// Assign a given [`RequestConfig`] to configure how this request should
    /// behave with respect to the network.
    pub fn with_request_config(mut self, request_config: RequestConfig) -> Self {
        self.inner = self.inner.with_request_config(request_config);
        self
    }
}

impl<'a> IntoFuture for SendDelayedRawStateEvent<'a> {
    type Output = Result<send_delayed_event::msc4140::Response>;
    boxed_into_future!(extra_bounds: 'a);

    fn into_future(self) -> Self::IntoFuture {
        let Self {
            inner:
                SendRawStateEvent { room, event_type, state_key, content, tracing_span, request_config },
            delay,
        } = self;

        let fut = async move {
            let PreparedStateEvent { event_type, state_key, content } =
                prepare_state_event(room, event_type, state_key, content).await?;

            let request = send_delayed_event::msc4140::Request::new_raw(
                event_type.into(),
                room.room_id().to_owned(),
                TransactionId::new(),
                delay,
                Some(state_key),
                content.cast(),
            )?;

            let response = room.client.send(request).with_request_config(request_config).await?;

            info!(delay_id = response.delay_id, "Scheduled delayed state event in room");

            Ok(response)
        };

        Box::pin(fut.instrument(tracing_span))
    }
}

/// A state event that is ready to be handed to the homeserver.
struct PreparedStateEvent<'a> {
    /// The type to send, `m.room.encrypted` if the content was encrypted.
    event_type: &'a str,
    /// The state key to send, prefixed with the original event type if the
    /// content was encrypted.
    state_key: String,
    content: Raw<AnyStateEventContent>,
}

/// The steps shared by every way of sending a state event: check that the
/// room is joined, and encrypt the content if the room has encrypted state.
#[cfg_attr(
    not(feature = "experimental-encrypted-state-events"),
    allow(unused_mut, clippy::unused_async)
)]
async fn prepare_state_event<'a>(
    room: &Room,
    mut event_type: &'a str,
    state_key: &str,
    mut content: Raw<AnyStateEventContent>,
) -> Result<PreparedStateEvent<'a>> {
    room.ensure_room_joined()?;

    let mut state_key = state_key.to_owned();

    #[cfg(feature = "experimental-encrypted-state-events")]
    if SendRawStateEvent::should_encrypt(room, event_type) {
        use tracing::debug;

        Span::current().record("should_encrypt", true);
        debug!(
            room_id = ?room.room_id(),
            "Sending encrypted event because the room is encrypted.",
        );

        ensure_room_encryption_ready(room, true).await?;

        let olm = room.client.olm_machine().await;
        let olm = olm.as_ref().expect("Olm machine wasn't started");

        content = olm
            .encrypt_state_event_raw(room.room_id(), event_type, &state_key, &content)
            .await?
            .cast_unchecked();

        state_key = format!("{event_type}:{state_key}");
        event_type = "m.room.encrypted";
    } else {
        Span::current().record("should_encrypt", false);
    }

    Ok(PreparedStateEvent { event_type, state_key, content })
}

/// Future returned by `Room::send_state_event`.
#[allow(missing_debug_implementations)]
#[cfg(feature = "experimental-encrypted-state-events")]
pub struct SendStateEvent<'a> {
    room: &'a Room,
    event_type: String,
    state_key: String,
    content: serde_json::Result<serde_json::Value>,
    request_config: Option<RequestConfig>,
}

#[cfg(feature = "experimental-encrypted-state-events")]
impl<'a> SendStateEvent<'a> {
    pub(crate) fn new<C, K>(room: &'a Room, state_key: &K, content: C) -> Self
    where
        C: StateEventContent,
        C::StateKey: Borrow<K>,
        K: AsRef<str> + ?Sized,
    {
        let event_type = content.event_type().to_string();
        let state_key = state_key.as_ref().to_owned();
        let content = serde_json::to_value(&content);
        Self { room, event_type, state_key, content, request_config: None }
    }

    /// Assign a given [`RequestConfig`] to configure how this request should
    /// behave with respect to the network.
    pub fn with_request_config(mut self, request_config: RequestConfig) -> Self {
        self.request_config = Some(request_config);
        self
    }
}

#[cfg(feature = "experimental-encrypted-state-events")]
impl<'a> IntoFuture for SendStateEvent<'a> {
    type Output = Result<send_state_event::v3::Response>;
    boxed_into_future!(extra_bounds: 'a);

    fn into_future(self) -> Self::IntoFuture {
        let Self { room, state_key, event_type, content, request_config } = self;
        Box::pin(async move {
            let content = content?;
            assign!(room.send_state_event_raw(&event_type, &state_key, content), { request_config })
                .await
        })
    }
}

/// Changed for Dirac: how many member list requests one attempt to send an
/// encrypted event, or one preparation, makes at most over all its checks:
/// enough for the account's own membership to change twice around a join.
#[cfg(feature = "e2e-encryption")]
const MEMBER_LISTS_PER_ATTEMPT: u32 = 4;

/// Changed for Dirac: what the checks of a room under one hold of its lock
/// may still spend.
#[cfg(feature = "e2e-encryption")]
pub(crate) struct CheckBudget {
    /// When the first of them began ([`Room::members_moment`]): a member list
    /// asked for since is enough for all of them, unless a gap came after it.
    pub(crate) since: u64,
    /// The member list requests left, see [`MEMBER_LISTS_PER_ATTEMPT`].
    pub(crate) lists: std::sync::atomic::AtomicU32,
    /// Until when they wait for the homeserver
    /// ([`RequestConfig::waits_until`]).
    pub(crate) waits_until: Instant,
    /// Who waits for them.
    pub(crate) waits: Waits,
}

#[cfg(feature = "e2e-encryption")]
impl CheckBudget {
    /// `waits_until` is what whoever sends keeps from one hold of the lock to
    /// the next: all of them together wait no longer than the first may.
    fn new(room: &Room, waits_until: &mut Option<Instant>, waits: Waits) -> Self {
        let first = || Instant::now() + crate::http_client::LONGEST_LOCKED_WAIT;
        Self {
            since: room.members_moment(),
            lists: MEMBER_LISTS_PER_ATTEMPT.into(),
            waits_until: *waits_until.get_or_insert_with(first),
            waits,
        }
    }
}

/// Ensures the room is ready for encrypted events to be sent.
///
/// Changed for Dirac: also used by verification requests, see
/// `VerificationRequest::send_unless_ended()`, and by the preparation for a
/// message, which is not one (`message`, see `ensure_ready_locked()`). A long
/// wait the homeserver asks for is waited out without the room's lock; a
/// preparation fails with it, the message sees to the rest.
#[cfg(feature = "e2e-encryption")]
pub(crate) async fn ensure_room_encryption_ready(room: &Room, message: bool) -> Result<()> {
    let (config, first_sent) = (room.client.request_config(), Instant::now());
    let http_client = room.client.http_client();
    let (mut failures, mut waits_until) = (0, None);
    loop {
        let Err(error) = check_room_encryption_ready(room, message, &mut waits_until).await else {
            return Ok(());
        };
        if !message || !http_client.wait_out(&error, &config, &mut failures, first_sent).await {
            return Err(error);
        }
    }
}

#[cfg(feature = "e2e-encryption")]
async fn check_room_encryption_ready(
    room: &Room,
    message: bool,
    waits_until: &mut Option<Instant>,
) -> Result<()> {
    let waits = if message { Waits::Message(Instant::now()) } else { Waits::Ahead };
    // Changed for Dirac: a preparation waits while the room's last member
    // lists came back behind, before the room's lock that a message needs.
    if !message {
        room.wait_for_member_request().await;
    }
    room.catch_up_after_absence().await?;
    // Changed for Dirac: one at a time per room, each doing all of it (see
    // `ClientLocks::room_encryption_ready_locks`). After a preparation,
    // every step finds its work done unless something changed since.
    let _ready = room.client.room_encryption_ready_lock(room.room_id()).await;
    let budget = CheckBudget::new(room, waits_until, waits);
    for _ in 0..3 {
        // Only what continues a verification comes here as a `message`.
        if ensure_ready_locked(room, &budget, message).await?.is_some() {
            return Ok(());
        }
        // A newer room or device state superseded the share. Collect the
        // recipients again before continuing the operation that asked.
        tracing::debug!("Rechecking recipients after a superseded key share");
    }
    Err(crate::Error::RoomKeyRecipientsUnsettled)
}

/// Changed for Dirac: [`ensure_room_encryption_ready`], under the room's
/// lock, which the caller holds. Returns the room and key the check found,
/// or `None` when a change superseded its key share.
///
/// When nothing the last complete check went by has changed since (see
/// [`Readiness::holds`]), its result stands: the members, their devices and
/// the room are neither read nor asked about again. Otherwise the whole
/// check runs: the member list is loaded if it is not complete, the devices
/// of the users the key goes to are asked for until they are known and up to
/// date, Olm sessions are made with the devices that lack one, and the key is
/// shared. Its result is kept for the next check only if it is whole: nothing
/// it went by changed while it ran, every user the key goes to is tracked
/// and up to date, and the key reached every device it was meant for.
///
/// Changed for Dirac: a member list asked for after the first check of an
/// attempt began is enough for all of them, also when the members were marked
/// missing since (see `Room::members_usable_since()`): the first such list ends
/// the loading, the requests come out of `budget`, shared by the checks of one
/// attempt, and none waits for the room's lists that came back behind before
/// (see `Room::sync_members()`). A kept result went by a list asked for
/// before the next check began: it is kept only if that list was complete,
/// and holds only while it still is.
///
/// Nothing is shared, and nothing kept is used, while the key would go to
/// someone whose identity was verified and has been replaced since
/// (`refuse_replaced()`), except for what verifies them (`verifies`).
#[cfg(feature = "e2e-encryption")]
pub(crate) async fn ensure_ready_locked(
    room: &Room,
    budget: &CheckBudget,
    verifies: bool,
) -> Result<Option<Readiness>> {
    // Another process may have changed the crypto store: taking its lock
    // builds the Olm machine again then, which no kept result was made with.
    let _store = room.client.encryption().spin_lock_store(Some(60000)).await?;
    let olm = room.client.olm_machine().await.clone();
    let olm = olm.as_ref().expect("Olm machine wasn't started");

    let kept = room.client.locks().room_key_stamps.lock().unwrap().get(room.room_id()).cloned();
    if let Some(kept) = kept {
        // Not one that went by a list from before an absence.
        if kept.holds(room, olm).await && room.members_known_since(kept.since) {
            // One that was made for a verification asked nobody.
            if !verifies && kept.verifies {
                refuse_replaced(room).await?;
            }
            return Ok(Some(kept));
        }
        room.client.locks().room_key_stamps.lock().unwrap().remove(room.room_id());
    }

    // A member list asked for before the checks began, and not complete, is
    // no list to share a key by. The second load is for a first one that
    // went with a request already on its way, perhaps from before an absence,
    // or that was not taken in.
    let since = budget.since;
    for _ in 0..2 {
        if room.members_known_since(since) {
            break;
        }
        room.load_members_for_check(since, &budget.lists, budget.waits_until).await?;
    }
    if !room.members_known_since(since) {
        return Err(crate::Error::RoomKeyRecipientsUnsettled);
    }

    // Query keys in case we don't have them for newly synced members, and
    // again while a user the key goes to is still out of date (a newer change
    // came during the query, or the homeserver did not answer for them).
    let mut up_to_date = false;
    for _ in 0..3 {
        room.query_keys_for_untracked_or_dirty_users(budget.waits_until, budget.waits).await?;
        if room.recipients_not_up_to_date().await?.is_empty() {
            up_to_date = true;
            break;
        }
    }

    // What the recipients are collected from, as it is before they are: a
    // change while they are (a sync, a key query) leaves no result to keep.
    // One during the query above leaves its user out of date, checked again
    // at the end.
    let before = RoomSnapshot::take(room, olm, since).await;

    // Asked once the snapshot is taken: an identity replaced after the answer
    // is a change since.
    if !verifies {
        refuse_replaced(room).await?;
    }

    let share = async {
        room.preshare_room_key(since, budget.waits_until).await?;
        // A device that had no Olm session gets one more try (a key query may
        // have brought it only now); one that still has none is told the key
        // is withheld, as upstream does.
        if olm.usable_room_key(room.room_id()).await.is_none() {
            room.preshare_room_key(since, budget.waits_until).await?;
        }
        Ok(())
    };
    match share.await {
        Err(crate::Error::RoomKeyRecipientsUnsettled) => return Ok(None),
        result => result?,
    }

    let after = RoomSnapshot::take(room, olm, since).await;
    let session_id = olm.shared_room_key(room.room_id()).await;
    let reached_all = olm.usable_room_key(room.room_id()).await.is_some();
    let up_to_date = up_to_date && room.recipients_not_up_to_date().await?.is_empty();
    // What the check goes by is the room as it was before the key was
    // shared: a change during the share, or while the room is read again
    // after it, makes the room differ from it, and the send checks again.
    let unchanged = before == after;
    let readiness = Readiness { snapshot: before, session_id, olm: olm.clone(), since, verifies };
    // Kept for later checks only if the list was complete, and as holding
    // only while it is: `u64::MAX` takes no list asked for since.
    // Nor one that went without news of the members' devices it could not wait
    // for: the next message asks again.
    let complete = RoomSnapshot::take(room, olm, u64::MAX).await == readiness.snapshot
        && !readiness.snapshot.devices_untold;
    if up_to_date && reached_all && readiness.session_id.is_some() && unchanged && complete {
        room.client
            .locks()
            .room_key_stamps
            .lock()
            .unwrap()
            .insert(room.room_id().to_owned(), Readiness { since: u64::MAX, ..readiness.clone() });
    }
    Ok(Some(readiness))
}

/// Changed for Dirac: what a check of a room before an encrypted event
/// goes by, read together under the state store's save lock, so that the
/// room's state, its info and the flag that says its member list is whole
/// are of the same save: the room's member, history visibility and
/// encryption state (`Room::state_epoch()`), the history visibility and
/// encryption settings the key is shared by, whether the member list is good
/// enough for a check that began at `since` (`Room::members_usable_since()`),
/// and what is known of devices and identities
/// (`OlmMachine::recipients_epoch()`).
#[cfg(feature = "e2e-encryption")]
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RoomSnapshot {
    state_epoch: u64,
    recipients_epoch: u64,
    members_usable: bool,
    /// See `Room::members_gap_at()`: a list loaded after a gap ends the doubt
    /// about the members, not about what was decided before it.
    members_gap_at: u64,
    /// See `Room::devices_untold()`.
    devices_untold: bool,
    policy: String,
}

#[cfg(feature = "e2e-encryption")]
impl RoomSnapshot {
    async fn take(room: &Room, olm: &matrix_sdk_base::crypto::OlmMachine, since: u64) -> Self {
        let _saves = room.client.base_client().state_store_lock().lock().await;
        Self::now(room, olm, since)
    }

    /// The same as memory has it at the moment, perhaps in the middle of a
    /// save.
    fn now(room: &Room, olm: &matrix_sdk_base::crypto::OlmMachine, since: u64) -> Self {
        RoomSnapshot {
            state_epoch: room.state_epoch(),
            recipients_epoch: olm.recipients_epoch(),
            members_usable: room.members_usable_since(since),
            members_gap_at: room.members_gap_at(),
            // A message may ask where a preparation did in vain.
            devices_untold: room.devices_untold(Waits::Message(Instant::now())),
            policy: format!(
                "{:?} {:?}",
                room.history_visibility_or_default(),
                room.encryption_settings()
            ),
        }
    }
}

/// Changed for Dirac: the result of a check of a room before an encrypted
/// event, see `ensure_ready_locked()`: the room as it was found at its end,
/// the room key it left shared with everyone it was meant for, and the Olm
/// machine it was made with.
#[cfg(feature = "e2e-encryption")]
#[derive(Clone, Debug)]
pub(crate) struct Readiness {
    snapshot: RoomSnapshot,
    session_id: Option<String>,
    olm: matrix_sdk_base::crypto::OlmMachine,
    /// When the check began, see `Room::members_usable_since()`: `u64::MAX`
    /// for a result kept for later checks, which needs a complete list.
    since: u64,
    /// Made for what continues a verification: nobody was asked whether the
    /// key goes to someone whose identity was replaced.
    verifies: bool,
}

/// Changed for Dirac: whether an event asks for a verification, or continues
/// one.
#[cfg(feature = "e2e-encryption")]
fn continues_verification(event_type: &str, content: &Raw<AnyMessageLikeEventContent>) -> bool {
    event_type.starts_with("m.key.verification.")
        || (event_type == "m.room.message"
            && content.get_field::<String>("msgtype").ok().flatten().as_deref()
                == Some("m.key.verification.request"))
}

/// Changed for Dirac: fails while the room's key would go to someone whose
/// identity was verified and has been replaced since. A change of anybody's
/// identity ends a kept [`Readiness`], and comes here again.
#[cfg(feature = "e2e-encryption")]
async fn refuse_replaced(room: &Room) -> Result<()> {
    use matrix_sdk_base::crypto::{OlmError, SessionRecipientCollectionError};

    let replaced = room.recipients_replaced_after_verification().await?;
    if replaced.is_empty() {
        return Ok(());
    }
    warn!(users = replaced.len(), "Not encrypting: identities that were verified were replaced");
    Err(crate::Error::OlmError(Box::new(OlmError::SessionRecipientCollectionError(
        SessionRecipientCollectionError::VerifiedUserChangedIdentity(replaced),
    ))))
}

#[cfg(feature = "e2e-encryption")]
impl Readiness {
    /// Whether nothing the check went by changed since: the same Olm
    /// machine, the room as it was (a member list good enough included), and its
    /// room key still the one to use. The room is read again after the key
    /// is looked up, so that a change during the lookup counts.
    pub(crate) async fn holds(
        &self,
        room: &Room,
        olm: &matrix_sdk_base::crypto::OlmMachine,
    ) -> bool {
        if !self.olm.same_machine(olm) || !self.snapshot.members_usable {
            return false;
        }
        let Some(session_id) = self.session_id.as_deref() else { return false };
        if RoomSnapshot::take(room, olm, self.since).await != self.snapshot {
            return false;
        }
        let current = olm.shared_room_key(room.room_id()).await;
        current.as_deref() == Some(session_id)
            && RoomSnapshot::take(room, olm, self.since).await == self.snapshot
    }

    /// [`Readiness::holds`] after an event was encrypted with the key: the
    /// key may have reached its limit with that event, which is for its
    /// next use; it must still be the room's key, shared and not invalidated.
    pub(crate) async fn still_holds_after_encrypting(
        &self,
        room: &Room,
        olm: &matrix_sdk_base::crypto::OlmMachine,
    ) -> bool {
        if !self.olm.same_machine(olm) || !self.snapshot.members_usable {
            return false;
        }
        let Some(session_id) = self.session_id.as_deref() else { return false };
        if RoomSnapshot::take(room, olm, self.since).await != self.snapshot {
            return false;
        }
        let current = olm.unrevoked_room_key(room.room_id()).await;
        current.as_deref() == Some(session_id)
            && RoomSnapshot::take(room, olm, self.since).await == self.snapshot
    }

    /// [`Readiness::still_holds_after_encrypting`] as memory tells it, for the
    /// check right before the event is handed to the transport.
    fn holds_now(&self, room: &Room) -> bool {
        let Some(olm) = room.client.olm_machine().now_or_never() else { return false };
        olm.as_ref().is_some_and(|olm| self.olm.same_machine(olm))
            && self
                .session_id
                .as_deref()
                .is_some_and(|session_id| self.olm.is_room_key_current(room.room_id(), session_id))
            && RoomSnapshot::now(room, &self.olm, self.since) == self.snapshot
    }
}

/// Changed for Dirac, for tests: whether the next encrypted event of the room
/// can go out on the last check's result, without checking again.
#[cfg(all(feature = "e2e-encryption", feature = "testing"))]
pub(crate) async fn encryption_ready_unchanged(room: &Room) -> bool {
    let olm = room.client.olm_machine().await.clone();
    let Some(olm) = olm.as_ref() else { return false };
    let kept = room.client.locks().room_key_stamps.lock().unwrap().get(room.room_id()).cloned();
    match kept {
        Some(kept) => kept.holds(room, olm).await,
        None => false,
    }
}

#[cfg(all(test, feature = "e2e-encryption"))]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use matrix_sdk_base::{
        crypto::{OlmError, SessionRecipientCollectionError},
        store::{QueueWedgeError, SerializableEventContent},
    };
    use matrix_sdk_test::{JoinedRoomBuilder, event_factory::EventFactory};
    use ruma::{
        MilliSecondsSinceUnixEpoch, RoomVersionId, TransactionId, device_id, event_id,
        events::room::message::RoomMessageEventContent, room_id, serde::Raw, user_id,
    };
    use serde_json::{Value, json};

    use super::{continues_verification, noting_dispatch};
    use crate::{
        Client, Room,
        encryption::{EncryptionSettings, identities::UserIdentity},
        http_client::{DispatchGuard, DispatchTicket},
        send_queue::LocalEchoContent,
        test_utils::mocks::MatrixMockServer,
    };

    /// Alice in an encrypted room with Bob, whom she verified and has sent
    /// something, and who has another identity since that she does not know of.
    async fn alice_before_she_learns_of_bob() -> (MatrixMockServer, Client, Room) {
        let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
        let room_id = room_id!("!order:localhost");
        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let client = async |user, device| {
            let settings =
                EncryptionSettings { auto_enable_cross_signing: true, ..Default::default() };
            server
                .client_builder_for_crypto_end_to_end(user, device)
                .on_builder(|builder| builder.with_encryption_settings(settings))
                .build()
                .await
        };
        let alice = client(alice_id, device_id!("ALICEDEVICE")).await;
        let bob = client(bob_id, device_id!("BOBDEVICE")).await;
        server.exchange_e2ee_identities(&alice, &bob).await;
        let f = EventFactory::new().room(room_id).sender(alice_id);
        let members = || vec![f.member(alice_id).into_raw(), f.member(bob_id).into_raw()];
        server
            .mock_sync()
            .ok_and_run(&alice, |builder| {
                builder.add_joined_room(
                    JoinedRoomBuilder::new(room_id)
                        .add_state_event(f.create(alice_id, RoomVersionId::V1))
                        .add_state_event(f.room_encryption()),
                );
            })
            .await;
        server.mock_get_members().ok(members()).mount().await;
        server.mock_send_to_device().expect_any_access_token().ok().mount().await;
        server.mock_room_send().ok(event_id!("$sent")).mock_once().mount().await;
        let room = alice.get_room(room_id).unwrap();
        let encryption = alice.encryption();
        encryption.request_user_identity(bob_id).await.unwrap().unwrap().verify().await.unwrap();
        encryption.request_user_identity(bob_id).await.unwrap();
        // What a send asks for is all here: the next one only checks.
        room.send(RoomMessageEventContent::text_plain("before")).await.unwrap();

        let anew = client(bob_id, device_id!("BOBANEW")).await;
        anew.encryption().bootstrap_cross_signing(None).await.unwrap();
        server.mock_sync().ok_and_run(&anew, |_| {}).await;
        alice.locks().room_key_stamps.lock().unwrap().clear();
        (server, alice, room)
    }

    /// Alice learns that Bob has another identity.
    async fn learn_of_bob(alice: &Client) -> UserIdentity {
        let bob = alice.encryption().request_user_identity(user_id!("@bob:localhost")).await;
        let bob = bob.unwrap().unwrap();
        assert!(bob.was_replaced_after_verification());
        bob
    }

    /// Changed for Dirac: an identity found replaced right after the check
    /// asked about it is still a change since the check began.
    #[tokio::test]
    async fn test_an_identity_replaced_during_the_check_is_noticed() {
        let (_server, alice, room) = alice_before_she_learns_of_bob().await;
        let sending = {
            let _saves = alice.base_client().state_store_lock().lock().await;
            let sending = tokio::spawn(async move {
                room.send(RoomMessageEventContent::text_plain("after")).await.map(|_| ())
            });
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!sending.is_finished());
            learn_of_bob(&alice).await;
            sending
        };
        let error = sending.await.unwrap().unwrap_err();
        let crate::Error::OlmError(error) = error else { panic!("it went out: {error}") };
        assert!(matches!(
            *error,
            OlmError::SessionRecipientCollectionError(
                SessionRecipientCollectionError::VerifiedUserChangedIdentity(users)
            ) if users == [user_id!("@bob:localhost")]
        ));
    }

    /// Changed for Dirac: a message edited while the room was checked for it,
    /// and then held, goes out as edited: it never left before.
    #[tokio::test]
    async fn test_an_edit_during_the_check_goes_into_a_message_that_is_held() {
        let (server, alice, room) = alice_before_she_learns_of_bob().await;
        let text = |text: &str| RoomMessageEventContent::text_plain(text);
        let store = alice.state_store();
        let (handle, bob) = {
            let _saves = alice.base_client().state_store_lock().lock().await;
            let handle = room.send_queue().send(text("first").into()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            let edited = Raw::new(&text("edited")).unwrap().cast_unchecked();
            assert!(handle.edit_raw(edited, "m.room.message".to_owned()).await.unwrap());
            let waiting = store.load_dependent_queued_requests(room.room_id()).await.unwrap();
            assert_eq!(waiting.len(), 1, "it is being checked");
            (handle, learn_of_bob(&alice).await)
        };
        let mut held = None;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let queued = store.load_send_queue_requests(room.room_id()).await.unwrap();
            let waiting = store.load_dependent_queued_requests(room.room_id()).await.unwrap();
            if queued[0].is_wedged() && waiting.is_empty() {
                held = queued.into_iter().next();
                break;
            }
        }
        let held = held.expect("the edit should not wait for the message");
        assert!(matches!(held.error, Some(QueueWedgeError::IdentityViolations { .. })));
        let content = held.as_event().unwrap().raw().0.json().get();
        assert!(content.contains("edited") && !content.contains("first"), "{content}");

        server.mock_room_send().ok(event_id!("$held")).mock_once().mount().await;
        bob.withdraw_verification().await.unwrap();
        handle.unwedge().await.unwrap();
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if store.load_send_queue_requests(room.room_id()).await.unwrap().is_empty() {
                return;
            }
        }
        panic!("it was not sent");
    }

    /// Changed for Dirac: a held message that may have left in an earlier run
    /// goes with what an edit says, never with what it said first, and the edit
    /// follows it: the homeserver may have the first already. Deleted, it takes
    /// the edit with it.
    #[tokio::test]
    async fn test_an_edit_of_a_held_message_from_an_earlier_run_follows_it_too() {
        for deleted in [false, true] {
            let (server, alice, room) = alice_before_she_learns_of_bob().await;
            let bob = learn_of_bob(&alice).await;
            let text = |text: &str| RoomMessageEventContent::text_plain(text);
            let store = alice.state_store();
            store
                .save_send_queue_request(
                    room.room_id(),
                    TransactionId::new(),
                    MilliSecondsSinceUnixEpoch::now(),
                    SerializableEventContent::new(&text("first").into()).unwrap().into(),
                    0,
                )
                .await
                .unwrap();
            alice.send_queue().respawn_tasks_for_rooms_with_unsent_requests().await;
            let queued = async || store.load_send_queue_requests(room.room_id()).await.unwrap();
            let waiting =
                async || store.load_dependent_queued_requests(room.room_id()).await.unwrap();
            let is_held = async || {
                for _ in 0..100 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if queued().await[0].is_wedged() {
                        return;
                    }
                }
                panic!("it is not held");
            };
            is_held().await;

            let (mut echoes, _) = room.send_queue().subscribe().await.unwrap();
            let LocalEchoContent::Event { send_handle, .. } = echoes.remove(0).content else {
                panic!("it is an event");
            };
            let edited = Raw::new(&text("edited")).unwrap().cast_unchecked();
            assert!(send_handle.edit_raw(edited, "m.room.message".to_owned()).await.unwrap());
            is_held().await;
            let content = queued().await[0].as_event().unwrap().raw().0.json().get().to_owned();
            assert!(content.contains("edited") && !content.contains("first"), "{content}");
            assert_eq!(waiting().await.len(), 1);

            if deleted {
                assert!(send_handle.abort().await.unwrap());
                assert!(queued().await.is_empty() && waiting().await.is_empty());
                continue;
            }
            let first = EventFactory::new()
                .room(room.room_id())
                .sender(user_id!("@alice:localhost"))
                .text_msg("first")
                .event_id(event_id!("$held"))
                .into_event();
            server.mock_room_event().expect_any_access_token().ok(first).mount().await;
            server.mock_room_send().ok(event_id!("$held")).expect(2).mount().await;
            bob.withdraw_verification().await.unwrap();
            send_handle.unwedge().await.unwrap();
            for _ in 0..100 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if queued().await.is_empty() && waiting().await.is_empty() {
                    break;
                }
            }
            assert!(queued().await.is_empty() && waiting().await.is_empty());
        }
    }

    /// Changed for Dirac: an event counts as one that may have left from the
    /// moment its guard lets it go, also when it is refused afterwards.
    #[test]
    fn test_an_event_let_go_once_may_have_left() {
        let dispatched = Arc::new(AtomicBool::new(false));
        let lets_go = Arc::new(AtomicBool::new(false));
        let guard: DispatchGuard = Arc::new({
            let lets_go = lets_go.clone();
            move || lets_go.load(Ordering::SeqCst).then(DispatchTicket::uncounted)
        });
        let guard = noting_dispatch(Some(guard), &dispatched).unwrap();
        for (goes, may_have_left) in [(false, false), (true, true), (false, true)] {
            lets_go.store(goes, Ordering::SeqCst);
            assert_eq!(guard().is_some(), goes);
            assert_eq!(dispatched.load(Ordering::SeqCst), may_have_left);
        }

        // Without a guard nothing holds it back.
        let dispatched = Arc::new(AtomicBool::new(false));
        assert!(noting_dispatch(None, &dispatched).is_none());
        assert!(dispatched.load(Ordering::SeqCst));
    }

    /// Changed for Dirac: what verifies somebody whose identity was replaced
    /// reaches them, and nothing else does.
    #[test]
    fn test_only_a_verification_continues_one() {
        let is = |event_type: &str, content: Value| {
            let content = Raw::new(&content).unwrap().cast_unchecked();
            continues_verification(event_type, &content)
        };
        assert!(is("m.room.message", json!({ "msgtype": "m.key.verification.request" })));
        for step in ["ready", "start", "accept", "key", "mac", "done", "cancel"] {
            assert!(is(&format!("m.key.verification.{step}"), json!({})), "{step}");
        }
        assert!(!is("m.room.message", json!({ "msgtype": "m.text", "body": "hello" })));
        assert!(!is("m.room.message", json!({})));
        assert!(!is("m.sticker", json!({ "msgtype": "m.key.verification.request" })));
        assert!(!is("m.key.verification", json!({})));
    }
}
