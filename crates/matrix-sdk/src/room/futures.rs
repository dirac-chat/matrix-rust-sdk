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
use std::{future::IntoFuture, time::Duration};

use eyeball::SharedObservable;
use matrix_sdk_base::{deserialized_responses::EncryptionInfo, store::LocalMediaStatus};
use matrix_sdk_common::boxed_into_future;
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
    api::client::{
        delayed_events::send_delayed_event, message::send_message_event, state::send_state_event,
    },
    assign,
    events::{AnyMessageLikeEventContent, AnyStateEventContent, MessageLikeEventContent},
    serde::Raw,
};
use tracing::{Instrument, Span, info, trace};

use super::Room;
use crate::{
    Result, TransmissionProgress,
    attachment::AttachmentConfig,
    config::RequestConfig,
    utils::{IntoRawMessageLikeEventContent, IntoRawStateEventContent},
};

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
        } = self;

        let fut = async move {
            let PreparedMessageLikeEvent { txn_id, event_type, content, encryption_info, plain } =
                prepare_message_like_event(room, event_type, content, transaction_id, local_media)
                    .await?;
            let (request_config, guard) = plain_dispatch(room, plain, request_config)?;

            let request = send_message_event::v3::Request::new_raw(
                room.room_id().to_owned(),
                txn_id,
                event_type.into(),
                content,
            );
            #[cfg(feature = "unstable-msc4354")]
            let request = assign!(request, { sticky_duration_ms: sticky_duration });

            let response = room
                .client
                .send(request)
                .with_request_config(request_config)
                .with_dispatch_guard(guard)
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
                },
            delay,
        } = self;

        let fut = async move {
            let PreparedMessageLikeEvent { txn_id, event_type, content, encryption_info: _, plain } =
                prepare_message_like_event(room, event_type, content, transaction_id, local_media)
                    .await?;
            let (request_config, guard) = plain_dispatch(room, plain, request_config)?;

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

            let response = room
                .client
                .send(request)
                .with_request_config(request_config)
                .with_dispatch_guard(guard)
                .await?;

            info!(delay_id = response.delay_id, "Scheduled delayed event in room");

            Ok(response)
        };

        Box::pin(fut.instrument(tracing_span))
    }
}

/// A message-like event that is ready to be handed to the homeserver.
struct PreparedMessageLikeEvent<'a> {
    txn_id: OwnedTransactionId,
    /// The type to send, `m.room.encrypted` if the content was encrypted.
    event_type: &'a str,
    content: Raw<AnyMessageLikeEventContent>,
    /// The encryption info, if the content was encrypted.
    encryption_info: Option<EncryptionInfo>,
    /// Changed for Dirac: whether it goes in plaintext because the room is
    /// not encrypted (see [`plain_dispatch`]).
    plain: bool,
}

/// Changed for Dirac: right before a message-like event goes in plaintext to
/// a room that is not encrypted, checks once more that nothing forbids it
/// now (see [`Room::check_plain_dispatch`]), and sends it once: never again
/// after a transient error or a token refresh, since the room may turn
/// encryption on meanwhile; the caller decides again before it tries again.
fn plain_dispatch(
    room: &Room,
    plain: bool,
    request_config: Option<RequestConfig>,
) -> Result<(Option<RequestConfig>, Option<crate::http_client::DispatchGuard>)> {
    if !plain {
        return Ok((request_config, None));
    }
    room.check_plain_dispatch()?;
    Ok((
        Some(request_config.unwrap_or_else(|| room.client.request_config()).no_replay()),
        // Checked once more by the transport, right before the body goes.
        Some(room.plain_dispatch_guard()),
    ))
}

/// The steps shared by every way of sending a message-like event: check that
/// the room is joined, pick a transaction ID, and encrypt the content if the
/// room is encrypted.
#[cfg_attr(not(feature = "e2e-encryption"), allow(unused_mut, clippy::unused_async))]
async fn prepare_message_like_event<'a>(
    room: &Room,
    mut event_type: &'a str,
    mut content: Raw<AnyMessageLikeEventContent>,
    transaction_id: Option<OwnedTransactionId>,
    local_media: LocalMediaStatus,
) -> Result<PreparedMessageLikeEvent<'a>> {
    room.ensure_room_joined()?;

    let txn_id = transaction_id.unwrap_or_else(TransactionId::new);
    Span::current().record("transaction_id", tracing::field::debug(&txn_id));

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

    // Changed for Dirac: decided for this event alone (see
    // `Room::encryption_state_for_sending`).
    #[cfg(feature = "e2e-encryption")]
    if room.encryption_state_for_sending().await? != super::SendingEncryption::ConfirmedPlain {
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

            ensure_room_encryption_ready(room).await?;

            let olm = room.client.olm_machine().await;
            let olm = olm.as_ref().expect("Olm machine wasn't started");

            let result = olm.encrypt_room_event_raw(room.room_id(), event_type, &content).await?;
            content = result.content.cast();
            encryption_info = Some(result.encryption_info);
            event_type = "m.room.encrypted";
        }
    } else {
        Span::current().record("is_room_encrypted", false);
        trace!("Sending plaintext event because the room is NOT encrypted.");
        plain = true;
    }

    Ok(PreparedMessageLikeEvent { txn_id, event_type, content, encryption_info, plain })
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

        ensure_room_encryption_ready(room).await?;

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

/// Ensures the room is ready for encrypted events to be sent.
///
/// Changed for Dirac: also used by verification requests, see
/// `VerificationRequest::send_unless_ended()`.
#[cfg(feature = "e2e-encryption")]
pub(crate) async fn ensure_room_encryption_ready(room: &Room) -> Result<()> {
    // Changed for Dirac: one at a time per room, each doing all of it (see
    // `ClientLocks::room_encryption_ready_locks`). After a preparation,
    // every step finds its work done unless something changed since.
    let _ready = room.client.room_encryption_ready_lock(room.room_id()).await;

    let olm = room.client.olm_machine().await.clone();
    let olm = olm.as_ref().expect("Olm machine wasn't started");

    // Changed for Dirac: when nothing the last check went by has changed
    // since (see `KeyStamp`), its result stands: the room key it shared is
    // the one to use, and the members, their devices and the room are
    // neither read nor asked about again. Anything that changed makes the
    // whole check run again.
    //
    // A member list a sync gap left incomplete is loaded again first: if the
    // reload finds the same members, it changes nothing the check went by.
    let stamp = room.client.locks().room_key_stamps.lock().unwrap().remove(room.room_id());
    if let Some(stamp) = stamp {
        if !room.are_members_synced() {
            room.sync_members().await?;
        }
        if stamp.stands(room, olm).await {
            room.client
                .locks()
                .room_key_stamps
                .lock()
                .unwrap()
                .insert(room.room_id().to_owned(), stamp);
            return Ok(());
        }
    }

    // Changed for Dirac: from now on the room's state epoch moves on only
    // for a change of who is joined or invited, so that a stamp left below
    // survives syncs that bring the same members again.
    room.watch_state_epoch();

    if !room.are_members_synced() {
        room.sync_members().await?;
    }

    // Query keys in case we don't have them for newly synced members.
    //
    // Note we do it all the time, because we might have sync'd members before
    // sending a message (so didn't enter the above branch), but could have not
    // query their keys ever.
    room.query_keys_for_untracked_or_dirty_users().await?;

    // Changed for Dirac: what the recipients are collected from, as it is
    // before they are; a change while they are invalidates the stamp.
    let before = (room.state_epoch(), olm.recipients_epoch(), room.are_members_synced());

    room.preshare_room_key().await?;

    if before == (room.state_epoch(), olm.recipients_epoch(), true)
        && let Some(session_id) = olm.usable_room_key(room.room_id()).await
    {
        room.client.locks().room_key_stamps.lock().unwrap().insert(
            room.room_id().to_owned(),
            KeyStamp { state_epoch: before.0, recipients_epoch: before.1, session_id },
        );
    }

    Ok(())
}

/// Changed for Dirac: what a check of a room before an encrypted event went
/// by, see `ensure_room_encryption_ready()`: the room's members, history
/// visibility and encryption state (`Room::state_epoch()`), what was known
/// of their devices and identities (`OlmMachine::recipients_epoch()`), and
/// the room key it left shared. The room's member list must also still be
/// complete (no gap in the sync since it was loaded).
#[cfg(feature = "e2e-encryption")]
#[derive(Clone, Debug)]
pub(crate) struct KeyStamp {
    state_epoch: u64,
    recipients_epoch: u64,
    session_id: String,
}

#[cfg(feature = "e2e-encryption")]
impl KeyStamp {
    /// Whether nothing the check went by changed since.
    pub(crate) async fn stands(&self, room: &Room, olm: &matrix_sdk_base::crypto::OlmMachine) -> bool {
        room.are_members_synced()
            && self.state_epoch == room.state_epoch()
            && self.recipients_epoch == olm.recipients_epoch()
            && olm.usable_room_key(room.room_id()).await.as_deref() == Some(&*self.session_id)
    }
}

/// Changed for Dirac, for tests: whether the next encrypted event of the room
/// can go out on the last check's result, without checking again.
#[cfg(all(feature = "e2e-encryption", feature = "testing"))]
pub(crate) async fn encryption_ready_unchanged(room: &Room) -> bool {
    let olm = room.client.olm_machine().await.clone();
    let Some(olm) = olm.as_ref() else { return false };
    let stamp = room.client.locks().room_key_stamps.lock().unwrap().get(room.room_id()).cloned();
    match stamp {
        Some(stamp) => stamp.stands(room, olm).await,
        None => false,
    }
}
