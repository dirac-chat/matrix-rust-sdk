// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2020 The Matrix.org Foundation C.I.C.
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

use std::{ops::Add, sync::Arc, time::Duration};

use as_variant::as_variant;
use eyeball::{ObservableWriteGuard, SharedObservable, WeakObservable};
use futures_core::Stream;
use futures_util::StreamExt;
#[cfg(feature = "qrcode")]
use matrix_sdk_qrcode::QrVerificationData;
use ruma::{
    DeviceId, MilliSecondsSinceUnixEpoch, OwnedDeviceId, OwnedUserId, RoomId, TransactionId,
    UserId,
    events::{
        AnyMessageLikeEventContent, AnyToDeviceEventContent,
        key::verification::{
            VerificationMethod,
            cancel::CancelCode,
            ready::{KeyVerificationReadyEventContent, ToDeviceKeyVerificationReadyEventContent},
            request::ToDeviceKeyVerificationRequestEventContent,
            start::StartMethod,
        },
        relation::Reference,
        room::message::KeyVerificationRequestEventContent,
    },
    time::Instant,
    to_device::DeviceIdOrAllDevices,
};
use tracing::{debug, info, instrument, trace, warn};

#[cfg(feature = "qrcode")]
use super::qrcode::{QrVerification, QrVerificationState, ScanError};
use super::{
    CancelInfo, Cancelled, FlowId, Verification, VerificationStore,
    cache::VerificationCache,
    event_enums::{
        CancelContent, DoneContent, OutgoingContent, ReadyContent, RequestContent, StartContent,
    },
};
use crate::{
    CryptoStoreError, DeviceData, Sas,
    olm::StaticAccountData,
    types::requests::{OutgoingVerificationRequest, RoomMessageRequest, ToDeviceRequest},
};

const SUPPORTED_METHODS: &[VerificationMethod] = &[
    VerificationMethod::SasV1,
    #[cfg(feature = "qrcode")]
    VerificationMethod::QrCodeShowV1,
    VerificationMethod::ReciprocateV1,
];

const VERIFICATION_TIMEOUT: Duration = Duration::from_secs(60 * 10);

/// An Enum describing the state the verification request is in.
#[derive(Debug, Clone)]
pub enum VerificationRequestState {
    /// The verification request has been newly created by us.
    Created {
        /// The verification methods supported by us.
        our_methods: Vec<VerificationMethod>,
    },
    /// The verification request was received from the other party.
    Requested {
        /// The verification methods supported by the sender.
        their_methods: Vec<VerificationMethod>,

        /// The device data of the device that responded to the verification
        /// request.
        other_device_data: DeviceData,
    },
    /// The verification request is ready to start a verification flow.
    Ready {
        /// The verification methods supported by the other side.
        their_methods: Vec<VerificationMethod>,

        /// The verification methods supported by the us.
        our_methods: Vec<VerificationMethod>,

        /// The device data of the device that responded to the verification
        /// request.
        other_device_data: DeviceData,
    },
    /// The verification request has transitioned into a concrete verification
    /// flow. For example it transitioned into the emoji based SAS verification.
    Transitioned {
        /// The concrete [`Verification`] object the verification request
        /// transitioned into.
        verification: Verification,

        /// The device data of the device that responded to the verification
        /// request.
        other_device_data: DeviceData,
    },
    /// The verification flow that was started with this request has finished.
    Done,
    /// The verification process has been cancelled.
    Cancelled(CancelInfo),
}

impl From<&InnerRequest> for VerificationRequestState {
    fn from(value: &InnerRequest) -> Self {
        match value {
            InnerRequest::Created(s) => {
                Self::Created { our_methods: s.state.our_methods.to_owned() }
            }
            InnerRequest::Requested(s) => Self::Requested {
                their_methods: s.state.their_methods.to_owned(),
                other_device_data: s.state.other_device_data.to_owned(),
            },
            InnerRequest::Ready(s) => Self::Ready {
                their_methods: s.state.their_methods.to_owned(),
                our_methods: s.state.our_methods.to_owned(),
                other_device_data: s.state.other_device_data.to_owned(),
            },
            InnerRequest::Transitioned(s) => Self::Transitioned {
                verification: s.state.verification.to_owned(),
                other_device_data: s.state.other_device_data.to_owned(),
            },
            InnerRequest::Passive(_) => {
                Self::Cancelled(Cancelled::new(true, CancelCode::Accepted).into())
            }
            InnerRequest::Done(_) => Self::Done,
            InnerRequest::Cancelled(s) => Self::Cancelled(s.state.to_owned().into()),
        }
    }
}

/// An object controlling key verification requests.
///
/// Interactive verification flows usually start with a verification request,
/// this object lets you send and reply to such a verification request.
///
/// After the initial handshake the verification flow transitions into one of
/// the verification methods.
#[derive(Clone, Debug)]
pub struct VerificationRequest {
    verification_cache: VerificationCache,
    account: StaticAccountData,
    flow_id: Arc<FlowId>,
    other_user_id: OwnedUserId,
    inner: SharedObservable<InnerRequest>,
    creation_time: Arc<Instant>,
    /// Changed for Dirac: when the request was sent, as its event says.
    sent_at: Option<MilliSecondsSinceUnixEpoch>,
    we_started: bool,
    recipient_devices: Arc<Vec<OwnedDeviceId>>,
}

/// A handle to a request so child verification flows can cancel the request.
///
/// A verification flow can branch off into different types of verification
/// flows after the initial request handshake is done.
///
/// Cancelling a QR code verification should also cancel the request. This
/// `RequestHandle` allows the QR code verification object to cancel the parent
/// `VerificationRequest` object.
#[derive(Debug, Clone)]
pub(crate) struct RequestHandle {
    inner: WeakObservable<InnerRequest>,
}

impl RequestHandle {
    pub fn cancel_with_code(&self, cancel_code: &CancelCode) {
        if let Some(observable) = self.inner.upgrade() {
            let mut guard = observable.write();

            if let Some(updated) = guard.cancel(true, cancel_code) {
                ObservableWriteGuard::set(&mut guard, updated);
            }
        }
    }
}

impl From<SharedObservable<InnerRequest>> for RequestHandle {
    fn from(inner: SharedObservable<InnerRequest>) -> Self {
        let inner = inner.downgrade();

        Self { inner }
    }
}

impl VerificationRequest {
    pub(crate) fn new(
        cache: VerificationCache,
        store: VerificationStore,
        flow_id: FlowId,
        other_user: &UserId,
        recipient_devices: Vec<OwnedDeviceId>,
        methods: Option<Vec<VerificationMethod>>,
    ) -> Self {
        let account = store.account.clone();
        let inner = SharedObservable::new(InnerRequest::Created(RequestState::new(
            cache.clone(),
            store,
            other_user,
            &flow_id,
            methods,
        )));

        Self {
            account,
            verification_cache: cache,
            flow_id: flow_id.into(),
            inner,
            other_user_id: other_user.into(),
            creation_time: Instant::now().into(),
            sent_at: Some(MilliSecondsSinceUnixEpoch::now()),
            we_started: true,
            recipient_devices: recipient_devices.into(),
        }
    }

    /// Create an event content that can be sent as a to-device event to request
    /// verification from the other side. This should be used only for
    /// self-verifications and it should be sent to the specific device that we
    /// want to verify.
    pub(crate) fn request_to_device(&self) -> ToDeviceRequest {
        let inner = self.inner.read();

        let methods = if let InnerRequest::Created(c) = &*inner {
            c.state.our_methods.clone()
        } else {
            SUPPORTED_METHODS.to_vec()
        };

        let content = ToDeviceKeyVerificationRequestEventContent::new(
            self.account.device_id.clone(),
            self.flow_id().as_str().into(),
            methods,
            MilliSecondsSinceUnixEpoch::now(),
        );

        ToDeviceRequest::for_recipients(
            self.other_user(),
            self.recipient_devices.to_vec(),
            &AnyToDeviceEventContent::KeyVerificationRequest(content),
            TransactionId::new(),
        )
    }

    /// Create an event content that can be sent as a room event to request
    /// verification from the other side. This should be used only for
    /// verifications of other users and it should be sent to a room we consider
    /// to be a DM with the other user.
    pub fn request(
        own_user_id: &UserId,
        own_device_id: &DeviceId,
        other_user_id: &UserId,
        methods: Option<Vec<VerificationMethod>>,
    ) -> KeyVerificationRequestEventContent {
        KeyVerificationRequestEventContent::new(
            format!(
                "{own_user_id} is requesting to verify your key, but your client does not \
                support in-chat key verification. You will need to use legacy \
                key verification to verify keys."
            ),
            methods.unwrap_or_else(|| SUPPORTED_METHODS.to_vec()),
            own_device_id.into(),
            other_user_id.to_owned(),
        )
    }

    /// Our own user id.
    pub fn own_user_id(&self) -> &UserId {
        &self.account.user_id
    }

    /// The id of the other user that is participating in this verification
    /// request.
    pub fn other_user(&self) -> &UserId {
        &self.other_user_id
    }

    /// The id of the other device that is participating in this verification.
    pub fn other_device_id(&self) -> Option<OwnedDeviceId> {
        match &*self.inner.read() {
            InnerRequest::Requested(r) => Some(r.state.other_device_data.device_id().to_owned()),
            InnerRequest::Ready(r) => Some(r.state.other_device_data.device_id().to_owned()),
            InnerRequest::Transitioned(r) => {
                Some(r.state.ready.other_device_data.device_id().to_owned())
            }
            InnerRequest::Created(_)
            | InnerRequest::Passive(_)
            | InnerRequest::Done(_)
            | InnerRequest::Cancelled(_) => None,
        }
    }

    /// Get the room id if the verification is happening inside a room.
    pub fn room_id(&self) -> Option<&RoomId> {
        match self.flow_id.as_ref() {
            FlowId::ToDevice(_) => None,
            FlowId::InRoom(r, _) => Some(r),
        }
    }

    /// Get info about the cancellation if the verification request has been
    /// cancelled.
    pub fn cancel_info(&self) -> Option<CancelInfo> {
        as_variant!(&*self.inner.read(), InnerRequest::Cancelled(c) => {
            c.state.clone().into()
        })
    }

    /// Has the verification request been answered by another device.
    pub fn is_passive(&self) -> bool {
        matches!(*self.inner.read(), InnerRequest::Passive(_))
    }

    /// Is the verification request ready to start a verification flow.
    pub fn is_ready(&self) -> bool {
        matches!(*self.inner.read(), InnerRequest::Ready(_))
    }

    /// Has the verification flow timed out.
    pub fn timed_out(&self) -> bool {
        self.creation_time.elapsed() > VERIFICATION_TIMEOUT
    }

    /// Get the time left before the verification flow will time out, without
    /// further action.
    pub fn time_remaining(&self) -> Duration {
        self.creation_time
            .add(VERIFICATION_TIMEOUT)
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::from_secs(0))
    }

    /// Get the supported verification methods of the other side.
    ///
    /// Will be present only if the other side requested the verification or if
    /// we're in the ready state.
    pub fn their_supported_methods(&self) -> Option<Vec<VerificationMethod>> {
        match &*self.inner.read() {
            InnerRequest::Requested(r) => Some(r.state.their_methods.clone()),
            InnerRequest::Ready(r) => Some(r.state.their_methods.clone()),
            InnerRequest::Transitioned(r) => Some(r.state.ready.their_methods.clone()),
            InnerRequest::Created(_)
            | InnerRequest::Passive(_)
            | InnerRequest::Done(_)
            | InnerRequest::Cancelled(_) => None,
        }
    }

    /// Get our own supported verification methods that we advertised.
    ///
    /// Will be present only we requested the verification or if we're in the
    /// ready state.
    pub fn our_supported_methods(&self) -> Option<Vec<VerificationMethod>> {
        match &*self.inner.read() {
            InnerRequest::Created(r) => Some(r.state.our_methods.clone()),
            InnerRequest::Ready(r) => Some(r.state.our_methods.clone()),
            InnerRequest::Transitioned(r) => Some(r.state.ready.our_methods.clone()),
            InnerRequest::Requested(_)
            | InnerRequest::Passive(_)
            | InnerRequest::Done(_)
            | InnerRequest::Cancelled(_) => None,
        }
    }

    /// Get the unique ID of this verification request
    pub fn flow_id(&self) -> &FlowId {
        &self.flow_id
    }

    /// Is this a verification that is verifying one of our own devices
    pub fn is_self_verification(&self) -> bool {
        self.account.user_id == self.other_user()
    }

    /// Did we initiate the verification request
    pub fn we_started(&self) -> bool {
        self.we_started
    }

    /// Has the verification flow that was started with this request finished.
    pub fn is_done(&self) -> bool {
        matches!(*self.inner.read(), InnerRequest::Done(_))
    }

    /// Has the verification flow that was started with this request been
    /// cancelled.
    pub fn is_cancelled(&self) -> bool {
        matches!(*self.inner.read(), InnerRequest::Cancelled(_))
    }

    /// Generate a QR code that can be used by another client to start a QR code
    /// based verification.
    #[cfg(feature = "qrcode")]
    pub async fn generate_qr_code(&self) -> Result<Option<QrVerification>, CryptoStoreError> {
        let inner = self.inner.get();

        let ret = if let Some((state, verification)) =
            inner.generate_qr_code(self.we_started, self.inner.clone().into()).await?
        {
            self.show_code(state, verification)
        } else {
            None
        };

        Ok(ret)
    }

    /// Changed for Dirac: shows a code made for this request. The request may
    /// have moved on while the code was made, to an end or to a method the
    /// other side chose: it is checked again under the lock that shows the
    /// code, and the code is neither kept nor shown when it did. The code is
    /// kept once the lock is released: keeping it may cancel the request, see
    /// [`VerificationCache::insert()`].
    #[cfg(feature = "qrcode")]
    fn show_code(
        &self,
        state: RequestState<Transitioned>,
        verification: QrVerification,
    ) -> Option<QrVerification> {
        let mut guard = self.inner.write();
        if !guard.open_to_our_method() {
            return None;
        }
        ObservableWriteGuard::set(&mut guard, InnerRequest::Transitioned(state));
        drop(guard);
        self.verification_cache.insert_qr(verification.clone());

        Some(verification)
    }

    /// Start a QR code verification by providing a scanned QR code for this
    /// verification flow.
    ///
    /// Returns a `ScanError` if the QR code isn't valid, `None` if the
    /// verification request isn't in the ready state or we don't support QR
    /// code verification, otherwise a newly created `QrVerification` object
    /// which will be used for the remainder of the verification flow.
    #[cfg(feature = "qrcode")]
    pub async fn scan_qr_code(
        &self,
        data: QrVerificationData,
    ) -> Result<Option<QrVerification>, ScanError> {
        let inner = self.inner.read().to_owned();

        let (new_state, qr_verification) = match inner {
            InnerRequest::Ready(r) => {
                scan_qr_code(data, &r, &r.state, self.we_started, self.inner.to_owned().into())
                    .await?
            }
            // Changed for Dirac: only in place of a code that we show and
            // nobody scanned yet.
            InnerRequest::Transitioned(r) if r.open_to_another_method() => {
                scan_qr_code(
                    data,
                    &r,
                    &r.state.ready,
                    self.we_started,
                    self.inner.to_owned().into(),
                )
                .await?
            }
            _ => return Ok(None),
        };

        Ok(self.commit_scan(new_state, qr_verification))
    }

    /// Changed for Dirac: takes up a scanned code. The request may have moved
    /// on while the code was read, to a cancel or to a method the other side
    /// chose: it is checked again under the lock that commits the scan, and
    /// nothing is kept when it did. The scan is kept once the lock is
    /// released: keeping it may cancel the request, see
    /// [`VerificationCache::insert()`].
    #[cfg(feature = "qrcode")]
    fn commit_scan(
        &self,
        new_state: RequestState<Transitioned>,
        qr_verification: QrVerification,
    ) -> Option<QrVerification> {
        let mut guard = self.inner.write();
        if !guard.open_to_our_method() {
            return None;
        }
        ObservableWriteGuard::set(&mut guard, InnerRequest::Transitioned(new_state));
        drop(guard);

        // We may have previously started our own QR verification (e.g. two
        // devices displaying QR code at the same time), so we need to replace
        // it with the newly scanned code.
        if self
            .verification_cache
            .get_qr(qr_verification.other_user_id(), qr_verification.flow_id().as_str())
            .is_some()
        {
            self.verification_cache.replace_qr(qr_verification.clone());
        } else {
            self.verification_cache.insert_qr(qr_verification.clone());
        }

        Some(qr_verification)
    }

    pub(crate) fn from_request(
        cache: VerificationCache,
        store: VerificationStore,
        sender: &UserId,
        flow_id: FlowId,
        content: &RequestContent<'_>,
        device_data: DeviceData,
    ) -> Self {
        let account = store.account.clone();

        Self {
            verification_cache: cache.clone(),
            inner: SharedObservable::new(InnerRequest::Requested(
                RequestState::from_request_event(
                    cache,
                    store,
                    sender,
                    &flow_id,
                    content,
                    device_data,
                ),
            )),
            account,
            other_user_id: sender.into(),
            flow_id: flow_id.into(),
            we_started: false,
            creation_time: Instant::now().into(),
            sent_at: None,
            recipient_devices: vec![].into(),
        }
    }

    /// Changed for Dirac: records when the other side sent the request.
    pub(crate) fn sent(mut self, at: Option<MilliSecondsSinceUnixEpoch>) -> Self {
        self.sent_at = at;
        self
    }

    /// Changed for Dirac: when the request was sent, as its event says: the
    /// time the sender's device wrote in a to-device request, or the time
    /// the homeserver took an in-room one. `None` if the event did not say.
    /// A request that arrived late, because it could be read only later,
    /// can be told apart from a newer one this way.
    pub fn sent_at(&self) -> Option<MilliSecondsSinceUnixEpoch> {
        self.sent_at
    }

    /// Accept the verification request signaling that our client supports the
    /// given verification methods.
    ///
    /// # Arguments
    ///
    /// - `methods` - The methods that we should advertise as supported by us.
    pub fn accept_with_methods(
        &self,
        methods: Vec<VerificationMethod>,
    ) -> Option<OutgoingVerificationRequest> {
        let mut guard = self.inner.write();
        let (updated, content) = guard.accept(methods)?;

        ObservableWriteGuard::set(&mut guard, updated);

        let request = match content {
            OutgoingContent::ToDevice(content) => ToDeviceRequest::with_id(
                self.other_user(),
                guard.other_device_id(),
                &content,
                TransactionId::new(),
            )
            .into(),
            OutgoingContent::Room(room_id, content) => {
                RoomMessageRequest { room_id, txn_id: TransactionId::new(), content }.into()
            }
        };

        Some(request)
    }

    /// Accept the verification request.
    ///
    /// This method will accept the request and signal that it supports the
    /// `m.sas.v1`, the `m.qr_code.show.v1`, and `m.reciprocate.v1` method.
    ///
    /// `m.qr_code.show.v1` will only be signaled if the `qrcode` feature is
    /// enabled. This feature is disabled by default. If it's enabled and QR
    /// code scanning should be supported or QR code showing shouldn't be
    /// supported the [`accept_with_methods()`] method should be used instead.
    ///
    /// [`accept_with_methods()`]: #method.accept_with_methods
    pub fn accept(&self) -> Option<OutgoingVerificationRequest> {
        self.accept_with_methods(SUPPORTED_METHODS.to_vec())
    }

    /// Changed for Dirac: note that another device of ours took the request
    /// up, or ended it, which the caller made sure of: a request in a room
    /// takes room events only from the user who asked, so it learns of
    /// neither by itself. A request still waiting for an answer, or one we
    /// accepted that the user who asked took up with that device instead,
    /// ends here as one sent to our devices does when the device that asked
    /// says another one answered: cancelled with [`CancelCode::Accepted`],
    /// by them. Nothing is sent, now or when it would have timed out, and it
    /// is no longer ongoing: another request from the same user is not
    /// cancelled with it. Returns whether it ended.
    ///
    /// The same holds for a request whose method has not begun with the user
    /// who asked: one showing a QR code of ours that nobody scanned ends with
    /// its code.
    pub fn answered_elsewhere(&self, device_id: &DeviceId) -> bool {
        let mut guard = self.inner.write();
        let (cancelled, method) = match &*guard {
            InnerRequest::Requested(s) => {
                (s.clone().into_canceled(false, &CancelCode::Accepted), None)
            }
            InnerRequest::Ready(s) => (s.clone().into_canceled(false, &CancelCode::Accepted), None),
            InnerRequest::Transitioned(s) if s.open_to_another_method() => (
                s.clone().into_canceled(false, &CancelCode::Accepted),
                Some(s.state.verification.clone()),
            ),
            _ => return false,
        };
        debug!(
            flow_id = self.flow_id().as_str(),
            device_id = device_id.as_str(),
            "Another device of ours took the verification request up, ending it here"
        );
        ObservableWriteGuard::set(&mut guard, InnerRequest::Cancelled(cancelled));
        drop(guard);

        #[cfg(feature = "qrcode")]
        if let Some(Verification::QrV1(qr)) = method {
            qr.end_unscanned(false, &CancelCode::Accepted);
        }
        #[cfg(not(feature = "qrcode"))]
        let _ = method;
        true
    }

    /// Cancel the verification request
    pub fn cancel(&self) -> Option<OutgoingVerificationRequest> {
        self.cancel_with_code(CancelCode::User)
    }

    /// Changed for Dirac: public, so that a verification found not to match
    /// can be cancelled with the code that says so.
    pub fn cancel_with_code(
        &self,
        cancel_code: CancelCode,
    ) -> Option<OutgoingVerificationRequest> {
        let mut guard = self.inner.write();

        let send_to_everyone = self.we_started() && matches!(*guard, InnerRequest::Created(_));
        let other_device = guard.other_device_id();
        // Changed for Dirac: a passive request ends here too, but another
        // device of ours is the one in the verification: nothing is sent.
        // Nor for one that had ended already, such as one another device of
        // ours took up: its cancel would end their verification.
        let was_passive = matches!(*guard, InnerRequest::Passive(_));
        let mut ended_here = false;

        debug!(
            other_user = self.other_user().as_str(),
            flow_id = self.flow_id().as_str(),
            "Cancelling verification request",
        );

        if let Some(updated) = guard.cancel(true, &cancel_code) {
            ObservableWriteGuard::set(&mut guard, updated);
            ended_here = true;
        }

        let content = as_variant!(&*guard, InnerRequest::Cancelled(c) => {
            c.state.as_content(self.flow_id())
        })
        .filter(|_| ended_here && !was_passive);

        let request = content.map(|c| match c {
            OutgoingContent::ToDevice(content) => {
                if send_to_everyone {
                    ToDeviceRequest::for_recipients(
                        self.other_user(),
                        self.recipient_devices.to_vec(),
                        &content,
                        TransactionId::new(),
                    )
                    .into()
                } else {
                    ToDeviceRequest::with_id(
                        self.other_user(),
                        other_device,
                        &content,
                        TransactionId::new(),
                    )
                    .into()
                }
            }
            OutgoingContent::Room(room_id, content) => {
                RoomMessageRequest { room_id, txn_id: TransactionId::new(), content }.into()
            }
        });

        drop(guard);

        if let Some(verification) =
            self.verification_cache.get(self.other_user(), self.flow_id().as_str())
        {
            match verification {
                Verification::SasV1(s) => s.cancel_with_code(cancel_code),
                #[cfg(feature = "qrcode")]
                Verification::QrV1(q) => q.cancel_with_code(cancel_code),
            };
        }

        request
    }

    pub(crate) fn cancel_if_timed_out(&self) -> Option<OutgoingVerificationRequest> {
        if self.is_cancelled() || self.is_done() {
            None
        } else if self.timed_out() {
            // Changed for Dirac: a passive request ends, sending nothing.
            let was_passive = self.is_passive();
            let request = self.cancel_with_code(CancelCode::Timeout);

            if was_passive {
                None
            } else {
                trace!(
                    other_user = self.other_user().as_str(),
                    flow_id = self.flow_id().as_str(),
                    "Timing a verification request out"
                );
                request
            }
        } else {
            None
        }
    }

    /// Create a key verification cancellation for devices that received the
    /// request but either shouldn't continue in the verification or didn't get
    /// notified that the other side cancelled.
    ///
    /// The spec states the following[1]: When Bob accepts or declines the
    /// verification on one of his devices (sending either an
    /// m.key.verification.ready or m.key.verification.cancel event), Alice will
    /// send an m.key.verification.cancel event to Bob’s other devices with a
    /// code of m.accepted in the case where Bob accepted the verification, or
    /// m.user in the case where Bob rejected the verification.
    ///
    /// Realistically sending the cancellation to Bob's other devices is only
    /// possible if Bob accepted the verification since we don't know the device
    /// id of Bob's device that rejected the verification.
    ///
    /// Thus, we're sending the cancellation to all devices that received the
    /// request in the rejection case.
    ///
    /// [1]: https://spec.matrix.org/unstable/client-server-api/#key-verification-framework
    pub(crate) fn cancel_for_other_devices(
        &self,
        code: CancelCode,
        filter_device: Option<&DeviceId>,
    ) -> Option<ToDeviceRequest> {
        let cancelled = Cancelled::new(true, code);
        let cancel_content = cancelled.as_content(self.flow_id());

        let OutgoingContent::ToDevice(c) = cancel_content else { return None };
        let recip_devices: Vec<OwnedDeviceId> = self
            .recipient_devices
            .iter()
            .filter(|&d| filter_device.is_none_or(|device| **d != *device))
            .cloned()
            .collect();

        if recip_devices.is_empty() && filter_device.is_some() {
            // We don't need to notify anyone if no recipients were present but
            // we did have a filter device, since this means that only a single
            // device received the `m.key.verification.request` and that device
            // accepted the request.
            return None;
        }

        let recipient = self.other_user();
        Some(ToDeviceRequest::for_recipients(recipient, recip_devices, &c, TransactionId::new()))
    }

    pub(crate) fn receive_ready(
        &self,
        sender: &UserId,
        content: &ReadyContent<'_>,
        from_device_data: DeviceData,
    ) {
        let mut guard = self.inner.write();

        match &*guard {
            InnerRequest::Created(s) => {
                let new_value =
                    InnerRequest::Ready(s.clone().into_ready(sender, content, from_device_data));
                ObservableWriteGuard::set(&mut guard, new_value);

                if let Some(request) =
                    self.cancel_for_other_devices(CancelCode::Accepted, Some(content.from_device()))
                {
                    self.verification_cache.add_verification_request(request.into());
                }
            }
            InnerRequest::Requested(s) => {
                if sender == self.own_user_id() && content.from_device() != self.account.device_id {
                    let new_value = InnerRequest::Passive(s.clone().into_passive(content));
                    ObservableWriteGuard::set(&mut guard, new_value);
                }
            }
            InnerRequest::Ready(_)
            | InnerRequest::Transitioned(_)
            | InnerRequest::Passive(_)
            | InnerRequest::Done(_)
            | InnerRequest::Cancelled(_) => {}
        }
    }

    pub(crate) async fn receive_start(
        &self,
        sender: &UserId,
        content: &StartContent<'_>,
    ) -> Result<(), CryptoStoreError> {
        let inner = self.inner.get();

        match &inner {
            InnerRequest::Created(_)
            | InnerRequest::Requested(_)
            | InnerRequest::Passive(_)
            | InnerRequest::Done(_)
            | InnerRequest::Cancelled(_) => {
                warn!(
                    ?sender,
                    device_id = content.from_device().as_str(),
                    "Received a key verification start event but we're not yet in the ready state"
                );
                Ok(())
            }
            InnerRequest::Ready(s) => {
                let s = s.clone();

                if let Some((new_state, keep)) = s
                    .receive_start(sender, content, self.we_started, self.inner.clone().into())
                    .await?
                {
                    self.take_start(new_state, keep);
                }

                Ok(())
            }
            InnerRequest::Transitioned(s) => {
                // This is the same as the `Ready` state. We need to support
                // this in the case someone tries QR code verification and
                // notices that they can't scan the QR code for one reason or
                // the other, in that case they are able to transition into the
                // emoji based SAS verification.
                //
                // In this case we're going to from one `Transitioned` state
                // into another.
                let s = s.clone();

                if let Some((new_state, keep)) = s
                    .receive_start(sender, content, self.we_started, self.inner.clone().into())
                    .await?
                {
                    self.take_start(new_state, keep);
                }

                Ok(())
            }
        }
    }

    /// Changed for Dirac: takes up the comparison a start the other side sent
    /// began. The request may have ended while the start was looked at: it is
    /// checked again under the lock that takes the comparison up, and nothing
    /// is kept when it did. The comparison is kept once the lock is released:
    /// keeping it may cancel the request, see [`VerificationCache::insert()`].
    fn take_start(&self, new_state: RequestState<Transitioned>, keep: KeepSas) {
        let mut guard = self.inner.write();
        if !matches!(*guard, InnerRequest::Ready(_) | InnerRequest::Transitioned(_)) {
            debug!(
                flow_id = self.flow_id().as_str(),
                "The verification request ended while a start was looked at, ignoring it"
            );
            return;
        }
        let verification = new_state.state.verification.clone();
        ObservableWriteGuard::set(&mut guard, InnerRequest::Transitioned(new_state));
        drop(guard);

        match keep {
            KeepSas::Insert => self.verification_cache.insert(verification),
            KeepSas::Replace => self.verification_cache.replace(verification),
        }
    }

    pub(crate) fn receive_done(&self, sender: &UserId, content: &DoneContent<'_>) {
        if sender == self.other_user() {
            trace!(
                other_user = ?self.other_user(),
                flow_id = self.flow_id().as_str(),
                "Marking a verification request as done"
            );

            let mut guard = self.inner.write();
            if let Some(updated) = guard.receive_done(content) {
                ObservableWriteGuard::set(&mut guard, updated);
            }
        }
    }

    pub(crate) fn receive_cancel(&self, sender: &UserId, content: &CancelContent<'_>) {
        if sender != self.other_user() {
            return;
        }

        trace!(
            ?sender,
            code = content.cancel_code().as_str(),
            "Cancelling a verification request, other user has cancelled"
        );
        let mut guard = self.inner.write();
        if let Some(updated) = guard.cancel(false, content.cancel_code()) {
            ObservableWriteGuard::set(&mut guard, updated);
        }

        if self.we_started()
            && let Some(request) =
                self.cancel_for_other_devices(content.cancel_code().to_owned(), None)
        {
            self.verification_cache.add_verification_request(request.into());
        }
    }

    fn start_sas_helper(
        &self,
        new_state: RequestState<Transitioned>,
        sas: Sas,
        content: OutgoingContent,
        other_device_id: DeviceIdOrAllDevices,
    ) -> Option<(Sas, OutgoingVerificationRequest)> {
        // Changed for Dirac: the request may have moved on while the
        // comparison was made, to a cancel or to a method the other side
        // chose. It is checked again under the lock that commits the start,
        // and nothing is kept or sent when it did. The comparison is kept
        // once the lock is released: keeping it may cancel the request, see
        // `VerificationCache::insert()`.
        let mut guard = self.inner.write();
        if !guard.open_to_our_method() {
            return None;
        }
        ObservableWriteGuard::set(&mut guard, InnerRequest::Transitioned(new_state));
        drop(guard);

        // We may have previously started QR verification and generated a QR
        // code. If we now switch to SAS flow, the previous verification has to
        // be replaced
        cfg_select! {
            feature = "qrcode" => {
                if self
                    .verification_cache
                    .get_qr(sas.other_user_id(), sas.flow_id().as_str())
                    .is_some()
                {
                    debug!(
                        user_id = ?self.other_user(),
                        flow_id = self.flow_id().as_str(),
                        "We have an ongoing QR verification, replacing with SAS"
                    );
                    self.verification_cache.replace(sas.clone().into())
                } else {
                    self.verification_cache.insert_sas(sas.clone());
                }
            }
            _ => {
                self.verification_cache.insert_sas(sas.clone());
            }
        }

        let request = match content {
            OutgoingContent::ToDevice(content) => ToDeviceRequest::with_id(
                self.other_user(),
                other_device_id,
                &content,
                TransactionId::new(),
            )
            .into(),
            OutgoingContent::Room(room_id, content) => {
                RoomMessageRequest { room_id, txn_id: TransactionId::new(), content }.into()
            }
        };

        Some((sas, request))
    }

    /// Transition from this verification request into a SAS verification flow.
    #[instrument(skip(self), fields(flow_id=self.flow_id.as_str()))]
    pub async fn start_sas(
        &self,
    ) -> Result<Option<(Sas, OutgoingVerificationRequest)>, CryptoStoreError> {
        debug!(
            user_id = ?self.other_user_id,
            flow_id = self.flow_id.as_str(),
            "Choosing SAS verification for active VerificationRequest"
        );
        let inner = self.inner.get();
        let other_device_id = inner.other_device_id();

        Ok(match &inner {
            InnerRequest::Ready(s) => {
                if let Some((new_state, sas, content)) =
                    s.start_sas(self.we_started, self.inner.clone().into()).await?
                {
                    self.start_sas_helper(new_state, sas, content, other_device_id)
                } else {
                    None
                }
            }
            // Changed for Dirac: only in place of a code that we show and
            // nobody scanned yet.
            InnerRequest::Transitioned(s) if s.open_to_another_method() => {
                if let Some((new_state, sas, content)) =
                    s.start_sas(self.we_started, self.inner.clone().into()).await?
                {
                    self.start_sas_helper(new_state, sas, content, other_device_id)
                } else {
                    None
                }
            }
            _ => None,
        })
    }

    /// Listen for changes in the verification request.
    ///
    /// The changes are presented as a stream of [`VerificationRequestState`]
    /// values.
    pub fn changes(&self) -> impl Stream<Item = VerificationRequestState> + use<> {
        self.inner.subscribe().map(|s| (&s).into())
    }

    /// Get the current state the verification request is in.
    ///
    /// To listen to changes to the [`VerificationRequestState`] use the
    /// [`VerificationRequest::changes`] method.
    pub fn state(&self) -> VerificationRequestState {
        (&*self.inner.read()).into()
    }
}

impl InnerRequest {
    /// Changed for Dirac: whether a method this side chooses may go ahead:
    /// the request is ready, or shows a code nobody scanned yet.
    fn open_to_our_method(&self) -> bool {
        match self {
            InnerRequest::Ready(_) => true,
            InnerRequest::Transitioned(r) => r.open_to_another_method(),
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
enum InnerRequest {
    Created(RequestState<Created>),
    Requested(RequestState<Requested>),
    Ready(RequestState<Ready>),
    Transitioned(RequestState<Transitioned>),
    Passive(RequestState<Passive>),
    #[allow(dead_code)] // The `RequestState` field within `Done` is not currently used.
    Done(RequestState<Done>),
    Cancelled(RequestState<Cancelled>),
}

impl InnerRequest {
    fn other_device_id(&self) -> DeviceIdOrAllDevices {
        match self {
            InnerRequest::Created(_) => DeviceIdOrAllDevices::AllDevices,
            InnerRequest::Requested(r) => {
                DeviceIdOrAllDevices::DeviceId(r.state.other_device_data.device_id().to_owned())
            }
            InnerRequest::Ready(r) => {
                DeviceIdOrAllDevices::DeviceId(r.state.other_device_data.device_id().to_owned())
            }
            InnerRequest::Transitioned(r) => DeviceIdOrAllDevices::DeviceId(
                r.state.ready.other_device_data.device_id().to_owned(),
            ),
            InnerRequest::Passive(_) => DeviceIdOrAllDevices::AllDevices,
            InnerRequest::Done(_) => DeviceIdOrAllDevices::AllDevices,
            InnerRequest::Cancelled(_) => DeviceIdOrAllDevices::AllDevices,
        }
    }

    fn accept(&self, methods: Vec<VerificationMethod>) -> Option<(InnerRequest, OutgoingContent)> {
        let InnerRequest::Requested(s) = self else { return None };
        let (state, content) = s.clone().accept(methods);

        Some((InnerRequest::Ready(state), content))
    }

    fn receive_done(&self, content: &DoneContent<'_>) -> Option<InnerRequest> {
        let state = InnerRequest::Done(match self {
            InnerRequest::Transitioned(s) => s.clone().into_done(content),
            InnerRequest::Passive(s) => s.clone().into_done(content),
            InnerRequest::Done(_)
            | InnerRequest::Ready(_)
            | InnerRequest::Created(_)
            | InnerRequest::Requested(_)
            | InnerRequest::Cancelled(_) => return None,
        });

        Some(state)
    }

    fn cancel(&self, cancelled_by_us: bool, cancel_code: &CancelCode) -> Option<InnerRequest> {
        let print_info = || {
            trace!(
                cancelled_by_us,
                code = cancel_code.as_str(),
                "Verification request going into the cancelled state"
            );
        };

        let state = InnerRequest::Cancelled(match self {
            InnerRequest::Created(s) => {
                print_info();
                s.clone().into_canceled(cancelled_by_us, cancel_code)
            }
            InnerRequest::Requested(s) => {
                print_info();
                s.clone().into_canceled(cancelled_by_us, cancel_code)
            }
            InnerRequest::Ready(s) => {
                print_info();
                s.clone().into_canceled(cancelled_by_us, cancel_code)
            }
            InnerRequest::Transitioned(s) => {
                print_info();
                s.clone().into_canceled(cancelled_by_us, cancel_code)
            }
            // Changed for Dirac: another device of ours answered it, and the
            // user who asked cancelled it, or it timed out: it ends here too,
            // instead of staying ongoing for good.
            InnerRequest::Passive(s) => {
                print_info();
                s.clone().into_canceled(cancelled_by_us, cancel_code)
            }
            InnerRequest::Done(_) | InnerRequest::Cancelled(_) => {
                return None;
            }
        });

        Some(state)
    }

    #[cfg(feature = "qrcode")]
    async fn generate_qr_code(
        &self,
        we_started: bool,
        request_handle: RequestHandle,
    ) -> Result<Option<(RequestState<Transitioned>, QrVerification)>, CryptoStoreError> {
        match self {
            InnerRequest::Created(_)
            | InnerRequest::Requested(_)
            | InnerRequest::Passive(_)
            | InnerRequest::Done(_)
            | InnerRequest::Cancelled(_) => Ok(None),
            InnerRequest::Ready(s) => s.generate_qr_code(we_started, request_handle).await,
            InnerRequest::Transitioned(s) => s.generate_qr_code(we_started, request_handle).await,
        }
    }
}

#[derive(Clone, Debug)]
struct RequestState<S: Clone> {
    verification_cache: VerificationCache,
    store: VerificationStore,
    flow_id: Arc<FlowId>,

    /// The id of the user which is participating in this verification request.
    pub other_user_id: OwnedUserId,

    /// The verification request state we are in.
    state: S,
}

impl<S: Clone> RequestState<S> {
    fn into_done(self, _: &DoneContent<'_>) -> RequestState<Done> {
        RequestState::<Done> {
            verification_cache: self.verification_cache,
            store: self.store,
            flow_id: self.flow_id,
            other_user_id: self.other_user_id,
            state: Done {},
        }
    }

    fn into_canceled(
        self,
        cancelled_by_us: bool,
        cancel_code: &CancelCode,
    ) -> RequestState<Cancelled> {
        RequestState::<Cancelled> {
            verification_cache: self.verification_cache,
            store: self.store,
            flow_id: self.flow_id,
            other_user_id: self.other_user_id,
            state: Cancelled::new(cancelled_by_us, cancel_code.clone()),
        }
    }
}

impl RequestState<Created> {
    fn new(
        cache: VerificationCache,
        store: VerificationStore,
        other_user_id: &UserId,
        flow_id: &FlowId,
        methods: Option<Vec<VerificationMethod>>,
    ) -> Self {
        let our_methods = methods.unwrap_or_else(|| SUPPORTED_METHODS.to_vec());

        Self {
            other_user_id: other_user_id.to_owned(),
            state: Created { our_methods },
            verification_cache: cache,
            store,
            flow_id: flow_id.to_owned().into(),
        }
    }

    fn into_ready(
        self,
        _sender: &UserId,
        content: &ReadyContent<'_>,
        from_device_data: DeviceData,
    ) -> RequestState<Ready> {
        // TODO check the flow id, and that the methods match what we suggested.
        RequestState {
            flow_id: self.flow_id,
            verification_cache: self.verification_cache,
            store: self.store,
            other_user_id: self.other_user_id,
            state: Ready {
                their_methods: content.methods().to_owned(),
                our_methods: self.state.our_methods,
                other_device_data: from_device_data,
            },
        }
    }
}

#[derive(Clone, Debug)]
struct Created {
    /// The verification methods supported by us.
    pub our_methods: Vec<VerificationMethod>,
}

#[derive(Clone, Debug)]
struct Requested {
    /// The verification methods supported by the sender.
    pub their_methods: Vec<VerificationMethod>,

    /// The device data of the device that responded to the verification
    /// request.
    pub other_device_data: DeviceData,
}

impl RequestState<Requested> {
    fn from_request_event(
        cache: VerificationCache,
        store: VerificationStore,
        sender: &UserId,
        flow_id: &FlowId,
        content: &RequestContent<'_>,
        device_data: DeviceData,
    ) -> RequestState<Requested> {
        // TODO only create this if we support the methods
        RequestState {
            store,
            verification_cache: cache,
            flow_id: flow_id.to_owned().into(),
            other_user_id: sender.to_owned(),
            state: Requested {
                their_methods: content.methods().to_owned(),
                other_device_data: device_data,
            },
        }
    }

    fn into_passive(self, content: &ReadyContent<'_>) -> RequestState<Passive> {
        RequestState {
            flow_id: self.flow_id,
            verification_cache: self.verification_cache,
            store: self.store,
            other_user_id: self.other_user_id,
            state: Passive { other_device_id: content.from_device().to_owned() },
        }
    }

    fn accept(self, methods: Vec<VerificationMethod>) -> (RequestState<Ready>, OutgoingContent) {
        let state = RequestState {
            store: self.store,
            verification_cache: self.verification_cache,
            flow_id: self.flow_id.clone(),
            other_user_id: self.other_user_id,
            state: Ready {
                their_methods: self.state.their_methods,
                our_methods: methods.clone(),
                other_device_data: self.state.other_device_data,
            },
        };

        let content = match self.flow_id.as_ref() {
            FlowId::ToDevice(i) => AnyToDeviceEventContent::KeyVerificationReady(
                ToDeviceKeyVerificationReadyEventContent::new(
                    state.store.account.device_id.clone(),
                    methods,
                    i.to_owned(),
                ),
            )
            .into(),
            FlowId::InRoom(r, e) => (
                r.to_owned(),
                AnyMessageLikeEventContent::KeyVerificationReady(
                    KeyVerificationReadyEventContent::new(
                        state.store.account.device_id.clone(),
                        methods,
                        Reference::new(e.to_owned()),
                    ),
                ),
            )
                .into(),
        };

        (state, content)
    }
}

#[derive(Clone, Debug)]
struct Ready {
    /// The verification methods supported by the other side.
    pub their_methods: Vec<VerificationMethod>,

    /// The verification methods supported by the us.
    pub our_methods: Vec<VerificationMethod>,

    /// The device data of the device that responded to the verification
    /// request.
    pub other_device_data: DeviceData,
}

#[cfg(feature = "qrcode")]
async fn scan_qr_code<T: Clone>(
    data: QrVerificationData,
    request_state: &RequestState<T>,
    state: &Ready,
    we_started: bool,
    request_handle: RequestHandle,
) -> Result<(RequestState<Transitioned>, QrVerification), ScanError> {
    // Changed for Dirac: scanning only when both sides agreed that this side
    // scans and the other shows.
    if !state.our_methods.contains(&VerificationMethod::QrCodeScanV1)
        || !state.their_methods.contains(&VerificationMethod::QrCodeShowV1)
    {
        return Err(ScanError::MethodNotAgreed);
    }

    let verification = QrVerification::from_scan(
        request_state.store.to_owned(),
        request_state.other_user_id.to_owned(),
        state.other_device_data.device_id().to_owned(),
        request_state.flow_id.as_ref().to_owned(),
        data,
        we_started,
        Some(request_handle),
    )
    .await?;

    let new_state = RequestState {
        verification_cache: request_state.verification_cache.to_owned(),
        store: request_state.store.to_owned(),
        flow_id: request_state.flow_id.to_owned(),
        other_user_id: request_state.other_user_id.to_owned(),
        state: Transitioned {
            ready: state.to_owned(),
            verification: verification.to_owned().into(),
            other_device_data: state.other_device_data.to_owned(),
        },
    };

    Ok((new_state, verification))
}

#[cfg(feature = "qrcode")]
async fn generate_qr_code<T: Clone>(
    request_state: &RequestState<T>,
    state: &Ready,
    we_started: bool,
    request_handle: RequestHandle,
) -> Result<Option<(RequestState<Transitioned>, QrVerification)>, CryptoStoreError> {
    use crate::UserIdentityData;

    // If we didn't state that we support showing QR codes or if the other side
    // doesn't support scanning QR codes bail early.
    if !state.our_methods.contains(&VerificationMethod::QrCodeShowV1)
        || !state.their_methods.contains(&VerificationMethod::QrCodeScanV1)
    {
        return Ok(None);
    }

    let identities = request_state.store.get_identities(state.other_device_data.clone()).await?;

    let verification = if let Some(identity) = &identities.identity_being_verified {
        match &identity {
            UserIdentityData::Own(i) => {
                if let Some(master_key) = i.master_key().get_first_key() {
                    if identities.can_sign_devices().await {
                        if let Some(device_key) = identities.other_device().ed25519_key() {
                            Some(QrVerification::new_self(
                                request_state.flow_id.as_ref().to_owned(),
                                master_key.to_owned(),
                                device_key.to_owned(),
                                identities,
                                we_started,
                                Some(request_handle),
                            ))
                        } else {
                            warn!(
                                user_id = ?request_state.other_user_id,
                                device_id = ?state.other_device_data.device_id(),
                                "Can't create a QR code, the other device \
                                 doesn't have a valid device key"
                            );
                            None
                        }
                    } else {
                        Some(QrVerification::new_self_no_master(
                            request_state.store.clone(),
                            request_state.flow_id.as_ref().to_owned(),
                            master_key.to_owned(),
                            identities,
                            we_started,
                            Some(request_handle),
                        ))
                    }
                } else {
                    warn!(
                        user_id = ?request_state.other_user_id,
                        device_id = ?state.other_device_data.device_id(),
                        "Can't create a QR code, our cross signing identity \
                         doesn't contain a valid master key"
                    );
                    None
                }
            }
            UserIdentityData::Other(i) => {
                if let Some(other_master) = i.master_key().get_first_key() {
                    // TODO we can get the master key from the public identity
                    // if we don't have the private one and we trust the public
                    // one.
                    if let Some(own_master) = identities
                        .private_identity
                        .master_public_key()
                        .await
                        .and_then(|m| m.get_first_key().map(|m| m.to_owned()))
                    {
                        Some(QrVerification::new_cross(
                            request_state.flow_id.as_ref().to_owned(),
                            own_master,
                            other_master.to_owned(),
                            identities,
                            we_started,
                            Some(request_handle),
                        ))
                    } else {
                        warn!(
                            user_id = ?request_state.other_user_id,
                            device_id = ?state.other_device_data.device_id(),
                            "Can't create a QR code, we don't trust our own \
                             master key"
                        );
                        None
                    }
                } else {
                    warn!(
                        user_id = ?request_state.other_user_id,
                        device_id = ?state.other_device_data.device_id(),
                        "Can't create a QR code, the user's identity \
                         doesn't have a valid master key"
                    );
                    None
                }
            }
        }
    } else {
        warn!(
            user_id = ?request_state.other_user_id,
            device_id = ?state.other_device_data.device_id(),
            "Can't create a QR code, the user doesn't have a valid cross \
             signing identity."
        );

        None
    };

    if let Some(verification) = verification {
        let new_state = RequestState {
            verification_cache: request_state.verification_cache.to_owned(),
            store: request_state.store.to_owned(),
            flow_id: request_state.flow_id.to_owned(),
            other_user_id: request_state.other_user_id.to_owned(),
            state: Transitioned {
                ready: state.to_owned(),
                verification: verification.to_owned().into(),
                other_device_data: state.other_device_data.to_owned(),
            },
        };

        // Changed for Dirac: kept by the caller, once it checked that the
        // request is still open to it.
        Ok(Some((new_state, verification)))
    } else {
        Ok(None)
    }
}

/// Changed for Dirac: how the caller keeps the comparison a start the other
/// side sent began, once it checked that the request is still open to it.
enum KeepSas {
    /// Alongside the other verifications with the user, see
    /// [`VerificationCache::insert()`].
    Insert,
    /// In place of the verification of the request.
    Replace,
}

async fn receive_start<T: Clone>(
    sender: &UserId,
    content: &StartContent<'_>,
    we_started: bool,
    request_handle: RequestHandle,
    request_state: &RequestState<T>,
    state: &Ready,
) -> Result<Option<(RequestState<Transitioned>, KeepSas)>, CryptoStoreError> {
    info!(
        ?sender,
        device = ?content.from_device(),
        method = ?content.method(),
        "Received a new verification start event",
    );

    let other_device_data = state.other_device_data.clone();
    let identities = request_state.store.get_identities(other_device_data.clone()).await?;
    let own_user_id = &request_state.store.account.user_id;
    let own_device_id = &request_state.store.account.device_id;

    match content.method() {
        StartMethod::SasV1(_) => {
            match Sas::from_start_event(
                (*request_state.flow_id).to_owned(),
                content,
                identities,
                Some(request_handle),
                we_started,
            ) {
                Ok(new) => {
                    let old_verification = request_state
                        .verification_cache
                        .get(sender, request_state.flow_id.as_str());
                    match old_verification {
                        // Changed for Dirac: once a comparison is under way, a
                        // second start is not a start that crossed ours but a
                        // conflict; the comparison is cancelled rather than
                        // swapped for one the user never saw begin.
                        Some(Verification::SasV1(old)) if old.has_been_accepted() => {
                            warn!("Received a second start after a comparison was accepted");
                            let cancel = old.cancel_with_code(CancelCode::UnexpectedMessage);
                            cancel_conflicting(request_state, cancel);
                            Ok(None)
                        }
                        Some(Verification::SasV1(_old)) => {
                            // If there is already a SAS verification, i.e. we
                            // already started one before the other side tried
                            // to do the same; ignore it if we did and we're the
                            // lexicographically smaller user ID (or device ID
                            // if equal).
                            use std::cmp::Ordering;
                            if !matches!(
                                (
                                    sender.cmp(own_user_id),
                                    other_device_data.device_id().cmp(own_device_id)
                                ),
                                (Ordering::Greater, _) | (Ordering::Equal, Ordering::Greater)
                            ) {
                                info!(
                                    "Started a new SAS verification, replacing an already started one."
                                );
                                Ok(Some((
                                    state.to_transitioned(request_state, new.into()),
                                    KeepSas::Replace,
                                )))
                            } else {
                                info!(
                                    "Ignored incoming SAS verification from lexicographically larger user/device ID."
                                );
                                Ok(None)
                            }
                        }
                        #[cfg(feature = "qrcode")]
                        Some(Verification::QrV1(old)) => {
                            // If there is already a QR verification, our
                            // ability to transition to SAS depends on how far
                            // we got through the QR flow.
                            if let QrVerificationState::Started = old.state() {
                                // it is legit to transition from QR display to
                                // SAS
                                info!("Transitioned from QR display to SAS");
                                Ok(Some((
                                    state.to_transitioned(request_state, new.into()),
                                    KeepSas::Replace,
                                )))
                            } else {
                                // otherwise, we've either scanned their QR
                                // code, or they have scanned ours -- i.e., an
                                // `m.key.verification.start` with method
                                // `m.reciprocate.v1` has already been
                                // sent/received and, per the spec, it is too
                                // late to switch to SAS.
                                warn!(qr_state = ?old.state(), "Invalid transition from QR to SAS");
                                // Changed for Dirac: the QR code is cancelled,
                                // saying why, and the comparison is not taken
                                // up.
                                let cancel = old.cancel_with_code(CancelCode::UnexpectedMessage);
                                cancel_conflicting(request_state, cancel);
                                Ok(None)
                            }
                        }
                        None => {
                            info!("Started a new SAS verification.");
                            Ok(Some((
                                state.to_transitioned(request_state, new.into()),
                                KeepSas::Insert,
                            )))
                        }
                    }
                }
                Err(c) => {
                    warn!(
                        user_id = ?other_device_data.user_id(),
                        device_id = ?other_device_data.device_id(),
                        content = ?c,
                        "Can't start key verification, canceling.",
                    );
                    request_state.verification_cache.queue_up_content(
                        other_device_data.user_id(),
                        other_device_data.device_id(),
                        c,
                        None,
                    );

                    Ok(None)
                }
            }
        }
        #[cfg(feature = "qrcode")]
        StartMethod::ReciprocateV1(_) => {
            if let Some(qr_verification) =
                request_state.verification_cache.get_qr(sender, content.flow_id())
            {
                if let Some(request) = qr_verification.receive_reciprocation(content) {
                    request_state.verification_cache.add_request(request.into())
                }
                debug!(
                    sender = ?identities.device_being_verified.user_id(),
                    device_id = ?identities.device_being_verified.device_id(),
                    verification = ?qr_verification,
                    "Received a QR code reciprocation"
                );

                Ok(None)
            } else if let Some(sas @ Verification::SasV1(_)) =
                request_state.verification_cache.get(sender, content.flow_id())
            {
                // Changed for Dirac: the other side scanned our code, but a
                // comparison was chosen meanwhile. Both methods cannot run in
                // one flow, so it ends.
                warn!("Received a QR code reciprocation while comparing emoji");
                cancel_conflicting(
                    request_state,
                    sas.cancel_with_code(CancelCode::UnexpectedMessage),
                );
                Ok(None)
            } else {
                warn!("Received a QR code reciprocation for an unknown flow");
                Ok(None)
            }
        }
        m => {
            warn!(method = ?m, "Received a key verification start event with an unsupported method");
            Ok(None)
        }
    }
}

/// Changed for Dirac: ends a flow whose method was already chosen when a
/// start for another, or a second start for it, arrived.
fn cancel_conflicting<T: Clone>(
    request_state: &RequestState<T>,
    cancel: Option<OutgoingVerificationRequest>,
) {
    if let Some(request) = cancel {
        request_state.verification_cache.add_request(request.into());
    }
}

async fn start_sas<T: Clone>(
    request_state: &RequestState<T>,
    state: &Ready,
    we_started: bool,
    request_handle: RequestHandle,
) -> Result<Option<(RequestState<Transitioned>, Sas, OutgoingContent)>, CryptoStoreError> {
    if !state.their_methods.contains(&VerificationMethod::SasV1) {
        return Ok(None);
    }

    let identities = request_state.store.get_identities(state.other_device_data.clone()).await?;

    let (state, sas, content) = match request_state.flow_id.as_ref() {
        FlowId::ToDevice(t) => {
            let (sas, content) =
                Sas::start(identities, t.to_owned(), we_started, Some(request_handle), None);

            let state = Transitioned {
                ready: state.to_owned(),
                verification: sas.to_owned().into(),
                other_device_data: state.other_device_data.to_owned(),
            };

            (state, sas, content)
        }
        FlowId::InRoom(r, e) => {
            let (sas, content) = Sas::start_in_room(
                e.to_owned(),
                r.to_owned(),
                identities,
                we_started,
                request_handle,
            );
            let state = Transitioned {
                ready: state.to_owned(),
                verification: sas.to_owned().into(),
                other_device_data: state.other_device_data.to_owned(),
            };
            (state, sas, content)
        }
    };

    let state = RequestState {
        verification_cache: request_state.verification_cache.to_owned(),
        store: request_state.store.to_owned(),
        flow_id: request_state.flow_id.to_owned(),
        other_user_id: request_state.other_user_id.to_owned(),
        state,
    };

    Ok(Some((state, sas, content)))
}

impl RequestState<Ready> {
    #[cfg(feature = "qrcode")]
    async fn generate_qr_code(
        &self,
        we_started: bool,
        request_handle: RequestHandle,
    ) -> Result<Option<(RequestState<Transitioned>, QrVerification)>, CryptoStoreError> {
        generate_qr_code(self, &self.state, we_started, request_handle).await
    }

    async fn receive_start(
        &self,
        sender: &UserId,
        content: &StartContent<'_>,
        we_started: bool,
        request_handle: RequestHandle,
    ) -> Result<Option<(RequestState<Transitioned>, KeepSas)>, CryptoStoreError> {
        receive_start(sender, content, we_started, request_handle, self, &self.state).await
    }

    async fn start_sas(
        &self,
        we_started: bool,
        request_handle: RequestHandle,
    ) -> Result<Option<(RequestState<Transitioned>, Sas, OutgoingContent)>, CryptoStoreError> {
        start_sas(self, &self.state, we_started, request_handle).await
    }
}

impl Ready {
    fn to_transitioned<T: Clone>(
        &self,
        request_state: &RequestState<T>,
        verification: Verification,
    ) -> RequestState<Transitioned> {
        RequestState {
            verification_cache: request_state.verification_cache.to_owned(),
            store: request_state.store.to_owned(),
            flow_id: request_state.flow_id.to_owned(),
            other_user_id: request_state.other_user_id.to_owned(),
            state: Transitioned {
                ready: self.clone(),
                verification,
                other_device_data: self.other_device_data.clone(),
            },
        }
    }
}

#[derive(Clone, Debug)]
struct Transitioned {
    ready: Ready,
    verification: Verification,
    other_device_data: DeviceData,
}

impl RequestState<Transitioned> {
    /// Changed for Dirac: whether a method we choose here may take the place
    /// of the one under way: only a QR code that we show and nobody scanned
    /// yet. A comparison, or a code scanned on either side, stays.
    fn open_to_another_method(&self) -> bool {
        match &self.state.verification {
            #[cfg(feature = "qrcode")]
            Verification::QrV1(qr) => matches!(qr.state(), QrVerificationState::Started),
            Verification::SasV1(_) => false,
        }
    }

    #[cfg(feature = "qrcode")]
    async fn generate_qr_code(
        &self,
        we_started: bool,
        request_handle: RequestHandle,
    ) -> Result<Option<(RequestState<Transitioned>, QrVerification)>, CryptoStoreError> {
        generate_qr_code(self, &self.state.ready, we_started, request_handle).await
    }

    async fn receive_start(
        &self,
        sender: &UserId,
        content: &StartContent<'_>,
        we_started: bool,
        request_handle: RequestHandle,
    ) -> Result<Option<(RequestState<Transitioned>, KeepSas)>, CryptoStoreError> {
        receive_start(sender, content, we_started, request_handle, self, &self.state.ready).await
    }

    async fn start_sas(
        &self,
        we_started: bool,
        request_handle: RequestHandle,
    ) -> Result<Option<(RequestState<Transitioned>, Sas, OutgoingContent)>, CryptoStoreError> {
        start_sas(self, &self.state.ready, we_started, request_handle).await
    }
}

#[derive(Clone, Debug)]
struct Passive {
    /// The device ID of the device that responded to the verification request.
    #[allow(dead_code)]
    pub other_device_id: OwnedDeviceId,
}

#[derive(Clone, Debug)]
struct Done {}

#[cfg(test)]
mod tests {

    use std::time::Duration;

    use assert_matches::assert_matches;
    use eyeball::ObservableWriteGuard;
    #[cfg(feature = "qrcode")]
    use matrix_sdk_qrcode::{QrVerificationData, SelfVerificationData};
    use matrix_sdk_test::async_test;
    use ruma::{
        UserId, device_id, event_id,
        events::key::verification::{VerificationMethod, cancel::CancelCode},
        owned_event_id, owned_room_id, room_id,
        to_device::DeviceIdOrAllDevices,
    };
    use strass::assert_let;

    use super::{InnerRequest, Passive, RequestState, VerificationRequest};
    use crate::{
        DeviceData, VerificationRequestState,
        types::requests::{AnyOutgoingRequest, OutgoingVerificationRequest},
        verification::{
            FlowId, Verification, VerificationStore,
            cache::VerificationCache,
            event_enums::{
                CancelContent, OutgoingContent, ReadyContent, RequestContent, StartContent,
            },
            tests::{alice_id, bob_id, setup_stores},
        },
    };
    #[cfg(feature = "qrcode")]
    use crate::verification::qrcode::ScanError;

    #[async_test]
    async fn test_request_accepting() {
        let event_id = owned_event_id!("$1234localhost");
        let room_id = owned_room_id!("!test:localhost");

        let (alice, alice_store, bob, bob_store) = setup_stores().await;

        let alice_device_data = DeviceData::from_account(&alice);
        let bob_device_data = DeviceData::from_account(&bob);

        let content = VerificationRequest::request(
            &bob_store.account.user_id,
            &bob_store.account.device_id,
            alice_id(),
            None,
        );

        let flow_id = FlowId::InRoom(room_id, event_id);

        let bob_request = VerificationRequest::new(
            VerificationCache::new(),
            bob_store,
            flow_id.clone(),
            alice_id(),
            vec![],
            None,
        );

        assert_matches!(bob_request.state(), VerificationRequestState::Created { .. });
        assert!(bob_request.time_remaining() <= Duration::from_secs(600)); // 10 minutes
        assert!(bob_request.time_remaining() > Duration::from_secs(540)); // 9 minutes

        #[allow(clippy::needless_borrow)]
        let alice_request = VerificationRequest::from_request(
            VerificationCache::new(),
            alice_store,
            bob_id(),
            flow_id,
            &(&content).into(),
            bob_device_data,
        );

        assert_matches!(alice_request.state(), VerificationRequestState::Requested { .. });

        let content: OutgoingContent = alice_request.accept().unwrap().try_into().unwrap();
        let content = ReadyContent::try_from(&content).unwrap();

        bob_request.receive_ready(alice_id(), &content, alice_device_data);

        assert_matches!(bob_request.state(), VerificationRequestState::Ready { .. });
        assert_matches!(alice_request.state(), VerificationRequestState::Ready { .. });
        assert!(bob_request.is_ready());
        assert!(alice_request.is_ready());
    }

    /// Changed for Dirac: Bob's in-room request to Alice, as Alice's side has
    /// it.
    async fn in_room_request_to_alice() -> VerificationRequest {
        let (_alice, alice_store, bob, bob_store) = setup_stores().await;
        let bob_device_data = DeviceData::from_account(&bob);
        let content = VerificationRequest::request(
            &bob_store.account.user_id,
            &bob_store.account.device_id,
            alice_id(),
            None,
        );
        let flow_id =
            FlowId::InRoom(owned_room_id!("!test:localhost"), owned_event_id!("$1234localhost"));
        #[allow(clippy::needless_borrow)]
        VerificationRequest::from_request(
            VerificationCache::new(),
            alice_store,
            bob_id(),
            flow_id,
            &(&content).into(),
            bob_device_data,
        )
    }

    /// Changed for Dirac: whether the request ended as one another device of
    /// ours took up, without sending anything, now or when it times out.
    fn ended_quietly(request: &VerificationRequest) {
        assert!(request.is_cancelled());
        let info = request.cancel_info().unwrap();
        assert_eq!(info.cancel_code(), &CancelCode::Accepted);
        assert!(!info.cancelled_by_us());
        assert!(request.accept().is_none());
        assert!(request.cancel().is_none());
        assert!(request.cancel_if_timed_out().is_none());
        assert!(request.is_cancelled());
    }

    /// Changed for Dirac: an in-room request another device of ours took up
    /// ends here, sending nothing, as one sent to our devices does when the
    /// device that asked says so.
    #[async_test]
    async fn test_request_answered_elsewhere_ends_quietly() {
        let alice_request = in_room_request_to_alice().await;
        assert_matches!(alice_request.state(), VerificationRequestState::Requested { .. });

        assert!(alice_request.answered_elsewhere(device_id!("ALICEOTHER")));
        assert!(!alice_request.answered_elsewhere(device_id!("ALICEOTHER")));
        ended_quietly(&alice_request);
    }

    /// Changed for Dirac: Alice accepted, and before Bob had her answer,
    /// another device of hers answered first, which Bob took up. Her request
    /// ends quietly too.
    #[async_test]
    async fn test_accepted_request_answered_elsewhere_first_ends_quietly() {
        let alice_request = in_room_request_to_alice().await;
        assert!(alice_request.accept().is_some());
        assert!(alice_request.is_ready());

        assert!(alice_request.answered_elsewhere(device_id!("ALICEOTHER")));
        ended_quietly(&alice_request);
    }

    /// Changed for Dirac: Alice accepted, shows a QR code nobody scanned, and
    /// another device of hers answered first, which Bob took up. Her request
    /// ends quietly, with its code: nothing is sent, now or when either would
    /// have timed out.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_request_showing_an_unscanned_code_answered_elsewhere_ends_quietly() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);
        let bob_request = build_test_request(&bob_store, alice_id(), Some(all_methods()));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, alice_device_data, &bob_request, Some(all_methods()));
        let code = alice_request.generate_qr_code().await.unwrap().unwrap();
        assert_matches!(
            alice_request.state(),
            VerificationRequestState::Transitioned { verification: Verification::QrV1(_), .. }
        );

        assert!(alice_request.answered_elsewhere(device_id!("ALICEOTHER")));
        ended_quietly(&alice_request);
        assert!(code.is_cancelled());
        assert!(!code.cancel_info().unwrap().cancelled_by_us());
        assert!(code.cancel().is_none());
    }

    /// Changed for Dirac: the request ends while a code for it is made. The
    /// code is neither shown nor kept.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_code_made_while_the_request_ended_is_dropped() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);
        let bob_request = build_test_request(&bob_store, alice_id(), Some(all_methods()));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, alice_device_data, &bob_request, Some(all_methods()));

        let handle: super::RequestHandle = alice_request.inner.clone().into();
        let (state, code) = alice_request
            .inner
            .get()
            .generate_qr_code(alice_request.we_started, handle)
            .await
            .unwrap()
            .unwrap();
        assert!(alice_request.answered_elsewhere(device_id!("ALICEOTHER")));

        assert!(alice_request.show_code(state, code).is_none());
        assert!(alice_request.verification_cache.get_qr(bob_id(), "TEST_FLOW_ID").is_none());
        ended_quietly(&alice_request);
    }

    /// Changed for Dirac: the request ends while a start Bob sent is looked
    /// at. The comparison is neither taken up nor kept.
    #[async_test]
    async fn test_start_looked_at_while_the_request_ended_is_dropped() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);
        let methods = vec![VerificationMethod::SasV1];
        let bob_request = build_test_request(&bob_store, alice_id(), Some(methods.clone()));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, alice_device_data, &bob_request, Some(methods));
        let (_, start) = bob_request.start_sas().await.unwrap().unwrap();
        let start: OutgoingContent = start.try_into().unwrap();
        let start = StartContent::try_from(&start).unwrap();

        let InnerRequest::Ready(ready) = alice_request.inner.get() else {
            panic!("the request should be ready");
        };
        let handle: super::RequestHandle = alice_request.inner.clone().into();
        let (state, keep) = ready
            .receive_start(bob_id(), &start, alice_request.we_started, handle)
            .await
            .unwrap()
            .unwrap();
        assert!(alice_request.answered_elsewhere(device_id!("ALICEOTHER")));

        alice_request.take_start(state, keep);
        assert!(alice_request.verification_cache.get_sas(bob_id(), "TEST_FLOW_ID").is_none());
        ended_quietly(&alice_request);
    }

    /// Changed for Dirac: a request another device of ours answered, which
    /// the user who asked cancels, or which the user gives up on, ends too,
    /// sending nothing: it used to stay ongoing.
    #[async_test]
    async fn test_passive_request_ends_without_sending_anything() {
        for by_them in [true, false] {
            let request = in_room_request_to_alice().await;
            {
                let mut guard = request.inner.write();
                let InnerRequest::Requested(s) = &*guard else { panic!("a new request") };
                let passive = InnerRequest::Passive(RequestState {
                    verification_cache: s.verification_cache.clone(),
                    store: s.store.clone(),
                    flow_id: s.flow_id.clone(),
                    other_user_id: s.other_user_id.clone(),
                    state: Passive { other_device_id: device_id!("ALICEOTHER").to_owned() },
                });
                ObservableWriteGuard::set(&mut guard, passive);
            }
            assert!(request.is_passive());

            if by_them {
                let content = crate::verification::Cancelled::new(false, CancelCode::User)
                    .as_content(request.flow_id());
                request.receive_cancel(bob_id(), &CancelContent::try_from(&content).unwrap());
            } else {
                assert!(request.cancel().is_none());
            }
            assert!(request.is_cancelled(), "the passive request should have ended");
            assert!(request.cancel_if_timed_out().is_none());
        }
    }

    #[async_test]
    async fn test_request_refusal_to_device() {
        // test what happens when we cancel() a request that we have just
        // received over to-device messages.
        let (_alice, alice_store, bob, bob_store) = setup_stores().await;
        let bob_device = DeviceData::from_account(&bob);

        // Set up the pair of verification requests
        let bob_request = build_test_request(&bob_store, alice_id(), None);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;

        let outgoing_request = alice_request.cancel().unwrap();

        // the outgoing message should target bob's device specifically
        {
            assert_let!(
                OutgoingVerificationRequest::ToDevice(to_device_request) = &outgoing_request
            );

            assert_eq!(to_device_request.messages.len(), 1);
            let device_ids: Vec<&DeviceIdOrAllDevices> =
                to_device_request.messages.values().next().unwrap().keys().collect();
            assert_eq!(device_ids.len(), 1);

            assert_let!(DeviceIdOrAllDevices::DeviceId(device_id) = &device_ids[0]);
            assert_eq!(device_id, bob_device.device_id());
        }

        let content = OutgoingContent::try_from(outgoing_request).unwrap();
        let content = CancelContent::try_from(&content).unwrap();

        bob_request.receive_cancel(alice_id(), &content);

        assert_matches!(bob_request.state(), VerificationRequestState::Cancelled { .. });
        assert_matches!(alice_request.state(), VerificationRequestState::Cancelled { .. });
    }

    #[async_test]
    async fn test_requesting_until_sas() {
        let event_id = event_id!("$1234localhost");
        let room_id = room_id!("!test:localhost");

        let (alice, alice_store, bob, bob_store) = setup_stores().await;

        let alice_device_data = DeviceData::from_account(&alice);
        let bob_device_data = DeviceData::from_account(&bob);

        let content = VerificationRequest::request(
            &bob_store.account.user_id,
            &bob_store.account.device_id,
            alice_id(),
            None,
        );

        let flow_id = FlowId::from((room_id, event_id));

        let bob_request = VerificationRequest::new(
            VerificationCache::new(),
            bob_store,
            flow_id.clone(),
            alice_id(),
            vec![],
            None,
        );

        #[allow(clippy::needless_borrow)]
        let alice_request = VerificationRequest::from_request(
            VerificationCache::new(),
            alice_store,
            bob_id(),
            flow_id,
            &(&content).into(),
            bob_device_data.clone(),
        );

        do_accept_request(&alice_request, alice_device_data.clone(), &bob_request, None);

        let (bob_sas, request) = bob_request.start_sas().await.unwrap().unwrap();

        let content: OutgoingContent = request.try_into().unwrap();
        let content = StartContent::try_from(&content).unwrap();
        let flow_id = content.flow_id().to_owned();
        alice_request.receive_start(bob_device_data.user_id(), &content).await.unwrap();
        let alice_sas =
            alice_request.verification_cache.get_sas(bob_device_data.user_id(), &flow_id).unwrap();

        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::SasV1(_),
                other_device_data
            } = alice_request.state()
        );

        assert_eq!(bob_device_data, other_device_data);

        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::SasV1(_),
                other_device_data
            } = bob_request.state()
        );

        assert_eq!(alice_device_data, other_device_data);

        assert!(!bob_sas.is_cancelled());
        assert!(!alice_sas.is_cancelled());
    }

    #[async_test]
    async fn test_requesting_until_sas_to_device() {
        let (alice, alice_store, bob, bob_store) = setup_stores().await;

        let alice_device_data = DeviceData::from_account(&alice);
        let bob_device_data = DeviceData::from_account(&bob);

        // Set up the pair of verification requests
        let bob_request = build_test_request(&bob_store, alice_id(), None);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, alice_device_data.clone(), &bob_request, None);

        let (bob_sas, request) = bob_request.start_sas().await.unwrap().unwrap();

        let content: OutgoingContent = request.try_into().unwrap();
        let content = StartContent::try_from(&content).unwrap();
        let flow_id = content.flow_id().to_owned();
        alice_request.receive_start(bob_device_data.user_id(), &content).await.unwrap();
        let alice_sas =
            alice_request.verification_cache.get_sas(bob_device_data.user_id(), &flow_id).unwrap();

        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::SasV1(_),
                other_device_data
            } = alice_request.state()
        );

        assert_eq!(bob_device_data, other_device_data);

        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::SasV1(_),
                other_device_data
            } = bob_request.state()
        );

        assert_eq!(alice_device_data, other_device_data);

        assert!(!bob_sas.is_cancelled());
        assert!(!alice_sas.is_cancelled());
        assert!(alice_sas.started_from_request());
        assert!(bob_sas.started_from_request());
    }

    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_can_scan_another_qr_after_creating_mine() {
        let (alice, alice_store, bob, bob_store) = setup_stores().await;

        let alice_device_data = DeviceData::from_account(&alice);
        let bob_device_data = DeviceData::from_account(&bob);

        // Set up the pair of verification requests
        let bob_request = build_test_request(
            &bob_store,
            alice_id(),
            Some(vec![VerificationMethod::QrCodeScanV1, VerificationMethod::QrCodeShowV1]),
        );
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(
            &alice_request,
            alice_device_data.clone(),
            &bob_request,
            Some(vec![VerificationMethod::QrCodeScanV1, VerificationMethod::QrCodeShowV1]),
        );

        // Each side can start its own QR verification flow by generating QR
        // code
        let alice_verification = alice_request.generate_qr_code().await.unwrap();
        let bob_verification = bob_request.generate_qr_code().await.unwrap();

        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::QrV1(_),
                other_device_data
            } = alice_request.state()
        );

        assert_eq!(bob_device_data, other_device_data);

        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::QrV1(_),
                other_device_data
            } = bob_request.state()
        );

        assert_eq!(alice_device_data, other_device_data);

        assert!(alice_verification.is_some());
        assert!(bob_verification.is_some());

        // Now only Alice scans Bob's code
        let bob_qr_code = bob_verification.unwrap().to_bytes().unwrap();
        let bob_qr_code = QrVerificationData::from_bytes(bob_qr_code).unwrap();
        let _ = alice_request.scan_qr_code(bob_qr_code).await.unwrap().unwrap();

        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::QrV1(alice_verification),
                other_device_data
            } = alice_request.state()
        );

        assert_eq!(bob_device_data, other_device_data);

        // Finally we assert that the verification has been reciprocated rather
        // than cancelled due to a duplicate verification flow
        assert!(!alice_verification.is_cancelled());
        assert!(alice_verification.reciprocated());
    }

    /// Changed for Dirac: a code is scanned only when the other side said it
    /// shows one.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_scanning_needs_the_other_side_to_show() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);

        // Bob can scan, but does not show a code.
        let bob_methods = vec![VerificationMethod::QrCodeScanV1];
        let bob_request = build_test_request(&bob_store, alice_id(), Some(bob_methods));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(
            &alice_request,
            alice_device_data,
            &bob_request,
            Some(vec![VerificationMethod::QrCodeScanV1, VerificationMethod::QrCodeShowV1]),
        );

        // Alice shows hers, and is handed a code to scan anyway.
        let alice_code = alice_request.generate_qr_code().await.unwrap().unwrap();
        let code = QrVerificationData::from_bytes(alice_code.to_bytes().unwrap()).unwrap();
        assert_matches!(alice_request.scan_qr_code(code).await, Err(ScanError::MethodNotAgreed));
    }

    /// Changed for Dirac: a code of the kind that verifies our own devices
    /// is refused in a verification with another user.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_scanned_code_must_fit_who_takes_part() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);
        let methods = vec![VerificationMethod::QrCodeScanV1, VerificationMethod::QrCodeShowV1];

        let bob_request = build_test_request(&bob_store, alice_id(), Some(methods.clone()));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, alice_device_data, &bob_request, Some(methods));

        // Bob's code, but claiming to be of the kind between our own devices.
        let bob_code = bob_request.generate_qr_code().await.unwrap().unwrap();
        let bob_code = QrVerificationData::from_bytes(bob_code.to_bytes().unwrap()).unwrap();
        let code = QrVerificationData::SelfVerification(SelfVerificationData::new(
            bob_code.flow_id().to_owned(),
            bob_code.first_key(),
            bob_code.second_key(),
            bob_code.secret().to_owned(),
        ));
        assert_matches!(alice_request.scan_qr_code(code).await, Err(ScanError::ModeMismatch));

        // The code as Bob made it is taken.
        assert!(alice_request.scan_qr_code(bob_code).await.unwrap().is_some());
    }

    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_can_start_sas_after_generating_qr_code() {
        let (alice, alice_store, bob, bob_store) = setup_stores().await;

        let alice_device_data = DeviceData::from_account(&alice);
        let bob_device_data = DeviceData::from_account(&bob);

        // Set up the pair of verification requests
        let bob_request = build_test_request(&bob_store, alice_id(), Some(all_methods()));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(
            &alice_request,
            alice_device_data.clone(),
            &bob_request,
            Some(all_methods()),
        );

        // Each side can start its own QR verification flow by generating QR
        // code
        let alice_verification = alice_request.generate_qr_code().await.unwrap();
        let bob_verification = bob_request.generate_qr_code().await.unwrap();

        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::QrV1(_),
                other_device_data
            } = alice_request.state()
        );

        assert_eq!(bob_device_data, other_device_data);

        assert!(alice_verification.is_some());
        assert!(bob_verification.is_some());

        // Alice can now start SAS verification flow instead of QR without
        // cancelling the request
        let (sas, request) = alice_request.start_sas().await.unwrap().unwrap();
        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::SasV1(_),
                other_device_data
            } = alice_request.state()
        );

        assert_eq!(bob_device_data, other_device_data);
        assert!(!sas.is_cancelled());

        // Bob receives the SAS start
        let content: OutgoingContent = request.try_into().unwrap();
        let content = StartContent::try_from(&content).unwrap();
        bob_request.receive_start(alice_id(), &content).await.unwrap();

        // Bob should now have transitioned to SAS...
        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::SasV1(bob_sas),
                other_device_data
            } = bob_request.state()
        );

        assert_eq!(alice_device_data, other_device_data);

        // ... and, more to the point, it should not be cancelled.
        assert!(!bob_sas.is_cancelled());
    }

    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_start_sas_after_scan_cancels_request() {
        let (alice, alice_store, bob, bob_store) = setup_stores().await;

        let alice_device_data = DeviceData::from_account(&alice);
        let bob_device_data = DeviceData::from_account(&bob);

        // Set up the pair of verification requests
        let bob_request = build_test_request(&bob_store, alice_id(), Some(all_methods()));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(
            &alice_request,
            alice_device_data.clone(),
            &bob_request,
            Some(all_methods()),
        );

        // Bob generates a QR code
        let bob_verification = bob_request.generate_qr_code().await.unwrap().unwrap();
        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::QrV1(_),
                other_device_data
            } = bob_request.state()
        );

        assert_eq!(alice_device_data, other_device_data);

        // Now Alice scans Bob's code
        let bob_qr_code = bob_verification.to_bytes().unwrap();
        let bob_qr_code = QrVerificationData::from_bytes(bob_qr_code).unwrap();
        let _ = alice_request.scan_qr_code(bob_qr_code).await.unwrap().unwrap();

        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::QrV1(alice_qr),
                other_device_data
            } = alice_request.state()
        );

        assert_eq!(bob_device_data, other_device_data);
        assert!(alice_qr.reciprocated());

        // But Bob wants to do an SAS verification!
        let (_, request) = bob_request.start_sas().await.unwrap().unwrap();
        assert_let!(
            VerificationRequestState::Transitioned {
                verification: Verification::SasV1(_),
                other_device_data
            } = bob_request.state()
        );

        assert_eq!(alice_device_data, other_device_data);

        // Alice receives the SAS start
        let content: OutgoingContent = request.try_into().unwrap();
        let content = StartContent::try_from(&content).unwrap();
        alice_request.receive_start(bob_id(), &content).await.unwrap();

        // ... which should mean that her Qr is cancelled
        assert!(alice_qr.is_cancelled());

        // Changed for Dirac: the comparison is not taken up, and the whole
        // request ends, telling Bob that the start came out of order.
        assert_let!(VerificationRequestState::Cancelled(info) = alice_request.state());
        assert_eq!(info.cancel_code(), &CancelCode::UnexpectedMessage);
        assert_eq!(
            alice_qr.cancel_info().unwrap().cancel_code(),
            &CancelCode::UnexpectedMessage
        );
        assert!(alice_request.verification_cache.get_sas(bob_id(), "TEST_FLOW_ID").is_none());
        assert_cancel_sent(&alice_request, &CancelCode::UnexpectedMessage);
    }

    /// Changed for Dirac: a comparison or a scan made while the request was
    /// cancelled is not taken up: nothing goes into the cache, and the
    /// request stays cancelled.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_local_choice_made_while_the_request_was_cancelled_is_dropped() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);
        let methods = vec![
            VerificationMethod::SasV1,
            VerificationMethod::QrCodeScanV1,
            VerificationMethod::QrCodeShowV1,
        ];

        let bob_request = build_test_request(&bob_store, alice_id(), Some(methods.clone()));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, alice_device_data, &bob_request, Some(methods));
        let bob_qr = bob_request.generate_qr_code().await.unwrap().unwrap();
        let bob_qr = QrVerificationData::from_bytes(bob_qr.to_bytes().unwrap()).unwrap();

        // Both are made from the ready request, and the request is cancelled
        // before either is committed.
        let super::InnerRequest::Ready(ready) = alice_request.inner.get() else {
            panic!("the request should be ready");
        };
        let handle: super::RequestHandle = alice_request.inner.clone().into();
        let (sas_state, sas, content) =
            ready.start_sas(alice_request.we_started, handle.clone()).await.unwrap().unwrap();
        let (scan_state, qr) =
            super::scan_qr_code(bob_qr, &ready, &ready.state, alice_request.we_started, handle)
                .await
                .unwrap();
        let other_device_id = alice_request.inner.get().other_device_id();
        alice_request.cancel().unwrap();

        assert!(alice_request.start_sas_helper(sas_state, sas, content, other_device_id).is_none());
        assert!(alice_request.commit_scan(scan_state, qr).is_none());
        assert!(alice_request.verification_cache.get_sas(bob_id(), "TEST_FLOW_ID").is_none());
        assert!(alice_request.verification_cache.get_qr(bob_id(), "TEST_FLOW_ID").is_none());
        assert_matches!(alice_request.state(), VerificationRequestState::Cancelled(_));
    }

    /// Changed for Dirac: Alice starts comparing emoji with Bob in a request
    /// while a comparison in another request with him goes on. Both are
    /// cancelled, as always, and the start comes back: keeping it cancels the
    /// request it belongs to, which used to wait on the lock the start held.
    #[async_test]
    async fn test_start_while_another_comparison_with_the_user_goes_on_cancels_both() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);
        let methods = vec![VerificationMethod::SasV1];
        let cache = VerificationCache::new();

        let mut requests = Vec::new();
        for flow_id in ["FIRST_FLOW_ID", "SECOND_FLOW_ID"] {
            let bob_request = VerificationRequest::new(
                VerificationCache::new(),
                bob_store.clone(),
                FlowId::ToDevice(flow_id.into()),
                alice_id(),
                vec![],
                Some(methods.clone()),
            );
            let content: OutgoingContent = bob_request.request_to_device().try_into().unwrap();
            let content = RequestContent::try_from(&content).unwrap();
            let device_data = alice_store
                .get_device(bob_id(), content.from_device())
                .await
                .unwrap()
                .expect("Bob's device should be known");
            let alice_request = VerificationRequest::from_request(
                cache.clone(),
                alice_store.clone(),
                bob_id(),
                bob_request.flow_id().clone(),
                &content,
                device_data,
            );
            do_accept_request(
                &alice_request,
                alice_device_data.clone(),
                &bob_request,
                Some(methods.clone()),
            );
            requests.push(alice_request);
        }
        let second = requests.pop().unwrap();
        let first = requests.pop().unwrap();
        let (first_sas, _) = first.start_sas().await.unwrap().unwrap();

        let (sender, receiver) = std::sync::mpsc::channel();
        let starting = second.clone();
        std::thread::spawn(move || {
            let started = futures_executor::block_on(starting.start_sas());
            sender.send(started.map(|s| s.is_some())).unwrap();
        });
        let started = receiver.recv_timeout(Duration::from_secs(10));
        assert_matches!(started, Ok(Ok(true)), "the start should come back");

        assert!(first_sas.is_cancelled());
        assert!(cache.get_sas(bob_id(), "SECOND_FLOW_ID").unwrap().is_cancelled());
        assert!(second.is_cancelled());
    }

    /// Changed for Dirac: once the other side started comparing emoji, this
    /// side can neither start another comparison nor scan a code in its place.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_local_choice_does_not_replace_a_comparison_under_way() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);
        let methods = vec![
            VerificationMethod::SasV1,
            VerificationMethod::QrCodeScanV1,
            VerificationMethod::QrCodeShowV1,
        ];

        let bob_request = build_test_request(&bob_store, alice_id(), Some(methods.clone()));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, alice_device_data, &bob_request, Some(methods));

        // Bob shows a code, then compares emoji instead.
        let bob_qr = bob_request.generate_qr_code().await.unwrap().unwrap();
        let bob_qr = QrVerificationData::from_bytes(bob_qr.to_bytes().unwrap()).unwrap();
        let (_, request) = bob_request.start_sas().await.unwrap().unwrap();
        let content: OutgoingContent = request.try_into().unwrap();
        let content = StartContent::try_from(&content).unwrap();
        alice_request.receive_start(bob_id(), &content).await.unwrap();
        let alice_sas = alice_request.verification_cache.get_sas(bob_id(), "TEST_FLOW_ID").unwrap();

        assert!(alice_request.start_sas().await.unwrap().is_none());
        assert!(alice_request.scan_qr_code(bob_qr).await.unwrap().is_none());

        assert_let!(
            VerificationRequestState::Transitioned { verification: Verification::SasV1(sas), .. } =
                alice_request.state()
        );
        assert_eq!(sas.flow_id(), alice_sas.flow_id());
        assert!(!alice_sas.is_cancelled());
        let same = alice_request.verification_cache.get_sas(bob_id(), "TEST_FLOW_ID").unwrap();
        assert!(!same.is_cancelled());
        assert!(alice_request.verification_cache.get_qr(bob_id(), "TEST_FLOW_ID").is_none());
    }

    /// Changed for Dirac: a second start once a comparison was accepted is a
    /// conflict, not a start that crossed ours, and ends the flow.
    #[async_test]
    async fn test_second_start_after_sas_was_accepted_cancels() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);

        let bob_request = build_test_request(&bob_store, alice_id(), None);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, alice_device_data, &bob_request, None);

        let (_, request) = bob_request.start_sas().await.unwrap().unwrap();
        let content: OutgoingContent = request.try_into().unwrap();
        let content = StartContent::try_from(&content).unwrap();
        alice_request.receive_start(bob_id(), &content).await.unwrap();
        let alice_sas = alice_request.verification_cache.get_sas(bob_id(), "TEST_FLOW_ID").unwrap();
        assert!(alice_sas.accept().is_some());
        assert!(alice_sas.has_been_accepted());
        for sent in alice_request.verification_cache.outgoing_requests() {
            alice_request.verification_cache.mark_request_as_sent(sent.request_id());
        }

        // The same start again, as a confused or hostile device would send it.
        alice_request.receive_start(bob_id(), &content).await.unwrap();

        assert!(alice_sas.is_cancelled());
        assert_eq!(alice_sas.cancel_info().unwrap().cancel_code(), &CancelCode::UnexpectedMessage);
        let same = alice_request.verification_cache.get_sas(bob_id(), "TEST_FLOW_ID").unwrap();
        assert_eq!(same.flow_id(), alice_sas.flow_id());
        assert!(same.is_cancelled(), "the accepted comparison is not swapped for a new one");
        assert_let!(VerificationRequestState::Cancelled(info) = alice_request.state());
        assert_eq!(info.cancel_code(), &CancelCode::UnexpectedMessage);
        assert_cancel_sent(&alice_request, &CancelCode::UnexpectedMessage);
    }

    /// Changed for Dirac: a reciprocation of our code that arrives after we
    /// chose to compare emoji instead ends the flow: both cannot run in it.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_reciprocation_after_choosing_sas_cancels() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);

        let bob_request = build_test_request(&bob_store, alice_id(), Some(all_methods()));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, alice_device_data, &bob_request, Some(all_methods()));

        let bob_qr = bob_request.generate_qr_code().await.unwrap().unwrap();
        let data = QrVerificationData::from_bytes(bob_qr.to_bytes().unwrap()).unwrap();
        let alice_qr = alice_request.scan_qr_code(data).await.unwrap().unwrap();
        let reciprocation: OutgoingContent = alice_qr.reciprocate().unwrap().try_into().unwrap();
        let reciprocation = StartContent::try_from(&reciprocation).unwrap();

        // Bob chose emoji meanwhile.
        let (bob_sas, _) = bob_request.start_sas().await.unwrap().unwrap();
        for sent in bob_request.verification_cache.outgoing_requests() {
            bob_request.verification_cache.mark_request_as_sent(sent.request_id());
        }

        bob_request.receive_start(alice_id(), &reciprocation).await.unwrap();

        assert!(bob_sas.is_cancelled());
        assert_eq!(bob_sas.cancel_info().unwrap().cancel_code(), &CancelCode::UnexpectedMessage);
        assert_let!(VerificationRequestState::Cancelled(info) = bob_request.state());
        assert_eq!(info.cancel_code(), &CancelCode::UnexpectedMessage);
        assert_cancel_sent(&bob_request, &CancelCode::UnexpectedMessage);
    }

    /// Changed for Dirac: the cancel for the flow is queued to go out.
    fn assert_cancel_sent(request: &VerificationRequest, code: &CancelCode) {
        let sent = request.verification_cache.outgoing_requests();
        let cancel = sent.iter().find_map(|r| match r.request() {
            AnyOutgoingRequest::ToDeviceRequest(r) => {
                let content = r.messages.values().flat_map(|m| m.values()).next()?;
                (r.event_type.to_string() == "m.key.verification.cancel").then(|| {
                    content.deserialize_as_unchecked::<serde_json::Value>().unwrap()["code"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
            }
            _ => None,
        });
        assert_eq!(cancel.as_deref(), Some(code.as_str()));
    }

    /// Build an outgoing Verification request
    ///
    /// # Arguments
    ///
    /// - `verification_store` - The `VerificationStore` for the user making the
    ///   request.
    /// - `other_user_id` - The ID of the user we want to verify
    /// - `methods` - A list of `VerificationMethods` to say we support. If
    ///   `None`, will use the default list.
    fn build_test_request(
        verification_store: &VerificationStore,
        other_user_id: &UserId,
        methods: Option<Vec<VerificationMethod>>,
    ) -> VerificationRequest {
        VerificationRequest::new(
            VerificationCache::new(),
            verification_store.clone(),
            FlowId::ToDevice("TEST_FLOW_ID".into()),
            other_user_id,
            vec![],
            methods,
        )
    }

    /// Given an outgoing `VerificationRequest`, create an incoming
    /// `VerificationRequest` for the other side.
    ///
    /// Tells the outgoing request to generate an `m.key.verification.request`
    /// to-device message, and uses it to build a new request for the incoming
    /// side.
    async fn build_incoming_verification_request(
        verification_store: &VerificationStore,
        outgoing_request: &VerificationRequest,
    ) -> VerificationRequest {
        let request = outgoing_request.request_to_device();
        let content: OutgoingContent = request.try_into().unwrap();
        let content = RequestContent::try_from(&content).unwrap();

        let device_data = verification_store
            .get_device(outgoing_request.own_user_id(), content.from_device())
            .await
            .unwrap()
            .expect("Missing device data");

        VerificationRequest::from_request(
            VerificationCache::new(),
            verification_store.clone(),
            outgoing_request.own_user_id(),
            outgoing_request.flow_id().clone(),
            &content,
            device_data,
        )
    }

    /// Have a `VerificationRequest` generate an `m.key.verification.ready` and
    /// feed it into another `VerificationRequest`.
    ///
    /// # Arguments
    ///
    /// - `accepting_request` - The request which should send the acceptance.
    /// - `initiating_request` - The request which initiated the flow -- i.e.,
    ///   the one that should _receive_ the acceptance.
    /// - `methods` - The list of methods to say we support. If `None`, the
    ///   default list of methods will be used.
    fn do_accept_request(
        accepting_request: &VerificationRequest,
        accepting_device_data: DeviceData,
        initiating_request: &VerificationRequest,
        methods: Option<Vec<VerificationMethod>>,
    ) {
        let request = match methods {
            Some(methods) => accepting_request.accept_with_methods(methods),
            None => accepting_request.accept(),
        };
        let content: OutgoingContent = request.unwrap().try_into().unwrap();
        let content = ReadyContent::try_from(&content).unwrap();
        initiating_request.receive_ready(
            accepting_request.own_user_id(),
            &content,
            accepting_device_data,
        );

        assert!(initiating_request.is_ready());
        assert!(accepting_request.is_ready());
    }

    /// Get a list of all the verification methods, including those used for QR
    /// codes.
    #[cfg(feature = "qrcode")]
    fn all_methods() -> Vec<VerificationMethod> {
        vec![
            VerificationMethod::SasV1,
            VerificationMethod::QrCodeScanV1,
            VerificationMethod::QrCodeShowV1,
            VerificationMethod::ReciprocateV1,
        ]
    }
}
