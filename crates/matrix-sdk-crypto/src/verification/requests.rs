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

//! Changed for Dirac: a verification request, its states, who decides its
//! fate, and the order of its locks.
//!
//! # States
//!
//! A request is `Created` (we asked), `Requested` (we were asked), `Ready`
//! (one side accepted), `Transitioned` (a method began: a comparison of
//! emoji, a QR code shown or scanned), and then `Done` or `Cancelled`. A
//! request that another device of ours answered in our place over to-device
//! messages is `Passive`. A request is **ended for this device** once it is
//! `Done`, `Cancelled` or `Passive`: from then on nothing is sent for it,
//! and it is not going on, so a later request from the same user is not
//! cancelled with it, see `VerificationMachine::insert_request()`.
//!
//! # Who ends a request
//!
//! - The other side, with a cancel or a done (`receive_cancel()`,
//!   `receive_done()`), or this side: the user, a timeout, or a conflict
//!   with another verification with the same user. A method that ends ends
//!   its request.
//! - **Another device of ours**, by answering it, cancelling it or finishing
//!   it ([`VerificationRequest::answered_elsewhere()`]). That is a
//!   transition of the request alone, decided under the request's lock: it
//!   ends a request that is `Requested` or `Ready`, or that shows a QR code
//!   of ours nobody scanned (the code ends with it), and nothing else. Once
//!   a method began here with the user who asked, it runs to its end. Why it
//!   ended is kept with it, [`VerificationRequest::ended_elsewhere()`], so
//!   that an application says "answered on another device" only once the
//!   request ended so. In a room, the request takes the room events of the
//!   user who asked; those in our own name are handed to the
//!   `VerificationMachine` with the device that sent them, as the caller
//!   could tell from how the event was encrypted, and the machine decides in
//!   the order the events come, which is the room's: one sync can carry a
//!   request, another device's answer to it, and the next request from the
//!   same user. The first of our answers in the room's order is the one the
//!   user who asked takes up: this device's own answer coming back first
//!   (`VerificationRequest::answered_here()`) makes a later answer from
//!   another device of ours the spare one, which ends nothing here. An
//!   answer from another device of ours that comes before the request
//!   itself is noted under the lock a request is taken in under, and the
//!   request is not taken in when it comes.
//!
//! # Locks, in the order they are taken
//!
//! 1. the machine's requests set aside for keys (`awaiting_keys`), then
//! 2. the machine's requests (`requests`), then
//! 3. the **request's** state (`VerificationRequest::inner`), then
//! 4. the **cache** of methods (`VerificationCache`'s verifications), then
//! 5. a **method's** state: a comparison's (`Sas::inner`) or a QR code's
//!    (`QrVerification::state`), then
//! 6. the queue of what is to be sent (`VerificationCache`'s outgoing
//!    requests) and the request's note of what ended it (`elsewhere`).
//!
//! Every path takes them in this order, holds none of them across an
//! `.await`, and never holds two of the same kind at once. So a method
//! never takes its request's lock, nor the cache's, under its own:
//! cancelling a method cancels the request first, then the method, one
//! after the other, and a caller that holds the request's lock cancels the
//! method alone (`cancel_alone()`). The cache never cancels a method under
//! its lock: inserting returns the verifications the new one conflicts
//! with, and they are cancelled once no lock is held. A QR code's scan by
//! the other side is taken under its request's lock, so that the request
//! and the code end, or move on, together.
//!
//! # A path that awaits
//!
//! Making a QR code, reading a scanned one, starting a comparison and taking
//! up the other side's start look things up in the store before they can be
//! kept. Each first reads the request, awaits, and then, in one step under
//! the request's lock, checks the request again: it must still be open to
//! that method and not ended, or what was made is dropped and nothing is
//! published, kept, queued or sent, cancellations included. In that step the
//! request moves on, the method goes into the cache, and what is to be sent
//! is queued or returned. A method that the cache finds in conflict with
//! another verification going on with the same user is cancelled there, with
//! its request, and nothing that starts it is returned.
//!
//! A method that finishes stores what it verified, which awaits too. Once
//! stored, it checks again under its own lock: if either side cancelled it
//! meanwhile, the cancellation stays, and no done and no signatures go out
//! for it. What the store recorded stays recorded, as both sides finished
//! the comparison or the scan, and requests for secrets it queued can still
//! go out. The other side's cancel ends the request and its method in one
//! step under the request's lock, so storing the result and the cancel are
//! decided in one order: a method whose result is stored is done, and a
//! cancel after that ends neither. A start whose comparison parameters this
//! side does not take is answered with a cancellation of the flow, which
//! ends the request here too, and a QR code it showed that is not done. A
//! cancel from the other side that comes again, to a request that ended
//! already, is not passed on to our other devices again.
//!
//! The `matrix-sdk` crate sends what answers a request or begins a method of
//! it. In a room that is encrypted, also by the homeserver's word when the
//! sync has not told yet, it first makes the room ready as a send does
//! (members synced, their keys asked for, the room key shared), which can
//! take a while, then looks at the request again, and sends nothing if the
//! request ended meanwhile. Cancellations are sent whatever the request's
//! state.
//!
//! # Requests that cross
//!
//! One verification goes on with a user at a time: a request that comes while
//! another one does ends both. Two that nobody answered yet, sent within
//! moments of each other, are the exception: both sides asked before either
//! heard of the other's request. One counts and goes on, and only the other
//! is cancelled, see `VerificationRequest::counts_over()`. The side whose
//! request does not count is asked by the other one, and accepts it or not.
//! With a client that has no such rule, and cancels both, both end.
//!
//! # Windows left open
//!
//! - **Crossed answers.** Two devices of ours can each accept, and begin a
//!   method, before either sees the other's answer come back in the room;
//!   a start in a room names no device it is for. The device whose answer
//!   is second in the room's order ends its request only if no method began
//!   there; otherwise its method runs until the user who asked cancels it,
//!   it times out, or the codes do not match. The user who asked can ask
//!   again.
//! - **Sending.** What answers a request is checked once more after the
//!   room is made ready, before it is encrypted and sent, not after: an end
//!   that comes while it goes out, which includes sharing the room key with
//!   a device that turned up meanwhile, does not stop it. The user who asked
//!   then gets an answer from a device that ended its request; it is the
//!   crossed answers above.
//! - **The room's order is the order events reach the machine.** An answer
//!   that could not be decrypted at first and is decrypted later, or a
//!   request read back from the homeserver's relations while sync brings
//!   newer events, reaches it out of the room's order. Which of our answers
//!   counts as first can then differ from what the user who asked saw; the
//!   verification goes on with the device that user took up, and the other
//!   device's runs until it is cancelled or times out.
//! - **Requests set aside for keys.** A retry, once it went through every
//!   request set aside, forgets that the keys of their senders whose keys
//!   were asked for before it began are still to be asked for, as they were
//!   just asked for. A request from one of those senders that came during
//!   the retry has its keys asked for only with the next request that sender
//!   sends, and is taken in by the next retry that finds its device.
//! - **What the caller can tell.** A plaintext cancel or done in a room
//!   known not to be encrypted names no device, so the caller cannot hand it
//!   over as another device's; such a request runs until it times out or
//!   the user who asked ends it.

use std::{cmp::Ordering, ops::Add, sync::Arc, time::Duration};

use as_variant::as_variant;
use eyeball::{ObservableWriteGuard, SharedObservable, WeakObservable};
use futures_core::Stream;
use futures_util::StreamExt;
use matrix_sdk_common::locks::Mutex as StdMutex;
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
    CancelInfo, Cancelled, FlowId, IdentitiesBeingVerified, MismatchedCrossSigningIdentity,
    Verification, VerificationStore,
    cache::VerificationCache,
    event_enums::{CancelContent, OutgoingContent, ReadyContent, RequestContent, StartContent},
};
use crate::{
    CryptoStoreError, DeviceData, Sas, SasState,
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

/// Changed for Dirac: how far apart two requests may have been sent that
/// count as crossed, see [`VerificationRequest::counts_over()`]: long enough
/// for a slow sync, and for clocks that differ a little.
const CROSSED: Duration = Duration::from_secs(30);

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

/// Changed for Dirac: what another device of ours did with a request, which
/// ended it here, see [`VerificationRequest::ended_elsewhere()`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndedElsewhere {
    /// The device, as far as the event that said so told.
    pub device_id: Option<OwnedDeviceId>,
    /// What it did.
    pub action: ElsewhereAction,
}

/// Changed for Dirac: what another device of ours did with a request, see
/// [`EndedElsewhere`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElsewhereAction {
    /// It accepted the request, or began a method with the user who asked.
    Answered,
    /// It cancelled the request.
    Cancelled,
    /// It finished the verification.
    Done,
}

/// Changed for Dirac: what our other devices did with a request, as far as
/// this device knows. Written under the request's lock, see the lock order
/// above.
#[derive(Debug, Default)]
struct Elsewhere {
    /// This device's answer came back before any other device's of ours,
    /// in the room's order: it is the one the user who asked takes up.
    answered_here: bool,
    /// What another device of ours did that ended the request here.
    ended: Option<EndedElsewhere>,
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
    // Changed for Dirac: shared by the request's copies, so that the tests
    // of its timeout can make it older.
    creation_time: Arc<StdMutex<Instant>>,
    /// Changed for Dirac: when the request was sent, as its event says.
    sent_at: Option<MilliSecondsSinceUnixEpoch>,
    /// Changed for Dirac: what our other devices did with it.
    elsewhere: Arc<StdMutex<Elsewhere>>,
    /// Changed for Dirac: the cancel this side sent, which a repeated cancel
    /// sends again, as the first may not have reached the other side.
    sent_cancel: Arc<StdMutex<Option<OutgoingVerificationRequest>>>,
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
    /// Changed for Dirac: when the request times out, for a QR code
    /// verification's deadline, see [`QrVerification`].
    #[cfg(feature = "qrcode")]
    deadline: Option<Instant>,
}

impl RequestHandle {
    /// Changed for Dirac: cancels the method with `cancel_method` under the
    /// request's lock, and the request only if that says the method is
    /// cancelled: a method that is committing or done ends neither, see
    /// [`Commit`](super::Commit). A request without its observable any more
    /// leaves the method alone to cancel.
    pub fn cancel_with_method(
        &self,
        cancel_code: &CancelCode,
        cancel_method: impl FnOnce() -> bool,
    ) {
        match self.inner.upgrade() {
            Some(observable) => {
                let mut guard = observable.write();
                if !cancel_method() {
                    return;
                }
                if let Some(updated) = guard.cancel(true, cancel_code) {
                    ObservableWriteGuard::set(&mut guard, updated);
                }
            }
            None => {
                cancel_method();
            }
        }
    }
}

#[cfg(feature = "qrcode")]
impl RequestHandle {
    /// Changed for Dirac: when the request times out, if it was told.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
}

impl From<SharedObservable<InnerRequest>> for RequestHandle {
    fn from(inner: SharedObservable<InnerRequest>) -> Self {
        let inner = inner.downgrade();

        Self {
            inner,
            #[cfg(feature = "qrcode")]
            deadline: None,
        }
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
            creation_time: Arc::new(StdMutex::new(Instant::now())),
            sent_at: Some(MilliSecondsSinceUnixEpoch::now()),
            elsewhere: Default::default(),
            sent_cancel: Default::default(),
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
    ///
    /// Changed for Dirac: with what another device of ours did, if that ended
    /// the request here, see [`CancelInfo::ended_elsewhere()`], read under
    /// the request's lock as the state is.
    pub fn cancel_info(&self) -> Option<CancelInfo> {
        let guard = self.inner.read();
        as_variant!(&*guard, InnerRequest::Cancelled(c) => {
            CancelInfo::from(c.state.clone())
                .with_ended_elsewhere(self.elsewhere.lock().ended.clone())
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
        self.creation_time.lock().elapsed() > VERIFICATION_TIMEOUT
    }

    /// Changed for Dirac: a handle on this request that knows when it times
    /// out, for a QR code verification's deadline.
    #[cfg(feature = "qrcode")]
    fn timed_handle(&self) -> RequestHandle {
        RequestHandle {
            inner: self.inner.downgrade(),
            deadline: Some(*self.creation_time.lock() + VERIFICATION_TIMEOUT),
        }
    }

    /// Changed for Dirac: makes the request as old as if it was made at
    /// `time`, for the tests of its timeout, also in other crates.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn set_creation_time(&self, time: Instant) {
        *self.creation_time.lock() = time;
    }

    /// Get the time left before the verification flow will time out, without
    /// further action.
    pub fn time_remaining(&self) -> Duration {
        self.creation_time
            .lock()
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
            inner.generate_qr_code(self.we_started, self.timed_handle()).await?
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
    /// code, and the code is neither kept nor shown when it did, see "A path
    /// that awaits" above.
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
        let (kept, conflicts) = self.keep_method(&mut guard, state);
        drop(guard);
        self.verification_cache.cancel_conflicts(None, conflicts);

        kept.then_some(verification)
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
                scan_qr_code(data, &r, &r.state, self.we_started, self.timed_handle()).await?
            }
            // Changed for Dirac: only in place of a code that we show and
            // nobody scanned yet.
            InnerRequest::Transitioned(r) if r.open_to_another_method() => {
                scan_qr_code(data, &r, &r.state.ready, self.we_started, self.timed_handle()).await?
            }
            _ => return Ok(None),
        };

        Ok(self.commit_scan(new_state, qr_verification))
    }

    /// Changed for Dirac: takes up a scanned code. The request may have moved
    /// on while the code was read, to a cancel or to a method the other side
    /// chose: it is checked again under the lock that commits the scan, and
    /// nothing is kept when it did, see "A path that awaits" above.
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
        // We may have previously started our own QR verification (e.g. two
        // devices displaying QR code at the same time): the scanned code
        // takes its place.
        let (kept, conflicts) = self.keep_method(&mut guard, new_state);
        drop(guard);
        self.verification_cache.cancel_conflicts(None, conflicts);

        kept.then_some(qr_verification)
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
            creation_time: Arc::new(StdMutex::new(Instant::now())),
            sent_at: None,
            elsewhere: Default::default(),
            sent_cancel: Default::default(),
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

    /// Changed for Dirac: which of two requests with the same user counts,
    /// if they crossed: nobody answered either, and they were sent within
    /// [`CROSSED`] of each other, as when both sides ask at the same moment.
    /// `None` if they did not cross, or cannot be told apart.
    ///
    /// The specification has no rule for requests that cross. This is the one
    /// it has for two starts: the smaller user ID counts, or the smaller
    /// device ID between devices of one user. Every device that finds them
    /// crossed comes to the same answer by it, in whichever order they came.
    /// Where one does not find them crossed, because clocks differ or a third
    /// request came between, its cancels end both, as without this rule. The
    /// request that counts only goes on: the side that was asked still accepts
    /// it, or not.
    pub(crate) fn counts_over(&self, other: &Self) -> Option<bool> {
        if !self.is_unanswered() || !other.is_unanswered() {
            return None;
        }
        let (ours, theirs) = (self.sent_at?.get(), other.sent_at?.get());
        if u64::from(ours).abs_diff(theirs.into()) > CROSSED.as_millis() as u64 {
            return None;
        }
        match self.asked_by()?.cmp(&other.asked_by()?) {
            Ordering::Less => Some(true),
            Ordering::Greater => Some(false),
            Ordering::Equal => None,
        }
    }

    /// Changed for Dirac: whether the side that was asked has yet to answer.
    fn is_unanswered(&self) -> bool {
        matches!(*self.inner.read(), InnerRequest::Created(_) | InnerRequest::Requested(_))
    }

    /// Changed for Dirac: the user and the device that sent the request.
    fn asked_by(&self) -> Option<(OwnedUserId, OwnedDeviceId)> {
        if self.we_started {
            Some((self.account.user_id.clone(), self.account.device_id.clone()))
        } else {
            Some((self.other_user_id.clone(), self.other_device_id()?))
        }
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
    /// up, which the caller made sure of: a request in a room takes room
    /// events only from the user who asked, so it learns of it only through
    /// the `VerificationMachine`, see the module's documentation. Returns
    /// whether it ended, see `VerificationRequest::end_elsewhere()`.
    pub fn answered_elsewhere(&self, device_id: &DeviceId) -> bool {
        self.end_elsewhere(Some(device_id.to_owned()), ElsewhereAction::Answered)
    }

    /// Changed for Dirac: another device of ours, `device_id` as far as the
    /// event told, answered, cancelled or finished the request. A request
    /// still waiting for an answer, one we accepted, or one showing a QR
    /// code of ours that nobody scanned ends here, as one sent to our devices
    /// does when the device that asked says another one answered: cancelled
    /// with [`CancelCode::Accepted`], by them, its code with it. Nothing is
    /// sent, now or when it would have timed out, and it is no longer going
    /// on: another request from the same user is not cancelled with it. Once
    /// a method began here with the user who asked, nothing changes, and an
    /// answer after this device's own, in the room's order, is the spare one
    /// and changes nothing either. Returns whether it ended.
    pub(crate) fn end_elsewhere(
        &self,
        device_id: Option<OwnedDeviceId>,
        action: ElsewhereAction,
    ) -> bool {
        let mut guard = self.inner.write();
        if action == ElsewhereAction::Answered && self.elsewhere.lock().answered_here {
            debug!(
                flow_id = self.flow_id().as_str(),
                "Another device of ours answered after this one, ignoring its answer"
            );
            return false;
        }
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
        // The code ends under the request's lock, which a scan of it takes
        // too: it cannot be scanned in between. Why the request ended is
        // recorded before the code ends, so that whoever sees the code end
        // finds why.
        #[cfg(feature = "qrcode")]
        let qr = as_variant!(&method, Some(Verification::QrV1(qr)) => qr);
        #[cfg(feature = "qrcode")]
        if qr.is_some_and(|qr| !qr.unscanned()) {
            return false;
        }
        #[cfg(not(feature = "qrcode"))]
        let _ = method;
        debug!(
            flow_id = self.flow_id().as_str(),
            device_id = ?device_id,
            ?action,
            "Another device of ours took the verification request up, ending it here"
        );
        self.elsewhere.lock().ended = Some(EndedElsewhere { device_id, action });
        #[cfg(feature = "qrcode")]
        if let Some(qr) = qr
            && !qr.end_unscanned(false, &CancelCode::Accepted)
        {
            self.elsewhere.lock().ended = None;
            return false;
        }
        ObservableWriteGuard::set(&mut guard, InnerRequest::Cancelled(cancelled));
        true
    }

    /// Changed for Dirac: this device's own answer came back in the room
    /// before any other device's of ours: a later one is the spare one, see
    /// [`VerificationRequest::end_elsewhere()`].
    pub(crate) fn answered_here(&self) {
        let _guard = self.inner.write();
        let mut elsewhere = self.elsewhere.lock();
        if elsewhere.ended.is_none() {
            elsewhere.answered_here = true;
        }
    }

    /// Changed for Dirac: what another device of ours did with the request,
    /// if that ended it here. A request that ended so is cancelled with
    /// [`CancelCode::Accepted`], by the other side.
    pub fn ended_elsewhere(&self) -> Option<EndedElsewhere> {
        self.elsewhere.lock().ended.clone()
    }

    /// Cancel the verification request
    pub fn cancel(&self) -> Option<OutgoingVerificationRequest> {
        self.cancel_with_code(CancelCode::User)
    }

    /// Changed for Dirac: public, so that a verification found not to match
    /// can be cancelled with the code that says so.
    pub fn cancel_with_code(&self, cancel_code: CancelCode) -> Option<OutgoingVerificationRequest> {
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

        // Changed for Dirac: its method first, alone, under the request's
        // lock, see the lock order above; one committing or done ends neither
        // the method nor the request, see [`Commit`](super::Commit).
        if let Some(verification) =
            self.verification_cache.get(self.other_user(), self.flow_id().as_str())
        {
            let _ = verification.cancel_alone(cancel_code.clone());
            if verification.committing() {
                debug!(
                    flow_id = self.flow_id().as_str(),
                    "The verification is committing or done, not cancelling it"
                );
                return None;
            }
        }

        if let Some(updated) = guard.cancel(true, &cancel_code) {
            ObservableWriteGuard::set(&mut guard, updated);
            ended_here = true;
        }

        let content = as_variant!(&*guard, InnerRequest::Cancelled(c) => {
            c.state.as_content(self.flow_id())
        })
        .filter(|_| ended_here && !was_passive);

        let request: Option<OutgoingVerificationRequest> = content.map(|c| match c {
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
        // Changed for Dirac: kept, see `VerificationRequest::cancel_again()`.
        if let Some(request) = &request {
            *self.sent_cancel.lock() = Some(request.clone());
        }

        request
    }

    /// Changed for Dirac: the cancel this side sent, again, with a new
    /// transaction ID, for the user's cancel repeated after the first one
    /// may not have reached the other side. `None` if this side did not
    /// cancel the request, or the other side or another device of ours
    /// ended it.
    pub fn cancel_again(&self) -> Option<OutgoingVerificationRequest> {
        let guard = self.inner.read();
        let cancelled_by_us = as_variant!(&*guard, InnerRequest::Cancelled(c) => {
            c.state.cancelled_by_us
        })
        .unwrap_or(false);
        if !cancelled_by_us || self.elsewhere.lock().ended.is_some() {
            return None;
        }
        self.sent_cancel.lock().as_ref().map(super::sent_again)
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
            // Changed for Dirac: a request sent to some devices only is
            // answered by one of them, not by another device of the user.
            InnerRequest::Created(_)
                if !self.recipient_devices.is_empty()
                    && !self.recipient_devices.iter().any(|d| d == content.from_device()) =>
            {
                warn!(
                    flow_id = self.flow_id().as_str(),
                    device_id = content.from_device().as_str(),
                    "A device the request was not sent to answered it; ignoring the answer"
                );
            }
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
        // Changed for Dirac: the request is read, the identities are looked
        // up, and then the start is taken up in one step under the request's
        // lock, see "A path that awaits" above.
        let looked_at = match &*self.inner.read() {
            InnerRequest::Ready(s) => Some((s.store.clone(), s.state.other_device_data.clone())),
            // This is the same as the `Ready` state. We need to support this
            // in the case someone tries QR code verification and notices that
            // they can't scan the QR code for one reason or the other, in that
            // case they are able to transition into the emoji based SAS
            // verification.
            InnerRequest::Transitioned(s) => {
                Some((s.store.clone(), s.state.ready.other_device_data.clone()))
            }
            InnerRequest::Created(_)
            | InnerRequest::Requested(_)
            | InnerRequest::Passive(_)
            | InnerRequest::Done(_)
            | InnerRequest::Cancelled(_) => None,
        };
        let Some((store, other_device_data)) = looked_at else {
            warn!(
                ?sender,
                device_id = content.from_device().as_str(),
                "Received a key verification start event but we're not yet in the ready state"
            );
            return Ok(());
        };

        info!(
            ?sender,
            device = ?content.from_device(),
            method = ?content.method(),
            "Received a new verification start event",
        );

        let identities = match store.get_identities(other_device_data).await {
            Ok(identities) => identities,
            // Changed for Dirac: our private keys are not those of our
            // identity, so the request ends, on the other side too. An error
            // would fail the whole sync the start came with, again each time.
            Err(CryptoStoreError::Backend(error))
                if error.is::<MismatchedCrossSigningIdentity>() =>
            {
                if let Some(request) = self.cancel_with_code(CancelCode::KeyMismatch) {
                    self.verification_cache.add_verification_request(request);
                }
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let conflicts = self.take_start(sender, content, identities);
        self.verification_cache.cancel_conflicts(None, conflicts);

        Ok(())
    }

    /// Changed for Dirac: takes up a start the other side sent, in one step
    /// under the request's lock: nothing is kept, queued or sent when the
    /// request ended while the start was looked at. Returns the
    /// verifications going on with the user that a comparison it began
    /// conflicts with, to be cancelled once the lock is released.
    fn take_start(
        &self,
        sender: &UserId,
        content: &StartContent<'_>,
        identities: IdentitiesBeingVerified,
    ) -> Vec<Verification> {
        let mut guard = self.inner.write();
        let Some(ready) = guard.ready() else {
            debug!(
                flow_id = self.flow_id().as_str(),
                "The verification request ended while a start was looked at, ignoring it"
            );
            return Vec::new();
        };
        let other_device_data = ready.other_device_data.clone();

        // Changed for Dirac: a comparison that the other side started, or that
        // it accepted, is the one both go by: another start, such as the same
        // one again, or one that crossed ours and came late, changes nothing.
        if let StartMethod::SasV1(_) = content.method()
            && let Some(sas) = self.verification_cache.get_sas(sender, self.flow_id().as_str())
            && !matches!(sas.state(), SasState::Created { .. })
        {
            warn!(
                state = ?sas.state(),
                "Ignoring a verification start event for an already started SAS verification"
            );
            return Vec::new();
        }

        match content.method() {
            StartMethod::SasV1(_) => {
                let handle: RequestHandle = self.inner.clone().into();
                let new = match Sas::from_start_event(
                    (*self.flow_id).to_owned(),
                    content,
                    identities,
                    Some(handle),
                    self.we_started,
                ) {
                    Ok(new) => new,
                    Err(c) => {
                        warn!(
                            user_id = ?other_device_data.user_id(),
                            device_id = ?other_device_data.device_id(),
                            content = ?c,
                            "Can't start key verification, canceling.",
                        );
                        self.verification_cache.queue_up_content(
                            other_device_data.user_id(),
                            other_device_data.device_id(),
                            c,
                            None,
                        );
                        // Changed for Dirac: the cancellation names the flow,
                        // which ends the request on the other side too, so it
                        // ends here as well rather than staying ready. A
                        // start is refused only when its comparison
                        // parameters are ones this side does not take. A
                        // method the request went on with, such as a QR
                        // code, ends with it, as the other side's does: the
                        // cancellation queued above is the one sent.
                        let method = as_variant!(
                            &*guard,
                            InnerRequest::Transitioned(s) => s.state.verification.clone()
                        );
                        if let Some(method) = method {
                            let _ = method.cancel_alone(CancelCode::UnknownMethod);
                            // A method committing ends neither, see
                            // [`Commit`](super::Commit).
                            if method.committing() {
                                return Vec::new();
                            }
                        }
                        if let Some(updated) = guard.cancel(true, &CancelCode::UnknownMethod) {
                            ObservableWriteGuard::set(&mut guard, updated);
                        }
                        return Vec::new();
                    }
                };
                let Some(new_state) = guard.transitioned(new.into()) else {
                    return Vec::new();
                };

                match self.verification_cache.get(sender, self.flow_id().as_str()) {
                    Some(Verification::SasV1(_)) => {
                        // If there is already a SAS verification, i.e. we
                        // already started one before the other side tried to
                        // do the same; ignore it if we did and we're the
                        // lexicographically smaller user ID (or device ID if
                        // equal).
                        //
                        // This only applies if both sides sent a start event
                        // and neither of them has been accepted yet, as
                        // checked above.
                        use std::cmp::Ordering;
                        let own_user_id = &self.account.user_id;
                        let own_device_id = &self.account.device_id;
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
                            self.keep_method(&mut guard, new_state).1
                        } else {
                            info!(
                                "Ignored incoming SAS verification from lexicographically larger user/device ID."
                            );
                            Vec::new()
                        }
                    }
                    #[cfg(feature = "qrcode")]
                    Some(old @ Verification::QrV1(_)) => {
                        // If there is already a QR verification, our ability
                        // to transition to SAS depends on how far we got
                        // through the QR flow.
                        let started = as_variant!(&old, Verification::QrV1)
                            .is_some_and(|qr| matches!(qr.state(), QrVerificationState::Started));
                        if started {
                            // it is legit to transition from QR display to SAS
                            info!("Transitioned from QR display to SAS");
                            self.keep_method(&mut guard, new_state).1
                        } else {
                            // otherwise, we've either scanned their QR code,
                            // or they have scanned ours -- i.e., an
                            // `m.key.verification.start` with method
                            // `m.reciprocate.v1` has already been
                            // sent/received and, per the spec, it is too late
                            // to switch to SAS.
                            warn!("Invalid transition from QR to SAS");
                            // Changed for Dirac: the QR code is cancelled,
                            // saying why, and the comparison is not taken up.
                            self.cancel_method_here(
                                &mut guard,
                                &old,
                                CancelCode::UnexpectedMessage,
                            );
                            Vec::new()
                        }
                    }
                    None => {
                        info!("Started a new SAS verification.");
                        self.keep_method(&mut guard, new_state).1
                    }
                }
            }
            #[cfg(feature = "qrcode")]
            StartMethod::ReciprocateV1(_) => {
                if let Some(qr_verification) =
                    self.verification_cache.get_qr(sender, content.flow_id())
                {
                    // Changed for Dirac: under the request's lock, so that
                    // the code is not scanned while the request ends.
                    if let Some(request) = qr_verification.receive_reciprocation(content) {
                        self.verification_cache.add_request(request.into())
                    }
                    if let Some(info) = qr_verification.cancel_info()
                        && let Some(updated) = guard.cancel(true, info.cancel_code())
                    {
                        ObservableWriteGuard::set(&mut guard, updated);
                    }
                    debug!(
                        sender = ?other_device_data.user_id(),
                        device_id = ?other_device_data.device_id(),
                        verification = ?qr_verification,
                        "Received a QR code reciprocation"
                    );
                } else if let Some(sas @ Verification::SasV1(_)) =
                    self.verification_cache.get(sender, content.flow_id())
                {
                    // Changed for Dirac: the other side scanned our code, but
                    // a comparison was chosen meanwhile. Both methods cannot
                    // run in one flow, so it ends.
                    warn!("Received a QR code reciprocation while comparing emoji");
                    self.cancel_method_here(&mut guard, &sas, CancelCode::UnexpectedMessage);
                } else {
                    warn!("Received a QR code reciprocation for an unknown flow");
                }
                Vec::new()
            }
            m => {
                warn!(method = ?m, "Received a key verification start event with an unsupported method");
                Vec::new()
            }
        }
    }

    /// Changed for Dirac: the one step, under the request's lock `guard`, in
    /// which a method this side or the other side chose is kept, see "A path
    /// that awaits" above. The caller checked that the request is open to
    /// it. The request moves on to `state`, and its method goes into the
    /// cache, in place of the request's earlier one, or beside the
    /// verifications going on with the user. If it conflicts with one of
    /// those, it is cancelled here, with the request. Returns whether it was
    /// kept, and the verifications it conflicts with, to be cancelled once
    /// the lock is released.
    fn keep_method(
        &self,
        guard: &mut ObservableWriteGuard<'_, InnerRequest>,
        state: RequestState<Transitioned>,
    ) -> (bool, Vec<Verification>) {
        let verification = state.state.verification.clone();
        ObservableWriteGuard::set(guard, InnerRequest::Transitioned(state));

        if self.verification_cache.get(self.other_user(), self.flow_id().as_str()).is_some() {
            self.verification_cache.replace(verification);
            return (true, Vec::new());
        }
        let conflicts = self.verification_cache.insert_conflicting(verification.clone());
        if conflicts.is_empty() {
            return (true, conflicts);
        }
        self.cancel_method_here(guard, &verification, CancelCode::User);
        (false, conflicts)
    }

    /// Changed for Dirac: cancels the request's method, and the request, under
    /// the request's lock `guard`, queueing what the method sends. A method
    /// committing or committed ends neither, see [`Commit`](super::Commit).
    fn cancel_method_here(
        &self,
        guard: &mut ObservableWriteGuard<'_, InnerRequest>,
        method: &Verification,
        code: CancelCode,
    ) {
        if let Some(request) = method.cancel_alone(code.clone()) {
            self.verification_cache.add_verification_request(request);
        }
        if method.committing() {
            debug!(flow_id = self.flow_id().as_str(), "The method is committing, not cancelling");
            return;
        }
        if let Some(updated) = guard.cancel(true, &code) {
            ObservableWriteGuard::set(guard, updated);
        }
    }

    pub(crate) fn receive_done(&self, sender: &UserId) {
        if sender == self.other_user() {
            trace!(
                other_user = ?self.other_user(),
                flow_id = self.flow_id().as_str(),
                "Marking a verification request as done"
            );

            let mut guard = self.inner.write();
            if let Some(updated) = guard.receive_done() {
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
        // Changed for Dirac: the method the request went on with ends in the
        // same step, under the request's lock, so that its result and this
        // cancel are decided once: a method committing or done ends neither,
        // see [`Commit`](super::Commit).
        if let InnerRequest::Transitioned(s) = &*guard
            && !s.state.verification.cancelled_by_them(content.cancel_code().to_owned())
        {
            debug!(
                flow_id = self.flow_id().as_str(),
                "The verification is committing or done, ignoring a cancel that came after"
            );
            return;
        }
        let Some(updated) = guard.cancel(false, content.cancel_code()) else {
            // Changed for Dirac: a request that ended already, say by the
            // same cancel coming twice, tells the other devices nothing more.
            return;
        };
        ObservableWriteGuard::set(&mut guard, updated);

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
        // and nothing is kept or sent when it did, see "A path that awaits"
        // above.
        let mut guard = self.inner.write();
        if !guard.open_to_our_method() {
            return None;
        }
        // We may have previously started QR verification and generated a QR
        // code. If we now switch to SAS flow, the previous verification has to
        // be replaced. A comparison that conflicts with another verification
        // with the user is cancelled, and its start is not sent.
        let (kept, conflicts) = self.keep_method(&mut guard, new_state);
        drop(guard);
        self.verification_cache.cancel_conflicts(None, conflicts);
        if !kept {
            return None;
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
    ///
    /// Changed for Dirac: a cancelled state carries why it ended, see
    /// [`CancelInfo::ended_elsewhere()`]; the reason is written under the
    /// request's lock before the state, so the state carries it.
    pub fn changes(&self) -> impl Stream<Item = VerificationRequestState> + use<> {
        let elsewhere = self.elsewhere.clone();
        self.inner.subscribe().map(move |s| Self::with_reason(&elsewhere, (&s).into()))
    }

    /// Get the current state the verification request is in.
    ///
    /// To listen to changes to the [`VerificationRequestState`] use the
    /// [`VerificationRequest::changes`] method.
    pub fn state(&self) -> VerificationRequestState {
        let guard = self.inner.read();
        Self::with_reason(&self.elsewhere, (&*guard).into())
    }

    /// Changed for Dirac: `state` with why it ended, if another device of
    /// ours ended it.
    fn with_reason(
        elsewhere: &StdMutex<Elsewhere>,
        state: VerificationRequestState,
    ) -> VerificationRequestState {
        match state {
            VerificationRequestState::Cancelled(info) => VerificationRequestState::Cancelled(
                info.with_ended_elsewhere(elsewhere.lock().ended.clone()),
            ),
            state => state,
        }
    }
}

impl InnerRequest {
    /// Changed for Dirac: the answer this request is ready with, if it is
    /// ready or a method began.
    fn ready(&self) -> Option<&Ready> {
        match self {
            InnerRequest::Ready(s) => Some(&s.state),
            InnerRequest::Transitioned(s) => Some(&s.state.ready),
            _ => None,
        }
    }

    /// Changed for Dirac: this request, ready or with a method under way,
    /// moved on to `verification`.
    fn transitioned(&self, verification: Verification) -> Option<RequestState<Transitioned>> {
        match self {
            InnerRequest::Ready(s) => Some(s.state.to_transitioned(s, verification)),
            InnerRequest::Transitioned(s) => Some(s.state.ready.to_transitioned(s, verification)),
            _ => None,
        }
    }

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

    fn receive_done(&self) -> Option<InnerRequest> {
        let state = InnerRequest::Done(match self {
            InnerRequest::Transitioned(s) => s.clone().into_done(),
            InnerRequest::Passive(s) => s.clone().into_done(),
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
    fn into_done(self) -> RequestState<Done> {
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
                if let Some(own_public_master) = i.master_key().get_first_key() {
                    // We should only generate a Mode 0x01 ("self verification")
                    // QR code if we have the private part of our master key.
                    //
                    // VerificationStore::get_identities has already checked
                    // that the public key in identity_being_verified matches
                    // the private key in private_identity (if present), so we
                    // just need to check that the private key actually exists.

                    let has_private_master = identities.private_identity.has_master_key().await;

                    if has_private_master && identities.can_sign_devices().await {
                        if let Some(device_key) = identities.other_device().ed25519_key() {
                            Some(QrVerification::new_self(
                                request_state.flow_id.as_ref().to_owned(),
                                own_public_master,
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
                            own_public_master,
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
    #[cfg(feature = "qrcode")]
    use ruma::events::secret::request::SecretName;
    use ruma::{
        OwnedDeviceId, UserId, device_id, event_id,
        events::key::verification::{
            VerificationMethod, cancel::CancelCode, start::ToDeviceKeyVerificationStartEventContent,
        },
        owned_device_id, owned_event_id, owned_room_id, room_id,
        to_device::DeviceIdOrAllDevices,
    };
    use strass::assert_let;
    #[cfg(feature = "qrcode")]
    use tokio::sync::Mutex;

    use super::{InnerRequest, Passive, RequestState, VerificationRequest};
    use crate::{
        DeviceData, SasState, VerificationRequestState,
        olm::PrivateCrossSigningIdentity,
        types::requests::{AnyOutgoingRequest, OutgoingVerificationRequest, ToDeviceRequest},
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
    use crate::{
        OwnUserIdentityData,
        olm::Account,
        store::{CryptoStoreWrapper, MemoryStore, types::Changes},
        verification::qrcode::ScanError,
    };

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

    /// Changed for Dirac: a verification by QR code times out five minutes
    /// after its code was made, or at its request's timeout if that comes
    /// first. The cache's garbage collection, which the SDK runs every few
    /// seconds, cancels it then, with its request, and not before.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_a_code_times_out_at_the_earlier_deadline() {
        use ruma::{events::key::verification::cancel::CancelCode, time::Instant};

        let minutes = |m: u64| Duration::from_secs(60 * m);
        for (request_age, left) in [(0, Some(5)), (8, Some(2)), (11, None)] {
            let (alice, alice_store, _bob, bob_store) = setup_stores().await;
            let alice_device_data = DeviceData::from_account(&alice);
            let bob_request = build_test_request(&bob_store, alice_id(), Some(all_methods()));
            let alice_request =
                build_incoming_verification_request(&alice_store, &bob_request).await;
            alice_request.set_creation_time(Instant::now() - minutes(request_age));
            do_accept_request(&alice_request, alice_device_data, &bob_request, Some(all_methods()));
            let code = alice_request.generate_qr_code().await.unwrap().unwrap();
            let remaining = code.deadline().saturating_duration_since(Instant::now());

            if let Some(left) = left {
                assert!(remaining <= minutes(left), "{request_age}: {remaining:?}");
                assert!(remaining > minutes(left) - minutes(1), "{request_age}: {remaining:?}");
                assert!(!code.timed_out());
                assert!(alice_request.verification_cache.garbage_collect().is_empty());
                assert!(!code.is_cancelled() && !alice_request.is_cancelled());
                continue;
            }

            assert!(code.timed_out(), "the request's timeout passed");
            let cancels = alice_request.verification_cache.garbage_collect();
            assert_eq!(cancels.len(), 1, "one cancel goes out");
            assert_eq!(code.cancel_info().unwrap().cancel_code(), &CancelCode::Timeout);
            assert!(alice_request.is_cancelled(), "with the request");
            assert!(alice_request.verification_cache.garbage_collect().is_empty(), "once");
        }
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
        let identities =
            ready.store.get_identities(ready.state.other_device_data.clone()).await.unwrap();
        assert!(alice_request.answered_elsewhere(device_id!("ALICEOTHER")));

        assert!(alice_request.take_start(bob_id(), &start, identities).is_empty());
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

    /// Changed for Dirac: a cancel of ours is sent again on request, to the
    /// same device, with a new transaction ID, as the first may not have
    /// reached the other side. Once the other side ended the request, nothing
    /// is sent.
    #[async_test]
    async fn test_a_repeated_cancel_is_sent_again() {
        let (_alice, alice_store, _bob, bob_store) = setup_stores().await;
        let bob_request = build_test_request(&bob_store, alice_id(), None);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;

        let first = alice_request.cancel().unwrap();
        assert!(alice_request.cancel().is_none(), "nothing is sent by itself after the end");
        let again = alice_request.cancel_again().expect("the cancel is sent again");
        assert_ne!(first.request_id(), again.request_id());
        assert_let!(OutgoingVerificationRequest::ToDevice(first) = first);
        assert_let!(OutgoingVerificationRequest::ToDevice(again) = again);
        let targets = |request: &ToDeviceRequest| {
            let devices = request.messages.values().flat_map(|devices| devices.keys().cloned());
            devices.collect::<Vec<_>>()
        };
        assert_eq!(targets(&first), targets(&again));

        let (_alice, alice_store, _bob, bob_store) = setup_stores().await;
        let bob_request = build_test_request(&bob_store, alice_id(), None);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        let content = OutgoingContent::try_from(bob_request.cancel().unwrap()).unwrap();
        alice_request.receive_cancel(bob_id(), &CancelContent::try_from(&content).unwrap());
        assert!(alice_request.is_cancelled());
        assert!(alice_request.cancel_again().is_none(), "the other side ended it");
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
    async fn test_ready_only_from_a_device_the_request_was_sent_to() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let alice_device_data = DeviceData::from_account(&alice);

        let request_to = |devices: Vec<OwnedDeviceId>| {
            VerificationRequest::new(
                VerificationCache::new(),
                bob_store.clone(),
                FlowId::ToDevice("TEST_FLOW_ID".into()),
                alice_id(),
                devices,
                None,
            )
        };

        // Sent to another device of Alice's: her answer is not taken.
        let bob_request = request_to(vec![owned_device_id!("ANOTHERDEVICE")]);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        let content: OutgoingContent = alice_request.accept().unwrap().try_into().unwrap();
        let content = ReadyContent::try_from(&content).unwrap();
        bob_request.receive_ready(alice_id(), &content, alice_device_data.clone());
        assert!(!bob_request.is_ready());
        assert_matches!(bob_request.state(), VerificationRequestState::Created { .. });

        // Sent to hers: it is.
        let bob_request = request_to(vec![alice.device_id().to_owned()]);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, alice_device_data, &bob_request, None);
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
        assert_eq!(alice_qr.cancel_info().unwrap().cancel_code(), &CancelCode::UnexpectedMessage);
        assert!(alice_request.verification_cache.get_sas(bob_id(), "TEST_FLOW_ID").is_none());
        assert_cancel_sent(&alice_request, &CancelCode::UnexpectedMessage);
    }

    /// Added for Dirac: a request between two devices of ours, ready on both.
    /// Each knows the other one and the identity of `served`. The first holds
    /// the private keys `held` and trusts the identity if `trusted`, the
    /// second does neither.
    #[cfg(feature = "qrcode")]
    async fn requests_between_our_devices(
        served: &PrivateCrossSigningIdentity,
        held: PrivateCrossSigningIdentity,
        trusted: bool,
    ) -> (VerificationRequest, VerificationRequest) {
        let first = Account::with_device_id(alice_id(), device_id!("FIRST"));
        let second = Account::with_device_id(alice_id(), device_id!("SECOND"));
        let mut stores = Vec::new();

        for (account, other, private_identity, trusted) in [
            (&first, &second, held, trusted),
            (&second, &first, PrivateCrossSigningIdentity::empty(alice_id()), false),
        ] {
            let identity = OwnUserIdentityData::from_private(served).await;
            if trusted {
                identity.mark_as_verified();
            }
            let mut changes = Changes::default();
            changes.identities.new.push(identity.into());
            changes.devices.new.push(DeviceData::from_account(other));
            let inner =
                CryptoStoreWrapper::new(account.user_id(), account.device_id(), MemoryStore::new());
            inner.save_changes(changes).await.unwrap();
            stores.push(VerificationStore {
                account: account.static_data.clone(),
                inner: inner.into(),
                private_identity: Mutex::new(private_identity).into(),
            });
        }

        let first_request = build_test_request(&stores[0], alice_id(), Some(all_methods()));
        let second_request = build_incoming_verification_request(&stores[1], &first_request).await;
        let second_device = DeviceData::from_account(&second);
        do_accept_request(&second_request, second_device, &first_request, Some(all_methods()));

        (first_request, second_request)
    }

    /// The code `request` shows, as the other device reads it.
    #[cfg(feature = "qrcode")]
    async fn shown_code(request: &VerificationRequest) -> QrVerificationData {
        let code = request.generate_qr_code().await.unwrap().unwrap();
        QrVerificationData::from_bytes(code.to_bytes().unwrap()).unwrap()
    }

    /// Added for Dirac: a device of ours that does not trust our identity
    /// shows a code that asks the other device to confirm it. One that does
    /// not trust it either refuses: both may only have it from the homeserver.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_only_a_device_that_trusts_our_identity_confirms_it() {
        for trusted in [false, true] {
            let ours = PrivateCrossSigningIdentity::new(alice_id().to_owned());
            let held = PrivateCrossSigningIdentity::empty(alice_id());
            let (first, second) = requests_between_our_devices(&ours, held, trusted).await;

            let code = shown_code(&second).await;
            assert_matches!(code, QrVerificationData::SelfVerificationNoMasterKey(_));
            let scanned = first.scan_qr_code(code).await;

            if trusted {
                assert!(scanned.unwrap().unwrap().reciprocated());
            } else {
                assert_matches!(scanned, Err(ScanError::MissingCrossSigningIdentity(_)));
                assert!(first.is_ready(), "emoji can still be compared");
            }
        }
    }

    /// Added for Dirac: a code vouches for our master key only if this device
    /// holds its private part. Being able to sign devices is not enough.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_a_code_vouches_only_for_a_master_key_we_hold() {
        for holds_master in [false, true] {
            let ours = PrivateCrossSigningIdentity::new(alice_id().to_owned());
            let master = ours.export_secret(&SecretName::CrossSigningMasterKey).await.unwrap();
            let self_signing = ours.export_secret(&SecretName::CrossSigningSelfSigningKey).await;
            let held = PrivateCrossSigningIdentity::empty(alice_id());
            held.import_secrets_unchecked(
                holds_master.then_some(master.as_str()),
                self_signing.as_deref(),
                None,
            )
            .await
            .unwrap();
            assert!(held.can_sign_devices().await);
            let (first, _) = requests_between_our_devices(&ours, held, false).await;

            let code = shown_code(&first).await;
            if holds_master {
                assert_matches!(code, QrVerificationData::SelfVerification(_));
            } else {
                assert_matches!(code, QrVerificationData::SelfVerificationNoMasterKey(_));
            }
        }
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
        let InnerRequest::Ready(ready) = alice_request.inner.get() else {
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
    /// cancelled, as always, without waiting on a lock (keeping the start
    /// cancels the request it belongs to, which used to wait on the lock the
    /// start held), and the start is not returned to be sent: its request
    /// ended.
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
        assert_matches!(started, Ok(Ok(false)), "the start should come back, unsent");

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

    /// Changed for Dirac: another start once a comparison was accepted, the
    /// same one again or one this side does not take, changes nothing: the
    /// comparison goes on.
    #[async_test]
    async fn test_second_start_after_sas_was_accepted_is_ignored() {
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

        alice_request.receive_start(bob_id(), &content).await.unwrap();
        let StartContent::ToDevice(other) = &content else { panic!("sent to the device") };
        let mut other = serde_json::to_value(other).unwrap();
        other["key_agreement_protocols"] = serde_json::json!(["org.example.unknown"]);
        let other: ToDeviceKeyVerificationStartEventContent =
            serde_json::from_value(other).unwrap();
        alice_request.receive_start(bob_id(), &StartContent::ToDevice(&other)).await.unwrap();

        assert!(!alice_request.is_cancelled());
        assert!(alice_request.verification_cache.outgoing_requests().is_empty());
        // The one in the cache is still the accepted one: what is done with
        // it shows there.
        let same = alice_request.verification_cache.get_sas(bob_id(), "TEST_FLOW_ID").unwrap();
        assert!(same.has_been_accepted() && !same.is_cancelled());
        let _ = same.cancel();
        assert!(alice_sas.is_cancelled());
    }

    /// Changed for Dirac: a second start does not replace a comparison the
    /// other side started and we did not accept yet either, whichever side
    /// sorts first.
    #[async_test]
    async fn test_second_start_before_sas_is_accepted_is_ignored() {
        let (alice, alice_store, bob, bob_store) = setup_stores().await;

        // Bob starts.
        let bob_request = build_test_request(&bob_store, alice_id(), None);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, DeviceData::from_account(&alice), &bob_request, None);
        start_twice(&bob_request, &alice_request, bob_id()).await;

        // Alice starts.
        let alice_request = build_test_request(&alice_store, bob_id(), None);
        let bob_request = build_incoming_verification_request(&bob_store, &alice_request).await;
        do_accept_request(&bob_request, DeviceData::from_account(&bob), &alice_request, None);
        start_twice(&alice_request, &bob_request, alice_id()).await;

        async fn start_twice(
            starting: &VerificationRequest,
            receiving: &VerificationRequest,
            sender: &UserId,
        ) {
            let (_, request) = starting.start_sas().await.unwrap().unwrap();
            let content: OutgoingContent = request.try_into().unwrap();
            let content = StartContent::try_from(&content).unwrap();
            receiving.receive_start(sender, &content).await.unwrap();
            let first = receiving.verification_cache.get_sas(sender, "TEST_FLOW_ID").unwrap();
            assert_matches!(first.state(), SasState::Started { .. });

            receiving.receive_start(sender, &content).await.unwrap();

            // The one in the cache is still the first one: what is done with
            // it shows in the first.
            let kept = receiving.verification_cache.get_sas(sender, "TEST_FLOW_ID").unwrap();
            assert!(kept.accept().is_some());
            assert!(first.has_been_accepted());
        }
    }

    /// Changed for Dirac: a start that comes while our private keys are not
    /// those of our identity ends the request with a cancellation, and is no
    /// error, which would fail the sync it came with.
    #[async_test]
    async fn test_start_with_mismatched_own_keys_cancels() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;

        let bob_request = build_test_request(&bob_store, alice_id(), None);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, DeviceData::from_account(&alice), &bob_request, None);

        *alice_store.private_identity.lock().await =
            PrivateCrossSigningIdentity::new(alice_id().to_owned());

        let (_, request) = bob_request.start_sas().await.unwrap().unwrap();
        let content: OutgoingContent = request.try_into().unwrap();
        let content = StartContent::try_from(&content).unwrap();
        alice_request.receive_start(bob_id(), &content).await.unwrap();

        assert!(alice_request.verification_cache.get_sas(bob_id(), "TEST_FLOW_ID").is_none());
        assert_let!(VerificationRequestState::Cancelled(info) = alice_request.state());
        assert_eq!(info.cancel_code(), &CancelCode::KeyMismatch);
        assert_cancel_sent(&alice_request, &CancelCode::KeyMismatch);
    }

    /// Changed for Dirac: a second start while the comparison's result is
    /// being stored ends neither the comparison nor the request: the result
    /// is decided, see [`Commit`](super::Commit).
    #[async_test]
    async fn test_second_start_while_committing_ends_nothing() {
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
        for sent in alice_request.verification_cache.outgoing_requests() {
            alice_request.verification_cache.mark_request_as_sent(sent.request_id());
        }
        alice_sas.committing_for_tests();

        alice_request.receive_start(bob_id(), &content).await.unwrap();

        assert!(!alice_sas.is_cancelled());
        assert!(!alice_request.is_cancelled(), "{:?}", alice_request.state());
        assert!(alice_request.verification_cache.outgoing_requests().is_empty());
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

    /// Changed for Dirac: Alice shows a code, and another device of hers
    /// ends the request while she cancels the code, on two threads, many
    /// times over. Both come back: each path takes the request's lock before
    /// the code's, see the lock order above. The code's cancel used to take
    /// them the other way round.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_ending_elsewhere_while_the_code_is_cancelled_never_deadlocks() {
        for _ in 0..50 {
            let (alice, alice_store, _bob, bob_store) = setup_stores().await;
            let alice_device_data = DeviceData::from_account(&alice);
            let bob_request = build_test_request(&bob_store, alice_id(), Some(all_methods()));
            let alice_request =
                build_incoming_verification_request(&alice_store, &bob_request).await;
            do_accept_request(&alice_request, alice_device_data, &bob_request, Some(all_methods()));
            let code = alice_request.generate_qr_code().await.unwrap().unwrap();

            let (sender, receiver) = std::sync::mpsc::channel();
            let ending = alice_request.clone();
            let ended = sender.clone();
            std::thread::spawn(move || {
                ending.answered_elsewhere(device_id!("ALICEOTHER"));
                ended.send(()).unwrap();
            });
            let cancelling = code.clone();
            std::thread::spawn(move || {
                let _ = cancelling.cancel();
                sender.send(()).unwrap();
            });
            for _ in 0..2 {
                receiver.recv_timeout(Duration::from_secs(10)).expect("both should come back");
            }
            assert!(alice_request.is_cancelled());
            assert!(code.is_cancelled());
        }
    }

    /// Changed for Dirac: Bob scans the code Alice shows and his reciprocation
    /// arrives, while another device of Alice's answers the request. Taken
    /// under the request's lock, whichever comes first decides: the answer
    /// first ends the request and the code, and the reciprocation is dropped;
    /// the reciprocation first begins the method with Bob, and the answer
    /// changes nothing.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_a_reciprocation_and_an_answer_elsewhere_decide_in_order() {
        for answer_first in [true, false] {
            let (alice, alice_store, _bob, bob_store) = setup_stores().await;
            let alice_device_data = DeviceData::from_account(&alice);
            let bob_request = build_test_request(&bob_store, alice_id(), Some(all_methods()));
            let alice_request =
                build_incoming_verification_request(&alice_store, &bob_request).await;
            do_accept_request(&alice_request, alice_device_data, &bob_request, Some(all_methods()));
            let alice_code = alice_request.generate_qr_code().await.unwrap().unwrap();
            for sent in alice_request.verification_cache.outgoing_requests() {
                alice_request.verification_cache.mark_request_as_sent(sent.request_id());
            }

            let data = QrVerificationData::from_bytes(alice_code.to_bytes().unwrap()).unwrap();
            let bob_qr = bob_request.scan_qr_code(data).await.unwrap().unwrap();
            let reciprocation: OutgoingContent = bob_qr.reciprocate().unwrap().try_into().unwrap();
            let reciprocation = StartContent::try_from(&reciprocation).unwrap();

            if answer_first {
                assert!(alice_request.answered_elsewhere(device_id!("ALICEOTHER")));
                alice_request.receive_start(bob_id(), &reciprocation).await.unwrap();
                ended_quietly(&alice_request);
                assert!(alice_code.is_cancelled());
                assert!(!alice_code.has_been_scanned(), "the reciprocation is dropped");
                assert!(alice_request.verification_cache.outgoing_requests().is_empty());
            } else {
                alice_request.receive_start(bob_id(), &reciprocation).await.unwrap();
                assert!(alice_code.has_been_scanned());
                assert!(!alice_request.answered_elsewhere(device_id!("ALICEOTHER")));
                assert!(!alice_request.is_cancelled());
                assert!(!alice_code.is_cancelled());
                assert!(alice_request.ended_elsewhere().is_none());
            }
        }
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

    /// Changed for Dirac: a start that names no method both sides know is
    /// answered with a cancellation of the flow, and the request ends with
    /// it rather than staying ready.
    #[async_test]
    async fn test_a_refused_start_ends_the_request() {
        let (alice, alice_store, bob, bob_store) = setup_stores().await;
        let bob_request = build_test_request(&bob_store, alice_id(), None);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, DeviceData::from_account(&alice), &bob_request, None);
        let queued = alice_request.verification_cache.outgoing_requests().len();

        let content: ToDeviceKeyVerificationStartEventContent =
            serde_json::from_value(serde_json::json!({
                "from_device": bob.device_id(),
                "transaction_id": bob_request.flow_id().as_str(),
                "method": "m.sas.v1",
                "key_agreement_protocols": ["org.example.unknown"],
                "hashes": ["sha256"],
                "message_authentication_codes": ["hkdf-hmac-sha256.v2"],
                "short_authentication_string": ["decimal"],
            }))
            .unwrap();
        let start = StartContent::ToDevice(&content);
        alice_request.receive_start(bob.user_id(), &start).await.unwrap();

        assert_let!(VerificationRequestState::Cancelled(info) = alice_request.state());
        assert_eq!(info.cancel_code(), &CancelCode::UnknownMethod);
        assert_eq!(
            alice_request.verification_cache.outgoing_requests().len(),
            queued + 1,
            "the cancellation, once"
        );
    }

    /// Changed for Dirac: Alice shows a QR code, and Bob sends a start whose
    /// comparison parameters she does not take: the request ends, and the
    /// code with it.
    #[async_test]
    #[cfg(feature = "qrcode")]
    async fn test_a_refused_start_ends_the_code_shown() {
        let (alice, alice_store, bob, bob_store) = setup_stores().await;
        let bob_request = build_test_request(&bob_store, alice_id(), Some(all_methods()));
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        let alice_device_data = DeviceData::from_account(&alice);
        do_accept_request(&alice_request, alice_device_data, &bob_request, Some(all_methods()));
        let code = alice_request.generate_qr_code().await.unwrap().unwrap();

        let content: ToDeviceKeyVerificationStartEventContent =
            serde_json::from_value(serde_json::json!({
                "from_device": bob.device_id(),
                "transaction_id": bob_request.flow_id().as_str(),
                "method": "m.sas.v1",
                "key_agreement_protocols": ["org.example.unknown"],
                "hashes": ["sha256"],
                "message_authentication_codes": ["hkdf-hmac-sha256.v2"],
                "short_authentication_string": ["decimal"],
            }))
            .unwrap();
        let start = StartContent::ToDevice(&content);
        alice_request.receive_start(bob.user_id(), &start).await.unwrap();

        assert_let!(VerificationRequestState::Cancelled(info) = alice_request.state());
        assert_eq!(info.cancel_code(), &CancelCode::UnknownMethod);
        assert!(code.is_cancelled());
        assert!(code.cancel().is_none(), "nothing more to send for the code");
    }

    /// Changed for Dirac: the other side's cancel coming twice tells our
    /// other devices once that the request ended.
    #[async_test]
    async fn test_a_cancel_that_comes_twice_is_passed_on_once() {
        let (alice, alice_store, _bob, bob_store) = setup_stores().await;
        let bob_request = build_test_request(&bob_store, alice_id(), None);
        let alice_request = build_incoming_verification_request(&alice_store, &bob_request).await;
        do_accept_request(&alice_request, DeviceData::from_account(&alice), &bob_request, None);

        let content = OutgoingContent::try_from(alice_request.cancel().unwrap()).unwrap();
        let content = CancelContent::try_from(&content).unwrap();
        bob_request.receive_cancel(alice_id(), &content);
        let queued = bob_request.verification_cache.outgoing_requests().len();
        bob_request.receive_cancel(alice_id(), &content);

        assert_matches!(bob_request.state(), VerificationRequestState::Cancelled(_));
        assert_eq!(bob_request.verification_cache.outgoing_requests().len(), queued);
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
