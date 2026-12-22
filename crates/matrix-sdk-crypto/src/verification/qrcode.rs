// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2021 The Matrix.org Foundation C.I.C.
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

use std::{sync::Arc, time::Duration};

use as_variant::as_variant;
use eyeball::{ObservableWriteGuard, SharedObservable};
use futures_core::Stream;
use futures_util::StreamExt;
use matrix_sdk_common::locks::Mutex as StdMutex;
use matrix_sdk_qrcode::{
    EncodingError, QrVerificationData, SelfVerificationData, SelfVerificationNoMasterKey,
    VerificationData, qrcode::QrCode,
};
use rand::{Rng, rng};
use ruma::{
    DeviceId, OwnedDeviceId, OwnedUserId, RoomId, TransactionId, UserId,
    api::client::keys::upload_signatures::v3::Request as SignatureUploadRequest,
    events::{
        AnyMessageLikeEventContent, AnyToDeviceEventContent,
        key::verification::{
            cancel::CancelCode,
            done::{KeyVerificationDoneEventContent, ToDeviceKeyVerificationDoneEventContent},
            start::{
                KeyVerificationStartEventContent, ReciprocateV1Content, StartMethod,
                ToDeviceKeyVerificationStartEventContent,
            },
        },
        relation::Reference,
    },
    serde::Base64,
    time::Instant,
};
use thiserror::Error;
use tracing::{debug, trace, warn};
use vodozemac::Ed25519PublicKey;

use super::{
    CancelInfo, Cancelled, Commit, Done, FlowId, IdentitiesBeingVerified, VerificationResult,
    VerificationStore, store_failed_code,
    event_enums::{CancelContent, DoneContent, OutgoingContent, OwnedStartContent, StartContent},
    requests::RequestHandle,
};
use crate::{
    CryptoStoreError, DeviceData, UserIdentityData,
    types::requests::{OutgoingVerificationRequest, RoomMessageRequest, ToDeviceRequest},
};

const SECRET_SIZE: usize = 16;

/// Changed for Dirac: how long a verification by QR code may take, as a
/// comparison of emoji may, from when the code is made or scanned. It ends at
/// its request's timeout if that comes first.
const MAX_AGE: Duration = Duration::from_secs(60 * 5);

/// Changed for Dirac: the deadline of a verification by QR code made or
/// scanned now, for the request of `handle`, see [`MAX_AGE`].
fn deadline(handle: Option<&RequestHandle>) -> Instant {
    let own = Instant::now() + MAX_AGE;
    handle.and_then(RequestHandle::deadline).map_or(own, |request| request.min(own))
}

/// An error for the different failure modes that can happen during the
/// validation of a scanned QR code.
#[derive(Debug, Error)]
pub enum ScanError {
    /// An IO error inside the crypto store happened during the validation of
    /// the QR code scan.
    #[error(transparent)]
    Store(#[from] CryptoStoreError),
    /// A key mismatch happened during the validation of the QR code scan.
    #[error("The keys that are being verified didn't match (expected {expected}, found {found})")]
    KeyMismatch {
        /// The expected ed25519 key.
        expected: String,
        /// The ed25519 key that we got.
        found: String,
    },
    /// One of the users that is participating in this verification doesn't have
    /// a valid cross signing identity.
    #[error("The user {0} is missing a valid cross signing identity")]
    MissingCrossSigningIdentity(OwnedUserId),
    /// The device of the user that is participating in this verification
    /// doesn't have a valid device key.
    #[error("The user's {0} device {1} is not E2E capable")]
    MissingDeviceKeys(OwnedUserId, OwnedDeviceId),
    /// The ID uniquely identifying this verification flow didn't match to the
    /// one that has been scanned.
    #[error("The unique verification flow id did not match (expected {expected}, found {found})")]
    FlowIdMismatch {
        /// The expected verification flow id.
        expected: String,
        /// The verification flow id that we instead got.
        found: String,
    },
    /// Changed for Dirac: the QR code is of a kind that does not fit who
    /// takes part: one that verifies our own devices in a verification with
    /// another user, or one that verifies two users between our own devices.
    #[error("The QR code does not fit who takes part in this verification")]
    ModeMismatch,
    /// Changed for Dirac: the two sides did not agree that this side scans
    /// and the other shows a code.
    #[error("Scanning a QR code was not agreed on in this verification")]
    MethodNotAgreed,
}

/// An Enum describing the state the QrCode verification is in.
#[derive(Debug, Clone)]
pub enum QrVerificationState {
    /// The QR verification has been started.
    ///
    /// We have received the other device's details (from the
    /// `m.key.verification.request` or `m.key.verification.ready`) and
    /// established the shared secret, so can display the QR code.
    ///
    /// Note that despite the name of this state, we have not yet sent or
    /// received an `m.key.verification.start` message.
    Started,
    /// The QR verification has been scanned by the other side.
    Scanned,
    /// We have confirmed the other side's scan of the QR code.
    Confirmed,
    /// We have successfully scanned the QR code and are able to send a
    /// reciprocation event.
    ///
    /// Call `QrVerification::reciprocate` to build the reciprocation message.
    ///
    /// Note that, despite the name of this state, we have not necessarily yet
    /// sent the `m.reciprocate.v1` message.
    Reciprocated,
    /// The verification process has been successfully concluded.
    Done {
        /// The list of devices that has been verified.
        verified_devices: Vec<DeviceData>,
        /// The list of user identities that has been verified.
        verified_identities: Vec<UserIdentityData>,
    },
    /// The verification process has been cancelled.
    Cancelled(CancelInfo),
}

impl From<&InnerState> for QrVerificationState {
    fn from(value: &InnerState) -> Self {
        match value {
            InnerState::Created(_) => Self::Started,
            InnerState::Scanned(_) => Self::Scanned,
            InnerState::Confirmed(_) => Self::Confirmed,
            InnerState::Reciprocated(_) => Self::Reciprocated,
            InnerState::Done(s) => Self::Done {
                verified_devices: s.state.verified_devices.to_vec(),
                verified_identities: s.state.verified_master_keys.to_vec(),
            },
            InnerState::Cancelled(s) => Self::Cancelled(s.state.to_owned().into()),
        }
    }
}

/// An object controlling QR code style key verification flows.
#[derive(Clone)]
pub struct QrVerification {
    flow_id: FlowId,
    inner: Arc<QrVerificationData>,
    state: SharedObservable<InnerState>,
    /// Changed for Dirac: where the verification stands with storing what it
    /// verified, decided under `state`'s lock, see [`Commit`].
    commit: SharedObservable<Commit>,
    identities: IdentitiesBeingVerified,
    request_handle: Option<RequestHandle>,
    we_started: bool,
    /// Changed for Dirac: the cancel this side sent, see
    /// [`QrVerification::cancel_again()`].
    sent_cancel: Arc<StdMutex<Option<OutgoingVerificationRequest>>>,
    /// Changed for Dirac: the reciprocation of a scanned code, made once, see
    /// [`QrVerification::reciprocate()`].
    reciprocation: Arc<StdMutex<Option<OutgoingVerificationRequest>>>,
    /// Changed for Dirac: when the verification times out, see [`MAX_AGE`];
    /// shared by its copies, so that the tests of the timeout can move it.
    deadline: Arc<StdMutex<Instant>>,
}

#[cfg(not(tarpaulin_include))]
impl std::fmt::Debug for QrVerification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrVerification")
            .field("flow_id", &self.flow_id)
            .field("inner", &self.inner)
            .field("state", &self.state)
            .finish()
    }
}

impl QrVerification {
    /// Has the QR verification been scanned by the other side.
    ///
    /// When the verification object is in this state it's required that the
    /// user confirms that the other side has scanned the QR code.
    pub fn has_been_scanned(&self) -> bool {
        matches!(*self.state.read(), InnerState::Scanned(_))
    }

    /// Has the scanning of the QR code been confirmed by us.
    pub fn has_been_confirmed(&self) -> bool {
        matches!(*self.state.read(), InnerState::Confirmed(_))
    }

    /// Get our own user id.
    pub fn user_id(&self) -> &UserId {
        self.identities.user_id()
    }

    /// Get the user id of the other user that is participating in this
    /// verification flow.
    pub fn other_user_id(&self) -> &UserId {
        self.identities.other_user_id()
    }

    /// Get the device ID of the other side.
    pub fn other_device_id(&self) -> &DeviceId {
        self.identities.other_device_id()
    }

    /// Get the device of the other user.
    pub fn other_device(&self) -> &DeviceData {
        self.identities.other_device()
    }

    /// Did we initiate the verification request
    pub fn we_started(&self) -> bool {
        self.we_started
    }

    /// Get info about the cancellation if the verification flow has been
    /// cancelled.
    pub fn cancel_info(&self) -> Option<CancelInfo> {
        as_variant!(&*self.state.read(), InnerState::Cancelled(c) => {
            c.state.clone().into()
        })
    }

    /// Has the verification flow completed.
    pub fn is_done(&self) -> bool {
        matches!(*self.state.read(), InnerState::Done(_))
    }

    /// Has the verification flow been cancelled.
    pub fn is_cancelled(&self) -> bool {
        matches!(*self.state.read(), InnerState::Cancelled(_))
    }

    /// Changed for Dirac: has the verification timed out: five minutes after
    /// the code was made or scanned, or at its request's timeout if that
    /// comes first. A verification that timed out is not completed.
    pub fn timed_out(&self) -> bool {
        Instant::now() > *self.deadline.lock()
    }

    /// Changed for Dirac: cancels the verification, and its request, if it
    /// timed out and is neither over nor storing its result.
    pub(crate) fn cancel_if_timed_out(&self) -> Option<OutgoingVerificationRequest> {
        if self.is_cancelled() || self.is_done() || self.committing() || !self.timed_out() {
            None
        } else {
            self.cancel_with_code(CancelCode::Timeout)
        }
    }

    /// Changed for Dirac: moves the deadline to `deadline`, for the tests of
    /// the timeout, also in other crates.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn set_deadline(&self, deadline: Instant) {
        *self.deadline.lock() = deadline;
    }

    /// Changed for Dirac: when the verification times out.
    #[cfg(test)]
    pub(crate) fn deadline(&self) -> Instant {
        *self.deadline.lock()
    }

    /// Is this a verification that is verifying one of our own devices
    pub fn is_self_verification(&self) -> bool {
        self.identities.is_self_verification()
    }

    /// Have we successfully scanned the QR code and are able to send a
    /// reciprocation event.
    pub fn reciprocated(&self) -> bool {
        matches!(*self.state.read(), InnerState::Reciprocated(_))
    }

    /// Get the unique ID that identifies this QR code verification flow.
    pub fn flow_id(&self) -> &FlowId {
        &self.flow_id
    }

    /// Get the room id if the verification is happening inside a room.
    pub fn room_id(&self) -> Option<&RoomId> {
        match self.flow_id() {
            FlowId::ToDevice(_) => None,
            FlowId::InRoom(r, _) => Some(r),
        }
    }

    /// Generate a QR code object that is representing this verification flow.
    ///
    /// The `QrCode` can then be rendered as an image or as an unicode string.
    ///
    /// The [`to_bytes()`](#method.to_bytes) method can be used to instead
    /// output the raw bytes that should be encoded as a QR code.
    pub fn to_qr_code(&self) -> Result<QrCode, EncodingError> {
        self.inner.to_qr_code()
    }

    /// Generate a the raw bytes that should be encoded as a QR code is
    /// representing this verification flow.
    ///
    /// The [`to_qr_code()`](#method.to_qr_code) method can be used to instead
    /// output a `QrCode` object that can be rendered.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncodingError> {
        self.inner.to_bytes()
    }

    /// Cancel the verification flow.
    pub fn cancel(&self) -> Option<OutgoingVerificationRequest> {
        self.cancel_with_code(CancelCode::User)
    }

    /// Cancel the verification.
    ///
    /// This cancels the verification with given `CancelCode`.
    ///
    /// **Note**: This method should generally not be used, the [`cancel()`]
    /// method should be preferred. The SDK will automatically cancel with the
    /// appropriate cancel code, user initiated cancellations should only cancel
    /// with the `CancelCode::User`
    ///
    /// Returns None if the `Sas` object is already in a canceled state,
    /// otherwise it returns a request that needs to be sent out.
    ///
    /// [`cancel()`]: #method.cancel
    pub fn cancel_with_code(&self, code: CancelCode) -> Option<OutgoingVerificationRequest> {
        // Changed for Dirac: the code under the request's lock, and the
        // request only if the code is cancelled then: one committing ends
        // neither, see [`Commit`]. A request's lock is never taken under a
        // method's, see the lock order in `verification::requests`.
        let mut request = None;
        let mut cancel = || {
            request = self.cancel_alone(code.clone());
            self.is_cancelled()
        };
        match &self.request_handle {
            Some(handle) => handle.cancel_with_method(&code, cancel),
            None => {
                cancel();
            }
        }
        // Changed for Dirac: kept, see [`QrVerification::cancel_again()`].
        if let Some(request) = &request {
            *self.sent_cancel.lock() = Some(request.clone());
        }
        request
    }

    /// Changed for Dirac: the cancel this side sent, again, with a new
    /// transaction ID and the first one's code and reason, for the user's
    /// cancel repeated after the first one may not have reached the other
    /// side. `None` if this side did not cancel the verification.
    pub fn cancel_again(&self) -> Option<OutgoingVerificationRequest> {
        if !self.cancel_info().is_some_and(|info| info.cancelled_by_us()) {
            return None;
        }
        self.sent_cancel.lock().as_ref().map(super::sent_again)
    }

    /// Changed for Dirac: cancel the verification alone, leaving its request
    /// to the caller, who may hold the request's lock, see the lock order in
    /// `verification::requests`.
    pub(crate) fn cancel_alone(&self, code: CancelCode) -> Option<OutgoingVerificationRequest> {
        self.cancel_alone_by(true, code)
    }

    /// Changed for Dirac: the other side cancelled the verification, as its
    /// request's cancel tells, under the request's lock. Says whether the
    /// verification is cancelled now: not if it is committing or done, see
    /// [`Commit`], when the cancel ends nothing.
    pub(crate) fn cancelled_by_them(&self, code: CancelCode) -> bool {
        let _ = self.cancel_alone_by(false, code);
        self.is_cancelled()
    }

    /// Changed for Dirac: whether the verification is committing or done,
    /// see [`Commit`]: no cancel ends it.
    pub(crate) fn committing(&self) -> bool {
        self.commit.get().decided()
    }

    /// A verification that is committing, or done with its result stored,
    /// stays so, see [`Commit`].
    fn cancel_alone_by(
        &self,
        by_us: bool,
        code: CancelCode,
    ) -> Option<OutgoingVerificationRequest> {
        let mut state = self.state.write();
        if self.commit.get().decided() {
            return None;
        }

        let new_state = QrState::<Cancelled>::new(by_us, code);
        let content = new_state.as_content(self.flow_id());

        match &*state {
            InnerState::Confirmed(_)
            | InnerState::Created(_)
            | InnerState::Scanned(_)
            | InnerState::Reciprocated(_) => {
                ObservableWriteGuard::set(&mut state, InnerState::Cancelled(new_state));
                by_us.then(|| self.content_to_request(content))
            }
            InnerState::Done(_) | InnerState::Cancelled(_) => None,
        }
    }

    /// Changed for Dirac: whether this is a code we show that nobody scanned
    /// yet, see [`QrVerification::end_unscanned()`].
    pub(crate) fn unscanned(&self) -> bool {
        matches!(*self.state.read(), InnerState::Created(_))
    }

    /// Changed for Dirac: end a code we show that nobody scanned, as its
    /// request ended without telling the other side, see
    /// `VerificationRequest::answered_elsewhere()`: nothing is sent, now or
    /// when it would have timed out. Says whether it ended.
    pub(crate) fn end_unscanned(&self, cancelled_by_us: bool, code: &CancelCode) -> bool {
        let mut state = self.state.write();
        if !matches!(*state, InnerState::Created(_)) {
            return false;
        }
        let ended = QrState::<Cancelled>::new(cancelled_by_us, code.clone());
        ObservableWriteGuard::set(&mut state, InnerState::Cancelled(ended));
        true
    }

    /// Notify the other side that we have successfully scanned the QR code and
    /// that the QR verification flow can start.
    ///
    /// This will return some `OutgoingContent` if the object is in the correct
    /// state to start the verification flow, otherwise `None`.
    ///
    /// Changed for Dirac: the same request each time, with the same
    /// transaction ID, so that one sent again after its send failed, as its
    /// answer may only have been lost, reaches the other side once: the
    /// homeserver takes a transaction ID once. A second start of the same
    /// verification would end it there.
    pub fn reciprocate(&self) -> Option<OutgoingVerificationRequest> {
        match &*self.state.read() {
            InnerState::Reciprocated(s) => Some(
                self.reciprocation
                    .lock()
                    .get_or_insert_with(|| self.content_to_request(s.as_content(self.flow_id())))
                    .clone(),
            ),
            InnerState::Created(_)
            | InnerState::Scanned(_)
            | InnerState::Confirmed(_)
            | InnerState::Done(_)
            | InnerState::Cancelled(_) => None,
        }
    }

    /// Confirm that the other side has scanned our QR code.
    pub fn confirm_scanning(&self) -> Option<OutgoingVerificationRequest> {
        debug!("User confirmed other side scanned our QR code");
        // Changed for Dirac: too late, the verification ends instead.
        if let Some(cancel) = self.cancel_if_timed_out() {
            return Some(cancel);
        }
        let mut state = self.state.write();

        match &*state {
            InnerState::Scanned(s) => {
                let new_state = s.clone().confirm_scanning();
                let content = new_state.as_content(&self.flow_id);
                ObservableWriteGuard::set(&mut state, InnerState::Confirmed(new_state));

                Some(self.content_to_request(content))
            }
            InnerState::Created(_)
            | InnerState::Cancelled(_)
            | InnerState::Confirmed(_)
            | InnerState::Reciprocated(_)
            | InnerState::Done(_) => None,
        }
    }

    fn content_to_request(&self, content: OutgoingContent) -> OutgoingVerificationRequest {
        match content {
            OutgoingContent::Room(room_id, content) => {
                RoomMessageRequest { room_id, txn_id: TransactionId::new(), content }.into()
            }
            OutgoingContent::ToDevice(c) => ToDeviceRequest::with_id(
                self.identities.other_user_id(),
                self.identities.other_device_id().to_owned(),
                &c,
                TransactionId::new(),
            )
            .into(),
        }
    }

    /// Changed for Dirac: returns `None` if the verification was cancelled
    /// before what it verified could be stored, or another call is storing
    /// it: nothing is stored then, and nothing is sent or uploaded for it.
    ///
    /// Whether the cancellation or the result wins is decided in one step,
    /// under the verification's lock, before anything is stored, see
    /// [`Commit`]: once committing, a cancel from either side ends nothing.
    async fn mark_as_done(
        &self,
        new_state: QrState<Done>,
    ) -> Result<
        Option<(Option<OutgoingVerificationRequest>, Option<SignatureUploadRequest>)>,
        CryptoStoreError,
    > {
        {
            let state = self.state.write();
            if !matches!(&*state, InnerState::Confirmed(_) | InnerState::Reciprocated(_))
                || self.commit.get() != Commit::Open
            {
                debug!("The QR verification ended before it could be marked as done");
                return Ok(None);
            }
            // Changed for Dirac: a verification that timed out is not
            // completed, whatever the other side says.
            if self.timed_out() {
                drop(state);
                debug!("The QR verification timed out before it could be marked as done");
                return Ok(Some((self.cancel_with_code(CancelCode::Timeout), None)));
            }
            self.commit.set(Commit::Committing);
        }

        let (devices, identities) = new_state.verified_identities();
        let result = self
            .identities
            .mark_as_done(Some(&devices), Some(&identities))
            .await
            .unwrap_or_else(|error| {
                warn!(?error, "Couldn't store what the verification verified, cancelling it");
                VerificationResult::Cancel(store_failed_code())
            });

        let request = match result {
            VerificationResult::Ok => None,
            VerificationResult::SignatureUpload(s) => Some(s),
            // Refused, or not stored: nothing was stored, and the verification
            // is cancelled, with its request, never committed again.
            VerificationResult::Cancel(c) => {
                {
                    let _state = self.state.write();
                    self.commit.set(Commit::Failed);
                }
                return Ok(Some((self.cancel_with_code(c), None)));
            }
        };
        let mut state = self.state.write();
        ObservableWriteGuard::set(&mut state, InnerState::Done(new_state));
        self.commit.set(Commit::Committed);
        drop(state);
        Ok(Some((None, request)))
    }

    pub(crate) async fn receive_done(
        &self,
        content: &DoneContent<'_>,
    ) -> Result<
        (Option<OutgoingVerificationRequest>, Option<SignatureUploadRequest>),
        CryptoStoreError,
    > {
        let state = self.state.get();

        Ok(match state {
            InnerState::Confirmed(s) => {
                let (verified_device, verified_identity) = match &*self.inner {
                    QrVerificationData::Verification(_) => {
                        (None, self.identities.identity_being_verified.as_ref())
                    }
                    QrVerificationData::SelfVerification(_) => {
                        (Some(&self.identities.device_being_verified), None)
                    }
                    QrVerificationData::SelfVerificationNoMasterKey(_) => {
                        (None, self.identities.identity_being_verified.as_ref())
                    }
                };

                let new_state = s.clone().into_done(content, verified_device, verified_identity);
                self.mark_as_done(new_state).await?.unwrap_or_default()
            }
            InnerState::Reciprocated(s) => {
                let (verified_device, verified_identity) = match &*self.inner {
                    QrVerificationData::Verification(_) => {
                        (None, self.identities.identity_being_verified.as_ref())
                    }
                    QrVerificationData::SelfVerification(_) => {
                        (None, self.identities.identity_being_verified.as_ref())
                    }
                    QrVerificationData::SelfVerificationNoMasterKey(_) => {
                        (Some(&self.identities.device_being_verified), None)
                    }
                };

                let new_state = s.clone().into_done(content, verified_device, verified_identity);
                let content = Some(new_state.as_content(self.flow_id()));
                let Some((cancel_content, request)) = self.mark_as_done(new_state).await? else {
                    return Ok((None, None));
                };

                if cancel_content.is_some() {
                    (cancel_content, request)
                } else {
                    (content.map(|c| self.content_to_request(c)), request)
                }
            }
            InnerState::Created(_)
            | InnerState::Scanned(_)
            | InnerState::Done(_)
            | InnerState::Cancelled(_) => (None, None),
        })
    }

    pub(crate) fn receive_reciprocation(
        &self,
        content: &StartContent<'_>,
    ) -> Option<OutgoingVerificationRequest> {
        let mut state = self.state.write();

        match &*state {
            InnerState::Created(s) => match s.clone().receive_reciprocate(content) {
                Ok(s) => {
                    ObservableWriteGuard::set(&mut state, InnerState::Scanned(s));
                    None
                }
                Err(s) => {
                    let content = s.as_content(self.flow_id());
                    ObservableWriteGuard::set(&mut state, InnerState::Cancelled(s));
                    Some(self.content_to_request(content))
                }
            },
            InnerState::Confirmed(_)
            | InnerState::Scanned(_)
            | InnerState::Reciprocated(_)
            | InnerState::Done(_)
            | InnerState::Cancelled(_) => None,
        }
    }

    pub(crate) fn receive_cancel(&self, sender: &UserId, content: &CancelContent<'_>) {
        if sender == self.other_user_id() {
            let mut state = self.state.write();
            // Changed for Dirac: one committing or done is decided, see
            // [`Commit`].
            if self.commit.get().decided() {
                return;
            }

            let new_state = match &*state {
                InnerState::Created(s) => s.clone().into_cancelled(content),
                InnerState::Scanned(s) => s.clone().into_cancelled(content),
                InnerState::Confirmed(s) => s.clone().into_cancelled(content),
                InnerState::Reciprocated(s) => s.clone().into_cancelled(content),
                InnerState::Done(_) | InnerState::Cancelled(_) => return,
            };

            trace!(
                ?sender,
                code = content.cancel_code().as_str(),
                "Cancelling a QR verification, other user has cancelled"
            );

            ObservableWriteGuard::set(&mut state, InnerState::Cancelled(new_state));
        }
    }

    fn generate_secret() -> Base64 {
        let mut shared_secret = vec![0u8; SECRET_SIZE];
        let mut rng = rng();
        rng.fill_bytes(&mut shared_secret);

        Base64::new(shared_secret)
    }

    pub(crate) fn new_self(
        flow_id: FlowId,
        own_master_key: Ed25519PublicKey,
        other_device_key: Ed25519PublicKey,
        identities: IdentitiesBeingVerified,
        we_started: bool,
        request_handle: Option<RequestHandle>,
    ) -> Self {
        let secret = Self::generate_secret();

        let inner: QrVerificationData = SelfVerificationData::new(
            flow_id.as_str().to_owned(),
            own_master_key,
            other_device_key,
            secret,
        )
        .into();

        Self::new_helper(flow_id, inner, identities, we_started, request_handle)
    }

    pub(crate) fn new_self_no_master(
        store: VerificationStore,
        flow_id: FlowId,
        own_master_key: Ed25519PublicKey,
        identities: IdentitiesBeingVerified,
        we_started: bool,
        request_handle: Option<RequestHandle>,
    ) -> QrVerification {
        let secret = Self::generate_secret();

        let inner: QrVerificationData = SelfVerificationNoMasterKey::new(
            flow_id.as_str().to_owned(),
            store.account.identity_keys.ed25519,
            own_master_key,
            secret,
        )
        .into();

        Self::new_helper(flow_id, inner, identities, we_started, request_handle)
    }

    pub(crate) fn new_cross(
        flow_id: FlowId,
        own_master_key: Ed25519PublicKey,
        other_master_key: Ed25519PublicKey,
        identities: IdentitiesBeingVerified,
        we_started: bool,
        request_handle: Option<RequestHandle>,
    ) -> Self {
        let secret = Self::generate_secret();

        let inner: QrVerificationData = VerificationData::new(
            flow_id.as_str().to_owned(),
            own_master_key,
            other_master_key,
            secret,
        )
        .into();

        Self::new_helper(flow_id, inner, identities, we_started, request_handle)
    }

    pub(crate) async fn from_scan(
        store: VerificationStore,
        other_user_id: OwnedUserId,
        other_device_id: OwnedDeviceId,
        flow_id: FlowId,
        qr_code: QrVerificationData,
        we_started: bool,
        request_handle: Option<RequestHandle>,
    ) -> Result<Self, ScanError> {
        if flow_id.as_str() != qr_code.flow_id() {
            return Err(ScanError::FlowIdMismatch {
                expected: flow_id.as_str().to_owned(),
                found: qr_code.flow_id().to_owned(),
            });
        }

        // Changed for Dirac: the kinds that verify our own devices are only
        // for a verification between them, and the one that verifies two
        // users only for a verification between two users.
        let between_our_devices = other_user_id == store.account.user_id;
        let fits = match &qr_code {
            QrVerificationData::Verification(_) => !between_our_devices,
            QrVerificationData::SelfVerification(_)
            | QrVerificationData::SelfVerificationNoMasterKey(_) => between_our_devices,
        };
        if !fits {
            return Err(ScanError::ModeMismatch);
        }

        let other_device =
            store.get_device(&other_user_id, &other_device_id).await?.ok_or_else(|| {
                ScanError::MissingDeviceKeys(other_user_id.clone(), other_device_id.clone())
            })?;

        let identities = store.get_identities(other_device).await?;

        let own_identity = identities
            .own_identity
            .as_ref()
            .ok_or_else(|| ScanError::MissingCrossSigningIdentity(store.account.user_id.clone()))?;

        let other_identity = identities
            .identity_being_verified
            .as_ref()
            .ok_or_else(|| ScanError::MissingCrossSigningIdentity(other_user_id.clone()))?;

        let check_master_key = |key, identity: &UserIdentityData| {
            let master_key = identity.master_key().get_first_key().ok_or_else(|| {
                ScanError::MissingCrossSigningIdentity(identity.user_id().to_owned())
            })?;

            if key != master_key {
                Err(ScanError::KeyMismatch {
                    expected: master_key.to_base64(),
                    found: qr_code.first_key().to_base64(),
                })
            } else {
                Ok(())
            }
        };

        match qr_code {
            // Mode 0x00
            QrVerificationData::Verification(_) => {
                check_master_key(qr_code.first_key(), other_identity)?;
                check_master_key(qr_code.second_key(), &own_identity.to_owned().into())?;
            }
            // Mode 0x01
            QrVerificationData::SelfVerification(_) => {
                check_master_key(qr_code.first_key(), other_identity)?;
                if qr_code.second_key() != store.account.identity_keys.ed25519 {
                    return Err(ScanError::KeyMismatch {
                        expected: store.account.identity_keys.ed25519.to_base64(),
                        found: qr_code.second_key().to_base64(),
                    });
                }
            }
            // Mode 0x02
            QrVerificationData::SelfVerificationNoMasterKey(_) => {
                let device_key =
                    identities.device_being_verified.ed25519_key().ok_or_else(|| {
                        ScanError::MissingDeviceKeys(other_user_id.clone(), other_device_id.clone())
                    })?;

                if qr_code.first_key() != device_key {
                    return Err(ScanError::KeyMismatch {
                        expected: device_key.to_base64(),
                        found: qr_code.first_key().to_base64(),
                    });
                }
                // In this mode, the device showing the QR code does not yet
                // trust the master key, and is relying on us (the scanner) to
                // confirm it. So, we can only proceed if we have verified the
                // master key.
                if identities.own_identity.as_ref().is_some_and(|i| i.is_verified()) {
                    check_master_key(qr_code.second_key(), other_identity)?;
                } else {
                    return Err(ScanError::MissingCrossSigningIdentity(
                        identities.user_id().to_owned(),
                    ));
                }
            }
        }

        let secret = qr_code.secret().to_owned();
        let own_device_id = store.account.device_id.clone();

        Ok(Self {
            flow_id,
            inner: qr_code.into(),
            state: SharedObservable::new(InnerState::Reciprocated(QrState {
                state: Reciprocated { secret, own_device_id },
            })),
            commit: SharedObservable::new(Commit::Open),
            sent_cancel: Default::default(),
            reciprocation: Default::default(),
            deadline: Arc::new(StdMutex::new(deadline(request_handle.as_ref()))),
            identities,
            we_started,
            request_handle,
        })
    }

    fn new_helper(
        flow_id: FlowId,
        inner: QrVerificationData,
        identities: IdentitiesBeingVerified,
        we_started: bool,
        request_handle: Option<RequestHandle>,
    ) -> Self {
        let secret = inner.secret().to_owned();

        Self {
            flow_id,
            inner: inner.into(),
            state: SharedObservable::new(InnerState::Created(QrState {
                state: Created { secret },
            })),
            commit: SharedObservable::new(Commit::Open),
            sent_cancel: Default::default(),
            reciprocation: Default::default(),
            deadline: Arc::new(StdMutex::new(deadline(request_handle.as_ref()))),
            identities,
            we_started,
            request_handle,
        }
    }

    /// Listen for changes in the QrCode verification process.
    ///
    /// The changes are presented as a stream of [`QrVerificationState`] values.
    pub fn changes(&self) -> impl Stream<Item = QrVerificationState> + use<> {
        self.state.subscribe().map(|s| (&s).into())
    }

    /// Get the current state the verification process is in.
    ///
    /// To listen to changes to the [`QrVerificationState`] use the
    /// [`QrVerification::changes`] method.
    pub fn state(&self) -> QrVerificationState {
        (&*self.state.read()).into()
    }
}

#[derive(Debug, Clone)]
enum InnerState {
    /// We have received the other device's details (from the
    /// `m.key.verification.request` or `m.key.verification.ready`) and
    /// established the shared secret, so can display the QR code.
    Created(QrState<Created>),

    /// The other side has scanned our QR code and sent an
    /// `m.key.verification.start` message with `method: m.reciprocate.v1` with
    /// matching shared secret.
    Scanned(QrState<Scanned>),

    /// Our user has confirmed that the other device scanned successfully. We
    /// have sent an `m.key.verification.done`.
    Confirmed(QrState<Confirmed>),

    /// We have scanned the other side's QR code and are able to send a
    /// `m.key.verification.start` message with `method: m.reciprocate.v1`.
    ///
    /// Call `QrVerification::reciprocate` to build the start message.
    ///
    /// Note that, despite the name of this state, we have not necessarily yet
    /// sent the `m.reciprocate.v1` message.
    Reciprocated(QrState<Reciprocated>),

    /// Verification complete: we have received an `m.key.verification.done`
    /// from the other side.
    Done(QrState<Done>),

    /// Verification cancelled or failed.
    Cancelled(QrState<Cancelled>),
}

#[derive(Clone, Debug)]
struct QrState<S: Clone> {
    state: S,
}

impl<S: Clone> QrState<S> {
    pub fn into_cancelled(self, content: &CancelContent<'_>) -> QrState<Cancelled> {
        QrState { state: Cancelled::new(false, content.cancel_code().to_owned()) }
    }
}

#[derive(Clone, Debug)]
struct Created {
    secret: Base64,
}

#[derive(Clone, Debug)]
struct Scanned {}

#[derive(Clone, Debug)]
struct Confirmed {}

#[derive(Clone, Debug)]
struct Reciprocated {
    own_device_id: OwnedDeviceId,
    secret: Base64,
}

impl Reciprocated {
    fn as_content(&self, flow_id: &FlowId) -> OutgoingContent {
        let content = ReciprocateV1Content::new(self.secret.clone());
        let method = StartMethod::ReciprocateV1(content);

        let content: OwnedStartContent = match flow_id {
            FlowId::ToDevice(t) => ToDeviceKeyVerificationStartEventContent::new(
                self.own_device_id.clone(),
                t.clone(),
                method,
            )
            .into(),
            FlowId::InRoom(r, e) => (
                r.clone(),
                KeyVerificationStartEventContent::new(
                    self.own_device_id.clone(),
                    method,
                    Reference::new(e.clone()),
                ),
            )
                .into(),
        };

        content.into()
    }
}

impl QrState<Scanned> {
    fn confirm_scanning(self) -> QrState<Confirmed> {
        QrState { state: Confirmed {} }
    }
}

impl QrState<Cancelled> {
    fn new(cancelled_by_us: bool, cancel_code: CancelCode) -> Self {
        QrState { state: Cancelled::new(cancelled_by_us, cancel_code) }
    }

    fn as_content(&self, flow_id: &FlowId) -> OutgoingContent {
        self.state.as_content(flow_id)
    }
}

impl QrState<Created> {
    fn receive_reciprocate(
        self,
        content: &StartContent<'_>,
    ) -> Result<QrState<Scanned>, QrState<Cancelled>> {
        match content.method() {
            StartMethod::ReciprocateV1(m) => {
                // TODO use constant time eq here.
                if self.state.secret == m.secret {
                    Ok(QrState { state: Scanned {} })
                } else {
                    Err(QrState::<Cancelled>::new(false, CancelCode::KeyMismatch))
                }
            }
            _ => Err(QrState::<Cancelled>::new(false, CancelCode::UnknownMethod)),
        }
    }
}

impl QrState<Done> {
    fn as_content(&self, flow_id: &FlowId) -> OutgoingContent {
        self.state.as_content(flow_id)
    }

    fn verified_identities(&self) -> (Arc<[DeviceData]>, Arc<[UserIdentityData]>) {
        (self.state.verified_devices.clone(), self.state.verified_master_keys.clone())
    }
}

impl QrState<Confirmed> {
    fn into_done(
        self,
        _: &DoneContent<'_>,
        verified_device: Option<&DeviceData>,
        verified_identity: Option<&UserIdentityData>,
    ) -> QrState<Done> {
        let devices: Vec<_> = verified_device.into_iter().cloned().collect();
        let identities: Vec<_> = verified_identity.into_iter().cloned().collect();

        QrState {
            state: Done {
                verified_devices: devices.into(),
                verified_master_keys: identities.into(),
            },
        }
    }

    fn as_content(&self, flow_id: &FlowId) -> OutgoingContent {
        match flow_id {
            FlowId::ToDevice(t) => AnyToDeviceEventContent::KeyVerificationDone(
                ToDeviceKeyVerificationDoneEventContent::new(t.to_owned()),
            )
            .into(),
            FlowId::InRoom(r, e) => (
                r.to_owned(),
                AnyMessageLikeEventContent::KeyVerificationDone(
                    KeyVerificationDoneEventContent::new(Reference::new(e.to_owned())),
                ),
            )
                .into(),
        }
    }
}

impl QrState<Reciprocated> {
    fn as_content(&self, flow_id: &FlowId) -> OutgoingContent {
        self.state.as_content(flow_id)
    }

    fn into_done(
        self,
        _: &DoneContent<'_>,
        verified_device: Option<&DeviceData>,
        verified_identity: Option<&UserIdentityData>,
    ) -> QrState<Done> {
        let devices: Vec<_> = verified_device.into_iter().cloned().collect();
        let identities: Vec<_> = verified_identity.into_iter().cloned().collect();

        QrState {
            state: Done {
                verified_devices: devices.into(),
                verified_master_keys: identities.into(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use assert_matches::assert_matches;
    use matrix_sdk_qrcode::QrVerificationData;
    use matrix_sdk_test::async_test;
    use ruma::{
        DeviceId, UserId, device_id, events::key::verification::cancel::CancelCode, owned_event_id,
        owned_room_id, owned_user_id, user_id,
    };
    use tokio::sync::Mutex;

    use crate::{
        DeviceData, QrVerification, QrVerificationState,
        olm::{Account, PrivateCrossSigningIdentity},
        store::{CryptoStoreWrapper, MemoryStore, types::Changes},
        verification::{
            FlowId, VerificationStore,
            event_enums::{CancelContent, DoneContent, OutgoingContent, StartContent},
        },
    };

    fn user_id() -> &'static UserId {
        user_id!("@example:localhost")
    }

    fn memory_store(user_id: &UserId, device_id: &DeviceId) -> Arc<CryptoStoreWrapper> {
        Arc::new(CryptoStoreWrapper::new(user_id, device_id, MemoryStore::new()))
    }

    fn device_id() -> &'static DeviceId {
        device_id!("DEVICEID")
    }

    #[async_test]
    async fn test_verification_creation() {
        let account = Account::with_device_id(user_id(), device_id());
        let store = memory_store(account.user_id(), account.device_id());

        let private_identity = PrivateCrossSigningIdentity::new(user_id().to_owned());
        let master_key = private_identity.master_public_key().await.unwrap();
        let master_key = master_key.get_first_key().unwrap().to_owned();
        let identity = private_identity.to_public_identity().await.unwrap();

        let store = VerificationStore {
            account: account.static_data.clone(),
            inner: store,
            private_identity: Mutex::new(private_identity).into(),
        };

        let mut changes = Changes::default();
        changes.identities.new.push(identity.into());
        store.save_changes(changes).await.unwrap();

        let flow_id = FlowId::ToDevice("test_transaction".into());

        let device_key = account.static_data.identity_keys.ed25519;
        let alice_device = DeviceData::from_account(&account);

        let identities = store.get_identities(alice_device).await.unwrap();

        let verification = QrVerification::new_self_no_master(
            store.clone(),
            flow_id.clone(),
            master_key,
            identities.clone(),
            false,
            None,
        );

        assert_matches!(verification.state(), QrVerificationState::Started);
        assert_eq!(verification.inner.first_key(), device_key);
        assert_eq!(verification.inner.second_key(), master_key);

        let verification = QrVerification::new_self(
            flow_id,
            master_key,
            device_key,
            identities.clone(),
            false,
            None,
        );

        assert_matches!(verification.state(), QrVerificationState::Started);
        assert_eq!(verification.inner.first_key(), master_key);
        assert_eq!(verification.inner.second_key(), device_key);

        let bob_identity = PrivateCrossSigningIdentity::new(owned_user_id!("@bob:example"));
        let bob_master_key = bob_identity.master_public_key().await.unwrap();
        let bob_master_key = bob_master_key.get_first_key().unwrap().to_owned();

        let flow_id = FlowId::InRoom(owned_room_id!("!test:example"), owned_event_id!("$EVENTID"));

        let verification =
            QrVerification::new_cross(flow_id, master_key, bob_master_key, identities, false, None);

        assert_matches!(verification.state(), QrVerificationState::Started);
        assert_eq!(verification.inner.first_key(), master_key);
        assert_eq!(verification.inner.second_key(), bob_master_key);
    }

    /// Changed for Dirac: Bob's device scanned this one's code, and the done
    /// comes after the verification timed out: it is not completed, but
    /// cancelled, and nothing is stored. Confirming the scan after the
    /// timeout cancels it too.
    #[async_test]
    async fn test_a_verification_that_timed_out_is_not_completed() {
        use ruma::time::Instant;

        for confirm_late in [false, true] {
            let flow_id = FlowId::ToDevice("test_transaction".into());
            let alice_account = Account::with_device_id(user_id(), device_id());
            let store = memory_store(alice_account.user_id(), alice_account.device_id());
            let ours = PrivateCrossSigningIdentity::new(user_id().to_owned());
            let store = VerificationStore {
                account: alice_account.static_data.clone(),
                inner: store,
                private_identity: Mutex::new(PrivateCrossSigningIdentity::empty(user_id())).into(),
            };
            let bob_account = Account::with_device_id(user_id(), device_id!("BOBDEVICE"));
            let identity = crate::OwnUserIdentityData::from_private(&ours).await;
            let master_key = ours.master_public_key().await.unwrap();
            let master_key = master_key.get_first_key().unwrap().to_owned();
            let alice_device = DeviceData::from_account(&alice_account);
            let bob_device = DeviceData::from_account(&bob_account);
            let mut changes = Changes::default();
            changes.identities.new.push(identity.into());
            changes.devices.new.push(bob_device.clone());
            store.save_changes(changes).await.unwrap();
            let identities = store.get_identities(bob_device.clone()).await.unwrap();
            let alice = QrVerification::new_self_no_master(
                store.clone(),
                flow_id.clone(),
                master_key,
                identities,
                false,
                None,
            );

            let bob_store = VerificationStore {
                account: bob_account.static_data.clone(),
                inner: memory_store(bob_account.user_id(), bob_account.device_id()),
                private_identity: Mutex::new(ours.clone()).into(),
            };
            // Bob's device trusts our identity, without which it would refuse
            // to scan.
            let trusted = crate::OwnUserIdentityData::from_private(&ours).await;
            trusted.mark_as_verified();
            let mut changes = Changes::default();
            changes.identities.new.push(trusted.into());
            changes.devices.new.push(alice_device.clone());
            bob_store.save_changes(changes).await.unwrap();
            let qr_code = QrVerificationData::from_bytes(alice.to_bytes().unwrap()).unwrap();
            let bob = QrVerification::from_scan(
                bob_store,
                user_id().to_owned(),
                device_id().to_owned(),
                flow_id,
                qr_code,
                false,
                None,
            )
            .await
            .unwrap();
            let content = OutgoingContent::try_from(bob.reciprocate().unwrap()).unwrap();
            alice.receive_reciprocation(&StartContent::try_from(&content).unwrap());
            let timed_out = Instant::now() - std::time::Duration::from_secs(1);

            if confirm_late {
                alice.set_deadline(timed_out);
                let sent = OutgoingContent::try_from(alice.confirm_scanning().unwrap()).unwrap();
                let cancel = CancelContent::try_from(&sent).expect("a cancel goes out");
                assert_eq!(cancel.cancel_code(), &CancelCode::Timeout);
                assert!(alice.is_cancelled());
                continue;
            }

            let content = OutgoingContent::try_from(alice.confirm_scanning().unwrap()).unwrap();
            let (request, _) =
                bob.receive_done(&DoneContent::try_from(&content).unwrap()).await.unwrap();
            let bob_done = OutgoingContent::try_from(request.unwrap()).unwrap();
            let bob_done = DoneContent::try_from(&bob_done).unwrap();

            alice.set_deadline(timed_out);
            let (request, signature) = alice.receive_done(&bob_done).await.unwrap();
            let sent = OutgoingContent::try_from(request.expect("a cancel")).unwrap();
            let cancel = CancelContent::try_from(&sent).expect("a cancel goes out");
            assert_eq!(cancel.cancel_code(), &CancelCode::Timeout);
            assert!(signature.is_none());
            assert!(alice.is_cancelled() && !alice.is_done());
            let own = store.get_user_identity(user_id()).await.unwrap().unwrap();
            assert!(!own.own().unwrap().is_verified(), "nothing stored");
        }
    }

    /// Changed for Dirac: the user cancels a verification by QR code, and the
    /// cancel may not have reached the other side: `cancel_again()` gives
    /// the same cancel under a new transaction ID, to be sent again.
    #[async_test]
    async fn test_a_cancel_is_given_again() {
        let account = Account::with_device_id(user_id(), device_id());
        let store = VerificationStore {
            account: account.static_data.clone(),
            inner: memory_store(account.user_id(), account.device_id()),
            private_identity: Mutex::new(PrivateCrossSigningIdentity::empty(user_id())).into(),
        };
        let ours = PrivateCrossSigningIdentity::new(user_id().to_owned());
        let other = DeviceData::from_account(&Account::with_device_id(user_id(), device_id!("B")));
        let mut changes = Changes::default();
        changes.identities.new.push(crate::OwnUserIdentityData::from_private(&ours).await.into());
        changes.devices.new.push(other.clone());
        store.save_changes(changes).await.unwrap();
        let master_key = ours.master_public_key().await.unwrap();
        let master_key = master_key.get_first_key().unwrap().to_owned();
        let identities = store.get_identities(other).await.unwrap();
        let flow_id = FlowId::ToDevice("test_transaction".into());
        let qr = QrVerification::new_self_no_master(
            store,
            flow_id,
            master_key,
            identities,
            false,
            None,
        );
        assert!(qr.cancel_again().is_none(), "nothing was cancelled");

        let first = qr.cancel().expect("a cancel");
        assert!(qr.cancel().is_none(), "cancelled already");
        let again = qr.cancel_again().expect("the same cancel, once more");
        assert_ne!(first.request_id(), again.request_id());
        for request in [first, again] {
            let content = OutgoingContent::try_from(request).unwrap();
            let content = CancelContent::try_from(&content).unwrap();
            assert_eq!(content.cancel_code(), &CancelCode::User);
        }
    }

    /// Changed for Dirac: Bob's device, ours, scans the code this device
    /// shows, and the write of the result here fails: this device held our
    /// identity's keys once, retired, which the verification would put back
    /// in use. The verification ends with a cancel that says so; nothing is
    /// marked as verified, no signature or secret request goes out, and the
    /// keys stay retired, now and once the store is opened again; Bob's done
    /// coming again does not finish it. The control, whose write succeeds,
    /// stores the trust and puts the keys back in use after that.
    #[async_test]
    async fn test_a_result_that_cannot_be_stored_cancels_a_self_verification() {
        use std::sync::atomic::Ordering;

        use crate::{
            identities::kept::keep_retired,
            store::CryptoStore,
            verification::{failing_store::FailingStore, store_failed_code},
        };

        for fail in [true, false] {
            let flow_id = FlowId::ToDevice("test_transaction".into());
            let alice_account = Account::with_device_id(user_id(), device_id());
            let memory = Arc::new(MemoryStore::new());
            let (failing, switch) = FailingStore::new(memory.clone());
            let wrapper = Arc::new(CryptoStoreWrapper::new(user_id(), device_id(), failing));
            let ours = PrivateCrossSigningIdentity::new(user_id().to_owned());
            keep_retired(&wrapper, &ours).await;
            let store = VerificationStore {
                account: alice_account.static_data.clone(),
                inner: wrapper.clone(),
                private_identity: Mutex::new(PrivateCrossSigningIdentity::empty(user_id())).into(),
            };

            let bob_account = Account::with_device_id(user_id(), device_id!("BOBDEVICE"));
            // Not verified here yet, as the keys are not in use.
            let identity = crate::OwnUserIdentityData::from_private(&ours).await;
            let master_key = ours.master_public_key().await.unwrap();
            let master_key = master_key.get_first_key().unwrap().to_owned();
            let alice_device = DeviceData::from_account(&alice_account);
            // Bob's device is signed by our identity, which vouches for it.
            let mut bob_keys = DeviceData::from_account(&bob_account).as_device_keys().to_owned();
            ours.sign_device_keys(&mut bob_keys).await.unwrap();
            let bob_device = DeviceData::try_from(&bob_keys).unwrap();
            let mut changes = Changes::default();
            changes.identities.new.push(identity.into());
            changes.devices.new.push(bob_device.clone());
            store.save_changes(changes).await.unwrap();

            let identities = store.get_identities(bob_device.clone()).await.unwrap();
            let alice = QrVerification::new_self_no_master(
                store.clone(),
                flow_id.clone(),
                master_key,
                identities,
                false,
                None,
            );

            let bob_store = VerificationStore {
                account: bob_account.static_data.clone(),
                inner: memory_store(bob_account.user_id(), bob_account.device_id()),
                private_identity: Mutex::new(ours.clone()).into(),
            };
            // Bob's device trusts our identity, without which it would refuse
            // to scan.
            let trusted = crate::OwnUserIdentityData::from_private(&ours).await;
            trusted.mark_as_verified();
            let mut changes = Changes::default();
            changes.identities.new.push(trusted.into());
            changes.devices.new.push(alice_device.clone());
            bob_store.save_changes(changes).await.unwrap();

            let qr_code = QrVerificationData::from_bytes(alice.to_bytes().unwrap()).unwrap();
            let bob = QrVerification::from_scan(
                bob_store,
                user_id().to_owned(),
                device_id().to_owned(),
                flow_id,
                qr_code,
                false,
                None,
            )
            .await
            .unwrap();
            let content = OutgoingContent::try_from(bob.reciprocate().unwrap()).unwrap();
            alice.receive_reciprocation(&StartContent::try_from(&content).unwrap());
            let content = OutgoingContent::try_from(alice.confirm_scanning().unwrap()).unwrap();
            let (request, _) =
                bob.receive_done(&DoneContent::try_from(&content).unwrap()).await.unwrap();
            let bob_done = OutgoingContent::try_from(request.unwrap()).unwrap();
            let bob_done = DoneContent::try_from(&bob_done).unwrap();

            switch.store(fail, Ordering::SeqCst);
            let (request, signature) = alice.receive_done(&bob_done).await.unwrap();
            // Our done went out with the confirmation of the scan.
            let sent = request.map(|request| OutgoingContent::try_from(request).unwrap());

            let installed =
                || async { store.private_identity.lock().await.master_public_key().await };
            let reopened =
                || Arc::new(CryptoStoreWrapper::new(user_id(), device_id(), memory.clone()));
            let bob_device_id = bob_device.device_id().to_owned();
            let verified = |wrapper: Arc<CryptoStoreWrapper>| {
                let bob_device_id = bob_device_id.clone();
                async move {
                    let own = wrapper.get_user_identity(user_id()).await.unwrap().unwrap();
                    let device = wrapper.get_device(user_id(), &bob_device_id).await.unwrap();
                    (own.own().unwrap().is_verified(), device.unwrap().is_locally_trusted())
                }
            };
            let restored = || async {
                match memory.load_identity().await.unwrap() {
                    Some(identity) => !identity.is_empty().await,
                    None => false,
                }
            };

            if !fail {
                assert!(alice.is_done() && sent.is_none(), "{sent:?}");
                assert!(verified(reopened()).await.0, "our identity, stored");
                assert!(installed().await.is_some(), "the keys are in use again");
                assert!(restored().await, "and stored as such");
                continue;
            }

            let info = alice.cancel_info().expect("the verification is cancelled");
            assert_eq!(info.cancel_code(), &store_failed_code());
            assert!(info.cancelled_by_us() && !alice.is_done());
            let sent = sent.expect("a cancel goes out");
            let cancel = CancelContent::try_from(&sent).expect("a cancel goes out");
            assert_eq!(cancel.cancel_code(), &store_failed_code());
            assert!(signature.is_none(), "no signature");
            assert!(wrapper.get_unsent_secret_requests().await.unwrap().is_empty());
            assert_eq!(verified(wrapper.clone()).await, (false, false), "nothing marked");
            assert_eq!(verified(reopened()).await, (false, false), "nothing stored");
            assert!(installed().await.is_none(), "the keys stay retired");
            assert!(!restored().await, "also in the store");

            let (request, signature) = alice.receive_done(&bob_done).await.unwrap();
            assert!(request.is_none() && signature.is_none(), "the done comes again");
            assert!(alice.is_cancelled() && !alice.is_done());
            assert_eq!(verified(reopened()).await, (false, false), "still nothing stored");
            assert!(!restored().await);
        }
    }

    #[async_test]
    async fn test_reciprocate_receival() {
        let test = |flow_id: FlowId| async move {
            let alice_account = Account::with_device_id(user_id(), device_id());
            let store = memory_store(alice_account.user_id(), alice_account.device_id());

            // Alice is the device that doesn't trust the master key, so she
            // doesn't hold any of the private cross-signing keys.
            let private_identity = PrivateCrossSigningIdentity::empty(user_id());

            let store = VerificationStore {
                account: alice_account.static_data.clone(),
                inner: store,
                private_identity: Mutex::new(private_identity).into(),
            };

            let bob_account =
                Account::with_device_id(alice_account.user_id(), device_id!("BOBDEVICE"));

            let private_identity = PrivateCrossSigningIdentity::new(user_id().to_owned());
            let identity = private_identity.to_public_identity().await.unwrap();

            let master_key = private_identity.master_public_key().await.unwrap();
            let master_key = master_key.get_first_key().unwrap().to_owned();

            let alice_device = DeviceData::from_account(&alice_account);
            let bob_device = DeviceData::from_account(&bob_account);

            let mut changes = Changes::default();
            changes.identities.new.push(identity.clone().into());
            changes.devices.new.push(bob_device.clone());
            store.save_changes(changes).await.unwrap();

            let identities = store.get_identities(alice_device.clone()).await.unwrap();

            let alice_verification = QrVerification::new_self_no_master(
                store,
                flow_id.clone(),
                master_key,
                identities,
                false,
                None,
            );
            assert_matches!(alice_verification.state(), QrVerificationState::Started);

            let bob_store = memory_store(bob_account.user_id(), bob_account.device_id());

            // Bob holds the private keys of the identity both devices know
            // about.
            let bob_store = VerificationStore {
                account: bob_account.static_data.clone(),
                inner: bob_store,
                private_identity: Mutex::new(private_identity).into(),
            };

            let mut changes = Changes::default();
            changes.identities.new.push(identity.into());
            changes.devices.new.push(alice_device.clone());
            bob_store.save_changes(changes).await.unwrap();

            let qr_code = alice_verification.to_bytes().unwrap();
            let qr_code = QrVerificationData::from_bytes(qr_code).unwrap();

            let bob_verification = QrVerification::from_scan(
                bob_store,
                alice_account.user_id().to_owned(),
                alice_account.device_id().to_owned(),
                flow_id,
                qr_code,
                false,
                None,
            )
            .await
            .unwrap();

            let request = bob_verification.reciprocate().unwrap();
            assert_matches!(bob_verification.state(), QrVerificationState::Reciprocated);
            // Changed for Dirac: asked again, as after its send failed, the
            // reciprocation is the same request, which the homeserver takes
            // once by its transaction ID.
            assert_eq!(bob_verification.reciprocate().unwrap().request_id(), request.request_id());

            let content = OutgoingContent::try_from(request).unwrap();
            let content = StartContent::try_from(&content).unwrap();

            alice_verification.receive_reciprocation(&content);
            assert_matches!(alice_verification.state(), QrVerificationState::Scanned);

            let request = alice_verification.confirm_scanning().unwrap();
            assert_matches!(alice_verification.state(), QrVerificationState::Confirmed);

            let content = OutgoingContent::try_from(request).unwrap();
            let content = DoneContent::try_from(&content).unwrap();

            assert!(!alice_verification.is_done());
            assert!(!bob_verification.is_done());

            let (request, _) = bob_verification.receive_done(&content).await.unwrap();
            let content = OutgoingContent::try_from(request.unwrap()).unwrap();
            let content = DoneContent::try_from(&content).unwrap();
            alice_verification.receive_done(&content).await.unwrap();

            assert_matches!(alice_verification.state(), QrVerificationState::Done { .. });
            assert_matches!(bob_verification.state(), QrVerificationState::Done { .. });
            assert!(alice_verification.is_done());
            assert!(bob_verification.is_done());

            // Changed for Dirac: a verification that is done stays done, also
            // when its request ends with a cancel that came after.
            assert!(alice_verification.cancel_alone(CancelCode::UnknownMethod).is_none());
            alice_verification.cancelled_by_them(CancelCode::User);
            assert!(alice_verification.is_done());

            let identity = alice_verification
                .identities
                .store
                .get_user_identity(alice_account.user_id())
                .await
                .unwrap()
                .unwrap();

            let identity = identity.own().unwrap();

            assert!(!bob_device.is_locally_trusted());
            assert!(alice_device.is_locally_trusted());
            assert!(identity.is_verified());
        };

        let flow_id = FlowId::ToDevice("test_transaction".into());
        test(flow_id).await;

        let flow_id = FlowId::InRoom(owned_room_id!("!test:example"), owned_event_id!("$EVENTID"));
        test(flow_id).await;
    }
}
