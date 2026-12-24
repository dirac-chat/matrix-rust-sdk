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

use as_variant::as_variant;
use futures_util::{Stream, StreamExt};
use matrix_sdk_base::crypto::{
    CancelInfo, DeviceData, EndedElsewhere, VerificationRequest as BaseVerificationRequest,
    types::requests::OutgoingVerificationRequest,
};
use ruma::{
    RoomId,
    events::key::verification::{VerificationMethod, cancel::CancelCode},
};
#[cfg(feature = "qrcode")]
use tracing::debug;

#[cfg(feature = "qrcode")]
use super::{QrVerification, QrVerificationData};
use super::{
    SasVerification, Verification,
    unsent::{Of, Step},
};
use crate::{Client, Result};
#[cfg(feature = "qrcode")]
use matrix_sdk_base::crypto::ScanError;

/// An object controlling the interactive verification flow.
#[derive(Debug, Clone)]
pub struct VerificationRequest {
    pub(crate) inner: BaseVerificationRequest,
    pub(crate) client: Client,
}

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
    },
    /// The verification flow that was started with this request has finished.
    Done,
    /// The verification process has been cancelled.
    Cancelled(CancelInfo),
}

impl VerificationRequest {
    /// Has this verification finished.
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }

    /// Has the verification been cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    /// Get the transaction id of this verification request
    pub fn flow_id(&self) -> &str {
        self.inner.flow_id().as_str()
    }

    /// Get info about the cancellation if the verification request has been
    /// cancelled.
    pub fn cancel_info(&self) -> Option<CancelInfo> {
        self.inner.cancel_info()
    }

    /// Get our own user id.
    pub fn own_user_id(&self) -> &ruma::UserId {
        self.inner.own_user_id()
    }

    /// Changed for Dirac: when the request was sent, as its event says, see
    /// [`matrix_sdk_base::crypto::VerificationRequest::sent_at()`].
    pub fn sent_at(&self) -> Option<ruma::MilliSecondsSinceUnixEpoch> {
        self.inner.sent_at()
    }

    /// Has the verification request been answered by another device.
    pub fn is_passive(&self) -> bool {
        self.inner.is_passive()
    }

    /// Changed for Dirac: what another device of ours did with the request,
    /// if that ended it here, see
    /// [`BaseVerificationRequest::ended_elsewhere()`]. The SDK decides it,
    /// in the order the room's events come.
    pub fn ended_elsewhere(&self) -> Option<EndedElsewhere> {
        self.inner.ended_elsewhere()
    }

    /// Is the verification request ready to start a verification flow.
    pub fn is_ready(&self) -> bool {
        self.inner.is_ready()
    }

    /// Did we initiate the verification flow.
    pub fn we_started(&self) -> bool {
        self.inner.we_started()
    }

    /// Get the user id of the other user participating in this verification
    /// flow.
    pub fn other_user_id(&self) -> &ruma::UserId {
        self.inner.other_user()
    }

    /// Is this a verification that is verifying one of our own devices.
    pub fn is_self_verification(&self) -> bool {
        self.inner.is_self_verification()
    }

    /// Get the supported verification methods of the other side.
    ///
    /// Will be present only if the other side requested the verification or if
    /// we're in the ready state.
    pub fn their_supported_methods(&self) -> Option<Vec<VerificationMethod>> {
        self.inner.their_supported_methods()
    }

    fn of(&self) -> Of<'_> {
        Of::Request(&self.inner)
    }

    /// Changed for Dirac: sends what this side made in this verification and
    /// could not send yet: an acceptance, the start of a comparison, or what
    /// goes on with one. It goes out in order, with the same transaction IDs,
    /// after the room was made ready as for the first send. Nothing goes out
    /// once the request, or the method it went on with, was cancelled; and a
    /// start that is of no more use, as a comparison goes on with another one
    /// or was accepted, is dropped. Returns whether there was anything to
    /// send. Fails, and drops it all, once this account left the room of the
    /// verification.
    ///
    /// Our done, which waits for our MAC, goes out only by the comparison's
    /// own [`SasVerification::send_unsent()`].
    pub async fn send_unsent(&self) -> Result<bool> {
        let of = self.of();
        if of.is_over() || !self.client.has_unsent_verification(&of) {
            return Ok(false);
        }
        self.client.check_verification_room(&of)?;
        if !Client::unless_over(&of, self.prepare_room()).await? {
            return Ok(false);
        }
        self.client.send_unsent_verification(&of).await
    }

    /// Changed for Dirac: the comparison the request goes by now.
    fn comparison(&self) -> Option<SasVerification> {
        let verification = as_variant!(
            self.state(),
            VerificationRequestState::Transitioned { verification } => verification
        )?;
        verification.sas()
    }

    /// Changed for Dirac: sends what answers this request or begins a method
    /// of it, unless the request ended for this device meanwhile, for example
    /// because another device of ours answered it first. Returns whether it
    /// was sent. In an encrypted room, the room is first made ready as a send
    /// makes it ready: its members synced, their keys asked for and the room
    /// key shared, which can take a while. The request is looked at again
    /// after that, and until the answer went out.
    #[cfg(feature = "qrcode")]
    async fn send_unless_ended(&self, request: OutgoingVerificationRequest) -> Result<bool> {
        self.prepare_room().await?;
        if self.inner.is_done() {
            return Ok(false);
        }
        let sending = self.client.send_verification_request(request);
        let sent = Client::unless_over(&self.of(), sending).await?;
        if !sent {
            debug!(
                flow_id = self.inner.flow_id().as_str(),
                "The verification request ended before what continues it went out, not sending it"
            );
        }
        Ok(sent)
    }

    async fn prepare_room(&self) -> Result<()> {
        if let Some(room) = self.room_id().and_then(|id| self.client.get_room(id))
            && room.latest_encryption_state().await?.is_encrypted()
        {
            // Boxed: the future is large, and this one is awaited deep in an
            // application's own.
            Box::pin(crate::room::futures::ensure_room_encryption_ready(&room, true)).await?;
        }
        Ok(())
    }

    /// Accept the verification request.
    ///
    /// This method will accept the request and signal by default that it
    /// supports the `m.sas.v1`, the `m.qr_code.show.v1`, and `m.reciprocate.v1`
    /// method. If the `qrcode` feature is disabled it will only signal that it
    /// supports the `m.sas.v1` method.
    ///
    /// If QR code scanning should be supported or QR code showing shouldn't be
    /// supported the [`accept_with_methods()`] method should be used instead.
    ///
    /// [`accept_with_methods()`]: #method.accept_with_methods
    pub async fn accept(&self) -> Result<()> {
        self.accept_using(|| self.inner.accept()).await
    }

    /// Accept the verification request signaling that our client supports the
    /// given verification methods.
    ///
    /// Changed for Dirac: called again after the acceptance could not be sent,
    /// sends it again, as it was; so does [`VerificationRequest::accept()`].
    ///
    /// # Arguments
    ///
    /// - `methods` - The methods that we should advertise as supported by us.
    pub async fn accept_with_methods(&self, methods: Vec<VerificationMethod>) -> Result<()> {
        self.accept_using(|| self.inner.accept_with_methods(methods)).await
    }

    async fn accept_using(
        &self,
        accept: impl FnOnce() -> Option<OutgoingVerificationRequest>,
    ) -> Result<()> {
        // Changed for Dirac: a request in a room this account left cannot be
        // answered, however often it is tried.
        self.client.check_verification_room(&self.of())?;
        // Changed for Dirac: accepted before, but the acceptance may not have
        // gone out.
        if !matches!(self.state(), VerificationRequestState::Requested { .. }) {
            self.send_unsent().await?;
            return Ok(());
        }
        // Readiness can fail without an acceptance going out. Keep showing
        // the request in that case, so the user can decide to act again.
        self.prepare_room().await?;
        if let Some(request) = accept() {
            // The first message this side sends: anything kept is an earlier
            // request's, which the homeserver gave again.
            self.client.forget_verification(&self.of());
            self.client.keep_verification(&self.of(), Step::GoOn, request);
        }
        self.client.send_unsent_verification(&self.of()).await?;
        Ok(())
    }

    /// Generate a QR code
    #[cfg(feature = "qrcode")]
    pub async fn generate_qr_code(&self) -> Result<Option<QrVerification>> {
        Ok(self
            .inner
            .generate_qr_code()
            .await?
            .map(|qr| QrVerification { inner: Box::new(qr), client: self.client.clone() }))
    }

    /// Start a QR code verification by providing a scanned QR code for this
    /// verification flow.
    ///
    /// Returns an `Error` if the QR code isn't valid or sending a reciprocate
    /// event to the other side fails, `None` if the verification request isn't
    /// in the ready state or we don't support QR code verification, otherwise a
    /// newly created `QrVerification` object which will be used for the
    /// remainder of the verification flow.
    ///
    /// Changed for Dirac: also `None` if the request or the verification
    /// ended before the reciprocation went out, which is then not sent.
    #[cfg(feature = "qrcode")]
    pub async fn scan_qr_code(&self, data: QrVerificationData) -> Result<Option<QrVerification>> {
        // Changed for Dirac: our acceptance first, if it did not go out yet.
        self.send_unsent().await?;
        let qr = match self.inner.scan_qr_code(data).await {
            Ok(Some(qr)) => qr,
            Ok(None) => return Ok(None),
            // Changed for Dirac: a code that belongs to this verification but
            // names other keys than the ones known, or is of a kind that does
            // not fit who takes part, is not a misread: someone may stand
            // between the two sides. The verification ends, saying why,
            // rather than waiting for another code.
            Err(error @ (ScanError::KeyMismatch { .. } | ScanError::ModeMismatch)) => {
                self.cancel_with_code(CancelCode::KeyMismatch).await?;
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        };
        // Changed for Dirac: if the verification ended meanwhile, before or
        // while the room was made ready, the other side was told nothing:
        // there is no verification to go on with. If the answer cannot be
        // sent, the scanned code stays taken, and
        // `QrVerification::reciprocate_again()` sends the same answer again.
        let Some(request) = qr.reciprocate() else { return Ok(None) };
        if !self.send_unless_ended(request).await? {
            return Ok(None);
        }

        Ok(Some(QrVerification { inner: Box::new(qr), client: self.client.clone() }))
    }

    /// Transition from this verification request into a SAS verification flow.
    ///
    /// Changed for Dirac: `None` also if the request ended before the start
    /// went out, which is then not sent. Called again after the start could
    /// not be sent, sends it again, and gives the comparison the request goes
    /// by.
    pub async fn start_sas(&self) -> Result<Option<SasVerification>> {
        self.client.check_verification_room(&self.of())?;
        let started = self.inner.start_sas().await?.map(|(sas, request)| {
            self.client.keep_verification(&self.of(), Step::Start, request);
            SasVerification { inner: Box::new(sas), client: self.client.clone() }
        });
        // Changed for Dirac: none if the request ended meanwhile, and the
        // other side was told nothing.
        if !self.send_unsent().await? || self.is_cancelled() || self.is_done() {
            return Ok(None);
        }

        Ok(started.or_else(|| self.comparison()))
    }

    /// Cancel the verification request
    ///
    /// Changed for Dirac: a cancel of this side repeated sends the cancel
    /// again, as the first may not have reached the other side.
    pub async fn cancel(&self) -> Result<()> {
        self.cancel_with_code(CancelCode::User).await
    }

    /// Changed for Dirac: as [`VerificationRequest::cancel()`], with the code
    /// that says why. A cancel repeated has the first one's.
    pub async fn cancel_with_code(&self, code: CancelCode) -> Result<()> {
        let cancel = self.inner.cancel_with_code(code);
        if cancel.is_some() {
            self.client.forget_verification(&self.of());
        }
        if let Some(request) = cancel.or_else(|| self.inner.cancel_again()) {
            self.client.send_verification_request(request).await?;
        }

        Ok(())
    }

    fn convert_state(
        client: Client,
        state: matrix_sdk_base::crypto::VerificationRequestState,
    ) -> VerificationRequestState {
        use matrix_sdk_base::crypto::VerificationRequestState::*;

        match state {
            Created { our_methods } => VerificationRequestState::Created { our_methods },
            Requested { their_methods, other_device_data } => {
                VerificationRequestState::Requested { their_methods, other_device_data }
            }
            Ready { their_methods, our_methods, other_device_data } => {
                VerificationRequestState::Ready { their_methods, our_methods, other_device_data }
            }
            Transitioned { verification, .. } => VerificationRequestState::Transitioned {
                verification: match verification {
                    matrix_sdk_base::crypto::Verification::SasV1(sas) => {
                        Verification::SasV1(SasVerification { inner: sas, client })
                    }
                    #[cfg(feature = "qrcode")]
                    matrix_sdk_base::crypto::Verification::QrV1(qr) => {
                        Verification::QrV1(QrVerification { inner: qr, client })
                    }
                    _ => unreachable!("We only support QR code and SAS verification"),
                },
            },
            Done => VerificationRequestState::Done,
            Cancelled(c) => VerificationRequestState::Cancelled(c),
        }
    }

    /// Listen for changes in the verification request.
    ///
    /// The changes are presented as a stream of [`VerificationRequestState`]
    /// values.
    pub fn changes(&self) -> impl Stream<Item = VerificationRequestState> + use<> {
        let client = self.client.to_owned();

        self.inner.changes().map(move |s| Self::convert_state(client.to_owned(), s))
    }

    /// Get the current state the verification request is in.
    ///
    /// To listen to changes to the [`VerificationRequestState`] use the
    /// [`VerificationRequest::changes`] method.
    pub fn state(&self) -> VerificationRequestState {
        Self::convert_state(self.client.to_owned(), self.inner.state())
    }

    /// Get the room ID, if the verification is happening inside a room.
    pub fn room_id(&self) -> Option<&RoomId> {
        self.inner.room_id()
    }
}
