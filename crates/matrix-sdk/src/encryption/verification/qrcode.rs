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

use futures_core::Stream;
use matrix_sdk_base::crypto::{
    CancelInfo, DeviceData, QrVerification as BaseQrVerification, QrVerificationState,
    matrix_sdk_qrcode::{EncodingError, qrcode::QrCode},
    types::requests::OutgoingVerificationRequest,
};
use ruma::{RoomId, UserId};

use super::unsent::{Of, Step};
use crate::{Client, Result};

/// An object controlling QR code style key verification flows.
#[derive(Debug, Clone)]
pub struct QrVerification {
    pub(crate) inner: Box<BaseQrVerification>,
    pub(crate) client: Client,
}

impl QrVerification {
    /// Get our own user id.
    pub fn own_user_id(&self) -> &UserId {
        self.inner.user_id()
    }

    /// Is this a verification that is verifying one of our own devices.
    pub fn is_self_verification(&self) -> bool {
        self.inner.is_self_verification()
    }

    /// Has this verification finished.
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }

    /// Whether the QrCode was scanned by the other device.
    pub fn has_been_scanned(&self) -> bool {
        self.inner.has_been_scanned()
    }

    /// Changed for Dirac: whether we confirmed that the other side scanned
    /// our code, and wait for its word that it is done.
    pub fn has_been_confirmed(&self) -> bool {
        self.inner.has_been_confirmed()
    }

    /// Did we initiate the verification flow.
    pub fn we_started(&self) -> bool {
        self.inner.we_started()
    }

    /// Get info about the cancellation if the verification flow has been
    /// cancelled.
    pub fn cancel_info(&self) -> Option<CancelInfo> {
        self.inner.cancel_info()
    }

    /// Get the user id of the other user participating in this verification
    /// flow.
    pub fn other_user_id(&self) -> &UserId {
        self.inner.other_user_id()
    }

    /// Get the other user's device that we're verifying.
    pub fn other_device(&self) -> &DeviceData {
        self.inner.other_device()
    }

    /// Has the verification been cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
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

    /// Confirm that the other side has scanned our QR code.
    ///
    /// Changed for Dirac: called again after the confirmation could not be
    /// sent, sends it again, with the same transaction ID.
    pub async fn confirm(&self) -> Result<()> {
        self.client.check_verification_room(&self.of())?;
        let request = self.inner.confirm_scanning();
        if self.is_cancelled() {
            // Too late: this says so to the other side.
            if let Some(request) = request {
                self.client.forget_verification(&self.of());
                if request.is_cancel() {
                    self.client.send_verification_request(request).await?;
                }
            }
            return Ok(());
        }
        if let Some(request) = request {
            self.client.keep_verification(&self.of(), Step::GoOn, request);
        }
        self.client.send_unsent_verification(&self.of()).await?;
        Ok(())
    }

    fn of(&self) -> Of<'_> {
        Of::Qr(&self.inner)
    }

    /// Changed for Dirac: sends the answer to the other side's code, which
    /// this side scanned, again, after its send failed: the same request, with
    /// the same transaction ID, which the homeserver takes once, see
    /// [`QrVerification::reciprocate()`](matrix_sdk_base::crypto::QrVerification::reciprocate).
    /// Says whether there was one to send: not once the other side
    /// confirmed, nor once the verification ended.
    ///
    /// As the first send of the answer, the room of a verification in a room
    /// is made ready first, and the verification is checked again after
    /// that, right before the answer goes out: one that ended meanwhile is
    /// not answered.
    pub async fn reciprocate_again(&self) -> Result<bool> {
        let Some(request) = self.inner.reciprocate() else { return Ok(false) };
        if let OutgoingVerificationRequest::InRoom(in_room) = &request
            && let Some(room) = self.client.get_room(&in_room.room_id)
            && room.latest_encryption_state().await?.is_encrypted()
        {
            Box::pin(crate::room::futures::ensure_room_encryption_ready(&room, true)).await?;
        }
        let request_ended = self
            .client
            .encryption()
            .get_verification_request(self.inner.other_user_id(), self.inner.flow_id().as_str())
            .await
            .is_some_and(|request| request.is_cancelled() || request.is_done());
        if request_ended || self.inner.is_cancelled() || self.inner.is_done() {
            return Ok(false);
        }
        Client::unless_over(&self.of(), self.client.send_verification_request(request)).await
    }

    /// Abort the verification flow and notify the other side that we did so.
    ///
    /// Changed for Dirac: called again after the cancel this side sent may
    /// not have reached the other side, sends that cancel again, see
    /// [`QrVerification::cancel_again()`](matrix_sdk_base::crypto::QrVerification::cancel_again).
    pub async fn cancel(&self) -> Result<()> {
        let cancel = self.inner.cancel();
        if cancel.is_some() {
            self.client.forget_verification(&self.of());
        }
        if let Some(request) = cancel.or_else(|| self.inner.cancel_again()) {
            self.client.send_verification_request(request).await?;
        }

        Ok(())
    }

    /// Listen for changes in the QR code verification process.
    ///
    /// The changes are presented as a stream of [`QrVerificationState`] values.
    ///
    /// This method can be used to react to changes in the state of the
    /// verification process, or rather the method can be used to handle each
    /// step of the verification process.
    ///
    /// # Flowchart
    ///
    /// The flow of the verification process is pictured below. Please note that
    /// the process can be cancelled at each step of the process. Either side
    /// can cancel the process.
    ///
    /// ```text
    ///                ┌───────┐
    ///                │Started│
    ///                └───┬───┘
    ///                    │
    ///                    │
    ///             ┌──────⌄─────┐
    ///             │Reciprocated│
    ///             └──────┬─────┘
    ///                    │
    ///                ┌───⌄───┐
    ///                │Scanned│
    ///                └───┬───┘
    ///                    │
    ///          __________⌄_________
    ///         ╱                    ╲       ┌─────────┐
    ///        ╱   Was the QR Code    ╲______│Cancelled│
    ///        ╲ successfully scanned ╱ no   └─────────┘
    ///         ╲____________________╱
    ///                    │yes
    ///                    │
    ///               ┌────⌄────┐
    ///               │Confirmed│
    ///               └────┬────┘
    ///                    │
    ///                ┌───⌄───┐
    ///                │  Done │
    ///                └───────┘
    /// ```
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use futures_util::{Stream, StreamExt};
    /// use matrix_sdk::encryption::verification::{
    ///     QrVerification, QrVerificationState,
    /// };
    ///
    /// # async {
    /// # let qr: QrVerification = unimplemented!();
    /// # let user_confirmed = false;
    /// let mut stream = qr.changes();
    ///
    /// while let Some(state) = stream.next().await {
    ///     match state {
    ///         QrVerificationState::Scanned => {
    ///             println!("Was the QR code successfully scanned?");
    ///
    ///             // Ask the user to confirm or cancel here.
    ///             if user_confirmed {
    ///                 qr.confirm().await?;
    ///             } else {
    ///                 qr.cancel().await?;
    ///             }
    ///         }
    ///         QrVerificationState::Done { .. } => {
    ///             let device = qr.other_device();
    ///
    ///             println!(
    ///                 "Successfully verified device {} {} {:?}",
    ///                 device.user_id(),
    ///                 device.device_id(),
    ///                 device.local_trust_state()
    ///             );
    ///
    ///             break;
    ///         }
    ///         QrVerificationState::Cancelled(cancel_info) => {
    ///             println!(
    ///                 "The verification has been cancelled, reason: {}",
    ///                 cancel_info.reason()
    ///             );
    ///             break;
    ///         }
    ///         QrVerificationState::Started
    ///         | QrVerificationState::Reciprocated
    ///         | QrVerificationState::Confirmed => (),
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub fn changes(&self) -> impl Stream<Item = QrVerificationState> + use<> {
        self.inner.changes()
    }

    /// Get the current state the verification process is in.
    ///
    /// To listen to changes to the [`QrVerificationState`] use the
    /// [`QrVerification::changes`] method.
    pub fn state(&self) -> QrVerificationState {
        self.inner.state()
    }

    /// Get the room ID, if the verification is happening inside a room.
    pub fn room_id(&self) -> Option<&RoomId> {
        self.inner.room_id()
    }
}
