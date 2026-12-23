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

mod cache;
mod event_enums;
#[cfg(test)]
pub(crate) mod failing_store;
mod machine;
#[cfg(feature = "qrcode")]
mod qrcode;
mod requests;
mod sas;

use std::{collections::HashMap, ops::Deref, sync::Arc};

use as_variant::as_variant;
use event_enums::OutgoingContent;
pub use machine::VerificationMachine;
use matrix_sdk_common::deserialized_responses::{
    EncryptionInfo, VerificationLevel, VerificationState,
};
#[cfg(feature = "qrcode")]
pub use qrcode::{QrVerification, QrVerificationState, ScanError};
pub use requests::{
    ElsewhereAction, EndedElsewhere, VerificationRequest, VerificationRequestState,
};
#[cfg(feature = "qrcode")]
use ruma::events::key::verification::done::{
    KeyVerificationDoneEventContent, ToDeviceKeyVerificationDoneEventContent,
};
use ruma::{
    DeviceId, EventId, OwnedDeviceId, OwnedEventId, OwnedRoomId, OwnedTransactionId, RoomId,
    UserId,
    api::client::keys::upload_signatures::v3::Request as SignatureUploadRequest,
    events::{
        AnyMessageLikeEventContent, AnyToDeviceEventContent,
        key::verification::cancel::{
            CancelCode, KeyVerificationCancelEventContent,
            ToDeviceKeyVerificationCancelEventContent,
        },
        relation::Reference,
    },
};
pub use sas::{AcceptSettings, AcceptedProtocols, EmojiShortAuthString, Sas, SasState};
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

use crate::{
    CryptoStoreError, DeviceData, LocalTrust, OwnUserIdentityData, UserIdentityData,
    error::SignatureError,
    gossiping::{GossipMachine, GossipRequest},
    olm::{PrivateCrossSigningIdentity, StaticAccountData},
    store::{CryptoStoreWrapper, types::Changes},
    types::{Signatures, requests::OutgoingVerificationRequest},
};

#[derive(Clone, Debug)]
pub(crate) struct VerificationStore {
    pub account: StaticAccountData,
    pub private_identity: Arc<Mutex<PrivateCrossSigningIdentity>>,
    inner: Arc<CryptoStoreWrapper>,
}

/// An emoji that is used for interactive verification using a short auth
/// string.
///
/// This will contain a single emoji and description from the list of emojis
/// from the [spec].
///
/// [spec]: https://spec.matrix.org/unstable/client-server-api/#sas-method-emoji
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd)]
pub struct Emoji {
    /// The emoji symbol that represents a part of the short auth string, for
    /// example: 🐶
    pub symbol: &'static str,
    /// The description of the emoji, for example 'Dog'.
    pub description: &'static str,
}

/// Format the list of emojis as a two line string.
///
/// The first line will contain the emojis spread out so the second line can
/// contain the descriptions centered below the emoji.
pub fn format_emojis(emojis: [Emoji; 7]) -> String {
    let (emojis, descriptions): (Vec<_>, Vec<_>) =
        emojis.iter().map(|e| (e.symbol, e.description)).unzip();

    let center_emoji = |emoji: &str| -> String {
        const EMOJI_WIDTH: usize = 2;
        // These are emojis that need VARIATION-SELECTOR-16 (U+FE0F) so that
        // they are rendered with coloured glyphs. For these, we need to add an
        // extra space after them so that they are rendered properly in
        // terminals.
        const VARIATION_SELECTOR_EMOJIS: [&str; 7] = ["☁️", "❤️", "☂️", "✏️", "✂️", "☎️", "✈️"];

        // Hack to make terminals behave properly when one of the above is
        // printed.
        let emoji = if VARIATION_SELECTOR_EMOJIS.contains(&emoji) {
            format!("{emoji} ")
        } else {
            emoji.to_owned()
        };

        // This is a trick to account for the fact that emojis are wider than
        // other monospace characters.
        let placeholder = ".".repeat(EMOJI_WIDTH);

        format!("{placeholder:^12}").replace(&placeholder, &emoji)
    };

    let emoji_string = emojis.iter().map(|e| center_emoji(e)).collect::<Vec<_>>().join("");

    let description = descriptions.iter().map(|d| format!("{d:^12}")).collect::<Vec<_>>().join("");

    format!("{emoji_string}\n{description}")
}

/// Our private cross-signing keys don't match the public cross-signing keys of
/// our own user identity.
///
/// Returned as a [`CryptoStoreError::Backend`] error, so that adding it doesn't
/// change the public [`CryptoStoreError`] enum.
#[derive(Debug, thiserror::Error)]
#[error("our private cross-signing keys don't match our public identity")]
pub(crate) struct MismatchedCrossSigningIdentity;

impl VerificationStore {
    /// Changed for Dirac: puts the archived keys of our own identity
    /// `served`, which a verification vouched for, in use, unless its master
    /// key is installed already, see `identities::kept`. Returns whether it
    /// did.
    pub async fn reactivate_own_identity(
        &self,
        served: &OwnUserIdentityData,
    ) -> Result<bool, CryptoStoreError> {
        let mut installed = self.private_identity.lock().await;
        let master = served.master_key().get_first_key().map(|key| key.to_base64());
        let holds = installed
            .master_public_key()
            .await
            .and_then(|key| key.get_first_key())
            .map(|key| key.to_base64());
        if master.is_none() || holds == master {
            return Ok(false);
        }
        let Some(identity) = crate::identities::kept::reactivate(&self.inner, served).await? else {
            return Ok(false);
        };
        *installed = identity.clone();
        self.inner
            .save_changes(Changes { private_identity: Some(identity), ..Default::default() })
            .await?;
        Ok(true)
    }

    pub async fn get_device(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<Option<DeviceData>, CryptoStoreError> {
        Ok(self.inner.get_device(user_id, device_id).await?.filter(|d| {
            !(d.user_id() == self.account.user_id && d.device_id() == self.account.device_id)
        }))
    }

    pub async fn get_user_identity(
        &self,
        user_id: &UserId,
    ) -> Result<Option<UserIdentityData>, CryptoStoreError> {
        self.inner.get_user_identity(user_id).await
    }

    pub async fn get_identities(
        &self,
        device_being_verified: DeviceData,
    ) -> Result<IdentitiesBeingVerified, CryptoStoreError> {
        let own_public_identity =
            self.get_user_identity(&self.account.user_id).await?.and_then(|i| i.into_own());

        let identity_being_verified = if device_being_verified.user_id() == self.account.user_id() {
            own_public_identity.clone().map(|i| i.into())
        } else {
            self.get_user_identity(device_being_verified.user_id()).await?
        };

        let own_private_identity = self.private_identity.lock().await.clone();

        // Our private cross-signing keys may only be used if they belong to our
        // public identity, otherwise we would sign, or claim to trust, keys
        // that aren't part of our current identity.
        let private_identity_matches = match &own_public_identity {
            // Only the private keys we hold are compared: a missing private key
            // doesn't count as differing. This is intended: a key we don't hold
            // can't be misused, and a device that hasn't received the private
            // keys yet needs to verify to receive them.
            Some(own_identity) => {
                own_private_identity.get_public_identity_diff(own_identity).await.none_differ()
            }
            // Without a public identity there is nothing to compare against,
            // so we may not hold any private keys. Otherwise we're in a weird
            // state where the initial /keys/query isn't yet complete.
            None => own_private_identity.is_empty().await,
        };

        if !private_identity_matches {
            warn!(
                user_id = ?self.account.user_id,
                "Our private cross-signing keys don't match our public identity, \
                 refusing to start or continue the verification"
            );
            Err(CryptoStoreError::backend(MismatchedCrossSigningIdentity))
        } else {
            Ok(IdentitiesBeingVerified {
                private_identity: own_private_identity,
                store: self.clone(),
                device_being_verified,
                own_identity: own_public_identity,
                identity_being_verified,
            })
        }
    }

    pub async fn save_changes(&self, changes: Changes) -> Result<(), CryptoStoreError> {
        self.inner.save_changes(changes).await
    }

    /// Changed for Dirac: sets a device's local trust on the device as it is
    /// stored, under the lock a `/keys/query` answer is taken in under: an
    /// answer read before the change cannot save its older copy over it, and
    /// the change does not save an older copy over the answer's. Fails with
    /// `CryptoStoreError::StaleDevice`, writing nothing, when the device
    /// stored under the handle's ID is not the handle's (other keys) or is
    /// gone.
    pub(crate) async fn set_local_trust(
        &self,
        device: &DeviceData,
        trust_state: LocalTrust,
    ) -> Result<(), CryptoStoreError> {
        let _writes = self.inner.lock_identity_writes().await;
        // Only on the very device the handle is: the same signing and
        // identity keys. A device stored under the same ID with other keys is
        // another device, and a deleted one gets nothing.
        let stale = || {
            CryptoStoreError::StaleDevice(
                device.user_id().to_owned(),
                device.device_id().to_owned(),
            )
        };
        let stored =
            self.inner.get_device(device.user_id(), device.device_id()).await?.ok_or_else(stale)?;
        if stored.ed25519_key() != device.ed25519_key()
            || stored.curve25519_key() != device.curve25519_key()
        {
            return Err(stale());
        }
        stored.set_trust_state(trust_state);
        let changes = Changes {
            devices: crate::store::types::DeviceChanges {
                changed: vec![stored],
                ..Default::default()
            },
            ..Default::default()
        };
        self.inner.save_changes(changes).await
    }

    pub async fn get_user_devices(
        &self,
        user_id: &UserId,
    ) -> Result<HashMap<OwnedDeviceId, DeviceData>, CryptoStoreError> {
        self.inner.get_user_devices(user_id).await
    }

    /// Get the signatures that have signed our own device.
    pub async fn device_signatures(&self) -> Result<Option<Signatures>, CryptoStoreError> {
        Ok(self
            .inner
            .get_device(&self.account.user_id, &self.account.device_id)
            .await?
            .map(|d| d.signatures().to_owned()))
    }

    pub fn inner(&self) -> &CryptoStoreWrapper {
        self.inner.deref()
    }
}

/// An enum over the different verification types the SDK supports.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Verification {
    /// The `m.sas.v1` verification variant.
    // `Box` the `Sas` to reduce the enum size.
    SasV1(Box<Sas>),
    /// The `m.qr_code.*.v1` verification variant.
    // `Box` the `QrVerification` to reduce the enum size.
    #[cfg(feature = "qrcode")]
    QrV1(Box<QrVerification>),
}

impl Verification {
    /// Try to deconstruct this verification enum into a SAS verification.
    pub fn sas_v1(self) -> Option<Box<Sas>> {
        as_variant!(self, Verification::SasV1)
    }

    /// Try to deconstruct this verification enum into a QR code verification.
    #[cfg(feature = "qrcode")]
    pub fn qr_v1(self) -> Option<Box<QrVerification>> {
        as_variant!(self, Verification::QrV1)
    }

    /// Has this verification finished.
    pub fn is_done(&self) -> bool {
        match self {
            Verification::SasV1(s) => s.is_done(),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(qr) => qr.is_done(),
        }
    }

    /// Changed for Dirac: whether the flow is over: cancelled, or at its end
    /// even if what it verified is still being stored.
    pub(crate) fn is_over(&self) -> bool {
        match self {
            Verification::SasV1(s) => s.reached_done() || s.is_cancelled(),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(qr) => qr.is_done() || qr.is_cancelled(),
        }
    }

    /// Get the ID that uniquely identifies this verification flow.
    pub fn flow_id(&self) -> &str {
        match self {
            Verification::SasV1(s) => s.flow_id().as_str(),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(qr) => qr.flow_id().as_str(),
        }
    }

    /// Changed for Dirac: the whole ID of the flow, with the room of a
    /// verification in a room, which [`Verification::flow_id()`] leaves out.
    pub(crate) fn full_flow_id(&self) -> &FlowId {
        match self {
            Verification::SasV1(s) => s.flow_id(),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(qr) => qr.flow_id(),
        }
    }

    /// Has the verification been cancelled.
    pub fn is_cancelled(&self) -> bool {
        match self {
            Verification::SasV1(s) => s.is_cancelled(),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(qr) => qr.is_cancelled(),
        }
    }

    /// Get our own user id that is participating in this verification.
    pub fn user_id(&self) -> &UserId {
        match self {
            Verification::SasV1(v) => v.user_id(),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(v) => v.user_id(),
        }
    }

    /// Get the other user id that is participating in this verification.
    pub fn other_user(&self) -> &UserId {
        match self {
            Verification::SasV1(s) => s.other_user_id(),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(qr) => qr.other_user_id(),
        }
    }

    /// Is this a verification verifying a device that belongs to us.
    pub fn is_self_verification(&self) -> bool {
        match self {
            Verification::SasV1(v) => v.is_self_verification(),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(v) => v.is_self_verification(),
        }
    }

    fn cancel(&self) -> Option<OutgoingVerificationRequest> {
        match self {
            Verification::SasV1(v) => v.cancel(),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(v) => v.cancel(),
        }
    }

    /// Changed for Dirac: cancels the method alone, leaving its request to
    /// the caller, who holds the request's lock, see the lock order in
    /// `requests`.
    pub(crate) fn cancel_alone(&self, code: CancelCode) -> Option<OutgoingVerificationRequest> {
        match self {
            Verification::SasV1(v) => v.cancel_alone(code),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(v) => v.cancel_alone(code),
        }
    }

    /// Changed for Dirac: the other side cancelled the method, as its
    /// request's cancel tells; the caller holds the request's lock. Says
    /// whether the method is cancelled now: not if it is committing or
    /// committed, see [`Commit`], when the cancel ends nothing.
    pub(crate) fn cancelled_by_them(&self, code: CancelCode) -> bool {
        match self {
            Verification::SasV1(v) => v.cancelled_by_them(code),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(v) => v.cancelled_by_them(code),
        }
    }

    /// Changed for Dirac: whether the method is committing or committed, see
    /// [`Commit`]: no cancel ends it, nor its request.
    pub(crate) fn committing(&self) -> bool {
        match self {
            Verification::SasV1(v) => v.committing(),
            #[cfg(feature = "qrcode")]
            Verification::QrV1(v) => v.committing(),
        }
    }
}

/// Changed for Dirac: the device of `sender` that sent a room event of a
/// verification, as far as it can be told: the event was decrypted with a
/// room key that device sent us, naming that device if it names one
/// (`named`, as a ready or a start does), and its sender checks out; or it
/// is a plaintext event in a room known not to be encrypted
/// (`plaintext_room`) that names the device. The homeserver could make up a
/// plaintext event in an encrypted room: that one counts for nothing. See
/// `VerificationMachine::receive_any_event_from()`.
pub fn sending_device<'a>(
    sender: &UserId,
    encryption_info: Option<&'a EncryptionInfo>,
    plaintext_room: bool,
    named: Option<&'a DeviceId>,
) -> Option<&'a DeviceId> {
    let Some(info) = encryption_info else {
        return named.filter(|_| plaintext_room);
    };
    let device = info.sender_device.as_deref()?;
    let checks_out = *info.sender == *sender
        && named.is_none_or(|named| named == device)
        && !matches!(
            info.verification_state,
            VerificationState::Unverified(
                VerificationLevel::None(_) | VerificationLevel::MismatchedSender
            )
        );
    checks_out.then_some(device)
}

impl From<Sas> for Verification {
    fn from(sas: Sas) -> Self {
        Self::SasV1(Box::new(sas))
    }
}

#[cfg(feature = "qrcode")]
impl From<QrVerification> for Verification {
    fn from(qr: QrVerification) -> Self {
        Self::QrV1(Box::new(qr))
    }
}

/// The verification state indicating that the verification finished
/// successfully.
///
/// We can now mark the device in our verified devices list as verified and sign
/// the master keys in the verified devices list.
#[cfg(feature = "qrcode")]
#[derive(Clone, Debug)]
pub struct Done {
    verified_devices: Arc<[DeviceData]>,
    verified_master_keys: Arc<[UserIdentityData]>,
}

#[cfg(feature = "qrcode")]
impl Done {
    pub fn as_content(&self, flow_id: &FlowId) -> OutgoingContent {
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

/// Information about the cancellation of a verification request or verification
/// flow.
#[derive(Clone, Debug)]
pub struct CancelInfo {
    cancelled_by_us: bool,
    cancel_code: CancelCode,
    reason: &'static str,
    /// Changed for Dirac: what another device of ours did, if that ended the
    /// request here, published with the end itself.
    ended_elsewhere: Option<EndedElsewhere>,
}

impl CancelInfo {
    /// Changed for Dirac: what another device of ours did with the request,
    /// if that ended it here, see [`VerificationRequest::ended_elsewhere()`].
    /// Read in the same step as the end, so the two always agree.
    pub fn ended_elsewhere(&self) -> Option<&EndedElsewhere> {
        self.ended_elsewhere.as_ref()
    }

    pub(crate) fn with_ended_elsewhere(mut self, ended: Option<EndedElsewhere>) -> Self {
        self.ended_elsewhere = ended;
        self
    }

    /// Get the human readable reason of the cancellation.
    pub fn reason(&self) -> &'static str {
        self.reason
    }

    /// Get the `CancelCode` that cancelled this verification.
    pub fn cancel_code(&self) -> &CancelCode {
        &self.cancel_code
    }

    /// Was the verification cancelled by us?
    pub fn cancelled_by_us(&self) -> bool {
        self.cancelled_by_us
    }
}

impl From<Cancelled> for CancelInfo {
    fn from(c: Cancelled) -> Self {
        Self {
            cancelled_by_us: c.cancelled_by_us,
            cancel_code: c.cancel_code,
            reason: c.reason,
            ended_elsewhere: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Cancelled {
    cancelled_by_us: bool,
    cancel_code: CancelCode,
    reason: &'static str,
}

impl Cancelled {
    fn new(cancelled_by_us: bool, code: CancelCode) -> Self {
        let reason = match code {
            CancelCode::Accepted => {
                "A m.key.verification.request was accepted by a different device."
            }
            CancelCode::InvalidMessage => "The received message was invalid.",
            CancelCode::KeyMismatch => "The expected key did not match the verified one",
            CancelCode::MismatchedCommitment => "The hash commitment did not match.",
            CancelCode::MismatchedSas => "The SAS did not match.",
            CancelCode::Timeout => "The verification process timed out.",
            CancelCode::UnexpectedMessage => "The device received an unexpected message.",
            CancelCode::UnknownMethod => {
                "The device does not know how to handle the requested method."
            }
            CancelCode::UnknownTransaction => {
                "The device does not know about the given transaction ID."
            }
            CancelCode::User => "The user cancelled the verification.",
            CancelCode::UserMismatch => "The expected user did not match the verified user",
            _ => "Unknown cancel reason",
        };

        Self { cancelled_by_us, cancel_code: code, reason }
    }

    pub fn as_content(&self, flow_id: &FlowId) -> OutgoingContent {
        match flow_id {
            FlowId::ToDevice(s) => AnyToDeviceEventContent::KeyVerificationCancel(
                ToDeviceKeyVerificationCancelEventContent::new(
                    s.clone(),
                    self.reason.to_owned(),
                    self.cancel_code.clone(),
                ),
            )
            .into(),

            FlowId::InRoom(r, e) => (
                r.clone(),
                AnyMessageLikeEventContent::KeyVerificationCancel(
                    KeyVerificationCancelEventContent::new(
                        self.reason.to_owned(),
                        self.cancel_code.clone(),
                        Reference::new(e.clone()),
                    ),
                ),
            )
                .into(),
        }
    }
}

/// A key verification can be requested and started by a to-device request or a
/// room event. `FlowId` helps to represent both usecases.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd)]
pub enum FlowId {
    /// The flow ID comes from a to-device request.
    ToDevice(OwnedTransactionId),

    /// The flow ID comes from a room event.
    InRoom(OwnedRoomId, OwnedEventId),
}

impl FlowId {
    /// Get the room ID if the flow ID comes from a room event.
    pub fn room_id(&self) -> Option<&RoomId> {
        as_variant!(self, Self::InRoom(room_id, _) => room_id)
    }

    /// Get the ID a string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::InRoom(_, event_id) => event_id.as_str(),
            Self::ToDevice(transaction_id) => transaction_id.as_str(),
        }
    }
}

impl From<OwnedTransactionId> for FlowId {
    fn from(transaction_id: OwnedTransactionId) -> Self {
        Self::ToDevice(transaction_id)
    }
}

impl From<(OwnedRoomId, OwnedEventId)> for FlowId {
    fn from(ids: (OwnedRoomId, OwnedEventId)) -> Self {
        Self::InRoom(ids.0, ids.1)
    }
}

impl From<(&RoomId, &EventId)> for FlowId {
    fn from(ids: (&RoomId, &EventId)) -> Self {
        Self::InRoom(ids.0.to_owned(), ids.1.to_owned())
    }
}

/// Changed for Dirac: where a method stands with storing what it verified.
///
/// Whether a cancellation or the method's result wins is decided once, in
/// the step that moves the method from `Open` to `Committing`, taken under
/// the method's lock before anything is stored: a cancel before it ends the
/// method and nothing is stored; a cancel after it, from either side, ends
/// nothing. A result that is refused, or that cannot be stored, moves the
/// method to `Failed`, where it is never committed again, for the caller to
/// cancel: a later event of the flow, such as a repeated done, does not
/// store it after all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Commit {
    /// Nothing decided: a cancel ends the method.
    #[default]
    Open,
    /// The result is being stored.
    Committing,
    /// The result is stored.
    Committed,
    /// The result was refused or could not be stored: a cancel ends the
    /// method, and nothing stores it.
    Failed,
}

impl Commit {
    /// Whether the result is being stored or is stored: no cancel ends the
    /// method then.
    pub(crate) fn decided(self) -> bool {
        matches!(self, Self::Committing | Self::Committed)
    }
}

/// Changed for Dirac: the cancel code of a verification whose result could
/// not be stored. The specification has none for it.
pub fn store_failed_code() -> CancelCode {
    CancelCode::from("chat.dirac.store_failed")
}

/// Changed for Dirac: a cancel sent before, to send again, with a new
/// transaction ID: the user's cancel repeated after the first one may not
/// have reached the other side. Its code and reason are the first's.
pub(crate) fn sent_again(sent: &OutgoingVerificationRequest) -> OutgoingVerificationRequest {
    let mut again = sent.clone();
    match &mut again {
        OutgoingVerificationRequest::ToDevice(request) => {
            request.txn_id = ruma::TransactionId::new();
        }
        OutgoingVerificationRequest::InRoom(request) => {
            request.txn_id = ruma::TransactionId::new();
        }
    }
    again
}

/// A result of a verification flow.
#[derive(Clone, Debug)]
pub enum VerificationResult {
    /// The verification succeeded, nothing needs to be done.
    Ok,
    /// The verification was canceled.
    Cancel(CancelCode),
    /// The verification is done and has signatures that need to be uploaded.
    SignatureUpload(SignatureUploadRequest),
}

/// Changed for Dirac: a copy of a device or identity that shares none of its
/// state, such as its trust, with the original.
fn detached<T: serde::Serialize + serde::de::DeserializeOwned>(
    value: &T,
) -> Result<T, CryptoStoreError> {
    serde_json::to_value(value).and_then(serde_json::from_value).map_err(CryptoStoreError::from)
}

#[derive(Clone, Debug)]
pub struct IdentitiesBeingVerified {
    private_identity: PrivateCrossSigningIdentity,
    store: VerificationStore,
    device_being_verified: DeviceData,
    own_identity: Option<OwnUserIdentityData>,
    identity_being_verified: Option<UserIdentityData>,
}

impl IdentitiesBeingVerified {
    #[cfg(feature = "qrcode")]
    async fn can_sign_devices(&self) -> bool {
        self.private_identity.can_sign_devices().await
    }

    fn user_id(&self) -> &UserId {
        self.private_identity.user_id()
    }

    fn is_self_verification(&self) -> bool {
        self.user_id() == self.other_user_id()
    }

    fn other_user_id(&self) -> &UserId {
        self.device_being_verified.user_id()
    }

    fn other_device_id(&self) -> &DeviceId {
        self.device_being_verified.device_id()
    }

    fn other_device(&self) -> &DeviceData {
        &self.device_being_verified
    }

    pub async fn mark_as_done(
        &self,
        verified_devices: Option<&[DeviceData]>,
        verified_identities: Option<&[UserIdentityData]>,
    ) -> Result<VerificationResult, CryptoStoreError> {
        // Changed for Dirac: the keys compared are checked again as they are
        // stored. The other side's device and identity are below; ours must
        // still be the identity the verification began with: a reset on this
        // side meanwhile ends it, and nothing is stored. No key query answer
        // or reset changes them between this check and the saving of the
        // trust, see `CryptoStoreWrapper::lock_identity_writes()`.
        let _writes = self.store.inner.lock_identity_writes().await;
        if let Some(own) = &self.own_identity {
            let now = self.store.get_user_identity(self.user_id()).await?;
            if now.as_ref().and_then(|now| now.own()).map(|now| now.master_key())
                != Some(own.master_key())
            {
                warn!(
                    "Our identity changed while an interactive verification was going on, \
                     not marking anything as verified."
                );
                return Ok(VerificationResult::Cancel(CancelCode::KeyMismatch));
            }
        }

        let device = self.mark_device_as_verified(verified_devices).await?;
        let (identity, should_request_secrets) =
            self.mark_identity_as_verified(verified_identities).await?;

        if device.is_none() && identity.is_none() {
            // Something went wrong if nothing was verified. We use key mismatch
            // here, since it's the closest to nothing was verified
            return Ok(VerificationResult::Cancel(CancelCode::KeyMismatch));
        }

        // Changed for Dirac: a device or identity the verification vouched for
        // that changed or went meanwhile fails the whole verification: what
        // is left is not stored on its own.
        let covers_device = verified_devices.is_some_and(|verified| {
            verified.iter().any(|verified| {
                verified.user_id() == self.other_user_id()
                    && verified.device_id() == self.other_device_id()
            })
        });
        let covers_identity = self.identity_being_verified.is_some()
            && verified_identities.is_some_and(|verified| {
                verified.iter().any(|verified| verified.user_id() == self.other_user_id())
            });
        if (covers_device && device.is_none()) || (covers_identity && identity.is_none()) {
            warn!(
                "A device or identity the verification vouched for changed while it was going \
                 on, not marking anything as verified."
            );
            return Ok(VerificationResult::Cancel(CancelCode::KeyMismatch));
        }
        // Changed for Dirac: marked on copies that share nothing with what the
        // store hands out: a store that keeps its objects in memory would
        // show the trust before it is saved, and keep it if saving fails.
        // The originals are marked too once it is saved.
        let originals = (device.clone(), identity.clone());
        let device = device.map(|device| detached(&device)).transpose()?;
        let identity = identity.map(|identity| detached(&identity)).transpose()?;
        if let Some(device) = &device {
            device.set_trust_state(LocalTrust::Verified);
        }
        if let Some(UserIdentityData::Own(own)) = &identity {
            own.mark_as_verified();
        }

        // Changed for Dirac: a finished verification that vouched for our own
        // identity puts archived keys of it back in use, see
        // `identities::kept`, once the other device is verified too: by this
        // verification, or, as a QR code verification verifies only one of
        // them, by the signature of that identity. That happens after the
        // verification's own changes are stored.
        let reactivate = match &identity {
            Some(UserIdentityData::Own(own)) if should_request_secrets => {
                let other_device =
                    self.store.get_device(self.other_user_id(), self.other_device_id()).await?;
                let vouched = device.is_some()
                    || other_device.is_some_and(|other| own.is_device_signed(&other));
                vouched.then(|| own.clone())
            }
            _ => None,
        };

        let mut changes = Changes::default();

        let signature_request = if let Some(device) = device {
            // We only sign devices of our own user here.
            let signature_request = if device.user_id() == self.user_id() {
                match self.private_identity.sign_device(&device).await {
                    Ok(r) => Some(r),
                    Err(SignatureError::MissingSigningKey) => {
                        warn!(
                            "Can't sign the device keys for {} {}, \
                                  no private device signing key found",
                            device.user_id(),
                            device.device_id(),
                        );

                        None
                    }
                    Err(e) => {
                        error!(
                            user_id = ?device.user_id(),
                            device_id = ?device.device_id(),
                            "Error signing device keys: {e:?}",
                        );
                        None
                    }
                }
            } else {
                None
            };

            changes.devices.changed.push(device);
            signature_request
        } else {
            None
        };

        let identity_signature_request = if let Some(i) = identity {
            // We only sign other users here.
            let request = if let Some(i) = i.other() {
                // Signing can fail if the user signing key is missing.
                match self.private_identity.sign_user(i).await {
                    Ok(r) => Some(r),
                    Err(SignatureError::MissingSigningKey) => {
                        warn!(
                            user_id = ?i.user_id(),
                            "Can't sign the public cross signing keys, \
                             no private user signing key found",
                        );
                        None
                    }
                    Err(e) => {
                        error!(
                            user_id = ?i.user_id(),
                            "Error signing the public cross signing keys: {e:?}",
                        );
                        None
                    }
                }
            } else {
                None
            };

            changes.identities.changed.push(i);
            request
        } else {
            None
        };

        // If there are two signature upload requests, merge them. Otherwise use
        // the one we have or None.
        //
        // Realistically at most one request will be used but let's make this
        // future proof.
        let merged_request = if let Some(mut r) = signature_request {
            if let Some(user_request) = identity_signature_request {
                r.signed_keys.extend(user_request.signed_keys);
            }

            Some(r)
        } else {
            identity_signature_request
        };

        // Changed for Dirac: the new secret requests replace earlier ones,
        // which a request marked as sent meanwhile would restore, see
        // `CryptoStoreWrapper::lock_secret_requests()`.
        let _secret_requests = if should_request_secrets {
            Some(self.store.inner.lock_secret_requests().await)
        } else {
            None
        };
        if should_request_secrets {
            let secret_requests = self.request_missing_secrets().await?;
            changes.key_requests = secret_requests;
        }

        // Changed for Dirac: the signatures are kept in the store before the
        // trust is saved, so that they survive a restart and go out once the
        // keys that made them are still in use and served, see
        // `OlmMachine::queue_own_signatures()`. If saving the trust fails,
        // they are dropped again: the verification ends without them.
        let queued = match &merged_request {
            Some(request) => Some(
                crate::identities::kept::queue_signatures(
                    &self.store.inner,
                    serde_json::to_value(&request.signed_keys)?,
                )
                .await?,
            ),
            None => None,
        };
        if let Err(error) = self.store.save_changes(changes).await {
            if let Some(id) = queued
                && let Err(error) =
                    crate::identities::kept::unqueue_signatures(&self.store.inner, id).await
            {
                warn!(?error, "Couldn't drop the signatures of a verification that failed");
            }
            return Err(error);
        }
        if let Some(device) = &originals.0 {
            device.set_trust_state(LocalTrust::Verified);
        }
        if let Some(UserIdentityData::Own(own)) = &originals.1 {
            own.mark_as_verified();
        }

        if let Some(own) = reactivate
            && let Err(error) = self.store.reactivate_own_identity(&own).await
        {
            warn!(?error, "Couldn't put the archived keys of our identity back in use");
        }

        Ok(merged_request
            .map(VerificationResult::SignatureUpload)
            .unwrap_or(VerificationResult::Ok))
    }

    async fn request_missing_secrets(&self) -> Result<Vec<GossipRequest>, CryptoStoreError> {
        let mut secrets = self.private_identity.get_missing_secrets().await;

        if self.store.inner.load_backup_keys().await?.decryption_key.is_none() {
            secrets.push(ruma::events::secret::request::SecretName::RecoveryKey);
        }

        #[cfg(feature = "unstable-msc3814")]
        if self.store.inner.load_dehydrated_device_pickle_key().await?.is_none() {
            secrets.push(ruma::events::secret::request::SecretName::from(
                crate::store::types::DEHYDRATION_KEY_SECRET_NAME,
            ));
        }

        Ok(GossipMachine::request_missing_secrets(self.user_id(), secrets))
    }

    async fn mark_identity_as_verified(
        &self,
        verified_identities: Option<&[UserIdentityData]>,
    ) -> Result<(Option<UserIdentityData>, bool), CryptoStoreError> {
        // If there wasn't an identity available during the verification flow
        // return early as there's nothing to do.
        if self.identity_being_verified.is_none() {
            return Ok((None, false));
        }

        let identity = self.store.get_user_identity(self.other_user_id()).await?;

        Ok(if let Some(identity) = identity {
            if self
                .identity_being_verified
                .as_ref()
                .is_some_and(|i| i.master_key() == identity.master_key())
            {
                if verified_identities.is_some_and(|i| {
                    i.iter().any(|verified| verified.user_id() == identity.user_id())
                }) {
                    info!(
                        user_id = ?self.other_user_id(),
                        "The interactive verification process verified the identity of \
                        the remote user: marking as verified."
                    );

                    // Changed for Dirac: marked by the caller, once every check
                    // passed, see `mark_as_done()`.
                    let should_request_secrets = matches!(identity, UserIdentityData::Own(_));

                    (Some(identity), should_request_secrets)
                } else {
                    // Note, this is normal. For example, if we're an existing
                    // device in a device verification, we don't need to verify
                    // our identity: instead the verification process should
                    // verify the new device.
                    debug!(
                        user_id = ?self.other_user_id(),
                        "The interactive verification process didn't verify \
                         the user identity of the user that participated in \
                         the interactive verification",
                    );

                    (None, false)
                }
            } else {
                warn!(
                    user_id = ?self.other_user_id(),
                    "The master keys of the user have changed while an interactive \
                      verification was going on, not marking the identity as verified.",
                );

                (None, false)
            }
        } else {
            info!(
                user_id = ?self.other_user_id(),
                "The identity of the user was deleted while an interactive \
                 verification was going on.",
            );
            (None, false)
        })
    }

    async fn mark_device_as_verified(
        &self,
        verified_devices: Option<&[DeviceData]>,
    ) -> Result<Option<DeviceData>, CryptoStoreError> {
        let device = self.store.get_device(self.other_user_id(), self.other_device_id()).await?;

        let Some(device) = device else {
            let device = &self.device_being_verified;
            info!(
                user_id = ?device.user_id(),
                device_id = ?device.device_id(),
                "The device was deleted while an interactive verification was going on.",
            );
            return Ok(None);
        };

        if device.keys() != self.device_being_verified.keys() {
            warn!(
                user_id = ?device.user_id(),
                device_id = ?device.device_id(),
                "The device keys have changed while an interactive verification \
                 was going on, not marking the device as verified.",
            );
            return Ok(None);
        }

        if verified_devices.is_some_and(|v| v.contains(&device)) {
            info!(
                user_id = ?device.user_id(),
                device_id = ?device.device_id(),
                "The interactive verification process verified the remote device: marking as verified.",
            );

            // Changed for Dirac: marked by the caller, once every check
            // passed, see `mark_as_done()`.
            Ok(Some(device))
        } else {
            // Note, this is normal. For example, if we're a new device in a QR
            // code device verification, we'll verify the master key but not
            // (directly) the remote device. Likewise, in a QR code identity
            // verification, we'll verify the master key of the remote user but
            // not (directly) their device.
            debug!(
                user_id = ?device.user_id(),
                device_id = ?device.device_id(),
                "The interactive verification process didn't verify the remote device",
            );

            Ok(None)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{sync::Arc, time::Duration};

    use assert_matches::assert_matches;
    use matrix_sdk_test::async_test;
    use ruma::{
        DeviceId, UserId, device_id,
        events::{AnyToDeviceEventContent, ToDeviceEvent},
        user_id,
    };
    use tokio::sync::Mutex;

    use super::{MismatchedCrossSigningIdentity, VerificationStore, event_enums::OutgoingContent};
    #[cfg(feature = "unstable-msc3814")]
    use crate::verification::IdentitiesBeingVerified;
    use crate::{
        Account, CryptoStoreError, DeviceData, OtherUserIdentityData, OwnUserIdentityData,
        olm::PrivateCrossSigningIdentity,
        store::{
            CryptoStore, CryptoStoreWrapper, IntoCryptoStore, MemoryStore,
            types::{Changes, IdentityChanges},
        },
        types::{
            events::ToDeviceEvents,
            requests::{AnyOutgoingRequest, OutgoingRequest, OutgoingVerificationRequest},
        },
    };

    #[async_test]
    async fn test_get_identities_fails_if_private_identity_does_not_match_the_public_one() {
        let (alice, alice_store, bob, _) = setup_stores().await;
        let bob_device =
            alice_store.get_device(bob.user_id(), bob.device_id()).await.unwrap().unwrap();

        // Our private identity matches our public one, so it can be used.
        let identities = alice_store.get_identities(bob_device.clone()).await.unwrap();
        assert!(identities.private_identity.has_master_key().await);
        assert!(identities.private_identity.can_sign_devices().await);

        // Our public identity gets replaced with one we don't hold the private
        // keys for.
        let other_private_identity = PrivateCrossSigningIdentity::for_account(
            &alice,
            #[cfg(feature = "experimental-x509-identity-verification")]
            None,
        )
        .await
        .unwrap();
        let other_public_identity =
            OwnUserIdentityData::from_private(&other_private_identity).await;
        let changes = Changes {
            identities: IdentityChanges {
                new: vec![],
                changed: vec![other_public_identity.into()],
                unchanged: vec![],
            },
            ..Default::default()
        };
        alice_store.save_changes(changes).await.unwrap();

        // Now we refuse to put together the identities for a verification.
        let result = alice_store.get_identities(bob_device).await;
        assert_matches!(
            result,
            Err(CryptoStoreError::Backend(error)) if error.is::<MismatchedCrossSigningIdentity>()
        );

        // But our actual private identity must be left untouched.
        assert!(alice_store.private_identity.lock().await.has_master_key().await);
    }

    #[async_test]
    #[cfg(feature = "unstable-msc3814")]
    async fn test_dehydration_key_secret_is_requested_if_missing() {
        use crate::{SecretInfo, store::types::DEHYDRATION_KEY_SECRET_NAME};

        // Given we are prepped to request secrets during the verification
        // process
        let ids = create_identities_being_verified();

        // When we request secrets
        let gossip_requests = ids.request_missing_secrets().await.unwrap();

        // Then we requested the dehydration key secret
        let dehydration_key_req = gossip_requests.iter().find(|r| {
            if let SecretInfo::SecretRequest(s) = &r.info {
                s.as_str() == DEHYDRATION_KEY_SECRET_NAME
            } else {
                false
            }
        });

        assert!(dehydration_key_req.is_some(), "No dehydration key request found!");
    }

    #[cfg(feature = "unstable-msc3814")]
    fn create_identities_being_verified() -> IdentitiesBeingVerified {
        use crate::{
            machine::test_helpers::create_unsigned_device, verification::IdentitiesBeingVerified,
        };

        let account = Account::with_device_id(user_id!("@u:s.co"), device_id!("DEVICE"));
        let device = create_unsigned_device(account.device_keys());
        let device_id = device.device_id();
        let user_id = &account.user_id;
        let identity = PrivateCrossSigningIdentity::empty(user_id);
        let store = MemoryStore::new();
        let static_account = account.static_data();
        let store_wrapper = CryptoStoreWrapper::new(user_id, device_id, store);

        IdentitiesBeingVerified {
            private_identity: identity.clone(),
            store: VerificationStore {
                account: static_account.clone(),
                private_identity: Arc::new(Mutex::new(identity)),
                inner: Arc::new(store_wrapper),
            },
            device_being_verified: DeviceData::new(account.device_keys(), crate::LocalTrust::Unset),
            own_identity: None,
            identity_being_verified: None,
        }
    }

    pub(crate) fn request_to_event(
        sender: &UserId,
        request: &OutgoingVerificationRequest,
    ) -> ToDeviceEvents {
        let content =
            request.to_owned().try_into().expect("Can't fetch content out of the request");
        wrap_any_to_device_content(sender, content)
    }

    pub(crate) fn outgoing_request_to_event(
        sender: &UserId,
        request: &OutgoingRequest,
    ) -> ToDeviceEvents {
        match request.request() {
            AnyOutgoingRequest::ToDeviceRequest(r) => request_to_event(sender, &r.clone().into()),
            _ => panic!("Unsupported outgoing request"),
        }
    }

    pub(crate) fn wrap_any_to_device_content(
        sender: &UserId,
        content: OutgoingContent,
    ) -> ToDeviceEvents {
        let OutgoingContent::ToDevice(content) = content else { unreachable!() };
        let sender = sender.to_owned();

        match *content {
            AnyToDeviceEventContent::KeyVerificationRequest(c) => {
                ToDeviceEvents::KeyVerificationRequest(ToDeviceEvent::new(sender, c))
            }
            AnyToDeviceEventContent::KeyVerificationReady(c) => {
                ToDeviceEvents::KeyVerificationReady(ToDeviceEvent::new(sender, c))
            }
            AnyToDeviceEventContent::KeyVerificationKey(c) => {
                ToDeviceEvents::KeyVerificationKey(ToDeviceEvent::new(sender, c))
            }
            AnyToDeviceEventContent::KeyVerificationStart(c) => {
                ToDeviceEvents::KeyVerificationStart(ToDeviceEvent::new(sender, c))
            }
            AnyToDeviceEventContent::KeyVerificationAccept(c) => {
                ToDeviceEvents::KeyVerificationAccept(ToDeviceEvent::new(sender, c))
            }
            AnyToDeviceEventContent::KeyVerificationMac(c) => {
                ToDeviceEvents::KeyVerificationMac(ToDeviceEvent::new(sender, c))
            }
            AnyToDeviceEventContent::KeyVerificationDone(c) => {
                ToDeviceEvents::KeyVerificationDone(ToDeviceEvent::new(sender, c))
            }

            _ => unreachable!(),
        }
    }

    pub fn alice_id() -> &'static UserId {
        user_id!("@alice:example.org")
    }

    pub fn alice_device_id() -> &'static DeviceId {
        device_id!("JLAFKJWSCS")
    }

    pub fn bob_id() -> &'static UserId {
        user_id!("@bob:example.org")
    }

    pub fn bob_device_id() -> &'static DeviceId {
        device_id!("BOBDEVICE")
    }

    pub(crate) async fn setup_stores() -> (Account, VerificationStore, Account, VerificationStore) {
        let alice_store = Arc::new(MemoryStore::new());
        setup_stores_over(alice_store.clone(), alice_store).await
    }

    /// Changed for Dirac: as [`setup_stores()`], Alice's data written to
    /// `alice_memory`, which her store `alice_store` holds.
    pub(crate) async fn setup_stores_over(
        alice_memory: Arc<MemoryStore>,
        alice_store: impl IntoCryptoStore,
    ) -> (Account, VerificationStore, Account, VerificationStore) {
        let alice = Account::with_device_id(alice_id(), alice_device_id());
        let alice_private_identity = PrivateCrossSigningIdentity::for_account(
            &alice,
            #[cfg(feature = "experimental-x509-identity-verification")]
            None,
        )
        .await
        .unwrap();
        let alice_private_identity = Mutex::new(alice_private_identity);

        let bob = Account::with_device_id(bob_id(), bob_device_id());
        let bob_store = MemoryStore::new();
        let bob_private_identity = PrivateCrossSigningIdentity::for_account(
            &bob,
            #[cfg(feature = "experimental-x509-identity-verification")]
            None,
        )
        .await
        .unwrap();
        let bob_private_identity = Mutex::new(bob_private_identity);

        let alice_public_identity =
            OtherUserIdentityData::from_private(&*alice_private_identity.lock().await).await;
        let alice_identity_data =
            OwnUserIdentityData::from_private(&*alice_private_identity.lock().await).await;
        let bob_public_identity =
            OtherUserIdentityData::from_private(&*bob_private_identity.lock().await).await;
        let bob_identity_data =
            OwnUserIdentityData::from_private(&*bob_private_identity.lock().await).await;

        let alice_device = DeviceData::from_account(&alice);
        let bob_device = DeviceData::from_account(&bob);

        let alice_changes = Changes {
            identities: IdentityChanges {
                new: vec![alice_identity_data.into(), bob_public_identity.into()],
                changed: vec![],
                unchanged: vec![],
            },
            ..Default::default()
        };
        alice_memory.save_changes(alice_changes).await.unwrap();
        alice_memory.save_devices(vec![bob_device]);

        let bob_changes = Changes {
            identities: IdentityChanges {
                new: vec![bob_identity_data.into(), alice_public_identity.into()],
                changed: vec![],
                unchanged: vec![],
            },
            ..Default::default()
        };
        bob_store.save_changes(bob_changes).await.unwrap();
        bob_store.save_devices(vec![alice_device]);

        let alice_store = VerificationStore {
            inner: Arc::new(CryptoStoreWrapper::new(
                alice.user_id(),
                alice.device_id(),
                alice_store,
            )),
            account: alice.static_data.clone(),
            private_identity: alice_private_identity.into(),
        };

        let bob_store = VerificationStore {
            account: bob.static_data.clone(),
            inner: Arc::new(CryptoStoreWrapper::new(bob.user_id(), bob.device_id(), bob_store)),
            private_identity: bob_private_identity.into(),
        };

        (alice, alice_store, bob, bob_store)
    }

    /// Changed for Dirac: the secret requests a verification of our own
    /// identity saves wait while a request is marked as sent, which checks
    /// first that no newer request replaced it: saved in between, they would
    /// be overwritten by the old request.
    #[async_test]
    async fn test_secret_requests_after_our_identity_was_verified_wait_for_a_mark_as_sent() {
        let (alice, alice_store, _, _) = setup_stores().await;
        let own = alice_store.get_user_identity(alice.user_id()).await.unwrap().unwrap();
        let identities = super::IdentitiesBeingVerified {
            private_identity: alice_store.private_identity.lock().await.clone(),
            store: alice_store.clone(),
            device_being_verified: DeviceData::from_account(&alice),
            own_identity: own.own().cloned(),
            identity_being_verified: Some(own.clone()),
        };

        let marking = alice_store.inner.lock_secret_requests().await;
        let verified = [own];
        let mut done = std::pin::pin!(identities.mark_as_done(None, Some(&verified)));
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut done).await.is_err(),
            "the secret requests should wait"
        );
        assert!(alice_store.inner.get_unsent_secret_requests().await.unwrap().is_empty());

        drop(marking);
        done.await.unwrap();
        assert!(!alice_store.inner.get_unsent_secret_requests().await.unwrap().is_empty());
    }

    /// Changed for Dirac: another device resets our identity, and a key query
    /// answer serves the new one while a verification of the old one stores
    /// its result, past its check of the keys it compared. The answer waits
    /// for the result, and is saved after it: the old identity, marked as
    /// verified, is not written over the new one.
    #[async_test]
    async fn test_a_reset_served_while_the_result_is_stored_is_saved_after_it() {
        let (alice, alice_store, _, _) = setup_stores().await;
        let own = alice_store.get_user_identity(alice.user_id()).await.unwrap().unwrap();
        let identities = super::IdentitiesBeingVerified {
            private_identity: alice_store.private_identity.lock().await.clone(),
            store: alice_store.clone(),
            device_being_verified: DeviceData::from_account(&alice),
            own_identity: own.own().cloned(),
            identity_being_verified: Some(own.clone()),
        };

        // Held between its check and its saving, where the secret requests
        // it saves with the trust wait.
        let marking = alice_store.inner.lock_secret_requests().await;
        let verified = [own];
        let mut done = std::pin::pin!(identities.mark_as_done(None, Some(&verified)));
        assert!(tokio::time::timeout(Duration::from_millis(200), &mut done).await.is_err());

        let reset = PrivateCrossSigningIdentity::for_account(
            &alice,
            #[cfg(feature = "experimental-x509-identity-verification")]
            None,
        )
        .await
        .unwrap();
        let reset = OwnUserIdentityData::from_private(&reset).await;
        let reset_master = reset.master_key().clone();
        // Saved as `IdentityManager::receive_keys_query_response()` does.
        let wrapper = alice_store.inner.clone();
        let mut answer = std::pin::pin!(async move {
            let _writes = wrapper.lock_identity_writes().await;
            wrapper
                .save_changes(Changes {
                    identities: IdentityChanges {
                        new: vec![],
                        changed: vec![reset.into()],
                        unchanged: vec![],
                    },
                    ..Default::default()
                })
                .await
                .unwrap();
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut answer).await.is_err(),
            "the answer waits for the result"
        );

        drop(marking);
        done.await.unwrap();
        answer.await;
        let stored = alice_store.get_user_identity(alice.user_id()).await.unwrap().unwrap();
        assert_eq!(stored.master_key(), &reset_master, "the new identity stays");
        assert!(!stored.own().unwrap().is_verified(), "and is not taken as verified");
    }

    /// Changed for Dirac: the other user's identity changes while the
    /// verification of their device and identity goes on: the device, which
    /// did not change, is not marked as verified on its own either.
    #[async_test]
    async fn test_a_changed_peer_identity_fails_the_whole_verification() {
        let (_, alice_store, _, _) = setup_stores().await;
        let bob_device = alice_store.get_device(bob_id(), bob_device_id()).await.unwrap().unwrap();
        let identities = alice_store.get_identities(bob_device.clone()).await.unwrap();
        let bob_identity = alice_store.get_user_identity(bob_id()).await.unwrap().unwrap();

        let bob = Account::with_device_id(bob_id(), bob_device_id());
        let reset = PrivateCrossSigningIdentity::for_account(
            &bob,
            #[cfg(feature = "experimental-x509-identity-verification")]
            None,
        )
        .await
        .unwrap();
        let reset = OtherUserIdentityData::from_private(&reset).await;
        alice_store
            .save_changes(Changes {
                identities: IdentityChanges {
                    new: vec![],
                    changed: vec![reset.into()],
                    unchanged: vec![],
                },
                ..Default::default()
            })
            .await
            .unwrap();

        let result =
            identities.mark_as_done(Some(&[bob_device]), Some(&[bob_identity])).await.unwrap();
        assert!(
            matches!(result, super::VerificationResult::Cancel(super::CancelCode::KeyMismatch)),
            "{result:?}"
        );
        let stored = alice_store.get_device(bob_id(), bob_device_id()).await.unwrap().unwrap();
        assert!(!stored.is_locally_trusted(), "the other device is not marked as verified");
    }

    /// Changed for Dirac: a reset of our own identity while a verification
    /// goes on ends it as the result is stored. Nothing is marked as
    /// verified, and no signature is made with the new identity's keys over
    /// keys compared under the old one.
    #[async_test]
    async fn test_a_reset_of_our_identity_during_a_verification_stores_nothing() {
        let (alice, alice_store, _, _) = setup_stores().await;
        let bob_device = alice_store.get_device(bob_id(), bob_device_id()).await.unwrap().unwrap();
        let identities = alice_store.get_identities(bob_device.clone()).await.unwrap();
        let bob_identity = alice_store.get_user_identity(bob_id()).await.unwrap().unwrap();

        // Another device resets our identity, and a key query tells this one
        // before the verification's result is stored.
        let reset = PrivateCrossSigningIdentity::for_account(
            &alice,
            #[cfg(feature = "experimental-x509-identity-verification")]
            None,
        )
        .await
        .unwrap();
        let reset = OwnUserIdentityData::from_private(&reset).await;
        alice_store
            .save_changes(Changes {
                identities: IdentityChanges {
                    new: vec![],
                    changed: vec![reset.into()],
                    unchanged: vec![],
                },
                ..Default::default()
            })
            .await
            .unwrap();

        let result =
            identities.mark_as_done(Some(&[bob_device]), Some(&[bob_identity])).await.unwrap();
        assert!(
            matches!(result, super::VerificationResult::Cancel(super::CancelCode::KeyMismatch)),
            "{result:?}"
        );
        let stored = alice_store.get_device(bob_id(), bob_device_id()).await.unwrap().unwrap();
        assert!(!stored.is_locally_trusted(), "the other device is not marked as verified");
    }
}
