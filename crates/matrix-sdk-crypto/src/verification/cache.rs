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

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use as_variant::as_variant;
use matrix_sdk_common::locks::RwLock as StdRwLock;
use ruma::{DeviceId, OwnedTransactionId, OwnedUserId, TransactionId, UserId, time::Instant};
use tracing::{trace, warn};

use super::{FlowId, Sas, Verification, event_enums::OutgoingContent};
#[cfg(feature = "qrcode")]
use crate::QrVerification;
use crate::types::requests::{
    AnyOutgoingRequest, OutgoingRequest, OutgoingVerificationRequest, RoomMessageRequest,
    ToDeviceRequest,
};

#[derive(Clone, Debug, Default)]
pub struct VerificationCache {
    inner: Arc<VerificationCacheInner>,
}

// See https://github.com/matrix-org/matrix-rust-sdk/pull/3749#issuecomment-2312939823.
#[cfg(not(feature = "test-send-sync"))]
unsafe impl Sync for VerificationCache {}

#[cfg(feature = "test-send-sync")]
#[test]
// See https://github.com/matrix-org/matrix-rust-sdk/pull/3749#issuecomment-2312939823.
fn test_send_sync_for_room() {
    fn assert_send_sync<
        T: matrix_sdk_common::SendOutsideWasm + matrix_sdk_common::SyncOutsideWasm,
    >() {
    }

    assert_send_sync::<VerificationCache>();
}

#[derive(Debug, Default)]
struct VerificationCacheInner {
    verification: StdRwLock<BTreeMap<OwnedUserId, BTreeMap<String, Verification>>>,
    outgoing_requests: StdRwLock<BTreeMap<OwnedTransactionId, OutgoingRequest>>,
    flow_ids_waiting_for_response: StdRwLock<BTreeMap<OwnedTransactionId, (OwnedUserId, FlowId)>>,
    /// Changed for Dirac: the comparison an outgoing request goes on with, see
    /// [`VerificationCache::queue_up_for()`].
    going_on: StdRwLock<BTreeMap<OwnedTransactionId, Sas>>,
    /// Changed for Dirac: when the homeserver first refused an outgoing
    /// request, see [`VerificationCache::refused()`].
    refused: StdRwLock<BTreeMap<OwnedTransactionId, Instant>>,
}

#[derive(Debug)]
pub struct RequestInfo {
    pub flow_id: FlowId,
    pub request_id: OwnedTransactionId,
}

impl VerificationCache {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.inner.verification.read().values().all(|m| m.is_empty())
    }

    /// Add a new `Verification` object to the cache, this will cancel any
    /// duplicates we have going on, including the newly inserted one, with a
    /// given user.
    ///
    /// Changed for Dirac: they are cancelled once the cache's lock is
    /// released, see [`VerificationCache::insert_conflicting()`].
    pub fn insert(&self, verification: impl Into<Verification>) {
        let verification = verification.into();
        let conflicts = self.insert_conflicting(verification.clone());
        self.cancel_conflicts(Some(&verification), conflicts);
    }

    /// Changed for Dirac: add a new `Verification` object to the cache, and
    /// return the verifications going on with the same user, which it
    /// conflicts with. Nothing is cancelled here: cancelling one takes the
    /// lock of its request, which is never taken under the cache's, see the
    /// lock order in `verification::requests`. The caller cancels them, and
    /// the new one, once it holds no lock, or the new one alone under the
    /// lock of its own request.
    pub fn insert_conflicting(&self, verification: impl Into<Verification>) -> Vec<Verification> {
        let verification = verification.into();

        let mut verification_write_guard = self.inner.verification.write();
        let user_verifications =
            verification_write_guard.entry(verification.other_user().to_owned()).or_default();

        // Cancel all the old verifications as well as the new one we have for
        // this user if someone tries to have two verifications going on at
        // once.
        let conflicts: Vec<Verification> = user_verifications
            .values()
            // Changed for Dirac: one that is over, done or cancelled, is not
            // going on; the next garbage collection drops it.
            .filter(|old_verification| !old_verification.is_over())
            .cloned()
            .collect();
        for old_verification in &conflicts {
            warn!(
                user_id = ?verification.other_user(),
                old_flow_id = old_verification.flow_id(),
                new_flow_id = verification.flow_id(),
                "Received a new verification whilst another one with \
                the same user is ongoing. Cancelling both verifications"
            );
        }

        // We still want to add the new verification, in case users want to
        // inspect the verification object a matching `m.key.verification.start`
        // produced.
        user_verifications.insert(verification.flow_id().to_owned(), verification);
        conflicts
    }

    /// Changed for Dirac: cancel the verifications `insert_conflicting()`
    /// found, and the new one if it found any, queueing what they send.
    /// The caller holds no lock.
    pub fn cancel_conflicts(&self, new: Option<&Verification>, conflicts: Vec<Verification>) {
        if conflicts.is_empty() {
            return;
        }
        for old_verification in conflicts {
            if let Some(r) = old_verification.cancel() {
                self.add_request(r.into())
            }
        }
        if let Some(r) = new.and_then(Verification::cancel) {
            self.add_request(r.into())
        }
    }

    pub fn insert_sas(&self, sas: Sas) {
        self.insert(sas);
    }

    #[cfg(feature = "qrcode")]
    pub fn get_qr(&self, sender: &UserId, flow_id: &str) -> Option<Box<QrVerification>> {
        self.get(sender, flow_id).and_then(as_variant!(Verification::QrV1))
    }

    pub fn replace(&self, verification: Verification) {
        self.inner
            .verification
            .write()
            .entry(verification.other_user().to_owned())
            .or_default()
            .insert(verification.flow_id().to_owned(), verification.clone());
    }

    pub fn get(&self, sender: &UserId, flow_id: &str) -> Option<Verification> {
        self.inner.verification.read().get(sender)?.get(flow_id).cloned()
    }

    pub fn outgoing_requests(&self) -> Vec<OutgoingRequest> {
        self.drop_cancelled();
        self.inner.outgoing_requests.read().values().cloned().collect()
    }

    pub fn garbage_collect(&self) -> Vec<OutgoingVerificationRequest> {
        // Changed for Dirac: the comparisons and verifications by QR code that
        // time out are cancelled once the cache's lock is released, see the
        // lock order in `verification::requests`.
        let verifications: Vec<Verification> = {
            let verification = &mut self.inner.verification.write();

            for user_verification in verification.values_mut() {
                user_verification.retain(|_, s| !(s.is_done() || s.is_cancelled()));
            }

            verification.retain(|_, m| !m.is_empty());

            verification.values().flat_map(BTreeMap::values).cloned().collect()
        };

        verifications
            .iter()
            .filter_map(|verification| match verification {
                Verification::SasV1(sas) => sas.cancel_if_timed_out(),
                #[cfg(feature = "qrcode")]
                Verification::QrV1(qr) => qr.cancel_if_timed_out(),
            })
            .collect()
    }

    pub fn get_sas(&self, user_id: &UserId, flow_id: &str) -> Option<Box<Sas>> {
        self.get(user_id, flow_id).and_then(as_variant!(Verification::SasV1))
    }

    pub fn add_request(&self, request: OutgoingRequest) {
        trace!("Adding an outgoing request {:?}", request);
        self.inner.outgoing_requests.write().insert(request.request_id.clone(), request);
    }

    pub fn add_verification_request(&self, request: OutgoingVerificationRequest) {
        let request = OutgoingRequest {
            request_id: request.request_id().to_owned(),
            request: Arc::new(request.into()),
        };
        self.add_request(request);
    }

    /// Changed for Dirac: as [`VerificationCache::queue_up_content()`], for
    /// what `sas` answered a message with. If that goes on with the comparison
    /// it is dropped once the comparison is cancelled: the other side is told
    /// nothing after the cancel.
    pub fn queue_up_for(
        &self,
        sas: &Sas,
        content: OutgoingContent,
        request_info: Option<RequestInfo>,
    ) {
        let request_info = request_info.unwrap_or_else(|| RequestInfo {
            flow_id: sas.flow_id().to_owned(),
            request_id: TransactionId::new(),
        });
        if !sas.is_cancelled() {
            let request_id = request_info.request_id.clone();
            self.inner.going_on.write().insert(request_id, sas.clone());
        }
        self.queue_up_content(
            sas.other_user_id(),
            sas.other_device_id(),
            content,
            Some(request_info),
        );
    }

    /// Changed for Dirac: the comparison an outgoing request goes on with.
    pub fn going_on_with(&self, request_id: &TransactionId) -> Option<Sas> {
        self.inner.going_on.read().get(request_id).cloned()
    }

    /// Changed for Dirac: the homeserver refused an outgoing message. Once it
    /// has done so for `long_enough` the message is dropped, and the
    /// comparison it goes on with is given back, which cannot go on. One that
    /// is done stays so.
    pub fn refused(&self, request_id: &TransactionId, long_enough: Duration) -> Option<Sas> {
        {
            let outgoing = self.inner.outgoing_requests.read();
            // Not a signature, which is of use without the message.
            if !matches!(
                outgoing.get(request_id)?.request(),
                AnyOutgoingRequest::ToDeviceRequest(_) | AnyOutgoingRequest::RoomMessage(_)
            ) {
                return None;
            }
        }
        let since =
            *self.inner.refused.write().entry(request_id.to_owned()).or_insert_with(Instant::now);
        if since.elapsed() < long_enough {
            return None;
        }
        self.inner.outgoing_requests.write().remove(request_id);
        self.inner.flow_ids_waiting_for_response.write().remove(request_id);
        self.inner.refused.write().remove(request_id);
        self.inner.going_on.write().remove(request_id)
    }

    fn drop_cancelled(&self) {
        let mut going_on = self.inner.going_on.write();
        let mut dropped = Vec::new();
        going_on.retain(|request_id, sas| {
            let cancelled = sas.is_cancelled();
            if cancelled {
                dropped.push(request_id.clone());
            }
            !cancelled
        });
        drop(going_on);
        for request_id in dropped {
            self.inner.outgoing_requests.write().remove(&request_id);
            self.inner.flow_ids_waiting_for_response.write().remove(&request_id);
            self.inner.refused.write().remove(&request_id);
        }
    }

    pub fn queue_up_content(
        &self,
        recipient: &UserId,
        recipient_device: &DeviceId,
        content: OutgoingContent,
        request_info: Option<RequestInfo>,
    ) {
        let request_id = if let Some(request_info) = request_info {
            trace!(
                ?recipient,
                ?request_info,
                "Storing the request info, waiting for the request to be marked as sent"
            );

            self.inner.flow_ids_waiting_for_response.write().insert(
                request_info.request_id.to_owned(),
                (recipient.to_owned(), request_info.flow_id),
            );
            request_info.request_id
        } else {
            TransactionId::new()
        };

        match content {
            OutgoingContent::ToDevice(c) => {
                let request = ToDeviceRequest::with_id(
                    recipient,
                    recipient_device.to_owned(),
                    &c,
                    request_id,
                );
                let request_id = request.txn_id.clone();

                let request = OutgoingRequest {
                    request_id: request_id.clone(),
                    request: Arc::new(request.into()),
                };

                self.inner.outgoing_requests.write().insert(request_id, request);
            }

            OutgoingContent::Room(r, c) => {
                let request = OutgoingRequest {
                    request: Arc::new(
                        RoomMessageRequest { room_id: r, txn_id: request_id.clone(), content: c }
                            .into(),
                    ),
                    request_id: request_id.clone(),
                };

                self.inner.outgoing_requests.write().insert(request_id, request);
            }
        }
    }

    pub fn mark_request_as_sent(&self, request_id: &TransactionId) {
        if let Some(request_id) = self.inner.outgoing_requests.write().remove(request_id) {
            trace!(?request_id, "Marking a verification HTTP request as sent");
        }
        self.inner.going_on.write().remove(request_id);
        self.inner.refused.write().remove(request_id);

        // Changed for Dirac: taken out, as it is sent once.
        let waiting = self.inner.flow_ids_waiting_for_response.write().remove(request_id);
        if let Some((user_id, flow_id)) = &waiting
            && let Some(verification) = self.get(user_id, flow_id.as_str())
        {
            match verification {
                Verification::SasV1(s) => s.mark_request_as_sent(request_id),
                #[cfg(feature = "qrcode")]
                Verification::QrV1(_) => (),
            }
        }
    }
}
