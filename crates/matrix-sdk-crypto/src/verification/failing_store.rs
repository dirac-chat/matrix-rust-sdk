// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2026 The Matrix.org Foundation C.I.C.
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

//! Changed for Dirac: a store for tests that fails the next write of trust
//! when asked to, and forwards everything else to a memory store that
//! outlives it, as a database would.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use matrix_sdk_common::{
    cross_process_lock::CrossProcessLockGeneration, executor::spawn, sleep::sleep,
};
use ruma::{
    DeviceId, OwnedDeviceId, RoomId, TransactionId, UserId, events::secret::request::SecretName,
};
use vodozemac::Curve25519PublicKey;
use zeroize::Zeroizing;

use crate::{
    Account, DeviceData, GossipRequest, SecretInfo, Session, UserIdentityData,
    olm::{
        InboundGroupSession, OlmMessageHash, OutboundGroupSession, PrivateCrossSigningIdentity,
        SenderDataType,
    },
    store::{
        CryptoStore, CryptoStoreError, DynCryptoStore, IntoCryptoStore, MemoryStore,
        types::{
            BackupKeys, Changes, DehydratedDeviceKey, PendingChanges, RoomKeyCounts,
            RoomKeyWithheldEntry, RoomPendingKeyBundleDetails, RoomSettings,
            StoredRoomKeyBundleData, TrackedUser,
        },
    },
};

/// A store over `memory` whose next write that marks a device or our own
/// identity as verified fails, once [`FailingStore::fail_next_trust`] was
/// called.
pub(crate) struct FailingStore {
    inner: Arc<DynCryptoStore>,
    fail_trust: Arc<AtomicBool>,
    /// Once set, the reads of identities after the next write fail.
    pub(crate) fail_reads_after_write: Arc<AtomicBool>,
    reads_fail: AtomicBool,
    /// Once set, the next write takes a while, and ends also if its caller is
    /// gone, as a database's does.
    pub(crate) slow_write: Arc<AtomicBool>,
}

impl std::fmt::Debug for FailingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FailingStore").finish_non_exhaustive()
    }
}

impl FailingStore {
    /// A store over `memory`, and the switch that fails its next write of
    /// trust.
    pub(crate) fn new(memory: Arc<MemoryStore>) -> (Self, Arc<AtomicBool>) {
        let fail_trust = Arc::new(AtomicBool::new(false));
        let store = Self {
            inner: memory.into_crypto_store(),
            fail_trust: fail_trust.clone(),
            fail_reads_after_write: Default::default(),
            reads_fail: Default::default(),
            slow_write: Default::default(),
        };
        (store, fail_trust)
    }
}

/// Forwards all methods to the memory store, but a write of trust after the
/// switch was set.
#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
impl CryptoStore for FailingStore {
    type Error = CryptoStoreError;

    async fn close(&self) -> Result<(), Self::Error> {
        self.inner.close().await
    }

    async fn reopen(&self) -> Result<(), Self::Error> {
        self.inner.reopen().await
    }

    async fn load_account(&self) -> Result<Option<Account>, Self::Error> {
        self.inner.load_account().await
    }

    async fn load_identity(&self) -> Result<Option<PrivateCrossSigningIdentity>, Self::Error> {
        self.inner.load_identity().await
    }

    async fn save_changes(&self, changes: Changes) -> Result<(), Self::Error> {
        let trust = changes.devices.new.iter().chain(&changes.devices.changed).any(|d| {
            d.is_locally_trusted()
        }) || changes.identities.new.iter().chain(&changes.identities.changed).any(|i| {
            i.own().is_some_and(|own| own.is_verified())
        });
        if trust && self.fail_trust.swap(false, Ordering::SeqCst) {
            return Err(CryptoStoreError::Backend("the test store failed this write".into()));
        }
        if self.slow_write.swap(false, Ordering::SeqCst) {
            let inner = self.inner.clone();
            return spawn(async move {
                sleep(Duration::from_millis(50)).await;
                inner.save_changes(changes).await
            })
            .await
            .unwrap();
        }
        self.inner.save_changes(changes).await?;
        if self.fail_reads_after_write.swap(false, Ordering::SeqCst) {
            self.reads_fail.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    async fn save_pending_changes(&self, changes: PendingChanges) -> Result<(), Self::Error> {
        self.inner.save_pending_changes(changes).await
    }

    async fn save_inbound_group_sessions(
        &self,
        sessions: Vec<InboundGroupSession>,
        backed_up_to_version: Option<&str>,
    ) -> Result<(), Self::Error> {
        self.inner.save_inbound_group_sessions(sessions, backed_up_to_version).await
    }

    async fn get_sessions(
        &self,
        sender_key: &str,
    ) -> Result<Option<Vec<Session>>, Self::Error> {
        self.inner.get_sessions(sender_key).await
    }

    async fn get_inbound_group_session(
        &self,
        room_id: &RoomId,
        session_id: &str,
    ) -> Result<Option<InboundGroupSession>, Self::Error> {
        self.inner.get_inbound_group_session(room_id, session_id).await
    }

    async fn get_withheld_info(
        &self,
        room_id: &RoomId,
        session_id: &str,
    ) -> Result<Option<RoomKeyWithheldEntry>, Self::Error> {
        self.inner.get_withheld_info(room_id, session_id).await
    }

    async fn get_withheld_sessions_by_room_id(
        &self,
        room_id: &RoomId,
    ) -> Result<Vec<RoomKeyWithheldEntry>, Self::Error> {
        self.inner.get_withheld_sessions_by_room_id(room_id).await
    }

    async fn get_inbound_group_sessions(
        &self,
    ) -> Result<Vec<InboundGroupSession>, Self::Error> {
        self.inner.get_inbound_group_sessions().await
    }

    async fn inbound_group_session_counts(
        &self,
        backup_version: Option<&str>,
    ) -> Result<RoomKeyCounts, Self::Error> {
        self.inner.inbound_group_session_counts(backup_version).await
    }

    async fn get_inbound_group_sessions_by_room_id(
        &self,
        room_id: &RoomId,
    ) -> Result<Vec<InboundGroupSession>, Self::Error> {
        self.inner.get_inbound_group_sessions_by_room_id(room_id).await
    }

    async fn get_inbound_group_sessions_for_device_batch(
        &self,
        sender_key: Curve25519PublicKey,
        sender_data_type: SenderDataType,
        after_session_id: Option<String>,
        limit: usize,
    ) -> Result<Vec<InboundGroupSession>, Self::Error> {
        self.inner
            .get_inbound_group_sessions_for_device_batch(
                sender_key,
                sender_data_type,
                after_session_id,
                limit,
            )
            .await
    }

    async fn inbound_group_sessions_for_backup(
        &self,
        backup_version: &str,
        limit: usize,
    ) -> Result<Vec<InboundGroupSession>, Self::Error> {
        self.inner.inbound_group_sessions_for_backup(backup_version, limit).await
    }

    async fn mark_inbound_group_sessions_as_backed_up(
        &self,
        backup_version: &str,
        room_and_session_ids: &[(&RoomId, &str)],
    ) -> Result<(), Self::Error> {
        self.inner
            .mark_inbound_group_sessions_as_backed_up(backup_version, room_and_session_ids)
            .await
    }

    async fn reset_backup_state(&self) -> Result<(), Self::Error> {
        self.inner.reset_backup_state().await
    }

    async fn load_backup_keys(&self) -> Result<BackupKeys, Self::Error> {
        self.inner.load_backup_keys().await
    }

    async fn load_dehydrated_device_pickle_key(
        &self,
    ) -> Result<Option<DehydratedDeviceKey>, Self::Error> {
        self.inner.load_dehydrated_device_pickle_key().await
    }

    async fn delete_dehydrated_device_pickle_key(&self) -> Result<(), Self::Error> {
        self.inner.delete_dehydrated_device_pickle_key().await
    }

    async fn get_outbound_group_session(
        &self,
        room_id: &RoomId,
    ) -> Result<Option<OutboundGroupSession>, Self::Error> {
        self.inner.get_outbound_group_session(room_id).await
    }

    async fn load_tracked_users(&self) -> Result<Vec<TrackedUser>, Self::Error> {
        self.inner.load_tracked_users().await
    }

    async fn save_tracked_users(&self, users: &[(&UserId, bool)]) -> Result<(), Self::Error> {
        self.inner.save_tracked_users(users).await
    }

    async fn get_device(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<Option<DeviceData>, Self::Error> {
        self.inner.get_device(user_id, device_id).await
    }

    async fn get_user_devices(
        &self,
        user_id: &UserId,
    ) -> Result<HashMap<OwnedDeviceId, DeviceData>, Self::Error> {
        self.inner.get_user_devices(user_id).await
    }

    async fn get_own_device(&self) -> Result<DeviceData, Self::Error> {
        self.inner.get_own_device().await
    }

    async fn get_user_identity(
        &self,
        user_id: &UserId,
    ) -> Result<Option<UserIdentityData>, Self::Error> {
        if self.reads_fail.swap(false, Ordering::SeqCst) {
            return Err(CryptoStoreError::Backend("the test store failed this read".into()));
        }
        self.inner.get_user_identity(user_id).await
    }

    async fn is_message_known(
        &self,
        message_hash: &OlmMessageHash,
    ) -> Result<bool, Self::Error> {
        self.inner.is_message_known(message_hash).await
    }

    async fn get_outgoing_secret_requests(
        &self,
        request_id: &TransactionId,
    ) -> Result<Option<GossipRequest>, Self::Error> {
        self.inner.get_outgoing_secret_requests(request_id).await
    }

    async fn get_secret_request_by_info(
        &self,
        secret_info: &SecretInfo,
    ) -> Result<Option<GossipRequest>, Self::Error> {
        self.inner.get_secret_request_by_info(secret_info).await
    }

    async fn get_unsent_secret_requests(&self) -> Result<Vec<GossipRequest>, Self::Error> {
        self.inner.get_unsent_secret_requests().await
    }

    async fn delete_outgoing_secret_requests(
        &self,
        request_id: &TransactionId,
    ) -> Result<(), Self::Error> {
        self.inner.delete_outgoing_secret_requests(request_id).await
    }

    async fn get_secrets_from_inbox(
        &self,
        secret_name: &SecretName,
    ) -> Result<Vec<Zeroizing<String>>, Self::Error> {
        self.inner.get_secrets_from_inbox(secret_name).await
    }

    async fn delete_secrets_from_inbox(
        &self,
        secret_name: &SecretName,
    ) -> Result<(), Self::Error> {
        self.inner.delete_secrets_from_inbox(secret_name).await
    }

    async fn get_room_settings(
        &self,
        room_id: &RoomId,
    ) -> Result<Option<RoomSettings>, Self::Error> {
        self.inner.get_room_settings(room_id).await
    }

    async fn get_received_room_key_bundle_data(
        &self,
        room_id: &RoomId,
        user_id: &UserId,
    ) -> crate::store::Result<Option<StoredRoomKeyBundleData>, Self::Error> {
        self.inner.get_received_room_key_bundle_data(room_id, user_id).await
    }

    async fn has_downloaded_all_room_keys(
        &self,
        room_id: &RoomId,
    ) -> Result<bool, Self::Error> {
        self.inner.has_downloaded_all_room_keys(room_id).await
    }

    async fn get_pending_key_bundle_details_for_room(
        &self,
        room_id: &RoomId,
    ) -> Result<Option<RoomPendingKeyBundleDetails>, Self::Error> {
        self.inner.get_pending_key_bundle_details_for_room(room_id).await
    }

    async fn get_all_rooms_pending_key_bundles(
        &self,
    ) -> Result<Vec<RoomPendingKeyBundleDetails>, Self::Error> {
        self.inner.get_all_rooms_pending_key_bundles().await
    }

    async fn get_custom_value(&self, key: &str) -> Result<Option<Vec<u8>>, Self::Error> {
        self.inner.get_custom_value(key).await
    }

    async fn set_custom_value(&self, key: &str, value: Vec<u8>) -> Result<(), Self::Error> {
        self.inner.set_custom_value(key, value).await
    }

    async fn remove_custom_value(&self, key: &str) -> Result<(), Self::Error> {
        self.inner.remove_custom_value(key).await
    }

    async fn try_take_leased_lock(
        &self,
        lease_duration_ms: u32,
        key: &str,
        holder: &str,
    ) -> Result<Option<CrossProcessLockGeneration>, Self::Error> {
        self.inner.try_take_leased_lock(lease_duration_ms, key, holder).await
    }

    async fn next_batch_token(&self) -> Result<Option<String>, Self::Error> {
        self.inner.next_batch_token().await
    }

    async fn delete_next_batch_token(&self) -> Result<(), Self::Error> {
        self.inner.delete_next_batch_token().await
    }

    async fn get_size(&self) -> Result<Option<usize>, Self::Error> {
        self.inner.get_size().await
    }
}
