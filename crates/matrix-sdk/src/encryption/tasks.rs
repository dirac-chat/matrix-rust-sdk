// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2023-2024 The Matrix.org Foundation C.I.C.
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

use std::{
    collections::{BTreeMap, btree_map::Entry},
    pin::pin,
    sync::Arc,
    time::Duration,
};

use futures_core::Stream;
use futures_util::{
    FutureExt, StreamExt,
    future::{Map, Shared},
};
use indexmap::IndexMap;
use matrix_sdk_base::crypto::store::types::{RoomKeyBundleInfo, RoomPendingKeyBundleDetails};
use matrix_sdk_base::crypto::types::events::room::encrypted::{
    EncryptedEvent, RoomEventEncryptionScheme,
};
use matrix_sdk_common::failures_cache::FailuresCache;
#[cfg(not(feature = "experimental-encrypted-state-events"))]
use ruma::events::room::encrypted::OriginalSyncRoomEncryptedEvent;
#[cfg(feature = "experimental-encrypted-state-events")]
use ruma::serde::JsonCastable;
use ruma::{MilliSecondsSinceUnixEpoch, OwnedRoomId, RoomId, api::error::ErrorKind, serde::Raw};
use tokio::sync::{Mutex, mpsc};
use tracing::{info, instrument, trace, warn};

use crate::{
    Client, Room,
    client::WeakClient,
    encryption::backups::UploadState,
    executor::{JoinError, JoinHandle, spawn},
    room::shared_room_history,
};

/// Changed for Dirac: the task that sets end-to-end encryption up after a
/// login or a restore, shared so that every caller of
/// [`crate::encryption::Encryption::wait_for_e2ee_initialization_tasks()`]
/// waits for it, not only the first one.
pub(crate) type SetupTask = Shared<Map<JoinHandle<()>, fn(Result<(), JoinError>)>>;

/// Changed for Dirac: shares the task, see [`SetupTask`].
pub(crate) fn share_setup_task(task: JoinHandle<()>) -> SetupTask {
    let log_failure: fn(Result<(), JoinError>) = |result| {
        if let Err(err) = result {
            warn!("Error when initializing backups: {err}");
        }
    };
    task.map(log_failure).shared()
}

#[derive(Default)]
pub(crate) struct ClientTasks {
    pub(crate) upload_room_keys: Option<BackupUploadingTask>,
    pub(crate) download_room_keys: Option<BackupDownloadTask>,
    pub(crate) update_recovery_state_after_backup: Option<JoinHandle<()>>,
    pub(crate) receive_historic_room_key_bundles: Option<BundleReceiverTask>,
    // Changed for Dirac: shared, see `SetupTask`.
    pub(crate) setup_e2ee: Option<SetupTask>,
    // Changed for Dirac: see `Encryption::spawn_verification_expiry()`.
    pub(crate) expire_verifications: Option<JoinHandle<()>>,
}

pub(crate) struct BackupUploadingTask {
    sender: mpsc::UnboundedSender<()>,
    #[allow(dead_code)]
    join_handle: JoinHandle<()>,
}

impl Drop for BackupUploadingTask {
    fn drop(&mut self) {
        #[cfg(not(target_family = "wasm"))]
        self.join_handle.abort();
    }
}

impl BackupUploadingTask {
    pub(crate) fn new(client: WeakClient) -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();

        let join_handle = spawn(async move {
            Self::listen(client, receiver).await;
        });

        Self { sender, join_handle }
    }

    pub(crate) fn trigger_upload(&self) {
        let _ = self.sender.send(());
    }

    pub(crate) async fn listen(client: WeakClient, mut receiver: mpsc::UnboundedReceiver<()>) {
        while receiver.recv().await.is_some() {
            if let Some(client) = client.get() {
                let upload_progress = &client.inner.e2ee.backup_state.upload_progress;

                if let Err(e) = client.encryption().backups().backup_room_keys().await {
                    upload_progress.set(UploadState::Error);
                    warn!("Error backing up room keys {e:?}");
                    // Note: it's expected we're not `continue`ing here, because
                    // _every_ single state update is propagated to the caller.
                }

                upload_progress.set(UploadState::Idle);
            } else {
                trace!("Client got dropped, shutting down the task");
                break;
            }
        }
    }
}

/// The ratchet coverage needed for a failed decryption, and whether the
/// event is recent enough for its key to still be on its way to backup.
#[derive(Clone, Copy, Debug)]
struct KeyCoverage {
    index: u32,
    recent: bool,
}

impl KeyCoverage {
    fn from_event(
        room_id: OwnedRoomId,
        event: &Raw<EncryptedEvent>,
    ) -> Option<(RoomKeyInfo, Self)> {
        let event = event.deserialize().ok()?;
        let RoomEventEncryptionScheme::MegolmV1AesSha2(content) = event.content.scheme else {
            return None;
        };
        let age_ms = u64::from(MilliSecondsSinceUnixEpoch::now().0)
            .saturating_sub(u64::from(event.origin_server_ts.0));
        Some((
            (room_id, content.session_id),
            Self { index: content.ciphertext.message_index(), recent: age_ms < 5 * 60 * 1000 },
        ))
    }

    async fn is_available(self, client: &Client, (room_id, session_id): &RoomKeyInfo) -> bool {
        client
            .encryption()
            .room_key_first_known_index(room_id, session_id)
            .await
            .is_ok_and(|index| index.is_some_and(|index| index <= self.index))
    }
}

pub type RoomKeyInfo = (OwnedRoomId, String);

/// Changed for Dirac: the last observed outcome of an on-demand backup lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackupLookupState {
    /// An eligible lookup started.
    Running,
    /// The backup supplied a copy of the key.
    Found,
    /// The server reported no key.
    NotFound,
    /// The download or import failed.
    Failed,
}

#[derive(Default)]
struct LookupReports(std::sync::Mutex<IndexMap<RoomKeyInfo, BackupLookupState>>);

impl LookupReports {
    fn record(&self, key: RoomKeyInfo, phase: BackupLookupState) {
        const LIMIT: usize = 512;
        let mut reports = self.0.lock().unwrap();
        reports.shift_remove(&key);
        reports.insert(key, phase);
        if reports.len() > LIMIT {
            reports.shift_remove_index(0);
        }
    }
}

pub(crate) struct BackupDownloadTask {
    sender: mpsc::UnboundedSender<(RoomKeyInfo, KeyCoverage)>,
    lookups: Arc<LookupReports>,
    #[allow(dead_code)]
    join_handle: JoinHandle<()>,
}

impl Drop for BackupDownloadTask {
    fn drop(&mut self) {
        #[cfg(not(target_family = "wasm"))]
        self.join_handle.abort();
    }
}

impl BackupDownloadTask {
    #[cfg(not(test))]
    const DOWNLOAD_DELAY_MILLIS: u64 = 100;

    pub(crate) fn new(client: WeakClient) -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();

        let lookups = Arc::new(LookupReports::default());
        let observer = lookups.clone();
        let join_handle = spawn(async move {
            Self::listen(client, receiver, observer).await;
        });

        Self { sender, lookups, join_handle }
    }

    pub(crate) fn lookup_state(
        &self,
        room_id: &RoomId,
        session_id: &str,
    ) -> Option<BackupLookupState> {
        self.lookups.0.lock().unwrap().get(&(room_id.to_owned(), session_id.to_owned())).copied()
    }

    /// Trigger a backup download for the keys for the given Megolm event.
    #[cfg(not(feature = "experimental-encrypted-state-events"))]
    pub(crate) fn trigger_download_for_utd_event(
        &self,
        room_id: OwnedRoomId,
        event: Raw<OriginalSyncRoomEncryptedEvent>,
    ) {
        self.enqueue(room_id, event.cast_ref());
    }

    /// Trigger a backup download for the keys for the given Megolm event.
    #[cfg(feature = "experimental-encrypted-state-events")]
    pub(crate) fn trigger_download_for_utd_event<T: JsonCastable<EncryptedEvent>>(
        &self,
        room_id: OwnedRoomId,
        event: Raw<T>,
    ) {
        self.enqueue(room_id, event.cast_ref());
    }

    fn enqueue(&self, room_id: OwnedRoomId, event: &Raw<EncryptedEvent>) {
        if let Some(request) = KeyCoverage::from_event(room_id, event) {
            let _ = self.sender.send(request);
        }
    }

    async fn listen(
        client: WeakClient,
        mut receiver: mpsc::UnboundedReceiver<(RoomKeyInfo, KeyCoverage)>,
        lookups: Arc<LookupReports>,
    ) {
        let state = Arc::new(Mutex::new(BackupDownloadTaskListenerState::new(client)));

        while let Some((key, coverage)) = receiver.recv().await {
            let mut state_guard = state.lock().await;
            if state_guard.client.strong_count() == 0 {
                trace!("Client got dropped, shutting down the task");
                break;
            }

            // An earlier event may fail while another lookup for this session
            // is running. Keep the lowest index the backup needs to supply.
            match state_guard.pending.entry(key.clone()) {
                Entry::Occupied(mut entry) => {
                    let pending = entry.get_mut();
                    pending.index = pending.index.min(coverage.index);
                    pending.recent |= coverage.recent;
                }
                Entry::Vacant(entry) => {
                    entry.insert(coverage);
                    spawn(Self::handle_download_request(state.clone(), key, lookups.clone()));
                }
            }
        }
    }

    /// Look up the key once, then give recent messages a bounded chance to
    /// catch up with the upload from another device. A successful response may
    /// itself have a later index than the event needs.
    async fn handle_download_request(
        state: Arc<Mutex<BackupDownloadTaskListenerState>>,
        key: RoomKeyInfo,
        lookups: Arc<LookupReports>,
    ) {
        // Wait a bit for an ordinary to-device key to arrive first.
        #[cfg(not(test))]
        crate::sleep::sleep(Duration::from_millis(Self::DOWNLOAD_DELAY_MILLIS)).await;

        const MAX_RETRYING_SESSIONS: usize = 16;
        // Keep retrying for about four minutes, at most every 15 seconds.
        let mut delays = [2, 4, 8].into_iter().chain(std::iter::repeat_n(15, 16));
        let mut retrying = false;
        let mut state_guard = state.lock().await;

        loop {
            let Some(client) = state_guard.client.get() else {
                break;
            };
            let coverage = state_guard.pending[&key];
            if state_guard.failures_cache.contains(&key)
                || !backups_enabled(&client).await
                || coverage.is_available(&client, &key).await
            {
                break;
            }
            drop(state_guard);

            lookups.record(key.clone(), BackupLookupState::Running);
            let result = client.encryption().backups().download_room_key(&key.0, &key.1).await;
            let outcome = match &result {
                Ok(true) => BackupLookupState::Found,
                Err(error) if error.client_api_error_kind() == Some(&ErrorKind::NotFound) => {
                    BackupLookupState::NotFound
                }
                _ => BackupLookupState::Failed,
            };
            lookups.record(key.clone(), outcome);

            state_guard = state.lock().await;
            let coverage = state_guard.pending[&key];
            if coverage.is_available(&client, &key).await {
                state_guard.failures_cache.remove(std::iter::once(&key));
                break;
            }
            if matches!(result, Ok(false)) {
                // There was no usable backup version or key to query.
                break;
            }
            if !coverage.recent
                || (!retrying && state_guard.retrying >= MAX_RETRYING_SESSIONS)
                || (result.is_err() && outcome != BackupLookupState::NotFound)
            {
                state_guard.failures_cache.insert(key.clone());
                break;
            }
            let Some(delay) = delays.next() else {
                state_guard.failures_cache.insert(key.clone());
                break;
            };
            if !retrying {
                state_guard.retrying += 1;
                retrying = true;
            }
            drop(state_guard);
            drop(client);
            crate::sleep::sleep(Duration::from_secs(delay)).await;
            state_guard = state.lock().await;
        }

        if retrying {
            state_guard.retrying -= 1;
        }
        state_guard.pending.remove(&key);
    }
}

async fn backups_enabled(client: &Client) -> bool {
    let machine = client.olm_machine().await;
    if let Some(machine) = machine.as_ref() {
        machine.backup_machine().enabled().await
    } else {
        false
    }
}

/// State shared by automatic lookups for one client.
struct BackupDownloadTaskListenerState {
    client: WeakClient,
    failures_cache: FailuresCache<RoomKeyInfo>,
    pending: BTreeMap<RoomKeyInfo, KeyCoverage>,
    retrying: usize,
}

impl BackupDownloadTaskListenerState {
    fn new(client: WeakClient) -> Self {
        Self {
            client,
            failures_cache: FailuresCache::with_settings(Duration::from_secs(60 * 60 * 24), 60),
            pending: BTreeMap::new(),
            retrying: 0,
        }
    }
}

pub(crate) struct BundleReceiverTask {
    _startup_handle: JoinHandle<()>,
    _listen_handle: JoinHandle<()>,
    /// Changed for Dirac: takes a bundle held back while the account's
    /// membership of its room was in doubt, once the doubt ends in joined.
    _settled_handle: JoinHandle<()>,
}

impl BundleReceiverTask {
    pub async fn new(client: &Client) -> Self {
        let stream = client.encryption().historic_room_key_stream().await.expect("E2EE tasks should only be initialized once we have logged in and have access to an OlmMachine");
        let updates = client.room_info_notable_update_receiver();
        let weak_client = client.downgrade();
        Self {
            _listen_handle: spawn(Self::listen_task(weak_client.clone(), stream)),
            _settled_handle: spawn(Self::settled_task(weak_client.clone(), updates)),
            _startup_handle: spawn(Self::startup_task(weak_client)),
        }
    }

    /// Changed for Dirac: a bundle is not taken while the homeserver is asked
    /// whether the account is in its room
    /// ([`Room::membership_doubt`](crate::Room::membership_doubt)). Once the
    /// answer, or news from the sync, says joined, the bundle received for
    /// the room is checked as at startup.
    async fn settled_task(
        client: WeakClient,
        mut updates: tokio::sync::broadcast::Receiver<matrix_sdk_base::RoomInfoNotableUpdate>,
    ) {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            let room_id = match updates.recv().await {
                Ok(update)
                    if update.reasons.contains(
                        matrix_sdk_base::RoomInfoNotableUpdateReasons::MEMBERSHIP_DOUBT,
                    ) =>
                {
                    Some(update.room_id)
                }
                Ok(_) => continue,
                Err(RecvError::Lagged(_)) => None,
                Err(RecvError::Closed) => break,
            };
            let Some(client) = client.get() else {
                break;
            };
            match room_id {
                Some(room_id) => {
                    if let Some(room) = client.get_room(&room_id)
                        && room.state() == matrix_sdk_base::RoomState::Joined
                        && room.membership_doubt().is_none()
                    {
                        Self::check_received_bundle(&client, &room).await;
                    }
                }
                // Fell behind: every room is checked.
                None => Self::check_received_bundles(&client).await,
            }
        }
    }

    /// Changed for Dirac: [`Self::startup_task`] for one room.
    async fn check_received_bundle(client: &Client, room: &Room) {
        let Ok(Some(details)) =
            client.base_client().get_pending_key_bundle_details_for_room(room.room_id()).await
        else {
            return;
        };
        if !shared_room_history::should_process_room_pending_key_bundle_details(&details) {
            return;
        }
        let bundle = {
            let olm_machine = client.olm_machine().await;
            let Some(olm_machine) = olm_machine.as_ref() else {
                return;
            };
            match olm_machine
                .store()
                .get_received_room_key_bundle_data(room.room_id(), &details.inviter)
                .await
            {
                Ok(Some(bundle)) => bundle,
                Ok(None) => return,
                Err(err) => {
                    warn!(room_id = %room.room_id(), "Failed to fetch received room key bundle data: {err:?}");
                    return;
                }
            }
        };
        Self::handle_bundle(room, &(&bundle).into()).await;
    }

    async fn listen_task(client: WeakClient, stream: impl Stream<Item = RoomKeyBundleInfo>) {
        let mut stream = pin!(stream);

        // TODO: Listening to this stream is not enough for iOS due to the NSE
        // killing our OlmMachine and thus also this stream. We need to add an
        // event handler that will listen for the bundle event. To be able to
        // add an event handler, we'll have to implement the bundle event in
        // Ruma.
        while let Some(bundle_info) = stream.next().await {
            let Some(client) = client.get() else {
                // The client was dropped while we were waiting on the stream.
                // Let's end the loop, since this means that the application has
                // shut down.
                break;
            };

            let Some(room) = client.get_room(&bundle_info.room_id) else {
                warn!(room_id = %bundle_info.room_id, "Received a historic room key bundle for an unknown room");
                continue;
            };

            Self::handle_bundle(&room, &bundle_info).await;
        }
    }

    /// Retrieves a list of all rooms pending key bundles, then cross-references
    /// this with bundles held in the crypto store. If all conditions outlined
    /// in [`shared_room_history::maybe_accept_key_bundle`], then the bundle
    /// will be imported.
    #[tracing::instrument(skip_all)]
    async fn startup_task(client: WeakClient) {
        tracing::debug!("Checking for unimported stored room key bundles...");

        let Some(client) = client.get() else {
            // The client was dropped before the worker future was first polled.
            return;
        };

        Self::check_received_bundles(&client).await;
    }

    /// Changed for Dirac: the body of [`Self::startup_task`], also run when
    /// the room updates fell behind ([`Self::settled_task`]).
    async fn check_received_bundles(client: &Client) {
        let olm_machine = client.olm_machine().await;
        let Some(olm_machine) = olm_machine.as_ref() else {
            // The Olm machine was not initialized by the time this task is
            // ready to perform its work. This is likely a bug, as this worker
            // is only expected to be spawned once the client is fully ready and
            // the Olm machine is available.
            tracing::warn!("Skipping startup bundle checks because the Olm machine is unavailable");
            return;
        };

        let room_details = match olm_machine.store().get_all_rooms_pending_key_bundles().await {
            Ok(room_details) => room_details,
            Err(e) => {
                tracing::warn!("Error while fetching rooms pending key bundles: {e:?}");
                return;
            }
        };

        // Partition the room details into two categories: those that should be
        // processed and those that should be removed.
        let (valid, invalid): (Vec<_>, Vec<_>) = room_details.iter().partition(|details| {
            shared_room_history::should_process_room_pending_key_bundle_details(details)
        });

        tracing::debug!(
            "Found {} valid and {} invalid rooms that are still pending key bundles",
            valid.len(),
            invalid.len(),
        );

        // Iterate over the details that are valid for processing. For each
        // valid details, check if we have the corresponding key bundle data in
        // the store. If the data exists, attempt to re-import the bundle.
        for RoomPendingKeyBundleDetails { room_id, inviter, .. } in valid {
            let Some(room) = client.get_room(room_id) else {
                // Skip processing if the room is not cached in the state store.
                tracing::trace!(?room_id, "Room not available in state store, skipping...");
                continue;
            };
            let bundle =
                match olm_machine.store().get_received_room_key_bundle_data(room_id, inviter).await
                {
                    Ok(Some(bundle)) => bundle,
                    Ok(None) => {
                        // If the bundle data is not available, skip processing.
                        // The listener task will handle this case when the
                        // bundle arrives.
                        tracing::trace!(?room_id, "No bundle available, skipping...");
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(
                            ?room_id,
                            "Failed to fetch received room key bundle data: {err:?}"
                        );
                        continue;
                    }
                };
            Self::handle_bundle(&room, &(&bundle).into()).await;
        }

        // For each invalid details, clear the pending key bundle information
        // from the respective room to avoid re-checking it in the future.
        for RoomPendingKeyBundleDetails { room_id, .. } in &invalid {
            tracing::trace!(?room_id, "Clearing pending flag for room");
            if let Err(e) = olm_machine.store().clear_room_pending_key_bundle(room_id).await {
                tracing::warn!("Error clearing room pending key bundle: {e:?}");
            }
        }
    }

    /// We have received a key bundle for a given room: check if we recently
    /// accepted an invite from the sender of the bundle, and if so, join the
    /// room.
    ///
    /// Note that there is a potential race with the room-join logic
    /// ([`Client::finish_join_room`]), which, having joined a room after an
    /// invite, checks if we already have a bundle, and accepts it if so.
    /// However, here we have already recorded the receipt of a bundle, and are
    /// now checking if we have accepted an invite, whereas in
    /// `finish_join_room`, we first record the acceptance of an invite and then
    /// check for a bundle.
    ///
    /// In theory then, it is possible for both threads to decide to process the
    /// bundle at once; however this is (a) unlikely and (b) harmless. On the
    /// other hand, it is **not** possible for a race to mean that we end up
    /// processing the bundle zero times: we can be sure that at least one
    /// thread will process it.
    #[instrument(skip(room), fields(room_id = %room.room_id()))]
    async fn handle_bundle(room: &Room, bundle_info: &RoomKeyBundleInfo) {
        if shared_room_history::should_accept_key_bundle(room, bundle_info).await {
            info!(room_id = %room.room_id(), "Accepting a late key bundle.");

            if let Err(e) =
                shared_room_history::maybe_accept_key_bundle(room, &bundle_info.sender).await
            {
                warn!("Couldn't accept a late room key bundle {e:?}");
            }
        } else {
            info!("Refusing to accept a historic room key bundle.");
        }
    }

    #[cfg(any(feature = "testing", test))]
    pub(crate) fn abort(&self) {
        self._startup_handle.abort();
        self._listen_handle.abort();
        self._settled_handle.abort();
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod test {
    use matrix_sdk_test::async_test;
    use ruma::{event_id, room_id};
    use serde_json::json;
    use wiremock::MockServer;

    use super::*;
    use crate::test_utils::logged_in_client;

    // An event can trigger a lookup again when the backup becomes enabled.
    #[async_test]
    async fn test_disabled_backup_does_not_back_off_room_key() {
        let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
        let event_id = event_id!("$JbFHtZpEJiH8uaajZjPLz0QUZc1xtBR9rPGBOjF6WFM");

        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let weak_client = client.downgrade();

        let event_content = json!({
            "event_id": event_id,
            "origin_server_ts": 1698579035927u64,
            "sender": "@example2:morpheus.localhost",
            "type": "m.room.encrypted",
            "content": {
                "algorithm": "m.megolm.v1.aes-sha2",
                "ciphertext": "AwgAEpABhetEzzZzyYrxtEVUtlJnZtJcURBlQUQJ9irVeklCTs06LwgTMQj61PMUS4Vy\
                               YOX+PD67+hhU40/8olOww+Ud0m2afjMjC3wFX+4fFfSkoWPVHEmRVucfcdSF1RSB4EmK\
                               PIP4eo1X6x8kCIMewBvxl2sI9j4VNvDvAN7M3zkLJfFLOFHbBviI4FN7hSFHFeM739Zg\
                               iwxEs3hIkUXEiAfrobzaMEM/zY7SDrTdyffZndgJo7CZOVhoV6vuaOhmAy4X2t4UnbuV\
                               JGJjKfV57NAhp8W+9oT7ugwO",
                "device_id": "KIUVQQSDTM",
                "sender_key": "LvryVyoCjdONdBCi2vvoSbI34yTOx7YrCFACUEKoXnc",
                "session_id": "64H7XKokIx0ASkYDHZKlT5zd/Zccz/cQspPNdvnNULA"
            }
        });

        let event = serde_json::from_value(event_content).unwrap();
        let (key, coverage) = KeyCoverage::from_event(room_id.into(), &event).unwrap();
        let mut state = BackupDownloadTaskListenerState::new(weak_client);
        state.pending.insert(key.clone(), coverage);
        let state = Arc::new(Mutex::new(state));

        assert!(
            !client.encryption().backups().are_enabled().await,
            "Backups should not be enabled."
        );

        let lookups = Arc::new(LookupReports::default());
        BackupDownloadTask::handle_download_request(state.clone(), key.clone(), lookups.clone())
            .await;
        assert!(lookups.0.lock().unwrap().is_empty());

        let state = state.lock().await;
        assert!(state.pending.is_empty());
        assert!(!state.failures_cache.contains(&key));
    }
}
