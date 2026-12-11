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
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use futures_core::Stream;
use futures_util::{
    FutureExt, StreamExt,
    future::{Map, Shared},
};
use indexmap::{IndexMap, IndexSet, map::Entry};
use matrix_sdk_base::crypto::store::types::{RoomKeyBundleInfo, RoomPendingKeyBundleDetails};
use matrix_sdk_base::crypto::types::events::room::encrypted::{
    EncryptedEvent, RoomEventEncryptionScheme,
};
use matrix_sdk_common::failures_cache::FailuresCache;
#[cfg(not(feature = "experimental-encrypted-state-events"))]
use ruma::events::room::encrypted::OriginalSyncRoomEncryptedEvent;
#[cfg(feature = "experimental-encrypted-state-events")]
use ruma::serde::JsonCastable;
use ruma::{
    MilliSecondsSinceUnixEpoch, OwnedRoomId, RoomId, api::error::ErrorKind, serde::Raw,
    time::Instant,
};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{info, instrument, trace, warn};

use crate::{
    Client, Error, Room,
    client::WeakClient,
    config::RequestConfig,
    encryption::backups::{BackupState, ScopedLookup, UploadState},
    error::RetryKind,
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
struct LookupReports(Mutex<IndexMap<RoomKeyInfo, BackupLookupState>>);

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

    fn forget(&self, key: &RoomKeyInfo) {
        self.0.lock().unwrap().shift_remove(key);
    }
}

/// Changed for Dirac: one bounded queue and one in-flight request per client.
pub(crate) struct BackupDownloadTask {
    queue: Arc<LookupQueue>,
    lookups: Arc<LookupReports>,
    closed: CancellationToken,
    finished: CancellationToken,
}

impl Drop for BackupDownloadTask {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

impl BackupDownloadTask {
    pub(crate) fn new(client: WeakClient) -> Self {
        let queue = Arc::new(LookupQueue::default());
        let lookups = Arc::new(LookupReports::default());
        let closed = CancellationToken::new();
        let finished = CancellationToken::new();
        let work = Self::listen(client, queue.clone(), lookups.clone(), closed.clone());
        let drained = finished.clone().drop_guard();
        let pending = queue.clone();
        spawn(async move {
            let _drained = drained;
            work.await;
            pending.clear();
        });
        Self { queue, lookups, closed, finished }
    }

    /// Stop admission and return the signal for when all work has drained.
    pub(super) fn stop(&self) -> CancellationToken {
        self.closed.cancel();
        self.finished.clone()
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
        if !self.closed.is_cancelled()
            && let Some((key, coverage)) = KeyCoverage::from_event(room_id, event)
        {
            self.queue.enqueue(key, coverage);
        }
    }

    async fn listen(
        client: WeakClient,
        queue: Arc<LookupQueue>,
        lookups: Arc<LookupReports>,
        closed: CancellationToken,
    ) {
        let Some(initial_client) = client.get() else {
            return;
        };
        let disabled =
            initial_client.encryption().backups().state_stream().skip(1).filter_map(|state| {
                std::future::ready(
                    matches!(state, Ok(BackupState::Disabling | BackupState::Unknown) | Err(_))
                        .then_some(()),
                )
            });
        drop(initial_client);
        let mut disabled = pin!(disabled);

        let mut failures = LookupFailures::new();
        let mut next_start = Instant::now();
        let mut prefer_recent = true;
        let mut rescan = Rescan::default();
        // The lookups in a row that got no answer.
        let mut unanswered = 0;

        while !closed.is_cancelled() {
            if disabled.next().now_or_never().flatten().is_some() {
                queue.clear();
            }
            if queue.take_overflow() {
                rescan.request(Instant::now());
            }
            if rescan.due(Instant::now()) {
                let Some(client) = client.get() else {
                    break;
                };
                rescan.started(Instant::now());
                request_rescan(&client);
                continue;
            }
            let Some((key, ready_at)) = queue.next(Instant::now(), prefer_recent) else {
                tokio::select! {
                    _ = closed.cancelled() => break,
                    Some(()) = disabled.next() => { queue.clear(); continue; }
                    _ = queue.changed.notified() => continue,
                    _ = rescan.wait() => continue,
                }
            };
            let ready = ready_at.max(next_start);
            if let Some(delay) =
                ready.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
            {
                tokio::select! {
                    _ = closed.cancelled() => break,
                    Some(()) = disabled.next() => queue.clear(),
                    _ = queue.changed.notified() => {},
                    _ = crate::sleep::sleep(delay) => {},
                    _ = rescan.wait() => {},
                }
                continue;
            }

            let Some(client) = client.get() else {
                trace!("Client got dropped, shutting down the backup download dispatcher");
                break;
            };
            // The queue's mutex never spans a store read or a request. Demand
            // that arrives during I/O can still lower the required index.
            let preflight = tokio::select! {
                biased;
                _ = closed.cancelled() => break,
                Some(()) = disabled.next() => { queue.clear(); continue; }
                preflight = async {
                    if client.encryption().backups().state() == BackupState::Disabling
                        || !client.encryption().backups().are_enabled().await
                    {
                        return Ok(None);
                    }
                    let Some(generation) = backup_generation(&client).await? else {
                        return Ok(None);
                    };
                    Ok::<_, matrix_sdk_base::crypto::store::CryptoStoreError>(Some((
                        generation,
                        stored_index(&client, &key).await,
                    )))
                } => preflight
            };
            let (generation, index) = match preflight {
                Ok(Some(preflight)) => preflight,
                Ok(None) => {
                    queue.remove(&key);
                    continue;
                }
                // Nothing was asked yet: the demand stays, and the store is
                // read again after a pause.
                Err(error) => {
                    warn!(?error, "Could not read the backup keys before a room key lookup");
                    next_start = Instant::now() + FAILURE_COOLDOWN;
                    continue;
                }
            };
            // Failures belong to the backup they were met in: a new version,
            // or a new key for it, may well hold what the old one did not.
            if failures.set_generation(generation) {
                rescan.missed = 0;
            }
            let Some(kind) = queue.uncovered(&key, index) else {
                failures.remove(&key);
                continue;
            };
            if failures.backoff.contains(&(key.clone(), kind)) {
                rescan.request_for_missed(Instant::now());
                queue.remove_kind(&key, kind);
                continue;
            }

            prefer_recent = kind == LookupKind::History;
            // Even a fast server gets at most ten automatic requests a second.
            next_start = Instant::now() + Duration::from_millis(100);
            lookups.record(key.clone(), BackupLookupState::Running);
            let config =
                RequestConfig::new().timeout(Duration::from_secs(15)).no_replay().uncached();
            let stop_request = closed.child_token();
            let backups = client.encryption().backups();
            let mut request = pin!(backups.download_room_key_with_config(
                &key.0,
                &key.1,
                Some(config),
                Some(&stop_request),
            ));
            let result = tokio::select! {
                biased;
                Some(()) = disabled.next() => {
                    stop_request.cancel();
                    // A request already importing is allowed to finish.
                    let _ = request.await;
                    lookups.forget(&key);
                    queue.clear();
                    continue;
                }
                result = &mut request => result,
            };
            if closed.is_cancelled() {
                break;
            }
            let outcome = match &result {
                Ok(ScopedLookup::Imported { .. }) => BackupLookupState::Found,
                Err(error) if error.client_api_error_kind() == Some(&ErrorKind::NotFound) => {
                    BackupLookupState::NotFound
                }
                _ => BackupLookupState::Failed,
            };
            lookups.record(key.clone(), outcome);

            let cooldown = result.as_ref().err().and_then(lookup_cooldown);
            unanswered = if cooldown.is_some() { unanswered + 1 } else { 0 };
            if let Some(delay) = cooldown {
                let delay = delay.max(unanswered_cooldown(unanswered));
                let Some(until) = Instant::now().checked_add(delay) else {
                    closed.cancel();
                    break;
                };
                next_start = next_start.max(until);
            }

            let index = stored_index(&client, &key).await;
            if matches!(result, Ok(ScopedLookup::NoBackup)) {
                queue.remove(&key);
                continue;
            }
            let Some(kind) = queue.uncovered(&key, index) else {
                failures.remove(&key);
                continue;
            };

            // The backup's copy starts too late for the rows still waiting,
            // and is no better than the one held: a better one may still be
            // uploaded. A copy that could not be read, or that the store did
            // not take, will not change by asking again.
            let late = match result {
                Ok(ScopedLookup::Imported { first_known_index }) => {
                    index.is_some_and(|held| held <= first_known_index)
                }
                _ => false,
            };
            // Changed for Dirac: a lookup the homeserver did not answer says
            // nothing of the key: it is asked for again, for the historical
            // rows as well. They stayed unreadable until something else
            // brought the key when one slow answer ended their only attempt.
            if cooldown.is_some() && queue.ask_again(&key) {
                continue;
            }
            // An answer gives the historical rows one attempt. Anything still
            // waiting after it is retried only for the recent rows' index.
            if (late || outcome == BackupLookupState::NotFound) && queue.retry(&key) {
                continue;
            }
            if late || outcome == BackupLookupState::NotFound {
                rescan.request_for_missed(Instant::now());
            }
            failures.insert(key.clone(), kind);
            queue.remove_kind(&key, kind);
        }
    }
}

/// Changed for Dirac: which backup a lookup asked, its version and the key
/// that reads it.
#[derive(Clone, Debug, Eq, PartialEq)]
struct BackupGeneration {
    version: String,
    key: String,
}

/// The backup lookups would ask, `None` when there is none to ask.
async fn backup_generation(
    client: &Client,
) -> Result<Option<BackupGeneration>, matrix_sdk_base::crypto::store::CryptoStoreError> {
    let olm = client.olm_machine().await;
    let Some(olm) = olm.as_ref() else {
        return Ok(None);
    };
    let keys = olm.store().load_backup_keys().await?;
    Ok(keys.backup_version.zip(keys.decryption_key).map(|(version, key)| BackupGeneration {
        version,
        key: key.megolm_v1_public_key().to_base64(),
    }))
}

/// Demand turned away while the queue was full is found again by trying the
/// cached undecryptable rows once there is room: each one that still fails
/// asks for its key again. At most one such pass every half minute.
///
/// Changed for Dirac: the same pass, after longer and longer, for the keys the
/// backup did not hold: another device may upload them later, and nothing
/// else would ask for a row that is not new. Each key keeps its own backoff.
#[derive(Default)]
struct Rescan {
    at: Option<Instant>,
    last: Option<Instant>,
    /// The passes for missed keys so far.
    missed: u32,
}

impl Rescan {
    const INTERVAL: Duration = Duration::from_secs(30);

    fn request(&mut self, now: Instant) {
        let at = self.last.map_or(now, |last| (last + Self::INTERVAL).max(now));
        self.at = Some(self.at.map_or(at, |earlier| earlier.min(at)));
    }

    /// A pass after one and a half minutes, then 3, 6, 12 and every 24.
    fn request_for_missed(&mut self, now: Instant) {
        if self.at.is_none() {
            self.at = Some(now + Duration::from_secs(90) * 2u32.pow(self.missed.min(4)));
            self.missed += 1;
        }
    }

    fn due(&self, now: Instant) -> bool {
        self.at.is_some_and(|at| at <= now)
    }

    fn started(&mut self, now: Instant) {
        self.at = None;
        self.last = Some(now);
    }

    async fn wait(&self) {
        match self.at.and_then(|at| at.checked_duration_since(Instant::now())) {
            Some(delay) => crate::sleep::sleep(delay).await,
            None if self.at.is_some() => {}
            None => std::future::pending().await,
        }
    }
}

fn request_rescan(client: &Client) {
    if let Some(event_cache) = client.event_cache() {
        event_cache.retry_undecryptable_in_memory();
    }
}

/// The pause of all automatic lookups after a failure that gave no delay of
/// its own.
const FAILURE_COOLDOWN: Duration = Duration::from_secs(2);

/// Changed for Dirac: the least pause of all automatic lookups after this
/// many of them in a row went unanswered: it grows, so that a homeserver
/// that is down, or a device without a network, is asked less and less.
fn unanswered_cooldown(unanswered: u32) -> Duration {
    const LONGEST: Duration = Duration::from_secs(30);
    (FAILURE_COOLDOWN * 2u32.pow(unanswered.saturating_sub(2).min(4))).min(LONGEST)
}

/// A slow or unreachable server should see this delay for all automatic
/// lookups, including work queued while the failing request was in flight.
/// Changed for Dirac: so should a store that failed to read or write.
fn lookup_cooldown(error: &Error) -> Option<Duration> {
    let error = match error {
        Error::Http(error) => error,
        Error::CryptoStoreError(_) => return Some(FAILURE_COOLDOWN),
        _ => return None,
    };
    const DEFAULT_COOLDOWN: Duration = FAILURE_COOLDOWN;
    match error.retry_kind() {
        RetryKind::NetworkFailure => Some(DEFAULT_COOLDOWN),
        RetryKind::Transient { retry_after } => Some(retry_after.unwrap_or(DEFAULT_COOLDOWN)),
        RetryKind::Permanent => error.as_client_api_error().and_then(|response| {
            let code = response.status_code;
            (code.as_u16() == 429 || code.is_server_error()).then_some(DEFAULT_COOLDOWN)
        }),
    }
}

async fn stored_index(client: &Client, (room_id, session_id): &RoomKeyInfo) -> Option<u32> {
    client.encryption().room_key_first_known_index(room_id, session_id).await.ok().flatten()
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum LookupKind {
    History,
    Recent,
}

struct PendingLookup {
    history: Option<u32>,
    recent: Option<u32>,
    ready: Instant,
    retries: usize,
    /// Lookups the homeserver did not answer.
    unanswered: usize,
}

impl PendingLookup {
    fn kind(&self) -> Option<LookupKind> {
        if self.recent.is_some() {
            Some(LookupKind::Recent)
        } else {
            self.history.map(|_| LookupKind::History)
        }
    }

    fn add(&mut self, coverage: KeyCoverage) {
        let demand = if coverage.recent {
            if self.recent.is_none() {
                self.retries = 0;
            }
            &mut self.recent
        } else {
            &mut self.history
        };
        *demand = Some(demand.map_or(coverage.index, |index| index.min(coverage.index)));
    }
}

/// Changed for Dirac: demand waits here for its turn, however long a server
/// cooldown holds every lookup back: recent demand is bounded by its number
/// of lookups, not by the time it waited, so none is dropped before it was
/// looked up.
#[derive(Default)]
struct LookupQueue {
    pending: Mutex<IndexMap<RoomKeyInfo, PendingLookup>>,
    /// Demand was turned away because the queue was full.
    overflowed: AtomicBool,
    changed: Notify,
}

impl LookupQueue {
    const CAPACITY: usize = 512;
    const HISTORY_LIMIT: usize = Self::CAPACITY - 128;

    fn enqueue(&self, key: RoomKeyInfo, coverage: KeyCoverage) {
        let now = Instant::now();
        let mut pending = self.pending.lock().unwrap();
        let limit = if coverage.recent { Self::CAPACITY } else { Self::HISTORY_LIMIT };
        let has_space = pending.len() < limit;
        match pending.entry(key) {
            Entry::Occupied(mut entry) => {
                let pending = entry.get_mut();
                let previous_kind = pending.kind();
                pending.add(coverage);
                if previous_kind == pending.kind() {
                    return;
                }
            }
            Entry::Vacant(entry) if has_space => {
                // Leave ordinary to-device shares a chance to arrive first.
                let ready = now + Duration::from_millis(100);
                let mut lookup =
                    PendingLookup { history: None, recent: None, ready, retries: 0, unanswered: 0 };
                lookup.add(coverage);
                entry.insert(lookup);
            }
            Entry::Vacant(_) => {
                self.overflowed.store(true, Ordering::Relaxed);
            }
        }
        self.changed.notify_one();
    }

    /// Whether demand was turned away and there is room again for it.
    fn take_overflow(&self) -> bool {
        let pending = self.pending.lock().unwrap();
        pending.len() <= Self::CAPACITY / 2 && self.overflowed.swap(false, Ordering::Relaxed)
    }

    fn next(&self, now: Instant, prefer_recent: bool) -> Option<(RoomKeyInfo, Instant)> {
        let pending = self.pending.lock().unwrap();
        // The oldest ready entry in each class goes first. When both classes
        // have work, alternate them so a large history cannot starve the
        // live rows and live retries do not prevent history from advancing.
        pending
            .iter()
            .min_by_key(|(_, entry)| {
                let waiting = entry.ready > now;
                let other_class = entry.recent.is_some() != prefer_recent;
                (waiting, !waiting && other_class, entry.ready)
            })
            .map(|(key, entry)| (key.clone(), entry.ready))
    }

    fn clear(&self) {
        self.pending.lock().unwrap().clear();
    }

    fn remove(&self, key: &RoomKeyInfo) {
        self.pending.lock().unwrap().shift_remove(key);
    }

    fn remove_kind(&self, key: &RoomKeyInfo, kind: LookupKind) {
        let mut pending = self.pending.lock().unwrap();
        let entry = pending.get_mut(key).unwrap();
        match kind {
            LookupKind::History => entry.history = None,
            LookupKind::Recent => {
                entry.recent = None;
                entry.history = None;
            }
        }
        if entry.kind().is_none() {
            pending.shift_remove(key);
        }
    }

    fn uncovered(&self, key: &RoomKeyInfo, index: Option<u32>) -> Option<LookupKind> {
        let mut pending = self.pending.lock().unwrap();
        let entry = pending.get_mut(key).unwrap();
        if let Some(index) = index {
            entry.history = entry.history.filter(|required| index > *required);
            entry.recent = entry.recent.filter(|required| index > *required);
        }
        let kind = entry.kind();
        if kind.is_none() {
            pending.shift_remove(key);
        }
        kind
    }

    /// Changed for Dirac: schedules the next lookup after one the homeserver
    /// did not answer, with all of its demand: after 2, 4, 8 and 15 seconds,
    /// then every minute, up to an hour of them.
    fn ask_again(&self, key: &RoomKeyInfo) -> bool {
        let mut pending = self.pending.lock().unwrap();
        let entry = pending.get_mut(key).unwrap();
        let delay = match entry.unanswered {
            0 => 2,
            1 => 4,
            2 => 8,
            3 => 15,
            4..64 => 60,
            _ => return false,
        };
        entry.unanswered += 1;
        entry.ready = Instant::now() + Duration::from_secs(delay);
        true
    }

    /// Schedule the next lookup of recent demand: after 2, 4 and 8 seconds,
    /// then every 15 seconds, twenty lookups in all, about four minutes when
    /// nothing holds the queue back.
    fn retry(&self, key: &RoomKeyInfo) -> bool {
        let mut pending = self.pending.lock().unwrap();
        let entry = pending.get_mut(key).unwrap();
        entry.history = None;
        if entry.recent.is_none() {
            return false;
        }
        let delay = match entry.retries {
            0 => 2,
            1 => 4,
            2 => 8,
            3..19 => 15,
            _ => return false,
        };
        entry.retries += 1;
        entry.ready = Instant::now() + Duration::from_secs(delay);
        true
    }
}

type FailureKey = (RoomKeyInfo, LookupKind);

struct LookupFailures {
    /// The backup the failures were met in.
    generation: Option<BackupGeneration>,
    entries: IndexSet<FailureKey>,
    backoff: FailuresCache<FailureKey>,
}

impl LookupFailures {
    fn new() -> Self {
        Self {
            generation: None,
            entries: IndexSet::new(),
            backoff: FailuresCache::with_settings(Duration::from_secs(60 * 60 * 24), 60),
        }
    }

    /// Whether the backup is another one than before.
    fn set_generation(&mut self, generation: BackupGeneration) -> bool {
        if self.generation.as_ref() == Some(&generation) {
            return false;
        }
        let forgotten: Vec<_> = self.entries.drain(..).collect();
        self.backoff.remove(forgotten.iter());
        self.generation = Some(generation);
        true
    }

    fn insert(&mut self, key: RoomKeyInfo, kind: LookupKind) {
        let entry = (key, kind);
        self.entries.shift_remove(&entry);
        self.entries.insert(entry.clone());
        self.backoff.insert(entry);
        if self.entries.len() > LookupQueue::CAPACITY {
            let eldest = self.entries.shift_remove_index(0).unwrap();
            self.backoff.remove(std::iter::once(&eldest));
        }
    }

    fn remove(&mut self, key: &RoomKeyInfo) {
        for kind in [LookupKind::History, LookupKind::Recent] {
            let entry = (key.clone(), kind);
            self.entries.shift_remove(&entry);
            self.backoff.remove(std::iter::once(&entry));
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

    #[test]
    fn history_cannot_take_the_reserved_capacity_for_recent_messages() {
        let queue = LookupQueue::default();
        let room_id = room_id!("!backup-fixture:localhost");
        for index in 0..LookupQueue::CAPACITY {
            queue.enqueue(
                (room_id.to_owned(), format!("history-{index}")),
                KeyCoverage { index: 0, recent: false },
            );
        }
        let recent = (room_id.to_owned(), "recent".to_owned());
        queue.enqueue(recent.clone(), KeyCoverage { index: 0, recent: true });

        assert_eq!(queue.pending.lock().unwrap().len(), LookupQueue::HISTORY_LIMIT + 1);
        let now = Instant::now() + Duration::from_secs(1);
        assert_eq!(queue.next(now, true).unwrap().0, recent);
        assert_ne!(queue.next(now, false).unwrap().0, recent);
    }

    #[test]
    fn an_uncovered_historical_index_does_not_extend_a_recent_retry() {
        let queue = LookupQueue::default();
        let key = (room_id!("!backup-fixture:localhost").to_owned(), "session".to_owned());
        queue.enqueue(key.clone(), KeyCoverage { index: 0, recent: false });
        queue.enqueue(key.clone(), KeyCoverage { index: 1, recent: true });

        assert!(matches!(queue.uncovered(&key, None), Some(LookupKind::Recent)));
        assert!(matches!(queue.uncovered(&key, Some(1)), Some(LookupKind::History)));
        assert!(!queue.retry(&key), "index 1 covers the only recent demand");
    }

    // Changed for Dirac: a server cooldown longer than the retry schedule
    // does not drop recent demand before its lookups.
    #[test]
    fn recent_demand_outlasts_a_long_server_cooldown() {
        let queue = LookupQueue::default();
        let key = (room_id!("!backup-fixture:localhost").to_owned(), "session".to_owned());
        queue.enqueue(key.clone(), KeyCoverage { index: 0, recent: true });

        // The server asked for ten minutes without automatic lookups.
        let after_cooldown = Instant::now() + Duration::from_secs(600);
        assert_eq!(queue.next(after_cooldown, true).map(|(key, _)| key), Some(key.clone()));
        assert!(matches!(queue.uncovered(&key, None), Some(LookupKind::Recent)));
        for _ in 0..19 {
            assert!(queue.retry(&key));
        }
        assert!(!queue.retry(&key), "twenty lookups in all");
    }

    // Changed for Dirac: demand turned away by a full queue is looked for
    // again once half of the queue is free.
    #[test]
    fn turned_away_demand_is_looked_for_again_once_there_is_room() {
        let queue = LookupQueue::default();
        let room_id = room_id!("!backup-fixture:localhost");
        for index in 0..=LookupQueue::HISTORY_LIMIT {
            queue.enqueue(
                (room_id.to_owned(), format!("history-{index}")),
                KeyCoverage { index: 0, recent: false },
            );
        }
        assert_eq!(queue.pending.lock().unwrap().len(), LookupQueue::HISTORY_LIMIT);
        assert!(!queue.take_overflow(), "no room yet");

        for index in 0..LookupQueue::HISTORY_LIMIT - LookupQueue::CAPACITY / 2 {
            queue.remove(&(room_id.to_owned(), format!("history-{index}")));
        }
        assert!(queue.take_overflow());
        assert!(!queue.take_overflow(), "one pass for each time demand was turned away");
    }

    #[test]
    fn rescans_come_at_most_every_half_minute() {
        let mut rescan = Rescan::default();
        let now = Instant::now();
        rescan.request(now);
        assert!(rescan.due(now));
        rescan.started(now);

        rescan.request(now + Duration::from_secs(1));
        assert!(!rescan.due(now + Duration::from_secs(29)));
        assert!(rescan.due(now + Rescan::INTERVAL));
    }

    // Changed for Dirac: rows whose key the backup did not hold are tried
    // again by themselves, after longer and longer, and do not hold back a
    // pass that is due sooner.
    #[test]
    fn keys_the_backup_did_not_hold_are_asked_for_again_later() {
        let mut rescan = Rescan::default();
        let mut now = Instant::now();
        for seconds in [90, 180, 360, 720, 1440, 1440] {
            rescan.request_for_missed(now);
            assert!(!rescan.due(now + Duration::from_secs(seconds - 1)));
            now += Duration::from_secs(seconds);
            assert!(rescan.due(now));
            rescan.started(now);
        }
        rescan.request_for_missed(now);
        rescan.request(now);
        assert!(rescan.due(now + Rescan::INTERVAL));
    }

    // Changed for Dirac: a miss in one backup does not hold back a lookup in
    // a new version, or with a new key.
    #[test]
    fn failures_belong_to_the_backup_they_were_met_in() {
        let generation = |version: &str, key: &str| BackupGeneration {
            version: version.to_owned(),
            key: key.to_owned(),
        };
        let key = (room_id!("!backup-fixture:localhost").to_owned(), "session".to_owned());
        let failed = (key.clone(), LookupKind::History);
        let mut failures = LookupFailures::new();
        failures.set_generation(generation("6", "first"));
        failures.insert(key.clone(), LookupKind::History);

        failures.set_generation(generation("6", "first"));
        assert!(failures.backoff.contains(&failed));
        failures.set_generation(generation("6", "second"));
        assert!(!failures.backoff.contains(&failed), "a new key for the backup");

        failures.insert(key, LookupKind::History);
        failures.set_generation(generation("7", "second"));
        assert!(!failures.backoff.contains(&failed), "a new version of the backup");
        assert!(failures.entries.is_empty());
    }

    #[test]
    fn failed_history_lookups_leave_bounded_backoff() {
        let mut failures = LookupFailures::new();
        let room_id = room_id!("!backup-fixture:localhost");
        for index in 0..=LookupQueue::CAPACITY {
            failures.insert((room_id.to_owned(), index.to_string()), LookupKind::History);
        }
        assert_eq!(failures.entries.len(), LookupQueue::CAPACITY);
        assert!(
            !failures
                .backoff
                .contains(&((room_id.to_owned(), "0".to_owned()), LookupKind::History))
        );
        assert!(failures.backoff.contains(&(
            (room_id.to_owned(), LookupQueue::CAPACITY.to_string()),
            LookupKind::History,
        )));
    }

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
        let task = BackupDownloadTask::new(weak_client);
        assert!(!client.encryption().backups().are_enabled().await);

        task.queue.enqueue(key, coverage);
        tokio::time::timeout(Duration::from_secs(2), async {
            while task.queue.next(Instant::now(), true).is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the disabled lookup should leave the queue");
        assert!(task.lookups.0.lock().unwrap().is_empty());
    }
}
