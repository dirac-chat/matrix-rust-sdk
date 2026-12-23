// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2023 The Matrix.org Foundation C.I.C.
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

//! Room key backup support
//!
//! This module implements support for server-side key backups[[1]]. The module
//! allows you to connect to an existing backup, create or delete backups from
//! the homeserver, and download room keys from a backup.
//!
//! [1]: https://spec.matrix.org/unstable/client-server-api/#server-side-key-backups

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use futures_core::Stream;
use futures_util::StreamExt;
#[cfg(feature = "experimental-encrypted-state-events")]
use matrix_sdk_base::crypto::types::events::room::encrypted::EncryptedEvent;
use matrix_sdk_base::crypto::{
    OlmMachine, RoomKeyImportResult,
    backups::{MegolmV1BackupKey, SignatureState},
    store::types::BackupDecryptionKey,
    types::{RoomKeyBackupInfo, requests::KeysBackupRequest},
};
#[cfg(feature = "experimental-push-secrets")]
use ruma::events::secret::push::ToDeviceSecretPushEvent;
#[cfg(feature = "experimental-encrypted-state-events")]
use ruma::serde::JsonCastable;
use ruma::{
    OwnedRoomId, RoomId, TransactionId,
    api::{
        client::backup::{
            RoomKeyBackup, add_backup_keys, create_backup_version, get_backup_keys,
            get_backup_keys_for_room, get_backup_keys_for_session, get_latest_backup_info,
            update_backup_version,
        },
        error::ErrorKind,
    },
    events::{
        room::encrypted::OriginalSyncRoomEncryptedEvent,
        secret::{request::SecretName, send::ToDeviceSecretSendEvent},
    },
    serde::Raw,
};
use serde::{Deserialize, Serialize};
use tokio_stream::wrappers::{BroadcastStream, errors::BroadcastStreamRecvError};
use tracing::{Span, error, info, instrument, trace, warn};
use zeroize::Zeroize as _;

// Changed for Dirac.
mod download;
pub use self::download::Malformed;
pub use super::tasks::BackupLookupState;
pub mod futures;
pub(crate) mod types;

use matrix_sdk_base::crypto::olm::ExportedRoomKey;
pub use types::{BackupState, UploadState};

use self::futures::WaitForSteadyState;
use crate::{Client, Error, Room, encryption::BackupDownloadStrategy};

/// Changed for Dirac: the homeserver's current key backup, as
/// [`Backups::current_backup()`] finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentBackup {
    /// The backup's version.
    pub version: String,
    /// Its public key, see [`BackupToDelete::public_key`].
    pub public_key: Option<String>,
    /// How many room keys it holds.
    pub count: u64,
    /// Whether the backup key this device holds opens it; `None` when this
    /// device holds none.
    pub key_matches: Option<bool>,
    /// Whether it is signed by the account's identity or by a verified
    /// device of the account.
    pub trusted: bool,
    /// Whether it carries a signature of the account's identity, trusted or
    /// not: [`Backups::sign_current_with_identity()`] adds none then.
    pub signed_by_identity: bool,
}

/// Changed for Dirac: what [`Backups::restore_current()`] did, counted in
/// room keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupRestore {
    /// The version of the backup the keys came from.
    pub version: String,
    /// The room keys the backup holds.
    pub total: usize,
    /// Those this device lacked, or held in a worse form, and took in.
    pub imported: usize,
    /// Those this device held already.
    pub skipped: usize,
    /// Those that could not be read.
    pub failed: usize,
}

/// Changed for Dirac: how many room keys [`Backups::restore_current()`] reads
/// and stores before it lets other tasks run.
const RESTORE_BATCH: usize = 200;

/// Changed for Dirac: how many batches [`Backups::restore_current()`] stores
/// before it asks the homeserver again whether the version it restores is
/// still the one it checked.
const RESTORE_CHECK_EVERY: usize = 25;

/// Changed for Dirac: how many times [`Backups::restore_current()`] reads a
/// backup that keeps growing while it is read.
const RESTORE_PASSES: usize = 10;

/// Changed for Dirac: how long [`Backups::restore_current()`] waits before it
/// asks again whether the version it restores is still the one it checked,
/// after the homeserver could not be reached or asked it to wait: the first
/// waits, and the most it waits for a homeserver that names a time.
const RECHECK_WAITS: [Duration; 4] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];
const RECHECK_LONGEST: Duration = Duration::from_secs(30);

/// Changed for Dirac: how long [`Backups::restore_current()`] waits for the
/// whole backup, which comes in one answer: an allowance for the homeserver
/// to gather it, and for each room key the time a slow link takes for it
/// (about a kilobyte, at 32 kB a second). The default of every request, 30
/// seconds to the last byte, is too short for a long used account: the
/// restore was cut off and started over, again and again.
fn whole_backup_timeout(room_keys: usize) -> Duration {
    const GATHERING: Duration = Duration::from_secs(120);
    const ROOM_KEYS_PER_SECOND: u64 = 32;
    GATHERING + Duration::from_secs(room_keys as u64 / ROOM_KEYS_PER_SECOND)
}

/// Changed for Dirac: the custom value of the crypto store that records,
/// while a restore of a backup is under way, which of its room keys were
/// stored: a restore of the same backup that starts again, after the app
/// stopped or a check failed, does not read them a second time.
const RESTORE_PROGRESS: &str = "dirac.restore_progress";

/// Changed for Dirac: how many room keys a restore that goes on passes over
/// before it lets the other tasks of the thread run. Its progress is told
/// once it reads a room again: the keys passed over show at once, as done.
const RESUME_YIELD_EVERY: usize = 2_000;

/// Changed for Dirac: how long after its first run fetched the backup a
/// restore that stopped still goes on where it was. What it passes over is
/// taken as the backup held it then: after this long the backup is read
/// from its start again, so that what other devices added or replaced
/// meanwhile in the rooms passed over is taken in.
const RESUME_WITHIN: Duration = Duration::from_secs(24 * 60 * 60);

/// Changed for Dirac: what [`RESTORE_PROGRESS`] holds.
#[derive(Debug, Default, Serialize, Deserialize)]
struct RestoreProgress {
    /// The backup's version.
    version: String,
    /// The public key of the backup key, as the device held it.
    public_key: String,
    /// When the first of the runs this records fetched the backup, in
    /// milliseconds since the Unix epoch.
    started: u64,
    /// The rooms whose room keys were all stored, with what the answer
    /// listed of them (see [`entry_mark()`]): a room listed otherwise since,
    /// with a key more or fewer, or a better one, is read again.
    rooms: BTreeMap<String, u64>,
    /// The room that was being read.
    room: Option<String>,
    /// The room keys of [`Self::room`] that were stored, by session ID, with
    /// what the answer listed of each (see [`entry_mark()`]).
    sessions: BTreeMap<String, u64>,
}

impl RestoreProgress {
    /// Whether a restore of `version` with the key of `public_key`, starting
    /// at `now`, goes on from this.
    fn serves(&self, version: &str, public_key: &str, now: u64) -> bool {
        self.version == version
            && self.public_key == public_key
            // A clock set back says nothing about the record's age.
            && now.checked_sub(self.started).is_some_and(|age| {
                u128::from(age) < RESUME_WITHIN.as_millis()
            })
    }
}

/// Changed for Dirac: the room keys of one room as the backup's answer lists
/// them together, while a restore goes through them.
struct RestoringRoom {
    room_id: String,
    /// Stored to the end by an earlier run: passed over, unread.
    stored: bool,
    /// Not to be recorded: listed twice in the answer, or one of its room
    /// keys failed. It is read again by a restore that goes on.
    unrecordable: bool,
    /// Its room keys that an earlier run stored: passed over, unread, while
    /// they are listed as they were.
    stored_before: BTreeMap<String, u64>,
    /// Its room keys stored so far, by an earlier run and by this one.
    sessions: BTreeMap<String, u64>,
    /// Those read into the batch that is not stored yet.
    read: Vec<(String, u64)>,
    /// How many are stored since its progress was last recorded.
    unrecorded: usize,
}

/// Changed for Dirac: why a check of [`Backups::restore_current()`] did not
/// pass.
enum CheckFailure {
    /// The backup changed, is gone or is no longer trusted.
    Stop(RestoreError),
    /// The homeserver could not say, also after asking again.
    Unanswered(Error),
}

impl From<CheckFailure> for RestoreError {
    fn from(failure: CheckFailure) -> Self {
        match failure {
            CheckFailure::Stop(error) => error,
            CheckFailure::Unanswered(error) => error.into(),
        }
    }
}

/// Changed for Dirac: which backups [`Backups::restore_current()`] restores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestorePolicy {
    /// Any backup the key this device holds opens, as when the user asks.
    MatchingKey,
    /// Only one the key opens that is also trusted: signed by this device,
    /// by the account's verified identity, or by a verified device of the
    /// account. For a restore nobody asked for.
    Trusted,
}

/// Changed for Dirac: how many room keys the whole-backup answer `body` lists
/// for each room, and the rooms it lists in two places. An answer that is
/// not well formed is counted up to where it stops.
fn rooms_listed(body: &[u8]) -> (BTreeMap<String, u64>, BTreeSet<String>) {
    let mut counts = BTreeMap::<String, u64>::new();
    let mut twice = BTreeSet::new();
    let mut last: Option<String> = None;
    let mut entries = download::Entries::new(body);
    while let Ok(Some(entry)) = entries.next_entry() {
        if last.as_deref() != Some(entry.room_id.as_str()) {
            if counts.contains_key(&entry.room_id) {
                twice.insert(entry.room_id.clone());
            }
            last = Some(entry.room_id.clone());
        }
        let mark = entry_mark(&entry);
        let room = counts.entry(entry.room_id).or_default();
        // The same whatever order the room keys are listed in.
        *room = room.wrapping_add(mark);
    }
    (counts, twice)
}

/// Changed for Dirac: what the backup says of a room key without decrypting
/// it: its session ID, the first message it reaches, how often it was
/// forwarded and whether it is verified. A better copy of the key, uploaded
/// since, is told by another mark.
fn entry_mark(entry: &download::Entry<'_>) -> u64 {
    use std::hash::{Hash, Hasher};

    #[derive(Deserialize)]
    struct Listed {
        first_message_index: Option<u64>,
        forwarded_count: Option<u64>,
        is_verified: Option<bool>,
    }
    let listed = matrix_sdk_common::serde_helpers::from_json_slice::<Listed>(entry.data).ok();
    let mut hasher = std::hash::DefaultHasher::new();
    entry.session_id.hash(&mut hasher);
    listed
        .map(|listed| (listed.first_message_index, listed.forwarded_count, listed.is_verified))
        .hash(&mut hasher);
    hasher.finish()
}

/// Changed for Dirac: gives the other tasks on this thread their turn. In a
/// browser, only a timer lets the page's own events in as well.
async fn let_others_run() {
    #[cfg(not(target_family = "wasm"))]
    tokio::task::yield_now().await;
    #[cfg(target_family = "wasm")]
    crate::sleep::sleep(Duration::ZERO).await;
}

/// Changed for Dirac: why [`Backups::restore_current()`] restored nothing.
#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    /// The homeserver has no key backup.
    #[error("the homeserver has no key backup")]
    NoBackup,
    /// This device holds no backup key.
    #[error("this device holds no key for the key backup")]
    NoKey,
    /// The backup key this device holds doesn't open the current backup.
    #[error("the key this device holds does not open the current key backup")]
    WrongKey,
    /// The current backup is not trusted, and only a trusted one may be
    /// restored.
    #[error("the current key backup is not trusted")]
    Untrusted,
    /// The version being restored was deleted or changed meanwhile; what was
    /// stored before stays.
    #[error("the key backup changed while it was being restored")]
    Changed,
    /// The homeserver's answer held fewer room keys than it says the version
    /// holds; what was read is stored, and the restore is not over.
    #[error("the homeserver sent {read} of the {listed} room keys of the key backup")]
    Incomplete {
        /// The room keys the answer held.
        read: usize,
        /// The room keys the homeserver says the version holds.
        listed: usize,
    },
    /// The homeserver's answer is not the list of room keys it should be;
    /// what was read before stays.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// The homeserver or the store failed.
    #[error(transparent)]
    Sdk(#[from] Error),
}

/// The backups manager for the [`Client`].
#[derive(Debug, Clone)]
pub struct Backups {
    pub(super) client: Client,
}

/// Changed for Dirac: what a lookup of one room key in the backup came to.
#[derive(Debug)]
pub(crate) enum ScopedLookup {
    /// There was no backup to ask, or the lookup was stopped.
    NoBackup,
    /// The backup's copy was read and given to the store, which keeps it if
    /// it is better than the copy held.
    Imported {
        /// The first message index the backup's copy reaches.
        first_known_index: u32,
    },
    /// The backup's copy cannot be read with the key held, or is not a key
    /// of the session asked for.
    Unusable,
}

/// Changed for Dirac: the first message index of the backup's copy of a
/// room key, if it can be read and is a key of that session.
fn backed_up_copy_index(
    key_data: &Raw<ruma::api::client::backup::KeyBackupData>,
    decryption_key: &BackupDecryptionKey,
    room_id: &RoomId,
    session_id: &str,
) -> Option<u32> {
    let room_key = key_data.deserialize().ok()?;
    let room_key = decryption_key.decrypt_session_data(room_key.session_data).ok()?;
    let exported = ExportedRoomKey::from_backed_up_room_key(
        room_id.to_owned(),
        session_id.to_owned(),
        room_key,
    );
    let session = matrix_sdk_base::crypto::olm::InboundGroupSession::try_from(&exported).ok()?;
    Some(session.first_known_index())
}

impl Backups {
    /// Create a new backup version, encrypted with a new backup recovery key.
    ///
    /// The backup recovery key will be persisted locally and shared with
    /// trusted devices as `m.secret.send` to-device messages.
    ///
    /// After the backup has been created, all room keys will be uploaded to the
    /// homeserver.
    ///
    /// _Warning_: This will overwrite any existing backup.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::BackupState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let backups = client.encryption().backups();
    /// backups.create().await?;
    ///
    /// assert_eq!(backups.state(), BackupState::Enabled);
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn create(&self) -> Result<(), Error> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;
        self.create_with_lock_held().await
    }

    /// [`Backups::create`], for a caller that holds the
    /// `backup_modify_lock` already.
    pub(crate) async fn create_with_lock_held(&self) -> Result<(), Error> {
        self.client.inner.e2ee.backup_state.clear_backup_exists_on_server();

        self.set_state(BackupState::Creating);

        // Create a future so we can catch errors and go back to the `Unknown`
        // state. This is a hack to get around the lack of `try` blocks in Rust.
        let future = async {
            let olm_machine = self.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

            // Create a new backup recovery key.
            let decryption_key = BackupDecryptionKey::new();

            // Get the info about the new backup key, this needs to be uploaded
            // to the homeserver[1].
            //
            // We need to sign the `RoomKeyBackupInfo` so other clients which
            // might want to start using the backup without having access to the
            // `BackupDecryptionKey` can do so, as per [spec]:
            //
            // Clients must only store keys in backups after they have ensured
            // that the `auth_data` has not been tampered with. This can be done
            // either by:
            //
            // - checking that it is signed by the user's master cross-signing
            //   key or by a verified device belonging to the same user, or
            // - by deriving the public key from a private key that it obtained
            //   from a trusted source. Trusted sources for the private key
            //   include the user entering the key, retrieving the key stored in
            //   secret storage, or obtaining the key via secret sharing from a
            //   verified device belonging to the same user.
            //
            // [1]: https://spec.matrix.org/v1.8/client-server-api/#post_matrixclientv3room_keysversion
            // [spec]: https://spec.matrix.org/v1.8/client-server-api/#server-side-key-backups
            let mut backup_info = decryption_key.to_backup_info();

            if let Err(e) = olm_machine.backup_machine().sign_backup(&mut backup_info).await {
                warn!("Unable to sign the newly created backup version: {e:?}");
            }

            let algorithm = Raw::new(&backup_info)?.cast();

            // Changed for Dirac: the key is kept before the version is
            // published. Without it, a version the server took but whose
            // answer was lost would collect room keys from other devices that
            // nobody could read; with it, the next try or start adopts it.
            let mut pending = decryption_key.to_base64();
            let saved = olm_machine
                .store()
                .set_custom_value(PENDING_BACKUP_KEY, pending.as_bytes().to_vec())
                .await;
            pending.zeroize();
            saved?;

            let request = create_backup_version::v3::Request::new(algorithm);
            let response = self.client.send(request).await?;
            let version = response.version;

            // Reset any state we might have had before the new backup was
            // created. TODO: This should remove the old stored key and version.
            olm_machine.backup_machine().disable_backup().await?;

            let backup_key = decryption_key.megolm_v1_public_key();

            // Save the newly created keys and the version we received from the
            // server.
            olm_machine
                .backup_machine()
                .save_decryption_key(Some(decryption_key), Some(version.to_owned()))
                .await?;
            olm_machine.store().remove_custom_value(PENDING_BACKUP_KEY).await?;
            // Changed for Dirac: one set up from this device ends the pause
            // that deleting one put on making one, see `delete_as_planned()`.
            olm_machine.store().remove_custom_value(BACKUP_DELETED_HERE).await?;

            // Enable the backup and start the upload of room keys.
            self.enable(olm_machine, backup_key, version).await?;

            // Push the backup key to our own verified devices.
            #[cfg(feature = "experimental-push-secrets")]
            self.client
                .push_secret_to_verified_devices(olm_machine, SecretName::RecoveryKey)
                .await?;

            Ok(())
        };

        let result = future.await;

        if result.is_err() {
            self.set_state(BackupState::Unknown);
        }

        result
    }

    /// Disable and delete the currently active backup only if previously
    /// enabled before, otherwise an error will be returned.
    ///
    /// For a more aggressive variant see [`Backups::disable_and_delete`] which
    /// will delete the remote backup without checking the local state.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::BackupState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let backups = client.encryption().backups();
    /// backups.disable().await?;
    ///
    /// assert_eq!(backups.state(), BackupState::Unknown);
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all, fields(version))]
    pub async fn disable(&self) -> Result<(), Error> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;

        self.set_state(BackupState::Disabling);

        // Create a future so we can catch errors and go back to the `Unknown`
        // state.
        let future = async {
            let olm_machine = self.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

            let backup_keys = olm_machine.backup_machine().get_backup_keys().await?;

            if let Some(version) = backup_keys.backup_version {
                Span::current().record("version", &version);
                info!("Deleting and disabling backup");

                self.delete_backup_from_server(version).await?;
                info!("Backup successfully deleted");

                olm_machine.backup_machine().disable_backup().await?;

                info!("Backup successfully disabled and deleted");

                Ok(())
            } else {
                info!("Backup is not enabled, can't disable it");
                Err(Error::BackupNotEnabled)
            }
        };

        let result = future.await;

        self.set_state(BackupState::Unknown);

        result
    }

    /// Completely disable and delete all backup versions, both locally and from
    /// the server, no matter if they were previously setup locally or not.
    ///
    /// ⚠️ This method is mainly used when resetting the crypto identity and for
    /// most other use cases its safer [`Backups::disable`] counterpart should
    /// be used.
    ///
    /// It will fetch the current backup version from the server, delete it,
    /// then repeat this until no backups remain, before proceeding to disabling
    /// local backups as well
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::BackupState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let backups = client.encryption().backups();
    /// backups.disable_and_delete().await?;
    ///
    /// assert_eq!(backups.state(), BackupState::Unknown);
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn disable_and_delete(&self) -> Result<(), Error> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;

        self.set_state(BackupState::Disabling);

        // Create a future so we can catch errors and go back to the `Unknown`
        // state.
        let future = async {
            while let Some(response) = self.get_current_version().await? {
                self.delete_backup_from_server(response.version).await?;
            }

            let olm_machine = self.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

            olm_machine.backup_machine().disable_backup().await?;

            Ok(())
        };

        let result = future.await;

        self.set_state(BackupState::Unknown);

        result
    }

    /// Returns a future to wait for room keys to be uploaded.
    ///
    /// Awaiting the future will wake up a task to upload room keys which have
    /// not yet been uploaded to the homeserver. It will then wait for the task
    /// to finish uploading.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::UploadState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// use futures_util::StreamExt;
    ///
    /// let backups = client.encryption().backups();
    /// let wait_for_steady_state = backups.wait_for_steady_state();
    ///
    /// let mut progress_stream = wait_for_steady_state.subscribe_to_progress();
    ///
    /// tokio::spawn(async move {
    ///     while let Some(update) = progress_stream.next().await {
    ///         let Ok(update) = update else { break };
    ///
    ///         match update {
    ///             UploadState::Uploading(counts) => {
    ///                 println!(
    ///                     "Uploaded {} out of {} room keys.",
    ///                     counts.backed_up, counts.total
    ///                 );
    ///             }
    ///             UploadState::Error => break,
    ///             UploadState::Done => break,
    ///             _ => (),
    ///         }
    ///     }
    /// });
    ///
    /// wait_for_steady_state.await?;
    ///
    /// # anyhow::Ok(()) };
    /// ```
    pub fn wait_for_steady_state(&self) -> WaitForSteadyState<'_> {
        WaitForSteadyState {
            backups: self,
            progress: self.client.inner.e2ee.backup_state.upload_progress.clone(),
            timeout: None,
        }
    }

    /// Get a stream of updates to the [`BackupState`].
    ///
    /// This method will send out the current state as the first update.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::BackupState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// use futures_util::StreamExt;
    ///
    /// let backups = client.encryption().backups();
    ///
    /// let mut state_stream = backups.state_stream();
    ///
    /// while let Some(update) = state_stream.next().await {
    ///     let Ok(update) = update else { break };
    ///
    ///     match update {
    ///         BackupState::Enabled => {
    ///             println!("Backups have been enabled");
    ///         }
    ///         _ => (),
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub fn state_stream(
        &self,
    ) -> impl Stream<Item = Result<BackupState, BroadcastStreamRecvError>> + use<> {
        self.client.inner.e2ee.backup_state.global_state.subscribe()
    }

    /// Get the current [`BackupState`] for this [`Client`].
    pub fn state(&self) -> BackupState {
        self.client.inner.e2ee.backup_state.global_state.get()
    }

    /// Are backups enabled for the current [`Client`]?
    ///
    /// This method will check if we locally have an active backup key and
    /// backup version and are ready to upload room keys to a backup.
    pub async fn are_enabled(&self) -> bool {
        let olm_machine = self.client.olm_machine().await;

        if let Some(machine) = olm_machine.as_ref() {
            machine.backup_machine().enabled().await
        } else {
            false
        }
    }

    /// Does a backup exist on the server?
    ///
    /// This method will request info about the current backup from the
    /// homeserver and if a backup exists return `true`, otherwise `false`.
    pub async fn fetch_exists_on_server(&self) -> Result<bool, Error> {
        Ok(self.get_current_version().await?.is_some())
    }

    /// Does a backup exist on the server?
    ///
    /// This method is identical to [`Self::fetch_exists_on_server`] except that
    /// we cache the latest answer in memory and only empty the cache if the
    /// local device adds or deletes a backup itself.
    ///
    /// Changed for Dirac: the latest answer to any question about the current
    /// backup, not only to this one.
    ///
    /// Do not use this method if you need an accurate answer about whether a
    /// backup exists - instead use [`Self::fetch_exists_on_server`]. This
    /// method is useful when performance is more important than guaranteed
    /// accuracy, such as when classifying UTDs.
    pub async fn exists_on_server(&self) -> Result<bool, Error> {
        // If we have an answer cached, return it immediately
        if let Some(cached_value) = self.client.inner.e2ee.backup_state.backup_exists_on_server() {
            return Ok(cached_value);
        }

        // Otherwise, delegate to fetch_exists_on_server. (The answer updates
        // the cached value for us.)
        self.fetch_exists_on_server().await
    }

    /// Changed for Dirac: the outcome of the latest observed automatic
    /// lookup for this session, while it remains in the in-memory history.
    pub fn room_key_lookup_state(
        &self,
        room_id: &RoomId,
        session_id: &str,
    ) -> Option<BackupLookupState> {
        self.client
            .inner
            .e2ee
            .tasks
            .lock()
            .download_room_keys
            .as_ref()?
            .lookup_state(room_id, session_id)
    }

    /// Subscribe to a stream that notifies when a room key for the specified
    /// room is downloaded from the key backup.
    pub fn room_keys_for_room_stream(
        &self,
        room_id: &RoomId,
    ) -> impl Stream<Item = Result<BTreeMap<String, BTreeSet<String>>, BroadcastStreamRecvError>> + use<>
    {
        let room_id = room_id.to_owned();

        // TODO: This is a bit crap to say the least. The type is
        // non-descriptive and doesn't even contain all the important data. It
        // should be a stream of `RoomKeyInfo` like the OlmMachine has... But on
        // the other hand we should just be able to use the corresponding
        // OlmMachine stream and remove this. Currently we can't do this because
        // the OlmMachine gets destroyed and recreated all the time to be able
        // to support the notifications-related multiprocessing on iOS.
        self.room_keys_stream().filter_map(move |import_result| {
            let room_id = room_id.to_owned();

            async move {
                match import_result {
                    Ok(mut import_result) => import_result.keys.remove(&room_id).map(Ok),
                    Err(e) => Some(Err(e)),
                }
            }
        })
    }

    /// Download all room keys for a certain room from the server-side key
    /// backup.
    pub async fn download_room_keys_for_room(&self, room_id: &RoomId) -> Result<(), Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        let backup_keys = olm_machine.store().load_backup_keys().await?;

        if let Some(decryption_key) = backup_keys.decryption_key
            && let Some(version) = backup_keys.backup_version
        {
            let request =
                get_backup_keys_for_room::v3::Request::new(version.clone(), room_id.to_owned());
            let response = self.client.send(request).await?;

            // Transform response to standard format (map of room ID -> room
            // key).
            let response = get_backup_keys::v3::Response::new(BTreeMap::from([(
                room_id.to_owned(),
                RoomKeyBackup::new(response.sessions),
            )]));

            self.handle_downloaded_room_keys(response, decryption_key, &version, olm_machine)
                .await?;
        }

        Ok(())
    }

    /// Changed for Dirac: the backup key this device holds, `None` when it
    /// holds none. For encrypting the application's own data so that every
    /// device of the account that can open the backup can read it, with
    /// [`BackupDecryptionKey::encrypt_app_data()`].
    pub async fn decryption_key(&self) -> Result<Option<BackupDecryptionKey>, Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        Ok(olm_machine.store().load_backup_keys().await?.decryption_key)
    }

    /// Changed for Dirac: the backup key this device holds, when it is the
    /// key of the backup this device backs up to now, `None` otherwise. The
    /// key [`Backups::decryption_key()`] gives stays in the store after the
    /// backup was turned off or replaced: data encrypted for the devices that
    /// open the backup now is encrypted with this one.
    pub async fn current_decryption_key(&self) -> Result<Option<BackupDecryptionKey>, Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        let Some(enabled) = olm_machine.backup_machine().enabled_backup_key().await else {
            return Ok(None);
        };
        let key = olm_machine.store().load_backup_keys().await?.decryption_key;
        Ok(key.filter(|key| key.megolm_v1_public_key().to_base64() == enabled.to_base64()))
    }

    /// Changed for Dirac: [`Backups::current_decryption_key()`], once the
    /// homeserver confirmed that its current backup is still the one this
    /// key opens. `None` when it has no backup or another one: another device
    /// may have turned the backup off or replaced it, which this device only
    /// learns later. An error when the homeserver could not be asked. For
    /// the moment data is about to be uploaded under the key; a backup
    /// replaced while the upload is on its way is not seen.
    pub async fn confirmed_decryption_key(&self) -> Result<Option<BackupDecryptionKey>, Error> {
        let Some(key) = self.current_decryption_key().await? else { return Ok(None) };
        let Some(current) = self.get_current_version().await? else { return Ok(None) };
        let matches = current
            .algorithm
            .deserialize_as::<RoomKeyBackupInfo>()
            .is_ok_and(|info| key.backup_key_matches(&info));
        Ok(matches.then_some(key))
    }

    /// Changed for Dirac: what this device can tell about the homeserver's
    /// current key backup, `None` when it has none.
    pub async fn current_backup(&self) -> Result<Option<CurrentBackup>, Error> {
        let Some(current) = self.get_current_version().await? else { return Ok(None) };
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        let public_key = BackupToDelete::of(&current).public_key;
        let info = current.algorithm.deserialize_as::<RoomKeyBackupInfo>().ok();
        let key = olm_machine.store().load_backup_keys().await?.decryption_key;
        let key_matches =
            key.map(|key| info.as_ref().is_some_and(|info| key.backup_key_matches(info)));
        let (trusted, signed_by_identity) = match info {
            Some(info) => {
                let signatures = olm_machine.backup_machine().verify_backup(info, false).await?;
                let identity = signatures.user_identity_signature;
                (signatures.trusted(), identity != SignatureState::Missing)
            }
            None => (false, false),
        };

        Ok(Some(CurrentBackup {
            version: current.version,
            public_key,
            count: current.count.into(),
            key_matches,
            trusted,
            signed_by_identity,
        }))
    }

    /// Changed for Dirac: adds the account identity's signature to the
    /// homeserver's current key backup, when this device holds the backup
    /// key that opens it and the identity's private master key, and the
    /// identity has not signed it yet. Returns whether it did.
    ///
    /// A backup made before the identity was, as the one made at the first
    /// login of a new account, or kept across a reset of the identity, is
    /// signed only by the device that made it. Once that device is gone, no
    /// other device trusts its signature. The backup key this device holds
    /// came from a trusted source (this device, recovery or a verified
    /// device), so the backup it opens is the account's, as the spec has
    /// it, and the identity vouches for it to every device.
    #[instrument(skip_all)]
    pub async fn sign_current_with_identity(&self) -> Result<bool, Error> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        if !olm_machine.cross_signing_status().await.has_master {
            return Ok(false);
        }
        let Some(current) = self.get_current_version().await? else { return Ok(false) };
        let Ok(mut info) = current.algorithm.deserialize_as::<RoomKeyBackupInfo>() else {
            return Ok(false);
        };
        let Some(key) = olm_machine.store().load_backup_keys().await?.decryption_key else {
            return Ok(false);
        };
        if !key.backup_key_matches(&info) {
            return Ok(false);
        }
        let backup_machine = olm_machine.backup_machine();
        let before = backup_machine.verify_backup(info.clone(), false).await?;
        if before.user_identity_signature != SignatureState::Missing {
            return Ok(false);
        }
        backup_machine.sign_backup(&mut info).await?;
        // Only the identity in use, verified here, is worth its signature: a
        // master key this device kept from an identity replaced since would
        // sign it again at every look.
        let after = backup_machine.verify_backup(info.clone(), false).await?;
        if !after.user_identity_signature.trusted() {
            return Ok(false);
        }
        let algorithm = Raw::new(&info)?.cast();
        let request = update_backup_version::v3::Request::new(current.version.clone(), algorithm);
        self.client.send(request).await?;
        // A homeserver that answers but keeps the old signatures would have
        // it signed again at every look.
        let kept = match self.get_current_version().await? {
            Some(now) if now.version == current.version => {
                match now.algorithm.deserialize_as::<RoomKeyBackupInfo>() {
                    Ok(now) => backup_machine
                        .verify_backup(now, false)
                        .await?
                        .user_identity_signature
                        .trusted(),
                    Err(_) => false,
                }
            }
            _ => false,
        };
        if kept {
            info!(version = current.version, "Signed the key backup with the account's identity");
        } else {
            warn!(
                version = current.version,
                "The key backup does not show the identity's signature"
            );
        }
        Ok(kept)
    }

    /// Changed for Dirac: fetch every room key the homeserver's current
    /// backup holds and import the ones this device lacks, after checking
    /// that the backup key this device holds opens that backup, and with
    /// [`RestorePolicy::Trusted`] that the backup is trusted.
    ///
    /// The version checked is the one restored: the request names it, and
    /// the homeserver is asked again, right after the keys arrived, every
    /// few batches and at the end, that it still has that version as it was
    /// checked. When it does not, the restore stops with
    /// [`RestoreError::Changed`], keeping what it stored. The keys are read
    /// from the answer, decrypted and stored in batches, each announced like
    /// keys downloaded otherwise, with the other tasks of the thread let in
    /// between batches; an entry that cannot be read is counted and skipped.
    /// Unlike [`Backups::download_room_keys_for_room()`], this covers the
    /// rooms the account is no longer in as well.
    ///
    /// `progress` is told how many of the backup's room keys were handled,
    /// and how many it holds, as the import goes on.
    ///
    /// A backup that grew while it was restored, as when another device was
    /// still uploading, is read again for what is new in it, up to
    /// [`RESTORE_PASSES`] times in all: the restore is over once this device
    /// has gone through as many room keys as the homeserver says it holds.
    pub async fn restore_current(
        &self,
        policy: RestorePolicy,
        progress: impl Fn(usize, usize),
    ) -> Result<BackupRestore, RestoreError> {
        let (mut restore, mut grew) = self.restore_pass(policy, &progress).await?;
        for pass in 2..=RESTORE_PASSES {
            if !grew {
                break;
            }
            info!(version = restore.version, pass, "The key backup grew while it was restored");
            let before = restore.total;
            // The way through what was read before is not told again.
            let further = |done: usize, total: usize| {
                if done > before {
                    progress(done, total);
                }
            };
            let (again, grew_again) = self.restore_pass(policy, further).await?;
            let imported = if again.version == restore.version { restore.imported } else { 0 };
            restore = BackupRestore { imported: imported + again.imported, ..again };
            restore.skipped =
                restore.total.saturating_sub(restore.imported).saturating_sub(restore.failed);
            // An answer with nothing more than the last: the homeserver counts
            // what it does not list, and would again.
            grew = grew_again && restore.total > before;
        }
        // Over; the next restore reads everything.
        if let Some(olm_machine) = self.client.olm_machine().await.as_ref()
            && let Err(error) = olm_machine.store().remove_custom_value(RESTORE_PROGRESS).await
        {
            warn!(?error, "Could not drop the record of the restore's progress");
        }
        Ok(restore)
    }

    /// Changed for Dirac: one reading of the backup for
    /// [`Backups::restore_current()`], and whether the backup held more at
    /// its end than was read. What it stored stays recorded, for the next
    /// pass to go over only what is new.
    async fn restore_pass(
        &self,
        policy: RestorePolicy,
        progress: impl Fn(usize, usize),
    ) -> Result<(BackupRestore, bool), RestoreError> {
        let current = self.get_current_version().await?.ok_or(RestoreError::NoBackup)?;
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        let decryption_key = olm_machine
            .store()
            .load_backup_keys()
            .await
            .map_err(Error::from)?
            .decryption_key
            .ok_or(RestoreError::NoKey)?;
        let info = current
            .algorithm
            .deserialize_as::<RoomKeyBackupInfo>()
            .map_err(|_| RestoreError::WrongKey)?;
        if !decryption_key.backup_key_matches(&info) {
            return Err(RestoreError::WrongKey);
        }
        if policy == RestorePolicy::Trusted
            && !olm_machine
                .backup_machine()
                .verify_backup(info.clone(), false)
                .await
                .map_err(Error::from)?
                .trusted()
        {
            return Err(RestoreError::Untrusted);
        }
        let checked = current.algorithm.deserialize_as::<serde_json::Value>().ok();
        let version = current.version;

        // How many room keys the homeserver says the version holds.
        let listed = usize::try_from(u64::from(current.count)).unwrap_or(usize::MAX);

        let request = download::whole_backup::Request { version: version.clone() };
        let config = self.client.request_config().timeout(whole_backup_timeout(listed));
        let body =
            self.client.send(request).with_request_config(config).await.map_err(Error::from)?.body;
        self.ensure_unchanged(&version, checked.as_ref(), policy, olm_machine).await?;

        let mut total = listed;
        let mut restore = BackupRestore { version, total, ..Default::default() };
        let mut done = 0;
        progress(done, total);

        // Changed for Dirac: a restore of the same backup, with the same key,
        // that stopped before its end not long ago goes on: the room keys it
        // stored are not read again. They count as on this device.
        let public_key = decryption_key.megolm_v1_public_key().to_base64();
        let now = u64::from(ruma::MilliSecondsSinceUnixEpoch::now().get());
        let earlier = match olm_machine.store().get_custom_value(RESTORE_PROGRESS).await {
            Ok(Some(bytes)) => {
                matrix_sdk_common::serde_helpers::from_json_slice::<RestoreProgress>(&bytes)
                    .ok()
                    .filter(|earlier| earlier.serves(&restore.version, &public_key, now))
            }
            Ok(None) => None,
            Err(error) => {
                warn!(?error, "Could not read how far an earlier restore came");
                None
            }
        };
        if let Some(earlier) = &earlier {
            info!(
                rooms = earlier.rooms.len(),
                room_keys = earlier.sessions.len(),
                "Going on with a restore of the key backup"
            );
        }
        let mut record = earlier.unwrap_or_else(|| RestoreProgress {
            version: restore.version.clone(),
            public_key,
            started: now,
            ..Default::default()
        });
        // What the earlier run stored, which this one passes over: its
        // rooms, and the room keys of the room it was reading.
        let stored_rooms = std::mem::take(&mut record.rooms);
        let mut stored_sessions =
            record.room.take().map(|room_id| (room_id, std::mem::take(&mut record.sessions)));
        // What the answer lists of each room (see `entry_mark()`), and the
        // rooms it lists twice, which are neither passed over nor recorded: a
        // room stored to the end before is passed over only when the answer
        // lists its room keys as it did then.
        let (counts, listed_twice) = rooms_listed(&body);
        // The room whose keys are being read, and the rooms read to the end
        // since the last batch was stored.
        let mut reading: Option<RestoringRoom> = None;
        let mut read_through = Vec::new();
        let mut resumed = 0;

        let mut entries = download::Entries::new(&body);
        let mut batches = 0;
        loop {
            // One batch: read, decrypt and stored together. Whatever cannot
            // be read is counted as failed and the rest goes on.
            let mut room_keys = Vec::new();
            let mut read = 0;
            // The rooms whose room keys are in the batch.
            let mut batch_rooms = BTreeSet::new();
            // An answer cut short: what was read before is stored first.
            let mut cut = None;
            while read < RESTORE_BATCH {
                let entry = match entries.next_entry() {
                    Ok(Some(entry)) => entry,
                    Ok(None) => break,
                    Err(malformed) => {
                        cut = Some(malformed);
                        break;
                    }
                };
                // Changed for Dirac: the room keys an earlier run stored are
                // passed over, unread: a room it stored to the end, and of
                // the room it was reading those it stored.
                if reading.as_ref().is_none_or(|room| room.room_id != entry.room_id) {
                    if let Some(before) = reading.take()
                        && !before.stored
                        && !before.unrecordable
                    {
                        read_through.push(before.room_id);
                    }
                    let twice = listed_twice.contains(&entry.room_id);
                    let stored_before = if !twice
                        && stored_sessions
                            .as_ref()
                            .is_some_and(|(room_id, _)| *room_id == entry.room_id)
                    {
                        stored_sessions.take().map(|(_, sessions)| sessions).unwrap_or_default()
                    } else {
                        BTreeMap::new()
                    };
                    let listed_as = counts.get(&entry.room_id).copied();
                    reading = Some(RestoringRoom {
                        stored: !twice
                            && listed_as.is_some()
                            && stored_rooms.get(&entry.room_id).copied() == listed_as,
                        unrecordable: twice,
                        sessions: stored_before.clone(),
                        stored_before,
                        room_id: entry.room_id.clone(),
                        read: Vec::new(),
                        unrecorded: 0,
                    });
                }
                let room = reading.as_mut().expect("a room is being read");
                let mark = entry_mark(&entry);
                if room.stored || room.stored_before.get(&entry.session_id) == Some(&mark) {
                    resumed += 1;
                    done += 1;
                    restore.skipped += 1;
                    total = total.max(done);
                    if resumed % RESUME_YIELD_EVERY == 0 {
                        let_others_run().await;
                    }
                    continue;
                }
                room.read.push((entry.session_id.clone(), mark));
                read += 1;
                let room_key =
                    OwnedRoomId::try_from(entry.room_id.as_str()).ok().and_then(|room_id| {
                        let key =
                            matrix_sdk_common::serde_helpers::from_json_slice::<
                                ruma::api::client::backup::KeyBackupData,
                            >(entry.data)
                            .ok()?;
                        let key = decryption_key.decrypt_session_data(key.session_data).ok()?;
                        Some(ExportedRoomKey::from_backed_up_room_key(
                            room_id,
                            entry.session_id.clone(),
                            key,
                        ))
                    });
                match room_key {
                    Some(room_key) => room_keys.push(room_key),
                    None => {
                        warn!(
                            room_id = entry.room_id,
                            session_id = entry.session_id,
                            "Couldn't read a room key from the backup"
                        );
                        restore.failed += 1;
                        room.unrecordable = true;
                    }
                }
                batch_rooms.insert(entry.room_id);
            }
            if read == 0 {
                match cut {
                    Some(malformed) => return Err(malformed.into()),
                    None => break,
                }
            }
            total = total.max(done + read);

            let decrypted = room_keys.len();
            let base = done + read - decrypted;
            let result = olm_machine
                .backup_machine()
                .import_room_keys_from_backup(room_keys, &restore.version, |imported, _| {
                    progress(base + imported, total)
                })
                .await
                .map_err(Error::from)?;
            done += read;
            progress(done, total);

            // Keys that didn't convert into sessions count as failed as well.
            restore.imported += result.imported_count;
            restore.skipped += result.total_count - result.imported_count;
            restore.failed += decrypted - result.total_count;
            let unconverted = result.total_count < decrypted;
            let _ = self.client.inner.e2ee.backup_state.room_keys_broadcaster.send(result);
            // Changed for Dirac: a room key of the batch that was not turned
            // into a session leaves each of its rooms unrecorded.
            if unconverted {
                read_through.retain(|room_id| !batch_rooms.contains(room_id));
                if let Some(room) =
                    reading.as_mut().filter(|room| batch_rooms.contains(&room.room_id))
                {
                    room.unrecordable = true;
                }
            }

            // Changed for Dirac: the rooms read to the end are stored now, and
            // recorded as such, with what is stored of the room being read.
            // A room of many keys is recorded as it grows by a tenth, not
            // with every batch: its record is as long as the room.
            let mut write = !read_through.is_empty();
            record.rooms.extend(
                read_through
                    .drain(..)
                    .filter_map(|room_id| Some((counts.get(&room_id).copied()?, room_id)))
                    .map(|(count, room_id)| (room_id, count)),
            );
            if let Some(room) = reading.as_mut().filter(|room| !room.stored && !room.unrecordable) {
                room.unrecorded += room.read.len();
                room.sessions.extend(room.read.drain(..));
                write |= room.unrecorded >= (room.sessions.len() / 10).max(RESTORE_BATCH);
            }
            if write {
                (record.room, record.sessions) = match reading.as_mut() {
                    Some(room) if !room.stored && !room.unrecordable => {
                        room.unrecorded = 0;
                        (Some(room.room_id.clone()), room.sessions.clone())
                    }
                    _ => (None, BTreeMap::new()),
                };
                if let Err(error) = olm_machine
                    .store()
                    .set_custom_value(
                        RESTORE_PROGRESS,
                        serde_json::to_vec(&record).expect("the progress of a restore serializes"),
                    )
                    .await
                {
                    warn!(?error, "Could not record how far the restore came");
                }
            }
            if let Some(malformed) = cut {
                return Err(malformed.into());
            }

            batches += 1;
            if batches % RESTORE_CHECK_EVERY == 0 {
                self.ensure_unchanged(&restore.version, checked.as_ref(), policy, olm_machine)
                    .await?;
            }
            let_others_run().await;
        }

        // Changed for Dirac: every key was read and stored, from the version
        // checked at the start and at every check since. A homeserver that
        // cannot say now whether it changed does not undo that: the restore is
        // over. One that says it changed or lost trust stops it, as before.
        let mut holds = None;
        let listed = match self
            .check_unchanged(&restore.version, checked.as_ref(), policy, olm_machine)
            .await
        {
            // Room keys added meanwhile are not missing from the answer.
            Ok(now) => {
                holds = Some(now);
                listed.min(now)
            }
            Err(CheckFailure::Unanswered(error)) => {
                // Whether this device still trusts the backup needs no
                // answer: the signer may have lost its trust since the last
                // check, and then the restore is not one to record.
                if policy == RestorePolicy::Trusted
                    && !olm_machine
                        .backup_machine()
                        .verify_backup(info, false)
                        .await
                        .map_err(Error::from)?
                        .trusted()
                {
                    warn!(version = restore.version, "The key backup is no longer trusted");
                    return Err(RestoreError::Untrusted);
                }
                warn!(
                    version = restore.version,
                    ?error,
                    "Could not check the key backup again at the end of its restore; every key was stored"
                );
                listed
            }
            Err(failure) => return Err(failure.into()),
        };
        // Changed for Dirac: an answer that ends well but holds fewer room
        // keys than the homeserver says the version holds, at the start and
        // now, is not the whole backup: what it held is stored, and the
        // restore is not over, so that it is done again.
        if done < listed {
            warn!(
                version = restore.version,
                read = done,
                listed,
                "The homeserver sent fewer room keys than the key backup holds"
            );
            return Err(RestoreError::Incomplete { read: done, listed });
        }
        restore.total = done;
        progress(done, done);
        Ok((restore, holds.is_some_and(|holds| holds > done)))
    }

    /// Changed for Dirac: fails with [`RestoreError::Changed`] unless the
    /// homeserver still has `version`, with the algorithm and auth data that
    /// were checked, and with [`RestorePolicy::Trusted`] with
    /// [`RestoreError::Untrusted`] unless it is still trusted here: the device
    /// or identity that signed it may have lost this device's trust since.
    async fn ensure_unchanged(
        &self,
        version: &str,
        checked: Option<&serde_json::Value>,
        policy: RestorePolicy,
        olm_machine: &OlmMachine,
    ) -> Result<(), RestoreError> {
        self.check_unchanged(version, checked, policy, olm_machine).await?;
        Ok(())
    }

    /// Changed for Dirac: [`Self::ensure_unchanged()`], telling a homeserver
    /// that could not say apart from a backup that changed. A request that
    /// fails for a passing reason (the network, a server error, a request
    /// to wait) is sent again after a while, a few times: in a browser no
    /// request is sent again by itself, and one failed check used to throw
    /// the whole restore away.
    async fn check_unchanged(
        &self,
        version: &str,
        checked: Option<&serde_json::Value>,
        policy: RestorePolicy,
        olm_machine: &OlmMachine,
    ) -> Result<usize, CheckFailure> {
        let mut waits = RECHECK_WAITS.iter();
        let now = loop {
            let request =
                ruma::api::client::backup::get_backup_info::v3::Request::new(version.to_owned());
            match self.client.send(request).await {
                Ok(now) => break now,
                Err(error) if error.client_api_error_kind() == Some(&ErrorKind::NotFound) => {
                    warn!(version, "The key backup was deleted while it was being restored");
                    return Err(CheckFailure::Stop(RestoreError::Changed));
                }
                Err(error) => {
                    let wait = match error.retry_kind() {
                        crate::error::RetryKind::NetworkFailure => waits.next().copied(),
                        crate::error::RetryKind::Transient { retry_after } => {
                            waits.next().map(|wait| {
                                retry_after.map_or(*wait, |after| after.min(RECHECK_LONGEST))
                            })
                        }
                        crate::error::RetryKind::Permanent => None,
                    };
                    match wait {
                        Some(wait) => {
                            warn!(version, ?error, ?wait, "Checking the key backup again later");
                            crate::sleep::sleep(wait).await;
                        }
                        None => return Err(CheckFailure::Unanswered(Error::from(error))),
                    }
                }
            }
        };
        let listed = usize::try_from(u64::from(now.count)).unwrap_or(usize::MAX);
        let info = now.algorithm.deserialize_as::<RoomKeyBackupInfo>().ok();
        let now = now.algorithm.deserialize_as::<serde_json::Value>().ok();
        if now.is_some() && now.as_ref() == checked && checked.is_some() {
            // The signer may have lost this device's trust meanwhile.
            if policy == RestorePolicy::Trusted {
                let Some(info) = info else {
                    return Err(CheckFailure::Stop(RestoreError::Changed));
                };
                let trusted = olm_machine
                    .backup_machine()
                    .verify_backup(info, false)
                    .await
                    .map_err(|error| CheckFailure::Stop(Error::from(error).into()))?
                    .trusted();
                if !trusted {
                    warn!(version, "The key backup is no longer trusted");
                    return Err(CheckFailure::Stop(RestoreError::Untrusted));
                }
            }
            Ok(listed)
        } else {
            warn!(version, "The key backup changed while it was being restored");
            Err(CheckFailure::Stop(RestoreError::Changed))
        }
    }

    /// Download a single room key from the server-side key backup.
    ///
    /// Returns `true` if we managed to download a room key, `false` or an error
    /// if we failed to download it. `false` indicates that there was no error,
    /// we just don't have backups enabled so we can't download a room key.
    pub async fn download_room_key(
        &self,
        room_id: &RoomId,
        session_id: &str,
    ) -> Result<bool, Error> {
        let lookup = self.download_room_key_with_config(room_id, session_id, None, None).await?;
        Ok(!matches!(lookup, ScopedLookup::NoBackup))
    }

    /// Changed for Dirac: stop scheduling room-key backup lookups when this
    /// session is being torn down. Await the returned future before discarding
    /// the session's stores, so any in-flight key import can finish.
    pub fn stop_automatic_downloads(&self) -> impl Future<Output = ()> + use<> {
        let finished = self
            .client
            .inner
            .e2ee
            .tasks
            .lock()
            .download_room_keys
            .as_ref()
            .map(super::tasks::BackupDownloadTask::stop);
        async move {
            if let Some(finished) = finished {
                finished.cancelled().await;
            }
        }
    }

    /// Changed for Dirac: the automatic lookup dispatcher owns retries and
    /// cooldowns. Manual lookups continue to use the client's request policy.
    pub(super) async fn download_room_key_with_config(
        &self,
        room_id: &RoomId,
        session_id: &str,
        config: Option<crate::config::RequestConfig>,
        cancelled: Option<&tokio_util::sync::CancellationToken>,
    ) -> Result<ScopedLookup, Error> {
        let read_backup = async {
            let olm_guard = self.client.olm_machine().await;
            let olm_machine = olm_guard.as_ref().ok_or(Error::NoOlmMachine)?;
            let keys = olm_machine.store().load_backup_keys().await?;
            Ok::<_, Error>((olm_guard, keys))
        };
        let (olm_guard, backup_keys) = if let Some(cancelled) = cancelled {
            tokio::select! {
                biased;
                _ = cancelled.cancelled() => return Ok(ScopedLookup::NoBackup),
                result = read_backup => result?,
            }
        } else {
            read_backup.await?
        };
        let olm_machine = olm_guard.as_ref().ok_or(Error::NoOlmMachine)?;

        if let Some(decryption_key) = backup_keys.decryption_key {
            if let Some(version) = backup_keys.backup_version {
                let request = get_backup_keys_for_session::v3::Request::new(
                    version.clone(),
                    room_id.to_owned(),
                    session_id.to_owned(),
                );
                let mut send = self.client.send(request);
                if let Some(config) = config {
                    send = send.with_request_config(config);
                }
                let response = if let Some(cancelled) = cancelled {
                    tokio::select! {
                        biased;
                        _ = cancelled.cancelled() => return Ok(ScopedLookup::NoBackup),
                        result = send => result?,
                    }
                } else {
                    send.await?
                };
                if cancelled.is_some_and(tokio_util::sync::CancellationToken::is_cancelled) {
                    return Ok(ScopedLookup::NoBackup);
                }
                let Some(first_known_index) =
                    backed_up_copy_index(&response.key_data, &decryption_key, room_id, session_id)
                else {
                    return Ok(ScopedLookup::Unusable);
                };

                // Transform response to standard format (map of room ID -> room
                // key).
                let response = get_backup_keys::v3::Response::new(BTreeMap::from([(
                    room_id.to_owned(),
                    RoomKeyBackup::new(BTreeMap::from([(
                        session_id.to_owned(),
                        response.key_data,
                    )])),
                )]));

                self.handle_downloaded_room_keys(response, decryption_key, &version, olm_machine)
                    .await?;

                Ok(ScopedLookup::Imported { first_known_index })
            } else {
                Ok(ScopedLookup::NoBackup)
            }
        } else {
            Ok(ScopedLookup::NoBackup)
        }
    }

    /// Set the state of the backup.
    fn set_state(&self, new_state: BackupState) {
        let old_state = self.client.inner.e2ee.backup_state.global_state.set(new_state);

        if old_state != new_state {
            info!("Backup state changed from {old_state:?} to {new_state:?}");
        }
    }

    /// Set the backup state to the `Enabled` variant and insert the backup key
    /// and version into the [`OlmMachine`].
    async fn enable(
        &self,
        olm_machine: &OlmMachine,
        backup_key: MegolmV1BackupKey,
        version: String,
    ) -> Result<(), Error> {
        backup_key.set_version(version);
        olm_machine.backup_machine().enable_backup_v1(backup_key).await?;

        self.set_state(BackupState::Enabled);

        Ok(())
    }

    /// Decrypt and forward a response containing backed up room keys to the
    /// [`OlmMachine`].
    async fn handle_downloaded_room_keys(
        &self,
        backed_up_keys: get_backup_keys::v3::Response,
        backup_decryption_key: BackupDecryptionKey,
        backup_version: &str,
        olm_machine: &OlmMachine,
    ) -> Result<(), Error> {
        let mut decrypted_room_keys: Vec<_> = Vec::new();

        for (room_id, room_keys) in backed_up_keys.rooms {
            for (session_id, room_key) in room_keys.sessions {
                let room_key = match room_key.deserialize() {
                    Ok(k) => k,
                    Err(e) => {
                        warn!(
                            "Couldn't deserialize a room key we downloaded from backups, session \
                             ID: {session_id}, error: {e:?}"
                        );
                        continue;
                    }
                };

                let room_key =
                    match backup_decryption_key.decrypt_session_data(room_key.session_data) {
                        Ok(k) => k,
                        Err(e) => {
                            warn!(
                                "Couldn't decrypt a room key we downloaded from backups, session \
                                 ID: {session_id}, error: {e:?}"
                            );
                            continue;
                        }
                    };

                decrypted_room_keys.push(ExportedRoomKey::from_backed_up_room_key(
                    room_id.to_owned(),
                    session_id,
                    room_key,
                ));
            }
        }

        // Changed for Dirac: backed up only while that version is in use.
        let result = olm_machine
            .backup_machine()
            .import_room_keys_from_backup(decrypted_room_keys, backup_version, |_, _| {})
            .await?;

        // Since we can't use the usual room keys stream from the `OlmMachine`
        // we're going to send things out in our own custom broadcaster.
        let _ = self.client.inner.e2ee.backup_state.room_keys_broadcaster.send(result);

        Ok(())
    }

    /// Download all room keys from the backup on the homeserver.
    async fn download_all_room_keys(
        &self,
        decryption_key: BackupDecryptionKey,
        version: String,
    ) -> Result<(), Error> {
        let request = get_backup_keys::v3::Request::new(version.clone());
        let response = self.client.send(request).await?;

        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        self.handle_downloaded_room_keys(response, decryption_key, &version, olm_machine).await?;

        Ok(())
    }

    fn room_keys_stream(
        &self,
    ) -> impl Stream<Item = Result<RoomKeyImportResult, BroadcastStreamRecvError>> + use<> {
        BroadcastStream::new(self.client.inner.e2ee.backup_state.room_keys_broadcaster.subscribe())
    }

    /// Changed for Dirac: the version of the homeserver's current backup, if
    /// it has one.
    pub(crate) async fn current_version_id(&self) -> Result<Option<String>, Error> {
        Ok(self.get_current_version().await?.map(|current| current.version))
    }

    /// Get info about the currently active backup from the server.
    async fn get_current_version(
        &self,
    ) -> Result<Option<get_latest_backup_info::v3::Response>, Error> {
        let request = get_latest_backup_info::v3::Request::new();

        let current = match self.client.send(request).await {
            Ok(r) => Some(r),
            Err(e) if e.client_api_error_kind() == Some(&ErrorKind::NotFound) => None,
            Err(e) => return Err(e.into()),
        };
        // Changed for Dirac: every answer is kept for `exists_on_server()`.
        self.client.inner.e2ee.backup_state.set_backup_exists_on_server(current.is_some());
        Ok(current)
    }

    async fn delete_backup_from_server(&self, version: String) -> Result<(), Error> {
        let request = ruma::api::client::backup::delete_backup_version::v3::Request::new(version);

        let ret = match self.client.send(request).await {
            Ok(_) => Ok(()),
            Err(e) => {
                if let Some(kind) = e.client_api_error_kind() {
                    if kind == &ErrorKind::NotFound { Ok(()) } else { Err(e.into()) }
                } else {
                    Err(e.into())
                }
            }
        };

        // If the request succeeded, the backup is gone. If it failed, we are
        // not really sure what the backup state is. Either way, clear the cache
        // so we check next time we need to know.
        self.client.inner.e2ee.backup_state.clear_backup_exists_on_server();

        ret
    }

    #[instrument(skip(self, olm_machine, request))]
    async fn send_backup_request(
        &self,
        olm_machine: &OlmMachine,
        request_id: &TransactionId,
        request: KeysBackupRequest,
    ) -> Result<(), Error> {
        trace!("Uploading some room keys");

        let failed_version = request.version.clone();
        let add_backup_keys = add_backup_keys::v3::Request::new(request.version, request.rooms);

        match self.client.send(add_backup_keys).await {
            Ok(response) => {
                olm_machine.mark_request_as_sent(request_id, &response).await?;

                let new_counts = olm_machine.backup_machine().room_key_counts().await?;

                self.client
                    .inner
                    .e2ee
                    .backup_state
                    .upload_progress
                    .set(UploadState::Uploading(new_counts));

                let delay =
                    self.client.inner.e2ee.backup_state.upload_delay.read().unwrap().to_owned();
                crate::sleep::sleep(delay).await;

                Ok(())
            }
            Err(error) => {
                let still_in_use = olm_machine.backup_machine().backup_version().await.as_deref()
                    == Some(failed_version.as_str());
                if let Some(kind) = error.client_api_error_kind() {
                    match kind {
                        // Changed for Dirac: only if the version that failed is
                        // still the one in use: an upload to an older one,
                        // answered late, leaves a backup set up since alone.
                        ErrorKind::NotFound if still_in_use => {
                            warn!(
                                "No backup found on the server, the backup likely got deleted, \
                                 disabling backups."
                            );

                            self.handle_deleted_backup_version(olm_machine).await?;
                        }
                        ErrorKind::WrongRoomKeysVersion(wrong_version) if still_in_use => {
                            warn!(
                                new_version = wrong_version.current_version,
                                "A new backup version was found on the server, disabling backups."
                            );

                            // TODO: If we're verified and there are other
                            // devices besides us, request the new backup key
                            // over `m.secret.send`.

                            self.handle_deleted_backup_version(olm_machine).await?;
                        }

                        _ => (),
                    }
                }

                Err(error.into())
            }
        }
    }

    /// Poll the [`OlmMachine`] for room keys which need to be backed up and
    /// send out the request to the homeserver.
    ///
    /// This should only be called by the [`BackupUploadingTask`].
    ///
    /// [`BackupUploadingTask`]: crate::client::tasks::BackupUploadingTask
    pub(crate) async fn backup_room_keys(&self) -> Result<(), Error> {
        let _guard = self.client.locks().backup_upload_lock.lock().await;

        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        while let Some((request_id, request)) = olm_machine.backup_machine().backup().await? {
            // Changed for Dirac: a version whose deletion the user asked for
            // gets no more room keys from this device, however it came to be
            // in use again, see `delete_as_planned()`.
            if paused_version(olm_machine).await?.as_deref() == Some(request.version.as_str()) {
                info!(version = request.version, "Not uploading to a backup deleted here");
                olm_machine.backup_machine().disable_backup().await?;
                self.set_state(BackupState::Unknown);
                break;
            }
            self.send_backup_request(olm_machine, &request_id, request).await?;
        }

        self.client.inner.e2ee.backup_state.upload_progress.set(UploadState::Done);

        Ok(())
    }

    /// Set up a `m.secret.send` listener and re-enable backups if we have a
    /// backup recovery key stored.
    pub(crate) async fn setup_and_resume(&self) -> Result<(), Error> {
        info!("Setting up secret listeners and trying to resume backups");

        self.client.add_event_handler(Self::secret_send_event_handler);
        #[cfg(feature = "experimental-push-secrets")]
        self.client.add_event_handler(Self::secret_push_event_handler);

        if self.client.inner.e2ee.encryption_settings.backup_download_strategy
            == BackupDownloadStrategy::AfterDecryptionFailure
        {
            self.client.add_event_handler(Self::utd_event_handler);
        }

        self.maybe_resume_backups().await?;

        Ok(())
    }

    /// Try to enable backups with the given backup recovery key.
    ///
    /// This should be called if we receive a backup recovery, either:
    ///
    /// - As an `m.secret.send` to-device message from a trusted device.
    /// - From 4S (i.e. from the `m.megolm_backup.v1` event global account
    ///   data).
    ///
    /// In both cases the method will compare the currently active backup
    /// version to the backup recovery key's version and, if there is a match,
    /// activate backups on this device and start uploading room keys to the
    /// backup.
    ///
    /// Returns true if backups were just enabled or were already enabled,
    /// otherwise false.
    #[instrument(skip_all)]
    pub(crate) async fn maybe_enable_backups(
        &self,
        maybe_recovery_key: &str,
    ) -> Result<bool, EnableBackupError> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;

        // Create a future here which allows us to catch any failure that might
        // happen so we can later on fall back to the correct `BackupState`.
        let future = async {
            self.set_state(BackupState::Enabling);

            let olm_machine = self.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
            let backup_machine = olm_machine.backup_machine();

            let decryption_key =
                BackupDecryptionKey::from_base64(maybe_recovery_key).map_err(|e| {
                    <serde_json::Error as serde::de::Error>::custom(format!(
                        "Couldn't deserialize the backup recovery key: {e:?}"
                    ))
                })?;

            // Let's try to see if there's a backup on the homeserver.
            let current_version = self.get_current_version().await?;

            let Some(current_version) = current_version else {
                warn!("Tried to enable backups, but no backup version was found on the server.");
                return Ok(false);
            };

            Span::current().record("backup_version", &current_version.version);

            let backup_info: RoomKeyBackupInfo = current_version.algorithm.deserialize_as()?;
            let stored_keys = backup_machine.get_backup_keys().await?;

            // Changed for Dirac: asks the machine this future already
            // borrows, not `are_enabled()`: a second read of the
            // `OlmMachine` lock waits behind a writer that queued after the
            // first one (a regenerated machine), which waits for the first
            // one, so neither ever goes on.
            if stored_keys.backup_version.as_ref() == Some(&current_version.version)
                && backup_machine.enabled().await
            {
                // If we already have a backup enabled which is using the
                // currently active backup version, do nothing but tell the
                // caller using the return value that backups are enabled.
                Ok(true)
            } else if decryption_key.backup_key_matches(&backup_info) {
                // Changed for Dirac: a version whose deletion the user asked
                // for here is not used again; using another one ends the
                // pause, as one served does, see `deleted_here()`.
                match paused_version(olm_machine).await? {
                    Some(paused) if paused == current_version.version => {
                        info!("Not using the backup that was deleted from this device");
                        return Ok(false);
                    }
                    Some(_) => olm_machine.store().remove_custom_value(BACKUP_DELETED_HERE).await?,
                    None => {}
                }
                info!(
                    "We have found the correct backup recovery key. Storing the backup recovery \
                     key and enabling backups."
                );

                // We're enabling a new backup, reset the `backed_up` flags on
                // the room keys and remove any key/version we might have.
                backup_machine.disable_backup().await?;

                let backup_key = decryption_key.megolm_v1_public_key();
                backup_key.set_version(current_version.version.to_owned());

                // Persist the new keys and enable the backup.
                backup_machine
                    .save_decryption_key(
                        Some(decryption_key.to_owned()),
                        Some(current_version.version.to_owned()),
                    )
                    .await?;
                backup_machine.enable_backup_v1(backup_key).await?;

                // If the user has set up the client to download any room keys,
                // do so now. This is not really useful in a real scenario since
                // the API to download room keys is not paginated.
                //
                // You need to download all room keys at once, parse a
                // potentially huge JSON response and decrypt all the room keys
                // found in the backup.
                //
                // This doesn't work for any sizeable account.
                if self.client.inner.e2ee.encryption_settings.backup_download_strategy
                    == BackupDownloadStrategy::OneShot
                {
                    self.set_state(BackupState::Downloading);

                    if let Err(e) =
                        self.download_all_room_keys(decryption_key, current_version.version).await
                    {
                        warn!("Couldn't automatically download all room keys from backup: {e:?}");
                    }
                }

                // Trigger the upload of any room keys we might need to upload.
                self.maybe_trigger_backup();

                Ok(true)
            } else {
                let derived_key = decryption_key.megolm_v1_public_key();
                let downloaded_key = current_version.algorithm;

                warn!(
                    ?derived_key,
                    ?downloaded_key,
                    "Found an active backup but the recovery key we received isn't the one used for \
                     this backup version"
                );

                Err(EnableBackupError::InconsistentBackupDecryptionKey)
            }
        };

        match future.await {
            Ok(enabled) => {
                if enabled {
                    self.set_state(BackupState::Enabled);
                } else {
                    self.set_state(BackupState::Unknown);
                }

                Ok(enabled)
            }
            Err(e) => {
                self.set_state(BackupState::Unknown);

                Err(e)
            }
        }
    }

    /// Try to resume backups from a backup recovery key we have found in the
    /// crypto store.
    ///
    /// Returns true if backups have been resumed, false otherwise.
    async fn resume_backup_from_stored_backup_key(
        &self,
        olm_machine: &OlmMachine,
    ) -> Result<bool, Error> {
        let backup_keys = olm_machine.store().load_backup_keys().await?;

        if let Some(decryption_key) = backup_keys.decryption_key {
            if let Some(version) = backup_keys.backup_version {
                let backup_key = decryption_key.megolm_v1_public_key();

                self.enable(olm_machine, backup_key, version).await?;

                Ok(true)
            } else {
                Ok(false)
            }
        } else {
            Ok(false)
        }
    }

    /// Try to resume backups by iterating through the `m.secret.send` and
    /// `io.element.msc4385.secret.push` to-device messages the [`OlmMachine`]
    /// has received and stored in the secret inbox.
    async fn maybe_resume_from_secret_inbox(&self, olm_machine: &OlmMachine) -> Result<(), Error> {
        let secrets = olm_machine.store().get_secrets_from_inbox(&SecretName::RecoveryKey).await?;

        for secret in secrets {
            match self.maybe_enable_backups(&secret).await {
                Ok(enabled) => {
                    if enabled {
                        break;
                    }
                }
                Err(EnableBackupError::InconsistentBackupDecryptionKey) => {
                    // Ignore a bad backup decryption key here. We already
                    // logged the details inside maybe_enable_backups().
                }
                Err(EnableBackupError::Error(e)) => return Err(e),
            }
        }

        olm_machine.store().delete_secrets_from_inbox(&SecretName::RecoveryKey).await?;

        Ok(())
    }

    /// Changed for Dirac: the homeserver's current key backup as one answer
    /// reads it, to show the user before it is deleted with
    /// [`Backups::delete_as_planned()`]; `None` when there is none.
    pub async fn deletion_plan(&self) -> Result<Option<BackupToDelete>, Error> {
        Ok(self.get_current_version().await?.map(|current| BackupToDelete::of(&current)))
    }

    /// Changed for Dirac: deletes the homeserver's key backup the user
    /// confirmed, `plan`, from [`Backups::deletion_plan()`], and nothing else.
    ///
    /// The current backup is read once more, and deleted by its version only
    /// if its version and public key are the confirmed ones; otherwise
    /// nothing is written, and the backup there is now is returned, to show
    /// and confirm again. A backup whose public key cannot be read, as one
    /// of an algorithm this device does not know, is not deleted: what was
    /// confirmed cannot be compared. No account data is written: the recovery key, its
    /// copies of the secrets and the account's backup setting stay as they
    /// are, as another device may be changing them, and an event of account
    /// data can only be replaced whole. This device stops using the backup,
    /// and makes no new one on its own until one is set up from it, see
    /// [`Backups::create()`].
    pub async fn delete_as_planned(&self, plan: &BackupToDelete) -> Result<BackupDeletion, Error> {
        let deletion = self.delete_as_planned_locked(plan).await?;
        if matches!(deletion, BackupDeletion::Deleted) {
            // Changed for Dirac: recovery was looked at again when the version
            // was dropped here, before the homeserver deleted it, and may have
            // found it still there, as a backup whose key this device misses.
            // It is looked at once more now that the homeserver has none, after
            // the `OlmMachine` lock and the backup lock were let go: the look
            // reads the machine, and a second read would wait behind a writer
            // that came meanwhile, which waits for the first.
            let recovery = self.client.encryption().recovery();
            for wait in [0, 1, 2, 4] {
                crate::sleep::sleep(Duration::from_secs(wait)).await;
                match recovery.update_recovery_state().await {
                    Ok(()) => break,
                    Err(error) => warn!(?error, "Could not look at recovery after the deletion"),
                }
            }
        }
        Ok(deletion)
    }

    /// Changed for Dirac: [`Self::delete_as_planned()`] under the backup lock
    /// and with the `OlmMachine`, both let go when it returns.
    async fn delete_as_planned_locked(
        &self,
        plan: &BackupToDelete,
    ) -> Result<BackupDeletion, Error> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        if plan.public_key.is_none() {
            info!(?plan, "Not deleting a backup whose public key cannot be read");
            return Ok(BackupDeletion::KeyUnreadable);
        }
        let now = self.get_current_version().await?.map(|current| BackupToDelete::of(&current));
        if now.as_ref() != Some(plan) {
            info!(?plan, ?now, "Not deleting the backup, it changed since it was shown");
            return Ok(BackupDeletion::Changed(now));
        }

        // Noted first: a device that stops after the delete went out makes
        // no new backup either. Each deletion's pause is its own.
        olm_machine
            .store()
            .set_custom_value(BACKUP_DELETED_HERE, DeletionMarker::new(&plan.version))
            .await?;
        // From now on the version gets no more room keys from this device,
        // whatever becomes of the delete: an upload under way that answers
        // later does not start it again, see `backup_room_keys()`.
        let backup_machine = olm_machine.backup_machine();
        if backup_machine.backup_version().await.as_deref() == Some(plan.version.as_str()) {
            self.handle_deleted_backup_version(olm_machine).await?;
        }
        info!(version = plan.version, "Deleting the backup the user confirmed");
        self.delete_backup_from_server(plan.version.clone()).await?;
        Ok(BackupDeletion::Deleted)
    }

    /// Changed for Dirac: whether a backup was deleted from this device and
    /// none set up from it since: it then makes no new one on its own, see
    /// [`Backups::delete_as_planned()`]. The pause ends once the homeserver
    /// serves a backup of another version, which another device made: the
    /// same version served means that its deletion did not land yet.
    ///
    /// Only the pause the answer was compared with ends: one that a deletion
    /// confirmed while the homeserver was asked put in its place stays, as
    /// that deletion's answer is what ends it.
    pub async fn deleted_here(&self) -> Result<bool, Error> {
        let deleted = {
            let olm_machine = self.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
            olm_machine.store().get_custom_value(BACKUP_DELETED_HERE).await?
        };
        let Some(deleted) = deleted else { return Ok(false) };
        let Some(current) = self.get_current_version().await? else { return Ok(true) };
        if current.version == DeletionMarker::version_of(&deleted) {
            return Ok(true);
        }
        // Under the lock every deletion notes its pause under, see
        // `delete_as_planned()`: compared and removed in one step.
        let _guard = self.client.locks().backup_modify_lock.lock().await;
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        let now = olm_machine.store().get_custom_value(BACKUP_DELETED_HERE).await?;
        if now.as_deref() != Some(deleted.as_slice()) {
            info!("Another deletion paused making a backup meanwhile, keeping its pause");
            return Ok(now.is_some());
        }
        info!(version = current.version, "Another device made a backup, ending the pause");
        olm_machine.store().remove_custom_value(BACKUP_DELETED_HERE).await?;
        Ok(false)
    }

    /// Changed for Dirac: whether a deletion from this device pauses making a
    /// backup on its own, as noted in the store, without asking the
    /// homeserver. The caller holds `backup_modify_lock`, under which every
    /// deletion notes its pause.
    pub(crate) async fn paused_with_lock_held(&self) -> Result<bool, Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        Ok(olm_machine.store().get_custom_value(BACKUP_DELETED_HERE).await?.is_some())
    }

    /// Changed for Dirac: compares the backup this device uses with the
    /// homeserver's current one, and stops using it if another client deleted
    /// or replaced it, so that a device with stale knowledge neither shows a
    /// backup that is gone nor acts on it.
    pub async fn follow_server(&self) -> Result<HeldBackup, Error> {
        let _guard = self.client.locks().backup_modify_lock.lock().await;
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        let backup_machine = olm_machine.backup_machine();

        let Some(version) = backup_machine.backup_version().await else {
            // The server's current backup may be one whose key the device
            // stores, again: another client deleted the one that replaced it.
            let key = backup_machine.get_backup_keys().await?.decryption_key;
            if let Some(key) = key
                && let Some(current) = self.get_current_version().await?
                && let Ok(info) = current.algorithm.deserialize_as::<RoomKeyBackupInfo>()
                && key.backup_key_matches(&info)
            {
                // Changed for Dirac: see `maybe_enable_backups()`.
                match paused_version(olm_machine).await? {
                    Some(paused) if paused == current.version => {
                        return Ok(HeldBackup::NotHeld);
                    }
                    Some(_) => olm_machine.store().remove_custom_value(BACKUP_DELETED_HERE).await?,
                    None => {}
                }
                info!(version = current.version, "Using the server's backup again");
                backup_machine.disable_backup().await?;
                let backup_key = key.megolm_v1_public_key();
                backup_machine
                    .save_decryption_key(Some(key), Some(current.version.clone()))
                    .await?;
                self.enable(olm_machine, backup_key, current.version).await?;
                return Ok(HeldBackup::Current);
            }
            return Ok(HeldBackup::NotHeld);
        };
        let held = match self.get_current_version().await? {
            None => HeldBackup::Deleted,
            Some(current) => {
                let key = backup_machine.get_backup_keys().await?.decryption_key;
                let same_key = match current.algorithm.deserialize_as::<RoomKeyBackupInfo>() {
                    Ok(info) => key.is_none_or(|key| key.backup_key_matches(&info)),
                    Err(_) => false,
                };
                if current.version == version && same_key {
                    HeldBackup::Current
                } else {
                    HeldBackup::Replaced
                }
            }
        };
        if held != HeldBackup::Current {
            info!(?held, version, "The backup this device used is gone from the server");
            self.handle_deleted_backup_version(olm_machine).await?;
        }

        Ok(held)
    }

    /// Changed for Dirac: compares the backup decryption key the device
    /// stores, the one it would put in secret storage, with the key of the
    /// homeserver's current backup, and gives that backup's version from the
    /// same answer, so that what is compared and the version recorded or
    /// deleted with it are of one backup.
    pub(crate) async fn compare_stored_key_with_version(
        &self,
    ) -> Result<(StoredBackupKey, Option<String>), Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        let key = olm_machine.backup_machine().get_backup_keys().await?.decryption_key;

        let current = self.get_current_version().await?;
        let version = current.as_ref().map(|current| current.version.clone());
        let stored = match (key, current) {
            (None, None) => StoredBackupKey::NoBackup,
            (Some(_), None) => StoredBackupKey::BackupGone,
            (None, Some(_)) => StoredBackupKey::NotStored,
            (Some(key), Some(current)) => {
                match current.algorithm.deserialize_as::<RoomKeyBackupInfo>() {
                    Ok(info) if key.backup_key_matches(&info) => StoredBackupKey::Matches,
                    _ => StoredBackupKey::Differs,
                }
            }
        };
        Ok((stored, version))
    }

    /// Changed for Dirac: adopts the version a creation published if its
    /// answer was lost, see [`Backups::create()`], and forgets the key kept
    /// for it otherwise.
    async fn adopt_pending_backup(&self, olm_machine: &OlmMachine) -> Result<(), Error> {
        // Looked for first without the lock, so that a start with nothing to
        // adopt does not wait behind a backup being created.
        if olm_machine.store().get_custom_value(PENDING_BACKUP_KEY).await?.is_none() {
            return Ok(());
        }
        let _guard = self.client.locks().backup_modify_lock.lock().await;
        self.adopt_pending_backup_with_lock_held(olm_machine).await?;
        Ok(())
    }

    /// Changed for Dirac: takes up the version a creation published in this
    /// run if its answer was lost, so that trying again goes on with that
    /// version instead of finding a backup nobody has the key of. For a
    /// caller that holds the `backup_modify_lock`. Returns whether there was
    /// one, which is enabled then.
    pub(crate) async fn resume_created_with_lock_held(&self) -> Result<bool, Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        if !self.adopt_pending_backup_with_lock_held(olm_machine).await? {
            return Ok(false);
        }
        // As for one just created.
        olm_machine.store().remove_custom_value(BACKUP_DELETED_HERE).await?;
        self.resume_backup_from_stored_backup_key(olm_machine).await
    }

    /// [`Backups::adopt_pending_backup`], for a caller that holds the
    /// `backup_modify_lock`. Returns whether it adopted a version.
    async fn adopt_pending_backup_with_lock_held(
        &self,
        olm_machine: &OlmMachine,
    ) -> Result<bool, Error> {
        let Some(mut pending) = olm_machine.store().get_custom_value(PENDING_BACKUP_KEY).await?
        else {
            return Ok(false);
        };
        let mut adopted = false;
        let decryption_key = std::str::from_utf8(&pending)
            .ok()
            .and_then(|pending| BackupDecryptionKey::from_base64(pending).ok());
        pending.zeroize();

        if let Some(decryption_key) = decryption_key
            && let Some(current) = self.get_current_version().await?
            && let Ok(info) = current.algorithm.deserialize_as::<RoomKeyBackupInfo>()
            && decryption_key.backup_key_matches(&info)
        {
            info!(version = current.version, "Adopting the backup version a lost answer created");
            let backup_machine = olm_machine.backup_machine();
            backup_machine.disable_backup().await?;
            backup_machine.save_decryption_key(Some(decryption_key), Some(current.version)).await?;
            adopted = true;
        }
        olm_machine.store().remove_custom_value(PENDING_BACKUP_KEY).await?;

        Ok(adopted)
    }

    /// Check and re-enable a backup if we have a backup recovery key locally.
    pub(super) async fn maybe_resume_backups(&self) -> Result<(), Error> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        // Changed for Dirac: a backup enabled meanwhile, by a creation that
        // ran while the client started, has nothing to resume.
        self.adopt_pending_backup(olm_machine).await?;
        if self.state() == BackupState::Enabled {
            return Ok(());
        }

        // Changed for Dirac: the backup deleted from this device is not taken
        // up again from the store, see `delete_as_planned()`.
        let deleted = paused_version(olm_machine).await?;
        let stored = olm_machine.backup_machine().get_backup_keys().await?.backup_version;
        let resumed = if deleted.is_some() && deleted == stored {
            info!("Not resuming the backup that was deleted from this device");
            // The `OlmMachine` took it up from the store as it started.
            let backup_machine = olm_machine.backup_machine();
            if backup_machine.backup_version().await == stored {
                backup_machine.disable_backup().await?;
            }
            false
        } else {
            // Let us first check if we have a stored backup recovery key and a
            // backup version.
            self.resume_backup_from_stored_backup_key(olm_machine).await?
        };
        if !resumed {
            // We didn't manage to enable backups from a stored backup recovery
            // key, let us check our secret inbox. Perhaps we can find a valid
            // key there.
            self.maybe_resume_from_secret_inbox(olm_machine).await?;
        }

        Ok(())
    }

    /// Listen for `m.secret.send` to-device messages and check the secret inbox
    /// if we do receive one.
    #[instrument(skip_all)]
    pub(crate) async fn secret_send_event_handler(_: ToDeviceSecretSendEvent, client: Client) {
        let olm_machine = client.olm_machine().await;

        // TODO: Because of our crude multi-process support, which reloads the
        // whole [`OlmMachine`] the `secrets_stream` might stop giving you
        // updates. Once that's fixed, stop listening to individual secret send
        // events and listen to the secrets stream.
        if let Some(olm_machine) = olm_machine.as_ref() {
            if let Err(e) =
                client.encryption().backups().maybe_resume_from_secret_inbox(olm_machine).await
            {
                error!("Could not handle `m.secret.send` event: {e:?}");
            }
        } else {
            error!("Tried to handle a `m.secret.send` event but no OlmMachine was initialized");
        }
    }

    /// Listen for `io.element.msc4385.secret.push` to-device messages and check
    /// the pushed secret inbox if we do receive one.
    #[cfg(feature = "experimental-push-secrets")]
    #[instrument(skip_all)]
    pub(crate) async fn secret_push_event_handler(_: ToDeviceSecretPushEvent, client: Client) {
        let olm_machine = client.olm_machine().await;

        // TODO: As with `secret_send_event_handler`, because of our crude
        // multi-process support, which reloads the whole [`OlmMachine`] the
        // `secrets_stream` might stop giving you updates. Once that's fixed,
        // stop listening to individual secret push events and listen to the
        // secrets stream.
        if let Some(olm_machine) = olm_machine.as_ref() {
            if let Err(e) =
                client.encryption().backups().maybe_resume_from_secret_inbox(olm_machine).await
            {
                error!("Could not handle `io.element.msc4385.secret.push` event: {e:?}");
            }
        } else {
            error!(
                "Tried to handle a `io.element.msc4385.secret.push` event but no OlmMachine was initialized"
            );
        }
    }

    /// Handle UTD events by triggering download from key backup.
    ///
    /// This function is registered as an event handler; it exists to deal with
    /// cases where [`Room::decrypt_event`] is not called and instead the event
    /// should be decrypted by the time this crate sees the event, such as for
    /// events received via `/sync` (as opposed to via `/messages`, `/context`,
    /// etc.)
    #[allow(clippy::unused_async)] // Because it's used as an event handler, which must be async.
    pub(crate) async fn utd_event_handler(
        event: Raw<OriginalSyncRoomEncryptedEvent>,
        room: Room,
        client: Client,
    ) {
        client.encryption().backups().maybe_download_room_key(room.room_id().to_owned(), event);
    }

    /// Send a notification to the task responsible for key backup downloads
    /// that it should attempt to download the keys for the given event.
    #[cfg(not(feature = "experimental-encrypted-state-events"))]
    pub(crate) fn maybe_download_room_key(
        &self,
        room_id: OwnedRoomId,
        event: Raw<OriginalSyncRoomEncryptedEvent>,
    ) {
        let tasks = self.client.inner.e2ee.tasks.lock();
        if let Some(task) = tasks.download_room_keys.as_ref() {
            task.trigger_download_for_utd_event(room_id, event);
        }
    }

    /// Send a notification to the task responsible for key backup downloads
    /// that it should attempt to download the keys for the given event.
    #[cfg(feature = "experimental-encrypted-state-events")]
    pub(crate) fn maybe_download_room_key<T: JsonCastable<EncryptedEvent>>(
        &self,
        room_id: OwnedRoomId,
        event: Raw<T>,
    ) {
        let tasks = self.client.inner.e2ee.tasks.lock();
        if let Some(task) = tasks.download_room_keys.as_ref() {
            task.trigger_download_for_utd_event(room_id, event);
        }
    }

    /// Send a notification to the task which is responsible for uploading room
    /// keys to the backup that it might have new room keys to back up.
    pub(crate) fn maybe_trigger_backup(&self) {
        let tasks = self.client.inner.e2ee.tasks.lock();

        if let Some(tasks) = tasks.upload_room_keys.as_ref() {
            tasks.trigger_upload();
        }
    }

    /// Disable our backups locally if we notice that the backup has been
    /// removed on the homeserver.
    async fn handle_deleted_backup_version(&self, olm_machine: &OlmMachine) -> Result<(), Error> {
        olm_machine.backup_machine().disable_backup().await?;
        self.set_state(BackupState::Unknown);

        Ok(())
    }
}

/// Changed for Dirac: the backup this device uses, compared with the
/// homeserver's current one, see [`Backups::follow_server()`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldBackup {
    /// The device uses the server's current backup.
    Current,
    /// The device uses no backup.
    NotHeld,
    /// The backup the device used was deleted, and the server has none.
    Deleted,
    /// The server's current backup is another one than the device used.
    Replaced,
}

/// Changed for Dirac: the backup decryption key a device stores, compared
/// with the key of the homeserver's current backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoredBackupKey {
    /// Neither the device nor the server has one.
    NoBackup,
    /// The device stores the key of the server's current backup.
    Matches,
    /// The device stores a key, and the server has no backup.
    BackupGone,
    /// The server has a backup, and the device stores no key.
    NotStored,
    /// The device stores the key of another backup than the server's.
    Differs,
}

/// Changed for Dirac: the crypto store's custom value that keeps the key of a
/// backup version being created until the server's answer is stored.
const PENDING_BACKUP_KEY: &str = "dirac.pending_backup_key";

/// Changed for Dirac: the crypto store's custom value that notes the version
/// of a backup deleted from this device, see [`Backups::delete_as_planned()`]:
/// a [`DeletionMarker`] as JSON, or, as earlier versions wrote it, the bare
/// version.
const BACKUP_DELETED_HERE: &str = "dirac.backup_deleted_here";

/// Changed for Dirac: one deletion's pause, see [`BACKUP_DELETED_HERE`]. Each
/// deletion writes one with an ID of its own, so that two deletions of the
/// same version are told apart.
#[derive(Serialize, Deserialize)]
struct DeletionMarker {
    version: String,
    id: String,
}

impl DeletionMarker {
    /// A new deletion's pause of `version`.
    fn new(version: &str) -> Vec<u8> {
        let id = TransactionId::new().to_string();
        serde_json::to_vec(&Self { version: version.to_owned(), id })
            .expect("a deletion marker serializes")
    }

    /// The version a stored pause is about.
    fn version_of(stored: &[u8]) -> String {
        matrix_sdk_common::serde_helpers::from_json_slice::<Self>(stored)
            .map(|marker| marker.version)
            .unwrap_or_else(|_| String::from_utf8_lossy(stored).into_owned())
    }
}

/// Changed for Dirac: the version a deletion from this device pauses, if any.
async fn paused_version(olm_machine: &OlmMachine) -> Result<Option<String>, Error> {
    Ok(olm_machine
        .store()
        .get_custom_value(BACKUP_DELETED_HERE)
        .await?
        .map(|stored| DeletionMarker::version_of(&stored)))
}

/// Changed for Dirac: the homeserver's current key backup as one answer read
/// it, see [`Backups::deletion_plan()`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupToDelete {
    /// Its version.
    pub version: String,
    /// Its public key, unpadded base64, if its algorithm is one this device
    /// knows.
    pub public_key: Option<String>,
}

impl BackupToDelete {
    fn of(current: &get_latest_backup_info::v3::Response) -> Self {
        let public_key = match current.algorithm.deserialize_as::<RoomKeyBackupInfo>() {
            Ok(RoomKeyBackupInfo::MegolmBackupV1Curve25519AesSha2(data)) => {
                Some(data.public_key.to_base64())
            }
            _ => None,
        };
        Self { version: current.version.clone(), public_key }
    }
}

/// Changed for Dirac: what [`Backups::delete_as_planned()`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackupDeletion {
    /// The confirmed backup is deleted, or was gone already.
    Deleted,
    /// The homeserver's backup is another one than the user confirmed, or
    /// none: nothing was deleted. This is the one there is now.
    Changed(Option<BackupToDelete>),
    /// The confirmed backup's public key cannot be read, so that it cannot
    /// be told apart from another backup of the same version: nothing was
    /// deleted.
    KeyUnreadable,
}

/// An error that happened while we were attempting to enable key backups.
#[derive(Debug, thiserror::Error)]
pub enum EnableBackupError {
    /// The private decryption key we found does not match the public key for
    /// the enabled backup.
    #[error("The backup decryption key does not match the latest backup version")]
    InconsistentBackupDecryptionKey,

    /// A general error occurred while enabling key backup.
    #[error(transparent)]
    Error(Error),
}

impl<T: Into<Error>> From<T> for EnableBackupError {
    fn from(value: T) -> Self {
        Self::Error(value.into())
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod test {
    use std::{assert_matches, time::Duration};

    use matrix_sdk_base::crypto::{
        GossipRequest, GossippedSecret, SecretInfo,
        store::types::Changes,
        types::events::{
            olm_v1::{DecryptedSecretSendEvent, OlmV1Keys},
            secret_send::SecretSendContent,
        },
    };
    use matrix_sdk_test::async_test;
    #[cfg(feature = "experimental-push-secrets")]
    use ruma::{device_id, user_id};
    use serde_json::json;
    use vodozemac::Curve25519PublicKey;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    use super::*;
    use crate::test_utils::{logged_in_client, mocks::MatrixMockServer};

    fn room_key() -> ExportedRoomKey {
        let json = json!({
            "algorithm": "m.megolm.v1.aes-sha2",
            "room_id": "!DovneieKSTkdHKpIXy:morpheus.localhost",
            "sender_key": "DeHIg4gwhClxzFYcmNntPNF9YtsdZbmMy8+3kzCMXHA",
            "session_id": "gM8i47Xhu0q52xLfgUXzanCMpLinoyVyH7R58cBuVBU",
            "session_key": "AQAAAABvWMNZjKFtebYIePKieQguozuoLgzeY6wKcyJjLJcJtQgy1dPqTBD12U+XrYLrRHn\
                            lKmxoozlhFqJl456+9hlHCL+yq+6ScFuBHtJepnY1l2bdLb4T0JMDkNsNErkiLiLnD6yp3J\
                            DSjIhkdHxmup/huygrmroq6/L5TaThEoqvW4DPIuO14btKudsS34FF82pwjKS4p6Mlch+0e\
                            fHAblQV",
            "sender_claimed_keys":{},
            "forwarding_curve25519_key_chain":[]
        });

        serde_json::from_value(json)
            .expect("We should be able to deserialize our exported room key")
    }

    async fn backup_disabling_test_body(
        client: &Client,
        server: &MockServer,
        put_response: ResponseTemplate,
    ) {
        let _post_scope = Mock::given(method("POST"))
            .and(path("_matrix/client/unstable/room_keys/version"))
            .and(header("authorization", "Bearer 1234"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
              "version": "1"
            })))
            .expect(1)
            .named("POST for the backup creation")
            .mount_as_scoped(server)
            .await;

        let _put_scope = Mock::given(method("PUT"))
            .and(path("_matrix/client/unstable/room_keys/keys"))
            .and(header("authorization", "Bearer 1234"))
            .respond_with(put_response)
            .expect(1)
            .named("POST for the backup creation")
            .mount_as_scoped(server)
            .await;

        client
            .encryption()
            .backups()
            .create()
            .await
            .expect("We should be able to create a new backup");

        assert_eq!(client.encryption().backups().state(), BackupState::Enabled);

        client
            .encryption()
            .backups()
            .backup_room_keys()
            .await
            .expect_err("Backups should be disabled");

        assert_eq!(client.encryption().backups().state(), BackupState::Unknown);
    }

    #[async_test]
    async fn test_resuming_backups_when_keys_are_consistent_makes_backups_enabled() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        let backup_decryption_key = BackupDecryptionKey::new();

        let matching_public_key = derive_public_key_from(&backup_decryption_key);

        server
            .mock_room_keys_version()
            .exists_with_key(&matching_public_key.to_base64())
            .expect(1)
            .mount()
            .await;

        // Given there is a backup decryption key waiting in the secrets inbox,
        // which is consistent with the public key
        queue_backup_decryption_key_secret(client, &backup_decryption_key.to_base64()).await;

        // When we resume backups
        let res = backups.maybe_resume_backups().await;

        // Then no error is returned
        assert_matches!(res, Ok(_));

        // And the backup state is now enabled
        assert_eq!(backups.state(), BackupState::Enabled);
    }

    #[async_test]
    async fn test_decryption_key_is_the_one_this_device_holds() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        assert!(backups.decryption_key().await.unwrap().is_none());

        let backup_decryption_key = BackupDecryptionKey::new();
        let matching_public_key = derive_public_key_from(&backup_decryption_key);
        server
            .mock_room_keys_version()
            .exists_with_key(&matching_public_key.to_base64())
            .expect(1)
            .mount()
            .await;
        queue_backup_decryption_key_secret(client.clone(), &backup_decryption_key.to_base64())
            .await;
        backups.maybe_resume_backups().await.unwrap();

        let held = backups.decryption_key().await.unwrap().expect("the key is held now");
        assert_eq!(held.to_base64(), backup_decryption_key.to_base64());
    }

    #[async_test]
    async fn test_current_decryption_key_is_none_once_the_backup_is_off_or_replaced() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        assert!(backups.current_decryption_key().await.unwrap().is_none());

        let backup_decryption_key = BackupDecryptionKey::new();
        let matching_public_key = derive_public_key_from(&backup_decryption_key);
        server
            .mock_room_keys_version()
            .exists_with_key(&matching_public_key.to_base64())
            .expect(1)
            .mount()
            .await;
        queue_backup_decryption_key_secret(client.clone(), &backup_decryption_key.to_base64())
            .await;
        backups.maybe_resume_backups().await.unwrap();
        let current = backups.current_decryption_key().await.unwrap().expect("the backup's key");
        assert_eq!(current.to_base64(), backup_decryption_key.to_base64());

        // Another device made a new backup, which this one now backs up to
        // with its public key: the old private key is still in the store.
        let olm_machine = client.olm_machine().await;
        let backup_machine = olm_machine.as_ref().unwrap().backup_machine();
        let other = BackupDecryptionKey::new().megolm_v1_public_key();
        other.set_version("2".to_owned());
        backup_machine.enable_backup_v1(other).await.unwrap();
        drop(olm_machine);
        assert!(backups.decryption_key().await.unwrap().is_some());
        assert!(backups.current_decryption_key().await.unwrap().is_none());

        // Turned off: the old private key is still in the store.
        let olm_machine = client.olm_machine().await;
        olm_machine.as_ref().unwrap().backup_machine().disable_backup().await.unwrap();
        drop(olm_machine);
        assert!(backups.decryption_key().await.unwrap().is_some());
        assert!(backups.current_decryption_key().await.unwrap().is_none());
    }

    #[async_test]
    async fn test_confirmed_decryption_key_is_none_once_the_server_has_another_backup() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();

        let backup_decryption_key = BackupDecryptionKey::new();
        let matching_public_key = derive_public_key_from(&backup_decryption_key).to_base64();
        // Each state of the homeserver's backup is mounted for as long as it
        // lasts, however often it is asked: the backup's own tasks ask for it
        // as well, and with a set number of answers one of theirs could take
        // the answer meant for the question checked here (a 404 under load).
        // Resuming, then the first confirmation.
        let state = server
            .mock_room_keys_version()
            .exists_with_key(&matching_public_key)
            .mount_as_scoped()
            .await;
        queue_backup_decryption_key_secret(client.clone(), &backup_decryption_key.to_base64())
            .await;
        backups.maybe_resume_backups().await.unwrap();
        let confirmed = backups.confirmed_decryption_key().await.unwrap().expect("confirmed");
        assert_eq!(confirmed.to_base64(), backup_decryption_key.to_base64());
        drop(state);

        // Another device replaced the backup on the homeserver; this device
        // has not learned it, and still backs up to the old one.
        let other = derive_public_key_from(&BackupDecryptionKey::new()).to_base64();
        let state = server.mock_room_keys_version().exists_with_key(&other).mount_as_scoped().await;
        assert!(backups.current_decryption_key().await.unwrap().is_some());
        assert!(backups.confirmed_decryption_key().await.unwrap().is_none());
        drop(state);

        // Another device turned the backup off.
        let state = server.mock_room_keys_version().none().mount_as_scoped().await;
        assert!(backups.current_decryption_key().await.unwrap().is_some());
        assert!(backups.confirmed_decryption_key().await.unwrap().is_none());
        drop(state);

        // The homeserver could not be asked.
        let _state = server.mock_room_keys_version().error500().mount_as_scoped().await;
        assert!(backups.confirmed_decryption_key().await.is_err());
    }

    #[async_test]
    async fn test_resuming_backups_when_keys_are_inconsistent_has_no_effect() {
        // Note: this was written when we added new error-surfacing logic to
        // matrix_sdk::encryption::backups::Backups::maybe_enable_backups, and
        // this test checks that the previous behaviour is preserved: we ignore
        // inconsistent backup keys when resuming backups. This may not turn out
        // to be the correct behaviour, so this test may need updating if we
        // decide this condition should be handled differently.

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        let backup_decryption_key = BackupDecryptionKey::new();

        let non_matching_public_key = derive_public_key_from(&BackupDecryptionKey::new());

        server
            .mock_room_keys_version()
            .exists_with_key(&non_matching_public_key.to_base64())
            .expect(1)
            .mount()
            .await;

        // Given there is a backup decryption key waiting in the secrets inbox,
        // but it doesn't match the public backup key
        queue_backup_decryption_key_secret(client, &backup_decryption_key.to_base64()).await;

        // When we attempt to resume backups
        let res = backups.maybe_resume_backups().await;

        // Then no error is returned ...
        assert_matches!(res, Ok(_));

        // ... even though the backup setup failed because the decryption keys
        // were inconsistent
        assert_eq!(backups.state(), BackupState::Unknown);
    }

    #[async_test]
    async fn test_errors_when_resuming_backups_are_propagated() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();

        // Given an invalid backup decryption key is waiting in the secrets
        // inbox
        queue_backup_decryption_key_secret(client, "not valid base64").await;

        // When we attempt to resume backups
        let res = backups.maybe_resume_backups().await;

        // Then an error is returned
        assert_matches!(res, Err(Error::SerdeJson(_)));

        // And the backup state is unknown
        assert_eq!(backups.state(), BackupState::Unknown);
    }

    #[async_test]
    async fn test_backup_disabling_after_remote_deletion() {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        {
            let machine = client.olm_machine().await;
            machine
                .as_ref()
                .unwrap()
                .store()
                .import_exported_room_keys(vec![room_key()], |_, _| {})
                .await
                .expect("We should be able to import a room key");
        }

        backup_disabling_test_body(
            &client,
            &server,
            ResponseTemplate::new(404).set_body_json(json!({
                "errcode": "M_NOT_FOUND",
                "error": "Unknown backup version"
            })),
        )
        .await;

        backup_disabling_test_body(
            &client,
            &server,
            ResponseTemplate::new(403).set_body_json(json!({
                "current_version": "42",
                "errcode": "M_WRONG_ROOM_KEYS_VERSION",
                "error": "Wrong backup version."
            })),
        )
        .await;

        server.verify().await;
    }

    #[async_test]
    async fn test_when_a_backup_exists_then_fetch_exists_on_server_returns_true() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_keys_version().exists().expect(1).mount().await;

        let exists = client
            .encryption()
            .backups()
            .fetch_exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(exists, "We should deduce that a backup exists on the server");
    }

    #[async_test]
    async fn test_repeated_calls_to_fetch_exists_on_server_makes_repeated_requests() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        // Expect 2 requests to the server
        server.mock_room_keys_version().exists().expect(2).mount().await;

        let backups = client.encryption().backups();

        // Call fetch_exists_on_server twice
        backups.fetch_exists_on_server().await.unwrap();
        let exists = backups.fetch_exists_on_server().await.unwrap();

        assert!(exists, "We should deduce that a backup exists on the server");
    }

    #[async_test]
    async fn test_when_no_backup_exists_then_fetch_exists_on_server_returns_false() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_keys_version().none().expect(1).mount().await;

        let exists = client
            .encryption()
            .backups()
            .fetch_exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(!exists, "We should deduce that no backup exists on the server");
    }

    #[async_test]
    async fn test_when_server_returns_an_error_then_fetch_exists_on_server_returns_an_error() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        {
            let _scope =
                server.mock_room_keys_version().error429().expect(1).mount_as_scoped().await;

            client.encryption().backups().fetch_exists_on_server().await.expect_err(
                "If the /version endpoint returns a non 404 error we should throw an error",
            );
        }

        {
            let _scope =
                server.mock_room_keys_version().error404().expect(1).mount_as_scoped().await;

            client.encryption().backups().fetch_exists_on_server().await.expect_err(
                "If the /version endpoint returns a non-Matrix 404 error we should throw an error",
            );
        }
    }

    #[async_test]
    async fn test_when_a_backup_exists_then_exists_on_server_returns_true() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_keys_version().exists().expect(1).mount().await;

        let exists = client
            .encryption()
            .backups()
            .exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(exists, "We should deduce that a backup exists on the server");
    }

    #[async_test]
    async fn test_when_no_backup_exists_then_exists_on_server_returns_false() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_room_keys_version().none().expect(1).mount().await;

        let exists = client
            .encryption()
            .backups()
            .exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(!exists, "We should deduce that no backup exists on the server");
    }

    #[async_test]
    async fn test_when_server_returns_an_error_then_exists_on_server_returns_an_error() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        {
            let _scope =
                server.mock_room_keys_version().error429().expect(1).mount_as_scoped().await;

            client.encryption().backups().exists_on_server().await.expect_err(
                "If the /version endpoint returns a non 404 error we should throw an error",
            );
        }

        {
            let _scope =
                server.mock_room_keys_version().error404().expect(1).mount_as_scoped().await;

            client.encryption().backups().exists_on_server().await.expect_err(
                "If the /version endpoint returns a non-Matrix 404 error we should throw an error",
            );
        }
    }

    #[async_test]
    async fn test_repeated_calls_to_exists_on_server_do_not_make_additional_requests() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        // Create a mock stating that the request should only be made once
        server.mock_room_keys_version().exists().expect(1).mount().await;

        let backups = client.encryption().backups();

        // Call exists_on_server several times
        backups.exists_on_server().await.unwrap();
        backups.exists_on_server().await.unwrap();
        backups.exists_on_server().await.unwrap();

        let exists = backups
            .exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(exists, "We should deduce that a backup exists on the server");

        // We check expectations here, confirming that only one call was made
    }

    // Changed for Dirac: another question about the backup answers this one.
    #[async_test]
    async fn test_an_answer_about_the_backup_fills_the_exists_on_server_cache() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();

        {
            let _scope = server.mock_room_keys_version().exists().expect(1).mount_as_scoped().await;
            assert!(backups.deletion_plan().await.unwrap().is_some());
            assert!(backups.exists_on_server().await.unwrap());
        }

        // The latest answer counts, as after another device deleted it.
        server.mock_room_keys_version().none().expect(1).mount().await;
        assert!(backups.deletion_plan().await.unwrap().is_none());
        assert!(!backups.exists_on_server().await.unwrap());
    }

    #[async_test]
    async fn test_adding_a_backup_invalidates_exists_on_server_cache() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();

        {
            let _scope = server.mock_room_keys_version().none().expect(1).mount_as_scoped().await;

            // Call exists_on_server to fill the cache
            let exists = backups.exists_on_server().await.unwrap();
            assert!(!exists, "No backup exists at this point");
        }

        // Create a new backup. Should invalidate the cache
        server.mock_add_room_keys_version().ok().expect(1).mount().await;
        backups.create().await.expect("Failed to create a backup");

        server.mock_room_keys_version().exists().expect(1).mount().await;
        let exists = backups
            .exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(exists, "But now a backup does exist");
    }

    #[async_test]
    async fn test_removing_a_backup_invalidates_exists_on_server_cache() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();

        {
            let _scope = server.mock_room_keys_version().exists().expect(1).mount_as_scoped().await;

            // Call exists_on_server to fill the cache
            let exists = backups.exists_on_server().await.unwrap();
            assert!(exists, "A backup exists at this point");
        }

        // Delete the backup. Should invalidate the cache
        server.mock_delete_room_keys_version().ok().expect(1).mount().await;
        backups.delete_backup_from_server("1".to_owned()).await.expect("Failed to delete a backup");

        server.mock_room_keys_version().none().expect(1).mount().await;
        let exists = backups
            .exists_on_server()
            .await
            .expect("We should be able to check if backups exist on the server");

        assert!(!exists, "But now there is no backup");
    }

    #[async_test]
    async fn test_waiting_for_steady_state_resets_the_delay() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server.mock_add_room_keys_version().ok().expect(1).mount().await;

        client
            .encryption()
            .backups()
            .create()
            .await
            .expect("We should be able to create a new backup");

        let backups = client.encryption().backups();

        let old_duration =
            { client.inner.e2ee.backup_state.upload_delay.read().unwrap().to_owned() };

        let wait_for_steady_state =
            backups.wait_for_steady_state().with_delay(Duration::from_nanos(100));

        let mut progress_stream = wait_for_steady_state.subscribe_to_progress();

        let task = matrix_sdk_common::executor::spawn({
            let client = client.to_owned();
            async move {
                while let Some(state) = progress_stream.next().await {
                    let Ok(state) = state else {
                        panic!("Error while waiting for the upload state")
                    };

                    match state {
                        UploadState::Idle => (),
                        UploadState::Done => {
                            let current_delay = {
                                client
                                    .inner
                                    .e2ee
                                    .backup_state
                                    .upload_delay
                                    .read()
                                    .unwrap()
                                    .to_owned()
                            };

                            assert_ne!(current_delay, old_duration);
                            break;
                        }
                        _ => panic!("We should not have entered any other state"),
                    }
                }
            }
        });

        wait_for_steady_state.await.expect("We should be able to wait for the steady state");
        task.await.unwrap();

        let current_duration =
            { client.inner.e2ee.backup_state.upload_delay.read().unwrap().to_owned() };

        assert_eq!(old_duration, current_duration);
    }

    /// Given a private backup decryption key, return the matching public key
    /// for that backup
    fn derive_public_key_from(backup_decryption_key: &BackupDecryptionKey) -> Curve25519PublicKey {
        let backup_info = backup_decryption_key.to_backup_info();
        match backup_info {
            RoomKeyBackupInfo::MegolmBackupV1Curve25519AesSha2(megolm_v1_auth_data) => {
                megolm_v1_auth_data.public_key
            }
            RoomKeyBackupInfo::Other { .. } => {
                panic!("Unexpected backup info type")
            }
        }
    }

    /// Add a new secret to the secrets inbox of this client's OlmMachine
    /// containing the supplied backup decryption key.
    async fn queue_backup_decryption_key_secret(
        client: Client,
        secret_backup_decryption_key: &str,
    ) {
        let _guard = client.olm_machine().await;
        let machine = _guard.as_ref().unwrap();
        let transaction_id = TransactionId::new();
        let secret_info = SecretInfo::SecretRequest(SecretName::RecoveryKey);
        let user_id = machine.user_id().to_owned();

        let gossip_request = GossipRequest {
            request_recipient: machine.user_id().to_owned(),
            request_id: transaction_id.clone(),
            info: secret_info.clone(),
            sent_out: true,
        };

        let event = DecryptedSecretSendEvent {
            sender: user_id.clone(),
            recipient: user_id.clone(),
            keys: OlmV1Keys { ed25519: machine.identity_keys().ed25519 },
            recipient_keys: OlmV1Keys { ed25519: machine.identity_keys().ed25519 },
            sender_device_keys: None,
            content: SecretSendContent::new(
                transaction_id.to_owned(),
                secret_backup_decryption_key.to_owned(),
            ),
        };

        let gossipped_secret =
            GossippedSecret { secret_name: SecretName::RecoveryKey, gossip_request, event };

        let changes = Changes { secrets: vec![gossipped_secret.into()], ..Default::default() };

        machine
            .store()
            .save_changes(changes)
            .await
            .expect("We should be able to import a room key");
    }

    #[async_test]
    #[cfg(feature = "experimental-push-secrets")]
    async fn test_push_secret_on_create() {
        let server = MatrixMockServer::new().await;
        server.mock_add_room_keys_version().ok().mount().await;
        server.mock_crypto_endpoints_preset().await;

        // Set up two devices for the test user
        let client = server
            .client_builder_for_crypto_end_to_end(
                user_id!("@example:localhost"),
                device_id!("DEVICEID"),
            )
            .build()
            .await;
        let _other_client = server
            .set_up_new_device_for_encryption(&client, device_id!("OTHERDEVICEID"), vec![])
            .await;

        // both devices are cross-signed
        client.encryption().bootstrap_cross_signing(None).await.unwrap();
        let other_device = client
            .encryption()
            .get_device(user_id!("@example:localhost"), device_id!("OTHERDEVICEID"))
            .await
            .unwrap()
            .unwrap();
        other_device.verify().await.unwrap();
        client.encryption().request_user_identity(user_id!("@example:localhost")).await.unwrap();

        // We create a new backup on one device
        client
            .encryption()
            .backups()
            .create()
            .await
            .expect("We should be able to create a new backup");

        // which should result in pushing the key to our other device (i.e. a
        // to-device event should be sent)
        let (_guard, to_device) =
            server.mock_capture_put_to_device(client.user_id().unwrap()).await;
        client.send_outgoing_requests().await.unwrap();
        to_device.await;
    }

    /// Changed for Dirac: deleting the backup looks at recovery again once
    /// the homeserver deleted it, after it let go of the `OlmMachine` lock:
    /// with recovery set up, that look reads the machine again, which would
    /// queue behind a writer that came meanwhile (a regenerated machine),
    /// itself waiting for the deletion's read; neither would go on.
    #[async_test]
    async fn test_deleting_the_backup_does_not_block_a_new_machine() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        let key = BackupDecryptionKey::new();
        let public_key = derive_public_key_from(&key).to_base64();

        server.mock_room_keys_version().exists_with_key(&public_key).mount().await;
        assert!(backups.maybe_enable_backups(&key.to_base64()).await.unwrap());
        // Recovery is set up: looking at it reads the machine.
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(r"account_data/m\.secret_storage\.default_key$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "key": "recovery" })))
            .mount(server.server())
            .await;
        let plan = backups.deletion_plan().await.unwrap().expect("a backup to delete");

        // The homeserver answers the deletion late.
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex(r"room_keys/version/1$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({}))
                    .set_delay(Duration::from_secs(2)),
            )
            .mount(server.server())
            .await;
        let deleting = client.clone();
        let delete =
            tokio::spawn(
                async move { deleting.encryption().backups().delete_as_planned(&plan).await },
            );
        let asked = async {
            let deleted = || async {
                let requests = server.server().received_requests().await.unwrap_or_default();
                requests.iter().any(|r| r.method == wiremock::http::Method::DELETE)
            };
            while !deleted().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), asked)
            .await
            .expect("the backup was never deleted");

        let regenerating = client.clone();
        let regenerate =
            tokio::spawn(async move { regenerating.base_client().regenerate_olm(None).await });
        tokio::time::sleep(Duration::from_millis(200)).await;

        let deleted = tokio::time::timeout(Duration::from_secs(10), delete)
            .await
            .expect("the deletion waits behind the new machine, which waits for it");
        assert_matches!(deleted.unwrap(), Ok(BackupDeletion::Deleted));
        tokio::time::timeout(Duration::from_secs(10), regenerate)
            .await
            .expect("the new machine was never put in place")
            .unwrap()
            .unwrap();
    }

    /// Changed for Dirac: enabling backups again with the backup that is
    /// already enabled reads the `OlmMachine` lock once. A second read
    /// would queue behind a writer that came meanwhile (a regenerated
    /// machine), which waits for the first read: neither would go on, and
    /// every later reader of the machine, a key export among them, would
    /// wait for good.
    #[async_test]
    async fn test_enabling_the_enabled_backup_again_does_not_block_a_new_machine() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let backups = client.encryption().backups();
        let key = BackupDecryptionKey::new();
        let public_key = derive_public_key_from(&key).to_base64();

        server.mock_room_keys_version().exists_with_key(&public_key).up_to_n_times(1).mount().await;
        assert!(backups.maybe_enable_backups(&key.to_base64()).await.unwrap());
        assert!(backups.are_enabled().await);

        // The second look at the server's backup is answered late, while the
        // first read of the machine is held.
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/room_keys/version"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({
                        "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                        "auth_data": { "public_key": public_key, "signatures": {} },
                        "count": 42,
                        "etag": "anopaquestring",
                        "version": "1",
                    }))
                    .set_delay(Duration::from_secs(3)),
            )
            .mount(server.server())
            .await;

        let enabling = client.clone();
        let enable = tokio::spawn(async move {
            enabling.encryption().backups().maybe_enable_backups(&key.to_base64()).await
        });
        let asked = async {
            let looked_up = || async {
                let requests = server.server().received_requests().await.unwrap_or_default();
                requests.iter().filter(|r| r.url.path().ends_with("room_keys/version")).count()
            };
            while looked_up().await < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), asked)
            .await
            .expect("the backup was never looked up again");

        let regenerating = client.clone();
        let regenerate =
            tokio::spawn(async move { regenerating.base_client().regenerate_olm(None).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!regenerate.is_finished(), "the new machine did not wait for the first read");
        assert!(!enable.is_finished(), "the backup was looked up too early for this test");

        let enabled = tokio::time::timeout(Duration::from_secs(10), enable)
            .await
            .expect("enabling the backup waits behind the new machine, which waits for it");
        assert!(enabled.unwrap().unwrap());
        tokio::time::timeout(Duration::from_secs(10), regenerate)
            .await
            .expect("the new machine was never put in place")
            .unwrap()
            .unwrap();

        // Readers after the writer go on too.
        let encryption = client.encryption();
        let export = encryption
            .export_room_keys_to_string_with(|_salt, _rounds| async { Ok(vec![7; 64]) }, |_| true);
        tokio::time::timeout(Duration::from_secs(10), export)
            .await
            .expect("an export after the new machine waits")
            .unwrap();
    }

    /// Changed for Dirac: a key backup this device holds the key of, which
    /// the account's identity has not signed, is signed by the identity once
    /// this device holds the identity's private master key, and is trusted
    /// for that signature; one signed already is left alone, and so is one
    /// whose homeserver does not keep the signature, so that it is not sent
    /// again at every look.
    #[async_test]
    async fn test_the_identity_signs_a_backup_it_had_not_signed() {
        use std::sync::{Arc, Mutex};

        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let me = ruma::user_id!("@example:localhost");
        let client = server
            .client_builder_for_crypto_end_to_end(me, ruma::device_id!("DEVICEID"))
            .build()
            .await;
        let backups = client.encryption().backups();
        let key = BackupDecryptionKey::new();
        let public_key = derive_public_key_from(&key).to_base64();

        // The homeserver's backup, as the last update left it, signed by a
        // device that is gone.
        let auth_data = Arc::new(Mutex::new(json!({
            "public_key": public_key,
            "signatures": { me: { "ed25519:GONEDEVICE": "c2lnbmVkIGJ5IGEgZ29uZSBkZXZpY2U" } },
        })));
        let keeps = Arc::new(std::sync::atomic::AtomicBool::new(true));
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/room_keys/version"))
            .respond_with({
                let auth_data = auth_data.clone();
                move |_: &wiremock::Request| {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                        "auth_data": *auth_data.lock().unwrap(),
                        "count": 1,
                        "etag": "1",
                        "version": "1",
                    }))
                }
            })
            .mount(server.server())
            .await;
        Mock::given(method("PUT"))
            .and(path("/_matrix/client/v3/room_keys/version/1"))
            .respond_with({
                let auth_data = auth_data.clone();
                let keeps = keeps.clone();
                move |request: &wiremock::Request| {
                    let body: serde_json::Value = request.body_json().unwrap();
                    if keeps.load(std::sync::atomic::Ordering::SeqCst) {
                        *auth_data.lock().unwrap() = body["auth_data"].clone();
                    }
                    ResponseTemplate::new(200).set_body_json(json!({}))
                }
            })
            .mount(server.server())
            .await;
        let updates = || async {
            let requests = server.server().received_requests().await.unwrap_or_default();
            requests.iter().filter(|r| r.method == wiremock::http::Method::PUT).count()
        };
        assert!(backups.maybe_enable_backups(&key.to_base64()).await.unwrap());

        // Without the identity's private master key, nothing is signed.
        assert!(!backups.sign_current_with_identity().await.unwrap());
        assert_eq!(updates().await, 0);
        let current = backups.current_backup().await.unwrap().unwrap();
        assert!(!current.trusted && !current.signed_by_identity, "{current:?}");

        client.encryption().bootstrap_cross_signing(None).await.unwrap();
        client.encryption().request_user_identity(me).await.unwrap();
        assert!(backups.sign_current_with_identity().await.unwrap());
        assert_eq!(updates().await, 1);
        let master = client
            .encryption()
            .cross_signing_status()
            .await
            .map(|status| status.has_master)
            .unwrap_or_default();
        assert!(master);
        let signed = auth_data.lock().unwrap().clone();
        assert_eq!(signed["public_key"], json!(public_key));
        assert!(
            signed["signatures"][me.as_str()]["ed25519:GONEDEVICE"].is_string(),
            "the signatures it had are kept: {signed}"
        );
        let identity = client.encryption().get_user_identity(me).await.unwrap().unwrap();
        let master_key_id =
            format!("ed25519:{}", identity.master_key().get_first_key().unwrap().to_base64());
        assert!(
            signed["signatures"][me.as_str()][&master_key_id].is_string(),
            "signed by the master key {master_key_id}: {signed}"
        );
        // Signed by the identity, the backup is trusted, and not signed again.
        auth_data.lock().unwrap()["signatures"][me.as_str()]
            .as_object_mut()
            .unwrap()
            .retain(|id, _| id == &master_key_id || id == "ed25519:GONEDEVICE");
        let current = backups.current_backup().await.unwrap().unwrap();
        assert!(current.trusted && current.signed_by_identity, "{current:?}");
        assert!(!backups.sign_current_with_identity().await.unwrap());
        assert_eq!(updates().await, 1);

        // A homeserver that answers the update but does not keep the
        // signature: none is counted as made, so that nobody looks at the
        // backup again at once for it.
        auth_data.lock().unwrap()["signatures"][me.as_str()]
            .as_object_mut()
            .unwrap()
            .remove(&master_key_id);
        keeps.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!backups.sign_current_with_identity().await.unwrap());
        assert_eq!(updates().await, 2);
    }

    /// Changed for Dirac: for the refusals of
    /// [`Backups::sign_current_with_identity()`]: a homeserver whose current
    /// key backup is the auth data in the returned cell, kept as the last
    /// update left it, and a client of `@example:localhost` that holds the
    /// backup key of it and the private keys of its identity.
    async fn signing_fixture()
    -> (MatrixMockServer, Client, String, std::sync::Arc<std::sync::Mutex<serde_json::Value>>) {
        use std::sync::{Arc, Mutex};

        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let me = ruma::user_id!("@example:localhost");
        let client = server
            .client_builder_for_crypto_end_to_end(me, ruma::device_id!("DEVICEID"))
            .build()
            .await;
        let key = BackupDecryptionKey::new();
        let public_key = derive_public_key_from(&key).to_base64();
        let auth_data = Arc::new(Mutex::new(json!({ "public_key": public_key, "signatures": {} })));
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/room_keys/version"))
            .respond_with({
                let auth_data = auth_data.clone();
                move |_: &wiremock::Request| {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                        "auth_data": *auth_data.lock().unwrap(),
                        "count": 1,
                        "etag": "1",
                        "version": "1",
                    }))
                }
            })
            .mount(server.server())
            .await;
        Mock::given(method("PUT"))
            .and(path("/_matrix/client/v3/room_keys/version/1"))
            .respond_with({
                let auth_data = auth_data.clone();
                move |request: &wiremock::Request| {
                    let body: serde_json::Value = request.body_json().unwrap();
                    *auth_data.lock().unwrap() = body["auth_data"].clone();
                    ResponseTemplate::new(200).set_body_json(json!({}))
                }
            })
            .mount(server.server())
            .await;
        client.encryption().bootstrap_cross_signing(None).await.unwrap();
        client.encryption().request_user_identity(me).await.unwrap();
        assert!(
            client.encryption().backups().maybe_enable_backups(&key.to_base64()).await.unwrap()
        );
        (server, client, public_key, auth_data)
    }

    /// Changed for Dirac: how many updates of a backup version the
    /// homeserver of a [`signing_fixture()`] was sent.
    async fn backup_updates(server: &MatrixMockServer) -> usize {
        let requests = server.server().received_requests().await.unwrap_or_default();
        requests.iter().filter(|r| r.method == wiremock::http::Method::PUT).count()
    }

    /// Changed for Dirac: the identity never signs a backup whose key is not
    /// the one this device holds, as one the homeserver made with a key of
    /// its own: every device of the account would trust it.
    #[async_test]
    async fn test_the_identity_signs_no_backup_of_another_key() {
        let (server, client, _, auth_data) = signing_fixture().await;
        let backups = client.encryption().backups();
        let other = derive_public_key_from(&BackupDecryptionKey::new()).to_base64();
        auth_data.lock().unwrap()["public_key"] = json!(other);

        assert!(!backups.sign_current_with_identity().await.unwrap());
        assert_eq!(backup_updates(&server).await, 0);
        assert!(!backups.current_backup().await.unwrap().unwrap().trusted);
    }

    /// Changed for Dirac: a signature of the identity that is there but does
    /// not verify is not replaced by a good one: the auth data it covers may
    /// not be what the identity signed.
    #[async_test]
    async fn test_the_identity_does_not_sign_over_a_signature_of_its_own_that_fails() {
        let (server, client, _, auth_data) = signing_fixture().await;
        let me = ruma::user_id!("@example:localhost");
        let identity = client.encryption().get_user_identity(me).await.unwrap().unwrap();
        let master_key_id =
            format!("ed25519:{}", identity.master_key().get_first_key().unwrap().to_base64());
        auth_data.lock().unwrap()["signatures"] =
            json!({ me.as_str(): { master_key_id.clone(): "A".repeat(86) } });

        assert!(!client.encryption().backups().sign_current_with_identity().await.unwrap());
        assert_eq!(backup_updates(&server).await, 0);
        assert_eq!(
            auth_data.lock().unwrap()["signatures"][me.as_str()][&master_key_id],
            json!("A".repeat(86))
        );
    }

    /// Changed for Dirac: a master key this device kept from an identity the
    /// account no longer has signs nothing: its signature would vouch for
    /// the backup to no device.
    #[async_test]
    async fn test_a_master_key_of_a_replaced_identity_signs_nothing() {
        let (server, client, _, _) = signing_fixture().await;
        let me = ruma::user_id!("@example:localhost");
        let kept = client
            .olm_machine_for_testing()
            .await
            .as_ref()
            .unwrap()
            .export_cross_signing_keys()
            .await
            .unwrap()
            .and_then(|keys| keys.master_key.clone())
            .expect("the private master key");

        // Another device gives the account a new identity, which this
        // device's store takes as the account's.
        let other = server
            .set_up_new_device_for_encryption(&client, ruma::device_id!("OTHER"), vec![])
            .await;
        other.encryption().bootstrap_cross_signing(None).await.unwrap();
        let replacement = other
            .olm_machine_for_testing()
            .await
            .as_ref()
            .unwrap()
            .store()
            .get_user_identity(me)
            .await
            .unwrap()
            .expect("the new identity");
        client
            .olm_machine_for_testing()
            .await
            .as_ref()
            .unwrap()
            .store()
            .save_changes(Changes {
                identities: matrix_sdk_base::crypto::store::types::IdentityChanges {
                    changed: vec![replacement],
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .unwrap();
        let held = client
            .olm_machine_for_testing()
            .await
            .as_ref()
            .unwrap()
            .export_cross_signing_keys()
            .await
            .unwrap()
            .and_then(|keys| keys.master_key.clone());
        assert_eq!(held, Some(kept), "this device still holds the replaced identity's master key");
        let current = client.encryption().get_user_identity(me).await.unwrap().unwrap();
        let other_master = other.encryption().get_user_identity(me).await.unwrap().unwrap();
        assert_eq!(current.master_key(), other_master.master_key());

        assert!(!client.encryption().backups().sign_current_with_identity().await.unwrap());
        assert_eq!(backup_updates(&server).await, 0);
    }
}
