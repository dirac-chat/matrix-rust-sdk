// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2021 The Matrix.org Foundation C.I.C.
// Copyright 2021 Damir Jelić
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

#![doc = include_str!("../docs/encryption.md")]
#![cfg_attr(target_family = "wasm", allow(unused_imports))]

#[cfg(feature = "experimental-send-custom-to-device")]
use std::{collections::BTreeSet, ops::Deref};
use std::{
    collections::{BTreeMap, HashSet},
    io::{Cursor, Read},
    iter, mem,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

#[cfg(feature = "experimental-send-custom-to-device")]
use as_variant::as_variant;
use eyeball::{SharedObservable, Subscriber};
use futures_core::Stream;
use futures_util::{
    future::try_join,
    stream::{self, StreamExt},
};
#[cfg(feature = "experimental-send-custom-to-device")]
use matrix_sdk_base::crypto::CollectStrategy;
use matrix_sdk_base::{
    StateStoreDataKey, StateStoreDataValue,
    cross_process_lock::{AcquireCrossProcessLockFn, CrossProcessLock, CrossProcessLockError},
    crypto::{
        CrossSigningBootstrapRequests, OlmMachine, UncommittedCrossSigningReset,
        secret_storage::SecretStorageKey,
        store::{
            LockableCryptoStore, SecretImportError,
            types::{RoomKeyBundleInfo, RoomKeyInfo},
        },
        types::{
            SecretsBundle, SignedKey,
            requests::{
                OutgoingRequest, OutgoingVerificationRequest, RoomMessageRequest, ToDeviceRequest,
            },
        },
    },
    sleep::sleep,
    timeout::timeout,
};
use matrix_sdk_common::{executor::spawn, locks::Mutex as StdMutex};
use ruma::{
    DeviceId, MilliSecondsSinceUnixEpoch, OwnedDeviceId, OwnedUserId, RoomId, TransactionId,
    UserId,
    api::{
        client::{
            keys::{get_keys, upload_keys, upload_signing_keys},
            message::send_message_event,
            to_device::send_event_to_device::v3::{
                Request as RumaToDeviceRequest, Response as ToDeviceResponse,
            },
            uiaa::{
                AuthData, AuthType, OAuth as OAuthData, OAuthParams, Password, UiaaInfo,
                UserIdentifier,
            },
        },
        error::{ErrorBody, StandardErrorBody},
    },
    assign,
    events::{
        AnyMessageLikeEvent, AnySyncMessageLikeEvent, MessageLikeEvent, SyncMessageLikeEvent,
        room::{
            MediaSource, ThumbnailInfo,
            member::{MembershipChange, OriginalSyncRoomMemberEvent},
            message::MessageType,
        },
    },
};
#[cfg(feature = "experimental-send-custom-to-device")]
use ruma::{
    events::{AnyToDeviceEventContent, ToDeviceEventType},
    serde::Raw,
    to_device::DeviceIdOrAllDevices,
};
use serde::{Deserialize, de::Error as _};
use tasks::BundleReceiverTask;
use tokio::sync::{Mutex, OwnedMutexGuard, RwLock, RwLockReadGuard};
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tracing::{Instrument, Span, debug, error, info, instrument, warn};
use url::Url;
use vodozemac::Curve25519PublicKey;

use self::{
    backups::{Backups, types::BackupClientState},
    futures::UploadEncryptedFile,
    identities::{Device, DeviceUpdates, IdentityUpdates, UserDevices, UserIdentity},
    recovery::{Recovery, RecoveryState},
    secret_storage::SecretStorage,
    tasks::{BackupDownloadTask, BackupUploadingTask, ClientTasks, share_setup_task},
    verification::{SasVerification, Verification, VerificationRequest},
};
use crate::{
    Client, Error, HttpError, Result, Room, RoomMemberships, RoomState, TransmissionProgress,
    attachment::Thumbnail,
    client::{ClientInner, WeakClient},
    cross_process_lock::CrossProcessLockGuard,
    error::HttpResult,
};

pub mod backups;
pub mod dehydrated_devices;
pub mod futures;
pub mod identities;
pub mod recovery;
pub mod secret_storage;
pub(crate) mod tasks;
pub mod verification;

use matrix_sdk_base::crypto::OlmMachineBuilder;
pub use matrix_sdk_base::crypto::{
    CrossSigningStatus, CryptoStoreError, DecryptorError, EventError, KeyExportError, LocalTrust,
    MediaEncryptionInfo, MegolmError, OlmError, RoomKeyImportResult, SessionCreationError,
    SignatureError, VERSION,
    olm::{
        SessionCreationError as MegolmSessionCreationError,
        SessionExportError as OlmSessionExportError,
    },
    vodozemac,
};
use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;

#[cfg(feature = "experimental-send-custom-to-device")]
use crate::config::RequestConfig;
pub use crate::error::RoomKeyImportError;

/// Error type describing failures that can happen while exporting a
/// [`SecretsBundle`] from a SQLite store.
#[cfg(feature = "sqlite")]
#[derive(Debug, thiserror::Error)]
pub enum BundleExportError {
    /// The SQLite store couldn't be opened.
    #[error(transparent)]
    OpenStoreError(#[from] matrix_sdk_sqlite::OpenStoreError),
    /// Data from the SQLite store couldn't be exported.
    #[error(transparent)]
    StoreError(#[from] CryptoStoreError),
    /// The store doesn't contain a secrets bundle or it couldn't be read from
    /// the store.
    #[error(transparent)]
    SecretExport(#[from] matrix_sdk_base::crypto::store::SecretsBundleExportError),
}

/// Error type describing failures that can happen while importing a
/// [`SecretsBundle`].
#[derive(Debug, thiserror::Error)]
pub enum BundleImportError {
    /// The bundle couldn't be imported.
    #[error(transparent)]
    SecretImport(#[from] SecretImportError),
    /// The cross-signed device keys couldn't been uploaded.
    #[error(transparent)]
    DeviceKeys(#[from] Error),
}

/// Attempt to export a [`SecretsBundle`] from a crypto store.
///
/// This method can be used to retrieve a [`SecretsBundle`] from an existing
/// `matrix-sdk`-based client in order to import the [`SecretsBundle`] in
/// another [`Client`] instance.
///
/// This can be useful for migration purposes or to allow existing client
/// instances create new ones that will be fully verified.
#[cfg(feature = "sqlite")]
pub async fn export_secrets_bundle_from_store(
    database_path: impl AsRef<Path>,
    passphrase: Option<&str>,
) -> std::result::Result<Option<(OwnedUserId, SecretsBundle)>, BundleExportError> {
    use matrix_sdk_base::crypto::store::CryptoStore;

    let store = matrix_sdk_sqlite::SqliteCryptoStore::open(database_path, passphrase).await?;
    let account =
        store.load_account().await.map_err(|e| BundleExportError::StoreError(e.into()))?;

    if let Some(account) = account {
        let machine = OlmMachineBuilder::new(&account.user_id, &account.device_id)
            .with_crypto_store(store)
            .build()
            .await
            .map_err(BundleExportError::StoreError)?;

        let bundle = machine.store().export_secrets_bundle().await?;

        Ok(Some((account.user_id.to_owned(), bundle)))
    } else {
        Ok(None)
    }
}

/// All the data related to the encryption state.
pub(crate) struct EncryptionData {
    /// Background tasks related to encryption (key backup, initialization
    /// tasks, etc.).
    pub tasks: StdMutex<ClientTasks>,

    /// End-to-end encryption settings.
    pub encryption_settings: EncryptionSettings,

    /// All state related to key backup.
    pub backup_state: BackupClientState,

    /// All state related to secret storage recovery.
    pub recovery_state: SharedObservable<RecoveryState>,

    /// State for the dehydrated-devices manager (event channel, scheduled
    /// rotation task).
    pub dehydrated_devices_state: dehydrated_devices::DehydratedDevicesState,

    /// Changed for Dirac: the key of the change of recovery key in progress,
    /// see [`Recovery::stage_key()`]; held in memory only, so that the change
    /// can be checked before it is confirmed.
    ///
    /// [`Recovery::stage_key()`]: recovery::Recovery::stage_key
    pub staged_recovery_key: StdMutex<Option<SecretStorageKey>>,

    /// Changed for Dirac: the identities our resets replaced.
    ///
    /// A `/keys/query` response without our own identity is processed under a
    /// read lock; one with it, and the commit of a reset, under a write lock,
    /// see [`Client::keys_query()`].
    pub cross_signing_resets: RwLock<CrossSigningResets>,

    /// Changed for Dirac: the identity resets under way on this device, see
    /// [`ResetActivity`].
    pub reset_activity: Arc<ResetActivity>,
    /// Changed for Dirac: the longest wait before the secrets we miss are
    /// asked for again, see `Encryption::request_secrets_once_verified()`;
    /// tests shorten it.
    pub secrets_retry_cap: StdMutex<Duration>,
}

/// Changed for Dirac: the identity resets under way on this device, and the
/// uploads of their keys, see [`Client::keys_query()`]. They don't outlive
/// the app, so they are kept in memory.
#[derive(Debug, Default)]
pub(crate) struct ResetActivity {
    /// Resets started and neither committed nor given up.
    open: AtomicU32,
    /// Uploads of new cross-signing keys waiting for their answer.
    uploading: AtomicU32,
    /// Changes whenever an upload starts or ends, and whenever a query
    /// commits a reset.
    uploads: AtomicU64,
    /// The number of `/keys/query` requests sent, see
    /// [`ResetActivity::next_query()`].
    queries: AtomicU64,
    /// The master key of a pending reset a response served while we had
    /// another identity, and the number of the last query sent then: only
    /// an answer to a later query commits it, see [`Client::keys_query()`].
    confirming: StdMutex<Option<(String, u64)>>,
    /// Held while a reset is started or its keys uploaded: one at a time, so
    /// that a reset replaces only the identity the homeserver had before it
    /// started, see [`UncommittedCrossSigningReset::save_pending()`].
    serial: Arc<Mutex<()>>,
    /// The number of the latest reset started: a reset waiting for the user
    /// is superseded by a newer one.
    generation: AtomicU64,
}

impl ResetActivity {
    /// Wait until no other reset on this device is being started or
    /// uploading its keys, see [`CrossSigningResetHandle::auth()`].
    async fn take_turn(&self) -> OwnedMutexGuard<()> {
        self.serial.clone().lock_owned().await
    }

    /// Number a reset that starts, superseding the earlier ones.
    fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Whether the reset with the given number is the latest one started.
    fn is_latest(&self, generation: u64) -> bool {
        self.generation.load(Ordering::SeqCst) == generation
    }

    /// Note that a reset is under way until the returned guard is dropped.
    fn open(self: &Arc<Self>) -> ResetGuard {
        self.open.fetch_add(1, Ordering::SeqCst);
        ResetGuard { activity: self.clone(), upload: false }
    }

    /// Note that keys of a reset are being uploaded until the returned guard
    /// is dropped.
    fn upload(self: &Arc<Self>) -> ResetGuard {
        self.uploading.fetch_add(1, Ordering::SeqCst);
        self.uploads.fetch_add(1, Ordering::SeqCst);
        ResetGuard { activity: self.clone(), upload: true }
    }

    /// A mark to compare with [`ResetActivity::upload_overlapped()`] later.
    fn mark(&self) -> u64 {
        self.uploads.load(Ordering::SeqCst)
    }

    /// Whether an upload was under way at any time since the given mark, or a
    /// query committed a reset since: the homeserver may have answered a
    /// request sent since from before or after the new keys.
    fn upload_overlapped(&self, mark: u64) -> bool {
        self.uploading.load(Ordering::SeqCst) > 0 || self.uploads.load(Ordering::SeqCst) != mark
    }

    fn is_open(&self) -> bool {
        self.open.load(Ordering::SeqCst) > 0
    }

    /// Number a `/keys/query` request about to be sent.
    fn next_query(&self) -> u64 {
        self.queries.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Note that a response served the identity of the pending reset with the
    /// given master key while we had another one: an answer to a query sent
    /// from now on settles it.
    fn confirm(&self, master_key: String) {
        let sent = self.queries.load(Ordering::SeqCst);
        *self.confirming.lock() = Some((master_key, sent));
    }

    /// Whether the query with the given number was sent after a response
    /// served the identity of the pending reset with the given master key
    /// while we had another one, see [`ResetActivity::confirm()`].
    fn confirms(&self, master_key: &str, query: u64) -> bool {
        self.confirming
            .lock()
            .as_ref()
            .is_some_and(|(key, sent)| key == master_key && query > *sent)
    }

    /// Note that a query committed a reset: a response to a request sent
    /// before then is outdated, see [`ResetActivity::upload_overlapped()`].
    fn committed(&self) {
        *self.confirming.lock() = None;
        self.uploads.fetch_add(1, Ordering::SeqCst);
    }
}

/// Changed for Dirac: a reset under way, or an upload of its keys, until
/// dropped, see [`ResetActivity`].
#[derive(Debug)]
pub(crate) struct ResetGuard {
    activity: Arc<ResetActivity>,
    upload: bool,
}

impl Drop for ResetGuard {
    fn drop(&mut self) {
        if self.upload {
            self.activity.uploading.fetch_sub(1, Ordering::SeqCst);
            self.activity.uploads.fetch_add(1, Ordering::SeqCst);
        } else {
            self.activity.open.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Changed for Dirac: the crypto store's custom value that holds
/// [`CrossSigningResets::replaced_master_keys`].
const REPLACED_MASTER_KEYS: &str = "dirac.replaced_master_keys";

/// Changed for Dirac: the master keys of the identities our resets replaced,
/// once we heard the homeserver accept their new keys, see
/// [`Encryption::commit_reset()`] and [`Client::keys_query()`].
/// They are kept in the crypto store: a replaced identity never comes back,
/// and a homeserver may serve it for a while after a reset, also after a
/// restart.
#[derive(Debug, Default)]
pub(crate) struct CrossSigningResets {
    /// Whether `replaced_master_keys` was read from the store.
    loaded: bool,
    /// The master keys, unpadded base64.
    replaced_master_keys: Vec<String>,
}

impl CrossSigningResets {
    /// Read the replaced master keys from the store, once.
    async fn load(&mut self, olm: &OlmMachine) -> Result<(), CryptoStoreError> {
        if !self.loaded {
            if let Some(value) = olm.store().get_custom_value(REPLACED_MASTER_KEYS).await? {
                self.replaced_master_keys = serde_json::from_slice(&value)?;
            }
            self.loaded = true;
        }

        Ok(())
    }

    /// Note that a reset replaced the identity with the given master key, in
    /// the store before anything else learns of the new identity, whose
    /// master key is `new`. A reset committed a second time, after an exit
    /// between the two writes of a commit or after a query committed it
    /// first, finds its own identity in place: that one is not replaced.
    async fn add(
        &mut self,
        olm: &OlmMachine,
        replaced: Option<String>,
        new: Option<&str>,
    ) -> Result<(), CryptoStoreError> {
        self.load(olm).await?;

        if let Some(replaced) = replaced
            && Some(replaced.as_str()) != new
            && !self.replaced_master_keys.contains(&replaced)
        {
            self.replaced_master_keys.push(replaced);
            let value = serde_json::to_vec(&self.replaced_master_keys)?;
            olm.store().set_custom_value(REPLACED_MASTER_KEYS, value).await?;
        }

        Ok(())
    }

    /// Does the given master key in a `/keys/query` response belong to an
    /// identity a reset replaced?
    fn replaced(&self, master_key: &[String]) -> bool {
        master_key.iter().any(|key| self.replaced_master_keys.contains(key))
    }
}

/// Changed for Dirac: the other member of a joined room whose only active
/// members are the user and them, see
/// [`Encryption::receive_room_verification_event()`].
async fn direct_chat_partner(room: &Room) -> Result<Option<OwnedUserId>> {
    if room.state() != RoomState::Joined || room.active_members_count() > 2 {
        return Ok(None);
    }
    let own = room.own_user_id();
    let members = room.members(RoomMemberships::ACTIVE).await?;
    let mut others = members.iter().map(|member| member.user_id()).filter(|id| *id != own);
    Ok(match (others.next(), others.next()) {
        (Some(other), None) => Some(other.to_owned()),
        _ => None,
    })
}

/// Changed for Dirac: whether the homeserver answered that it didn't accept a
/// request: a 4xx answer. Without an answer, or with a server error, it may
/// have accepted it.
fn is_refusal(error: &HttpError) -> bool {
    error.as_client_api_error().is_some_and(|error| error.status_code.is_client_error())
}

/// Changed for Dirac: whether a refusal is for good: not a rate limit, a
/// timeout or a lost login, after which the same request may still go
/// through.
fn is_final_refusal(error: &HttpError) -> bool {
    is_refusal(error)
        && !error
            .as_client_api_error()
            .is_some_and(|error| matches!(error.status_code.as_u16(), 401 | 408 | 429))
}

/// Changed for Dirac: whether a `/keys/query` response serves our identity
/// with exactly the keys of a pending reset: the master and self-signing
/// keys, and the user-signing key if it is served, each with the owner,
/// usage and key the reset made. Signatures aside, which the homeserver
/// adds to. A response that names the new master key among other keys, or
/// with other subkeys, does not.
fn serves_reset(
    response: &get_keys::v3::Response,
    user_id: &UserId,
    pending: &UncommittedCrossSigningReset,
) -> bool {
    fn same<T: serde::Serialize>(
        served: &ruma::serde::Raw<ruma::encryption::CrossSigningKey>,
        made: &T,
    ) -> bool {
        let (Ok(served), Ok(made)) =
            (served.deserialize_as::<serde_json::Value>(), serde_json::to_value(made))
        else {
            return false;
        };
        ["user_id", "usage", "keys"]
            .iter()
            .all(|field| served.get(field).is_some() && served.get(field) == made.get(field))
    }

    let made = pending.upload_signing_keys_req();
    let master = match (response.master_keys.get(user_id), &made.master_key) {
        (Some(served), Some(made)) => same(served, made),
        _ => false,
    };
    let self_signing = match (response.self_signing_keys.get(user_id), &made.self_signing_key) {
        (Some(served), Some(made)) => same(served, made),
        _ => false,
    };
    let user_signing = match (response.user_signing_keys.get(user_id), &made.user_signing_key) {
        (None, _) => true,
        (Some(served), Some(made)) => same(served, made),
        (Some(_), None) => false,
    };
    master && self_signing && user_signing
}

/// Changed for Dirac: what a `/keys/query` response served of our own
/// identity, as far as a pending identity reset is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServedIdentity {
    /// No identity of ours: the response settles nothing.
    None,
    /// An identity that settles nothing: the master key of a pending reset
    /// with other keys than it made, keys whose signatures don't hold, or an
    /// identity the homeserver may have served from before an upload of ours
    /// or a commit. Also a pending reset's identity while we have another
    /// one, when asking again failed.
    Inconclusive,
    /// The identity of the pending reset, which was committed.
    Committed,
    /// Another identity than a pending reset's, neither one a reset replaced
    /// nor the one we have, which passes the checks the `OlmMachine` makes
    /// before it takes one of ours. A pending reset stays even then: those
    /// checks prove neither that the identity is newer than the reset's nor
    /// that the account made it, see [`Encryption::settle_before_reset()`].
    Another,
}

/// Changed for Dirac: the latest pending reset whose keys may have reached the
/// homeserver, if any.
async fn sent_pending_reset(
    olm: &OlmMachine,
) -> Result<Option<UncommittedCrossSigningReset>, CryptoStoreError> {
    for pending in olm.pending_cross_signing_resets().await?.into_iter().rev() {
        if pending.may_have_been_sent().await? {
            return Ok(Some(pending));
        }
    }
    Ok(None)
}

/// Changed for Dirac: what [`Encryption::settle_before_reset()`] left to do.
pub(crate) enum Settled {
    /// No pending reset whose keys may have reached the homeserver is left,
    /// or one the caller replaces.
    Nothing,
    /// A pending reset whose keys may have gone out, while the homeserver
    /// serves no identity of ours: its keys never arrived, or not yet. The
    /// setup of a first identity uploads them again instead of making new
    /// ones.
    Resume(UncommittedCrossSigningReset),
}

/// Changed for Dirac: the request that uploads the signatures of a new
/// cross-signing identity.
type UploadSignaturesRequest = ruma::api::client::keys::upload_signatures::v3::Request;

/// Changed for Dirac: the keys of a master key in a `/keys/query` response,
/// unpadded base64.
fn master_key_values(
    master_key: &ruma::serde::Raw<ruma::encryption::CrossSigningKey>,
) -> Vec<String> {
    master_key
        .get_field::<BTreeMap<String, String>>("keys")
        .ok()
        .flatten()
        .map(|keys| keys.into_values().collect())
        .unwrap_or_default()
}

impl EncryptionData {
    pub fn new(encryption_settings: EncryptionSettings) -> Self {
        Self {
            encryption_settings,

            tasks: StdMutex::new(Default::default()),
            backup_state: Default::default(),
            recovery_state: Default::default(),
            dehydrated_devices_state: Default::default(),
            staged_recovery_key: StdMutex::new(None),
            cross_signing_resets: Default::default(),
            reset_activity: Default::default(),
            secrets_retry_cap: StdMutex::new(Duration::MAX),
        }
    }

    pub fn initialize_tasks(&self, client: &Arc<ClientInner>) {
        let weak_client = WeakClient::from_inner(client);

        let mut tasks = self.tasks.lock();
        tasks.upload_room_keys = Some(BackupUploadingTask::new(weak_client.clone()));

        if self.encryption_settings.backup_download_strategy
            == BackupDownloadStrategy::AfterDecryptionFailure
        {
            tasks.download_room_keys = Some(BackupDownloadTask::new(weak_client));
        }
    }

    /// Initialize the background task which listens for changes in the
    /// [`backups::BackupState`] and updataes the [`recovery::RecoveryState`].
    ///
    /// This should happen after the usual tasks have been set up and after the
    /// E2EE initialization tasks have been set up.
    pub fn initialize_recovery_state_update_task(&self, client: &Client) {
        let mut guard = self.tasks.lock();

        let future = Recovery::update_state_after_backup_state_change(client);
        let join_handle = spawn(future);

        guard.update_recovery_state_after_backup = Some(join_handle);
    }
}

/// Settings for end-to-end encryption features.
#[derive(Clone, Copy, Debug, Default)]
pub struct EncryptionSettings {
    /// Automatically bootstrap cross-signing for a user once they're logged, in
    /// case it's not already done yet.
    ///
    /// This requires to login with a username and password, or that MSC3967 is
    /// enabled on the server, as of 2023-10-20.
    pub auto_enable_cross_signing: bool,

    /// Select a strategy to download room keys from the backup, by default room
    /// keys won't be downloaded from the backup automatically.
    ///
    /// Take a look at the [`BackupDownloadStrategy`] enum for more options.
    pub backup_download_strategy: BackupDownloadStrategy,

    /// Automatically create a backup version if no backup exists.
    pub auto_enable_backups: bool,
}

/// Settings for end-to-end encryption features.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum BackupDownloadStrategy {
    /// Automatically download all room keys from the backup when the backup
    /// recovery key has been received. The backup recovery key can be received
    /// in two ways:
    ///
    /// 1. Received as a `m.secret.send` to-device event, after a successful
    ///    interactive verification.
    /// 2. Imported from secret storage (4S) using the
    ///    [`SecretStore::import_secrets()`] method.
    ///
    /// [`SecretStore::import_secrets()`]: crate::encryption::secret_storage::SecretStore::import_secrets
    OneShot,

    /// Attempt to download a single room key if an event fails to be decrypted.
    AfterDecryptionFailure,

    /// Don't download any room keys automatically. The user can manually
    /// download room keys using the [`Backups::download_room_key()`] methods.
    ///
    /// This is the default option.
    #[default]
    Manual,
}

/// The verification state of our own device
///
/// This enum tells us if our own user identity trusts these devices, in other
/// words it tells us if the user identity has signed the device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationState {
    /// The verification state is unknown for now.
    Unknown,
    /// The device is considered to be verified, it has been signed by its user
    /// identity.
    Verified,
    /// The device is unverified.
    Unverified,
}

/// A stateful struct remembering the cross-signing keys we need to upload.
///
/// Since the `/_matrix/client/v3/keys/device_signing/upload` might require
/// additional authentication, this struct will contain information on the type
/// of authentication the user needs to complete before the upload might be
/// continued.
///
/// Not to be confused with [`UncommittedCrossSigningReset`], the internal
/// struct used by the [`OlmMachine`] to track the cross-signing reset process
/// this struct is a wrapper around.
///
/// More info can be found in the [spec].
///
/// [spec]: https://spec.matrix.org/v1.11/client-server-api/#post_matrixclientv3keysdevice_signingupload
#[derive(Debug)]
pub struct CrossSigningResetHandle {
    client: Client,
    inner: Mutex<Option<UncommittedCrossSigningReset>>,
    auth_type: CrossSigningResetAuthType,
    is_cancelled: Mutex<bool>,
    /// The master key of the identity the reset replaces, if we knew it when
    /// the reset started, unpadded base64.
    replaced_master_key: Option<String>,
    /// Changed for Dirac: the reset is under way while the handle lives.
    _open: ResetGuard,
    /// Changed for Dirac: uploads of the keys whose outcome no answer
    /// settled: the homeserver may still take them. The store notes the
    /// same, see [`UncommittedCrossSigningReset::mark_sent()`], also for an
    /// upload the app stopped in the middle of.
    unsettled: AtomicU32,
    /// Changed for Dirac: the number of this reset, see
    /// [`ResetActivity::is_latest()`].
    generation: u64,
}

/// Changed for Dirac: how the uploads of [`CrossSigningResetHandle::auth()`]
/// ended.
enum KeysUpload {
    /// The homeserver took the keys: the reset is to be committed, before the
    /// upload counts as over, see [`Encryption::commit_reset()`].
    Taken(ResetGuard),
    /// The homeserver took the keys without us hearing of it, and a query
    /// committed the reset.
    Committed,
    /// Cancelled, or someone else completed the reset.
    Stopped,
}

impl CrossSigningResetHandle {
    /// Set up a new `CrossSigningResetHandle`.
    pub(crate) fn new(
        client: Client,
        inner: UncommittedCrossSigningReset,
        auth_type: CrossSigningResetAuthType,
        replaced_master_key: Option<String>,
        open: ResetGuard,
        generation: u64,
    ) -> Self {
        Self {
            client,
            inner: Mutex::new(Some(inner)),
            auth_type,
            is_cancelled: Mutex::new(false),
            replaced_master_key,
            _open: open,
            unsettled: AtomicU32::new(0),
            generation,
        }
    }

    /// Changed for Dirac: upload the new keys, noting first that the
    /// homeserver may take them, and after a refusal that it took none, if no
    /// earlier upload is unsettled. `None` if the reset was cancelled or
    /// completed elsewhere before the upload went out.
    ///
    /// The upload counts as under way until the returned guard is dropped:
    /// after an upload the homeserver took, once the reset is committed.
    async fn upload_keys(
        &self,
        request: answered_signing_keys_upload::Request,
        config: Option<crate::config::RequestConfig>,
    ) -> Result<Option<(Result<(), HttpError>, ResetGuard)>> {
        {
            let inner = self.inner.lock().await;
            let Some(handle) = inner.as_ref() else { return Ok(None) };
            handle.mark_sent().await?;
            self.unsettled.fetch_add(1, Ordering::SeqCst);
        }

        let activity = self.client.inner.e2ee.reset_activity.clone();
        let upload = activity.upload();
        let result = self.client.send(request).with_request_config(config).await;

        match &result {
            Ok(_) => {
                self.unsettled.fetch_sub(1, Ordering::SeqCst);
            }
            Err(error) if is_refusal(error) || error.as_uiaa_response().is_some() => {
                if self.unsettled.fetch_sub(1, Ordering::SeqCst) == 1
                    && let Some(handle) = self.inner.lock().await.as_ref()
                {
                    handle.mark_refused().await?;
                }
            }
            // No answer, or a server error: the homeserver may have taken
            // the keys, and the upload stays unsettled.
            Err(_) => {}
        }

        Ok(Some((result.map(|_| ()), upload)))
    }

    /// Get the [`CrossSigningResetAuthType`] this cross-signing reset process
    /// is using.
    pub fn auth_type(&self) -> &CrossSigningResetAuthType {
        &self.auth_type
    }

    /// Continue the cross-signing reset by either waiting for the
    /// authentication to be done on the side of the OAuth 2.0 server or by
    /// providing additional [`AuthData`] the homeserver requires.
    ///
    /// Returns `true` if this call completed the reset. Returns `false` if the
    /// reset was cancelled or if a concurrent call completed it instead, in
    /// which case no new identity was uploaded by this call.
    ///
    /// Changed for Dirac: also `false` when a newer reset started on this
    /// device since, which replaced this one. One call at a time uploads
    /// keys on a device; another waits for it.
    pub async fn auth(&self, auth: AuthData) -> Result<bool> {
        // Poll to see whether the reset has been authorized twice per second.
        const RETRY_EVERY: Duration = Duration::from_millis(500);

        // Give up after two minutes of polling.
        const TIMEOUT: Duration = Duration::from_mins(2);

        // If someone else has already completed the cross-signing reset before
        // we've even started, then we have nothing to do.
        if *self.is_cancelled.lock().await || self.inner.lock().await.is_none() {
            return Ok(false);
        }

        // Changed for Dirac: a newer reset replaced this one, whose new
        // identity is no longer the pending one.
        let activity = self.client.inner.e2ee.reset_activity.clone();
        let _turn = activity.take_turn().await;
        if !activity.is_latest(self.generation) {
            if let Some(handle) = mem::take(&mut *self.inner.lock().await) {
                // Unless keys of this one may have reached the homeserver,
                // which the queries settle.
                if !handle.may_have_been_sent().await? {
                    handle.discard().await?;
                }
            }
            return Ok(false);
        }

        let upload_signing_keys_req = {
            let inner = self.inner.lock().await;
            // Make sure that we don't continue with the reset if someone else
            // has already completed it.
            let Some(handle) = inner.as_ref() else {
                return Ok(false);
            };
            // Changed for Dirac: saved again, in case a query discarded it
            // while we waited for the user.
            handle.save_pending().await?;
            answered_signing_keys_upload::Request::new(
                handle.upload_signing_keys_req().into(),
                &auth,
            )?
        };

        // Someone waits on a user-interactive authentication's answer: a limit
        // the homeserver sets comes back at once instead of being waited out.
        // An OAuth 2.0 approval is polled, and keeps the client's retries.
        let request_config = match self.auth_type {
            CrossSigningResetAuthType::Uiaa(_) => {
                Some(self.client.request_config().disable_retry())
            }
            CrossSigningResetAuthType::OAuth(_) => None,
        };

        let uploaded = timeout(
            async {
                debug!(
                    "Repeatedly PUTting to keys/device_signing/upload until it works \
                    or we hit a permanent failure."
                );
                loop {
                    let Some((result, upload)) =
                        self.upload_keys(upload_signing_keys_req.clone(), request_config).await?
                    else {
                        return Ok(KeysUpload::Stopped);
                    };
                    let Err(e) = result else { return Ok(KeysUpload::Taken(upload)) };
                    // The upload is over: a query from now on, such as the
                    // one that settles it, isn't answered from before it.
                    drop(upload);
                    // If the cross-signing reset has been cancelled or if
                    // someone else has already completed
                    // it, then we have nothing to do.
                    if *self.is_cancelled.lock().await || self.inner.lock().await.is_none() {
                        return Ok(KeysUpload::Stopped);
                    }

                    match e.as_uiaa_response() {
                        // Only the OAuth 2.0 approval is polled: the
                        // homeserver answers it with the same question
                        // until the user approved. A user-interactive
                        // authentication's question goes back to the
                        // caller, whether it says what was wrong or asks
                        // for the next stage: sending the same answer again
                        // would not change it.
                        Some(_)
                            if matches!(self.auth_type, CrossSigningResetAuthType::OAuth(_)) => {}
                        Some(_) => return Err(e.into()),
                        // Changed for Dirac: the homeserver may have accepted
                        // the keys without us hearing of it.
                        None => {
                            return match self.settle_failed_upload(&e).await {
                                Ok(true) => Ok(KeysUpload::Committed),
                                _ => Err(e.into()),
                            };
                        }
                    }

                    debug!(
                        "PUT to keys/device_signing/upload failed with 401. Retrying after \
                        a short delay."
                    );
                    sleep(RETRY_EVERY).await;
                }
            },
            TIMEOUT,
        )
        .await
        .unwrap_or_else(|_| {
            warn!("Timed out waiting for keys/device_signing/upload to succeed.");
            Err(Error::Timeout)
        })?;

        let upload = match uploaded {
            // We must not continue with the reset if the signing keys weren't
            // uploaded, since would leave the client and the server in an
            // inconsistent state.
            KeysUpload::Stopped => return Ok(false),
            // Changed for Dirac: the query that found the new keys on the
            // homeserver committed the reset; this call completed it.
            KeysUpload::Committed => return Ok(true),
            KeysUpload::Taken(upload) => upload,
        };

        // Make sure that we don't continue with the reset if someone else has
        // already completed it.
        let mut guard = self.inner.lock().await;
        let Some(handle) = mem::take(&mut *guard) else {
            return Ok(false);
        };

        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;

        self.client
            .encryption()
            .commit_reset(olm, handle, self.replaced_master_key.clone(), upload)
            .await?;

        // We've already replaced `guard` with `None` above, so we don't need to
        // tidy that up now.

        Ok(true)
    }

    /// Changed for Dirac: the upload of the new keys failed with `error`.
    /// Unless the homeserver refused it, it may have accepted the keys: ask
    /// it, and finish the reset if it did. Says whether the reset is done.
    async fn settle_failed_upload(&self, error: &HttpError) -> Result<bool> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        let encryption = self.client.encryption();

        if is_refusal(error) {
            // Unless an earlier upload may still have arrived.
            if self.unsettled.load(Ordering::SeqCst) == 0
                && let Some(handle) = mem::take(&mut *self.inner.lock().await)
            {
                handle.discard().await?;
            }
            return Ok(false);
        }

        let Some(expected) =
            self.inner.lock().await.as_ref().and_then(|handle| handle.master_key())
        else {
            return Ok(false);
        };
        encryption.query_own_keys(olm).await;

        if encryption.own_master_key(olm).await == Some(expected.to_base64()) {
            // The query committed the reset.
            self.inner.lock().await.take();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Cancel the ongoing identity reset process
    pub async fn cancel(&self) {
        *self.is_cancelled.lock().await = true;

        // Changed for Dirac: the keys won't be uploaded again. Unless an
        // upload went out that the homeserver may take, also one still under
        // way, the new identity is forgotten; otherwise a `/keys/query`
        // response settles it, see [`Client::keys_query()`].
        if let Some(handle) = mem::take(&mut *self.inner.lock().await) {
            match handle.may_have_been_sent().await {
                Ok(true) => {}
                Ok(false) => {
                    if let Err(error) = handle.discard().await {
                        warn!("Couldn't forget the identity of a cancelled reset: {error:?}");
                    }
                }
                Err(error) => warn!("Couldn't read whether a reset's keys went out: {error:?}"),
            }
        }
    }
}

// Changed for Dirac.
/// `keys/device_signing/upload` as ruma has it, with the answer to the
/// homeserver's question sent as given: ruma's password answer has no way to
/// leave out a session the homeserver did not give, and sends `null`.
mod answered_signing_keys_upload {
    use bytes::BufMut;
    use ruma::{
        api::{
            Metadata, OutgoingBody, OutgoingRequest,
            auth_scheme::AccessToken,
            client::{
                keys::upload_signing_keys,
                uiaa::{AuthData, UiaaResponse},
            },
            error::IntoHttpError,
            path_builder::PathBuilder,
        },
        exports::http,
        metadata,
    };
    use serde_json::{Map, Value};

    metadata! {
        @for Request,
        method: POST,
        rate_limited: false,
        authentication: AccessToken,
        history: {
            unstable => "/_matrix/client/unstable/keys/device_signing/upload",
            1.1 => "/_matrix/client/v3/keys/device_signing/upload",
        }
    }

    /// The upload of the new signing keys, with the answer to the
    /// homeserver's question. `Debug` leaves the answer out: it can carry
    /// the user's password.
    #[derive(Clone)]
    pub struct Request {
        body: Map<String, Value>,
    }

    impl std::fmt::Debug for Request {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let mut debug = f.debug_struct("Request");
            for (name, value) in &self.body {
                if name == "auth" {
                    debug.field(name, &"<redacted>");
                } else {
                    debug.field(name, value);
                }
            }
            debug.finish()
        }
    }

    impl Request {
        /// The upload, with `auth` as its answer, leaving out a session that
        /// is not there.
        pub fn new(
            upload: upload_signing_keys::v3::Request,
            auth: &AuthData,
        ) -> serde_json::Result<Self> {
            let mut answer = serde_json::to_value(auth)?;
            if let Some(fields) = answer.as_object_mut()
                && fields.get("session").is_some_and(Value::is_null)
            {
                fields.remove("session");
            }
            let mut body = Map::new();
            body.insert("auth".to_owned(), answer);
            for (name, key) in [
                ("master_key", upload.master_key),
                ("self_signing_key", upload.self_signing_key),
                ("user_signing_key", upload.user_signing_key),
            ] {
                if let Some(key) = key {
                    body.insert(name.to_owned(), serde_json::to_value(key)?);
                }
            }
            Ok(Self { body })
        }
    }

    pub struct Body(Map<String, Value>);

    impl OutgoingBody for Body {
        type Error = serde_json::Error;

        fn content_type(&self) -> Option<http::HeaderValue> {
            Some(http::HeaderValue::from_static("application/json"))
        }

        fn try_into_buf<T: Default + BufMut + AsRef<[u8]>>(self) -> Result<T, Self::Error> {
            let mut writer = T::default().writer();
            serde_json::to_writer(&mut writer, &self.0)?;
            Ok(writer.into_inner())
        }
    }

    impl OutgoingRequest for Request {
        type Body = Body;
        type EndpointError = UiaaResponse;
        type IncomingResponse = upload_signing_keys::v3::Response;

        fn try_into_http_request_inner(
            self,
            base_url: &str,
            path_builder_input: <Self::PathBuilder as PathBuilder>::Input<'_>,
        ) -> Result<http::Request<Self::Body>, IntoHttpError> {
            let url = Self::make_endpoint_url(path_builder_input, base_url, &[], "")?;
            Ok(http::Request::builder().method(Self::METHOD).uri(url).body(Body(self.body))?)
        }
    }

    #[cfg(test)]
    mod tests {
        use ruma::api::client::{
            keys::upload_signing_keys,
            uiaa::{AuthData, MatrixUserIdentifier, Password, UserIdentifier},
        };

        use super::Request;

        #[test]
        fn the_password_stays_out_of_debug() {
            let secret = "correct horse battery staple";
            let auth = AuthData::Password(Password::new(
                UserIdentifier::Matrix(MatrixUserIdentifier::new("someone".to_owned())),
                secret.to_owned(),
            ));
            let request = Request::new(upload_signing_keys::v3::Request::new(), &auth).unwrap();
            let shown = format!("{request:?}");
            assert!(!shown.contains(secret), "{shown}");
            assert!(shown.contains("<redacted>"), "{shown}");
        }
    }
}

/// information about the additional authentication that is required before the
/// cross-signing keys can be uploaded.
#[derive(Debug, Clone)]
pub enum CrossSigningResetAuthType {
    /// The homeserver requires user-interactive authentication.
    Uiaa(UiaaCrossSigningResetInfo),
    /// OAuth 2.0 is used for authentication and the user needs to open a URL to
    /// approve the upload of cross-signing keys.
    OAuth(OAuthCrossSigningResetInfo),
}

impl CrossSigningResetAuthType {
    fn new(error: &HttpError) -> Result<Option<Self>> {
        let Some(auth_info) = error.as_uiaa_response() else {
            return Ok(None);
        };
        // A challenge that names the OAuth 2.0 stage is an OAuth 2.0 one: one
        // that cannot be read is an error, not another kind of challenge.
        let oauth = OAuthCrossSigningResetInfo::from_auth_info(auth_info)?;
        let offers_oauth =
            auth_info.flows.iter().any(|flow| flow.stages.contains(&AuthType::OAuth));
        match oauth {
            Some(info) => Ok(Some(CrossSigningResetAuthType::OAuth(info))),
            None if offers_oauth => Err(serde_json::Error::custom(
                "the homeserver asks for OAuth 2.0 approval without saying where",
            )
            .into()),
            None => Ok(Some(CrossSigningResetAuthType::Uiaa(
                UiaaCrossSigningResetInfo::from_auth_info(auth_info)?,
            ))),
        }
    }
}

/// User-interactive authentication specific information about the required
/// authentication for the upload of cross-signing keys.
#[derive(Debug, Clone)]
pub struct UiaaCrossSigningResetInfo {
    auth_info: UiaaInfo,
}

impl UiaaCrossSigningResetInfo {
    /// The session is optional in the specification, and some homeservers
    /// leave it out. Without one, nothing ties a second stage to the first,
    /// so a challenge without a session is taken only when it can be answered
    /// in one go: by a flow of the password stage alone.
    fn from_auth_info(auth_info: &UiaaInfo) -> Result<Self> {
        let password_alone =
            auth_info.flows.iter().any(|flow| flow.stages.as_slice() == [AuthType::Password]);
        if auth_info.session.is_none() && !password_alone {
            return Err(serde_json::Error::custom(
                "UIAA info is missing a session token, and offers no flow of the password stage \
                 alone",
            )
            .into());
        }
        Ok(UiaaCrossSigningResetInfo { auth_info: auth_info.clone() })
    }

    /// Session key to use to complete the authentication, if the homeserver
    /// gave one.
    ///
    /// The session is optional in the specification: a homeserver may leave
    /// it out when its challenge can be met by the password stage alone, and
    /// the authentication is then sent without one.
    pub fn session(&self) -> Option<&str> {
        self.auth_info.session.as_deref()
    }

    /// The full UIAA info, containing the flows the homeserver supports, their
    /// parameters and the stages that were already completed.
    pub fn auth_info(&self) -> &UiaaInfo {
        &self.auth_info
    }

    /// Create `m.login.password` UIAA [`AuthData`] to continue this reset
    /// session, or `None` when the homeserver does not ask for the
    /// `m.login.password` stage: no flow has it, or it was completed already.
    /// See [`UiaaCrossSigningResetInfo::auth_info`] for the available flows.
    pub fn as_password_auth_data(
        &self,
        identifier: UserIdentifier,
        password: String,
    ) -> Option<AuthData> {
        let asked = !self.auth_info.completed.contains(&AuthType::Password)
            && self.auth_info.flows.iter().any(|flow| flow.stages.contains(&AuthType::Password));
        asked.then(|| {
            AuthData::Password(assign!(Password::new(identifier, password), {
                session: self.auth_info.session.clone(),
            }))
        })
    }
}

/// OAuth 2.0 specific information about the required authentication for the
/// upload of cross-signing keys.
#[derive(Debug, Clone, Deserialize)]
pub struct OAuthCrossSigningResetInfo {
    /// The URL where the user can approve the reset of the cross-signing keys.
    pub approval_url: Url,

    /// Session key to use to complete the authentication.
    pub session: String,
}

impl OAuthCrossSigningResetInfo {
    fn from_auth_info(auth_info: &UiaaInfo) -> Result<Option<Self>> {
        let Some(parameters) = auth_info.params::<OAuthParams>(&AuthType::OAuth)? else {
            return Ok(None);
        };

        Ok(Some(OAuthCrossSigningResetInfo {
            approval_url: parameters.url.as_str().try_into()?,
            session: auth_info
                .session
                .as_ref()
                .ok_or_else(|| serde_json::Error::custom("UIAA info is missing a session token"))?
                .to_owned(),
        }))
    }

    /// Create UIAA [`AuthData`] to continue this reset session.
    pub fn as_auth_data(&self) -> AuthData {
        AuthData::OAuth(assign!(OAuthData::new(), { session: Some(self.session.clone()) }))
    }
}

/// A struct that helps to parse the custom error message Synapse posts if a
/// duplicate one-time key is uploaded.
#[derive(Clone, Debug)]
pub struct DuplicateOneTimeKeyErrorMessage {
    /// The previously uploaded one-time key.
    pub old_key: Curve25519PublicKey,
    /// The one-time key we're attempting to upload right now.
    pub new_key: Curve25519PublicKey,
}

impl FromStr for DuplicateOneTimeKeyErrorMessage {
    type Err = serde_json::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        // First we split the string into two parts, the part containing the old
        // key and the part containing the new key. The parts are conveniently
        // separated by a `;` character.
        let mut split = s.split_terminator(';');

        let old_key = split
            .next()
            .ok_or(serde_json::Error::custom("Old key is missing in the error message"))?;
        let new_key = split
            .next()
            .ok_or(serde_json::Error::custom("New key is missing in the error message"))?;

        // Now we remove the lengthy prefix from the part containing the old
        // key, we should be left with just the JSON of the signed key.
        let old_key_index = old_key
            .find("Old key:")
            .ok_or(serde_json::Error::custom("Old key is missing the prefix"))?;

        let old_key = old_key[old_key_index..]
            .trim()
            .strip_prefix("Old key:")
            .ok_or(serde_json::Error::custom("Old key is missing the prefix"))?;

        // The part containing the new key is much simpler, we just remove a
        // static prefix.
        let new_key = new_key
            .trim()
            .strip_prefix("new key:")
            .ok_or(serde_json::Error::custom("New key is missing the prefix"))?;

        // The JSON containing the new key is for some reason quoted using
        // single quotes, so let's replace them with normal double quotes.
        let new_key = new_key.replace("'", "\"");

        // Let's deserialize now.
        let old_key: SignedKey = serde_json::from_str(old_key)?;
        let new_key: SignedKey = serde_json::from_str(&new_key)?;

        // Pick out the Curve keys, we don't care about the rest that much.
        let old_key = old_key.key();
        let new_key = new_key.key();

        Ok(Self { old_key, new_key })
    }
}

impl Client {
    pub(crate) async fn olm_machine(&self) -> RwLockReadGuard<'_, Option<OlmMachine>> {
        self.base_client().olm_machine().await
    }

    pub(crate) async fn mark_request_as_sent(
        &self,
        request_id: &TransactionId,
        response: impl Into<matrix_sdk_base::crypto::types::requests::AnyIncomingResponse<'_>>,
    ) -> Result<(), matrix_sdk_base::Error> {
        Ok(self
            .olm_machine()
            .await
            .as_ref()
            .expect(
                "We should have an olm machine once we try to mark E2EE related requests as sent",
            )
            .mark_request_as_sent(request_id, response)
            .await?)
    }

    /// Query the server for users device keys.
    ///
    /// # Panics
    ///
    /// Panics if no key query needs to be done.
    #[instrument(skip(self, device_keys))]
    pub(crate) async fn keys_query(
        &self,
        request_id: &TransactionId,
        device_keys: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>,
    ) -> Result<get_keys::v3::Response> {
        Ok(self.keys_query_served(request_id, device_keys).await?.0)
    }

    /// Changed for Dirac: [`Client::keys_query()`], which also says what the
    /// homeserver served of our own identity in its response, see
    /// [`ServedIdentity`].
    pub(crate) async fn keys_query_served(
        &self,
        request_id: &TransactionId,
        device_keys: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>,
    ) -> Result<(get_keys::v3::Response, ServedIdentity)> {
        let request = assign!(get_keys::v3::Request::new(), { device_keys });

        let activity = self.inner.e2ee.reset_activity.clone();
        let mark = activity.mark();
        let query = activity.next_query();
        let mut response = self.send(request).await?;

        // Changed for Dirac: a response with our own identity is checked
        // against our identity resets under the write lock, which a reset
        // holds to commit; a response may be processed before or after a
        // commit, never during it.
        let own_master_key = self
            .user_id()
            .and_then(|user_id| response.master_keys.get(user_id))
            .map(master_key_values);
        let Some(own_master_key) = own_master_key else {
            let resets = self.inner.e2ee.cross_signing_resets.read().await;
            self.mark_request_as_sent(request_id, &response).await?;
            drop(resets);
            self.encryption().update_state_after_keys_query(&response).await;
            return Ok((response, ServedIdentity::None));
        };

        let mut resets = self.inner.e2ee.cross_signing_resets.write().await;
        let olm = self.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        resets.load(olm).await?;
        let mut committed = None;
        let mut query_again = false;
        let current = self.encryption().own_master_key(olm).await;
        // Changed for Dirac: the pending reset whose master key the response
        // names, if any, and the other pending resets.
        let mut others = olm.pending_cross_signing_resets().await?;
        let named = others.iter().rposition(|pending| {
            pending.master_key().is_some_and(|key| own_master_key.contains(&key.to_base64()))
        });
        let pending = named.map(|position| others.remove(position));
        let is_current = current.as_ref().is_some_and(|current| own_master_key.contains(current));
        let names_pending = pending.is_some();
        // Changed for Dirac: committed only on the keys the reset made, as a
        // whole, before the `OlmMachine` checked the response.
        let is_pending = names_pending
            && match (self.user_id(), pending.as_ref()) {
                (Some(user_id), Some(pending)) => serves_reset(&response, user_id, pending),
                _ => false,
            };
        // Changed for Dirac: whether the identity passes the checks the
        // `OlmMachine` makes before it takes one of ours. One that doesn't is
        // neither committed nor taken as another identity than a pending
        // reset's.
        let is_valid = olm.valid_own_identity(&response).is_some();
        // Changed for Dirac: the response serves a pending reset's identity
        // while we have another one. Nothing in it shows which of the two is
        // newer: the homeserver may have answered from before another device
        // reset the identity. It is committed only on the answer to a query
        // sent after this one was seen.
        let pending_key =
            pending.as_ref().and_then(|pending| pending.master_key()).map(|key| key.to_base64());
        let to_confirm = is_pending
            && is_valid
            && current.is_some()
            && current != pending_key
            && pending_key.as_ref().is_some_and(|key| !activity.confirms(key, query));
        let mut ask_again_now = false;
        let mut served = ServedIdentity::Inconclusive;

        if resets.replaced(&own_master_key) {
            // A homeserver may serve an identity we replaced for a while, and
            // the response to a request sent before a reset has it. The
            // `OlmMachine` would take it as our identity having been rotated
            // and remove the private parts of the new keys: leave our own
            // cross-signing keys out.
            debug!(
                "The /keys/query response has an identity a reset replaced, \
                 ignoring our own cross-signing keys in it"
            );

            if let Some(user_id) = self.user_id() {
                response.master_keys.remove(user_id);
                response.self_signing_keys.remove(user_id);
                response.user_signing_keys.remove(user_id);
            }
        } else if to_confirm && let Some(key) = pending_key {
            // Changed for Dirac: the pending reset's identity, while we have
            // another one. Our own cross-signing keys are left out of this
            // response, and the homeserver is asked again at once.
            info!(
                "The /keys/query response has the identity of a pending reset while we have \
                 another one, asking again"
            );
            activity.confirm(key);

            if let Some(user_id) = self.user_id() {
                response.master_keys.remove(user_id);
                response.self_signing_keys.remove(user_id);
                response.user_signing_keys.remove(user_id);
            }
            query_again = true;
            ask_again_now = true;
        } else if is_pending
            && is_valid
            && let Some(pending) = pending
        {
            // The homeserver accepted the keys of a reset we didn't hear the
            // answer of: the app stopped, or the answer was lost. Commit it
            // before the response, which has its identity.
            //
            // Changed for Dirac: the identity we had is not noted as
            // replaced: nothing shows that the homeserver took it before the
            // reset's. Only an upload whose answer we heard knows that, see
            // [`Encryption::commit_reset()`]. A response to a request sent
            // before the commit that has another identity is asked again.
            info!("The homeserver has the identity of a pending reset, committing it");
            pending.owe_signatures().await?;
            committed = Some(pending.commit().await?);
            activity.committed();
            served = ServedIdentity::Committed;
        } else if names_pending {
            // Changed for Dirac: the pending reset's master key, but not with
            // the rest of the keys it made, or with signatures that don't
            // hold. Nothing settles on such an answer: the pending reset
            // stays, and our own cross-signing keys are left out.
            warn!(
                "The /keys/query response names the master key of a pending reset \
                 with other keys, or keys that don't pass the checks, ignoring our own \
                 cross-signing keys in it"
            );
            served = ServedIdentity::Inconclusive;

            if let Some(user_id) = self.user_id() {
                response.master_keys.remove(user_id);
                response.self_signing_keys.remove(user_id);
                response.user_signing_keys.remove(user_id);
            }
        } else if is_current {
            // The identity we have. A pending reset whose keys may have gone
            // out stays pending: the homeserver may not serve them yet. One
            // whose keys never went out, or were refused, is forgotten, once
            // no reset waits for it anymore.
            if !activity.is_open() {
                for pending in pending.into_iter().chain(others) {
                    if !pending.may_have_been_sent().await? {
                        debug!("Forgetting a pending reset whose keys the homeserver never took");
                        pending.discard().await?;
                    }
                }
            }
        } else if activity.upload_overlapped(mark) {
            // A third identity, in the answer to a request that overlapped
            // the upload of a reset's keys: the homeserver may have answered
            // from before the upload, and the upload replaced it, or from
            // after it, and another device reset the identity since. Leave
            // our own cross-signing keys out, and ask again once the
            // homeserver has settled.
            debug!(
                "The /keys/query response has a third identity and overlapped \
                 the upload of a reset, asking again"
            );

            if let Some(user_id) = self.user_id() {
                response.master_keys.remove(user_id);
                response.self_signing_keys.remove(user_id);
                response.user_signing_keys.remove(user_id);
            }
            query_again = true;
            served = ServedIdentity::Inconclusive;
        } else if !is_valid {
            // Changed for Dirac: a third identity that doesn't pass the
            // checks, which the `OlmMachine` doesn't take either. It settles
            // nothing about a pending reset.
            debug!("The /keys/query response has a third identity that doesn't pass the checks");
        } else {
            // Changed for Dirac: a third identity, and no upload was under
            // way: another device may have reset it, which the `OlmMachine`
            // takes. A pending reset is kept even then: nothing in the
            // response shows that its identity is older than this one, and
            // its keys may be the only private keys of the identity the
            // homeserver settles on. Only a commit, or a reset the user
            // starts, replaces it.
            if pending.is_some() || !others.is_empty() {
                info!(
                    "The homeserver serves another identity than a pending reset's, \
                     keeping the pending reset"
                );
            }
            served = ServedIdentity::Another;
        }

        self.mark_request_as_sent(request_id, &response).await?;
        drop(resets);

        if query_again {
            olm.mark_own_keys_as_outdated().await?;
        }

        self.encryption().update_state_after_keys_query(&response).await;

        if ask_again_now {
            let (request_id, request) = olm.query_keys_for_users([olm.user_id()]);
            match Box::pin(self.keys_query_served(&request_id, request.device_keys)).await {
                Ok((_, fresh)) => served = fresh,
                Err(error) => warn!("Couldn't ask for our own keys again: {error:?}"),
            }
        }

        if let Some(upload_signatures_req) = committed {
            // As after a reset that heard its answer: the signatures, and our
            // own keys again, with them.
            let encryption = self.encryption();
            Box::pin(encryption.upload_reset_signatures(olm, upload_signatures_req)).await?;
            Box::pin(encryption.query_own_keys(olm)).await;
        }

        Ok((response, served))
    }

    /// Construct a [`EncryptedFile`][ruma::events::room::EncryptedFile] by
    /// encrypting and uploading a provided reader.
    ///
    /// # Arguments
    ///
    /// - `content_type` - The content type of the file.
    /// - `reader` - The reader that should be encrypted and uploaded.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::Client;
    /// # use url::Url;
    /// # use matrix_sdk::ruma::{room_id, OwnedRoomId};
    /// use serde::{Deserialize, Serialize};
    /// use matrix_sdk::ruma::events::{macros::EventContent, room::EncryptedFile};
    ///
    /// #[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
    /// #[ruma_event(type = "com.example.custom", kind = MessageLike)]
    /// struct CustomEventContent {
    ///     encrypted_file: EncryptedFile,
    /// }
    ///
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// # let room = client.get_room(&room_id!("!test:example.com")).unwrap();
    /// let mut reader = std::io::Cursor::new(b"Hello, world!");
    /// let encrypted_file = client.upload_encrypted_file(&mut reader).await?;
    ///
    /// room.send(CustomEventContent { encrypted_file }).await?;
    /// # anyhow::Ok(()) };
    /// ```
    pub fn upload_encrypted_file<'a, R: Read + ?Sized + 'a>(
        &'a self,
        reader: &'a mut R,
    ) -> UploadEncryptedFile<'a, R> {
        UploadEncryptedFile::new(self, reader)
    }

    /// Encrypt and upload the file and thumbnails, and return the source
    /// information.
    pub(crate) async fn upload_encrypted_media_and_thumbnail(
        &self,
        data: &[u8],
        thumbnail: Option<Thumbnail>,
        send_progress: SharedObservable<TransmissionProgress>,
        // Changed for Dirac: for an upload whose caller retries it.
        request_config: Option<crate::config::RequestConfig>,
    ) -> Result<(MediaSource, Option<(MediaSource, Box<ThumbnailInfo>)>)> {
        let upload_thumbnail =
            self.upload_encrypted_thumbnail(thumbnail, send_progress.clone(), request_config);

        let upload_attachment = async {
            let mut cursor = Cursor::new(data);
            let mut upload = self
                .upload_encrypted_file(&mut cursor)
                .with_send_progress_observable(send_progress);
            if let Some(request_config) = request_config {
                upload = upload.with_request_config(request_config);
            }
            upload.await
        };

        let (thumbnail, file) = try_join(upload_thumbnail, upload_attachment).await?;

        Ok((MediaSource::Encrypted(Box::new(file)), thumbnail))
    }

    /// Uploads an encrypted thumbnail to the media repository, and returns its
    /// source and extra information.
    async fn upload_encrypted_thumbnail(
        &self,
        thumbnail: Option<Thumbnail>,
        send_progress: SharedObservable<TransmissionProgress>,
        request_config: Option<crate::config::RequestConfig>,
    ) -> Result<Option<(MediaSource, Box<ThumbnailInfo>)>> {
        let Some(thumbnail) = thumbnail else {
            return Ok(None);
        };

        let (data, _, thumbnail_info) = thumbnail.into_parts();
        let mut cursor = Cursor::new(data);

        let mut upload =
            self.upload_encrypted_file(&mut cursor).with_send_progress_observable(send_progress);
        if let Some(request_config) = request_config {
            upload = upload.with_request_config(request_config);
        }
        let file = upload.await?;

        Ok(Some((MediaSource::Encrypted(Box::new(file)), thumbnail_info)))
    }

    /// Claim one-time keys creating new Olm sessions.
    ///
    /// # Arguments
    ///
    /// * `users` - The list of user/device pairs that we should claim keys for.
    pub(crate) async fn claim_one_time_keys(
        &self,
        users: impl Iterator<Item = &UserId>,
    ) -> Result<()> {
        let _lock = self.locks().key_claim_lock.lock().await;

        if let Some((request_id, request)) = self
            .olm_machine()
            .await
            .as_ref()
            .ok_or(Error::NoOlmMachine)?
            .get_missing_sessions(users)
            .await?
        {
            let response = self.send(request).await?;
            self.mark_request_as_sent(&request_id, &response).await?;
        }

        Ok(())
    }

    /// Upload the E2E encryption keys.
    ///
    /// This uploads the long lived device keys as well as the required amount
    /// of one-time keys.
    ///
    /// # Panics
    ///
    /// Panics if the client isn't logged in, or if no encryption keys need to
    /// be uploaded.
    #[instrument(skip(self, request))]
    pub(crate) async fn keys_upload(
        &self,
        request_id: &TransactionId,
        request: &upload_keys::v3::Request,
    ) -> Result<upload_keys::v3::Response> {
        debug!(
            device_keys = request.device_keys.is_some(),
            one_time_key_count = request.one_time_keys.len(),
            "Uploading public encryption keys",
        );

        let response = self.send(request.clone()).await?;
        self.mark_request_as_sent(request_id, &response).await?;

        Ok(response)
    }

    pub(crate) async fn room_send_helper(
        &self,
        request: &RoomMessageRequest,
    ) -> Result<send_message_event::v3::Response> {
        let content = request.content.clone();
        let txn_id = request.txn_id.clone();
        let room_id = &request.room_id;

        self.get_room(room_id)
            .expect("Can't send a message to a room that isn't known to the store")
            .send(*content)
            .with_transaction_id(txn_id)
            .await
            .map(|result| result.response)
    }

    pub(crate) async fn send_to_device(
        &self,
        request: &ToDeviceRequest,
    ) -> HttpResult<ToDeviceResponse> {
        let request = RumaToDeviceRequest::new_raw(
            request.event_type.clone(),
            request.txn_id.clone(),
            request.messages.clone(),
        );

        self.send(request).await
    }

    pub(crate) async fn send_verification_request(
        &self,
        request: OutgoingVerificationRequest,
    ) -> Result<()> {
        use matrix_sdk_base::crypto::types::requests::OutgoingVerificationRequest::*;

        match request {
            ToDevice(t) => {
                self.send_to_device(&t).await?;
            }
            InRoom(r) => {
                self.room_send_helper(&r).await?;
            }
        }

        Ok(())
    }

    async fn send_outgoing_request(&self, r: OutgoingRequest) -> Result<()> {
        use matrix_sdk_base::crypto::types::requests::AnyOutgoingRequest;

        match r.request() {
            AnyOutgoingRequest::KeysQuery(request) => {
                self.keys_query(r.request_id(), request.device_keys.clone()).await?;
            }
            AnyOutgoingRequest::KeysUpload(request) => {
                let response = self.keys_upload(r.request_id(), request).await;

                if let Err(e) = &response {
                    match e.as_client_api_error() {
                        Some(e) if e.status_code == 400 => {
                            if let ErrorBody::Standard(StandardErrorBody { message, .. }) = &e.body
                            {
                                // This is one of the nastiest errors we can
                                // have. The server telling us that we already
                                // have a one-time key uploaded means that we
                                // forgot about some of our one-time keys. This
                                // will lead to UTDs.
                                {
                                    let already_reported = self
                                        .state_store()
                                        .get_kv_data(StateStoreDataKey::OneTimeKeyAlreadyUploaded)
                                        .await?
                                        .is_some();

                                    if message.starts_with("One time key") && !already_reported {
                                        let error_message =
                                            DuplicateOneTimeKeyErrorMessage::from_str(message);

                                        if let Ok(message) = &error_message {
                                            error!(
                                                sentry = true,
                                                old_key = %message.old_key,
                                                new_key = %message.new_key,
                                                "Duplicate one-time keys have been uploaded"
                                            );
                                        } else {
                                            error!(
                                                sentry = true,
                                                "Duplicate one-time keys have been uploaded"
                                            );
                                        }

                                        self.state_store()
                                            .set_kv_data(
                                                StateStoreDataKey::OneTimeKeyAlreadyUploaded,
                                                StateStoreDataValue::OneTimeKeyAlreadyUploaded,
                                            )
                                            .await?;

                                        if let Err(e) = self
                                            .inner
                                            .duplicate_key_upload_error_sender
                                            .send(error_message.ok())
                                        {
                                            error!(
                                                "Failed to dispatch duplicate key upload error notification: {}",
                                                e
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }

                    response?;
                }
            }
            AnyOutgoingRequest::ToDeviceRequest(request) => {
                let response = self.send_to_device(request).await?;
                self.mark_request_as_sent(r.request_id(), &response).await?;
            }
            AnyOutgoingRequest::SignatureUpload(request) => {
                let response = self.send(request.clone()).await?;
                self.mark_request_as_sent(r.request_id(), &response).await?;
            }
            AnyOutgoingRequest::RoomMessage(request) => {
                let response = self.room_send_helper(request).await?;
                self.mark_request_as_sent(r.request_id(), &response).await?;
            }
            AnyOutgoingRequest::KeysClaim(request) => {
                let response = self.send(request.clone()).await?;
                self.mark_request_as_sent(r.request_id(), &response).await?;
            }
        }

        Ok(())
    }

    /// Changed for Dirac: sends the outgoing E2EE requests that a
    /// verification in a room makes, and nothing else: its replies, which are
    /// room messages, and the signatures of what it verified. A room message
    /// is sent with its transaction ID and a signature can be uploaded twice,
    /// so a second sender of the same request does no harm.
    #[instrument(skip_all)]
    pub(crate) async fn send_outgoing_verification_requests(&self) -> Result<()> {
        use matrix_sdk_base::crypto::types::requests::AnyOutgoingRequest;

        // Only the verification queue: building the general list would also
        // build a key query, which replaces the identifier of the one the
        // connection with the E2EE extension has in flight, and its users
        // would then stay pending.
        let requests = self
            .olm_machine()
            .await
            .as_ref()
            .ok_or(Error::NoOlmMachine)?
            .outgoing_verification_requests();
        for request in requests {
            if matches!(
                request.request(),
                AnyOutgoingRequest::RoomMessage(_) | AnyOutgoingRequest::SignatureUpload(_)
            ) {
                self.send_outgoing_request(request).await?;
            }
        }
        Ok(())
    }

    #[instrument(skip_all)]
    pub(crate) async fn send_outgoing_requests(&self) -> Result<()> {
        const MAX_CONCURRENT_REQUESTS: usize = 20;

        // This is needed because sometimes we need to automatically claim some
        // one-time keys to unwedge an existing Olm session.
        if let Err(e) = self.claim_one_time_keys(iter::empty()).await {
            warn!("Error while claiming one-time keys {:?}", e);
        }

        let outgoing_requests = stream::iter(
            self.olm_machine()
                .await
                .as_ref()
                .ok_or(Error::NoOlmMachine)?
                .outgoing_requests()
                .await?,
        )
        .map(|r| self.send_outgoing_request(r));

        let requests = outgoing_requests.buffer_unordered(MAX_CONCURRENT_REQUESTS);

        requests
            .for_each(|r| async move {
                match r {
                    Ok(_) => (),
                    Err(e) => warn!(error = ?e, "Error when sending out an outgoing E2EE request"),
                }
            })
            .await;

        Ok(())
    }
}

/// Changed for Dirac: the devices, of those listed, that may get a
/// to-device message now ([`Client::send_encrypted_to_device_checked`]).
#[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
pub type RecipientCheck = Arc<
    dyn Fn(
            Vec<(OwnedUserId, OwnedDeviceId)>,
        ) -> matrix_sdk_common::BoxFuture<'static, Vec<(OwnedUserId, OwnedDeviceId)>>
        + Send
        + Sync,
>;
/// Changed for Dirac: the devices, of those listed, that may get a
/// to-device message now ([`Client::send_encrypted_to_device_checked`]).
#[cfg(all(feature = "experimental-send-custom-to-device", target_family = "wasm"))]
pub type RecipientCheck = Arc<
    dyn Fn(
        Vec<(OwnedUserId, OwnedDeviceId)>,
    ) -> matrix_sdk_common::BoxFuture<'static, Vec<(OwnedUserId, OwnedDeviceId)>>,
>;

/// Changed for Dirac: how many times a checked to-device send is tried
/// again when the homeserver cannot be reached.
#[cfg(feature = "experimental-send-custom-to-device")]
const CHECKED_SEND_RETRIES: u32 = 2;

#[cfg(feature = "experimental-send-custom-to-device")]
impl Client {
    /// Olm-encrypt a raw to-device message and send it to a set of recipient
    /// devices.
    ///
    /// If there are a lot of recipient devices multiple `/sendToDevice`
    /// requests might be sent out.
    ///
    /// The content is always encrypted.
    ///
    /// # Arguments
    ///
    /// - `event_type` - The type of the to-device event to send.
    /// - `recipients` - The devices to send the message to, as a `user id ->
    ///   device ids` map. [`DeviceIdOrAllDevices::AllDevices`] targets every
    ///   device of that user we know about.
    ///
    /// - `content` - The content of the to-device event, encrypted for and sent
    ///   to every recipient.
    ///
    /// # Returns
    ///
    /// The devices that did _not_ receive the message, as a
    /// `user id -> device ids` map. A device can end up in there because it is
    /// unknown to us, because the sharing strategy excluded it, or because
    /// encrypting for it or sending to it failed. An empty map means every
    /// recipient was served.
    ///
    /// [`send_event_to_device`]: ruma::api::client::to_device::send_event_to_device
    pub async fn send_encrypted_to_device(
        &self,
        event_type: &ToDeviceEventType,
        recipients: BTreeMap<OwnedUserId, Vec<DeviceIdOrAllDevices>>,
        content: Raw<AnyToDeviceEventContent>,
    ) -> Result<BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>> {
        let mut failures: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>> = BTreeMap::new();
        let mut recipient_devices = Vec::<_>::new();

        // Find out the actual user devices from their name/wildcard
        for (user_id, recipient_device_ids) in recipients {
            let (devices, unknown_devices) =
                self.resolve_recipient_devices(&user_id, recipient_device_ids).await?;
            recipient_devices.extend(devices);
            if !unknown_devices.is_empty() {
                failures.insert(user_id, unknown_devices);
            }
        }

        if !recipient_devices.is_empty() {
            let encrypt_and_send_failures = self
                .encryption()
                .encrypt_and_send_raw_to_device(
                    recipient_devices.iter().collect(),
                    &event_type.to_string(),
                    content,
                    CollectStrategy::AllDevices,
                )
                .await?;

            for (user_id, device_id) in encrypt_and_send_failures {
                failures.entry(user_id).or_default().push(device_id)
            }
        }

        Ok(failures)
    }

    /// Changed for Dirac: as [`Client::send_encrypted_to_device`], for
    /// recipients that may stop being entitled to the message while it is
    /// on its way. `check` keeps the devices that may still get it: it is
    /// asked right before the devices are resolved and keys claimed, and
    /// again right before every attempt to send, the SDK's own retries
    /// included (they are made here, each after a new check). A device
    /// left out is not counted as a failure.
    pub(crate) async fn send_encrypted_to_device_checked(
        &self,
        event_type: &ToDeviceEventType,
        recipients: BTreeMap<OwnedUserId, Vec<DeviceIdOrAllDevices>>,
        content: Raw<AnyToDeviceEventContent>,
        check: &RecipientCheck,
    ) -> Result<BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>> {
        let mut failures: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>> = BTreeMap::new();
        let mut recipient_devices = Vec::<Device>::new();
        for (user_id, recipient_device_ids) in recipients {
            let (devices, unknown_devices) =
                self.resolve_recipient_devices(&user_id, recipient_device_ids).await?;
            recipient_devices.extend(devices);
            if !unknown_devices.is_empty() {
                failures.insert(user_id, unknown_devices);
            }
        }
        let listed = recipient_devices
            .iter()
            .map(|device| (device.user_id().to_owned(), device.device_id().to_owned()))
            .collect();
        let allowed: BTreeSet<_> = check(listed).await.into_iter().collect();
        recipient_devices.retain(|device| {
            allowed.contains(&(device.user_id().to_owned(), device.device_id().to_owned()))
        });
        if recipient_devices.is_empty() {
            return Ok(failures);
        }

        self.claim_one_time_keys(recipient_devices.iter().map(|device| device.user_id())).await?;
        let (requests, withhelds) = {
            let olm = self.olm_machine().await;
            let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
            olm.encrypt_content_for_devices(
                recipient_devices.into_iter().map(|device| device.deref().clone()).collect(),
                &event_type.to_string(),
                &content
                    .deserialize_as::<serde_json::Value>()
                    .expect("Deserialize as Value will always work"),
                CollectStrategy::AllDevices,
            )
            .await?
        };
        for (device, _) in withhelds {
            failures
                .entry(device.user_id().to_owned())
                .or_default()
                .push(device.device_id().to_owned());
        }

        for request in requests {
            let mut messages = request.messages.clone();
            let mut attempt = 0;
            loop {
                let listed = messages
                    .iter()
                    .flat_map(|(user_id, devices)| {
                        devices.keys().filter_map(|device| {
                            as_variant!(device, DeviceIdOrAllDevices::DeviceId)
                                .map(|device_id| (user_id.clone(), device_id.clone()))
                        })
                    })
                    .collect();
                let allowed: BTreeSet<_> = check(listed).await.into_iter().collect();
                messages.retain(|user_id, devices| {
                    devices.retain(|device, _| {
                        as_variant!(device, DeviceIdOrAllDevices::DeviceId).is_some_and(
                            |device_id| allowed.contains(&(user_id.clone(), device_id.clone())),
                        )
                    });
                    !devices.is_empty()
                });
                if messages.is_empty() {
                    break;
                }
                let ruma_request = RumaToDeviceRequest::new_raw(
                    request.event_type.clone(),
                    request.txn_id.clone(),
                    messages.clone(),
                );
                let sent = self
                    .send_inner(
                        ruma_request,
                        Some(RequestConfig::new().disable_retry()),
                        Default::default(),
                    )
                    .await;
                if sent.is_ok() {
                    break;
                }
                if attempt < CHECKED_SEND_RETRIES {
                    attempt += 1;
                    sleep(Duration::from_millis(500 << attempt)).await;
                    continue;
                }
                for (user_id, devices) in messages {
                    for device in devices.into_keys() {
                        if let DeviceIdOrAllDevices::DeviceId(device_id) = device {
                            failures.entry(user_id.clone()).or_default().push(device_id);
                        }
                    }
                }
                break;
            }
        }

        Ok(failures)
    }

    /// Resolve the devices ([`Device`]) of a single user from a list of
    /// DeviceIdOrAllDevices.
    ///
    /// # Returns
    ///
    /// A tuple of the [`Device`]s we know about and should send to, and the
    /// device IDs that were explicitly requested but are unknown to us.
    /// [`DeviceIdOrAllDevices::AllDevices`] never yields unknown devices.
    async fn resolve_recipient_devices(
        &self,
        user_id: &UserId,
        recipient_device_ids: Vec<DeviceIdOrAllDevices>,
    ) -> Result<(Vec<Device>, Vec<OwnedDeviceId>)> {
        let user_devices = self.encryption().get_user_devices(user_id).await?;

        if recipient_device_ids.contains(&DeviceIdOrAllDevices::AllDevices) {
            // If the user wants to send to all devices, there's nothing to
            // filter and no need to inspect other entries in the user's device
            // list.
            let devices: Vec<_> = user_devices.devices().collect();

            if devices.is_empty() {
                warn!(
                    "Recipient list contains `AllDevices` but no devices found for user {user_id}."
                );
            }
            if recipient_device_ids.len() > 1 {
                warn!(
                    "The recipient_device_ids list for {user_id} contains both `AllDevices` and explicit `DeviceId` entries. Only consider `AllDevices`",
                );
            }

            Ok((devices, Vec::new()))
        } else {
            // If the user wants to send to only some devices, filter out any
            // devices that aren't part of the recipient_device_ids list.
            let (found_device_ids, devices): (BTreeSet<_>, Vec<_>) = user_devices
                .devices()
                .map(|device| (device.device_id().to_owned(), device))
                .filter(|(device_id, _)| {
                    recipient_device_ids
                        .contains(&DeviceIdOrAllDevices::DeviceId(device_id.clone()))
                })
                .unzip();

            let requested_device_ids: BTreeSet<_> = recipient_device_ids
                .into_iter()
                .filter_map(|d| as_variant!(d, DeviceIdOrAllDevices::DeviceId))
                .collect();

            // Let's now find any devices that are part of the
            // recipient_device_ids list but were not found in our store.
            let missing_devices =
                requested_device_ids.difference(&found_device_ids).map(ToOwned::to_owned).collect();

            Ok((devices, missing_devices))
        }
    }
}

#[cfg(any(feature = "testing", test))]
impl Client {
    /// Get the olm machine, for testing purposes only.
    pub async fn olm_machine_for_testing(&self) -> RwLockReadGuard<'_, Option<OlmMachine>> {
        self.olm_machine().await
    }

    /// Aborts the client's bundle receiver task, for testing purposes only.
    pub fn abort_bundle_receiver_task(&self) {
        let tasks = self.inner.e2ee.tasks.lock();
        if let Some(task) = tasks.receive_historic_room_key_bundles.as_ref() {
            task.abort()
        }
    }
}

/// A high-level API to manage the client's encryption.
///
/// To get this, use [`Client::encryption()`].
#[derive(Debug, Clone)]
pub struct Encryption {
    /// The underlying client.
    client: Client,
}

impl Encryption {
    pub(crate) fn new(client: Client) -> Self {
        Self { client }
    }

    /// Returns the current encryption settings for this client.
    pub(crate) fn settings(&self) -> EncryptionSettings {
        self.client.inner.e2ee.encryption_settings
    }

    /// Get the public ed25519 key of our own device. This is usually what is
    /// called the fingerprint of the device.
    pub async fn ed25519_key(&self) -> Option<String> {
        self.client.olm_machine().await.as_ref().map(|o| o.identity_keys().ed25519.to_base64())
    }

    /// Get the public Curve25519 key of our own device.
    pub async fn curve25519_key(&self) -> Option<Curve25519PublicKey> {
        self.client.olm_machine().await.as_ref().map(|o| o.identity_keys().curve25519)
    }

    /// Get the current device creation timestamp.
    pub async fn device_creation_timestamp(&self) -> MilliSecondsSinceUnixEpoch {
        match self.get_own_device().await {
            Ok(Some(device)) => device.first_time_seen_ts(),
            // Should not happen, there should always be an own device
            _ => MilliSecondsSinceUnixEpoch::now(),
        }
    }

    /// This method will import all the private cross-signing keys and, if
    /// available, the private part of a backup key and its accompanying version
    /// into the store.
    ///
    /// Importing all the secrets will mark the device as verified and enable
    /// backups if a backup key was available in the bundle.
    ///
    /// **Warning**: Only import this from a trusted source, i.e. if an existing
    /// device is sharing this with a new device.
    ///
    /// **Warning*: Only call this method right after logging in and before the
    /// initial sync has been started.
    pub async fn import_secrets_bundle(
        &self,
        bundle: &SecretsBundle,
    ) -> Result<(), BundleImportError> {
        self.import_secrets_bundle_impl(bundle).await?;

        // Upload the device keys, this will ensure that other devices see us as
        // a fully verified device as soon as this method returns.
        self.ensure_device_keys_upload().await?;
        self.wait_for_e2ee_initialization_tasks().await;

        // If our initialization tasks completed before we imported the secrets
        // bundle, backups might not have been enabled.
        //
        // In this case attempt to enable them again.
        if !self.backups().are_enabled().await {
            self.backups().maybe_resume_backups().await?;
        }

        Ok(())
    }

    pub(crate) async fn import_secrets_bundle_impl(
        &self,
        bundle: &SecretsBundle,
    ) -> Result<(), SecretImportError> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine =
            olm_machine.as_ref().expect("This should only be called once we have an OlmMachine");

        olm_machine.store().import_secrets_bundle(bundle).await
    }

    /// Get the status of the private cross signing keys.
    ///
    /// This can be used to check which private cross signing keys we have
    /// stored locally.
    pub async fn cross_signing_status(&self) -> Option<CrossSigningStatus> {
        let olm = self.client.olm_machine().await;
        let machine = olm.as_ref()?;
        Some(machine.cross_signing_status().await)
    }

    /// Does the user have devices, other than the current one, that the
    /// current device can verify against?
    ///
    /// The device must be signed by the user's cross-signing key, must support
    /// Olm (have a Curve25519 key), and must not be a dehydrated device.
    pub async fn has_devices_to_verify_against(&self) -> Result<bool> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        self.ensure_initial_key_query().await?;

        let devices = olm_machine.get_user_devices(olm_machine.user_id(), None).await?;

        Ok(devices.has_other_devices_to_verify_against())
    }

    /// Get all the tracked users we know about
    ///
    /// Tracked users are users for which we keep the device list of E2EE
    /// capable devices up to date.
    pub async fn tracked_users(&self) -> Result<HashSet<OwnedUserId>, CryptoStoreError> {
        if let Some(machine) = self.client.olm_machine().await.as_ref() {
            machine.tracked_users().await
        } else {
            Ok(HashSet::new())
        }
    }

    /// Get a [`Subscriber`] for the [`VerificationState`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::{Client, encryption};
    /// use url::Url;
    ///
    /// # async {
    /// let homeserver = Url::parse("http://example.com")?;
    /// let client = Client::new(homeserver).await?;
    /// let mut subscriber = client.encryption().verification_state();
    ///
    /// let current_value = subscriber.get();
    ///
    /// println!("The current verification state is: {current_value:?}");
    ///
    /// if let Some(verification_state) = subscriber.next().await {
    ///     println!("Received verification state update {:?}", verification_state)
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub fn verification_state(&self) -> Subscriber<VerificationState> {
        self.client.inner.verification_state.subscribe_reset()
    }

    /// Get a verification object with the given flow id.
    pub async fn get_verification(&self, user_id: &UserId, flow_id: &str) -> Option<Verification> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref()?;
        #[allow(clippy::bind_instead_of_map)]
        olm.get_verification(user_id, flow_id).and_then(|v| match v {
            matrix_sdk_base::crypto::Verification::SasV1(sas) => {
                Some(SasVerification { inner: sas, client: self.client.clone() }.into())
            }
            #[cfg(feature = "qrcode")]
            matrix_sdk_base::crypto::Verification::QrV1(qr) => {
                Some(verification::QrVerification { inner: qr, client: self.client.clone() }.into())
            }
            _ => None,
        })
    }

    /// Get a `VerificationRequest` object for the given user with the given
    /// flow id.
    pub async fn get_verification_request(
        &self,
        user_id: &UserId,
        flow_id: impl AsRef<str>,
    ) -> Option<VerificationRequest> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref()?;

        olm.get_verification_request(user_id, flow_id)
            .map(|r| VerificationRequest { inner: r, client: self.client.clone() })
    }

    // Changed for Dirac: so that no request another device sends is missed,
    // whichever way it reaches us.
    /// Receive the verification requests other devices send us, as they are
    /// taken in: from a sync, from a room's history, from an event decrypted
    /// late, or once the keys of the device that sent one arrive.
    ///
    /// A request that was known already is not sent again, and one missed
    /// by a reader that lagged too far behind is skipped. `None` before the
    /// client is logged in.
    pub async fn incoming_verification_requests(
        &self,
    ) -> Option<impl Stream<Item = VerificationRequest> + use<>> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref()?;
        let client = self.client.clone();

        Some(
            olm.incoming_verification_requests()
                .map(move |inner| VerificationRequest { inner, client: client.clone() }),
        )
    }

    // Changed for Dirac: an entry for verification events that no sync
    // brings, so that a request sent to the user before they joined the room
    // can still be answered.
    /// Take in a verification event of a room that was read from its history
    /// rather than received in a sync.
    ///
    /// The sync gives a room that was just joined only its latest events, so
    /// a verification request that another user sent to the room before the
    /// user joined it never reaches the verification machine. An application
    /// that reads the room's recent history after a join can hand such an
    /// event over here, and then find the request with
    /// [`Encryption::get_verification_request`].
    ///
    /// Only a direct chat is read this way: a joined room whose only other
    /// active member is the one who asks. Taken are a request from that
    /// member addressed to the user, and a cancel or done of either of them,
    /// which ends a request the same history holds. Anything else is ignored,
    /// and a request gets the checks of one from a sync: one that is too old,
    /// addressed to someone else or from a device whose keys are unknown is
    /// not taken.
    pub async fn receive_room_verification_event(
        &self,
        room_id: &RoomId,
        event: &AnySyncMessageLikeEvent,
    ) -> Result<()> {
        let Some(room) = self.client.get_room(room_id) else { return Ok(()) };
        let Some(own) = self.client.user_id() else { return Ok(()) };
        let Some(other) = direct_chat_partner(&room).await? else {
            debug!(%room_id, "Not taking a verification event from the history of a group room");
            return Ok(());
        };
        let sender = event.sender();
        let allowed = match event {
            AnySyncMessageLikeEvent::RoomMessage(SyncMessageLikeEvent::Original(message)) => {
                matches!(
                    &message.content.msgtype,
                    MessageType::VerificationRequest(request) if request.to == own
                ) && sender == other
            }
            AnySyncMessageLikeEvent::KeyVerificationCancel(_)
            | AnySyncMessageLikeEvent::KeyVerificationDone(_) => sender == other || sender == own,
            _ => false,
        };
        if !allowed {
            return Ok(());
        }
        self.receive_late_verification_event(&event.clone().into_full_event(room_id.to_owned()))
            .await
    }

    /// Changed for Dirac: hands a verification event that the sync did not
    /// pass on to the verification machine, with the same filtering: only
    /// verification events are taken, and only when the client handles
    /// verification events. The event cache uses it for an event it could
    /// decrypt only after its room key arrived; the sync had seen it as
    /// undecryptable, and a request, or a step of a verification under way,
    /// was lost.
    pub(crate) async fn receive_late_verification_event(
        &self,
        event: &AnyMessageLikeEvent,
    ) -> Result<()> {
        if !self.client.base_client().handle_verification_events {
            return Ok(());
        }
        let relevant = match event {
            AnyMessageLikeEvent::RoomMessage(MessageLikeEvent::Original(original)) => {
                matches!(original.content.msgtype, MessageType::VerificationRequest(_))
            }
            AnyMessageLikeEvent::KeyVerificationReady(_)
            | AnyMessageLikeEvent::KeyVerificationStart(_)
            | AnyMessageLikeEvent::KeyVerificationCancel(_)
            | AnyMessageLikeEvent::KeyVerificationAccept(_)
            | AnyMessageLikeEvent::KeyVerificationKey(_)
            | AnyMessageLikeEvent::KeyVerificationMac(_)
            | AnyMessageLikeEvent::KeyVerificationDone(_) => true,
            _ => false,
        };
        if !relevant {
            return Ok(());
        }
        {
            let olm = self.client.olm_machine().await;
            let Some(olm) = olm.as_ref() else {
                return Ok(());
            };
            olm.receive_verification_event(event).await?;
        }
        // No sync response carries what the verification answers to it (the
        // next step, or the signatures of what it verified), so it would wait
        // for the next one, a long poll away. Sent aside, so that the event
        // cache does not wait for the homeserver to read its other events.
        let client = self.client.clone();
        spawn(async move {
            if let Err(error) = client.send_outgoing_verification_requests().await {
                warn!(?error, "Couldn't send what a verification answers to an event read late");
            }
        });
        Ok(())
    }

    /// Get a specific device of a user.
    ///
    /// # Arguments
    ///
    /// - `user_id` - The unique id of the user that the device belongs to.
    /// - `device_id` - The unique id of the device.
    ///
    /// Returns a `Device` if one is found and the crypto store didn't throw an
    /// error.
    ///
    /// This will always return None if the client hasn't been logged in.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, ruma::{device_id, user_id}};
    /// # use url::Url;
    /// # async {
    /// # let alice = user_id!("@alice:example.org");
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// if let Some(device) =
    ///     client.encryption().get_device(alice, device_id!("DEVICEID")).await?
    /// {
    ///     println!("{:?}", device.is_verified());
    ///
    ///     if !device.is_verified() {
    ///         let verification = device.request_verification().await?;
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn get_device(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<Option<Device>, CryptoStoreError> {
        let olm = self.client.olm_machine().await;
        let Some(machine) = olm.as_ref() else { return Ok(None) };
        let device = machine.get_device(user_id, device_id, None).await?;
        Ok(device.map(|d| Device { inner: d, client: self.client.clone() }))
    }

    /// A convenience method to retrieve your own device from the store.
    ///
    /// This is the same as calling [`Encryption::get_device()`] with your own
    /// user and device ID.
    ///
    /// This will always return a device, unless you are not logged in.
    pub async fn get_own_device(&self) -> Result<Option<Device>, CryptoStoreError> {
        let olm = self.client.olm_machine().await;
        let Some(machine) = olm.as_ref() else { return Ok(None) };
        let device = machine.get_device(machine.user_id(), machine.device_id(), None).await?;
        Ok(device.map(|d| Device { inner: d, client: self.client.clone() }))
    }

    /// Get a map holding all the devices of an user.
    ///
    /// This will always return an empty map if the client hasn't been logged
    /// in.
    ///
    /// # Arguments
    ///
    /// - `user_id` - The unique id of the user that the devices belong to.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, ruma::user_id};
    /// # use url::Url;
    /// # async {
    /// # let alice = user_id!("@alice:example.org");
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let devices = client.encryption().get_user_devices(alice).await?;
    ///
    /// for device in devices.devices() {
    ///     println!("{device:?}");
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn get_user_devices(&self, user_id: &UserId) -> Result<UserDevices, Error> {
        let devices = self
            .client
            .olm_machine()
            .await
            .as_ref()
            .ok_or(Error::NoOlmMachine)?
            .get_user_devices(user_id, None)
            .await?;

        Ok(UserDevices { inner: devices, client: self.client.clone() })
    }

    /// Get the E2EE identity of a user from the crypto store.
    ///
    /// Usually, we only have the E2EE identity of a user locally if the user is
    /// tracked, meaning that we are both members of the same encrypted room.
    ///
    /// To get the E2EE identity of a user even if it is not available locally
    /// use [`Encryption::request_user_identity()`].
    ///
    /// # Arguments
    ///
    /// - `user_id` - The unique id of the user that the identity belongs to.
    ///
    /// Returns a `UserIdentity` if one is found and the crypto store didn't
    /// throw an error.
    ///
    /// This will always return None if the client hasn't been logged in.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, ruma::user_id};
    /// # use url::Url;
    /// # async {
    /// # let alice = user_id!("@alice:example.org");
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let user = client.encryption().get_user_identity(alice).await?;
    ///
    /// if let Some(user) = user {
    ///     println!("{:?}", user.is_verified());
    ///
    ///     let verification = user.request_verification().await?;
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn get_user_identity(
        &self,
        user_id: &UserId,
    ) -> Result<Option<UserIdentity>, CryptoStoreError> {
        let olm = self.client.olm_machine().await;
        let Some(olm) = olm.as_ref() else { return Ok(None) };
        let identity = olm.get_identity(user_id, None).await?;

        Ok(identity.map(|i| UserIdentity::new(self.client.clone(), i)))
    }

    /// Get the E2EE identity of a user from the homeserver.
    ///
    /// The E2EE identity returned is always guaranteed to be up-to-date. If the
    /// E2EE identity is not found, it should mean that the user did not set up
    /// cross-signing.
    ///
    /// If you want the E2EE identity of a user without making a request to the
    /// homeserver, use [`Encryption::get_user_identity()`] instead.
    ///
    /// # Arguments
    ///
    /// - `user_id` - The ID of the user that the identity belongs to.
    ///
    /// Returns a [`UserIdentity`] if one is found. Returns an error if there
    /// was an issue with the crypto store or with the request to the
    /// homeserver.
    ///
    /// This will always return `None` if the client hasn't been logged in.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, ruma::user_id};
    /// # use url::Url;
    /// # async {
    /// # let alice = user_id!("@alice:example.org");
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let user = client.encryption().request_user_identity(alice).await?;
    ///
    /// if let Some(user) = user {
    ///     println!("User is verified: {:?}", user.is_verified());
    ///
    ///     let verification = user.request_verification().await?;
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn request_user_identity(&self, user_id: &UserId) -> Result<Option<UserIdentity>> {
        let olm = self.client.olm_machine().await;
        let Some(olm) = olm.as_ref() else { return Ok(None) };

        let (request_id, request) = olm.query_keys_for_users(iter::once(user_id));
        self.client.keys_query(&request_id, request.device_keys).await?;

        let identity = olm.get_identity(user_id, None).await?;
        Ok(identity.map(|i| UserIdentity::new(self.client.clone(), i)))
    }

    /// Returns a stream of device updates, allowing users to listen for
    /// notifications about new or changed devices.
    ///
    /// The stream produced by this method emits updates whenever a new device
    /// is discovered or when an existing device's information is changed. Users
    /// can subscribe to this stream and receive updates in real-time.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::Client;
    /// # use ruma::{device_id, user_id};
    /// # use std::pin::pin;
    /// # use futures_util::StreamExt;
    /// # let client: Client = unimplemented!();
    /// # async {
    /// let devices_stream = client.encryption().devices_stream().await?;
    /// let user_id = client
    ///     .user_id()
    ///     .expect("We should know our user id after we have logged in");
    /// let mut devices_stream = pin!(devices_stream);
    ///
    /// for device_updates in devices_stream.next().await {
    ///     if let Some(user_devices) = device_updates.new.get(user_id) {
    ///         for device in user_devices.values() {
    ///             println!("A new device has been added {}", device.device_id());
    ///         }
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn devices_stream(&self) -> Result<impl Stream<Item = DeviceUpdates> + use<>> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        let client = self.client.to_owned();

        Ok(olm
            .store()
            .devices_stream()
            .map(move |updates| DeviceUpdates::new(client.to_owned(), updates)))
    }

    /// Returns a stream of user identity updates, allowing users to listen for
    /// notifications about new or changed user identities.
    ///
    /// The stream produced by this method emits updates whenever a new user
    /// identity is discovered or when an existing identities information is
    /// changed. Users can subscribe to this stream and receive updates in
    /// real-time.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::Client;
    /// # use ruma::{device_id, user_id};
    /// # use std::pin::pin;
    /// # use futures_util::StreamExt;
    /// # let client: Client = unimplemented!();
    /// # async {
    /// let identities_stream =
    ///     client.encryption().user_identities_stream().await?;
    /// let mut identities_stream = pin!(identities_stream);
    ///
    /// for identity_updates in identities_stream.next().await {
    ///     for (_, identity) in identity_updates.new {
    ///         println!("A new identity has been added {}", identity.user_id());
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn user_identities_stream(
        &self,
    ) -> Result<impl Stream<Item = IdentityUpdates> + use<>> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        let client = self.client.to_owned();

        Ok(olm
            .store()
            .user_identities_stream()
            .map(move |updates| IdentityUpdates::new(client.to_owned(), updates)))
    }

    /// Create and upload a new cross signing identity.
    ///
    /// # Arguments
    ///
    /// - `auth_data` - This request requires user interactive auth, the first
    ///   request needs to set this to `None` and will always fail with an
    ///   `UiaaResponse`. The response will contain information for the
    ///   interactive auth and the same request needs to be made but this time
    ///   with some `auth_data` provided.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use std::collections::BTreeMap;
    /// # use matrix_sdk::{ruma::api::client::uiaa, Client};
    /// # use url::Url;
    /// # use serde_json::json;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// if let Err(e) = client.encryption().bootstrap_cross_signing(None).await {
    ///     if let Some(response) = e.as_uiaa_response() {
    ///         let mut password = uiaa::Password::new(
    ///             uiaa::UserIdentifier::Matrix(uiaa::MatrixUserIdentifier::new(
    ///                 "example".to_owned(),
    ///             )),
    ///             "wordpass".to_owned(),
    ///         );
    ///         password.session = response.session.clone();
    ///
    ///         client
    ///             .encryption()
    ///             .bootstrap_cross_signing(Some(uiaa::AuthData::Password(
    ///                 password,
    ///             )))
    ///             .await
    ///             .expect("Couldn't bootstrap cross signing")
    ///     } else {
    ///         panic!("Error during cross signing bootstrap {:#?}", e);
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn bootstrap_cross_signing(&self, auth_data: Option<AuthData>) -> Result<()> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;

        // Changed for Dirac: a reset whose keys the homeserver may have taken
        // holds the only private keys of the identity it may have. It is
        // settled first, as before a new reset: an identity set up or
        // uploaded in the meantime would replace it in the store, and on the
        // homeserver. If it doesn't settle, nothing is set up. If the
        // homeserver has no identity of ours, its keys are uploaded again:
        // the app may have stopped before they went out.
        let activity = self.client.inner.e2ee.reset_activity.clone();
        let _turn = activity.take_turn().await;
        if let Settled::Resume(pending) = self.settle_before_reset(olm, false).await? {
            return self.resume_reset_upload(olm, pending, auth_data).await;
        }

        let CrossSigningBootstrapRequests {
            upload_signing_keys_req,
            upload_keys_req,
            upload_signatures_req,
        } = olm.bootstrap_cross_signing(false).await?;

        let mut upload_signing_keys_req: upload_signing_keys::v3::Request =
            upload_signing_keys_req.into();
        upload_signing_keys_req.auth = auth_data;

        if let Some(req) = upload_keys_req {
            self.client.send_outgoing_request(req).await?;
        }
        self.client.send::<upload_signing_keys::v3::Request>(upload_signing_keys_req).await?;
        self.client.send(upload_signatures_req).await?;
        self.query_own_keys(olm).await;

        Ok(())
    }

    /// Reset the cross-signing keys.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use matrix_sdk::encryption::CrossSigningResetAuthType;
    ///
    /// # async {
    /// # let homeserver = url::Url::parse("http://example.com")?;
    /// # let client = matrix_sdk::Client::new(homeserver).await?;
    /// # let user_id = unimplemented!();
    /// let encryption = client.encryption();
    ///
    /// if let Some(handle) = encryption.reset_cross_signing().await? {
    ///     match handle.auth_type() {
    ///         CrossSigningResetAuthType::Uiaa(uiaa) => {
    ///             let password = "1234".to_owned();
    ///
    ///             if let Some(auth) = uiaa.as_password_auth_data(user_id, password) {
    ///                 handle.auth(auth).await?;
    ///             }
    ///         }
    ///         CrossSigningResetAuthType::OAuth(oauth) => {
    ///             println!(
    ///                 "To reset your end-to-end encryption cross-signing identity, \
    ///                 you first need to approve it at {}",
    ///                 oauth.approval_url
    ///             );
    ///
    ///             handle.auth(oauth.as_auth_data()).await?;
    ///         }
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn reset_cross_signing(&self) -> Result<Option<CrossSigningResetHandle>> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;

        // Changed for Dirac: the identity the reset replaces is noted, so
        // that a response that still has it is recognized as outdated. If we
        // don't know it yet, the homeserver says.
        //
        // One reset at a time is started or uploads its keys, and a new one
        // supersedes an earlier one that waits for the user, see
        // `CrossSigningResetHandle::auth()`. An earlier reset whose keys the
        // homeserver may have taken is settled first, so that the identity
        // this one replaces is the one the homeserver has.
        let activity = self.client.inner.e2ee.reset_activity.clone();
        let _turn = activity.take_turn().await;
        let generation = activity.next_generation();
        self.settle_before_reset(olm, true).await?;
        let mut replaced_master_key = self.own_master_key(olm).await;
        if replaced_master_key.is_none() || olm.pending_cross_signing_reset().await?.is_some() {
            self.query_own_keys(olm).await;
            replaced_master_key = self.own_master_key(olm).await;
        }
        let open = activity.open();
        let handle = olm.reset_cross_signing().await?;

        // Changed for Dirac: the new identity is saved before its keys go out,
        // so that it isn't lost if the homeserver accepts them and we never
        // hear of it, and the store notes that they may have reached it.
        handle.save_pending().await?;
        handle.mark_sent().await?;

        // Upload the signing keys first, since if the user bails out of the
        // reset flow, we don't want to have overwritten our identity in
        // the store. Someone waits on this: a limit the homeserver sets comes
        // back at once instead of being waited out.
        let upload = activity.upload();
        let uploaded = self
            .client
            .send::<upload_signing_keys::v3::Request>(handle.upload_signing_keys_req().into())
            .with_request_config(Some(self.client.request_config().disable_retry()))
            .await;
        if let Err(error) = uploaded {
            drop(upload);
            if let Ok(Some(auth_type)) = CrossSigningResetAuthType::new(&error) {
                // The homeserver took nothing yet.
                handle.mark_refused().await?;
                let client = self.client.clone();

                Ok(Some(CrossSigningResetHandle::new(
                    client,
                    handle,
                    auth_type,
                    replaced_master_key,
                    open,
                    generation,
                )))
            } else if is_refusal(&error) {
                handle.discard().await?;
                Err(error.into())
            } else {
                // Changed for Dirac: the homeserver may have accepted the keys
                // without us hearing of it. Asking it commits the reset if so.
                let expected = handle.master_key().map(|key| key.to_base64());
                drop(open);
                self.query_own_keys(olm).await;

                if expected.is_some() && self.own_master_key(olm).await == expected {
                    Ok(None)
                } else {
                    Err(error.into())
                }
            }
        } else {
            self.commit_reset(olm, handle, replaced_master_key, upload).await?;

            Ok(None)
        }
    }

    /// Changed for Dirac: upload the keys of a pending reset again, while the
    /// homeserver has no identity of ours, with `auth_data` if the homeserver
    /// asked for it, and commit the reset once it takes them.
    ///
    /// The homeserver is asked right before the upload, which goes out only if
    /// it serves no identity of ours and we know of none: one another device
    /// set up since is never replaced. The upload goes out once, without the
    /// client's retries, which would send it again later without asking.
    ///
    /// A question of the homeserver goes back to the caller, and the reset
    /// stays pending, to be uploaded again with the answer. A refusal of this
    /// upload says nothing of the earlier one, which may have reached the
    /// homeserver all the same: the reset stays pending as it was, also
    /// without an answer.
    async fn resume_reset_upload(
        &self,
        olm: &OlmMachine,
        pending: UncommittedCrossSigningReset,
        auth_data: Option<AuthData>,
    ) -> Result<()> {
        let (request_id, request) = olm.query_keys_for_users([olm.user_id()]);
        let (_, served) = self.client.keys_query_served(&request_id, request.device_keys).await?;
        match served {
            ServedIdentity::Committed => return Ok(()),
            ServedIdentity::None if self.own_master_key(olm).await.is_none() => {}
            _ => {
                return Err(Error::UnknownError(
                    "the homeserver has an identity of ours now; a reset that may have reached \
                     it is still pending"
                        .into(),
                ));
            }
        }

        info!(
            "Uploading the keys of a pending reset again, the homeserver has no identity of ours"
        );
        let mut request: upload_signing_keys::v3::Request =
            pending.upload_signing_keys_req().into();
        request.auth = auth_data;

        let upload = self.client.inner.e2ee.reset_activity.upload();
        let config = self.client.request_config().disable_retry();
        match self.client.send(request).with_request_config(Some(config)).await {
            Ok(_) => self.commit_reset(olm, pending, None, upload).await,
            Err(error) => {
                drop(upload);
                Err(error.into())
            }
        }
    }

    /// Changed for Dirac: commit a reset whose keys the homeserver accepted,
    /// which replaced the identity with the given master key, and upload the
    /// signatures of the new identity.
    ///
    /// The replaced identity is noted first: from now on, a `/keys/query`
    /// response that has it is outdated. A response processed after the
    /// commit would otherwise remove the new private keys.
    ///
    /// The upload the homeserver took counts as under way until the reset is
    /// committed, `upload`: a response processed before then leaves our own
    /// identity out and is asked again, see [`Client::keys_query()`]. The
    /// identity we have at the commit was taken before the upload went out,
    /// and only it is noted as replaced; one another device made after the
    /// upload is taken by the query that follows the commit.
    async fn commit_reset(
        &self,
        olm: &OlmMachine,
        handle: UncommittedCrossSigningReset,
        replaced: Option<String>,
        upload: ResetGuard,
    ) -> Result<()> {
        let upload_signatures_req = {
            let mut resets = self.client.inner.e2ee.cross_signing_resets.write().await;
            let new = handle.master_key().map(|key| key.to_base64());
            resets.add(olm, replaced, new.as_deref()).await?;
            // Another device may have reset the identity while the user
            // approved ours, and we took that identity before the keys went
            // out: ours replaced it too. A query may also have committed ours
            // already.
            resets.add(olm, self.own_master_key(olm).await, new.as_deref()).await?;
            handle.owe_signatures().await?;
            handle.commit().await?
        };
        drop(upload);

        self.upload_reset_signatures(olm, upload_signatures_req).await?;

        // Query our own device keys since we just updated them.
        self.query_own_keys(olm).await;

        Ok(())
    }

    /// Changed for Dirac: upload the signatures of a committed reset's new
    /// identity, followed by any pending device keys. The signatures go
    /// first, since a failed device keys upload is retried after the next
    /// sync, while a failed signatures upload is not.
    ///
    /// Until they went out, the store has them as owed, and the next start
    /// sends them, see [`OlmMachine::owed_reset_signatures()`]. A refusal
    /// for good ends that too: the same signatures would be refused again.
    /// A rate limit, a timeout or a lost login does not.
    async fn upload_reset_signatures(
        &self,
        olm: &OlmMachine,
        upload_signatures_req: UploadSignaturesRequest,
    ) -> Result<()> {
        match self.client.send(upload_signatures_req).await {
            Ok(_) => olm.reset_signatures_uploaded().await?,
            Err(error) if is_final_refusal(&error) => {
                olm.reset_signatures_uploaded().await?;
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        }

        if let Some((_, request)) = olm.upload_device_keys().await? {
            self.client.send_outgoing_request(request.into()).await?;
        }

        Ok(())
    }

    /// Changed for Dirac: settle a reset whose new identity was saved and
    /// neither committed nor discarded, because the app stopped while it
    /// waited for the homeserver: our own keys are queried, and the query
    /// commits it if the homeserver has its keys, see [`Client::keys_query()`].
    ///
    /// The signatures of a reset that were not sent before the app stopped
    /// are sent then.
    pub(crate) async fn settle_pending_reset(&self) {
        let olm = self.client.olm_machine().await;
        let Some(olm) = olm.as_ref() else { return };

        match olm.pending_cross_signing_reset().await {
            Ok(Some(_)) => self.query_own_keys(olm).await,
            Ok(None) => {}
            Err(error) => warn!("Couldn't read the pending identity reset: {error:?}"),
        }

        match olm.owed_reset_signatures().await {
            Ok(Some(request)) => {
                if let Err(error) = self.upload_reset_signatures(olm, request).await {
                    warn!("Couldn't upload the signatures of a reset: {error:?}");
                } else {
                    self.query_own_keys(olm).await;
                }
            }
            Ok(None) => {}
            Err(error) => warn!("Couldn't read the signatures a reset owes: {error:?}"),
        }
    }

    /// Changed for Dirac: settles a pending reset whose keys may have reached
    /// the homeserver, before a reset or the setup of a first identity: the
    /// pending one may hold the only private keys of the identity the
    /// homeserver has.
    ///
    /// Our own keys are queried, which commits it if the homeserver serves
    /// its keys, see [`Client::keys_query()`]. What else the homeserver
    /// serves never forgets it: an identity that passes the checks the
    /// `OlmMachine` makes is not shown to be newer than the pending one, nor
    /// made by the account, however often it is served.
    ///
    /// A reset the user starts, `replace`, then goes on, and replaces the
    /// pending one once it is committed: until then, both are pending. The
    /// setup of a first identity doesn't: it uploads the latest pending one's
    /// keys again if the homeserver has no identity of ours, see
    /// [`Settled::Resume`], and fails otherwise, leaving it pending. A query
    /// that fails, such as offline, fails both.
    async fn settle_before_reset(&self, olm: &OlmMachine, replace: bool) -> Result<Settled> {
        if sent_pending_reset(olm).await?.is_none() {
            return Ok(Settled::Nothing);
        }
        let (request_id, request) = olm.query_keys_for_users([olm.user_id()]);
        let (_, served) = self.client.keys_query_served(&request_id, request.device_keys).await?;

        let Some(pending) = sent_pending_reset(olm).await? else {
            return Ok(Settled::Nothing);
        };
        if replace {
            info!(
                "A reset the user started replaces a pending one whose keys may have reached \
                 the homeserver"
            );
            return Ok(Settled::Nothing);
        }
        if served == ServedIdentity::None {
            return Ok(Settled::Resume(pending));
        }
        Err(Error::UnknownError(
            "the homeserver did not say which identity it has; a reset that may have reached \
             it is still pending"
                .into(),
        ))
    }

    /// The master key of our own identity as we know it, unpadded base64.
    async fn own_master_key(&self, olm: &OlmMachine) -> Option<String> {
        let identity = olm.get_identity(olm.user_id(), None).await.ok().flatten()?;

        identity.own()?.master_key().get_first_key().map(|key| key.to_base64())
    }

    /// Query the user's own device keys, so that the signatures we just
    /// uploaded for our own device are reflected locally.
    ///
    /// This is best-effort: the signatures are already uploaded, so if this
    /// fails a later sync will pick them up.
    async fn query_own_keys(&self, olm: &OlmMachine) {
        let (request_id, request) = olm.query_keys_for_users([olm.user_id()]);
        if let Err(error) = self.client.keys_query(&request_id, request.device_keys).await {
            warn!(
                "Couldn't query our own keys after uploading cross-signing signatures: {error:?}"
            );
        }
    }

    /// Query the user's own device keys, if, and only if, we didn't have their
    /// identity in the first place.
    async fn ensure_initial_key_query(&self) -> Result<()> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        let user_id = olm_machine.user_id();

        if self.client.encryption().get_user_identity(user_id).await?.is_none() {
            let (request_id, request) = olm_machine.query_keys_for_users([olm_machine.user_id()]);
            self.client.keys_query(&request_id, request.device_keys).await?;
        }

        Ok(())
    }

    /// Create and upload a new cross signing identity, if that has not been
    /// done yet.
    ///
    /// This will only create a new cross-signing identity if the user had never
    /// done it before. If the user did it before, then this is a no-op.
    ///
    /// See also the documentation of [`Self::bootstrap_cross_signing`] for the
    /// behavior of this function.
    ///
    /// # Arguments
    ///
    /// - `auth_data` - This request requires user interactive auth, the first
    ///   request needs to set this to `None` and will always fail with an
    ///   `UiaaResponse`. The response will contain information for the
    ///   interactive auth and the same request needs to be made but this time
    ///   with some `auth_data` provided.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use std::collections::BTreeMap;
    /// # use matrix_sdk::{ruma::api::client::uiaa, Client};
    /// # use url::Url;
    /// # use serde_json::json;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// if let Err(e) = client.encryption().bootstrap_cross_signing_if_needed(None).await {
    ///     if let Some(response) = e.as_uiaa_response() {
    ///         let mut password = uiaa::Password::new(
    ///             uiaa::UserIdentifier::Matrix(uiaa::MatrixUserIdentifier::new("example".to_owned())),
    ///             "wordpass".to_owned(),
    ///         );
    ///         password.session = response.session.clone();
    ///
    ///         // Note, on the failed attempt we can use `bootstrap_cross_signing` immediately, to
    ///         // avoid checks.
    ///         client
    ///             .encryption()
    ///             .bootstrap_cross_signing(Some(uiaa::AuthData::Password(password)))
    ///             .await
    ///             .expect("Couldn't bootstrap cross signing")
    ///     } else {
    ///         panic!("Error during cross signing bootstrap {:#?}", e);
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn bootstrap_cross_signing_if_needed(
        &self,
        auth_data: Option<AuthData>,
    ) -> Result<()> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        let user_id = olm_machine.user_id();

        self.ensure_initial_key_query().await?;

        if self.client.encryption().get_user_identity(user_id).await?.is_none() {
            self.bootstrap_cross_signing(auth_data).await?;
        }

        Ok(())
    }

    /// Export E2EE keys that match the given predicate encrypting them with the
    /// given passphrase.
    ///
    /// # Arguments
    ///
    /// - `path` - The file path where the exported key file will be saved.
    /// - `passphrase` - The passphrase that will be used to encrypt the
    ///   exported room keys.
    ///
    /// - `predicate` - A closure that will be called for every known
    ///   `InboundGroupSession`, which represents a room key. If the closure
    ///   returns `true` the `InboundGroupSessoin` will be included in the
    ///   export, if the closure returns `false` it will not be included.
    ///
    /// # Panics
    ///
    /// This method will panic if it isn't run on a Tokio runtime.
    ///
    /// This method will panic if it can't get enough randomness from the OS to
    /// encrypt the exported keys securely.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use std::{path::PathBuf, time::Duration};
    /// # use matrix_sdk::{
    /// #     Client, config::SyncSettings,
    /// #     ruma::room_id,
    /// # };
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    /// let path = PathBuf::from("/home/example/e2e-keys.txt");
    /// // Export all room keys.
    /// client
    ///     .encryption()
    ///     .export_room_keys(path, "secret-passphrase", |_| true)
    ///     .await?;
    ///
    /// // Export only the room keys for a certain room.
    /// let path = PathBuf::from("/home/example/e2e-room-keys.txt");
    /// let room_id = room_id!("!test:localhost");
    ///
    /// client
    ///     .encryption()
    ///     .export_room_keys(path, "secret-passphrase", |s| s.room_id() == room_id)
    ///     .await?;
    /// # anyhow::Ok(()) };
    /// ```
    #[cfg(not(target_family = "wasm"))]
    pub async fn export_room_keys(
        &self,
        path: PathBuf,
        passphrase: &str,
        predicate: impl FnMut(&matrix_sdk_base::crypto::olm::InboundGroupSession) -> bool,
    ) -> Result<()> {
        let export = self.export_room_keys_to_string(passphrase, predicate).await?;
        tokio::fs::write(path, export).await?;

        Ok(())
    }

    /// Export E2EE keys that match the given predicate encrypting them with the
    /// given passphrase, and return the key export instead of saving it to a
    /// file.
    ///
    /// The returned string is the content of a key export file, as
    /// [`Encryption::export_room_keys`] would write it. Unlike that method,
    /// this one is also available on WebAssembly targets, where there is no
    /// file system.
    ///
    /// # Arguments
    ///
    /// - `passphrase` - The passphrase that will be used to encrypt the
    ///   exported room keys.
    ///
    /// - `predicate` - A closure that will be called for every known
    ///   `InboundGroupSession`, which represents a room key. If the closure
    ///   returns `true` the `InboundGroupSession` will be included in the
    ///   export, if the closure returns `false` it will not be included.
    ///
    /// # Panics
    ///
    /// On non-WebAssembly targets, this method will panic if it isn't run on a
    /// Tokio runtime.
    ///
    /// This method will panic if it can't get enough randomness from the OS to
    /// encrypt the exported keys securely.
    pub async fn export_room_keys_to_string(
        &self,
        passphrase: &str,
        predicate: impl FnMut(&matrix_sdk_base::crypto::olm::InboundGroupSession) -> bool,
    ) -> Result<String> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;

        let keys = olm.store().export_room_keys(predicate).await?;
        let passphrase = zeroize::Zeroizing::new(passphrase.to_owned());

        let encrypt = move || -> Result<String> {
            Ok(matrix_sdk_base::crypto::encrypt_room_key_export(&keys, &passphrase, 500_000)?)
        };

        #[cfg(not(target_family = "wasm"))]
        let export = tokio::task::spawn_blocking(encrypt).await.expect("Task join error");
        #[cfg(target_family = "wasm")]
        let export = encrypt();

        export
    }

    /// Export E2EE keys that match the given predicate, like
    /// [`Encryption::export_room_keys_to_string`], with a key derivation of
    /// the caller's.
    ///
    /// On WebAssembly, [`Encryption::export_room_keys_to_string`] runs its
    /// 500,000 rounds of PBKDF2 on the thread that runs the client, which
    /// stalls everything else the client does for seconds. A caller with the
    /// platform's own PBKDF2 at hand, such as WebCrypto's, which does not
    /// occupy the thread, gives it here.
    ///
    /// # Arguments
    ///
    /// - `derive` - Given a new random salt and the number of rounds, returns
    ///   the 64 bytes that PBKDF2 with HMAC-SHA-512 makes of the passphrase
    ///   with them, as [`encrypt_room_key_export_with`] describes.
    ///
    /// - `predicate` - As for [`Encryption::export_room_keys_to_string`].
    ///
    /// [`encrypt_room_key_export_with`]: matrix_sdk_base::crypto::encrypt_room_key_export_with
    pub async fn export_room_keys_to_string_with<D, F>(
        &self,
        derive: D,
        predicate: impl FnMut(&matrix_sdk_base::crypto::olm::InboundGroupSession) -> bool,
    ) -> Result<String>
    where
        D: FnOnce(Vec<u8>, u32) -> F,
        F: Future<Output = Result<Vec<u8>, String>>,
    {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;

        let keys = olm.store().export_room_keys(predicate).await?;

        matrix_sdk_base::crypto::encrypt_room_key_export_with(&keys, 500_000, derive)
            .await
            .map_err(|error| match error {
                KeyExportError::Json(error) => Error::SerdeJson(error),
                error => Error::UnknownError(Box::new(error)),
            })
    }

    /// Import E2EE keys from the given file path.
    ///
    /// # Arguments
    ///
    /// - `path` - The file path where the exported key file will can be found.
    /// - `passphrase` - The passphrase that should be used to decrypt the
    ///   exported room keys.
    ///
    /// Returns a tuple of numbers that represent the number of sessions that
    /// were imported and the total number of sessions that were found in the
    /// key export.
    ///
    /// # Panics
    ///
    /// This method will panic if it isn't run on a Tokio runtime.
    ///
    /// ```no_run
    /// # use std::{path::PathBuf, time::Duration};
    /// # use matrix_sdk::{
    /// #     Client, config::SyncSettings,
    /// #     ruma::room_id,
    /// # };
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://localhost:8080")?;
    /// # let mut client = Client::new(homeserver).await?;
    /// let path = PathBuf::from("/home/example/e2e-keys.txt");
    /// let result =
    ///     client.encryption().import_room_keys(path, "secret-passphrase").await?;
    ///
    /// println!(
    ///     "Imported {} room keys out of {}",
    ///     result.imported_count, result.total_count
    /// );
    /// # anyhow::Ok(()) };
    /// ```
    #[cfg(not(target_family = "wasm"))]
    pub async fn import_room_keys(
        &self,
        path: PathBuf,
        passphrase: &str,
    ) -> Result<RoomKeyImportResult, RoomKeyImportError> {
        let export = tokio::fs::read_to_string(path).await?;

        self.import_room_keys_from_string(export, passphrase).await
    }

    /// Import E2EE keys from the content of a key export.
    ///
    /// This is [`Encryption::import_room_keys`] for a key export that is
    /// already in memory. Unlike that method, this one is also available on
    /// WebAssembly targets, where there is no file system.
    ///
    /// # Arguments
    ///
    /// - `export` - The content of the key export, as
    ///   [`Encryption::export_room_keys_to_string`] returns it or
    ///   [`Encryption::export_room_keys`] writes it.
    /// - `passphrase` - The passphrase that should be used to decrypt the
    ///   exported room keys.
    ///
    /// Returns a tuple of numbers that represent the number of sessions that
    /// were imported and the total number of sessions that were found in the
    /// key export.
    ///
    /// # Panics
    ///
    /// On non-WebAssembly targets, this method will panic if it isn't run on a
    /// Tokio runtime.
    pub async fn import_room_keys_from_string(
        &self,
        export: String,
        passphrase: &str,
    ) -> Result<RoomKeyImportResult, RoomKeyImportError> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(RoomKeyImportError::StoreClosed)?;
        let passphrase = zeroize::Zeroizing::new(passphrase.to_owned());

        let decrypt = move || {
            matrix_sdk_base::crypto::decrypt_room_key_export(export.as_bytes(), &passphrase)
        };

        #[cfg(not(target_family = "wasm"))]
        let import = tokio::task::spawn_blocking(decrypt).await.expect("Task join error")?;
        #[cfg(target_family = "wasm")]
        let import = decrypt()?;

        let ret = olm.store().import_exported_room_keys(import, |_, _| {}).await?;

        self.backups().maybe_trigger_backup();

        Ok(ret)
    }

    /// Import E2EE keys from the content of a key export, like
    /// [`Encryption::import_room_keys_from_string`], with a key derivation of
    /// the caller's.
    ///
    /// See [`Encryption::export_room_keys_to_string_with`] for why.
    ///
    /// # Arguments
    ///
    /// - `export` - The content of the key export.
    /// - `derive` - Given the salt and the number of rounds the export names,
    ///   returns the 64 bytes that PBKDF2 with HMAC-SHA-512 makes of the
    ///   passphrase with them, as [`decrypt_room_key_export_with`] describes.
    ///
    /// [`decrypt_room_key_export_with`]: matrix_sdk_base::crypto::decrypt_room_key_export_with
    pub async fn import_room_keys_from_string_with<D, F>(
        &self,
        export: String,
        derive: D,
    ) -> Result<RoomKeyImportResult, RoomKeyImportError>
    where
        D: FnOnce(Vec<u8>, u32) -> F,
        F: Future<Output = Result<Vec<u8>, String>>,
    {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(RoomKeyImportError::StoreClosed)?;

        let import =
            matrix_sdk_base::crypto::decrypt_room_key_export_with(export.as_bytes(), derive)
                .await?;

        let ret = olm.store().import_exported_room_keys(import, |_, _| {}).await?;

        self.backups().maybe_trigger_backup();

        Ok(ret)
    }

    /// Receive notifications of room keys being received as a [`Stream`].
    ///
    /// Each time a room key is updated in any way, an update will be sent to
    /// the stream. Updates that happen at the same time are batched into a
    /// [`Vec`].
    ///
    /// If the reader of the stream lags too far behind, an error is broadcast
    /// containing the number of skipped items.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::Client;
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// use futures_util::StreamExt;
    ///
    /// let Some(mut room_keys_stream) =
    ///     client.encryption().room_keys_received_stream().await
    /// else {
    ///     return Ok(());
    /// };
    ///
    /// while let Some(update) = room_keys_stream.next().await {
    ///     println!("Received room keys {update:?}");
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn room_keys_received_stream(
        &self,
    ) -> Option<impl Stream<Item = Result<Vec<RoomKeyInfo>, BroadcastStreamRecvError>> + use<>>
    {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref()?;

        Some(olm.store().room_keys_received_stream())
    }

    /// Receive notifications of historic room key bundles as a [`Stream`].
    ///
    /// Historic room key bundles are defined in
    /// [MSC4268](https://github.com/matrix-org/matrix-spec-proposals/pull/4268).
    ///
    /// Each time a historic room key bundle was received, an update will be
    /// sent to the stream. This stream is useful for informative purposes
    /// exclusively, historic room key bundles are handled by the SDK
    /// automatically.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::Client;
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// use futures_util::StreamExt;
    ///
    /// let Some(mut bundle_stream) =
    ///     client.encryption().historic_room_key_stream().await
    /// else {
    ///     return Ok(());
    /// };
    ///
    /// while let Some(bundle_info) = bundle_stream.next().await {
    ///     println!("Received a historic room key bundle {bundle_info:?}");
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn historic_room_key_stream(
        &self,
    ) -> Option<impl Stream<Item = RoomKeyBundleInfo> + use<>> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref()?;

        Some(olm.store().historic_room_key_stream())
    }

    /// Get the secret storage manager of the client.
    pub fn secret_storage(&self) -> SecretStorage {
        SecretStorage { client: self.client.to_owned() }
    }

    /// Get the backups manager of the client.
    pub fn backups(&self) -> Backups {
        Backups { client: self.client.to_owned() }
    }

    /// Get the recovery manager of the client.
    pub fn recovery(&self) -> Recovery {
        Recovery { client: self.client.to_owned() }
    }

    /// Get the dehydrated-devices manager of the client.
    ///
    /// A dehydrated device is a virtual device that the homeserver holds on the
    /// user's behalf and that can receive end-to-end encrypted to-device events
    /// while the user is offline. See the [`dehydrated_devices`] module for the
    /// full lifecycle and an example.
    pub fn dehydrated_devices(&self) -> dehydrated_devices::DehydratedDevices {
        dehydrated_devices::DehydratedDevices { client: self.client.to_owned() }
    }

    /// Enables the crypto-store cross-process lock.
    ///
    /// This may be required if there are multiple processes that may do writes
    /// to the same crypto store. In that case, it's necessary to create a lock,
    /// so that only one process writes to it, otherwise this may cause
    /// confusing issues because of stale data contained in in-memory caches.
    ///
    /// The provided `lock_value` must be a unique identifier for this process.
    /// Use [`Client::cross_process_lock_config`] to get the global value, if
    /// multi-process is enabled.
    pub async fn enable_cross_process_store_lock(&self, lock_value: String) -> Result<(), Error> {
        // If the lock has already been created, don't recreate it from scratch.
        if let Some(prev_lock) = self.client.locks().cross_process_crypto_store_lock.get() {
            let prev_holder = prev_lock.lock_holder();
            if prev_holder.is_some() && prev_holder.unwrap() == lock_value {
                return Ok(());
            }
            warn!(
                "Recreating cross-process store lock with a different holder value: \
                 prev was {prev_holder:?}, new is {lock_value}"
            );
        }

        let olm_machine = self.client.base_client().olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

        let lock = olm_machine.store().create_store_lock(
            "cross_process_lock".to_owned(),
            CrossProcessLockConfig::multi_process(lock_value.to_owned()),
        );

        // Gently try to initialize the crypto store generation counter.
        //
        // If we don't get the lock immediately, then it is already acquired by
        // another process, and we'll get to reload next time we acquire the
        // lock.
        {
            let lock_result = lock.try_lock_once().await?;

            if lock_result.is_ok() {
                olm_machine
                    .initialize_crypto_store_generation(
                        &self.client.locks().crypto_store_generation,
                    )
                    .await?;
            }
        }

        self.client
            .locks()
            .cross_process_crypto_store_lock
            .set(lock)
            .map_err(|_| Error::BadCryptoStoreState)?;

        Ok(())
    }

    /// Maybe reload the `OlmMachine` after acquiring the lock for the first
    /// time.
    ///
    /// Returns the current generation number.
    #[instrument(skip(self), fields(olm_machine_new_generation, olm_machine_generation))]
    async fn on_lock_newly_acquired(&self) -> Result<u64, Error> {
        let olm_machine_guard = self.client.olm_machine().await;
        if let Some(olm_machine) = olm_machine_guard.as_ref() {
            let (new_gen, generation_number) = olm_machine
                .maintain_crypto_store_generation(&self.client.locks().crypto_store_generation)
                .await?;

            Span::current()
                .record("olm_machine_new_generation", new_gen)
                .record("olm_machine_generation", generation_number);
            debug!("OlmMachine generation maintained in CryptoStore");

            // If the crypto store generation has changed,
            if new_gen {
                // (get rid of the reference to the current crypto store first)
                drop(olm_machine_guard);
                // Recreate the OlmMachine.
                self.client.base_client().regenerate_olm(None).await?;
            }
            Ok(generation_number)
        } else {
            // XXX: not sure this is reachable. Seems like the OlmMachine should
            // always have been initialised by the time we get here. Ideally
            // we'd panic, or return an error, but for now I'm just adding some
            // logging to check if it happens, and returning the magic number 0.
            warn!("Encryption::on_lock_newly_acquired: called before OlmMachine initialised");
            Ok(0)
        }
    }

    /// If a lock was created with [`Self::enable_cross_process_store_lock`],
    /// spin-waits until the lock is available.
    ///
    /// May reload the `OlmMachine`, after obtaining the lock but not on the
    /// first time.
    ///
    /// Returns a guard to the lock, if it was obtained.
    pub async fn spin_lock_store(
        &self,
        max_backoff: Option<u32>,
    ) -> Result<Option<CrossProcessLockGuard>, Error> {
        self.lock_store(async move |lock| lock.spin_lock(max_backoff).await).await
    }

    /// If a lock was created with [`Self::enable_cross_process_store_lock`],
    /// attempts to lock it once.
    ///
    /// May reload the `OlmMachine`, after obtaining the lock but not on the
    /// first time.
    ///
    /// Returns a guard to the lock, if it was obtained.
    pub async fn try_lock_store_once(&self) -> Result<Option<CrossProcessLockGuard>, Error> {
        match self.lock_store(CrossProcessLock::try_lock_once).await {
            Err(Error::CrossProcessLockError(e))
                if matches!(*e, CrossProcessLockError::Unobtained(_)) =>
            {
                Ok(None)
            }
            other => other,
        }
    }

    /// If a lock was created with [`Self::enable_cross_process_store_lock`],
    /// locks the store with the given function, `acquire`.
    ///
    /// Reloads the `OlmMachine` after obtaining the lock, if the lock is dirty.
    ///
    /// Returns a guard to the lock if it was obtained.
    pub async fn lock_store<F: AcquireCrossProcessLockFn<LockableCryptoStore>>(
        &self,
        acquire: F,
    ) -> Result<Option<CrossProcessLockGuard>, Error> {
        let wrap_err = |e: CryptoStoreError| {
            Error::CrossProcessLockError(Box::new(CrossProcessLockError::TryLock(Arc::new(e))))
        };
        if let Some(lock) = self.client.locks().cross_process_crypto_store_lock.get() {
            let guard = acquire(lock).await.map_err(wrap_err)??;
            let _ = self.on_lock_newly_acquired().await?;
            Ok(Some(guard.into_guard()))
        } else {
            Ok(None)
        }
    }

    /// Testing purposes only.
    #[cfg(any(test, feature = "testing"))]
    pub async fn uploaded_key_count(&self) -> Result<u64> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::AuthenticationRequired)?;
        Ok(olm_machine.uploaded_key_count().await?)
    }

    /// Bootstrap encryption and enables event listeners for the E2EE support.
    ///
    /// Based on the `EncryptionSettings`, this call might:
    ///
    /// - Bootstrap cross-signing if needed (POST `/device_signing/upload`)
    /// - Create a key backup if needed (POST `/room_keys/version`)
    /// - Create a secret storage if needed (PUT `/account_data/{type}`)
    ///
    /// As part of this process, and if needed, the current device keys would be
    /// uploaded to the server, new account data would be added, and cross
    /// signing keys and signatures might be uploaded.
    ///
    /// Should be called once we created a [`OlmMachine`], i.e. after logging
    /// in.
    ///
    /// # Arguments
    ///
    /// - `auth_data` - Some requests may require re-authentication. To prevent
    ///   the user from having to re-enter their password (or use other
    ///   methods), we can provide the authentication data here. This is
    ///   necessary for uploading cross-signing keys. However, please note that
    ///   there is a proposal (MSC3967) to remove this requirement, which would
    ///   allow for the initial upload of cross-signing keys without
    ///   authentication, rendering this parameter obsolete.
    pub(crate) async fn spawn_initialization_task(&self, auth_data: Option<AuthData>) {
        // It's fine to be async here as we're only getting the lock protecting
        // the `OlmMachine`. Since the lock shouldn't be that contested right
        // after logging in we won't delay the login or restoration of the
        // Client.
        let bundle_receiver_task = if self.client.inner.enable_share_history_on_invite {
            Some(BundleReceiverTask::new(&self.client).await)
        } else {
            None
        };

        let mut tasks = self.client.inner.e2ee.tasks.lock();

        let this = self.clone();

        // Changed for Dirac: shared, so that every waiter waits for it.
        tasks.setup_e2ee = Some(share_setup_task(spawn(
            async move {
                // Update the current state first, so we don't have to wait for
                // the result of network requests
                this.update_verification_state().await;

                // Changed for Dirac: an identity reset the app stopped in the
                // middle of is settled before anything relies on the identity.
                this.settle_pending_reset().await;

                // Changed for Dirac: a device that starts verified while it
                // misses secrets, because the requests of an earlier run were
                // refused or never answered, asks for them again. One that
                // becomes verified later asks then, see
                // `update_state_after_keys_query()`.
                if this.update_verification_state().await.1 == VerificationState::Verified {
                    this.request_secrets_once_verified().await;
                }

                if this.settings().auto_enable_cross_signing
                    && let Err(e) = this.bootstrap_cross_signing_if_needed(auth_data).await
                {
                    error!("Couldn't bootstrap cross signing {e:?}");
                }

                if let Err(e) = this.backups().setup_and_resume().await {
                    error!("Couldn't setup and resume backups {e:?}");
                }
                if let Err(e) = this.recovery().setup().await {
                    error!("Couldn't setup and resume recovery {e:?}");
                }
            }
            .instrument(Span::current()),
        )));

        tasks.receive_historic_room_key_bundles = bundle_receiver_task;

        self.setup_room_membership_session_discard_handler();
    }

    /// Waits for end-to-end encryption initialization tasks to finish, if any
    /// was running in the background. Every caller waits, also several at
    /// once.
    pub async fn wait_for_e2ee_initialization_tasks(&self) {
        // Changed for Dirac: every caller waits for the task, not only the
        // first one, which took it away from the others: a second caller
        // went on at once, and could set up a cross-signing identity of its
        // own while the task was setting one up.
        let task = self.client.inner.e2ee.tasks.lock().setup_e2ee.clone();

        if let Some(task) = task {
            task.await;
        }
    }

    /// Upload the device keys and initial set of one-time keys to the server.
    ///
    /// This should only be called when the user logs in for the first time, the
    /// method will ensure that other devices see our own device as an
    /// end-to-end encryption enabled one.
    ///
    /// **Warning**: Do not use this method if we're already calling
    /// [`Client::send_outgoing_request()`]. This method is intended for
    /// explicitly uploading the device keys before starting a sync.
    pub(crate) async fn ensure_device_keys_upload(&self) -> Result<()> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;

        if let Some((request_id, request)) = olm.upload_device_keys().await? {
            self.client.keys_upload(&request_id, &request).await?;

            let (request_id, request) = olm.query_keys_for_users([olm.user_id()]);
            self.client.keys_query(&request_id, request.device_keys).await?;
        }

        Ok(())
    }

    pub(crate) async fn update_state_after_keys_query(&self, response: &get_keys::v3::Response) {
        self.recovery().update_state_after_keys_query(response).await;

        // Only update the verification_state if our own devices changed
        if let Some(user_id) = self.client.user_id() {
            let contains_own_device = response.device_keys.contains_key(user_id);

            if contains_own_device {
                // Changed for Dirac: see `request_secrets_once_verified`. The
                // state is changed and read in one step, so that of answers
                // processed at once, one sees the device become verified,
                // from unverified or from not knowing yet. It asks without
                // holding up the answer, since it may ask the homeserver.
                let (before, now) = self.update_verification_state().await;

                if before != VerificationState::Verified && now == VerificationState::Verified {
                    let this = self.clone();
                    spawn(async move { this.request_secrets_once_verified().await });
                }
            }
        }
    }

    /// Changed for Dirac: ask our other devices again for the secrets we miss,
    /// now that one of them has signed this device.
    ///
    /// A verification asks for them as it finishes, together with its last
    /// message. The other device trusts this one only once that message has
    /// arrived, and a request that reaches it before refuses for good. The
    /// signature that makes this device cross-signed is uploaded after the
    /// other device trusts it, so a request sent once we see it is served.
    ///
    /// The key of the key backup is asked for only if the homeserver has a
    /// backup and the account does not have backups marked as turned off;
    /// if either can't be told, it is not asked for then.
    ///
    /// It is tried again later, as long as this device stays verified, a few
    /// times at most: when that couldn't be told, when the requests couldn't
    /// be saved, and when secrets we miss were asked for anew too recently,
    /// once they may be asked for again.
    async fn request_secrets_once_verified(&self) {
        // How long until a failed attempt is tried again, and how many
        // attempts are made at most.
        const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(30);
        const ATTEMPTS: u32 = 5;

        for attempt in 1..=ATTEMPTS {
            let in_use = match self.backups().fetch_exists_on_server().await {
                Ok(false) => Ok(false),
                Ok(true) => self.recovery().are_backups_marked_as_disabled().await.map(|off| !off),
                Err(error) => Err(error.into()),
            };
            let (backup_known, backup_key) = match in_use {
                Ok(in_use) => (true, in_use),
                Err(error) => {
                    warn!(?error, "Couldn't tell whether the account uses a backup");
                    (false, false)
                }
            };

            let olm = self.client.olm_machine().await;
            let Some(olm) = olm.as_ref() else { return };

            // A request the verification made may have gone out without the
            // homeserver's answer having been processed yet: it is replaced.
            let mut retry_in = match olm.request_missing_secrets_anew(backup_key).await {
                Ok((asked, wait)) => {
                    if !asked.is_empty() {
                        info!(?asked, "Asked our other devices again for the secrets we miss");
                    }
                    wait
                }
                Err(error) => {
                    warn!(?error, "Couldn't ask our other devices for the secrets we miss");
                    Some(RETRY_AFTER_FAILURE)
                }
            };
            if !backup_known {
                retry_in = Some(
                    retry_in.map_or(RETRY_AFTER_FAILURE, |wait| wait.min(RETRY_AFTER_FAILURE)),
                );
            }

            let Some(wait) = retry_in else { return };
            if attempt == ATTEMPTS {
                warn!("Gave up asking our other devices again for the secrets we miss");
                return;
            }
            let cap = *self.client.inner.e2ee.secrets_retry_cap.lock();
            sleep(wait.min(cap)).await;
            if self.verification_state().get() != VerificationState::Verified {
                return;
            }
        }
    }

    /// Changed for Dirac: shorten the waits before the secrets we miss are
    /// asked for again, see `request_secrets_once_verified()`, for tests.
    #[cfg(any(test, feature = "testing"))]
    pub fn cap_secrets_retry_for_testing(&self, cap: Duration) {
        *self.client.inner.e2ee.secrets_retry_cap.lock() = cap;
    }

    /// Changed for Dirac: returns the state before and after, changed in one
    /// step.
    async fn update_verification_state(&self) -> (VerificationState, VerificationState) {
        let now = match self.get_own_device().await {
            Ok(device) => {
                if let Some(device) = device {
                    let is_verified = device.is_cross_signed_by_owner();

                    if is_verified {
                        VerificationState::Verified
                    } else if matches!(self.get_user_identity(device.user_id()).await, Ok(None)) {
                        // We don't know our own identity yet, so we can't tell
                        // whether we're verified; it'll be updated after the
                        // next keys query.
                        VerificationState::Unknown
                    } else {
                        VerificationState::Unverified
                    }
                } else {
                    warn!("Couldn't find out own device in the store.");
                    VerificationState::Unknown
                }
            }
            Err(error) => {
                warn!("Failed retrieving own device: {error}");
                VerificationState::Unknown
            }
        };

        (self.client.inner.verification_state.set(now), now)
    }

    /// Sets up a handler to rotate room keys when a user leaves a room.
    ///
    /// Previously, it was sufficient to check if we need to rotate the room key
    /// prior to sending a message. However, the history sharing feature
    /// ([MSC4268]) breaks this logic:
    ///
    /// 1. Alice sends a message M1 in room X;
    /// 2. Bob invites Charlie, who joins and immediately leaves the room;
    /// 3. Alice sends another message M2 in room X.
    ///
    /// Under the old logic, Alice would not rotate her key after Charlie
    /// leaves, resulting in M2 being encrypted with the same session as M1.
    /// This would allow Charlie to decrypt M2 if he ever gains access to the
    /// event.
    ///
    /// This handler listens for changes to the room membership, and discards
    /// the current room key if the event is not a `join` or `invite` event.
    ///
    /// [MSC4268]: https://github.com/matrix-org/matrix-spec-proposals/pull/4268
    fn setup_room_membership_session_discard_handler(&self) {
        let client = self.client.downgrade();
        self.client.add_event_handler(|ev: OriginalSyncRoomMemberEvent, room: Room| async move {
            let Some(client) = client.get() else {
                // The main client has been dropped.
                return;
            };
            let Some(user_id) = client.user_id() else {
                // We aren't logged in, so this shouldn't ever happen.
                return;
            };
            let olm = client.olm_machine().await;
            let Some(olm) = olm.as_ref() else {
                warn!("Cannot discard session - Olm machine is not available");
                return;
            };

            if matches!(
                ev.membership_change(),
                MembershipChange::Joined |
                MembershipChange::Invited |
                MembershipChange::KnockAccepted |
                MembershipChange::InvitationAccepted |
                MembershipChange::ProfileChanged { .. }
            ) || ev.state_key == user_id {
                // We can ignore events that did not remove the user, and those that involve us.
                return;
            }

            debug!(room_id = ?room.room_id(), member_id = ?ev.state_key, "Discarding session as a user left the room");

            // Attempt to discard the current room key. This won't do anything
            // if we don't have one, but that's fine since we will create a new
            // room key whenever we try to send a message.
            if let Err(e) = olm.discard_room_key(room.room_id()).await {
                warn!(
                    room_id = ?room.room_id(),
                    "Error discarding room key after member leave: {e:?}"
                );
            }
        });
    }

    /// Encrypts then send the given content via the `/sendToDevice` end-point
    /// using Olm encryption.
    ///
    /// If there are a lot of recipient devices multiple `/sendToDevice`
    /// requests might be sent out.
    ///
    /// # Returns
    ///
    /// A list of failures. The list of devices that couldn't get the messages.
    #[cfg(feature = "experimental-send-custom-to-device")]
    pub async fn encrypt_and_send_raw_to_device(
        &self,
        recipient_devices: Vec<&Device>,
        event_type: &str,
        content: Raw<AnyToDeviceEventContent>,
        share_strategy: CollectStrategy,
    ) -> Result<Vec<(OwnedUserId, OwnedDeviceId)>> {
        let users = recipient_devices.iter().map(|device| device.user_id());

        // Will claim one-time-key for users that needs it TODO: For later
        // optimisation: This will establish missing olm sessions with all this
        // users devices, but we just want for some devices.
        self.client.claim_one_time_keys(users).await?;

        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().expect("Olm machine wasn't started");

        let (requests, withhelds) = olm
            .encrypt_content_for_devices(
                recipient_devices.into_iter().map(|d| d.deref().clone()).collect(),
                event_type,
                &content
                    .deserialize_as::<serde_json::Value>()
                    .expect("Deserialize as Value will always work"),
                share_strategy,
            )
            .await?;

        let mut failures: Vec<(OwnedUserId, OwnedDeviceId)> = Default::default();

        // Push the withhelds in the failures
        withhelds.iter().for_each(|(d, _)| {
            failures.push((d.user_id().to_owned(), d.device_id().to_owned()));
        });

        // TODO: parallelize that? it's already grouping 250 devices per chunk.
        for request in requests {
            let ruma_request = RumaToDeviceRequest::new_raw(
                request.event_type.clone(),
                request.txn_id.clone(),
                request.messages.clone(),
            );

            let send_result = self
                .client
                .send_inner(ruma_request, Some(RequestConfig::short_retry()), Default::default())
                .await;

            // If the sending failed we need to collect the failures to report
            // them
            if send_result.is_err() {
                // Mark the sending as failed
                for (user_id, device_map) in request.messages {
                    for device_id in device_map.keys() {
                        match device_id {
                            DeviceIdOrAllDevices::DeviceId(device_id) => {
                                failures.push((user_id.clone(), device_id.to_owned()));
                            }
                            DeviceIdOrAllDevices::AllDevices => {
                                // Cannot happen in this case
                            }
                        }
                    }
                }
            }
        }

        Ok(failures)
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use std::{
        ops::Not,
        str::FromStr,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };

    use matrix_sdk_test::{
        DEFAULT_TEST_ROOM_ID, JoinedRoomBuilder, SyncResponseBuilder, async_test,
        event_factory::EventFactory,
    };
    use ruma::{
        event_id,
        events::{reaction::ReactionEventContent, relation::Annotation},
        user_id,
    };
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, Request, ResponseTemplate,
        matchers::{header, method, path_regex},
    };

    use crate::{
        Client, assert_next_matches_with_timeout,
        config::RequestConfig,
        encryption::{
            DuplicateOneTimeKeyErrorMessage, OAuthCrossSigningResetInfo, VerificationState,
        },
        test_utils::{
            client::mock_matrix_session, logged_in_client, no_retry_test_client, set_client_session,
        },
    };

    #[async_test]
    async fn test_reaction_sending() {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let event_id = event_id!("$2:example.org");

        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/r0/rooms/.*/state/m.*room.*encryption.?"))
            .and(header("authorization", "Bearer 1234"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(EventFactory::new().room_encryption().into_content()),
            )
            .mount(&server)
            .await;

        Mock::given(method("PUT"))
            .and(path_regex(r"^/_matrix/client/r0/rooms/.*/send/m\.reaction/.*".to_owned()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "event_id": event_id,
            })))
            .mount(&server)
            .await;

        let f = EventFactory::new().sender(user_id!("@example:localhost"));
        let response = SyncResponseBuilder::default()
            .add_joined_room(
                JoinedRoomBuilder::default()
                    .add_state_event(
                        f.member(user_id!("@example:localhost")).display_name("example"),
                    )
                    .add_state_event(f.power_levels())
                    .add_state_event(f.room_encryption()),
            )
            .build_sync_response();

        client.base_client().receive_sync_response(response).await.unwrap();

        let room = client.get_room(&DEFAULT_TEST_ROOM_ID).expect("Room should exist");
        assert!(
            room.latest_encryption_state().await.expect("Getting encryption state").is_encrypted()
        );

        let event_id = event_id!("$1:example.org");
        let reaction = ReactionEventContent::new(Annotation::new(event_id.into(), "🐈".to_owned()));
        room.send(reaction).await.expect("Sending the reaction should not fail");

        room.send_raw("m.reaction", json!({})).await.expect("Sending the reaction should not fail");
    }

    #[cfg(feature = "sqlite")]
    #[async_test]
    async fn test_generation_counter_invalidates_olm_machine() {
        // Create two clients using the same sqlite database.

        use matrix_sdk_base::store::RoomLoadSettings;
        let tmp_dir = tempfile::tempdir().unwrap();
        let sqlite_path = tmp_dir.path().join("generation_counter_sqlite.db");
        let session = mock_matrix_session();

        let client1 = Client::builder()
            .homeserver_url("http://localhost:1234")
            .request_config(RequestConfig::new().disable_retry())
            .sqlite_store(&sqlite_path, None)
            .build()
            .await
            .unwrap();
        client1
            .matrix_auth()
            .restore_session(session.clone(), RoomLoadSettings::default())
            .await
            .unwrap();

        let client2 = Client::builder()
            .homeserver_url("http://localhost:1234")
            .request_config(RequestConfig::new().disable_retry())
            .sqlite_store(sqlite_path, None)
            .build()
            .await
            .unwrap();
        client2.matrix_auth().restore_session(session, RoomLoadSettings::default()).await.unwrap();

        // When the lock isn't enabled, any attempt at locking won't return a
        // guard.
        let guard = client1.encryption().try_lock_store_once().await.unwrap();
        assert!(guard.is_none());

        client1.encryption().enable_cross_process_store_lock("client1".to_owned()).await.unwrap();
        client2.encryption().enable_cross_process_store_lock("client2".to_owned()).await.unwrap();

        // One client can take the lock.
        let acquired1 = client1.encryption().spin_lock_store(None).await.unwrap();
        assert!(acquired1.is_some());

        // Keep the olm machine, so we can see if it's changed later, by
        // comparing Arcs.
        let initial_olm_machine =
            client1.olm_machine().await.clone().expect("must have an olm machine");

        // Also enable backup to check that new machine has the same backup
        // keys.
        let decryption_key = matrix_sdk_base::crypto::store::types::BackupDecryptionKey::new();
        let backup_key = decryption_key.megolm_v1_public_key();
        backup_key.set_version("1".to_owned());
        initial_olm_machine
            .backup_machine()
            .save_decryption_key(Some(decryption_key.to_owned()), Some("1".to_owned()))
            .await
            .expect("Should save");

        initial_olm_machine.backup_machine().enable_backup_v1(backup_key.clone()).await.unwrap();

        assert!(client1.encryption().backups().are_enabled().await);

        // The other client can't take the lock too.
        let acquired2 = client2.encryption().try_lock_store_once().await.unwrap();
        assert!(acquired2.is_none());

        // Now have the first client release the lock,
        drop(acquired1);

        // And re-take it.
        let acquired1 = client1.encryption().spin_lock_store(None).await.unwrap();
        assert!(acquired1.is_some());

        // In that case, the Olm Machine shouldn't change.
        let olm_machine = client1.olm_machine().await.clone().expect("must have an olm machine");
        assert!(initial_olm_machine.same_as(&olm_machine));

        // Ok, release again.
        drop(acquired1);

        // Client2 can acquire the lock.
        let acquired2 = client2.encryption().spin_lock_store(None).await.unwrap();
        assert!(acquired2.is_some());

        // And then release it.
        drop(acquired2);

        // Client1 can acquire it again,
        let acquired1 = client1.encryption().spin_lock_store(None).await.unwrap();
        assert!(acquired1.is_some());

        // But now its olm machine has been invalidated and thus regenerated!
        let olm_machine = client1.olm_machine().await.clone().expect("must have an olm machine");

        assert!(!initial_olm_machine.same_as(&olm_machine));

        let backup_key_new = olm_machine.backup_machine().get_backup_keys().await.unwrap();
        assert!(backup_key_new.decryption_key.is_some());
        assert_eq!(
            backup_key_new.decryption_key.unwrap().megolm_v1_public_key().to_base64(),
            backup_key.to_base64()
        );
        assert!(client1.encryption().backups().are_enabled().await);
    }

    #[cfg(feature = "sqlite")]
    #[async_test]
    async fn test_generation_counter_no_spurious_invalidation() {
        // Create two clients using the same sqlite database.

        use matrix_sdk_base::store::RoomLoadSettings;
        let tmp_dir = tempfile::tempdir().unwrap();
        let sqlite_path = tmp_dir.path().join("generation_counter_no_spurious_invalidations.db");
        let session = mock_matrix_session();

        let client = Client::builder()
            .homeserver_url("http://localhost:1234")
            .request_config(RequestConfig::new().disable_retry())
            .sqlite_store(&sqlite_path, None)
            .build()
            .await
            .unwrap();
        client
            .matrix_auth()
            .restore_session(session.clone(), RoomLoadSettings::default())
            .await
            .unwrap();

        let initial_olm_machine = client.olm_machine().await.as_ref().unwrap().clone();

        client.encryption().enable_cross_process_store_lock("client1".to_owned()).await.unwrap();

        // Enabling the lock doesn't update the olm machine.
        let after_enabling_lock = client.olm_machine().await.as_ref().unwrap().clone();
        assert!(initial_olm_machine.same_as(&after_enabling_lock));

        {
            // Simulate that another client hold the lock before.
            let client2 = Client::builder()
                .homeserver_url("http://localhost:1234")
                .request_config(RequestConfig::new().disable_retry())
                .sqlite_store(sqlite_path, None)
                .build()
                .await
                .unwrap();
            client2
                .matrix_auth()
                .restore_session(session, RoomLoadSettings::default())
                .await
                .unwrap();

            client2
                .encryption()
                .enable_cross_process_store_lock("client2".to_owned())
                .await
                .unwrap();

            let guard = client2.encryption().spin_lock_store(None).await.unwrap();
            assert!(guard.is_some());

            drop(guard);
        }

        {
            let acquired = client.encryption().spin_lock_store(None).await.unwrap();
            assert!(acquired.is_some());
        }

        // Taking the lock the first time will update the olm machine.
        let after_taking_lock_first_time = client.olm_machine().await.as_ref().unwrap().clone();
        assert!(!initial_olm_machine.same_as(&after_taking_lock_first_time));

        {
            let acquired = client.encryption().spin_lock_store(None).await.unwrap();
            assert!(acquired.is_some());
        }

        // Re-taking the lock doesn't update the olm machine.
        let after_taking_lock_second_time = client.olm_machine().await.as_ref().unwrap().clone();
        assert!(after_taking_lock_first_time.same_as(&after_taking_lock_second_time));
    }

    #[async_test]
    async fn test_update_verification_state_is_updated_before_any_requests_happen() {
        // Given a client and a server
        let client = no_retry_test_client(None).await;
        let server = MockServer::start().await;

        // When we subscribe to its verification state
        let mut verification_state = client.encryption().verification_state();

        // We can get its initial value, and it's Unknown
        assert_next_matches_with_timeout!(verification_state, VerificationState::Unknown);

        // We set up a mocked request to check this endpoint is not called
        // before reading the new state
        let keys_requested = Arc::new(AtomicBool::new(false));
        let inner_bool = keys_requested.clone();

        Mock::given(method("GET"))
            .and(path_regex(
                r"/_matrix/client/r0/user/.*/account_data/m.secret_storage.default_key",
            ))
            .respond_with(move |_req: &Request| {
                inner_bool.fetch_or(true, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({}))
            })
            .mount(&server)
            .await;

        // When the session is initialised and the encryption tasks spawn
        set_client_session(&client).await;

        // Then we can get an updated value without waiting for any network
        // requests, which stays unknown as we don't know our own identity yet
        assert!(keys_requested.load(Ordering::SeqCst).not());
        assert_next_matches_with_timeout!(verification_state, VerificationState::Unknown);
    }

    #[test]
    fn test_oauth_reset_info_from_uiaa_info() {
        let auth_info = json!({
            "session": "dummy",
            "flows": [
                {
                    "stages": [
                        "org.matrix.cross_signing_reset"
                    ]
                }
            ],
            "params": {
                "org.matrix.cross_signing_reset": {
                    "url": "https://example.org/account/account?action=org.matrix.cross_signing_reset"
                }
            },
            "msg": "To reset..."
        });

        let auth_info = serde_json::from_value(auth_info)
            .expect("We should be able to deserialize the UiaaInfo");
        OAuthCrossSigningResetInfo::from_auth_info(&auth_info)
            .expect("We should be able to fetch the cross-signing reset info from the auth info");
    }

    #[test]
    fn test_duplicate_one_time_key_error_parsing() {
        let message = concat!(
            r#"One time key signed_curve25519:AAAAAAAAAAA already exists. "#,
            r#"Old key: {"key":"dBcZBzQaiQYWf6rBPh2QypIOB/dxSoTeyaFaxNNbeHs","#,
            r#""signatures":{"@example:matrix.org":{"ed25519:AAAAAAAAAA":""#,
            r#"Fk45zHAbrd+1j9wZXLjL2Y/+DU/Mnz9yuvlfYBOOT7qExN2Jdud+5BAuNs8nZ/caS4wTF39Kg3zQpzaGERoCBg"}}};"#,
            r#" new key: {'key': 'CY0TWVK1/Kj3ZADuBcGe3UKvpT+IKAPMUsMeJhSDqno', "#,
            r#"'signatures': {'@example:matrix.org': {'ed25519:AAAAAAAAAA': "#,
            r#"'BQ9Gp0p+6srF+c8OyruqKKd9R4yaub3THYAyyBB/7X/rG8BwcAqFynzl1aGyFYun4Q+087a5OSiglCXI+/kQAA'}}}"#
        );
        let message = DuplicateOneTimeKeyErrorMessage::from_str(message)
            .expect("We should be able to parse the error message");

        assert_eq!(message.old_key.to_base64(), "dBcZBzQaiQYWf6rBPh2QypIOB/dxSoTeyaFaxNNbeHs");
        assert_eq!(message.new_key.to_base64(), "CY0TWVK1/Kj3ZADuBcGe3UKvpT+IKAPMUsMeJhSDqno");

        DuplicateOneTimeKeyErrorMessage::from_str("One time key already exists.")
            .expect_err("We shouldn't be able to parse an incomplete error message");
    }

    // Helper function for the test_devices_to_verify_against_* tests. Make a
    // response to a /keys/query request using the given device keys and a
    // pre-defined set of cross-signing keys.
    fn devices_to_verify_against_keys_query_response(
        devices: Vec<serde_json::Value>,
    ) -> serde_json::Value {
        let device_keys: serde_json::Map<String, serde_json::Value> = devices
            .into_iter()
            .map(|device| (device.get("device_id").unwrap().as_str().unwrap().to_owned(), device))
            .collect();
        json!({
            "device_keys": {
                "@example:localhost": device_keys,
            },
            "master_keys": {
                "@example:localhost": {
                    "keys": {
                        "ed25519:PJklDgml7Xtt1Wr8jsWvB+lC5YD/bVDpHL+fYuItNxU": "PJklDgml7Xtt1Wr8jsWvB+lC5YD/bVDpHL+fYuItNxU",
                    },
                    "usage": ["master"],
                    "user_id": "@example:localhost",
                },
            },
            "self_signing_keys": {
                "@example:localhost": {
                    "keys": {
                        "ed25519:jobZVcxG+PBLwZMsF4XEJSJTVqOgDxd0Ud3J/bw3HYM": "jobZVcxG+PBLwZMsF4XEJSJTVqOgDxd0Ud3J/bw3HYM",
                    },
                    "usage": ["self_signing"],
                    "user_id": "@example:localhost",
                    "signatures": {
                        "@example:localhost": {
                            "ed25519:PJklDgml7Xtt1Wr8jsWvB+lC5YD/bVDpHL+fYuItNxU": "etO1bB+rCk+TQ/FcjQ8eWu/RsRNQNNQ1Ek+PD6//j8yz6igRjfvuHZaMvr/quAFrirfgExph2TdOwlDgN5bFCQ",
                        },
                    },
                },
            },
            "user_signing_keys": {
                "@example:localhost": {
                    "keys": {
                        "ed25519:CBaovtekFxzf2Ijjhk4B49drOH0/qmhBbptFlVW7HC0": "CBaovtekFxzf2Ijjhk4B49drOH0/qmhBbptFlVW7HC0",
                    },
                    "usage": ["user_signing"],
                    "user_id": "@example:localhost",
                    "signatures": {
                        "@example:localhost": {
                            "ed25519:PJklDgml7Xtt1Wr8jsWvB+lC5YD/bVDpHL+fYuItNxU": "E/DFi/hQTIb/7eSB+HbCXeTLFaLjqWHzLO9GwjL1qdhfO7ew4p6YdtXSH3T2YYr1dKCPteH/4nMYVwOhww2CBg",
                        },
                    },
                },
            }
        })
    }

    /// Changed for Dirac: the master key of the client's own identity as the
    /// client knows it.
    async fn own_master_key(client: &Client) -> String {
        client
            .encryption()
            .get_user_identity(client.user_id().unwrap())
            .await
            .unwrap()
            .expect("the client should know its own identity")
            .master_key()
            .get_first_key()
            .unwrap()
            .to_base64()
    }

    /// Changed for Dirac: another device resets the identity after the
    /// homeserver took the keys of ours, and the response with its identity
    /// is processed before ours is committed. The commit doesn't note that
    /// identity as replaced, since nothing shows that ours is newer, and the
    /// device takes it.
    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_identity_reset_elsewhere_before_our_commit_is_not_replaced() {
        use std::time::Duration;

        use ruma::device_id;

        use crate::{
            encryption::CrossSigningResetAuthType,
            test_utils::mocks::{MatrixMockServer, encryption::MockSwitch},
        };

        const UPLOAD: &str = r"^/_matrix/client/.*/keys/device_signing/upload";

        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let alice_id = user_id!("@alice:example.org");
        let alice = server
            .client_builder_for_crypto_end_to_end(alice_id, device_id!("ALICEDEVICE"))
            .build()
            .await;
        alice.encryption().wait_for_e2ee_initialization_tasks().await;
        server.mock_sync().ok_and_run(&alice, |_| {}).await;
        alice.encryption().bootstrap_cross_signing(None).await.unwrap();

        let handle = {
            let approval = MockSwitch::new();
            Mock::given(method("POST"))
                .and(path_regex(UPLOAD))
                .and(approval.matcher())
                .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                    "flows": [{ "stages": ["m.login.password"] }],
                    "params": {},
                    "session": "dummy",
                })))
                .with_priority(1)
                .mount(server.server())
                .await;
            Arc::new(alice.encryption().reset_cross_signing().await.unwrap().expect("a handle"))
        };

        // The approved upload is taken a little later, which tells when it
        // went out.
        let sent = Arc::new(AtomicBool::new(false));
        let went_out = sent.clone();
        Mock::given(method("POST"))
            .and(path_regex(UPLOAD))
            .and(move |_: &Request| {
                went_out.store(true, Ordering::SeqCst);
                true
            })
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({})).set_delay(Duration::from_secs(1)),
            )
            .up_to_n_times(1)
            .with_priority(1)
            .mount(server.server())
            .await;

        let CrossSigningResetAuthType::Uiaa(uiaa_info) = handle.auth_type() else {
            panic!("the reset should ask for a password");
        };
        let auth_data =
            uiaa_info.as_password_auth_data(alice_id.to_owned().into(), "1234".to_owned()).unwrap();
        let approved = tokio::spawn({
            let handle = handle.clone();
            async move { handle.auth(auth_data).await }
        });

        // The upload went out: the commit waits once it returned.
        while !sent.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let held = handle.inner.lock().await;
        tokio::time::sleep(Duration::from_secs(2)).await;

        let other = server
            .client_builder_for_crypto_end_to_end(alice_id, device_id!("OTHERDEVICE"))
            .build()
            .await;
        server.mock_sync().ok_and_run(&other, |_| {}).await;
        assert!(other.encryption().reset_cross_signing().await.unwrap().is_none());
        let their_key = own_master_key(&other).await;
        alice.encryption().request_user_identity(alice_id).await.unwrap();

        drop(held);
        assert!(approved.await.unwrap().unwrap(), "the reset should be committed");
        alice.encryption().request_user_identity(alice_id).await.unwrap();
        assert_eq!(own_master_key(&alice).await, their_key);
    }

    #[async_test]
    async fn test_room_keys_travel_with_a_derivation_of_the_callers() {
        // A key export the crypto crate's tests use, made with the passphrase
        // "1234".
    const TEST_EXPORT: &str = "\
        -----BEGIN MEGOLM SESSION DATA-----\n\
        Af7mGhlzQ+eGvHu93u0YXd3D/+vYMs3E7gQqOhuCtkvGAAAAASH7pEdWvFyAP1JUisAcpEo\n\
        Xke2Q7Kr9hVl/SCc6jXBNeJCZcrUbUV4D/tRQIl3E9L4fOk928YI1J+3z96qiH0uE7hpsCI\n\
        CkHKwjPU+0XTzFdIk1X8H7sZ+MD/2Sg/q3y8rtUjz7uEj4GUTnb+9SCOTVmJsRfqgUpM1CU\n\
        bDLytHf1JkohY4tWEgpsCc67xdzgodjr12qYrfg/zNm3LGpxlrffJknw4rk5QFTj4kMbqbD\n\
        ZZgDTni+HxRTDGge2J620lMOiznvXX+H09Rwruqx5aJvvaaKd86jWRpiO2oSFqHn4u5ONl9\n\
        41uzm62Sj0eIm6ZbA9NQs87jQw4LxsejhZVL+NdjIg80zVSBTWhTdo0DTnbFSNP4ReOiz0U\n\
        XosOF8A5T8Vdx2nvA0GXltfcHKVKQYh/LJAkNQ7P9UYL4ae/5TtQZkhB1KxCLTRWqADCl53\n\
        uBMGpG53EMgY6G6K2DEIOkcv7sdXQF5WpemiSWZqJRWj+cjfs9BpCTbkp/rszWFl2TniWpR\n\
        RqIbT2jORlN4rTvdtF0F4z1pqP4qWyR3sLNTkXm9CFRzWADNG0RDZKxbCoo6RPvtaCTfaHo\n\
        SwfvzBS6CjfAG+FOugpV48o7+XetaUUPZ6/tZSPhCdeV8eP9q5r0QwWeXFogzoNzWt4HYx9\n\
        MdXxzD+f0mtg5gzehrrEEARwI2bCvPpHxlt/Na9oW/GBpkjwR1LSKgg4CtpRyWngPjdEKpZ\n\
        GYW19pdjg0qdXNk/eqZsQTsNWVo6A\n\
        -----END MEGOLM SESSION DATA-----\
    ";

        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let encryption = client.encryption();

        // The spec's derivation, done by the caller, counting its calls.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let derive = |passphrase: &'static str| {
            let calls = &calls;
            move |salt: Vec<u8>, rounds: u32| {
                calls.fetch_add(1, Ordering::SeqCst);
                let mut expanded = vec![0u8; 64];
                pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha512>>(
                    passphrase.as_bytes(),
                    &salt,
                    rounds,
                    &mut expanded,
                )
                .unwrap();
                async move { Ok(expanded) }
            }
        };

        let imported = encryption
            .import_room_keys_from_string_with(TEST_EXPORT.to_owned(), derive("1234"))
            .await
            .unwrap();
        assert!(imported.imported_count > 0);
        assert_eq!(imported.imported_count, imported.total_count);

        // An export made with the derivation opens with the passphrase alone,
        // and holds the keys the device has.
        let export =
            encryption.export_room_keys_to_string_with(derive("kettle"), |_| true).await.unwrap();
        let again = encryption.import_room_keys_from_string(export, "kettle").await.unwrap();
        assert_eq!((again.imported_count, again.total_count), (0, imported.total_count));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // A derivation that fails says so.
        let failed = encryption
            .import_room_keys_from_string_with(TEST_EXPORT.to_owned(), |_, _| async {
                Err("no derivation".to_owned())
            })
            .await;
        assert_matches::assert_matches!(
            failed,
            Err(crate::error::RoomKeyImportError::Export(
                super::KeyExportError::KeyDerivation(_)
            ))
        );
    }

    // The following three tests test that we can detect whether the user has
    // other devices that they can verify against under different conditions.
    #[async_test]
    /// Test that we detect that can't verify against another device if we have
    /// no devices.
    async fn test_devices_to_verify_against_no_devices() {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/r0/keys/query".to_owned()))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(devices_to_verify_against_keys_query_response(vec![])),
            )
            .mount(&server)
            .await;

        assert!(!client.encryption().has_devices_to_verify_against().await.unwrap());
    }

    #[async_test]
    /// Test that we detect that we can verify against another cross-signed
    /// regular device.
    async fn test_devices_to_verify_against_cross_signed() {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/r0/keys/query".to_owned()))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                devices_to_verify_against_keys_query_response(vec![
                    json!({
                        "algorithms": [
                            "m.olm.v1.curve25519-aes-sha2",
                            "m.megolm.v1.aes-sha2",
                        ],
                        "user_id": "@example:localhost",
                        "device_id": "SIGNEDDEVICE",
                        "keys": {
                            "curve25519:SIGNEDDEVICE": "o1LqUtH/sqd3WF+BB2Qr77uw3sDmZhMOz68/IV9aHxs",
                            "ed25519:SIGNEDDEVICE": "iVoEfMOoUqxXVMLdpZCOgvQuCrT3/kQWkBmB3Phi/lo",
                        },
                        "signatures": {
                            "@example:localhost": {
                                "ed25519:SIGNEDDEVICE": "C7yRu1fNrdD2EobVdtANMqk3LBtWtTRWrIU22xVS8/Om1kmA/luzek64R3N6JsZhYczVmZYBKhUC9kRvHHwOBg",
                                "ed25519:jobZVcxG+PBLwZMsF4XEJSJTVqOgDxd0Ud3J/bw3HYM": "frfh2HP28GclmGvwTic00Fj4nZCvm4RlRA6U56mnD5920hOi04+L055ojzp6ybZXvC/GQYfyTHwQXlUN1nvxBA",
                            },
                        },
                    })
                ])
            ))
            .mount(&server)
            .await;

        assert!(client.encryption().has_devices_to_verify_against().await.unwrap());
    }

    #[async_test]
    /// Test that we detect that we can't verify against a dehydrated or
    /// unsigned device.
    async fn test_devices_to_verify_against_dehydrated_and_unsigned() {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let user_id = client.user_id().unwrap();
        let olm_machine = client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().unwrap();

        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/r0/keys/query".to_owned()))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                devices_to_verify_against_keys_query_response(vec![
                    json!({
                        "algorithms": [
                            "m.olm.v1.curve25519-aes-sha2",
                            "m.megolm.v1.aes-sha2",
                        ],
                        "user_id": "@example:localhost",
                        "device_id": "DEHYDRATEDDEVICE",
                        "keys": {
                            "curve25519:DEHYDRATEDDEVICE": "XOn5VguAgokZ3p9mBz2yOB395fn6j75G8jIPcXEWQGY",
                            "ed25519:DEHYDRATEDDEVICE": "4GG5xmBT7z4rgUgmWNlKZ+ABE3QlGgTorF+luCnKfYI",
                        },
                        "dehydrated": true,
                        "signatures": {
                            "@example:localhost": {
                                "ed25519:DEHYDRATEDDEVICE": "+OMasB7nzVlMV+zRDxkh4h8h/Q0bY42P1SPv7X2IURIelT5G+d+AYSmg30N4maphxEDBqt/vI8/lIr71exc3Dg",
                                "ed25519:jobZVcxG+PBLwZMsF4XEJSJTVqOgDxd0Ud3J/bw3HYM": "8DzynAgbYgXX1Md5d4Vw91Zstpoi4dpG7levFeVhi4psCAWuBnV76Qu1s2TGjQQ0CLDXEqcxxuX9X4eUK5TGCg",
                            },
                        },
                    }),
                    json!({
                        "algorithms": [
                            "m.olm.v1.curve25519-aes-sha2",
                            "m.megolm.v1.aes-sha2",
                        ],
                        "user_id": "@example:localhost",
                        "device_id": "UNSIGNEDDEVICE",
                        "keys": {
                            "curve25519:UNSIGNEDDEVICE": "mMby6NpprkHxj+ONfO9Z5lBqVUHJBMkrPFSNJhogBkg",
                            "ed25519:UNSIGNEDDEVICE": "Zifq39ZDrlIaSRf0Hh22owEqXCPE+1JSSgs6LDlubwQ",
                        },
                        "signatures": {
                            "@example:localhost": {
                                "ed25519:UNSIGNEDDEVICE": "+L29RoDKoTufPGm/Bae65KHno7Z1H7GYhxSKpB4RQZRS7NrR29AMW1PVhEsIozYuDVEFuMZ0L8H3dlcaHxagBA",
                            },
                        },
                    }),
                ])
            ))
            .mount(&server)
            .await;

        let (request_id, request) = olm_machine.query_keys_for_users([user_id]);
        client.keys_query(&request_id, request.device_keys).await.unwrap();

        assert!(!client.encryption().has_devices_to_verify_against().await.unwrap());
    }

    #[cfg(feature = "experimental-send-custom-to-device")]
    mod resolve_recipient_devices {
        use matrix_sdk_test::async_test;
        use ruma::{
            OwnedDeviceId, device_id, owned_device_id, to_device::DeviceIdOrAllDevices, user_id,
        };

        use super::super::Device;
        use crate::{Client, test_utils::mocks::MatrixMockServer};

        const BOB_FIRST_DEVICE: &str = "B0B0B0B0B";
        const BOB_SECOND_DEVICE: &str = "B0B2B0B2";
        const BOB_THIRD_DEVICE: &str = "B0B3B0B3";

        /// Set up Alice and Bob, where Bob has two devices that Alice knows
        /// about.
        ///
        /// The [`MatrixMockServer`] is returned so that it stays alive for the
        /// duration of the test.
        async fn alice_and_bob_with_two_bob_devices() -> (MatrixMockServer, Client, Client) {
            let server = MatrixMockServer::new().await;
            server.mock_crypto_endpoints_preset().await;

            let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
            assert_eq!(bob.device_id().unwrap(), device_id!(BOB_FIRST_DEVICE));

            server
                .set_up_new_device_for_encryption(&bob, device_id!(BOB_SECOND_DEVICE), vec![&alice])
                .await;

            // Let Alice download Bob's second device.
            server
                .mock_sync()
                .ok_and_run(&alice, |builder| {
                    builder.add_change_device(bob.user_id().unwrap());
                })
                .await;

            (server, alice, bob)
        }

        /// The device IDs of the given devices, sorted so that we can assert on
        /// them.
        fn device_ids(devices: Vec<Device>) -> Vec<OwnedDeviceId> {
            let mut device_ids: Vec<_> =
                devices.into_iter().map(|d| d.device_id().to_owned()).collect();
            device_ids.sort();
            device_ids
        }

        #[async_test]
        async fn test_all_devices_resolves_to_every_known_device() {
            let (_server, alice, bob) = alice_and_bob_with_two_bob_devices().await;

            let (devices, unknown_devices) = alice
                .resolve_recipient_devices(
                    bob.user_id().unwrap(),
                    vec![DeviceIdOrAllDevices::AllDevices],
                )
                .await
                .unwrap();

            assert_eq!(
                device_ids(devices),
                vec![owned_device_id!(BOB_FIRST_DEVICE), owned_device_id!(BOB_SECOND_DEVICE)]
            );
            assert!(unknown_devices.is_empty(), "`AllDevices` can't reference an unknown device");
        }

        #[async_test]
        async fn test_explicit_device_ids_are_filtered_to_the_requested_ones() {
            let (_server, alice, bob) = alice_and_bob_with_two_bob_devices().await;

            let (devices, unknown_devices) = alice
                .resolve_recipient_devices(
                    bob.user_id().unwrap(),
                    vec![DeviceIdOrAllDevices::DeviceId(owned_device_id!(BOB_SECOND_DEVICE))],
                )
                .await
                .unwrap();

            assert_eq!(device_ids(devices), vec![owned_device_id!(BOB_SECOND_DEVICE)]);
            assert!(unknown_devices.is_empty());
        }

        /// Asking for several device IDs resolves all of them, and only them.
        #[async_test]
        async fn test_several_explicit_device_ids_are_all_resolved() {
            let (server, alice, bob) = alice_and_bob_with_two_bob_devices().await;

            server
                .set_up_new_device_for_encryption(&bob, device_id!(BOB_THIRD_DEVICE), vec![&alice])
                .await;

            // Let Alice download Bob's third device.
            server
                .mock_sync()
                .ok_and_run(&alice, |builder| {
                    builder.add_change_device(bob.user_id().unwrap());
                })
                .await;

            let (devices, unknown_devices) = alice
                .resolve_recipient_devices(
                    bob.user_id().unwrap(),
                    vec![
                        DeviceIdOrAllDevices::DeviceId(owned_device_id!(BOB_FIRST_DEVICE)),
                        DeviceIdOrAllDevices::DeviceId(owned_device_id!(BOB_THIRD_DEVICE)),
                    ],
                )
                .await
                .unwrap();

            assert_eq!(
                device_ids(devices),
                vec![owned_device_id!(BOB_FIRST_DEVICE), owned_device_id!(BOB_THIRD_DEVICE)],
                "the second device was not requested and must be left out"
            );
            assert!(unknown_devices.is_empty());
        }

        #[async_test]
        async fn test_unknown_device_is_reported_back() {
            let (_server, alice, bob) = alice_and_bob_with_two_bob_devices().await;

            let (devices, unknown_devices) = alice
                .resolve_recipient_devices(
                    bob.user_id().unwrap(),
                    vec![DeviceIdOrAllDevices::DeviceId(owned_device_id!("UNKNOWNDEVICE"))],
                )
                .await
                .unwrap();

            assert!(devices.is_empty());
            assert_eq!(unknown_devices, vec![owned_device_id!("UNKNOWNDEVICE")]);
        }

        /// A single unknown device must not prevent the known ones from
        /// receiving the message.
        #[async_test]
        async fn test_known_and_unknown_devices_are_split() {
            let (_server, alice, bob) = alice_and_bob_with_two_bob_devices().await;

            let (devices, unknown_devices) = alice
                .resolve_recipient_devices(
                    bob.user_id().unwrap(),
                    vec![
                        DeviceIdOrAllDevices::DeviceId(owned_device_id!(BOB_FIRST_DEVICE)),
                        DeviceIdOrAllDevices::DeviceId(owned_device_id!("UNKNOWNDEVICE")),
                    ],
                )
                .await
                .unwrap();

            assert_eq!(device_ids(devices), vec![owned_device_id!(BOB_FIRST_DEVICE)]);
            assert_eq!(unknown_devices, vec![owned_device_id!("UNKNOWNDEVICE")]);
        }

        /// If `AllDevices` is mixed with explicit device IDs, `AllDevices` wins
        /// and the explicit entries are ignored, even if they are unknown to
        /// us.
        #[async_test]
        async fn test_all_devices_takes_precedence_over_explicit_device_ids() {
            let (_server, alice, bob) = alice_and_bob_with_two_bob_devices().await;

            let (devices, unknown_devices) = alice
                .resolve_recipient_devices(
                    bob.user_id().unwrap(),
                    vec![
                        DeviceIdOrAllDevices::AllDevices,
                        DeviceIdOrAllDevices::DeviceId(owned_device_id!("UNKNOWNDEVICE")),
                    ],
                )
                .await
                .unwrap();

            assert_eq!(
                device_ids(devices),
                vec![owned_device_id!(BOB_FIRST_DEVICE), owned_device_id!(BOB_SECOND_DEVICE)]
            );
            assert!(unknown_devices.is_empty());
        }

        /// An empty recipient list targets nobody, it is not a synonym for
        /// `AllDevices`.
        #[async_test]
        async fn test_empty_recipient_list_resolves_to_no_device() {
            let (_server, alice, bob) = alice_and_bob_with_two_bob_devices().await;

            let (devices, unknown_devices) =
                alice.resolve_recipient_devices(bob.user_id().unwrap(), vec![]).await.unwrap();

            assert!(devices.is_empty());
            assert!(unknown_devices.is_empty());
        }

        /// A user we don't know anything about has no devices, and every device
        /// explicitly asked for is unknown.
        #[async_test]
        async fn test_unknown_user_has_no_device() {
            let (_server, alice, _bob) = alice_and_bob_with_two_bob_devices().await;
            let unknown_user_id = user_id!("@carol:example.org");

            let (devices, unknown_devices) = alice
                .resolve_recipient_devices(
                    unknown_user_id,
                    vec![DeviceIdOrAllDevices::DeviceId(owned_device_id!(BOB_FIRST_DEVICE))],
                )
                .await
                .unwrap();

            assert!(devices.is_empty());
            assert_eq!(unknown_devices, vec![owned_device_id!(BOB_FIRST_DEVICE)]);

            // `AllDevices` for an unknown user is not an error either, it just
            // resolves to nothing.
            let (devices, unknown_devices) = alice
                .resolve_recipient_devices(unknown_user_id, vec![DeviceIdOrAllDevices::AllDevices])
                .await
                .unwrap();

            assert!(devices.is_empty());
            assert!(unknown_devices.is_empty());
        }
    }
}
