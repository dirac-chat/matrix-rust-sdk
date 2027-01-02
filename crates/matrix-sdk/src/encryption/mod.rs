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
        atomic::{AtomicU64, Ordering},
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
use matrix_sdk_base::deserialized_responses::EncryptionInfo;
use matrix_sdk_base::{
    StateStoreDataKey, StateStoreDataValue,
    cross_process_lock::{AcquireCrossProcessLockFn, CrossProcessLock, CrossProcessLockError},
    crypto::{
        CrossSigningBootstrapRequests, OlmMachine, UncommittedCrossSigningReset,
        identity_archive::Ended as AttemptEnded,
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
use matrix_sdk_common::{
    executor::{JoinHandle, spawn},
    locks::Mutex as StdMutex,
};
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
        key::verification::request::ToDeviceKeyVerificationRequestEvent,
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
use tokio::sync::{Mutex, OwnedMutexGuard, RwLockReadGuard};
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
    verification::{Of, SasVerification, Verification, VerificationRequest},
};
use crate::{
    Client, Error, HttpError, Result, Room, RoomMemberships, RoomState, TransmissionProgress,
    attachment::Thumbnail,
    client::{ClientInner, WeakClient},
    cross_process_lock::CrossProcessLockGuard,
    error::{HttpResult, WrongRoomState},
    http_client::LONGEST_LOCKED_WAIT,
};

pub mod backups;
#[cfg(feature = "unstable-msc3814")]
pub mod dehydrated_devices;
pub mod futures;
pub mod identities;
pub mod recovery;
pub mod secret_storage;
pub(crate) mod tasks;
pub mod verification;

use matrix_sdk_base::crypto::OlmMachineBuilder;
pub use matrix_sdk_base::crypto::{
    AppDataKey, CrossSigningStatus, CryptoStoreError, DecryptorError, EventError, KeyExportError,
    LocalTrust, MediaEncryptionInfo, MegolmError, NoAppDataKey, OlmError, RoomKeyImportResult,
    SessionCreationError, SignatureError, VERSION, identity_archive,
    olm::{
        SessionCreationError as MegolmSessionCreationError,
        SessionExportError as OlmSessionExportError,
    },
    vodozemac,
};
use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;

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

    /// Changed for Dirac: held by each look at the state of recovery from
    /// its first read to the state it publishes, so that a look that began
    /// earlier, as before a backup was deleted, cannot publish after one
    /// that began later.
    ///
    /// Holds how many of the looks asked for the last one covered
    /// ([`Self::recovery_looks_asked`]): those asked before it began.
    pub(crate) recovery_state_update: Mutex<u64>,

    /// Changed for Dirac: how many looks at the recovery state were asked for.
    pub(crate) recovery_looks_asked: std::sync::atomic::AtomicU64,

    /// State for the dehydrated-devices manager (event channel, scheduled
    /// rotation task).
    #[cfg(feature = "unstable-msc3814")]
    pub dehydrated_devices_state: dehydrated_devices::DehydratedDevicesState,

    /// Changed for Dirac: the key of the change of recovery key in progress,
    /// see [`Recovery::stage_key()`]; held in memory only, so that the change
    /// can be checked before it is confirmed.
    ///
    /// [`Recovery::stage_key()`]: recovery::Recovery::stage_key
    pub staged_recovery_key: StdMutex<Option<SecretStorageKey>>,

    /// Changed for Dirac: the identity resets under way on this device, see
    /// [`ResetActivity`].
    pub reset_activity: Arc<ResetActivity>,
    /// Changed for Dirac: the longest wait before the secrets we miss are
    /// asked for again, see `Encryption::request_secrets_once_verified()`;
    /// tests shorten it.
    pub secrets_retry_cap: StdMutex<Duration>,
    /// Changed for Dirac: whether this device was, when last looked at,
    /// verified under an identity it verified itself, see
    /// `Encryption::note_trusted_verification()`.
    pub trusted_verification: std::sync::atomic::AtomicBool,
    /// Changed for Dirac: what verifications have to send and did not yet.
    pub unsent_verifications: verification::Unsent,
}

/// Changed for Dirac: the identity resets and setups on this device, see
/// `matrix_sdk_base::crypto::identity_archive`. They don't outlive the app,
/// so they are kept in memory.
#[derive(Debug, Default)]
pub(crate) struct ResetActivity {
    /// Held while a reset or a setup is started or its keys uploaded: one at
    /// a time on this device.
    serial: Arc<Mutex<()>>,
    /// The number of the latest reset started: a reset waiting for the user
    /// is superseded by a newer one.
    generation: AtomicU64,
    /// Held from the last check that an attempt is still open until its
    /// upload was answered, and by whatever closes an attempt: an attempt
    /// closed is never sent afterwards.
    dispatch: Arc<Mutex<()>>,
    /// Held while queued own signatures are sent: one sender at a time.
    signatures: Arc<Mutex<()>>,
    /// Held while the signatures an identity owes are sent and paid, see
    /// `Encryption::upload_reset_signatures()`: two answers to our own keys
    /// that come together send them once.
    owed: Arc<Mutex<()>>,
    /// False once a pass found no own signatures left to send; set again by
    /// every pass that leaves some, see `Client::flush_own_signatures()`.
    signatures_pending: std::sync::atomic::AtomicBool,
}

impl ResetActivity {
    /// Wait until no other reset or setup on this device is being started or
    /// uploading its keys, see [`CrossSigningResetHandle::auth()`].
    async fn take_turn(&self) -> OwnedMutexGuard<()> {
        self.serial.clone().lock_owned().await
    }

    /// Wait until no upload of identity keys is between its last check and
    /// its answer, see [`ResetActivity::dispatch`].
    async fn dispatch_turn(&self) -> OwnedMutexGuard<()> {
        self.dispatch.clone().lock_owned().await
    }

    /// Number a reset that starts, superseding the earlier ones.
    fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Whether the reset with the given number is the latest one started.
    fn is_latest(&self, generation: u64) -> bool {
        self.generation.load(Ordering::SeqCst) == generation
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

/// Changed for Dirac: whether an answer to a query of `user_id`'s keys says
/// that the user has no cross-signing identity: it serves none of the user's
/// cross-signing keys, and doesn't say that the user's homeserver failed to
/// answer. Keys that were served and failed to validate, or only some of the
/// keys, don't make an identity absent.
fn serves_no_identity_of(response: &get_keys::v3::Response, user_id: &UserId) -> bool {
    !response.master_keys.contains_key(user_id)
        && !response.self_signing_keys.contains_key(user_id)
        && !response.user_signing_keys.contains_key(user_id)
        && !response.failures.contains_key(user_id.server_name().as_str())
}

/// Changed for Dirac: the request that uploads the signatures of a new
/// cross-signing identity.
type UploadSignaturesRequest = ruma::api::client::keys::upload_signatures::v3::Request;

impl EncryptionData {
    pub fn new(encryption_settings: EncryptionSettings) -> Self {
        Self {
            encryption_settings,

            tasks: StdMutex::new(Default::default()),
            backup_state: Default::default(),
            recovery_state: Default::default(),
            recovery_state_update: Default::default(),
            recovery_looks_asked: Default::default(),
            #[cfg(feature = "unstable-msc3814")]
            dehydrated_devices_state: Default::default(),
            staged_recovery_key: StdMutex::new(None),
            reset_activity: Default::default(),
            secrets_retry_cap: StdMutex::new(Duration::MAX),
            trusted_verification: Default::default(),
            unsent_verifications: Default::default(),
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
    /// Changed for Dirac: the number of this reset, see
    /// [`ResetActivity::is_latest()`].
    generation: u64,
}

/// Changed for Dirac: how the uploads of [`CrossSigningResetHandle::auth()`]
/// ended.
enum KeysUpload {
    /// The homeserver took the keys: the reset is to be committed, see
    /// [`Encryption::commit_reset()`].
    Taken,
    /// The answer was lost, and the query that followed served the new
    /// identity, whose kept keys are in use.
    InUse,
    /// Cancelled, or someone else completed the reset.
    Stopped,
}

impl CrossSigningResetHandle {
    /// Set up a new `CrossSigningResetHandle`.
    pub(crate) fn new(
        client: Client,
        inner: UncommittedCrossSigningReset,
        auth_type: CrossSigningResetAuthType,
        generation: u64,
    ) -> Self {
        Self {
            client,
            inner: Mutex::new(Some(inner)),
            auth_type,
            is_cancelled: Mutex::new(false),
            generation,
        }
    }

    /// Changed for Dirac: upload the new keys, after keeping them, see
    /// `matrix_sdk_base::crypto::identities::kept`. `None` if the reset was
    /// cancelled or completed elsewhere before the upload went out.
    async fn upload_keys(
        &self,
        request: answered_signing_keys_upload::Request,
        config: Option<RequestConfig>,
    ) -> Result<Option<Result<(), HttpError>>> {
        // Changed for Dirac: from before the attempt is kept until the upload
        // is answered, see `OlmMachine::begin_identity_upload()`.
        let olm = self.client.olm_machine().await;
        let upload = olm.as_ref().map(|olm| olm.begin_identity_upload());
        drop(olm);
        // Changed for Dirac: from the check until the answer, nothing closes
        // the attempt, see `ResetActivity::dispatch`.
        let dispatch = self.client.inner.e2ee.reset_activity.dispatch_turn().await;
        {
            let inner = self.inner.lock().await;
            let Some(handle) = inner.as_ref() else { return Ok(None) };
            // Changed for Dirac: the attempt was closed meanwhile, by a
            // cancellation, an identity served since, or its age: its keys
            // are not sent again.
            if *self.is_cancelled.lock().await || handle.keep().await?.is_none() {
                return Ok(None);
            }
        }

        let result = self.client.send(request).with_request_config(config).await;
        drop(dispatch);
        drop(upload);
        Ok(Some(result.map(|_| ())))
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
        self.auth_with(auth, true).await
    }

    /// Changed for Dirac: as [`Self::auth()`], but an OAuth 2.0 approval is
    /// asked for once, not until it is there: for when the user says that they
    /// approved. Not approved yet, it fails with the homeserver's question
    /// ([`Error::as_uiaa_response()`]), and can be asked again.
    pub async fn auth_once(&self, auth: AuthData) -> Result<bool> {
        self.auth_with(auth, false).await
    }

    async fn auth_with(&self, auth: AuthData, until_approved: bool) -> Result<bool> {
        // Poll to see whether the reset has been authorized twice per second.
        const RETRY_EVERY: Duration = Duration::from_millis(500);

        // Give up after two minutes of polling.
        const TIMEOUT: Duration = Duration::from_mins(2);

        // If someone else has already completed the cross-signing reset before
        // we've even started, then we have nothing to do.
        if *self.is_cancelled.lock().await || self.inner.lock().await.is_none() {
            return Ok(false);
        }

        // Changed for Dirac: a newer reset replaced this one. Its keys, if an
        // upload of them went out, stay kept.
        let activity = self.client.inner.e2ee.reset_activity.clone();
        let _turn = activity.take_turn().await;
        if !activity.is_latest(self.generation) {
            self.inner.lock().await.take();
            return Ok(false);
        }

        let upload_signing_keys_req = {
            let inner = self.inner.lock().await;
            // Make sure that we don't continue with the reset if someone else
            // has already completed it.
            let Some(handle) = inner.as_ref() else {
                return Ok(false);
            };
            answered_signing_keys_upload::Request::new(
                handle.upload_signing_keys_req().into(),
                &auth,
            )?
        };

        // Someone waits on a user-interactive authentication's answer: a limit
        // the homeserver sets comes back at once instead of being waited out.
        // An OAuth 2.0 approval is polled, and keeps the client's retries.
        //
        // Changed for Dirac: either way, each upload is sent once: not again
        // after a transient error, nor after a token refresh, see
        // `RequestConfig::no_replay()`. The approval poll below is the only
        // repeat.
        let request_config = Some(self.client.request_config().no_replay());

        let uploaded = timeout(
            async {
                debug!(
                    "Repeatedly PUTting to keys/device_signing/upload until it works \
                    or we hit a permanent failure."
                );
                loop {
                    let Some(result) =
                        self.upload_keys(upload_signing_keys_req.clone(), request_config).await?
                    else {
                        return Ok(KeysUpload::Stopped);
                    };
                    let Err(e) = result else { return Ok(KeysUpload::Taken) };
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
                            if until_approved
                                && matches!(
                                    self.auth_type,
                                    CrossSigningResetAuthType::OAuth(_)
                                ) => {}
                        Some(_) => return Err(e.into()),
                        // Changed for Dirac: the homeserver may have accepted
                        // the keys without us hearing of it.
                        None => {
                            return match self.settle_failed_upload(&e).await {
                                Ok(true) => Ok(KeysUpload::InUse),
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

        match uploaded {
            // We must not continue with the reset if the signing keys weren't
            // uploaded, since would leave the client and the server in an
            // inconsistent state.
            KeysUpload::Stopped => return Ok(false),
            // Changed for Dirac: the query that followed the lost answer put
            // the new keys in use; this call completed the reset.
            KeysUpload::InUse => {
                self.inner.lock().await.take();
                return Ok(true);
            }
            KeysUpload::Taken => {}
        }

        // Make sure that we don't continue with the reset if someone else has
        // already completed it.
        let mut guard = self.inner.lock().await;
        let Some(handle) = mem::take(&mut *guard) else {
            return Ok(false);
        };

        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;

        // We've already replaced `guard` with `None` above, so we don't need to
        // tidy that up now.

        // Changed for Dirac: false if the attempt was closed before the
        // answer came; nothing was put in use then.
        self.client.encryption().commit_reset(olm, handle).await
    }

    /// Changed for Dirac: the upload of the new keys failed with `error`.
    /// Unless the homeserver refused it, it may have accepted the keys: ask
    /// it. If it serves the new identity, the query put its kept keys in use.
    /// Says whether it did. A refusal leaves the keys kept all the same: an
    /// earlier attempt of the same keys may still have reached it.
    async fn settle_failed_upload(&self, error: &HttpError) -> Result<bool> {
        if is_refusal(error) {
            if let Some(handle) = self.inner.lock().await.as_ref() {
                handle.end(AttemptEnded::Refused).await?;
            }
            return Ok(false);
        }

        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        let Some(expected) =
            self.inner.lock().await.as_ref().and_then(|handle| handle.master_key())
        else {
            return Ok(false);
        };
        self.client.encryption().query_own_keys(olm).await;

        Ok(olm.installed_master_key().await == Some(expected.to_base64()))
    }

    /// Cancel the ongoing identity reset process
    ///
    /// Changed for Dirac: the keys won't be uploaded again, and the attempt
    /// is closed: those of an upload that went out stay archived, and only a
    /// verification puts them in use, see
    /// `matrix_sdk_base::crypto::identity_archive`.
    pub async fn cancel(&self) {
        // Noted first, so that a loop waiting for an upload's answer stops
        // once it comes.
        *self.is_cancelled.lock().await = true;
        // Changed for Dirac: waits for an upload between its last check and
        // its answer, see `ResetActivity::dispatch`.
        let _dispatch = self.client.inner.e2ee.reset_activity.dispatch_turn().await;
        if let Some(handle) = self.inner.lock().await.take()
            && let Err(error) = handle.end(AttemptEnded::Cancelled).await
        {
            warn!("Couldn't close the canceled reset attempt: {error:?}");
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

/// Changed for Dirac: a `/keys/query` request registered as in flight, which
/// is ended when this is dropped (see `OlmMachine::key_query_failed()`), so
/// that nothing waits for an answer that will not come.
struct QueryInFlight<'a> {
    olm: Option<OlmMachine>,
    request_id: &'a TransactionId,
}

impl Drop for QueryInFlight<'_> {
    fn drop(&mut self) {
        if let Some(olm) = &self.olm {
            olm.key_query_failed(self.request_id);
        }
    }
}

impl Client {
    pub(crate) async fn olm_machine(&self) -> RwLockReadGuard<'_, Option<OlmMachine>> {
        self.base_client().olm_machine().await
    }

    /// Changed for Dirac: sends signatures of ours, made by a verification
    /// or a manual verification: they are kept in the store first, and go
    /// out through [`Client::flush_own_signatures()`].
    pub(crate) async fn send_own_signatures(&self, request: UploadSignaturesRequest) -> Result<()> {
        {
            let olm = self.olm_machine().await;
            let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
            olm.queue_own_signatures(&request).await?;
        }
        self.flush_own_signatures().await
    }

    /// Changed for Dirac: sends the own signatures kept in the store, one
    /// request at a time, oldest first, see
    /// `OlmMachine::queue_own_signatures()`. Right before each request goes
    /// out, the keys that made it and the keys it signs are checked against
    /// the identity installed and served (`OlmMachine::own_signatures_disposition()`):
    /// ones whose keys may be put back in use wait, ones whose keys are not
    /// ours anymore are dropped. Each is sent once, with no retry of the
    /// transport: a retry is another pass, checked again. A request is done
    /// only once the homeserver took every signature in it; one it answers
    /// with failures for some is tried again on a later pass, a few times.
    /// A pass stops at the first request that could not be sent.
    pub(crate) async fn flush_own_signatures(&self) -> Result<()> {
        let activity = self.inner.e2ee.reset_activity.clone();
        let _one = activity.signatures.clone().lock_owned().await;
        let queued = {
            let olm = self.olm_machine().await;
            let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
            olm.queued_own_signatures().await?
        };
        // Until this pass says otherwise, some may be left.
        activity.signatures_pending.store(true, Ordering::SeqCst);
        let mut left = false;
        for (id, request) in queued {
            let disposition = {
                let olm = self.olm_machine().await;
                let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
                olm.own_signatures_disposition(&request).await?
            };
            match disposition {
                matrix_sdk_base::crypto::OwnSignatures::Wait => {
                    left = true;
                    continue;
                }
                matrix_sdk_base::crypto::OwnSignatures::Drop => {
                    warn!("Dropping signatures made by keys that no longer sign for us");
                    self.own_signatures_settled(id, false).await?;
                    continue;
                }
                matrix_sdk_base::crypto::OwnSignatures::Send => {}
            }
            let sent = self
                .send(request)
                .with_request_config(Some(self.request_config().disable_retry()))
                .await;
            match sent {
                Ok(response) if response.failures.is_empty() => {
                    self.own_signatures_settled(id, false).await?;
                }
                Ok(response) => {
                    warn!(failures = ?response.failures, "The homeserver refused own signatures");
                    left |= !self.own_signatures_settled(id, true).await?;
                }
                Err(error) if is_final_refusal(&error) => {
                    warn!(?error, "The homeserver refused own signatures for good");
                    self.own_signatures_settled(id, false).await?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        activity.signatures_pending.store(left, Ordering::SeqCst);
        Ok(())
    }

    /// Changed for Dirac: queued own signatures with the number `id` are done
    /// with, or, when `failed`, failed once more. Says whether they are gone
    /// from the queue.
    async fn own_signatures_settled(&self, id: u64, failed: bool) -> Result<bool> {
        let olm = self.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        if failed {
            Ok(olm.own_signatures_failed(id).await?)
        } else {
            olm.own_signatures_done(id).await?;
            Ok(true)
        }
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
    ///
    /// Changed for Dirac: what the answer serves of our own identity decides
    /// which private keys are in use, in the `OlmMachine`, on this answer
    /// alone, see `matrix_sdk_base::crypto::identity_archive`, and the
    /// signatures an identity put in use owes go out.
    #[instrument(skip(self, device_keys))]
    pub(crate) async fn keys_query(
        &self,
        request_id: &TransactionId,
        device_keys: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>,
    ) -> Result<get_keys::v3::Response> {
        self.keys_query_with(request_id, device_keys, self.request_config()).await
    }

    /// Changed for Dirac: [`Self::keys_query`], with `config`.
    pub(crate) async fn keys_query_with(
        &self,
        request_id: &TransactionId,
        device_keys: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>,
        config: RequestConfig,
    ) -> Result<get_keys::v3::Response> {
        // Changed for Dirac: the request stays registered only while it is in
        // flight, also if this future is dropped half-way. The machine is not
        // kept locked meanwhile.
        let olm = self.olm_machine().await.clone();
        let _in_flight = QueryInFlight { olm, request_id };
        let request = assign!(get_keys::v3::Request::new(), { device_keys });

        let response = self.send(request).with_request_config(config).await?;

        let serves_own =
            self.user_id().is_some_and(|user_id| response.master_keys.contains_key(user_id));
        self.mark_request_as_sent(request_id, &response).await?;
        self.encryption().update_state_after_keys_query(&response).await;

        if serves_own {
            let encryption = self.encryption();
            Box::pin(encryption.after_own_keys_served()).await;
        }

        Ok(response)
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
        request_config: Option<RequestConfig>,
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
        request_config: Option<RequestConfig>,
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
    ///
    /// Changed for Dirac: a long wait the homeserver asks for is waited out
    /// without the lock that every claim needs.
    pub(crate) async fn claim_one_time_keys(
        &self,
        users: impl Iterator<Item = &UserId>,
    ) -> Result<()> {
        let users: Vec<_> = users.collect();
        let (config, first_sent) = (self.request_config(), ruma::time::Instant::now());
        let until = first_sent + LONGEST_LOCKED_WAIT;
        let mut failures = 0;
        loop {
            let users = users.iter().copied();
            let Err(error) = self.claim_one_time_keys_if_missing(users, until).await else {
                return Ok(());
            };
            if !self.http_client().wait_out(&error, &config, &mut failures, first_sent).await {
                return Err(error);
            }
        }
    }

    /// Changed for Dirac: [`Self::claim_one_time_keys`] for the sessions that
    /// must be made anew, without being asked for a user's; whether any were
    /// claimed.
    pub(crate) async fn claim_missing_one_time_keys(&self) -> Result<bool> {
        let until = ruma::time::Instant::now() + LONGEST_LOCKED_WAIT;
        self.claim_one_time_keys_if_missing(iter::empty(), until).await
    }

    /// Changed for Dirac: [`Self::claim_one_time_keys`], which waits no longer
    /// than `until` ([`RequestConfig::waits_until`]); whether any were claimed.
    pub(crate) async fn claim_one_time_keys_if_missing(
        &self,
        users: impl Iterator<Item = &UserId>,
        until: ruma::time::Instant,
    ) -> Result<bool> {
        let _lock = self.locks().key_claim_lock.lock().await;

        // Changed for Dirac: the machine is not held while the request is
        // under way.
        let missing = self
            .olm_machine()
            .await
            .as_ref()
            .ok_or(Error::NoOlmMachine)?
            .get_missing_sessions(users)
            .await?;
        let Some((request_id, request)) = missing else { return Ok(false) };
        let config = self.request_config().waits_until(until);
        let response = self.send(request).with_request_config(config).await?;
        self.mark_request_as_sent(&request_id, &response).await?;

        Ok(true)
    }

    /// Push a secret to all of our other verified devices.
    ///
    /// The to-device requests go out with the next batch of outgoing requests.
    /// A secret that can't be pushed is logged, only a failed key claim is
    /// returned as an error.
    #[cfg(feature = "experimental-push-secrets")]
    pub(crate) async fn push_secret_to_verified_devices(
        &self,
        olm_machine: &OlmMachine,
        secret_name: ruma::events::secret::request::SecretName,
    ) -> Result<()> {
        // The push only reaches devices we share an Olm session with, so
        // claim one-time keys for any of our devices that lack one.
        {
            let _lock = self.locks().key_claim_lock.lock().await;

            if let Some((request_id, request)) =
                olm_machine.get_missing_sessions(iter::once(olm_machine.user_id())).await?
            {
                let response = self.send(request).await?;
                olm_machine.mark_request_as_sent(&request_id, &response).await?;
            }
        }

        if let Err(error) = olm_machine.push_secret_to_verified_devices(secret_name.clone()).await {
            warn!(?secret_name, %error, "Failed to push a secret to our other devices");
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

    // Changed for Dirac: with a request config, and without a panic for a room
    // that was forgotten meanwhile.
    pub(crate) async fn room_send_helper(
        &self,
        request: &RoomMessageRequest,
        config: Option<RequestConfig>,
    ) -> Result<send_message_event::v3::Response> {
        let content = request.content.clone();
        let Some(room) = self.get_room(&request.room_id) else {
            return Err(Error::WrongRoomState(Box::new(WrongRoomState::new(
                "Joined",
                RoomState::Left,
            ))));
        };
        let send = room.send(*content).with_transaction_id(request.txn_id.clone());
        let send = match config {
            Some(config) => send.with_request_config(config),
            None => send,
        };
        Ok(send.await?.response)
    }

    pub(crate) async fn send_to_device(
        &self,
        request: &ToDeviceRequest,
    ) -> HttpResult<ToDeviceResponse> {
        self.send_to_device_with(request, None).await
    }

    /// Changed for Dirac: [`Self::send_to_device`], with a request config.
    async fn send_to_device_with(
        &self,
        request: &ToDeviceRequest,
        config: Option<RequestConfig>,
    ) -> HttpResult<ToDeviceResponse> {
        let request = RumaToDeviceRequest::new_raw(
            request.event_type.clone(),
            request.txn_id.clone(),
            request.messages.clone(),
        );

        self.send(request).with_request_config(config).await
    }

    pub(crate) async fn send_verification_request(
        &self,
        request: OutgoingVerificationRequest,
    ) -> Result<()> {
        self.send_verification_request_with(request, None).await
    }

    /// Changed for Dirac: sends the request for a verification that was just
    /// made. One that could not be sent is over: nobody else knows of it, and
    /// it would stand in the way of a request of the other side.
    pub(crate) async fn send_new_verification_request(
        &self,
        inner: matrix_sdk_base::crypto::VerificationRequest,
        request: OutgoingVerificationRequest,
    ) -> Result<VerificationRequest> {
        if let Err(error) = self.send_verification_request(request).await {
            let _ = inner.cancel();
            return Err(error);
        }

        Ok(VerificationRequest { inner, client: self.clone() })
    }

    /// Changed for Dirac: [`Self::send_verification_request`], sent once: a
    /// failure is the caller's to send it again after.
    pub(crate) async fn send_verification_request_once(
        &self,
        request: OutgoingVerificationRequest,
    ) -> Result<()> {
        let config = self.request_config().disable_retry();
        self.send_verification_request_with(request, Some(config)).await
    }

    async fn send_verification_request_with(
        &self,
        request: OutgoingVerificationRequest,
        config: Option<RequestConfig>,
    ) -> Result<()> {
        use matrix_sdk_base::crypto::types::requests::OutgoingVerificationRequest::*;

        match request {
            ToDevice(t) => {
                self.send_to_device_with(&t, config).await?;
            }
            InRoom(r) => {
                self.room_send_helper(&r, config).await?;
            }
        }

        Ok(())
    }

    // Changed for Dirac: what goes on with a comparison is sent only until that
    // is cancelled.
    async fn send_outgoing_request(&self, r: OutgoingRequest) -> Result<()> {
        let comparison = self
            .olm_machine()
            .await
            .as_ref()
            .and_then(|machine| machine.comparison_going_on_with(r.request_id()));
        let request_id = r.request_id().to_owned();
        let sending = self.send_outgoing_request_inner(r);
        let sent = match comparison {
            Some(comparison) => Client::unless_over(&Of::Sas(&comparison), sending).await.map(drop),
            None => sending.await,
        };
        // Nor is it sent for ever while the homeserver does not take it.
        if sent.as_ref().is_err_and(Error::is_refusal) {
            let cancel =
                self.olm_machine().await.as_ref().and_then(|machine| {
                    machine.verification_message_refused(&request_id, REFUSED_FOR)
                });
            if let Some(cancel) = cancel
                && let Err(error) = self.send_verification_request(cancel).await
            {
                warn!(?error, "Couldn't cancel a verification");
            }
        }
        sent
    }

    async fn send_outgoing_request_inner(&self, r: OutgoingRequest) -> Result<()> {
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
                // Changed for Dirac: the signatures a verification made were
                // kept in the store as it finished, and go out from there,
                // see `Client::flush_own_signatures()`; others are kept now.
                // The request in memory is done with.
                let _ = request;
                let response = ruma::api::client::keys::upload_signatures::v3::Response::new();
                self.mark_request_as_sent(r.request_id(), &response).await?;
                self.flush_own_signatures().await?;
            }
            AnyOutgoingRequest::RoomMessage(request) => {
                let response = self.room_send_helper(request, None).await?;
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
    ///
    /// With `to_device`, also what a verification between devices sends; for
    /// the sender beside the connection with the E2EE extension only.
    ///
    /// Every request is tried, in the order they were made; the first failure
    /// is given back.
    #[instrument(skip_all)]
    pub(crate) async fn send_outgoing_verification_requests(&self, to_device: bool) -> Result<()> {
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
        let mut sent = Ok(());
        for request in requests {
            if to_device
                || matches!(
                    request.request(),
                    AnyOutgoingRequest::RoomMessage(_) | AnyOutgoingRequest::SignatureUpload(_)
                )
            {
                sent = sent.and(self.send_outgoing_request(request).await);
            }
        }
        sent
    }

    /// Changed for Dirac: [`Self::send_outgoing_requests`] without what has a
    /// sender of its own beside a sync loop: the claim of missing one-time
    /// keys ([`Self::claim_missing_one_time_keys`]) and what verifications
    /// send ([`Self::send_outgoing_verification_requests`]).
    #[instrument(skip_all)]
    pub(crate) async fn send_outgoing_key_requests(&self) -> Result<()> {
        self.send_general_outgoing_requests(false).await
    }

    #[instrument(skip_all)]
    pub(crate) async fn send_outgoing_requests(&self) -> Result<()> {
        // This is needed because sometimes we need to automatically claim some
        // one-time keys to unwedge an existing Olm session.
        if let Err(e) = self.claim_missing_one_time_keys().await {
            warn!("Error while claiming one-time keys {:?}", e);
        }

        self.send_general_outgoing_requests(true).await
    }

    async fn send_general_outgoing_requests(&self, verifications: bool) -> Result<()> {
        const MAX_CONCURRENT_REQUESTS: usize = 20;

        let outgoing = {
            let machine = self.olm_machine().await;
            let machine = machine.as_ref().ok_or(Error::NoOlmMachine)?;
            let mut outgoing = machine.outgoing_requests().await?;
            if !verifications {
                let others = machine.outgoing_verification_requests();
                outgoing.retain(|request| {
                    !others.iter().any(|other| other.request_id() == request.request_id())
                });
            }
            outgoing
        };
        let outgoing_requests = stream::iter(outgoing).map(|r| self.send_outgoing_request(r));

        let requests = outgoing_requests.buffer_unordered(MAX_CONCURRENT_REQUESTS);

        requests
            .for_each(|r| async move {
                match r {
                    Ok(_) => (),
                    Err(e) => warn!(error = ?e, "Error when sending out an outgoing E2EE request"),
                }
            })
            .await;

        // Changed for Dirac: kept own signatures that could not go out yet,
        // see `Client::flush_own_signatures()`.
        if self.inner.e2ee.reset_activity.signatures_pending.load(Ordering::SeqCst)
            && let Err(error) = self.flush_own_signatures().await
        {
            warn!(?error, "Couldn't send kept own signatures yet");
        }

        Ok(())
    }
}

/// Changed for Dirac: whether what a [`RecipientCheck`] found still holds, as
/// far as is known at once.
#[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
pub type StillHolds = Arc<dyn Fn() -> bool + Send + Sync>;
/// Changed for Dirac: whether what a [`RecipientCheck`] found still holds, as
/// far as is known at once.
#[cfg(all(feature = "experimental-send-custom-to-device", target_family = "wasm"))]
pub type StillHolds = Arc<dyn Fn() -> bool>;

/// Changed for Dirac: what a [`RecipientCheck`] found.
#[cfg(feature = "experimental-send-custom-to-device")]
#[derive(Clone)]
pub struct CheckedRecipients {
    /// The devices that may get the message.
    pub devices: Vec<(OwnedUserId, OwnedDeviceId)>,
    /// Asked last, right before the message is handed to the transport, which
    /// may be a while after the check: once it no longer holds, nothing goes
    /// out, and the check is asked again.
    pub still: StillHolds,
}

#[cfg(feature = "experimental-send-custom-to-device")]
impl std::fmt::Debug for CheckedRecipients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedRecipients").field("devices", &self.devices).finish_non_exhaustive()
    }
}

/// Changed for Dirac: the devices, of those listed, that may get a
/// to-device message now ([`Client::send_encrypted_to_device_checked`]), or
/// why that cannot be told, in which case nothing is sent.
#[cfg(all(feature = "experimental-send-custom-to-device", not(target_family = "wasm")))]
pub type RecipientCheck = Arc<
    dyn Fn(
            Vec<(OwnedUserId, OwnedDeviceId)>,
        )
            -> matrix_sdk_common::BoxFuture<'static, std::result::Result<CheckedRecipients, String>>
        + Send
        + Sync,
>;
/// Changed for Dirac: the devices, of those listed, that may get a
/// to-device message now ([`Client::send_encrypted_to_device_checked`]), or
/// why that cannot be told, in which case nothing is sent.
#[cfg(all(feature = "experimental-send-custom-to-device", target_family = "wasm"))]
pub type RecipientCheck = Arc<
    dyn Fn(
        Vec<(OwnedUserId, OwnedDeviceId)>,
    )
        -> matrix_sdk_common::BoxFuture<'static, std::result::Result<CheckedRecipients, String>>,
>;

/// Changed for Dirac: what became of a checked to-device send
/// ([`Client::send_encrypted_to_device_checked`]).
#[cfg(feature = "experimental-send-custom-to-device")]
#[derive(Debug, Default)]
pub(crate) struct CheckedSend {
    /// The devices that were asked for and could not be reached.
    pub failures: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>,
    /// The devices the check left out, at any of its turns: nothing was sent
    /// to them.
    pub omitted: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>,
}

/// Changed for Dirac: how long the homeserver refuses a message of a
/// verification before that is cancelled. Shorter than a comparison waits for
/// the message, a minute.
const REFUSED_FOR: Duration = Duration::from_secs(10);

/// Changed for Dirac: how many times a checked to-device send is tried
/// again when the homeserver cannot be reached.
#[cfg(feature = "experimental-send-custom-to-device")]
const CHECKED_SEND_RETRIES: u32 = 2;

/// Changed for Dirac: how often its recipients are checked again at once
/// because what a check found was old before the message could go.
#[cfg(feature = "experimental-send-custom-to-device")]
const CHECKED_AGAIN_AT_ONCE: u32 = 4;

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
    /// included (they are made here, each after a new check). What it found
    /// is asked about once more as the message is handed to the transport,
    /// and checked again when it no longer holds then. A device
    /// left out is not counted as a failure: it is named as omitted. A check
    /// that cannot tell fails the send, and nothing more goes out.
    pub(crate) async fn send_encrypted_to_device_checked(
        &self,
        event_type: &ToDeviceEventType,
        recipients: BTreeMap<OwnedUserId, Vec<DeviceIdOrAllDevices>>,
        content: Raw<AnyToDeviceEventContent>,
        check: &RecipientCheck,
    ) -> Result<CheckedSend> {
        let mut failures: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>> = BTreeMap::new();
        let mut omitted: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>> = BTreeMap::new();
        let mut omit = |user_id: &OwnedUserId, device_id: &OwnedDeviceId| {
            let entry = omitted.entry(user_id.clone()).or_default();
            if !entry.contains(device_id) {
                entry.push(device_id.clone());
            }
        };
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
        let checked = check(listed).await.map_err(|reason| Error::UnknownError(reason.into()))?;
        let allowed: BTreeSet<_> = checked.devices.into_iter().collect();
        recipient_devices.retain(|device| {
            let keep =
                allowed.contains(&(device.user_id().to_owned(), device.device_id().to_owned()));
            if !keep {
                omit(&device.user_id().to_owned(), &device.device_id().to_owned());
            }
            keep
        });
        if recipient_devices.is_empty() {
            return Ok(CheckedSend { failures, omitted });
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
            let (mut attempt, mut refused) = (0, 0);
            loop {
                let decided = self.http_client().deciding();
                let listed = messages
                    .iter()
                    .flat_map(|(user_id, devices)| {
                        devices.keys().filter_map(|device| {
                            as_variant!(device, DeviceIdOrAllDevices::DeviceId)
                                .map(|device_id| (user_id.clone(), device_id.clone()))
                        })
                    })
                    .collect();
                let CheckedRecipients { devices, still } =
                    check(listed).await.map_err(|reason| Error::UnknownError(reason.into()))?;
                let allowed: BTreeSet<_> = devices.into_iter().collect();
                let decided = decided.answered();
                let guard: crate::http_client::DispatchGuard = Arc::new(move || {
                    (decided.holds() && still()).then(crate::http_client::DispatchTicket::uncounted)
                });
                messages.retain(|user_id, devices| {
                    devices.retain(|device, _| {
                        let device_id = as_variant!(device, DeviceIdOrAllDevices::DeviceId);
                        let keep = device_id.is_some_and(|device_id| {
                            allowed.contains(&(user_id.clone(), device_id.clone()))
                        });
                        if !keep && let Some(device_id) = device_id {
                            omit(user_id, device_id);
                        }
                        keep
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
                        Some(guard),
                    )
                    .await;
                let Err(error) = sent else { break };
                if matches!(error, HttpError::DispatchRefused) && refused < CHECKED_AGAIN_AT_ONCE {
                    refused += 1;
                    continue;
                }
                if attempt < CHECKED_SEND_RETRIES {
                    attempt += 1;
                    let wait = Duration::from_millis(500 << attempt)
                        .max(error.asked_to_wait().unwrap_or_default());
                    if self.http_client().pause(wait).await {
                        continue;
                    }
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

        Ok(CheckedSend { failures, omitted })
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

    /// Changed for Dirac: a key for what an application keeps encrypted in
    /// the account data event `event_type`, see
    /// `OlmMachine::app_data_key()`. `None` before the client is logged
    /// in.
    pub async fn app_data_key(
        &self,
        event_type: &str,
        version: u64,
    ) -> Result<Option<std::result::Result<AppDataKey, NoAppDataKey>>, CryptoStoreError> {
        let olm = self.client.olm_machine().await;
        let Some(machine) = olm.as_ref() else { return Ok(None) };
        Ok(Some(machine.app_data_key(event_type, version).await?))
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

    /// Changed for Dirac: the requests other users sent in a room that are
    /// still going on here, whether the application shows them or not: one
    /// whose answer from another device of ours could be read only later,
    /// for instance once its room key came, can be handed over with
    /// [`Encryption::receive_room_verification_event()`].
    pub async fn open_room_verification_requests(&self) -> Vec<VerificationRequest> {
        let olm = self.client.olm_machine().await;
        let Some(olm) = olm.as_ref() else { return Vec::new() };

        olm.open_room_verification_requests()
            .into_iter()
            .map(|inner| VerificationRequest { inner, client: self.client.clone() })
            .collect()
    }

    /// Changed for Dirac: forgets a verification request that is not to be
    /// asked here, such as one from a user who is ignored. Nothing is sent
    /// for it, now or when it would time out, and its later events are
    /// ignored.
    pub async fn forget_verification_request(&self, request: &VerificationRequest) {
        if let Some(olm) = self.client.olm_machine().await.as_ref() {
            olm.forget_verification_request(&request.inner);
        }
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
    ///
    /// Changed for Dirac: also, from any room, an answer, cancel or done in
    /// the user's own name, with how it was encrypted, `encryption_info`:
    /// one that another device of the user sent ends the request it answers
    /// here, as when the sync brings it, see
    /// [`matrix_sdk_base::crypto::sending_device()`]. The application
    /// can read a request's answers from the homeserver's relations of its
    /// event, for instance once a room key came, and hand them over, oldest
    /// first.
    pub async fn receive_room_verification_event(
        &self,
        room_id: &RoomId,
        event: &AnySyncMessageLikeEvent,
        encryption_info: Option<&EncryptionInfo>,
    ) -> Result<()> {
        let Some(room) = self.client.get_room(room_id) else { return Ok(()) };
        let Some(own) = self.client.user_id() else { return Ok(()) };
        let own_answer = event.sender() == own
            && matches!(
                event,
                AnySyncMessageLikeEvent::KeyVerificationReady(_)
                    | AnySyncMessageLikeEvent::KeyVerificationStart(_)
                    | AnySyncMessageLikeEvent::KeyVerificationCancel(_)
                    | AnySyncMessageLikeEvent::KeyVerificationDone(_)
            );
        if own_answer {
            // Changed for Dirac: what the homeserver itself says of the room,
            // asked for unless it said so since this client started; the
            // sync alone does not tell. A room whose state cannot be told is
            // not known to be unencrypted, and its plaintext events name no
            // device.
            if !room.encryption_state_confirmed()
                && let Err(error) = room.request_encryption_state().await
            {
                warn!(?error, "Couldn't ask for the encryption state of a room");
            }
            let plaintext_room =
                matches!(room.encryption_state(), crate::EncryptionState::NotEncrypted)
                    && room.encryption_state_confirmed();
            return self
                .receive_late_verification_event(
                    &event.clone().into_full_event(room_id.to_owned()),
                    encryption_info,
                    plaintext_room,
                )
                .await;
        }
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
        self.receive_late_verification_event(
            &event.clone().into_full_event(room_id.to_owned()),
            encryption_info,
            false,
        )
        .await
    }

    /// Changed for Dirac: take in a verification request that was sent to this
    /// device, once more, see
    /// [`matrix_sdk_base::crypto::OlmMachine::receive_to_device_verification_request()`].
    /// The homeserver sends it once, so an application that keeps it until
    /// the user answered hands it over again after a restart, and then finds
    /// the request with [`Encryption::get_verification_request`], or, once
    /// the keys of the device that sent it came, with
    /// [`Encryption::incoming_verification_requests`].
    pub async fn receive_to_device_verification_request(
        &self,
        event: ToDeviceKeyVerificationRequestEvent,
    ) -> Result<()> {
        let olm = self.client.olm_machine().await;
        let Some(olm) = olm.as_ref() else { return Ok(()) };
        olm.receive_to_device_verification_request(event).await?;
        Ok(())
    }

    /// Changed for Dirac: hands a verification event that the sync did not
    /// pass on to the verification machine, with the same filtering: only
    /// verification events are taken, and only when the client handles
    /// verification events. The event cache uses it for an event it could
    /// decrypt only after its room key arrived; the sync had seen it as
    /// undecryptable, and a request, or a step of a verification under way,
    /// was lost.
    ///
    /// `encryption_info` says how the event was encrypted, if it was, and
    /// `plaintext_room` whether its room is known not to be encrypted, see
    /// [`matrix_sdk_base::crypto::sending_device()`].
    pub(crate) async fn receive_late_verification_event(
        &self,
        event: &AnyMessageLikeEvent,
        encryption_info: Option<&EncryptionInfo>,
        plaintext_room: bool,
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
            let named = match event {
                AnyMessageLikeEvent::KeyVerificationReady(MessageLikeEvent::Original(e)) => {
                    Some(&*e.content.from_device)
                }
                AnyMessageLikeEvent::KeyVerificationStart(MessageLikeEvent::Original(e)) => {
                    Some(&*e.content.from_device)
                }
                _ => None,
            };
            let sending_device = matrix_sdk_base::crypto::sending_device(
                event.sender(),
                encryption_info,
                plaintext_room,
                named,
            );
            olm.receive_verification_event_from(event, sending_device).await?;
        }
        // No sync response carries what the verification answers to it (the
        // next step, or the signatures of what it verified), so it would wait
        // for the next one, a long poll away. Sent aside, so that the event
        // cache does not wait for the homeserver to read its other events.
        let client = self.client.clone();
        spawn(async move {
            if let Err(error) = client.send_outgoing_verification_requests(false).await {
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

    /// Changed for Dirac: read the first index covered by a local Megolm
    /// session without decrypting an event or requesting a key.
    pub async fn room_key_first_known_index(
        &self,
        room_id: &RoomId,
        session_id: &str,
    ) -> Result<Option<u32>, CryptoStoreError> {
        let olm = self.client.olm_machine().await;
        let Some(machine) = olm.as_ref() else { return Ok(None) };
        let session = machine.store().get_inbound_group_session(room_id, session_id).await?;
        Ok(session.map(|session| session.first_known_index()))
    }

    /// Changed for Dirac: how the Megolm session this device holds under the
    /// room and session ID of `session` compares with `session`, by the
    /// ratchet alone ([`InboundGroupSession::compare_ratchet`]): `Better` or
    /// `Equal` when the one held here reads at least as far back, `Worse`
    /// when `session` reads further back, `Unconnected` when the two are not
    /// the same session under one ID. None when this device holds none.
    ///
    /// [`InboundGroupSession::compare_ratchet`]: matrix_sdk_base::crypto::olm::InboundGroupSession::compare_ratchet
    pub async fn compare_room_key(
        &self,
        session: &matrix_sdk_base::crypto::olm::InboundGroupSession,
    ) -> Result<Option<vodozemac::megolm::SessionOrdering>, CryptoStoreError> {
        let olm = self.client.olm_machine().await;
        let Some(machine) = olm.as_ref() else { return Ok(None) };
        let Some(held) = machine
            .store()
            .get_inbound_group_session(session.room_id(), session.session_id())
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(held.compare_ratchet(session).await))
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
        // Changed for Dirac: the `OlmMachine` is not held across the key
        // query, whose answer reads it again (see `ensure_initial_key_query`).
        let (request_id, request) = {
            let olm = self.client.olm_machine().await;
            let Some(olm) = olm.as_ref() else { return Ok(None) };
            olm.query_keys_for_users(iter::once(user_id))
        };
        self.client.keys_query(&request_id, request.device_keys).await?;

        let olm = self.client.olm_machine().await;
        let Some(olm) = olm.as_ref() else { return Ok(None) };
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

    /// Changed for Dirac: see
    /// `matrix_sdk_base::crypto::OlmMachine::forget_device_with_changed_keys()`.
    pub async fn forget_device_with_changed_keys(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        served_ed25519: vodozemac::Ed25519PublicKey,
    ) -> Result<bool> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        Ok(olm.forget_device_with_changed_keys(user_id, device_id, served_ed25519).await?)
    }

    /// Changed for Dirac: a stream of how many `/keys/query` answers that
    /// served the account's own keys were taken in, whether they changed
    /// anything or not. Its first item is the count when it is created.
    pub async fn own_keys_answers(&self) -> Result<impl Stream<Item = u64> + use<>> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        Ok(olm.store().own_keys_answers_stream())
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
        let guard = self.client.olm_machine().await;
        let olm = guard.as_ref().ok_or(Error::NoOlmMachine)?;

        // Changed for Dirac: one reset or setup at a time on this device. The
        // identity is kept before its upload goes out, and its completion
        // noted once the homeserver took it, see
        // `matrix_sdk_base::crypto::identities::kept`.
        let activity = self.client.inner.e2ee.reset_activity.clone();
        let _turn = activity.take_turn().await;

        // Changed for Dirac: a new identity is installed only once the
        // homeserver took it, and only while its attempt is open, see
        // `OlmMachine::bootstrap_cross_signing_uploading_first()`.
        // From before the attempt is kept until the upload is answered, see
        // `OlmMachine::begin_identity_upload()`.
        let upload = olm.begin_identity_upload();
        // The open attempt this would have uploaded again was closed
        // meanwhile, as when the user gave up on it: nothing goes out.
        let Some((handle, requests)) = olm.bootstrap_cross_signing_uploading_first().await? else {
            return Ok(());
        };
        let result = self.upload_bootstrap(olm, handle, requests, auth_data, upload).await;
        drop(guard);
        self.client.flush_own_signatures().await?;
        result
    }

    /// Changed for Dirac: answer the homeserver's question to the upload of
    /// the setup attempt with the number `attempt`, the archive's
    /// `generation` once that upload was asked: its keys go out again with
    /// `auth`, only while that attempt is still the open one, and never new
    /// keys. Returns `false` if nothing went out: the attempt was closed, or
    /// another one began.
    pub async fn continue_cross_signing_setup(&self, attempt: u64, auth: AuthData) -> Result<bool> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        let activity = self.client.inner.e2ee.reset_activity.clone();
        let _turn = activity.take_turn().await;
        let upload = olm.begin_identity_upload();
        let Some((handle, requests)) = olm.continue_identity_attempt(attempt).await? else {
            return Ok(false);
        };
        self.upload_bootstrap(olm, Some(handle), requests, Some(auth), upload).await?;
        Ok(true)
    }

    /// Changed for Dirac: the uploads of [`Encryption::bootstrap_cross_signing()`]
    /// once its attempt is recorded. The caller holds the reset turn.
    async fn upload_bootstrap(
        &self,
        olm: &OlmMachine,
        handle: Option<UncommittedCrossSigningReset>,
        requests: CrossSigningBootstrapRequests,
        auth_data: Option<AuthData>,
        upload: matrix_sdk_base::crypto::IdentityUpload,
    ) -> Result<()> {
        let CrossSigningBootstrapRequests {
            upload_signing_keys_req,
            upload_keys_req,
            upload_signatures_req,
        } = requests;

        let mut upload_signing_keys_req: upload_signing_keys::v3::Request =
            upload_signing_keys_req.into();
        upload_signing_keys_req.auth = auth_data;

        if let Some(req) = upload_keys_req {
            self.client.send_outgoing_request(req).await?;
        }
        // Changed for Dirac: checked again right before the keys go out, and
        // nothing closes the attempt until they were answered, see
        // `ResetActivity::dispatch`: an attempt closed while the device keys
        // went out is not sent.
        let dispatch = self.client.inner.e2ee.reset_activity.dispatch_turn().await;
        if let Some(handle) = &handle
            && handle.keep().await?.is_none()
        {
            return Ok(());
        }
        // Changed for Dirac: sent once: not again after a transient error,
        // nor after a token refresh, see `RequestConfig::no_replay()`. A
        // refusal that is not the homeserver's question closes the attempt;
        // after a question, only its answer sends the same keys again.
        let uploaded = self
            .client
            .send::<upload_signing_keys::v3::Request>(upload_signing_keys_req)
            .with_request_config(Some(self.client.request_config().no_replay()))
            .await;
        drop(dispatch);
        drop(upload);
        if let Err(error) = uploaded {
            if let Some(handle) = &handle
                && error.as_uiaa_response().is_none()
            {
                if is_refusal(&error) {
                    handle.end(AttemptEnded::Refused).await?;
                } else {
                    // Changed for Dirac: the homeserver may have taken the
                    // keys and the answer was lost. Now that the upload's turn
                    // ended, it is asked once: if it serves exactly these keys,
                    // the answer put them in use, with this device's signature
                    // owed, and the setup is done.
                    let expected = handle.master_key().map(|key| key.to_base64());
                    self.query_own_keys(olm).await;
                    if expected.is_some() && olm.installed_master_key().await == expected {
                        return Ok(());
                    }
                }
            }
            return Err(error.into());
        }

        match handle {
            Some(handle) => {
                // The attempt closed before the answer came: nothing was put
                // in use, and there is nothing to sign with.
                let master_key = handle.master_key().map(|key| key.to_base64());
                let Some(upload_signatures_req) = handle.commit_uploaded().await? else {
                    self.query_own_keys(olm).await;
                    return Ok(());
                };
                if let Some(master_key) = master_key {
                    self.upload_reset_signatures(olm, &master_key, upload_signatures_req).await?;
                }
            }
            None => {
                // Changed for Dirac: through the queue of own signatures, which
                // the caller sends, see `Client::flush_own_signatures()`.
                olm.queue_own_signatures(&upload_signatures_req).await?;
            }
        }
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
        Ok(self.reset_cross_signing_with(None, false).await?.flatten())
    }

    /// Changed for Dirac: the account's first identity, set up by the user:
    /// [`Encryption::reset_cross_signing_tagged()`], but only if the
    /// homeserver's answer to a query of the account's keys, asked in the
    /// same turn right before any key is made, says that the account has no
    /// identity (`serves_no_identity_of`). `None` when it serves keys of the
    /// account or cannot say: nothing is made or uploaded then. An error of
    /// that query is returned as it is, and nothing is uploaded either.
    pub async fn set_up_cross_signing_tagged(
        &self,
        tag: u64,
    ) -> Result<Option<Option<CrossSigningResetHandle>>> {
        self.reset_cross_signing_with(Some(tag), true).await
    }

    /// Changed for Dirac: [`Encryption::reset_cross_signing()`], with its
    /// attempt named by `tag` in the archive, so that the caller acts on that
    /// attempt alone, see `ArchiveState::attempt_tag` and
    /// [`Encryption::close_identity_attempt_tagged()`].
    pub async fn reset_cross_signing_tagged(
        &self,
        tag: u64,
    ) -> Result<Option<CrossSigningResetHandle>> {
        Ok(self.reset_cross_signing_with(Some(tag), false).await?.flatten())
    }

    /// The reset, or with `first_setup` the first setup, see
    /// [`Encryption::set_up_cross_signing_tagged()`]: `None` when a first
    /// setup is refused.
    async fn reset_cross_signing_with(
        &self,
        tag: Option<u64>,
        first_setup: bool,
    ) -> Result<Option<Option<CrossSigningResetHandle>>> {
        // Changed for Dirac: a first setup asks the homeserver in the turn
        // the keys are then made in, with the machine let go meanwhile.
        let activity = self.client.inner.e2ee.reset_activity.clone();
        let turn = activity.take_turn().await;
        if first_setup {
            let user_id = self.own_user_id().await?;
            let (request_id, request) = {
                let olm = self.client.olm_machine().await;
                let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
                olm.query_keys_for_users([&*user_id])
            };
            let response = self.client.keys_query(&request_id, request.device_keys).await?;
            if !serves_no_identity_of(&response, &user_id)
                || self.get_user_identity(&user_id).await?.is_some()
            {
                info!("The homeserver serves an identity of ours, or can't say: no first setup");
                return Ok(None);
            }
        }

        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;

        // Changed for Dirac: one reset or setup at a time is started or
        // uploads its keys on this device, and a new reset supersedes an
        // earlier one that waits for the user, see
        // `CrossSigningResetHandle::auth()`. The new identity is kept before
        // its keys go out, so that it isn't lost if the homeserver accepts
        // them and we never hear of it: the first answer that serves it puts
        // its keys in use, see `matrix_sdk_base::crypto::identities::kept`.
        let _turn = turn;
        let generation = activity.next_generation();
        let handle = olm.reset_cross_signing().await?;
        if let Some(tag) = tag {
            handle.set_tag(tag);
        }
        // Changed for Dirac: from before the attempt is kept until the upload
        // is answered, see `OlmMachine::begin_identity_upload()`.
        let upload = olm.begin_identity_upload();
        let dispatch = activity.dispatch_turn().await;
        handle.keep().await?;

        // Upload the signing keys first, since if the user bails out of the
        // reset flow, we don't want to have overwritten our identity in
        // the store. Someone waits on this: a limit the homeserver sets comes
        // back at once instead of being waited out.
        let uploaded = self
            .client
            .send::<upload_signing_keys::v3::Request>(handle.upload_signing_keys_req().into())
            .with_request_config(Some(self.client.request_config().no_replay()))
            .await;
        drop(dispatch);
        drop(upload);
        match uploaded {
            Ok(_) => {
                self.commit_reset(olm, handle).await?;
                Ok(Some(None))
            }
            Err(error) => {
                if let Ok(Some(auth_type)) = CrossSigningResetAuthType::new(&error) {
                    let client = self.client.clone();
                    Ok(Some(Some(CrossSigningResetHandle::new(
                        client, handle, auth_type, generation,
                    ))))
                } else if is_refusal(&error) {
                    handle.end(AttemptEnded::Refused).await?;
                    Err(error.into())
                } else {
                    // Changed for Dirac: the homeserver may have accepted the
                    // keys without us hearing of it. If it serves them, the
                    // query put them in use.
                    let expected = handle.master_key().map(|key| key.to_base64());
                    self.query_own_keys(olm).await;

                    if expected.is_some() && olm.installed_master_key().await == expected {
                        Ok(Some(None))
                    } else {
                        Err(error.into())
                    }
                }
            }
        }
    }

    /// Changed for Dirac: the latest attempt of this device to upload new
    /// cross-signing keys, and where it stands, see [`identity_archive`].
    pub async fn identity_archive_state(&self) -> Result<identity_archive::ArchiveState> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        Ok(olm.identity_archive_state().await?)
    }

    /// Changed for Dirac: close the open attempt of this device to upload new
    /// cross-signing keys, as cancelled by the user: an upload of them that
    /// reaches the homeserver later doesn't put them in use, only a
    /// verification does, see [`identity_archive`].
    pub async fn cancel_identity_attempt(&self) -> Result<()> {
        // The machine first, then the dispatch, as every sender takes them:
        // waits for an upload between its last check and its answer, see
        // `ResetActivity::dispatch`.
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        let _dispatch = self.client.inner.e2ee.reset_activity.dispatch_turn().await;
        Ok(olm.cancel_identity_attempt().await?)
    }

    /// Changed for Dirac: close the attempt begun by
    /// [`Encryption::reset_cross_signing_tagged()`] with `tag`, if it is still
    /// open, for `why`: an attempt anything else began stays open. Closed as
    /// cancelled or refused, an answer that serves its keys later still puts
    /// them in use; superseded, as when the user recovered another identity,
    /// it does not, see [`identity_archive`].
    pub async fn close_identity_attempt_tagged(&self, tag: u64, why: AttemptEnded) -> Result<()> {
        // See `Encryption::cancel_identity_attempt()` for the order.
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        let _dispatch = self.client.inner.e2ee.reset_activity.dispatch_turn().await;
        Ok(olm.cancel_identity_attempt_tagged(tag, why).await?)
    }

    /// Changed for Dirac: erase every archived identity but the one with the
    /// given master key, unpadded base64, which a reset put in use: the user
    /// kept the new recovery key of that reset. Nothing is erased once
    /// another identity is in use, see [`identity_archive`].
    pub async fn retire_replaced_identities(&self, master_key: &str) -> Result<()> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
        Ok(olm.retire_replaced_identities(master_key).await?)
    }

    /// Changed for Dirac: commit a reset whose keys the homeserver accepted,
    /// if its attempt is still open, and upload the signatures of the new
    /// identity. The identity in use until now stays archived, see
    /// `matrix_sdk_base::crypto::identities::kept`. Says whether it did: an
    /// attempt closed before the answer came puts nothing in use.
    async fn commit_reset(
        &self,
        olm: &OlmMachine,
        handle: UncommittedCrossSigningReset,
    ) -> Result<bool> {
        let master_key = handle.master_key().map(|key| key.to_base64());
        let Some(upload_signatures_req) = handle.commit_uploaded().await? else {
            return Ok(false);
        };

        if let Some(master_key) = master_key {
            self.upload_reset_signatures(olm, &master_key, upload_signatures_req).await?;
        }

        // Query our own device keys since we just updated them.
        self.query_own_keys(olm).await;

        Ok(true)
    }

    /// Changed for Dirac: upload the signatures of a committed reset's new
    /// identity, followed by any pending device keys. The signatures go
    /// first, since a failed device keys upload is retried after the next
    /// sync, while a failed signatures upload is not.
    ///
    /// Until they went out, the store has them as owed, and the next start
    /// or own keys query sends them, see
    /// [`OlmMachine::owed_reset_signatures()`]. A refusal for good ends that
    /// too: the same signatures would be refused again. A rate limit, a
    /// timeout or a lost login does not.
    ///
    /// They are bound to the identity with the master key `master_key` that
    /// made them: checked just before they go out, they are not sent once
    /// its keys stopped being ours, see `Client::send_own_signatures()`,
    /// and they stay owed while it is archived. Only that identity's debt
    /// is settled by their answer, never one noted for another identity
    /// meanwhile.
    async fn upload_reset_signatures(
        &self,
        olm: &OlmMachine,
        master_key: &str,
        upload_signatures_req: UploadSignaturesRequest,
    ) -> Result<()> {
        // One sender at a time, and only while they are still owed: another
        // caller may have read the same debt and paid it meanwhile.
        let _turn = self.client.inner.e2ee.reset_activity.owed.clone().lock_owned().await;
        if !olm.owes_reset_signatures(master_key).await? {
            return Ok(());
        }
        if !olm.signed_by_served_identity(&upload_signatures_req).await? {
            warn!("Not sending the signatures of a reset whose keys no longer sign for us");
            return Ok(());
        }
        // Sent once, with no retry of the transport: a retry is another call,
        // checked again. Paid only once the homeserver took every signature.
        let sent = self
            .client
            .send(upload_signatures_req)
            .with_request_config(Some(self.client.request_config().disable_retry()))
            .await;
        match sent {
            Ok(response) if response.failures.is_empty() => {
                olm.reset_signatures_uploaded(master_key).await?
            }
            Ok(response) => {
                warn!(failures = ?response.failures, "The homeserver refused a reset's signatures");
                return Err(Error::UnknownError(
                    "the homeserver refused this device's signature".into(),
                ));
            }
            Err(error) if is_final_refusal(&error) => {
                olm.reset_signatures_uploaded(master_key).await?;
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        }

        if let Some((_, request)) = olm.upload_device_keys().await? {
            self.client.send_outgoing_request(request.into()).await?;
        }

        Ok(())
    }

    /// Changed for Dirac: after an answer served our own identity, which the
    /// `OlmMachine` took: send the signatures an identity put in use owes,
    /// if any.
    async fn after_own_keys_served(&self) {
        {
            let olm = self.client.olm_machine().await;
            let Some(olm) = olm.as_ref() else { return };
            self.send_owed_reset_signatures(olm).await;
        }
        // Signatures that waited for their keys to be put back in use.
        if let Err(error) = self.client.flush_own_signatures().await {
            warn!("Couldn't send kept own signatures: {error:?}");
        }
    }

    /// Changed for Dirac: send the signatures of this device that an identity
    /// owes, see [`OlmMachine::owed_reset_signatures()`]: a reset committed
    /// before the app stopped, or a kept identity a query put in use.
    async fn send_owed_reset_signatures(&self, olm: &OlmMachine) {
        match olm.owed_reset_signatures().await {
            Ok(Some((master_key, request))) => {
                if let Err(error) = self.upload_reset_signatures(olm, &master_key, request).await {
                    warn!("Couldn't upload the signatures of a reset: {error:?}");
                } else {
                    Box::pin(self.query_own_keys(olm)).await;
                }
            }
            Ok(None) => {}
            Err(error) => warn!("Couldn't read the signatures a reset owes: {error:?}"),
        }
    }

    /// Changed for Dirac: at start, ask for our own keys if a reset attempt
    /// is open or the active identity is set aside: the homeserver may serve
    /// it, as after a reset whose answer never came, and the answer puts its
    /// keys in use. Then send the signatures a reset owes if the app stopped
    /// before they went out.
    pub(crate) async fn settle_pending_reset(&self) {
        {
            let olm = self.client.olm_machine().await;
            let Some(olm) = olm.as_ref() else { return };
            match olm.awaits_own_identity().await {
                Ok(true) => self.query_own_keys(olm).await,
                Ok(false) => {}
                Err(error) => warn!("Couldn't read the identity archive: {error:?}"),
            }
            self.send_owed_reset_signatures(olm).await;
        }
        // Own signatures an earlier run kept and did not send.
        if let Err(error) = self.client.flush_own_signatures().await {
            warn!("Couldn't send kept own signatures: {error:?}");
        }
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
    ///
    /// Changed for Dirac: the `OlmMachine` is read only for as long as each
    /// step needs it. Held across the steps, which read it again, the first
    /// read and a new machine waiting to be put in place waited for each
    /// other for good: the second read queues behind the writer.
    async fn ensure_initial_key_query(&self) -> Result<()> {
        let user_id = self.own_user_id().await?;

        if self.client.encryption().get_user_identity(&user_id).await?.is_none() {
            let (request_id, request) = {
                let olm_machine = self.client.olm_machine().await;
                let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
                olm_machine.query_keys_for_users([&*user_id])
            };
            self.client.keys_query(&request_id, request.device_keys).await?;
        }

        Ok(())
    }

    /// Changed for Dirac: our user ID, from the `OlmMachine`, which is let go
    /// of at once.
    async fn own_user_id(&self) -> Result<OwnedUserId> {
        let olm_machine = self.client.olm_machine().await;
        Ok(olm_machine.as_ref().ok_or(Error::NoOlmMachine)?.user_id().to_owned())
    }

    /// Create and upload a new cross signing identity, if that has not been
    /// done yet.
    ///
    /// This will only create a new cross-signing identity if the user had never
    /// done it before. If the user did it before, then this is a no-op.
    ///
    /// Changed for Dirac: only once the homeserver has answered that the user
    /// has no cross-signing keys at all. Keys it serves that this device
    /// can't use, such as keys whose signatures don't check out, or an answer
    /// that says our homeserver failed to answer, are never replaced here:
    /// that is a reset, which the user has to ask for, see
    /// [`Self::reset_cross_signing()`]. This is a no-op then too, and the
    /// device stays unverified.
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
        // Changed for Dirac: the `OlmMachine` is not held across the steps,
        // which read it again (see `ensure_initial_key_query`).
        let user_id = self.own_user_id().await?;

        if self.get_user_identity(&user_id).await?.is_some() {
            return Ok(());
        }

        // Changed for Dirac: an empty cache says only that no identity of
        // ours was taken in, not that there is none: the answer decides.
        let (request_id, request) = {
            let olm_machine = self.client.olm_machine().await;
            let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
            olm_machine.query_keys_for_users([&*user_id])
        };
        let response = self.client.keys_query(&request_id, request.device_keys).await?;

        if self.get_user_identity(&user_id).await?.is_some() {
            return Ok(());
        }

        if !serves_no_identity_of(&response, &user_id) {
            warn!(
                "The homeserver serves cross-signing keys of ours that can't be used, or couldn't \
                 say whether it has any: not setting cross-signing up, only a reset replaces them"
            );
            return Ok(());
        }

        // Changed for Dirac: once this device made an attempt to upload an
        // identity, whatever became of it (unanswered, refused, closed,
        // expired), nothing is uploaded on its own, with or without
        // `auth_data`: the query above put its keys in use if the homeserver
        // serves them, and otherwise only the user's own setup or reset
        // uploads keys, see `matrix_sdk_base::crypto::identities::kept`.
        if self.identity_archive_state().await?.attempt.is_some() {
            info!("This device tried to upload an identity before: not setting one up on its own");
            return Ok(());
        }

        self.bootstrap_cross_signing(auth_data).await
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
        let keys = self.room_keys_to_export(predicate).await?;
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

    /// Changed for Dirac: the room keys an export holds, read from a handle on
    /// the crypto store, without holding the `OlmMachine` lock meanwhile or
    /// while the export is encrypted: a writer of the lock (a regenerated
    /// machine) would otherwise wait for the whole export, and every reader
    /// after it, sync included, behind that writer.
    async fn room_keys_to_export(
        &self,
        predicate: impl FnMut(&matrix_sdk_base::crypto::olm::InboundGroupSession) -> bool,
    ) -> Result<Vec<matrix_sdk_base::crypto::olm::ExportedRoomKey>> {
        let store = {
            let olm = self.client.olm_machine().await;
            olm.as_ref().ok_or(Error::NoOlmMachine)?.store().clone()
        };
        Ok(store.export_room_keys(predicate).await?)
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
        let keys = self.room_keys_to_export(predicate).await?;

        matrix_sdk_base::crypto::encrypt_room_key_export_with(&keys, 500_000, derive).await.map_err(
            |error| match error {
                KeyExportError::Json(error) => Error::SerdeJson(error),
                error => Error::UnknownError(Box::new(error)),
            },
        )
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

    /// Whether the store holds a room key of the given session of the room,
    /// whatever message it starts at.
    pub async fn has_room_key(&self, room_id: &RoomId, session_id: &str) -> Result<bool> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;

        Ok(olm.store().get_inbound_group_session(room_id, session_id).await?.is_some())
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
    #[cfg(feature = "unstable-msc3814")]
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

                // Changed for Dirac: what follows asks the homeserver, once.
                // While the session is over, which may last, this does not
                // keep the client.
                let this = if this.client.http_client().is_session_over() {
                    let client = this.client.downgrade();
                    let valid = this.client.http_client().until_session_valid();
                    drop(this);
                    if !valid.await {
                        return;
                    }
                    let Some(client) = client.get() else { return };
                    client.encryption()
                } else {
                    this
                };

                // Changed for Dirac: an identity reset the app stopped in the
                // middle of is settled before anything relies on the identity.
                this.settle_pending_reset().await;

                // Changed for Dirac: a device that starts verified while it
                // misses secrets, because the requests of an earlier run were
                // refused or never answered, asks for them again. One that
                // becomes verified later asks then, see
                // `update_state_after_keys_query()`.
                this.update_verification_state().await;
                if this.note_trusted_verification().await.1 {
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
        if tasks.expire_verifications.is_none() {
            tasks.expire_verifications = Some(self.spawn_verification_expiry());
        }

        self.setup_room_membership_session_discard_handler();
    }

    /// Changed for Dirac: ends the verifications that timed out by the local
    /// clock every few seconds, also while no sync comes, such as offline: a
    /// verification has one expiry, and it does not wait for the network.
    /// Ends with the client.
    fn spawn_verification_expiry(&self) -> JoinHandle<()> {
        // How often timed out verifications are looked for: well within the
        // minutes a verification may take.
        const EVERY: Duration = Duration::from_secs(5);

        let weak = WeakClient::from_inner(&self.client.inner);
        spawn(
            async move {
                loop {
                    sleep(EVERY).await;
                    let Some(client) = weak.get() else { return };
                    if let Some(olm) = client.olm_machine().await.as_ref() {
                        olm.expire_verifications();
                    }
                }
            }
            .instrument(Span::current()),
        )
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
                self.update_verification_state().await;
                // Changed for Dirac: see `note_trusted_verification()`.
                let (before, now) = self.note_trusted_verification().await;

                if !before && now {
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
    /// Only a device verified under an identity it verified itself asks, see
    /// `trusted_verification()`.
    ///
    /// It is tried again later, as long as this device stays verified so, a
    /// few times at most: when that couldn't be told, when the requests couldn't
    /// be saved, and when secrets we miss were asked for anew too recently,
    /// once they may be asked for again.
    ///
    /// The first attempt is made before this returns; the later ones in the
    /// background, so that the setup at start never waits for them, and
    /// without keeping a client that is dropped meanwhile.
    async fn request_secrets_once_verified(&self) {
        // How many attempts are made at most.
        const ATTEMPTS: u32 = 5;

        let Some(mut wait) = self.ask_for_missing_secrets().await else { return };
        let weak = WeakClient::from_inner(&self.client.inner);
        spawn(
            async move {
                for _ in 2..=ATTEMPTS {
                    let Some(cap) =
                        weak.get().map(|client| *client.inner.e2ee.secrets_retry_cap.lock())
                    else {
                        return;
                    };
                    sleep(wait.min(cap)).await;

                    let Some(client) = weak.get() else { return };
                    let this = client.encryption();
                    if !this.trusted_verification().await {
                        return;
                    }
                    match this.ask_for_missing_secrets().await {
                        Some(next) => wait = next,
                        None => return,
                    }
                }
                warn!("Gave up asking our other devices again for the secrets we miss");
            }
            .instrument(Span::current()),
        );
    }

    /// Changed for Dirac: whether this device is verified under an identity
    /// it verified itself: signed by our identity, and that identity marked
    /// as verified here, by an interactive verification, the import of all
    /// of its keys, or its private master key held here. Only such a device
    /// asks our other devices for the secrets it misses: one signed by an
    /// identity it never verified (one another device, or the homeserver,
    /// put in place of the identity it knew) would otherwise be given that
    /// identity's keys by any device it trusted before, and so take the
    /// identity in as verified without the user verifying this device again.
    async fn trusted_verification(&self) -> bool {
        matches!(
            self.get_own_device().await,
            Ok(Some(device)) if device.is_verified_with_cross_signing()
        )
    }

    /// Changed for Dirac: reads [`Self::trusted_verification()`] and returns
    /// what it was when last noted and what it is now, changed in one step:
    /// of answers processed at once, one sees it become true.
    async fn note_trusted_verification(&self) -> (bool, bool) {
        let now = self.trusted_verification().await;
        let before = self
            .client
            .inner
            .e2ee
            .trusted_verification
            .swap(now, std::sync::atomic::Ordering::SeqCst);
        (before, now)
    }

    /// Changed for Dirac: one attempt of `request_secrets_once_verified()`.
    /// Returns how long until it is to be tried again, if it is.
    async fn ask_for_missing_secrets(&self) -> Option<Duration> {
        // How long until a failed attempt is tried again.
        const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(30);

        // A device that holds a backup key asks no other for it: whether there
        // is a backup makes no difference then.
        let holds_key = match self.client.olm_machine().await.as_ref() {
            Some(olm) => olm
                .backup_machine()
                .get_backup_keys()
                .await
                .is_ok_and(|keys| keys.decryption_key.is_some()),
            None => false,
        };
        let in_use = if holds_key {
            Ok(false)
        } else {
            match self.backups().fetch_exists_on_server().await {
                Ok(false) => Ok(false),
                Ok(true) => self.recovery().are_backups_marked_as_disabled().await.map(|off| !off),
                Err(error) => Err(error.into()),
            }
        };
        let (backup_known, backup_key) = match in_use {
            Ok(in_use) => (true, in_use),
            Err(error) => {
                warn!(?error, "Couldn't tell whether the account uses a backup");
                (false, false)
            }
        };

        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref()?;

        // A request the verification made may have gone out without the
        // homeserver's answer having been processed yet: it is replaced.
        let retry_in = match olm.request_missing_secrets_anew(backup_key).await {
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
        if backup_known {
            retry_in
        } else {
            Some(retry_in.map_or(RETRY_AFTER_FAILURE, |wait| wait.min(RETRY_AFTER_FAILURE)))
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
                .send_inner(
                    ruma_request,
                    Some(RequestConfig::short_retry()),
                    Default::default(),
                    None,
                )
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

    /// Changed for Dirac: an export lets go of the `OlmMachine` lock before
    /// its key derivation, so a regenerated machine is put in place while
    /// the derivation still runs, and readers queued behind that writer
    /// (sync among them) do not wait for the export.
    #[async_test]
    async fn test_export_derivation_does_not_hold_the_olm_machine() {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        let (started, derive_started) = tokio::sync::oneshot::channel();
        let (release, derive_released) = tokio::sync::oneshot::channel::<()>();
        let exporting = client.clone();
        let export = tokio::spawn(async move {
            exporting
                .encryption()
                .export_room_keys_to_string_with(
                    move |_salt, _rounds| {
                        let _ = started.send(());
                        async move {
                            let _ = derive_released.await;
                            Ok(vec![7; 64])
                        }
                    },
                    |_| true,
                )
                .await
        });

        derive_started.await.expect("the export never derived its key");
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.base_client().regenerate_olm(None),
        )
        .await
        .expect("the new OlmMachine waited for the export's key derivation")
        .expect("the OlmMachine could not be regenerated");

        release.send(()).unwrap();
        let exported = tokio::time::timeout(std::time::Duration::from_secs(10), export)
            .await
            .expect("the export did not finish once its derivation did")
            .unwrap()
            .expect("the export failed");
        assert!(exported.starts_with("-----BEGIN MEGOLM SESSION DATA-----"));
    }

    /// Changed for Dirac: bootstrapping cross-signing does not hold the
    /// `OlmMachine` across its key query. A new machine asked for while the
    /// query is out (a new crypto store generation, after a reload) is put
    /// in place, and the bootstrap, which reads the machine again once the
    /// answer is in, goes on instead of waiting behind it for good.
    #[async_test]
    async fn test_cross_signing_bootstrap_does_not_block_a_new_machine() {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/.*/keys/query"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "device_keys": {}, "failures": {} }))
                    .set_delay(std::time::Duration::from_secs(3)),
            )
            .mount(&server)
            .await;

        let bootstrapping = client.clone();
        let bootstrap = tokio::spawn(async move {
            bootstrapping.encryption().bootstrap_cross_signing_if_needed(None).await
        });
        let queried = async {
            let asked = || async {
                let requests = server.received_requests().await.unwrap_or_default();
                requests.iter().any(|r| r.url.path().ends_with("keys/query"))
            };
            while !asked().await {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), queried)
            .await
            .expect("the bootstrap never queried our keys");
        assert!(!bootstrap.is_finished(), "the key query was answered too early for this test");

        let regenerating = client.clone();
        let regenerate =
            tokio::spawn(async move { regenerating.base_client().regenerate_olm(None).await });
        tokio::time::timeout(std::time::Duration::from_secs(10), regenerate)
            .await
            .expect("the new machine waited for the bootstrap, which waits for it")
            .unwrap()
            .expect("the OlmMachine could not be regenerated");
        // The bootstrap itself fails further on, against this server: what
        // matters is that it ends.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), bootstrap)
            .await
            .expect("the bootstrap waited behind the new machine for good");
    }

    /// Changed for Dirac: asking for a user's identity does not hold the
    /// `OlmMachine` across its key query. A new machine asked for while the
    /// query is out (a new crypto store generation, after a reload) is put
    /// in place, and the answer, which the machine is read again for, is
    /// taken instead of waiting behind it for good.
    #[async_test]
    async fn test_request_user_identity_does_not_block_a_new_machine() {
        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/.*/keys/query"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "device_keys": {}, "failures": {} }))
                    .set_delay(std::time::Duration::from_secs(3)),
            )
            .mount(&server)
            .await;

        let asking = client.clone();
        let request = tokio::spawn(async move {
            asking.encryption().request_user_identity(user_id!("@other:example.org")).await
        });
        let queried = async {
            let asked = || async {
                let requests = server.received_requests().await.unwrap_or_default();
                requests.iter().any(|r| r.url.path().ends_with("keys/query"))
            };
            while !asked().await {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), queried)
            .await
            .expect("the identity was never asked for");
        assert!(!request.is_finished(), "the key query was answered too early for this test");

        let regenerating = client.clone();
        let regenerate =
            tokio::spawn(async move { regenerating.base_client().regenerate_olm(None).await });
        tokio::time::timeout(std::time::Duration::from_secs(10), regenerate)
            .await
            .expect("the new machine waited for the request, which waits for it")
            .unwrap()
            .expect("the OlmMachine could not be regenerated");
        let identity = tokio::time::timeout(std::time::Duration::from_secs(10), request)
            .await
            .expect("the request waited behind the new machine for good")
            .unwrap()
            .expect("the identity could not be asked for");
        assert!(identity.is_none());
    }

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

    /// Changed for Dirac: signatures of this device made by the identity in
    /// use, held before they go out, are not sent once this device's own
    /// reset installed another identity, which the homeserver serves: the
    /// installed and the served identity agree, but the signatures are not
    /// theirs. Signatures by the identity now in use go out.
    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_signatures_held_across_a_reset_are_not_sent() {
        use ruma::device_id;

        use crate::test_utils::mocks::MatrixMockServer;

        async fn signature_uploads(server: &MatrixMockServer) -> usize {
            server
                .server()
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|request| request.url.path().ends_with("/keys/signatures/upload"))
                .count()
        }

        async fn signature_of_this_device(alice: &Client) -> super::UploadSignaturesRequest {
            let olm = alice.olm_machine().await;
            let (handle, requests) = olm
                .as_ref()
                .unwrap()
                .bootstrap_cross_signing_uploading_first()
                .await
                .unwrap()
                .unwrap();
            assert!(handle.is_none(), "signed by the identity in use");
            requests.upload_signatures_req
        }

        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let alice = server
            .client_builder_for_crypto_end_to_end(
                user_id!("@alice:example.org"),
                device_id!("ALICEDEVICE"),
            )
            .build()
            .await;
        alice.encryption().wait_for_e2ee_initialization_tasks().await;
        server.mock_sync().ok_and_run(&alice, |_| {}).await;
        alice.encryption().bootstrap_cross_signing(None).await.unwrap();

        let held = signature_of_this_device(&alice).await;
        assert!(alice.encryption().reset_cross_signing().await.unwrap().is_none());
        let before = signature_uploads(&server).await;

        alice.send_own_signatures(held).await.unwrap();
        assert_eq!(signature_uploads(&server).await, before, "made by the replaced keys");
        let queued = {
            let olm = alice.olm_machine().await;
            olm.as_ref().unwrap().queued_own_signatures().await.unwrap().len()
        };
        assert_eq!(queued, 0, "dropped, as their keys are not ours anymore");

        let current = signature_of_this_device(&alice).await;
        alice.send_own_signatures(current).await.unwrap();
        assert_eq!(signature_uploads(&server).await, before + 1);
    }

    /// Changed for Dirac: own signatures that could not go out survive a
    /// restart and go out at the next start, while the keys that made them
    /// are still the ones in use; each pass sends them once, with no retry of
    /// the transport. An answer with failures for some of them is no
    /// success: they stay to be sent again.
    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_own_signatures_survive_a_restart_and_failures() {
        use ruma::device_id;

        use crate::test_utils::mocks::{MatrixMockServer, encryption::MockSwitch};

        const SIGNATURES: &str = r"^/_matrix/client/.*/keys/signatures/upload";

        async fn signature_uploads(server: &MatrixMockServer) -> usize {
            server
                .server()
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|request| request.url.path().ends_with("/keys/signatures/upload"))
                .count()
        }
        async fn queued(alice: &Client) -> usize {
            let olm = alice.olm_machine().await;
            olm.as_ref().unwrap().queued_own_signatures().await.unwrap().len()
        }
        async fn alice_on(server: &MatrixMockServer, dir: &std::path::Path) -> Client {
            let alice = server
                .client_builder_for_crypto_end_to_end(
                    user_id!("@alice:example.org"),
                    device_id!("ALICEDEVICE"),
                )
                .on_builder(|builder| builder.sqlite_store(dir, None))
                .build()
                .await;
            alice.encryption().wait_for_e2ee_initialization_tasks().await;
            alice
        }

        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let dir = tempfile::tempdir().unwrap();
        let alice = alice_on(&server, dir.path()).await;
        server.mock_sync().ok_and_run(&alice, |_| {}).await;
        alice.encryption().bootstrap_cross_signing(None).await.unwrap();
        let request = {
            let olm = alice.olm_machine().await;
            let olm = olm.as_ref().unwrap();
            olm.bootstrap_cross_signing_uploading_first().await.unwrap().unwrap().1
        }
        .upload_signatures_req;

        // The homeserver is unreachable for signatures: sent once, kept.
        let before = signature_uploads(&server).await;
        {
            let down = MockSwitch::new();
            Mock::given(method("POST"))
                .and(path_regex(SIGNATURES))
                .and(down.matcher())
                .respond_with(ResponseTemplate::new(500))
                .with_priority(1)
                .mount(server.server())
                .await;
            alice.send_own_signatures(request.clone()).await.unwrap_err();
            assert_eq!(signature_uploads(&server).await, before + 1, "no retry of the transport");
            assert_eq!(queued(&alice).await, 1);
            drop(alice);
        }

        // Started again: they go out, and are done with.
        let alice = alice_on(&server, dir.path()).await;
        assert_eq!(signature_uploads(&server).await, before + 2);
        assert_eq!(queued(&alice).await, 0);

        // An answer with a failure for them: not done, tried again later.
        let failing = MockSwitch::new();
        Mock::given(method("POST"))
            .and(path_regex(SIGNATURES))
            .and(failing.matcher())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "failures": { "@alice:example.org": { "ALICEDEVICE": {
                    "errcode": "M_INVALID_SIGNATURE", "error": "refused by the test"
                } } }
            })))
            .with_priority(1)
            .mount(server.server())
            .await;
        alice.send_own_signatures(request).await.unwrap();
        assert_eq!(queued(&alice).await, 1, "a failure is no success");
        drop(failing);
        alice.flush_own_signatures().await.unwrap();
        assert_eq!(queued(&alice).await, 0);
    }

    /// Changed for Dirac: the homeserver accepts our new keys, but before we
    /// can commit the reset another device resets the identity. Learning that
    /// device's identity closes our attempt and the late commit leaves it in place.
    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_identity_reset_elsewhere_before_our_commit_is_not_replaced() {
        use std::{num::NonZeroUsize, time::Duration};

        use matrix_sdk_base::crypto::identity_archive::{AttemptState, Ended};
        use ruma::{api::client::discovery::get_supported_versions, device_id};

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
            .on_builder(|builder| {
                builder.request_config(
                    RequestConfig::new()
                        .disable_retry()
                        .max_concurrent_requests(NonZeroUsize::new(1)),
                )
            })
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
            alice.encryption().reset_cross_signing().await.unwrap().expect("a handle")
        };

        server.mock_versions().ok().mount().await;
        let accepted =
            server.mock_accepted_cross_signing_upload_after(Duration::from_secs(1)).await;
        let before = server.server().received_requests().await.unwrap().len();
        let CrossSigningResetAuthType::Uiaa(uiaa_info) = handle.auth_type() else {
            panic!("the reset should ask for a password");
        };
        let auth_data =
            uiaa_info.as_password_auth_data(alice_id.to_owned().into(), "1234".to_owned()).unwrap();

        let learn_other_reset =
            async {
                // Hold the commit lock while the server delays the upload reply.
                tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        let requests = server.server().received_requests().await.unwrap();
                        if requests.iter().skip(before).any(|request| {
                            request.url.path().ends_with("/keys/device_signing/upload")
                        }) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("the homeserver should receive the approved upload");
                let _held = handle.inner.lock().await;
                drop(accepted);

                // Alice only sends one request at a time. This request completes
                // after the upload reply, while the local commit remains blocked.
                alice.send(get_supported_versions::Request::new()).await.unwrap();

                let other = server
                    .client_builder_for_crypto_end_to_end(alice_id, device_id!("OTHERDEVICE"))
                    .build()
                    .await;
                server.mock_sync().ok_and_run(&other, |_| {}).await;
                assert!(other.encryption().reset_cross_signing().await.unwrap().is_none());
                let their_key = own_master_key(&other).await;
                alice.encryption().request_user_identity(alice_id).await.unwrap();
                assert_eq!(
                    alice.encryption().identity_archive_state().await.unwrap().attempt,
                    Some(AttemptState::Ended { why: Ended::Conflict }),
                );
                their_key
            };
        let (their_key, approved) = tokio::join!(biased; learn_other_reset, handle.auth(auth_data));
        assert!(!approved.unwrap(), "the conflicted reset should not be committed");
        assert_eq!(own_master_key(&alice).await, their_key);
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
            Err(crate::error::RoomKeyImportError::Export(super::KeyExportError::KeyDerivation(_)))
        );
    }

    /// Changed for Dirac: a room key is compared with the one held here by
    /// its ratchet: one under the same ID that does not connect is told
    /// apart from a copy that reads less far back.
    #[async_test]
    async fn test_room_keys_compare_by_their_ratchet() {
        use matrix_sdk_base::crypto::{
            olm::{InboundGroupSession, SenderData},
            types::EventEncryptionAlgorithm,
            vodozemac::{
                Curve25519PublicKey, Curve25519SecretKey, Ed25519SecretKey,
                megolm::{ExportedSessionKey, GroupSession, SessionConfig, SessionOrdering},
            },
        };

        let server = MockServer::start().await;
        let client = logged_in_client(Some(server.uri())).await;
        let encryption = client.encryption();
        let room_id = ruma::room_id!("!room:example.org");
        let sender = Curve25519PublicKey::from(&Curve25519SecretKey::new());
        let signing = Ed25519SecretKey::new().public_key();
        let mut outbound = GroupSession::new(SessionConfig::version_1());
        let at = |index: u32, outbound: &mut GroupSession| {
            while outbound.message_index() < index {
                outbound.encrypt(b"earlier");
            }
            InboundGroupSession::new(
                sender,
                signing,
                room_id,
                &outbound.session_key(),
                SenderData::unknown(),
                None,
                EventEncryptionAlgorithm::MegolmV1AesSha2,
                None,
                false,
            )
            .unwrap()
        };
        let first = at(0, &mut outbound);
        let later = at(3, &mut outbound);
        assert_eq!(encryption.compare_room_key(&later).await.unwrap(), None);

        let export =
            matrix_sdk_base::crypto::encrypt_room_key_export(&[later.export().await], "kettle", 1)
                .unwrap();
        encryption.import_room_keys_from_string(export, "kettle").await.unwrap();
        assert_eq!(
            encryption.compare_room_key(&later).await.unwrap(),
            Some(SessionOrdering::Equal)
        );
        assert_eq!(
            encryption.compare_room_key(&first).await.unwrap(),
            Some(SessionOrdering::Worse)
        );

        // The same ID and index, another ratchet.
        let mut exported = later.export().await;
        let mut bytes = exported.session_key.to_bytes();
        bytes[10] ^= 0xff;
        exported.session_key = ExportedSessionKey::from_bytes(&bytes).unwrap();
        let forged = InboundGroupSession::from_export(&exported).unwrap();
        assert_eq!(forged.session_id(), later.session_id());
        assert_eq!(
            encryption.compare_room_key(&forged).await.unwrap(),
            Some(SessionOrdering::Unconnected)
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
