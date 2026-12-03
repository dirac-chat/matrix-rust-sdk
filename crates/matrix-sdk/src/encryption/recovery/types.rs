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

use matrix_sdk_base::crypto::store::types::RoomKeyCounts;
use ruma::events::macros::EventContent;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(doc)]
use crate::encryption::{
    backups::Backups,
    recovery::{Recovery, futures::Enable},
};

/// Result type alias for the [`Recovery`] subsystem.
pub type Result<A, E = RecoveryError> = std::result::Result<A, E>;

/// Error type for the [`Recovery`] subsystem.
#[derive(Debug, Error)]
pub enum RecoveryError {
    /// A backup already exists on the homeserver, the recovery subsystem does
    /// not allow backups to be overwritten, disable recovery first.
    #[error(
        "A backup already exists on the homeserver and the method does not allow to overwrite it"
    )]
    BackupExistsOnServer,

    /// A typical SDK error.
    #[error(transparent)]
    Sdk(#[from] crate::Error),

    /// Error in the secret storage subsystem.
    #[error(transparent)]
    SecretStorage(#[from] crate::encryption::secret_storage::SecretStorageError),

    /// Changed for Dirac: no change of the recovery key with this key ID is
    /// waiting to be kept or dropped.
    #[error("No change of the recovery key is waiting")]
    NoKeyChange,

    /// Changed for Dirac: another client deleted or replaced the key backup
    /// this device used; it has to catch up before it changes recovery.
    #[error("The key backup changed on another device")]
    BackupChangedElsewhere,

    /// Changed for Dirac: the homeserver's key backup is not the one the
    /// caller expected to be deleted when turning recovery off, or it has one
    /// where none was expected; nothing was turned off.
    #[error("The key backup is not the one expected to be deleted")]
    BackupNotExpected,

    /// Changed for Dirac: the new key of a change doesn't read every secret
    /// the old key does; the change was dropped, and the old key stays.
    #[error("The new recovery key does not read every secret of the old one")]
    StagedKeyIncomplete,

    /// Changed for Dirac: the default key is no longer the one a change was
    /// staged to replace, or a turn off of recovery was for: another client
    /// changed the recovery key meanwhile. The change or the turn off was
    /// dropped, and the other client's key stays.
    #[error("The recovery key was changed on another device")]
    KeyChangeSuperseded,
}

/// Changed for Dirac: a new recovery key stored beside the one in use, see
/// [`Recovery::stage_key()`].
///
/// [`Recovery::stage_key()`]: super::Recovery::stage_key
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StagedKey {
    /// The ID of the new key, which [`Recovery::confirm_key()`] and
    /// [`Recovery::abandon_key()`] take.
    ///
    /// [`Recovery::confirm_key()`]: super::Recovery::confirm_key
    /// [`Recovery::abandon_key()`]: super::Recovery::abandon_key
    pub key_id: String,
    /// The new recovery key, to show to the user.
    pub recovery_key: String,
}

impl std::fmt::Debug for StagedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedKey").field("key_id", &self.key_id).finish_non_exhaustive()
    }
}

/// Changed for Dirac: the change of recovery key in progress, as the crypto
/// store keeps it.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub(super) struct KeyChange {
    /// The key in use before the change.
    pub old: String,
    /// The key the change brings.
    pub new: String,
    /// Changed for Dirac: the version of the backup whose key the new key
    /// stores, if there was one.
    #[serde(default)]
    pub backup: Option<String>,
}

/// Changed for Dirac: what turning recovery off does, decided from one read
/// of the homeserver's key backup, see [`Recovery::disable_plan()`]. It is
/// what the user is told, and handed back to
/// [`Recovery::disable_as_planned()`], which does it only if its own read
/// decides the same.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisablePlan {
    /// The version of the key backup deleted from the homeserver: its
    /// current one when it was read. `None` when none is deleted, because it
    /// has none or because recovery is turned off already.
    pub backup: Option<String>,
    /// Whether the turn off finishes one that stopped before its last write.
    /// Its backup is the one that turn off recorded, if the homeserver still
    /// has it, or none when it is gone.
    pub finishing: bool,
}

/// Changed for Dirac: a turn off of recovery in progress, as the crypto store
/// keeps it: what it turned off, see [`Recovery::resume_disable()`].
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub(super) struct Disabling {
    /// The default secret storage key, if there was one.
    pub key: Option<String>,
    /// The version of the key backup, if there was one.
    pub backup: Option<String>,
}

/// Enum describing the states the [`Recovery::enable()`] method can be in.
#[derive(Debug, Default, Clone, Zeroize, ZeroizeOnDrop)]
pub enum EnableProgress {
    /// The client is just starting the process of enabling recovery, this is
    /// the initial state.
    #[default]
    Starting,
    /// The client is creating a new server-side key backup.
    CreatingBackup,
    /// The client is creating a new recovery key and uploading all the locally
    /// cached secrets to the homeserver.
    CreatingRecoveryKey,
    /// The client is currently backing up room keys to the server-side key
    /// backup. This state may be emitted multiple times until all room keys
    /// have been backed up.
    #[zeroize(skip)]
    BackingUp(RoomKeyCounts),
    /// The client encountered an error while trying to upload all room keys to
    /// the server-side key backup.
    ///
    /// Not all room keys may have been backed up, the client will try to back
    /// them up again at a later point. If you'd like to wait for the backup to
    /// finish again you can use the [`Backups::wait_for_steady_state()`]
    /// method.
    RoomKeyUploadError,
    /// Recovery has been successfully enabled, this is the final state.
    Done {
        /// The newly created recovery key.
        // TODO: Can I remove this from here? It seems a bit dumb.
        recovery_key: String,
    },
}

/// The states the recovery subsystem can be in.
///
/// You can listen on the state of the recovery mechanism using the
/// [`Recovery::state_stream()`] method.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecoveryState {
    /// We didn't yet inform ourselves about the state of things.
    #[default]
    Unknown,
    /// Secret storage is set up and we have all the secrets locally.
    Enabled,
    /// No default secret storage key exists or it is disabled explicitly using
    /// the account data event.
    Disabled,
    /// Secret storage is set up but we're missing some secrets.
    Incomplete,
}

/// A hack to allow the `m.secret_storage.default_key` event to be "deleted".
///
/// This allows us to set the `m.secret_storage.default_key` event to an empty
/// JSON object, which means that the event will be invalid.
#[derive(Clone, Debug, Default, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "m.secret_storage.default_key", kind = GlobalAccountData)]
pub(super) struct SecretStorageDisabledContent {}

/// Unstable prefix form of the `m.key_backup` event, defined in [MSC4287].
///
/// [MSC4287]: https://github.com/matrix-org/matrix-spec-proposals/pull/4287
#[derive(Clone, Debug, Default, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "m.org.matrix.custom.backup_disabled", kind = GlobalAccountData)]
pub(super) struct BackupDisabledContent {
    pub disabled: bool,
}
