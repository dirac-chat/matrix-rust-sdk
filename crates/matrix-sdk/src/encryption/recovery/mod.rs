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

//! The recovery module
//!
//! The recovery module attempts to provide a unified and simplified view over
//! the secret storage and backup subsystems.
//!
//! **Note**: If you are using this module, do not use the [`SecretStorage`] and
//! [`Backups`] subsystems directly. This module makes assumptions that might be
//! broken by the direct usage of the respective lower level modules.
//!
//! **Note**: The term Recovery used in this submodule is not the same as the
//! [`Recovery key`] mentioned in the spec. The recovery key from the spec is
//! solely about backups, while the term recovery in this file includes both the
//! backups and the secret storage subsystems. The recovery key mentioned in
//! this file is the secret storage key.
//!
//! You should configure your client to bootstrap cross-signing automatically
//! and may choose to let your client automatically create a backup, if it
//! doesn't exist, as well:
//!
//! ```no_run
//! use matrix_sdk::{Client, encryption::EncryptionSettings};
//!
//! # async {
//! # let homeserver = "http://example.org";
//! let client = Client::builder()
//!     .homeserver_url(homeserver)
//!     .with_encryption_settings(EncryptionSettings {
//!         auto_enable_cross_signing: true,
//!         auto_enable_backups: true,
//!         ..Default::default()
//!     })
//!     .build()
//!     .await?;
//! # anyhow::Ok(()) };
//! ```
//!
//! # Examples
//!
//! For a newly registered user you will want to enable recovery, either
//! immediately or before the user logs out.
//!
//! ```no_run
//! # use matrix_sdk::{Client, encryption::recovery::EnableProgress};
//! # use url::Url;
//! # async {
//! # let homeserver = Url::parse("http://example.com")?;
//! # let client = Client::new(homeserver).await?;
//! let recovery = client.encryption().recovery();
//!
//! // Create a new recovery key, you can use the provided passphrase, or the returned recovery key
//! // to recover.
//! let recovery_key = recovery
//!     .enable()
//!     .wait_for_backups_to_upload()
//!     .with_passphrase("my passphrase")
//!     .await;
//! # anyhow::Ok(()) };
//! ```
//!
//! If the user logs in with another device, you'll want to let the user recover
//! its secrets by entering the recovery key or recovery passphrase.
//!
//! ```no_run
//! # use matrix_sdk::{Client, encryption::recovery::EnableProgress};
//! # use url::Url;
//! # async {
//! # let homeserver = Url::parse("http://example.com")?;
//! # let client = Client::new(homeserver).await?;
//! let recovery = client.encryption().recovery();
//!
//! // Create a new recovery key, you can use the provided passphrase, or the returned recovery key
//! // to recover.
//! recovery.recover("my recovery key or passphrase").await;
//! # anyhow::Ok(()) };
//! ```
//!
//! [`Recovery key`]: https://spec.matrix.org/v1.8/client-server-api/#recovery-key

use futures_core::{Future, Stream};
use futures_util::StreamExt as _;
use matrix_sdk_base::crypto::secret_storage::SecretStorageKey;
use ruma::{
    api::client::keys::get_keys,
    events::{
        GlobalAccountDataEventType,
        key_backup::KeyBackupEventContent,
        secret::{request::SecretName, send::ToDeviceSecretSendEvent},
        secret_storage::{default_key::SecretStorageDefaultKeyEvent, secret::SecretEventContent},
    },
    serde::Raw,
};
use serde_json::{json, value::to_raw_value};
use tracing::{error, info, instrument, warn};
use zeroize::Zeroize;

#[cfg(doc)]
use crate::encryption::{backups::Backups, secret_storage::SecretStorage};
use crate::{
    Client,
    encryption::{
        backups::BackupState,
        secret_storage::{SecretStorageError, SecretStore},
    },
};

pub mod futures;
mod types;
pub use self::types::{EnableProgress, RecoveryError, RecoveryState, Result, StagedKey};
use self::{
    futures::{Enable, RecoverAndReset, Reset},
    types::{BackupDisabledContent, KeyChange, SecretStorageDisabledContent},
};
use crate::encryption::{
    AuthData, CrossSigningResetAuthType, CrossSigningResetHandle, backups::StoredBackupKey,
};

/// Changed for Dirac: the crypto store's custom value that records a change
/// of recovery key in progress.
const KEY_CHANGE: &str = "dirac.recovery_key_change";

/// The recovery manager for the [`Client`].
#[derive(Debug)]
pub struct Recovery {
    pub(super) client: Client,
}

/// What [`Recovery::create_backup_if_missing`] found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BackupCreation {
    /// It created a backup, which is now enabled.
    Created,
    /// This client had a backup enabled already.
    AlreadyEnabled,
    /// The homeserver has a backup this client is not connected to.
    ExistsOnServer,
    /// Changed for Dirac: none was made on this client's own initiative, as
    /// a backup was deleted from it, see `Backups::deleted_here()`.
    Paused,
}

impl Recovery {
    /// The list of known secrets that are contained in secret storage once
    /// recover is enabled.
    pub const KNOWN_SECRETS: &[SecretName] = &[
        SecretName::CrossSigningMasterKey,
        SecretName::CrossSigningUserSigningKey,
        SecretName::CrossSigningSelfSigningKey,
        SecretName::RecoveryKey,
    ];

    /// Get the current [`RecoveryState`] for this [`Client`].
    pub fn state(&self) -> RecoveryState {
        self.client.inner.e2ee.recovery_state.get()
    }

    /// Get a stream of updates to the [`RecoveryState`].
    ///
    /// This method will send out the current state as the first update.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// use futures_util::StreamExt;
    ///
    /// let recovery = client.encryption().recovery();
    ///
    /// let mut state_stream = recovery.state_stream();
    ///
    /// while let Some(update) = state_stream.next().await {
    ///     match update {
    ///         RecoveryState::Enabled => {
    ///             println!("Recovery has been enabled");
    ///         }
    ///         _ => (),
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub fn state_stream(&self) -> impl Stream<Item = RecoveryState> + use<> {
        self.client.inner.e2ee.recovery_state.subscribe_reset()
    }

    /// Enable secret storage _and_ backups.
    ///
    /// This method will create a new secret storage key and a new backup if one
    /// doesn't already exist. It will then upload all the locally cached
    /// secrets, including the backup recovery key, to the new secret store.
    ///
    /// This method will throw an error if a backup already exists on the
    /// homeserver but this [`Client`] isn't connected to the existing backup.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::EnableProgress};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// use futures_util::StreamExt;
    ///
    /// let recovery = client.encryption().recovery();
    ///
    /// let enable = recovery
    ///     .enable()
    ///     .wait_for_backups_to_upload()
    ///     .with_passphrase("my passphrase");
    ///
    /// let mut progress_stream = enable.subscribe_to_progress();
    ///
    /// tokio::spawn(async move {
    ///     while let Some(update) = progress_stream.next().await {
    ///         let Ok(update) = update else {
    ///             panic!("Update to the enable progress lagged")
    ///         };
    ///
    ///         match update {
    ///             EnableProgress::CreatingBackup => {
    ///                 println!("Creating a new backup");
    ///             }
    ///             EnableProgress::CreatingRecoveryKey => {
    ///                 println!("Creating a new recovery key");
    ///             }
    ///             EnableProgress::Done { .. } => {
    ///                 println!("Recovery has been enabled");
    ///                 break;
    ///             }
    ///             _ => (),
    ///         }
    ///     }
    /// });
    ///
    /// let recovery_key = enable.await?;
    ///
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub fn enable(&self) -> Enable<'_> {
        Enable::new(self)
    }

    /// Create a new backup if one does not exist yet.
    ///
    /// This method will throw an error if a backup already exists on the
    /// homeserver but this [`Client`] isn't connected to the existing backup.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::BackupState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// recovery.enable_backup().await?;
    ///
    /// assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    ///
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn enable_backup(&self) -> Result<()> {
        self.enable_backup_with(false).await
    }

    /// Changed for Dirac: [`Recovery::enable_backup()`], and with
    /// `on_its_own` for a backup this client makes on its own initiative,
    /// which a deletion from this client pauses: checked again under the
    /// lock the deletion notes its pause under, so that a deletion confirmed
    /// after `should_auto_enable_backups()` looked is not undone.
    async fn enable_backup_with(&self, on_its_own: bool) -> Result<()> {
        match self.create_backup_if_missing_with(on_its_own).await? {
            BackupCreation::Created => {
                self.client.encryption().backups().maybe_trigger_backup();
                Ok(())
            }
            BackupCreation::Paused => {
                info!("A backup was deleted from this device meanwhile, not making a new one");
                Ok(())
            }
            BackupCreation::AlreadyEnabled | BackupCreation::ExistsOnServer => {
                Err(RecoveryError::BackupExistsOnServer)
            }
        }
    }

    /// Creates a backup unless this client has one enabled already or the
    /// homeserver has one.
    ///
    /// The checks and the creation happen under the lock that every change
    /// to the backup takes, so that two callers at once (the backups enabled
    /// after login, and recovery being enabled) create one backup version
    /// between them. Two versions would leave the recovery key holding the
    /// key of one while the other is the homeserver's latest.
    pub(super) async fn create_backup_if_missing(&self) -> Result<BackupCreation> {
        self.create_backup_if_missing_with(false).await
    }

    /// Changed for Dirac: see [`Recovery::enable_backup_with()`].
    async fn create_backup_if_missing_with(&self, on_its_own: bool) -> Result<BackupCreation> {
        let backups = self.client.encryption().backups();
        let _guard = self.client.locks().backup_modify_lock.lock().await;

        if on_its_own && backups.paused_with_lock_held().await? {
            return Ok(BackupCreation::Paused);
        }
        if backups.are_enabled().await {
            return Ok(BackupCreation::AlreadyEnabled);
        }
        // The version of an earlier try whose answer was lost is ours.
        if backups.resume_created_with_lock_held().await? {
            return Ok(BackupCreation::Created);
        }
        if backups.fetch_exists_on_server().await? {
            return Ok(BackupCreation::ExistsOnServer);
        }

        self.mark_backup_as_enabled().await?;
        backups.create_with_lock_held().await?;

        Ok(BackupCreation::Created)
    }

    /// Disable recovery completely.
    ///
    /// This method will do the following steps:
    ///
    /// 1. Disable the uploading of room keys to a currently active backup.
    /// 2. Delete the currently active backup.
    /// 3. Set the `m.secret_storage.default_key` global account data event to
    ///    an empty JSON content.
    /// 4. Set a global account data event so clients won't attempt to
    ///    automatically re-enable a backup.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// recovery.disable().await?;
    ///
    /// assert_eq!(recovery.state(), RecoveryState::Disabled);
    ///
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn disable(&self) -> Result<()> {
        self.client.encryption().backups().disable().await?;

        // Why oh why, can't we delete account data events?
        //
        // Alright, let's attempt to "delete" the content of our current default
        // key, for this we first need to check if there is a default key, then
        // deserialize the content and find out the key ID.
        //
        // Then we finally set the event to an empty JSON content.
        if let Ok(Some(default_event)) =
            self.client.encryption().secret_storage().fetch_default_key_id().await
            && let Ok(default_event) = default_event.deserialize()
        {
            let key_id = default_event.key_id;
            let event_type = GlobalAccountDataEventType::SecretStorageKey(key_id);

            self.client
                .account()
                .set_account_data_raw(event_type, Raw::new(&json!({})).expect("").cast_unchecked())
                .await?;
        }

        // Now let's "delete" the actual `m.secret.storage.default_key` event.
        self.client.account().set_account_data(SecretStorageDisabledContent {}).await?;
        // Make sure that we don't re-enable backups automatically.
        self.client.account().set_account_data(KeyBackupEventContent::new(false)).await?;
        // (Unstable prefix version of `m.key_backup`)
        self.client.account().set_account_data(BackupDisabledContent { disabled: true }).await?;
        // Finally, "delete" all the known secrets we have in the account data.
        self.delete_all_known_secrets().await?;

        self.update_recovery_state().await?;

        Ok(())
    }

    /// The ID of the default secret storage key, if there is one.
    async fn default_key_id(&self) -> Result<Option<String>> {
        Ok(match self.client.encryption().secret_storage().fetch_default_key_id().await? {
            Some(raw) => raw.deserialize().ok().map(|content| content.key_id),
            None => None,
        })
    }

    async fn delete_all_known_secrets(&self) -> Result<()> {
        for secret_name in Self::KNOWN_SECRETS {
            let event_type = GlobalAccountDataEventType::from(secret_name.to_owned());
            let content = SecretEventContent::new(Default::default());
            let secret_content = Raw::from_json(
                to_raw_value(&content)
                    .expect("We should be able to serialize a raw empty secret event content"),
            );
            self.client.account().set_account_data_raw(event_type, secret_content).await?;
        }

        Ok(())
    }

    /// Reset the recovery key.
    ///
    /// This will rotate the secret storage key and re-upload all the secrets to
    /// the [`SecretStore`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// let new_recovery_key =
    ///     recovery.reset_key().with_passphrase("my passphrase").await;
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub fn reset_key(&self) -> Reset<'_> {
        // TODO: Should this only be possible if we're in the
        // RecoveryState::Enabled state? Otherwise we'll create a new secret
        // store but won't be able to upload all the secrets.
        Reset::new(self)
    }

    /// Reset the recovery key but first import all the secrets from secret
    /// storage.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// let new_recovery_key = recovery
    ///     .recover_and_reset("my old passphrase or key")
    ///     .with_passphrase("my new passphrase")
    ///     .await?;
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub fn recover_and_reset<'a>(&'a self, old_key: &'a str) -> RecoverAndReset<'a> {
        RecoverAndReset::new(self, old_key)
    }

    /// Changed for Dirac: makes a new recovery key and stores every secret
    /// under it, beside the key in use, which stays the default one and keeps
    /// working.
    ///
    /// The new key replaces the old one only once [`Recovery::confirm_key()`]
    /// is called, after the user saved it; [`Recovery::abandon_key()`] drops
    /// it. The change is recorded in the crypto store before anything is
    /// uploaded, and [`Recovery::resume_key_change()`] finishes or drops one
    /// that an exit interrupted.
    #[instrument(skip_all)]
    pub async fn stage_key(&self, passphrase: Option<&str>) -> Result<StagedKey> {
        self.stage(passphrase, true, None).await
    }

    /// Changed for Dirac: [`Recovery::stage_key()`] for the new identity of
    /// a reset, while the old key, its secrets and the key backup stay as
    /// they are. The backup this device knows is not compared with the
    /// server's: [`Recovery::restage_backup_key()`] stores the key of the
    /// backup made for the new identity under the new key, before it is
    /// confirmed.
    #[instrument(skip_all)]
    pub async fn stage_key_after_reset(&self, passphrase: Option<&str>) -> Result<StagedKey> {
        self.stage(passphrase, false, None).await
    }

    /// Changed for Dirac: [`Recovery::stage_key_after_reset()`] for the
    /// identity with the master key `master`, unpadded base64: the new key's
    /// store holds that identity's keys, read in one step, or nothing is
    /// staged, as when another identity was put in use meanwhile.
    #[instrument(skip_all)]
    pub async fn stage_key_after_reset_for(
        &self,
        master: &str,
        passphrase: Option<&str>,
    ) -> Result<StagedKey> {
        self.stage(passphrase, false, Some(master)).await
    }

    async fn stage(
        &self,
        passphrase: Option<&str>,
        compare_backup: bool,
        identity: Option<&str>,
    ) -> Result<StagedKey> {
        let _guard = self.client.locks().recovery_key_change_lock.lock().await;
        self.resume_key_change_locked().await?;

        // The backup key the device holds is stored under the new key: one
        // that another client replaced would take the place of the right one.
        // The backup recorded is the one compared, from the same answer.
        let backups = self.client.encryption().backups();
        let backup = if compare_backup {
            backups.follow_server().await?;
            let (stored, version) = backups.compare_stored_key_with_version().await?;
            // Changed for Dirac: a backup that is gone, as after
            // `Backups::delete_as_planned()`, has nothing to compare: the
            // change is made for no backup, and `confirm_key()` doesn't ask
            // the new key to read the gone backup's key.
            if stored == StoredBackupKey::Differs {
                return Err(RecoveryError::BackupChangedElsewhere);
            }
            version
        } else {
            backups.current_version_id().await?
        };

        let secret_storage = self.client.encryption().secret_storage();
        let old = match secret_storage.fetch_default_key_id().await? {
            Some(raw) => raw.deserialize().map_err(crate::Error::from)?.key_id,
            None => return Err(SecretStorageError::MissingKeyInfo { key_id: None }.into()),
        };
        let key = match passphrase {
            Some(passphrase) => SecretStorageKey::new_from_passphrase(passphrase),
            None => SecretStorageKey::new(),
        };
        let change = KeyChange { old, new: key.key_id().to_owned(), backup };
        self.save_key_change(Some(&change)).await?;
        *self.client.inner.e2ee.staged_recovery_key.lock() = Some(key.clone());

        let mut create = secret_storage.create_secret_store().with_key(&key).staged();
        if let Some(identity) = identity {
            create = create.for_identity(identity);
        }
        let store = create.await?;

        Ok(StagedKey { key_id: change.new, recovery_key: store.secret_storage_key() })
    }

    /// Changed for Dirac: makes the key [`Recovery::stage_key()`] made the
    /// default one, and then removes the old key's copies of the secrets and
    /// its description, so that the old key stops working.
    ///
    /// The new key must read every secret the old key holds, the key backup
    /// must be the one it was made for, and the default key must still be
    /// the one it replaces. Otherwise the change is dropped and the default
    /// key stays: [`RecoveryError::StagedKeyIncomplete`],
    /// [`RecoveryError::BackupChangedElsewhere`] or
    /// [`RecoveryError::KeyChangeSuperseded`].
    ///
    /// Confirming a key that is the default one already succeeds: a confirm
    /// whose answer was lost may be asked again.
    #[instrument(skip_all)]
    pub async fn confirm_key(&self, key_id: &str) -> Result<()> {
        let _guard = self.client.locks().recovery_key_change_lock.lock().await;
        let default_key = self.default_key_id().await?;
        let in_place = default_key.as_deref() == Some(key_id);
        let change = match self.key_change(key_id).await {
            // Made the default one by an earlier confirm, which stopped
            // before the old key was retired.
            Ok(change) if in_place => return self.finish_key_change(&change).await,
            Ok(change) => change,
            Err(RecoveryError::NoKeyChange) if in_place => return Ok(()),
            Err(error) => return Err(error),
        };

        let store = SecretStore::with_key(self.client.clone(), self.staged_key(&change)?);
        // The key of a backup that is gone recovers nothing.
        let secrets: Vec<_> = Self::KNOWN_SECRETS
            .iter()
            .filter(|name| change.backup.is_some() || **name != SecretName::RecoveryKey)
            .cloned()
            .collect();
        let refusal = if default_key.as_deref() != Some(change.old.as_str()) {
            Some(RecoveryError::KeyChangeSuperseded)
        } else if !store.reads_everything_of(&change.old, &secrets).await? {
            Some(RecoveryError::StagedKeyIncomplete)
        } else if self.client.encryption().backups().current_version_id().await? != change.backup {
            Some(RecoveryError::BackupChangedElsewhere)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            warn!(old = change.old, new = change.new, "Dropping a key change: {refusal}");
            self.settle_key_change(change).await?;
            return Err(refusal);
        }

        self.client.encryption().secret_storage().make_default(&change.new).await?;
        self.finish_key_change(&change).await
    }

    /// Changed for Dirac: stores the backup key this device holds under the
    /// new key of the change in progress, in place of the one staged with it,
    /// and records the current backup as the one the change is for: for the
    /// new key backup of an identity reset, see
    /// [`Recovery::stage_key_after_reset()`].
    #[instrument(skip_all)]
    pub async fn restage_backup_key(&self, key_id: &str) -> Result<()> {
        let _guard = self.client.locks().recovery_key_change_lock.lock().await;
        let mut change = self.key_change(key_id).await?;
        let store = SecretStore::with_key(self.client.clone(), self.staged_key(&change)?);

        let backups = self.client.encryption().backups();
        let (stored, backup) = backups.compare_stored_key_with_version().await?;
        if stored != StoredBackupKey::Matches {
            return Err(RecoveryError::BackupChangedElsewhere);
        }
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(crate::Error::NoOlmMachine)?;
        let keys = olm.backup_machine().get_backup_keys().await.map_err(crate::Error::from)?;
        let Some(decryption_key) = keys.decryption_key else {
            return Err(RecoveryError::BackupChangedElsewhere);
        };
        let mut secret = decryption_key.to_base64();
        let stored = store.put_secret(SecretName::RecoveryKey, &secret).await;
        secret.zeroize();
        stored?;

        change.backup = backup;
        self.save_key_change(Some(&change)).await
    }

    /// The key of the change, which only the client that made it holds:
    /// another one's change is not this one's to confirm.
    fn staged_key(&self, change: &KeyChange) -> Result<SecretStorageKey> {
        let key = self.client.inner.e2ee.staged_recovery_key.lock().clone();
        key.filter(|key| key.key_id() == change.new).ok_or(RecoveryError::NoKeyChange)
    }

    /// Changed for Dirac: drops the key [`Recovery::stage_key()`] made: its
    /// copies of the secrets and its description. The key in use stays.
    #[instrument(skip_all)]
    pub async fn abandon_key(&self, key_id: &str) -> Result<()> {
        let _guard = self.client.locks().recovery_key_change_lock.lock().await;
        let change = self.key_change(key_id).await?;
        self.settle_key_change(change).await
    }

    /// Changed for Dirac: finishes a change of recovery key whose new key was
    /// made the default one already, or drops one whose key wasn't, when an
    /// exit interrupted it. Call it when the client starts.
    #[instrument(skip_all)]
    pub async fn resume_key_change(&self) -> Result<()> {
        let _guard = self.client.locks().recovery_key_change_lock.lock().await;
        self.resume_key_change_locked().await
    }

    async fn resume_key_change_locked(&self) -> Result<()> {
        match self.load_key_change().await? {
            Some(change) => {
                info!(old = change.old, new = change.new, "Settling an interrupted key change");
                self.settle_key_change(change).await
            }
            None => Ok(()),
        }
    }

    /// Finishes the change if the server holds its key as the default one,
    /// and drops it otherwise.
    async fn settle_key_change(&self, change: KeyChange) -> Result<()> {
        if self.default_key_id().await?.as_deref() == Some(change.new.as_str()) {
            return self.finish_key_change(&change).await;
        }

        // Copies under the new key are removed only where the old key still
        // holds the secret.
        self.client
            .encryption()
            .secret_storage()
            .retire_key(&change.new, Self::KNOWN_SECRETS, Some(&change.old))
            .await?;
        self.save_key_change(None).await?;
        self.update_recovery_state().await?;

        Ok(())
    }

    async fn finish_key_change(&self, change: &KeyChange) -> Result<()> {
        self.client
            .encryption()
            .secret_storage()
            .retire_key(&change.old, Self::KNOWN_SECRETS, Some(&change.new))
            .await?;
        self.save_key_change(None).await?;
        self.update_recovery_state().await?;

        Ok(())
    }

    /// The change in progress, if it brings the key with the given ID.
    async fn key_change(&self, key_id: &str) -> Result<KeyChange> {
        match self.load_key_change().await? {
            Some(change) if change.new == key_id => Ok(change),
            _ => Err(RecoveryError::NoKeyChange),
        }
    }

    async fn load_key_change(&self) -> Result<Option<KeyChange>> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(crate::Error::NoOlmMachine)?;
        let value = olm.store().get_custom_value(KEY_CHANGE).await.map_err(crate::Error::from)?;
        Ok(value
            .and_then(|value| matrix_sdk_common::serde_helpers::from_json_slice(&value).ok()))
    }

    async fn save_key_change(&self, change: Option<&KeyChange>) -> Result<()> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(crate::Error::NoOlmMachine)?;
        let store = olm.store();
        match change {
            Some(change) => {
                let value = serde_json::to_vec(change).map_err(crate::Error::from)?;
                store.set_custom_value(KEY_CHANGE, value).await
            }
            None => {
                *self.client.inner.e2ee.staged_recovery_key.lock() = None;
                store.remove_custom_value(KEY_CHANGE).await
            }
        }
        .map_err(crate::Error::from)?;

        Ok(())
    }

    /// Completely reset the current user's crypto identity. This method will go
    /// through the following steps:
    ///
    /// 1. Go through the cross-signing key reset flow, which may require
    ///    authentication
    /// 2. Disable backing up room keys and delete the active backup
    /// 3. Disable recovery and delete secret storage
    /// 4. Finally, re-enable key backups (only if they were already enabled)
    ///
    /// Steps 2-4 only happen once the cross-signing reset has been authorized,
    /// so cancelling or failing the authentication leaves backups and recovery
    /// untouched.
    ///
    /// Disclaimer: failures in this flow will potentially leave the user in an
    /// inconsistent state but they're expected to just run the reset flow again
    /// as presumably the reason they started it to begin with was that they no
    /// longer had access to any of their data.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{
    ///     encryption::recovery, encryption::CrossSigningResetAuthType, Client,
    ///   };
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// # let user_id = unimplemented!();
    /// let encryption = client.encryption();
    ///
    /// if let Some(handle) = encryption.recovery().reset_identity().await? {
    ///     match handle.auth_type() {
    ///         CrossSigningResetAuthType::Uiaa(uiaa) => {
    ///             let password = "1234".to_owned();
    ///
    ///             if let Some(auth) = uiaa.as_password_auth_data(user_id, password) {
    ///                 handle.reset(auth).await?;
    ///             }
    ///         }
    ///         CrossSigningResetAuthType::OAuth(oauth) => {
    ///             println!(
    ///                 "To reset your end-to-end encryption cross-signing identity, \
    ///                 you first need to approve it at {}",
    ///                 oauth.approval_url
    ///             );
    ///             handle.reset(oauth.as_auth_data()).await?;
    ///         }
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn reset_identity(&self) -> Result<Option<IdentityResetHandle>> {
        // 1. Reset cross-signing first, it may require authentication. If the
        // user cancels or fails the authentication we don't want to have
        // deleted their backup and recovery already.
        let cross_signing_reset_handle = self.client.encryption().reset_cross_signing().await?;

        if let Some(handle) = cross_signing_reset_handle {
            // Authentication required, the rest of the reset happens in
            // [`IdentityResetHandle::reset`] once it succeeds.
            Ok(Some(IdentityResetHandle {
                client: self.client.clone(),
                cross_signing_reset_handle: handle,
            }))
        } else {
            self.reset_backup_and_recovery().await?;

            Ok(None)
        }
    }

    /// Carry out the remaining steps of [`Recovery::reset_identity`] after a
    /// successful cross-signing reset:
    ///
    /// 1. Disable backing up room keys and delete the active backup
    /// 2. Disable recovery and delete secret storage
    /// 3. Re-enable key backups, but only if they were enabled before
    ///
    /// This must only be called once the cross-signing reset has been
    /// committed. Deleting the backup and recovery any earlier would leave the
    /// user without either if they cancel or fail the reset's authentication.
    async fn reset_backup_and_recovery(&self) -> Result<()> {
        self.client.encryption().backups().disable_and_delete().await?; // 1.

        // 2. (We can't delete account data events)
        self.client.account().set_account_data(SecretStorageDisabledContent {}).await?;
        self.update_recovery_state().await?;

        if self.should_auto_enable_backups().await? {
            self.enable_backup_with(true).await?; // 3.
        }

        Ok(())
    }

    /// Recover all the secrets from the homeserver.
    ///
    /// This method is a convenience method around the
    /// [`SecretStore::import_secrets()`] method, please read the documentation
    /// of this method for more information about what happens if you call this
    /// method.
    ///
    /// In short, this method will turn a newly created [`Client`] into a fully
    /// end-to-end encryption enabled client.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// recovery.recover("my recovery key or passphrase").await;
    ///
    /// assert_eq!(recovery.state(), RecoveryState::Enabled);
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn recover(&self, recovery_key: &str) -> Result<()> {
        let store =
            self.client.encryption().secret_storage().open_secret_store(recovery_key).await?;

        store.import_secrets().await?;
        self.update_recovery_state().await?;

        Ok(())
    }

    /// Recover all the secrets from the homeserver, and, if the key backup
    /// information is inconsistent, create a new key backup.
    ///
    /// Please read the documentation for [`SecretStore::import_secrets()`] for
    /// more information about the recovery of identity information.
    ///
    /// This will create a new key backup if:
    ///
    /// - Key backup is enabled and the backup decryption key is missing from
    ///   Recovery, or
    /// - Key backup is enabled and the backup decryption key does not match the
    ///   public key
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// recovery.recover_and_fix_backup("my recovery key or passphrase").await;
    ///
    /// assert_eq!(recovery.state(), RecoveryState::Enabled);
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn recover_and_fix_backup(&self, recovery_key: &str) -> Result<()> {
        let store =
            self.client.encryption().secret_storage().open_secret_store(recovery_key).await?;

        let delete_and_recreate_backup = match store.import_secrets().await {
            Ok(()) => false,
            Err(SecretStorageError::InconsistentBackupDecryptionKey) => {
                warn!(
                    "Key storage decryption key does not match the current backup - creating a new key backup"
                );
                true
            }
            Err(SecretStorageError::MissingOrInvalidBackupDecryptionKey) => {
                warn!("Missing or invalid backup decryption key - creating a new key backup");
                true
            }
            Err(e) => return Err(e.into()),
        };

        if delete_and_recreate_backup {
            self.client.encryption().backups().disable_and_delete().await?;
            self.enable_backup().await?;
            store.export_secrets().await?;
        }

        self.update_recovery_state().await?;

        Ok(())
    }

    /// Is this device the last device the user has?
    ///
    /// This method is useful to check if we should recommend to the user that
    /// they should enable recovery, typically done before logging out.
    ///
    /// If the user does not enable recovery before logging out of their last
    /// device, they will not be able to decrypt historic messages once they
    /// create a new device.
    pub async fn is_last_device(&self) -> Result<bool> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(crate::Error::NoOlmMachine)?;
        let user_id = olm_machine.user_id();

        self.client.encryption().ensure_initial_key_query().await?;

        let devices = self.client.encryption().get_user_devices(user_id).await?;

        Ok(devices.devices().count() == 1)
    }

    /// Did we correctly set up cross-signing and backups?
    async fn all_known_secrets_available(&self) -> Result<bool> {
        // Cross-signing state is fine if we have all the private cross-signing
        // keys, as indicated in the status.
        let cross_signing_complete = self
            .client
            .encryption()
            .cross_signing_status()
            .await
            .map(|status| status.is_complete());
        if !cross_signing_complete.unwrap_or_default() {
            return Ok(false);
        }

        // The backup state is fine if we have backups enabled locally, or if
        // backups have been marked as disabled.
        //
        // Changed for Dirac: or if the server has no backup, as after
        // `Backups::delete_as_planned()`: this device misses no backup key.
        let backups = self.client.encryption().backups();
        if backups.are_enabled().await || self.are_backups_marked_as_disabled().await? {
            Ok(true)
        } else {
            Ok(!backups.fetch_exists_on_server().await?)
        }
    }

    async fn should_auto_enable_backups(&self) -> Result<bool> {
        // If we didn't already enable backups, we don't see a backup version on
        // the server, and finally if backups have not been marked to be
        // explicitly disabled, then we can automatically enable them.
        let backups = self.client.encryption().backups();
        // Changed for Dirac: a device a backup was deleted from makes none on
        // its own, until one is set up from it, or the homeserver serves one
        // of another version, see `Backups::deleted_here()`. Checked first,
        // also while a backup is enabled here, so that the pause ends once
        // another device replaced the deleted backup.
        if backups.deleted_here().await? {
            info!("A backup was deleted from this device, not making a new one");
            return Ok(false);
        }
        if !self.client.inner.e2ee.encryption_settings.auto_enable_backups
            || backups.are_enabled().await
        {
            return Ok(false);
        }
        if backups.fetch_exists_on_server().await? {
            return Ok(false);
        }
        Ok(!self.are_backups_marked_as_disabled().await?)
    }

    pub(crate) async fn setup(&self) -> Result<()> {
        info!("Setting up account data listeners and trying to setup recovery");

        self.client.add_event_handler(Self::default_key_event_handler);
        self.client.add_event_handler(Self::secret_send_event_handler);
        self.client.inner.e2ee.initialize_recovery_state_update_task(&self.client);

        self.update_recovery_state().await?;

        if self.should_auto_enable_backups().await? {
            info!("Trying to automatically enable backups");

            if let Err(e) = self.enable_backup_with(true).await {
                warn!("Could not automatically enable backups: {e:?}");
            }
        }

        Ok(())
    }

    /// Run a network request to figure whether backups have been disabled at
    /// the account level.
    ///
    /// Changed for Dirac: also for the encryption module, see
    /// `Encryption::request_secrets_once_verified()`.
    pub(crate) async fn are_backups_marked_as_disabled(&self) -> Result<bool> {
        if let Some(key_backup_content) =
            self.client.account().fetch_account_data_static::<KeyBackupEventContent>().await?
        {
            Ok(key_backup_content.deserialize().map(|event| !event.enabled).unwrap_or(false))
        } else {
            Ok(self
                .client
                .account()
                .fetch_account_data_static::<BackupDisabledContent>()
                .await?
                .map(|event| event.deserialize().map(|event| event.disabled).unwrap_or(false))
                .unwrap_or(false))
        }
    }

    async fn mark_backup_as_enabled(&self) -> Result<()> {
        self.client.account().set_account_data(KeyBackupEventContent::new(true)).await?;

        // Unstable prefix: will be removed when sufficient time has passed for
        // clients to use the stable prefix.
        self.client.account().set_account_data(BackupDisabledContent { disabled: false }).await?;

        Ok(())
    }

    async fn check_recovery_state(&self) -> Result<RecoveryState> {
        Ok(if self.client.encryption().secret_storage().is_enabled().await? {
            if self.all_known_secrets_available().await? {
                RecoveryState::Enabled
            } else {
                RecoveryState::Incomplete
            }
        } else {
            RecoveryState::Disabled
        })
    }

    pub(crate) async fn update_recovery_state(&self) -> Result<()> {
        // Changed for Dirac: one look at a time, published in the order the
        // looks began. No caller holds the `OlmMachine` lock here, which the
        // look reads. One that began after this one was asked for did its
        // work: several ask at once, at every start, and each look asks the
        // homeserver.
        use std::sync::atomic::Ordering;
        let e2ee = &self.client.inner.e2ee;
        let asked = e2ee.recovery_looks_asked.fetch_add(1, Ordering::SeqCst) + 1;
        let mut covered = e2ee.recovery_state_update.lock().await;
        if *covered >= asked {
            return Ok(());
        }
        let covers = e2ee.recovery_looks_asked.load(Ordering::SeqCst);
        let new_state = self.check_recovery_state().await?;
        *covered = covers;
        let old_state = self.client.inner.e2ee.recovery_state.set(new_state);

        if new_state != old_state {
            info!("Recovery state changed from {old_state:?} to {new_state:?}");
        }

        Ok(())
    }

    pub(crate) async fn update_recovery_state_no_fail(&self) {
        if let Err(e) = self.update_recovery_state().await {
            error!("Couldn't update the recovery state: {e:?}");
        }
    }

    #[instrument]
    async fn secret_send_event_handler(_: ToDeviceSecretSendEvent, client: Client) {
        client.encryption().recovery().update_recovery_state_no_fail().await;
    }

    /// Changed for Dirac: taken raw, so that an event another client emptied
    /// to turn recovery off, which doesn't deserialize, is heard as well.
    #[instrument(skip_all)]
    async fn default_key_event_handler(_: Raw<SecretStorageDefaultKeyEvent>, client: Client) {
        client.encryption().recovery().update_recovery_state_no_fail().await;
    }

    /// Listen for changes in the [`BackupState`] and, if necessary, update the
    /// [`RecoveryState`] accordingly.
    ///
    /// This should not be called directly, this method is put into a background
    /// task which is always listening for updates in the [`BackupState`].
    pub(crate) fn update_state_after_backup_state_change(
        client: &Client,
    ) -> impl Future<Output = ()> + use<> {
        let mut stream = client.encryption().backups().state_stream();
        let weak = client.downgrade();

        async move {
            while let Some(update) = stream.next().await {
                if let Some(client) = weak.get() {
                    match update {
                        Ok(update) => {
                            // The recovery state only cares about these two
                            // states, the intermediate states that tell us that
                            // we're creating a backup are not interesting.
                            if matches!(update, BackupState::Unknown | BackupState::Enabled) {
                                client
                                    .encryption()
                                    .recovery()
                                    .update_recovery_state_no_fail()
                                    .await;
                            }
                        }
                        Err(_) => {
                            // We missed some updates, let's update our state in
                            // case something changed.
                            client.encryption().recovery().update_recovery_state_no_fail().await;
                        }
                    }
                } else {
                    break;
                }
            }
        }
    }

    #[instrument(skip_all)]
    pub(crate) async fn update_state_after_keys_query(&self, response: &get_keys::v3::Response) {
        if let Some(user_id) = self.client.user_id()
            && response.master_keys.contains_key(user_id)
        {
            // TODO: This is unnecessarily expensive, we could let the crypto
            // crate notify us that our private keys got erased... But, the
            // OlmMachine gets recreated and... You know the drill by now...
            self.update_recovery_state_no_fail().await;
        }
    }
}

/// A helper struct that continues resetting a user's crypto identity after
/// authentication was required, deleting backups and recovery and re-enabling
/// backups (if necessary) at the end of it
#[derive(Debug)]
pub struct IdentityResetHandle {
    client: Client,
    cross_signing_reset_handle: CrossSigningResetHandle,
}

impl IdentityResetHandle {
    /// Get the underlying [`CrossSigningResetAuthType`] this identity reset
    /// process is using.
    pub fn auth_type(&self) -> &CrossSigningResetAuthType {
        &self.cross_signing_reset_handle.auth_type
    }

    /// This method will retry to upload the device keys after the previous try
    /// failed due to required authentication, then delete backups and recovery
    /// and re-enable backups if they were enabled before
    pub async fn reset(&self, auth: AuthData) -> Result<()> {
        // Only delete the backup and recovery if this call committed the
        // reset. If it was cancelled, or a concurrent call won the race, no
        // new identity was uploaded by us and there is nothing to clean up.
        if self.cross_signing_reset_handle.auth(auth).await? {
            self.client.encryption().recovery().reset_backup_and_recovery().await?;
        }

        Ok(())
    }

    /// Cancel the ongoing identity reset process
    pub async fn cancel(&self) {
        self.cross_signing_reset_handle.cancel().await;
    }
}

// The http mocking library is not supported for wasm32
#[cfg(all(test, not(target_family = "wasm")))]
pub(crate) mod tests {
    use assert_matches::assert_matches;
    use matrix_sdk_test::async_test;
    use ruma::{
        events::{secret::request::SecretName, secret_storage::key},
        serde::Base64,
    };
    use serde_json::json;

    use super::Recovery;
    use crate::{
        encryption::{recovery::types::RecoveryError, secret_storage::SecretStorageError},
        test_utils::mocks::MatrixMockServer,
    };

    /// Changed for Dirac: a look at recovery that began later is published
    /// last, also when an earlier one is answered after it: the earlier one
    /// saw the backup the homeserver had then, the later one that it is gone.
    #[async_test]
    async fn test_a_later_look_at_recovery_is_published_last() {
        use std::time::Duration;

        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{method, path_regex},
        };

        use crate::encryption::recovery::RecoveryState;

        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let client = server
            .client_builder_for_crypto_end_to_end(
                ruma::user_id!("@alice:localhost"),
                ruma::device_id!("ALICEDEVICE"),
            )
            .build()
            .await;
        client.encryption().wait_for_e2ee_initialization_tasks().await;
        client.encryption().bootstrap_cross_signing(None).await.unwrap();
        Mock::given(method("GET"))
            .and(path_regex(r"account_data/m\.secret_storage\.default_key$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "key": "abc" })))
            .mount(server.server())
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"account_data/m\.(key_backup|org\.matrix\.custom\.backup_disabled)$"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_json(json!({ "errcode": "M_NOT_FOUND", "error": "Not found" })),
            )
            .mount(server.server())
            .await;
        // The next looks find no backup; the first, asked once the client's
        // own work at startup is over, finds it, late.
        Mock::given(method("GET"))
            .and(path_regex(r"room_keys/version$"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_json(json!({ "errcode": "M_NOT_FOUND", "error": "No backup" })),
            )
            .mount(server.server())
            .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        Mock::given(method("GET"))
            .and(path_regex(r"room_keys/version$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({
                        "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                        "auth_data": { "public_key": "hdx5rSn94rBuvJI5cwnhKAVmFyZgfJjk7vwEBD6mIHc", "signatures": {} },
                        "count": 1,
                        "etag": "1",
                        "version": "1",
                    }))
                    .set_delay(Duration::from_secs(2)),
            )
            .up_to_n_times(1)
            .with_priority(1)
            .mount(server.server())
            .await;
        let before = server.server().received_requests().await.unwrap_or_default().len();

        let earlier = Recovery { client: client.clone() };
        let first = tokio::spawn(async move { earlier.update_recovery_state().await });
        let asked = async {
            let looked = || async {
                let requests = server.server().received_requests().await.unwrap_or_default();
                requests[before..].iter().any(|r| r.url.path().ends_with("room_keys/version"))
            };
            while !looked().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), asked)
            .await
            .expect("the first look never asked for the backup");

        Recovery { client: client.clone() }.update_recovery_state().await.unwrap();
        first.await.unwrap().unwrap();
        assert_eq!(client.encryption().recovery().state(), RecoveryState::Enabled);
    }

    // Changed for Dirac: looks asked for while one is under way make one more
    // together, which begins after all of them were asked for.
    #[async_test]
    async fn test_looks_asked_for_together_ask_the_homeserver_once() {
        use std::time::Duration;

        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{method, path_regex},
        };

        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        client.encryption().wait_for_e2ee_initialization_tasks().await;
        Mock::given(method("GET"))
            .and(path_regex(r"account_data/m\.secret_storage\.default_key$"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_json(json!({ "errcode": "M_NOT_FOUND", "error": "Not found" }))
                    .set_delay(Duration::from_millis(300)),
            )
            .mount(server.server())
            .await;
        let asked = async || {
            let requests = server.server().received_requests().await.unwrap_or_default();
            requests
                .iter()
                .filter(|request| request.url.path().ends_with("m.secret_storage.default_key"))
                .count()
        };
        let before = asked().await;
        let look = || {
            let client = client.clone();
            tokio::spawn(async move { Recovery { client }.update_recovery_state().await })
        };
        let mut looks = vec![look()];
        while asked().await == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        looks.extend((0..4).map(|_| look()));
        for look in looks {
            look.await.unwrap().unwrap();
        }
        assert_eq!(asked().await, before + 2);
        // Later, it is looked anew.
        look().await.unwrap().unwrap();
        assert_eq!(asked().await, before + 3);
    }

    // If recovery fails due when importing a secret from secret storage, we
    // should get the `ImportError` variant of `SecretStorageError`. The
    // following tests test different import failures.
    #[async_test]
    async fn test_recover_with_no_cross_signing_key() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_get_secret_storage_key()
            .ok(
                client.user_id().unwrap(),
                &key::SecretStorageKeyEventContent::new(
                    "abc".into(),
                    key::SecretStorageEncryptionAlgorithm::V1AesHmacSha2(
                        key::SecretStorageV1AesHmacSha2Properties::new(
                            Some(Base64::parse("xv5b6/p3ExEw++wTyfSHEg==").unwrap()),
                            Some(
                                Base64::parse("ujBBbXahnTAMkmPUX2/0+VTfUh63pGyVRuBcDMgmJC8=")
                                    .unwrap(),
                            ),
                        ),
                    ),
                ),
            )
            .mount()
            .await;
        server
            .mock_get_default_secret_storage_key()
            .ok(client.user_id().unwrap(), "abc")
            .mount()
            .await;

        let recovery = Recovery { client };

        let ret =
            recovery.recover("EsTj 3yST y93F SLpB jJsz eAXc 2XzA ygD3 w69H fGaN TKBj jXEd").await;

        assert_matches!(
            ret,
            Err(RecoveryError::SecretStorage(SecretStorageError::ImportError {
                name: SecretName::CrossSigningMasterKey,
                error: _
            }))
        );
    }

    #[async_test]
    async fn test_recover_with_invalid_cross_signing_key() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_get_secret_storage_key()
            .ok(
                client.user_id().unwrap(),
                &key::SecretStorageKeyEventContent::new(
                    "abc".into(),
                    key::SecretStorageEncryptionAlgorithm::V1AesHmacSha2(
                        key::SecretStorageV1AesHmacSha2Properties::new(
                            Some(Base64::parse("xv5b6/p3ExEw++wTyfSHEg==").unwrap()),
                            Some(
                                Base64::parse("ujBBbXahnTAMkmPUX2/0+VTfUh63pGyVRuBcDMgmJC8=")
                                    .unwrap(),
                            ),
                        ),
                    ),
                ),
            )
            .mount()
            .await;
        server
            .mock_get_default_secret_storage_key()
            .ok(client.user_id().unwrap(), "abc")
            .mount()
            .await;
        server.mock_get_master_signing_key().ok(client.user_id().unwrap(), json!({})).mount().await;

        let recovery = Recovery { client };

        let ret =
            recovery.recover("EsTj 3yST y93F SLpB jJsz eAXc 2XzA ygD3 w69H fGaN TKBj jXEd").await;

        assert_matches!(
            ret,
            Err(RecoveryError::SecretStorage(SecretStorageError::ImportError {
                name: SecretName::CrossSigningMasterKey,
                error: _
            }))
        );
    }

    #[async_test]
    async fn test_recover_with_undecryptable_cross_signing_key() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_get_secret_storage_key()
            .ok(
                client.user_id().unwrap(),
                &key::SecretStorageKeyEventContent::new(
                    "abc".into(),
                    key::SecretStorageEncryptionAlgorithm::V1AesHmacSha2(
                        key::SecretStorageV1AesHmacSha2Properties::new(
                            Some(Base64::parse("xv5b6/p3ExEw++wTyfSHEg==").unwrap()),
                            Some(
                                Base64::parse("ujBBbXahnTAMkmPUX2/0+VTfUh63pGyVRuBcDMgmJC8=")
                                    .unwrap(),
                            ),
                        ),
                    ),
                ),
            )
            .mount()
            .await;
        server
            .mock_get_default_secret_storage_key()
            .ok(client.user_id().unwrap(), "abc")
            .mount()
            .await;
        server
            .mock_get_master_signing_key()
            .ok(
                client.user_id().unwrap(),
                json!({
                    "encrypted": {
                        "abc": {
                            "iv": "xv5b6/p3ExEw++wTyfSHEg==",
                            "mac": "ujBBbXahnTAMkmPUX2/0+VTfUh63pGyVRuBcDMgmJC8=",
                            "ciphertext": "abcd"
                        }
                    }
                }),
            )
            .mount()
            .await;

        let recovery = Recovery { client };

        let ret =
            recovery.recover("EsTj 3yST y93F SLpB jJsz eAXc 2XzA ygD3 w69H fGaN TKBj jXEd").await;

        assert_matches!(
            ret,
            Err(RecoveryError::SecretStorage(SecretStorageError::ImportError {
                name: SecretName::CrossSigningMasterKey,
                error: _
            }))
        );
    }
}
