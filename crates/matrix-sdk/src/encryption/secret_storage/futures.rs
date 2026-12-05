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

use std::{future::IntoFuture, pin::Pin};

use futures_core::Future;
use matrix_sdk_base::crypto::secret_storage::SecretStorageKey;
use ruma::events::secret_storage::default_key::SecretStorageDefaultKeyEventContent;

use super::{Result, SecretStorage, SecretStore};

#[derive(Debug)]
pub(crate) enum KeyOrPassphrase<'a> {
    None,
    Key(&'a SecretStorageKey),
    Passphrase(&'a str),
}

/// Future returned by [`SecretStorage::create_secret_store()`].
#[derive(Debug)]
pub struct CreateStore<'a> {
    pub(super) secret_storage: &'a SecretStorage,
    pub(super) key: KeyOrPassphrase<'a>,
    /// Changed for Dirac: whether the new key is left beside the default one
    /// rather than made the default.
    pub(super) staged: bool,
    /// Changed for Dirac: the master key of the identity whose keys the new
    /// store is to hold, see [`CreateStore::for_identity()`].
    pub(super) identity: Option<&'a str>,
}

impl<'a> CreateStore<'a> {
    /// Changed for Dirac: upload the new key's description and every secret
    /// under it, but leave the default key as it is, so that the key in use
    /// keeps working until [`SecretStorage::make_default()`] switches to the
    /// new one.
    pub fn staged(mut self) -> Self {
        self.staged = true;

        self
    }

    /// Changed for Dirac: the new store holds the cross-signing keys of the
    /// identity with the master key `master`, unpadded base64, or the
    /// creation fails: one that replaced it meanwhile is not stored in its
    /// place.
    pub fn for_identity(mut self, master: &'a str) -> Self {
        self.identity = Some(master);

        self
    }

    /// Set the passphrase for the new [`SecretStore`].
    ///
    /// See the documentation for the [`SecretStorage::create_secret_store()`]
    /// method for more info.
    pub fn with_passphrase(mut self, passphrase: &'a str) -> Self {
        self.key = KeyOrPassphrase::Passphrase(passphrase);

        self
    }

    /// Set the key for the new [`SecretStore`].
    ///
    /// See the documentation for the [`SecretStorage::create_secret_store()`]
    /// method for more info.
    pub fn with_key(mut self, key: &'a SecretStorageKey) -> Self {
        self.key = KeyOrPassphrase::Key(key);

        self
    }
}

impl<'a> IntoFuture for CreateStore<'a> {
    type Output = Result<SecretStore>;
    #[cfg(target_family = "wasm")]
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + 'a>>;
    #[cfg(not(target_family = "wasm"))]
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        let Self { secret_storage, key, staged, identity } = self;

        Box::pin(async move {
            // Prevent multiple simultaneous calls to this method.
            //
            // See the documentation for the lock in the `store_secret` method
            // for more info.
            let client_copy = secret_storage.client.to_owned();
            let _guard = client_copy.locks().open_secret_store_lock.lock().await;

            let new_key = match key {
                KeyOrPassphrase::None => SecretStorageKey::new(),
                KeyOrPassphrase::Key(k) => k.clone(),
                KeyOrPassphrase::Passphrase(p) => SecretStorageKey::new_from_passphrase(p),
            };

            let content = new_key.event_content().to_owned();

            secret_storage.client.account().set_account_data(content).await?;

            let store = SecretStore { client: secret_storage.client.to_owned(), key: new_key };
            store.export_secrets_of(identity).await?;

            if staged {
                return Ok(store);
            }

            let default_key_content =
                SecretStorageDefaultKeyEventContent::new(store.key.key_id().to_owned());

            store.client.account().set_account_data(default_key_content).await?;

            Ok(store)
        })
    }
}
