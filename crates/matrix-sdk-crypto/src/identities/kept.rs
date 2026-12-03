// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2026 Marduk Institute, LLC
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

//! Changed for Dirac: the keyring of the device's own cross-signing
//! identities.
//!
//! # What it is for
//!
//! A reset or the setup of an identity uploads new cross-signing keys. When
//! the answer to that upload is lost (the app stops, the connection drops, a
//! gateway answers with an error), the device cannot know whether the
//! homeserver took the keys. If it did, the private keys of the new identity
//! exist only on this device. And a homeserver can serve an outdated identity
//! for a while after it took a new one. Before the keyring, the device kept
//! one private identity, and upstream cleared it whenever an answer served
//! another identity: one lost answer, or one outdated answer at the wrong
//! moment, could leave nobody with the private keys of the identity the
//! homeserver ends up with.
//!
//! # The rules
//!
//! 1. **Kept set.** Every identity this device uploaded or tried to upload is
//!    kept, with its private keys and the time it was kept, before the upload
//!    goes out ([`keep()`]). So is every identity the device had installed,
//!    the moment anything replaces or clears it, whether it was made here or
//!    came from recovery or another device: an answer that serves another
//!    identity, a reset, or keys imported over it ([`keep_before_import()`]).
//!    Nothing that held private keys is dropped by what an answer serves.
//!    The keys of one identity kept twice, say once whole and once in part,
//!    are one entry with every key of both; two copies whose keys cannot be
//!    put together stay two entries. A setup or reset that makes the keys
//!    keeps them in the same step, before the request that uploads them
//!    exists, so the identity kept is the one uploaded.
//! 2. **Decided on every answer.** On every `/keys/query` answer about the
//!    account's own user, with no memory of earlier answers
//!    (`IdentityManager::check_private_identity()`):
//!    - if the answer serves an identity whose private keys are installed or
//!      kept, those keys are the ones in use (the installed ones are swapped
//!      for the kept ones if need be, after being kept themselves);
//!    - if it serves another valid identity, the device has no private keys
//!      for it: the installed ones are kept, then cleared, as upstream clears
//!      them, which is the ordinary "needs verification" state;
//!    - if it serves none, or the identity in it does not pass the checks,
//!      or the kept set cannot be read, nothing changes.
//! 3. **Leaving the set.** An entry goes only
//!    - by age, [`MAX_AGE`] (90 days) after it was kept, or
//!    - when an identity this device completed (an upload of it whose
//!      success the device heard, [`complete()`]) was served by one answer
//!      and still served by the answer to a query sent after that one: the
//!      entries kept before that completion then go ([`settle()`]). The
//!      completed identity stays, and so does every entry kept after its
//!      completion. The two answers are counted by the SDK, which numbers the
//!      queries it sends, and only an answer whose identity passes the checks
//!      counts.
//! 4. **No automatic upload.** Nothing in the keyring uploads anything. Kept
//!    keys come into use only because the homeserver serves their identity.
//!
//! There is no confirmation marker, no record of replaced identities, no
//! order between entries for deciding what is in use, and nothing that
//! removes several entries because one of them was decided. The only use of
//! the times is the age limit and, for [`settle()`], "kept before this
//! completion".
//!
//! # What it rules out, and what it does not
//!
//! - A lost answer to an upload the homeserver took: the keys are kept before
//!   the upload, so the first answer that serves the identity puts them in
//!   use, whenever it comes, also after a restart.
//! - An outdated answer: it serves an identity whose keys are kept (the one
//!   being replaced was kept when it was replaced), so those come into use,
//!   and the next answer that serves the newer identity brings the newer keys
//!   back. Nothing is lost; until that next answer the device works with the
//!   older keys, and what it signs with them in that time the homeserver
//!   refuses or keeps as made by the older identity.
//! - Keys just recovered, from secret storage or another device, and an
//!   outdated answer that serves another identity: the recovered keys are
//!   kept before they are cleared, and the next answer that serves their
//!   identity puts them back in use.
//! - A replayed upload, such as one the client sends again after refreshing
//!   its token: it is the same keys, kept before the first attempt, so
//!   whichever attempt the homeserver takes, the keys are on this device.
//! - Two attempts whose answers were both lost: both are kept, and whichever
//!   the homeserver serves is put in use.
//!
//! The client still sends an upload again after refreshing its token, as it
//! sends any request: if another device set up an identity in between, the
//! replayed upload replaces it. For a reset, that is what the user asked for;
//! for a first setup, it is the race of two devices setting up at once, as
//! upstream. The keys of both identities are where they were made, so neither
//! is lost: the device whose identity was replaced needs verification.
//!
//! The device can still be left without the private keys of the identity the
//! homeserver serves when that identity was made on another device (the
//! ordinary "needs verification" case, as upstream), or when an entry left
//! the set by age, or by [`settle()`] because two answers served a later
//! completed identity, and the homeserver serves the dropped one after that.
//!
//! These are left as they are:
//!
//! - **From an answer to its use.** An answer tells what the homeserver
//!   served when it was read. Another device can set up a new identity right
//!   after, and until the next answer this device uses the keys of the one
//!   that answer served: what it signs then, the homeserver refuses or keeps
//!   as made by the older identity. Only reading again closes that, and the
//!   next answer does.
//! - **Growth.** Every upload attempt and every identity replaced adds an
//!   entry, and nothing but age and [`settle()`] removes one: a device whose
//!   answers never settle on an identity it completed keeps each entry for
//!   [`MAX_AGE`]. An entry is three private keys and a time. An entry past
//!   its age is dropped from the store with the next change of the set, not
//!   at once: until then it is on disk, though never put in use.
//! - **Times of one millisecond.** "Kept before this completion" compares
//!   times in milliseconds: an entry kept in the same millisecond as a
//!   completion counts as kept after it, and stays.
//!
//! # Locks
//!
//! The private identity's lock (`Store::private_identity()`) is taken before
//! the keyring's (`CryptoStoreWrapper::lock_kept_identities()`) on every path
//! that holds both; the keyring's lock is never held across a network call.

use std::time::Duration;

use ruma::{MilliSecondsSinceUnixEpoch, events::secret::request::SecretName};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::{
    CryptoStoreError, OwnUserIdentityData,
    olm::{PickledCrossSigningIdentity, PrivateCrossSigningIdentity},
    store::Store,
};

/// The crypto store's custom value that holds the kept identities.
const KEPT_IDENTITIES: &str = "dirac.kept_cross_signing_identities";

/// Custom values in which earlier versions kept the identities of resets
/// whose upload was unsettled, moved into the kept set once.
const EARLIER_PENDING_RESETS: &str = "dirac.pending_cross_signing_resets";
const EARLIER_PENDING_RESET: &str = "dirac.pending_cross_signing_reset";
const EARLIER_PENDING_RESET_SENT: &str = "dirac.pending_cross_signing_reset_sent";
/// The master keys of identities an earlier version took as replaced, which
/// this one does not use.
const EARLIER_REPLACED_MASTER_KEYS: &str = "dirac.replaced_master_keys";

/// The crypto store's custom value that holds the master key of an identity
/// whose signature of this device the homeserver may not have, see
/// `OlmMachine::owed_reset_signatures()`.
pub(crate) const SIGNATURES_OWED: &str = "dirac.reset_signatures_owed";

/// How long an entry is kept: long past any answer that could still serve
/// its identity, short enough that the set does not grow without bound.
pub const MAX_AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// One kept identity.
#[derive(Serialize, Deserialize)]
struct Entry {
    /// Its private keys, pickled.
    identity: PickledCrossSigningIdentity,
    /// When it was kept, in milliseconds since the Unix epoch.
    kept: u64,
    /// When an upload of it was answered with success, see [`complete()`].
    #[serde(default)]
    completed: Option<u64>,
}

/// The public keys of the private keys an identity holds, unpadded base64.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Parts {
    master: Option<String>,
    self_signing: Option<String>,
    user_signing: Option<String>,
}

impl Parts {
    /// The parts of a private identity.
    pub(crate) async fn of(identity: &PrivateCrossSigningIdentity) -> Self {
        Self {
            master: identity
                .master_public_key()
                .await
                .and_then(|key| key.get_first_key())
                .map(|key| key.to_base64()),
            self_signing: identity
                .self_signing_public_key()
                .await
                .and_then(|key| key.get_first_key())
                .map(|key| key.to_base64()),
            user_signing: identity
                .user_signing_public_key()
                .await
                .and_then(|key| key.get_first_key())
                .map(|key| key.to_base64()),
        }
    }

    /// The parts of a public identity.
    pub(crate) fn served(identity: &OwnUserIdentityData) -> Self {
        Self {
            master: identity.master_key().get_first_key().map(|key| key.to_base64()),
            self_signing: identity.self_signing_key().get_first_key().map(|key| key.to_base64()),
            user_signing: identity.user_signing_key().get_first_key().map(|key| key.to_base64()),
        }
    }

    /// How many private keys there are.
    pub(crate) fn count(&self) -> usize {
        [&self.master, &self.self_signing, &self.user_signing]
            .iter()
            .filter(|part| part.is_some())
            .count()
    }

    /// Whether these private keys are keys of the `served` identity: at least
    /// one, and each the key `served` has in its place.
    pub(crate) fn serve(&self, served: &Parts) -> bool {
        fn fits(own: &Option<String>, served: &Option<String>) -> bool {
            own.is_none() || own == served
        }
        self.count() > 0
            && fits(&self.master, &served.master)
            && fits(&self.self_signing, &served.self_signing)
            && fits(&self.user_signing, &served.user_signing)
    }

    /// Whether these private keys include every one of `other`'s.
    fn holds(&self, other: &Parts) -> bool {
        fn has(own: &Option<String>, other: &Option<String>) -> bool {
            other.is_none() || own == other
        }
        has(&self.master, &other.master)
            && has(&self.self_signing, &other.self_signing)
            && has(&self.user_signing, &other.user_signing)
    }

    /// Whether two sets of private keys belong to the same identity: they
    /// share a key, and no key of one is another key in the other's place.
    fn same_identity(&self, other: &Parts) -> bool {
        fn shared(a: &Option<String>, b: &Option<String>) -> bool {
            a.is_some() && a == b
        }
        fn clash(a: &Option<String>, b: &Option<String>) -> bool {
            a.is_some() && b.is_some() && a != b
        }
        (shared(&self.master, &other.master)
            || shared(&self.self_signing, &other.self_signing)
            || shared(&self.user_signing, &other.user_signing))
            && !clash(&self.master, &other.master)
            && !clash(&self.self_signing, &other.self_signing)
            && !clash(&self.user_signing, &other.user_signing)
    }

    /// The master key, unpadded base64.
    pub(crate) fn master(&self) -> Option<&str> {
        self.master.as_deref()
    }
}

/// An identity of the kept set that holds keys of an identity an answer
/// served, see [`find()`].
pub(crate) struct Found {
    /// Its private keys.
    pub identity: PrivateCrossSigningIdentity,
    /// The public keys of those private keys.
    pub parts: Parts,
    /// Whether an upload of it was answered with success.
    pub completed: bool,
}

fn now() -> u64 {
    MilliSecondsSinceUnixEpoch::now().get().into()
}

/// The entries, with those past [`MAX_AGE`] left out. The caller holds the
/// keyring's lock. Entries of earlier versions are moved in, once.
async fn load(store: &Store) -> Result<Vec<Entry>, CryptoStoreError> {
    let mut entries: Vec<Entry> = match store.get_custom_value(KEPT_IDENTITIES).await? {
        Some(value) => serde_json::from_slice(&value)?,
        None => Vec::new(),
    };

    let mut moved = false;
    if let Some(value) = store.get_custom_value(EARLIER_PENDING_RESETS).await? {
        #[derive(Deserialize)]
        struct Earlier {
            identity: PickledCrossSigningIdentity,
        }
        let earlier: Vec<Earlier> = serde_json::from_slice(&value)?;
        let kept = now();
        entries.extend(earlier.into_iter().map(|earlier| Entry {
            identity: earlier.identity,
            kept,
            completed: None,
        }));
        moved = true;
    }
    if let Some(value) = store.get_custom_value(EARLIER_PENDING_RESET).await? {
        let identity: PickledCrossSigningIdentity = serde_json::from_slice(&value)?;
        entries.push(Entry { identity, kept: now(), completed: None });
        moved = true;
    }
    if moved {
        info!("Moving the identities of unsettled resets into the kept set");
        save(store, &entries).await?;
        store.remove_custom_value(EARLIER_PENDING_RESETS).await?;
        store.remove_custom_value(EARLIER_PENDING_RESET).await?;
        store.remove_custom_value(EARLIER_PENDING_RESET_SENT).await?;
        store.remove_custom_value(EARLIER_REPLACED_MASTER_KEYS).await?;
    }

    let oldest = now().saturating_sub(MAX_AGE.as_millis() as u64);
    entries.retain(|entry| entry.kept >= oldest);
    Ok(entries)
}

async fn save(store: &Store, entries: &[Entry]) -> Result<(), CryptoStoreError> {
    if entries.is_empty() {
        store.remove_custom_value(KEPT_IDENTITIES).await
    } else {
        store.set_custom_value(KEPT_IDENTITIES, serde_json::to_vec(entries)?).await
    }
}

/// The parts of each entry and its private keys, beside it. An entry that
/// cannot be read back has no parts: it is kept as it is, never used, and
/// goes by age.
async fn with_parts(
    entries: Vec<Entry>,
) -> Vec<(Entry, Parts, Option<PrivateCrossSigningIdentity>)> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        // The pickle has no `Clone`; a copy through serde keeps the entry
        // as it is beside the identity read from it.
        let copy = serde_json::to_value(&entry.identity).and_then(serde_json::from_value);
        match copy.ok().map(PrivateCrossSigningIdentity::from_pickle) {
            Some(Ok(identity)) => {
                let parts = Parts::of(&identity).await;
                out.push((entry, parts, Some(identity)));
            }
            _ => out.push((entry, Parts::default(), None)),
        }
    }
    out
}

/// Keep `identity`, unless it holds no private key or is kept already. An
/// entry of the same identity takes the keys it lacks from `identity`, and
/// keeps its time and completion: no key either holds is dropped, also when
/// each holds one the other does not.
pub(crate) async fn keep(
    store: &Store,
    identity: &PrivateCrossSigningIdentity,
) -> Result<(), CryptoStoreError> {
    let parts = Parts::of(identity).await;
    if parts.count() == 0 || identity.user_id() != store.user_id() {
        return Ok(());
    }

    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut entries = with_parts(load(store).await?).await;

    let new_entry = |identity| Entry { identity, kept: now(), completed: None };
    match entries.iter().position(|(_, kept, _)| kept.same_identity(&parts)) {
        Some(i) if entries[i].1.holds(&parts) => return Ok(()),
        Some(i) if parts.holds(&entries[i].1) => {
            let (entry, kept, _) = &mut entries[i];
            entry.identity = identity.pickle().await;
            *kept = parts;
        }
        // Each holds a key the other lacks: the entry takes the ones it lacks,
        // or, if it cannot, `identity` is kept beside it.
        Some(i) => {
            let merged = match &mut entries[i] {
                (entry, kept, Some(kept_identity)) => {
                    let added = add_missing_keys(kept_identity, identity).await;
                    if added {
                        entry.identity = kept_identity.pickle().await;
                        *kept = Parts::of(kept_identity).await;
                    }
                    added
                }
                _ => false,
            };
            if !merged {
                entries.push((new_entry(identity.pickle().await), parts, None));
            }
        }
        None => {
            debug!(master_key = ?parts.master(), "Keeping a cross-signing identity");
            entries.push((new_entry(identity.pickle().await), parts, None));
        }
    }

    let entries: Vec<Entry> = entries.into_iter().map(|(entry, _, _)| entry).collect();
    save(store, &entries).await
}

/// Gives `kept` the private keys of `more`, an identity with the same public
/// keys, that it lacks. Returns whether it took them.
async fn add_missing_keys(
    kept: &PrivateCrossSigningIdentity,
    more: &PrivateCrossSigningIdentity,
) -> bool {
    let mut missing: [Option<Zeroizing<String>>; 3] = Default::default();
    for (slot, name) in missing.iter_mut().zip([
        SecretName::CrossSigningMasterKey,
        SecretName::CrossSigningSelfSigningKey,
        SecretName::CrossSigningUserSigningKey,
    ]) {
        if kept.export_secret(&name).await.map(Zeroizing::new).is_none() {
            *slot = more.export_secret(&name).await.map(Zeroizing::new);
        }
    }
    let [master, self_signing, user_signing] = &missing;
    let added = kept
        .import_secrets_unchecked(
            master.as_deref().map(String::as_str),
            self_signing.as_deref().map(String::as_str),
            user_signing.as_deref().map(String::as_str),
        )
        .await;
    if let Err(error) = &added {
        warn!(?error, "Couldn't add the keys an identity lacks to the one kept");
    }
    added.is_ok()
}

/// Keep the installed `identity` before keys imported from recovery, another
/// device or a login are written over it, unless it holds only keys of the
/// identity `served`, which the import completes. With no `served` identity
/// to compare with, it is kept whenever it holds a key.
pub(crate) async fn keep_before_import(
    store: &Store,
    identity: &PrivateCrossSigningIdentity,
    served: Option<&OwnUserIdentityData>,
) -> Result<(), CryptoStoreError> {
    let installed = Parts::of(identity).await;
    if installed.count() == 0
        || served.is_some_and(|served| installed.serve(&Parts::served(served)))
    {
        return Ok(());
    }
    keep(store, identity).await
}

/// Note that an upload of the kept identity with the master key `master_key`
/// was answered with success, see [`settle()`].
pub(crate) async fn complete(store: &Store, master_key: &str) -> Result<(), CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut entries = with_parts(load(store).await?).await;

    let Some((entry, _, _)) =
        entries.iter_mut().find(|(_, parts, _)| parts.master() == Some(master_key))
    else {
        return Ok(());
    };
    entry.completed = Some(now());

    let entries: Vec<Entry> = entries.into_iter().map(|(entry, _, _)| entry).collect();
    save(store, &entries).await
}

/// The kept identity with the most private keys of the `served` one, if any
/// holds keys of it: a completed one, then the one kept last, among those
/// with as many keys.
pub(crate) async fn find(
    store: &Store,
    served: &OwnUserIdentityData,
) -> Result<Option<Found>, CryptoStoreError> {
    let served = Parts::served(served);
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let entries = with_parts(load(store).await?).await;

    Ok(entries
        .into_iter()
        .filter(|(_, parts, _)| parts.serve(&served))
        .filter_map(|(entry, parts, identity)| Some((entry, parts, identity?)))
        .max_by_key(|(entry, parts, _)| (parts.count(), entry.completed.is_some(), entry.kept))
        .map(|(entry, parts, identity)| Found {
            identity,
            parts,
            completed: entry.completed.is_some(),
        }))
}

/// Whether the identity with the master key `master_key` is kept, and
/// whether an upload of it was answered with success.
pub(crate) async fn state(
    store: &Store,
    master_key: &str,
) -> Result<Option<bool>, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let entries = with_parts(load(store).await?).await;

    Ok(entries
        .iter()
        .find(|(_, parts, _)| parts.master() == Some(master_key))
        .map(|(entry, _, _)| entry.completed.is_some()))
}

/// Whether an identity other than the one with the master key `installed` is
/// kept: an answer may put its keys in use.
pub(crate) async fn others(
    store: &Store,
    installed: Option<&str>,
) -> Result<bool, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let entries = with_parts(load(store).await?).await;

    Ok(entries.iter().any(|(_, parts, identity)| identity.is_some() && parts.master() != installed))
}

/// Two answers, the second to a query sent after the first was read, served
/// the completed identity with the master key `master_key`: the entries kept
/// before its completion go. It stays, and so does every entry kept after.
pub(crate) async fn settle(store: &Store, master_key: &str) -> Result<(), CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let entries = with_parts(load(store).await?).await;

    let Some(completed) = entries
        .iter()
        .find(|(_, parts, _)| parts.master() == Some(master_key))
        .and_then(|(entry, _, _)| entry.completed)
    else {
        return Ok(());
    };

    let before = entries.len();
    let entries: Vec<Entry> = entries
        .into_iter()
        // One kept in the same millisecond as the completion may have come
        // after it: it stays.
        .filter(|(entry, parts, _)| parts.master() == Some(master_key) || entry.kept >= completed)
        .map(|(entry, _, _)| entry)
        .collect();
    if entries.len() != before {
        info!(
            dropped = before - entries.len(),
            "The homeserver settled on an identity this device completed, \
             dropping the identities kept before it"
        );
        save(store, &entries).await?;
    }
    Ok(())
}

/// Note that the identity with the master key `master_key` owes this
/// device's signature to the homeserver, see
/// `OlmMachine::owed_reset_signatures()`.
pub(crate) async fn owe_signatures(
    store: &Store,
    master_key: &str,
) -> Result<(), CryptoStoreError> {
    store.set_custom_value(SIGNATURES_OWED, master_key.as_bytes().to_vec()).await
}

#[cfg(test)]
mod tests {
    use matrix_sdk_test::async_test;
    use ruma::{device_id, events::secret::request::SecretName, user_id};

    use super::{Parts, find, keep};
    use crate::{OlmMachine, olm::PrivateCrossSigningIdentity};

    fn parts(master: Option<&str>, ssk: Option<&str>, usk: Option<&str>) -> Parts {
        Parts {
            master: master.map(Into::into),
            self_signing: ssk.map(Into::into),
            user_signing: usk.map(Into::into),
        }
    }

    #[test]
    fn keys_serve_an_identity_only_when_each_is_in_its_place() {
        let served = parts(Some("M"), Some("S"), Some("U"));
        assert!(parts(Some("M"), Some("S"), Some("U")).serve(&served));
        assert!(parts(None, Some("S"), Some("U")).serve(&served), "recovered subkeys");
        assert!(!parts(None, None, None).serve(&served), "no key serves nothing");
        assert!(!parts(Some("M"), Some("X"), Some("U")).serve(&served));
        assert!(!parts(Some("N"), Some("S"), Some("U")).serve(&served));
    }

    #[test]
    fn keys_hold_another_set_only_with_each_of_its_keys() {
        let full = parts(Some("M"), Some("S"), Some("U"));
        assert!(full.holds(&parts(Some("M"), None, Some("U"))));
        assert!(!parts(Some("M"), Some("S"), None).holds(&parts(Some("M"), None, Some("U"))));
        assert!(parts(Some("M"), None, None).holds(&parts(None, None, None)));
    }

    /// The identity of `full` with only the given private keys.
    async fn with_keys(
        full: &PrivateCrossSigningIdentity,
        names: &[SecretName],
    ) -> PrivateCrossSigningIdentity {
        let partial = PrivateCrossSigningIdentity::empty(full.user_id());
        let mut seeds = Vec::new();
        for name in [
            SecretName::CrossSigningMasterKey,
            SecretName::CrossSigningSelfSigningKey,
            SecretName::CrossSigningUserSigningKey,
        ] {
            let held = names.contains(&name);
            seeds.push(if held { full.export_secret(&name).await } else { None });
        }
        partial
            .import_secrets_unchecked(seeds[0].as_deref(), seeds[1].as_deref(), seeds[2].as_deref())
            .await
            .unwrap();
        partial
    }

    /// Two copies of one identity, each with a private key the other lacks,
    /// are kept one after the other: the entry holds every key of both.
    #[async_test]
    async fn test_keeping_two_copies_of_one_identity_keeps_every_key_of_both() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        let full = PrivateCrossSigningIdentity::new(store.user_id().to_owned());
        let served = full.to_public_identity().await.unwrap();

        let one = with_keys(
            &full,
            &[SecretName::CrossSigningMasterKey, SecretName::CrossSigningSelfSigningKey],
        )
        .await;
        let other = with_keys(
            &full,
            &[SecretName::CrossSigningMasterKey, SecretName::CrossSigningUserSigningKey],
        )
        .await;
        keep(store, &one).await.unwrap();
        keep(store, &other).await.unwrap();

        let found = find(store, &served).await.unwrap().expect("the identity is kept");
        assert_eq!(found.parts.count(), 3, "{:?}", found.parts);
        assert_eq!(found.parts, Parts::served(&served));

        // A copy with fewer keys takes none away.
        keep(store, &with_keys(&full, &[SecretName::CrossSigningMasterKey]).await).await.unwrap();
        let found = find(store, &served).await.unwrap().expect("the identity is kept");
        assert_eq!(found.parts.count(), 3);
    }

    #[test]
    fn the_same_identity_shares_a_key_and_clashes_in_none() {
        let full = parts(Some("M"), Some("S"), Some("U"));
        assert!(full.same_identity(&parts(None, Some("S"), None)));
        assert!(!full.same_identity(&parts(Some("M"), Some("X"), None)));
        assert!(!full.same_identity(&parts(Some("N"), None, None)));
    }
}
