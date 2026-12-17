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

//! Changed for Dirac: the archive of the device's own cross-signing
//! identities.
//!
//! # What it is for
//!
//! A reset or the setup of an identity uploads new cross-signing keys. When
//! the answer to that upload is lost (the app stops, the connection drops, a
//! gateway answers with an error), the device cannot know whether the
//! homeserver took the keys: if it did, the private keys of the new identity
//! exist only on this device. A homeserver can also serve an outdated
//! identity for a while after it took a new one. Upstream keeps one private
//! identity and clears it whenever an answer serves another one.
//!
//! The archive keeps every identity this device made or had in use, with
//! its private keys, and decides on each `/keys/query` answer which one, if
//! any, is in use. Having the private keys of an identity and trusting it
//! are kept apart: what the homeserver serves never puts an identity in use
//! by itself.
//!
//! # The rules
//!
//! 1. **Entries.** Each entry is one identity's private keys, with where it
//!    came from ([`Origin`]: an upload attempt of a reset or setup made here,
//!    or an identity that was in use here) and its [`Status`]: `Pending` (an
//!    attempt not established yet), `Active` (the identity in use, also while
//!    an outdated answer has it set aside), or `Retired` (replaced by this
//!    device's own reset, by another identity served while it was in use, by
//!    an import, or by the user). Copies with other keys of one identity are
//!    entries of their own, never put together.
//! 2. **One attempt.** Before an upload of new keys goes out, the archive
//!    records the attempt: its number, the account and device, the keys it
//!    uploads, and the time ([`begin_attempt()`]), and it notes the identity
//!    the homeserver served then as superseded by this device's own reset.
//!    The attempt is the only way an identity becomes active because of
//!    what is served: once, when an answer serves exactly its keys while it
//!    is still open, or when its upload is answered with success
//!    ([`complete()`]). Cancellation, refusal, a newer attempt, an answer
//!    that serves an identity this device did not make, and [`MAX_AGE`]
//!    since it went out close it ([`end_attempt()`]); its keys stay
//!    archived. A closed attempt's keys are not uploaded again, and an
//!    upload answered after it was closed puts nothing in use: the keys
//!    are installed only once the archive took the answer, never before.
//! 3. **Decided on every answer** ([`decide()`]), with the served identity S
//!    and the installed one A:
//!    - the open attempt's keys are served: they are put in use, and A is
//!      retired by this device's own reset;
//!    - A serves S: A stays in use (an active entry with more keys of S is
//!      put in use instead);
//!    - S is an identity this device's own reset superseded: the answer is
//!      probably outdated. A is set aside, keeping its status, and S is not
//!      put in use;
//!    - an active entry serves S, in use within [`MAX_AGE`]: it was set
//!      aside by an outdated answer, and is put back;
//!    - anything else, another entry or an identity unknown here: A is
//!      retired as replaced by another identity (unless it is the open
//!      attempt's) and cleared, which closes the attempt, and so is an
//!      active identity an outdated answer set aside. The device needs
//!      verification;
//!    - A serves S, but the archive retired A, as when the app stopped
//!      between retiring and clearing it: A is cleared;
//!    - no identity, an invalid one, or an archive that cannot be read:
//!      nothing changes.
//!
//!    The archive is written before the installed identity is cleared or
//!    replaced.
//! 4. **Evidence.** Keys imported from recovery, from another device after a
//!    verification, or at login are put in use and become active
//!    ([`imported()`]); the identity installed before is retired. A finished
//!    verification of the identity whose keys are archived puts them back in
//!    use ([`reactivate()`]).
//! 5. **Erasure.** An entry is erased only when the user keeps the new
//!    recovery key of a reset ([`retire_others()`]: all but the active
//!    identity), when each of its keys was read back from secret storage
//!    ([`forget_recoverable()`]), or with the store at sign-out. Age only
//!    ends automatic use: an entry past [`MAX_AGE`] stays, and only a
//!    verification puts it back in use.
//! 6. **No automatic upload.** Nothing in the archive uploads anything.
//!
//! # Locks
//!
//! The private identity's lock (`Store::private_identity()`) is taken before
//! the archive's (`CryptoStoreWrapper::lock_kept_identities()`) on every path
//! that holds both; the archive's lock is never held across a network call.

use std::time::Duration;

use ruma::{MilliSecondsSinceUnixEpoch, OwnedDeviceId, OwnedUserId};
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use crate::{
    CryptoStoreError, OwnUserIdentityData,
    olm::{PickledCrossSigningIdentity, PrivateCrossSigningIdentity},
    store::{CryptoStoreWrapper, Store},
};

/// The crypto store's custom value that holds the archive.
const ARCHIVE: &str = "dirac.identity_archive";
/// The custom values of earlier versions, moved into the archive once: the
/// kept set, as entries that need verification before use.
const EARLIER_KEPT_IDENTITIES: &str = "dirac.kept_cross_signing_identities";
const EARLIER_PENDING_RESETS: &str = "dirac.pending_cross_signing_resets";
const EARLIER_PENDING_RESET: &str = "dirac.pending_cross_signing_reset";
const EARLIER_PENDING_RESET_SENT: &str = "dirac.pending_cross_signing_reset_sent";
const EARLIER_REPLACED_MASTER_KEYS: &str = "dirac.replaced_master_keys";

/// The crypto store's custom value that notes the master key of an identity
/// whose signature of this device is owed to the homeserver.
pub(crate) const SIGNATURES_OWED: &str = "dirac.reset_signatures_owed";

/// How long an identity stays eligible for automatic use: an attempt after
/// it went out, an active identity after it was last in use.
pub const MAX_AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// How long after this device's signature was sent again, because the
/// homeserver had lost it, it is not sent for that reason once more: a
/// homeserver that takes it and never serves it is not asked in a loop.
const LOST_SIGNATURE_AGAIN: Duration = Duration::from_secs(60 * 60);

/// Where an archived identity came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Origin {
    /// Made here for an upload, by the attempt with this number.
    OwnAttempt {
        /// The attempt's number.
        reset: u64,
    },
    /// In use here: made here, recovered, or imported.
    Installed,
}

/// Why an archived identity was retired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetiredBy {
    /// A later reset of this device replaced it.
    OwnReset,
    /// An identity this device did not make was served while it was in use.
    OtherIdentity,
    /// Keys imported over it.
    Import,
    /// The user retired it.
    User,
}

/// The status of an archived identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Status {
    /// An attempt's identity, not established.
    Pending,
    /// The identity in use, also while an outdated answer has it set aside.
    Active,
    /// Out of use; only a verification puts it back.
    Retired {
        /// Why.
        by: RetiredBy,
    },
}

/// Why an attempt was closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ended {
    /// The user or the app canceled it.
    Cancelled,
    /// The homeserver refused it, or the user gave up authenticating.
    Refused,
    /// A newer attempt was made.
    Superseded,
    /// An answer served an identity this device did not make.
    Conflict,
    /// [`MAX_AGE`] passed since it went out.
    Expired,
}

/// Where an attempt stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AttemptState {
    /// Its upload went out, or may have; nothing established it yet.
    Dispatched,
    /// Its identity is the active one.
    Activated,
    /// Closed without being established.
    Ended {
        /// Why.
        why: Ended,
    },
}

/// The latest upload attempt of new keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Attempt {
    generation: u64,
    user_id: OwnedUserId,
    device_id: OwnedDeviceId,
    /// The public keys it uploads.
    expected: Parts,
    /// When it was recorded, just before its upload went out.
    dispatched: u64,
    state: AttemptState,
    /// What the caller that began it named it by, as a reset of the app's
    /// own records, so that it acts on its own attempt only.
    #[serde(default)]
    tag: Option<u64>,
}

/// One archived identity.
#[derive(Serialize, Deserialize)]
struct Entry {
    /// Its private keys, pickled.
    identity: PickledCrossSigningIdentity,
    /// When it was archived, in milliseconds since the Unix epoch.
    kept: u64,
    /// When it was last in use.
    #[serde(default)]
    last_active: Option<u64>,
    origin: Origin,
    status: Status,
}

/// What the archive holds.
#[derive(Default, Serialize, Deserialize)]
struct Archive {
    entries: Vec<Entry>,
    #[serde(default)]
    attempt: Option<Attempt>,
    /// The number of the latest attempt.
    #[serde(default)]
    generation: u64,
    /// The master keys the homeserver served when this device's resets
    /// began.
    #[serde(default)]
    superseded: Vec<String>,
    /// The master keys of the identities whose signature of this device is
    /// owed to the homeserver: written with the activation that owes it,
    /// and kept per identity until it went out.
    #[serde(default)]
    owed: Vec<String>,
    /// Signatures of the account's own keys to send, made by a verification
    /// or a manual verification: kept until the homeserver took them, and
    /// sent only while the keys that made them are the ones in use and
    /// served, see `OlmMachine::flush_own_signatures()`.
    #[serde(default)]
    pending: Vec<PendingSignatures>,
    /// The number of the latest entry of `pending`.
    #[serde(default)]
    pending_id: u64,
    /// When this device's signature was last noted as lost by the
    /// homeserver, see [`owe_lost_signature()`].
    #[serde(default)]
    lost_signature: Option<u64>,
}

/// Signatures waiting to go out, see [`Archive::pending`].
#[derive(Clone, Serialize, Deserialize)]
struct PendingSignatures {
    id: u64,
    /// The `signed_keys` of the upload request, as JSON.
    signed_keys: serde_json::Value,
    /// How many times the homeserver answered it with a failure.
    #[serde(default)]
    failures: u32,
}

/// The public keys of the private keys an identity holds, unpadded base64.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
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

    /// The master key, unpadded base64.
    pub(crate) fn master(&self) -> Option<&str> {
        self.master.as_deref()
    }

    /// Whether these private keys sign devices for the `served` identity:
    /// its master key is ours, and so is its self-signing key.
    pub(crate) fn signs_devices_of(&self, served: &Parts) -> bool {
        self.master.is_some()
            && self.master == served.master
            && self.self_signing.is_some()
            && self.self_signing == served.self_signing
    }

    /// Whether `key`, unpadded base64, is one of these private keys, and the
    /// `served` identity, if one is served, has it in the same place.
    pub(crate) fn holds_served(&self, served: Option<&Parts>, key: &str) -> bool {
        let held = |own: &Option<String>, theirs: Option<&Option<String>>| {
            own.as_deref() == Some(key)
                && theirs.is_none_or(|theirs| theirs.as_deref() == Some(key))
        };
        held(&self.master, served.map(|served| &served.master))
            || held(&self.self_signing, served.map(|served| &served.self_signing))
            || held(&self.user_signing, served.map(|served| &served.user_signing))
    }
}

/// What an answer decided, see [`decide()`].
pub(crate) enum Decision {
    /// The installed identity stays as it is.
    Keep,
    /// These keys are put in use in place of the installed ones, which are
    /// archived already; `owe` when this device's signature by them is owed.
    Install {
        /// The keys.
        identity: PrivateCrossSigningIdentity,
        /// Whether this device's signature by them is owed.
        owe: bool,
    },
    /// The installed keys that differ from the served ones are cleared; they
    /// are archived already.
    Clear,
    /// The installed keys are cleared, all of them, although they serve the
    /// served identity: the archive retired them, and only a verification
    /// puts them back in use. They are archived already.
    Uninstall,
}

/// What the archive says of the identity the homeserver serves, for the
/// account's reset progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveState {
    /// The latest attempt, and where it stands; none if there was none.
    pub attempt: Option<AttemptState>,
    /// The number of the latest attempt.
    pub generation: u64,
    /// The master key, unpadded base64, of the keys the latest attempt
    /// uploads, if it has one.
    pub attempt_master: Option<String>,
    /// Whether an identity this device did not make replaced the one it had
    /// in use, and no identity is active since: the device needs to be
    /// verified again.
    pub replaced: bool,
    /// The tag of the latest attempt, if its caller gave it one.
    pub attempt_tag: Option<u64>,
}

/// The time on the archive's clock, in milliseconds since the Unix epoch.
fn now(db: &CryptoStoreWrapper) -> u64 {
    u64::from(MilliSecondsSinceUnixEpoch::now().get())
        + db.archive_clock_offset()
}

/// The archive. The caller holds the archive's lock. The values of earlier
/// versions are moved in, once: their entries need verification before use.
async fn load(db: &CryptoStoreWrapper) -> Result<Archive, CryptoStoreError> {
    let mut archive: Archive = match db.get_custom_value(ARCHIVE).await? {
        Some(value) => matrix_sdk_common::serde_helpers::from_json_slice(&value)?,
        None => Archive::default(),
    };

    #[derive(Deserialize)]
    struct Earlier {
        identity: PickledCrossSigningIdentity,
    }
    let mut earlier: Vec<PickledCrossSigningIdentity> = Vec::new();
    if let Some(value) = db.get_custom_value(EARLIER_KEPT_IDENTITIES).await? {
        let kept: Vec<Earlier> = matrix_sdk_common::serde_helpers::from_json_slice(&value)?;
        earlier.extend(kept.into_iter().map(|entry| entry.identity));
    }
    if let Some(value) = db.get_custom_value(EARLIER_PENDING_RESETS).await? {
        let pending: Vec<Earlier> = matrix_sdk_common::serde_helpers::from_json_slice(&value)?;
        earlier.extend(pending.into_iter().map(|entry| entry.identity));
    }
    if let Some(value) = db.get_custom_value(EARLIER_PENDING_RESET).await? {
        earlier.push(matrix_sdk_common::serde_helpers::from_json_slice(&value)?);
    }
    if !earlier.is_empty() {
        info!(count = earlier.len(), "Moving the kept identities of an earlier version in");
        let kept = now(db);
        archive.entries.extend(earlier.into_iter().map(|identity| Entry {
            identity,
            kept,
            last_active: None,
            origin: Origin::Installed,
            status: Status::Retired { by: RetiredBy::OtherIdentity },
        }));
        save(db, &archive).await?;
    }
    // The debt of signatures, noted apart before: moved in, then removed. A
    // stop in between moves it in again, once.
    if let Some(value) = db.get_custom_value(SIGNATURES_OWED).await? {
        let master = String::from_utf8_lossy(&value).into_owned();
        if !archive.owed.contains(&master) {
            archive.owed.push(master);
        }
        save(db, &archive).await?;
        db.remove_custom_value(SIGNATURES_OWED).await?;
    }
    for earlier in [
        EARLIER_KEPT_IDENTITIES,
        EARLIER_PENDING_RESETS,
        EARLIER_PENDING_RESET,
        EARLIER_PENDING_RESET_SENT,
        EARLIER_REPLACED_MASTER_KEYS,
    ] {
        if db.get_custom_value(earlier).await?.is_some() {
            db.remove_custom_value(earlier).await?;
        }
    }

    Ok(archive)
}

async fn save(db: &CryptoStoreWrapper, archive: &Archive) -> Result<(), CryptoStoreError> {
    db.set_custom_value(ARCHIVE, serde_json::to_vec(archive)?).await
}

/// The parts and the private keys of an entry. An entry that cannot be read
/// back has none: it stays as it is, and is never used.
fn read(entry: &Entry) -> Option<PrivateCrossSigningIdentity> {
    // The pickle has no `Clone`; a copy through serde leaves the entry as it
    // is.
    let copy = serde_json::to_value(&entry.identity).and_then(serde_json::from_value).ok()?;
    PrivateCrossSigningIdentity::from_pickle(copy).ok()
}

/// The parts of every entry, by index; an entry that cannot be read has
/// none.
async fn parts_of(archive: &Archive) -> Vec<Parts> {
    let mut out = Vec::with_capacity(archive.entries.len());
    for entry in &archive.entries {
        out.push(match read(entry) {
            Some(identity) => Parts::of(&identity).await,
            None => Parts::default(),
        });
    }
    out
}

/// The index of the entry with exactly `parts`, if any.
fn position(all: &[Parts], parts: &Parts) -> Option<usize> {
    all.iter().position(|kept| kept.count() > 0 && kept == parts)
}

/// Adds `identity` as an entry with the given origin and status, unless an
/// entry has the very same keys: that one gets `status` if given. Returns
/// the entry's index, or none for an identity without keys.
async fn upsert(
    db: &CryptoStoreWrapper,
    archive: &mut Archive,
    all: &mut Vec<Parts>,
    identity: &PrivateCrossSigningIdentity,
    origin: Origin,
    status: Option<Status>,
) -> Option<usize> {
    let parts = Parts::of(identity).await;
    if parts.count() == 0 || identity.user_id() != db.user_id() {
        return None;
    }
    if let Some(index) = position(all, &parts) {
        if let Some(status) = status {
            archive.entries[index].status = status;
        }
        return Some(index);
    }
    debug!(master_key = ?parts.master(), ?origin, "Archiving a cross-signing identity");
    archive.entries.push(Entry {
        identity: identity.pickle().await,
        kept: now(db),
        last_active: None,
        origin,
        status: status.unwrap_or(Status::Active),
    });
    all.push(parts);
    Some(all.len() - 1)
}

/// Makes the identity with the master key `master` the active one: each of
/// its entries is active and in use now, and every other active entry is
/// retired `by`. An open attempt for it is established; with `served_tuple`,
/// as when an answer served exactly an attempt's keys (`decide()`), also an
/// attempt closed without anything newer showing, whose debt the caller
/// writes in the same save. An attempt that ended for other keys is
/// disqualified: an identity came after it.
fn activate(
    db: &CryptoStoreWrapper,
    archive: &mut Archive,
    all: &[Parts],
    master: &str,
    by: RetiredBy,
    served_tuple: bool,
) {
    let now = now(db);
    for (entry, parts) in archive.entries.iter_mut().zip(all) {
        if parts.master() == Some(master) {
            entry.status = Status::Active;
            entry.last_active = Some(now);
        } else if entry.status == Status::Active {
            entry.status = Status::Retired { by };
        }
    }
    if let Some(attempt) = archive.attempt.as_mut()
        && attempt.expected.master() == Some(master)
        && (attempt.state == AttemptState::Dispatched
            || (served_tuple && put_in_use_when_served(attempt.state)))
    {
        info!(generation = attempt.generation, "The reset's identity is established");
        attempt.state = AttemptState::Activated;
    }
    disqualify_ended(archive, Some(master));
}

/// An identity other than an ended attempt's, with the master key
/// `established`, was established after it (served while in use, imported,
/// recovered or verified): the attempt is closed for good, as in conflict,
/// so that an answer serving its keys later, probably outdated, does not put
/// them back in use. Only a verification does. An open attempt stays as it
/// is: its upload may still reach the homeserver after an answer that
/// serves what was there before.
fn disqualify_ended(archive: &mut Archive, established: Option<&str>) {
    if let Some(attempt) = archive.attempt.as_mut()
        && attempt.state != AttemptState::Dispatched
        && put_in_use_when_served(attempt.state)
        && attempt.expected.master() != established
    {
        info!(generation = attempt.generation, "Another identity came after the ended attempt");
        attempt.state = AttemptState::Ended { why: Ended::Conflict };
    }
}

/// Whether an attempt in `state` is put in use by an answer that serves
/// exactly its keys: while it is open, and also once it is closed when
/// nothing showed that another identity came after it: it expired, the user
/// cancelled it, or its upload was refused. The device holds every private
/// key of the identity the homeserver serves, which this device made. Not
/// once an answer served another identity after it (`Conflict`), nor once a
/// newer attempt of this device replaced it (`Superseded`): the answer that
/// serves it again is then probably outdated.
fn put_in_use_when_served(state: AttemptState) -> bool {
    matches!(
        state,
        AttemptState::Dispatched
            | AttemptState::Ended { why: Ended::Expired | Ended::Cancelled | Ended::Refused }
    )
}

/// Closes the open attempt for `why`.
fn close(archive: &mut Archive, why: Ended) {
    if let Some(attempt) = archive.attempt.as_mut()
        && attempt.state == AttemptState::Dispatched
    {
        info!(generation = attempt.generation, ?why, "The reset attempt is closed");
        attempt.state = AttemptState::Ended { why };
    }
}

/// Closes the open attempt if it went out more than [`MAX_AGE`] ago.
fn expire(db: &CryptoStoreWrapper, archive: &mut Archive) {
    let oldest = now(db).saturating_sub(MAX_AGE.as_millis() as u64);
    if archive.attempt.as_ref().is_some_and(|attempt| {
        attempt.state == AttemptState::Dispatched && attempt.dispatched < oldest
    }) {
        close(archive, Ended::Expired);
    }
}

/// Records an attempt to upload `identity`, the keys of a new reset or
/// setup, before the upload goes out: a newer attempt closes the one before,
/// and the identity the homeserver serves now, `served_master`, is noted as
/// superseded by this device's own reset. Another upload of the open
/// attempt's own keys is the same attempt. Returns the attempt's number.
///
/// `continuing` is the number an earlier upload of the same keys got, as
/// each answer to the homeserver's question sends them again: they go out
/// again only while that attempt is open. None then, once it was closed:
/// cancelled, refused, superseded, in conflict or expired; its keys are not
/// recorded again as a new attempt, and are not to be uploaded.
pub(crate) async fn begin_attempt(
    store: &Store,
    identity: &PrivateCrossSigningIdentity,
    served_master: Option<String>,
    continuing: Option<u64>,
    tag: Option<u64>,
) -> Result<Option<u64>, CryptoStoreError> {
    let parts = Parts::of(identity).await;
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    let mut all = parts_of(&archive).await;

    let before = archive.attempt.as_ref().map(|attempt| attempt.state);
    expire(&wrapper, &mut archive);
    let open = archive.attempt.as_ref().filter(|attempt| {
        attempt.state == AttemptState::Dispatched && attempt.expected == parts
    });
    if let Some(generation) = continuing {
        let open = open.is_some_and(|attempt| attempt.generation == generation);
        if !open {
            info!(generation, "The reset attempt was closed, not uploading its keys again");
            if archive.attempt.as_ref().map(|attempt| attempt.state) != before {
                save(&wrapper, &archive).await?;
            }
            return Ok(None);
        }
        return Ok(Some(generation));
    }
    if let Some(attempt) = open {
        return Ok(Some(attempt.generation));
    }
    close(&mut archive, Ended::Superseded);
    archive.generation += 1;
    let generation = archive.generation;
    wrapper.begin_reset_epoch();
    if let Some(served) = served_master
        && Some(served.as_str()) != parts.master()
        && !archive.superseded.contains(&served)
    {
        archive.superseded.push(served);
    }
    let origin = Origin::OwnAttempt { reset: generation };
    if let Some(index) =
        upsert(&wrapper, &mut archive, &mut all, identity, origin, Some(Status::Pending)).await
    {
        archive.entries[index].origin = origin;
    }
    archive.attempt = Some(Attempt {
        generation,
        user_id: wrapper.user_id().to_owned(),
        device_id: wrapper.device_id().to_owned(),
        expected: parts,
        dispatched: now(&wrapper),
        state: AttemptState::Dispatched,
        tag,
    });
    info!(generation, "Recorded a reset attempt before its upload");
    save(&wrapper, &archive).await?;
    Ok(Some(generation))
}

/// The keys of the open attempt and its number, to upload again: a setup
/// asked for the homeserver's question goes on with the keys whose upload
/// may have gone out, rather than making new ones. The number binds the
/// upload to this attempt: once it is closed, by the user giving up or by
/// anything else, its keys are not recorded again as a new attempt, see
/// [`begin_attempt()`]. None if no attempt is open, or its keys cannot be
/// read.
pub(crate) async fn open_attempt_identity(
    store: &Store,
) -> Result<Option<(PrivateCrossSigningIdentity, u64)>, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    let before = archive.attempt.as_ref().map(|attempt| attempt.state);
    expire(&wrapper, &mut archive);
    if archive.attempt.as_ref().map(|attempt| attempt.state) != before {
        save(&wrapper, &archive).await?;
    }
    let Some(attempt) =
        archive.attempt.as_ref().filter(|attempt| attempt.state == AttemptState::Dispatched)
    else {
        return Ok(None);
    };
    let all = parts_of(&archive).await;
    let own = Origin::OwnAttempt { reset: attempt.generation };
    Ok(archive
        .entries
        .iter()
        .zip(&all)
        .find(|(entry, parts)| entry.origin == own && **parts == attempt.expected)
        .and_then(|(entry, _)| read(entry))
        .map(|identity| (identity, attempt.generation)))
}

/// Closes the open attempt whose keys have the master key `master` for
/// `why`: its keys stay archived, and only a verification puts them in use.
pub(crate) async fn end_attempt(
    store: &Store,
    master: &str,
    why: Ended,
) -> Result<(), CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    if archive.attempt.as_ref().is_some_and(|attempt| {
        attempt.state == AttemptState::Dispatched && attempt.expected.master() == Some(master)
    }) {
        close(&mut archive, why);
        save(&wrapper, &archive).await?;
    }
    Ok(())
}

/// The upload of the open attempt with the master key `master` was answered
/// with success: if the attempt is still open, its identity is the active
/// one, and the `installed` identity, which it replaces, is archived as
/// retired by this device's own reset. Says whether it was open: an attempt
/// closed before the answer came, by a cancellation, a conflict or its age,
/// puts nothing in use, and only a verification does.
///
/// The caller holds the private identity's lock, and installs the attempt's
/// keys only if this says so.
pub(crate) async fn complete(
    store: &Store,
    installed: &PrivateCrossSigningIdentity,
    master: &str,
) -> Result<bool, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    expire(&wrapper, &mut archive);
    let open = archive.attempt.as_ref().is_some_and(|attempt| {
        attempt.state == AttemptState::Dispatched && attempt.expected.master() == Some(master)
    });
    if open {
        let mut all = parts_of(&archive).await;
        let replaced = Parts::of(installed).await;
        if replaced.count() > 0 && replaced.master() != Some(master) {
            let retired = Some(Status::Retired { by: RetiredBy::OwnReset });
            upsert(&wrapper, &mut archive, &mut all, installed, Origin::Installed, retired).await;
        }
        activate(&wrapper, &mut archive, &all, master, RetiredBy::OwnReset, false);
        // This device's signature by it is owed from the same write on.
        if !archive.owed.iter().any(|owed| owed == master) {
            archive.owed.push(master.to_owned());
        }
    } else {
        info!(master_key = master, "An upload was answered after its attempt was closed");
    }
    save(&wrapper, &archive).await?;
    Ok(open)
}

/// Archives the installed `identity` as in use, before an upload of it goes
/// out, unless it is archived already.
pub(crate) async fn keep_installed(
    store: &Store,
    identity: &PrivateCrossSigningIdentity,
) -> Result<(), CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    let mut all = parts_of(&archive).await;
    let before = archive.entries.len();
    upsert(&wrapper, &mut archive, &mut all, identity, Origin::Installed, None).await;
    if archive.entries.len() != before {
        save(&wrapper, &archive).await?;
    }
    Ok(())
}

/// Archives `identity` as retired by another one, for the tests of its
/// reactivation.
#[cfg(test)]
pub(crate) async fn keep_retired(db: &CryptoStoreWrapper, identity: &PrivateCrossSigningIdentity) {
    let _lock = db.lock_kept_identities().await;
    let mut archive = load(db).await.unwrap();
    let mut all = parts_of(&archive).await;
    let retired = Some(Status::Retired { by: RetiredBy::OtherIdentity });
    upsert(db, &mut archive, &mut all, identity, Origin::Installed, retired).await;
    save(db, &archive).await.unwrap();
}

/// Archives the installed `identity` before keys imported from recovery,
/// another device or a login are written over it, retired by the import,
/// unless it holds only keys of the `served` identity, which the import
/// completes.
pub(crate) async fn before_import(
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
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    let mut all = parts_of(&archive).await;
    let retired = Some(Status::Retired { by: RetiredBy::Import });
    upsert(&wrapper, &mut archive, &mut all, identity, Origin::Installed, retired).await;
    save(&wrapper, &archive).await
}

/// Whether the archive holds a readable private master key `master`,
/// unpadded base64: this device made the identity, recovered it or was given
/// its keys, see `OlmMachine::migration_own_trust_needs_proof()`.
pub(crate) async fn holds_master(
    wrapper: &CryptoStoreWrapper,
    master: &str,
) -> Result<bool, CryptoStoreError> {
    let _lock = wrapper.lock_kept_identities().await;
    let archive = load(wrapper).await?;
    Ok(parts_of(&archive).await.iter().any(|parts| parts.master() == Some(master)))
}

/// Keys were imported, from recovery, another device after a verification,
/// or at login, which is evidence of a verification: the installed
/// `identity` is the active one, and every other is retired by the import.
pub(crate) async fn imported(
    store: &Store,
    identity: &PrivateCrossSigningIdentity,
) -> Result<(), CryptoStoreError> {
    let parts = Parts::of(identity).await;
    let Some(master) = parts.master().map(ToOwned::to_owned) else { return Ok(()) };
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    let mut all = parts_of(&archive).await;
    let active = Some(Status::Active);
    upsert(&wrapper, &mut archive, &mut all, identity, Origin::Installed, active).await;
    activate(&wrapper, &mut archive, &all, &master, RetiredBy::Import, false);
    save(&wrapper, &archive).await
}

/// The keys the archive puts in use for the identity with the master key
/// `master`, which a finished verification of this device's own identity
/// vouched for: the entry with the most of its keys becomes the active one.
/// None if no entry has keys of it.
pub(crate) async fn reactivate(
    wrapper: &CryptoStoreWrapper,
    served: &OwnUserIdentityData,
) -> Result<Option<PrivateCrossSigningIdentity>, CryptoStoreError> {
    let served = Parts::served(served);
    let Some(master) = served.master().map(ToOwned::to_owned) else { return Ok(None) };
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(wrapper).await?;
    let all = parts_of(&archive).await;
    let Some(best) = best(&archive, &all, &served, |_| true) else { return Ok(None) };
    let Some(identity) = read(&archive.entries[best]) else { return Ok(None) };
    info!(master_key = master, "A verification vouched for archived keys, putting them in use");
    activate(wrapper, &mut archive, &all, &master, RetiredBy::OtherIdentity, false);
    save(wrapper, &archive).await?;
    Ok(Some(identity))
}

/// The index of the readable entry with the most keys of `served` among
/// those `eligible`, the latest archived among those with as many.
fn best(
    archive: &Archive,
    all: &[Parts],
    served: &Parts,
    eligible: impl Fn(&Entry) -> bool,
) -> Option<usize> {
    archive
        .entries
        .iter()
        .zip(all)
        .enumerate()
        .filter(|(_, (entry, parts))| parts.serve(served) && eligible(entry))
        .max_by_key(|(_, (entry, parts))| (parts.count(), entry.kept))
        .map(|(index, _)| index)
}

/// Decides what an answer that serves `served` does to the `installed`
/// identity, and archives what it sets aside first, see the rules above.
pub(crate) async fn decide(
    store: &Store,
    served: &OwnUserIdentityData,
    installed: &PrivateCrossSigningIdentity,
) -> Result<Decision, CryptoStoreError> {
    let served = Parts::served(served);
    let a = Parts::of(installed).await;
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    let mut all = parts_of(&archive).await;
    expire(&wrapper, &mut archive);
    let now = now(&wrapper);
    let oldest = now.saturating_sub(MAX_AGE.as_millis() as u64);
    let a_serves = a.count() > 0 && a.serve(&served);

    // The attempt's keys are served, while it is open or after it closed
    // without anything newer showing: they are established.
    let attempt = archive.attempt.clone().filter(|attempt| {
        put_in_use_when_served(attempt.state) && attempt.expected == served
    });
    if let Some(attempt) = attempt {
        let master = attempt.expected.master().unwrap_or_default().to_owned();
        let own = |entry: &Entry| entry.origin == Origin::OwnAttempt { reset: attempt.generation };
        let in_use = if a_serves { a.count() } else { 0 };
        let found = best(&archive, &all, &served, own)
            .filter(|index| all[*index].count() > in_use)
            .and_then(|index| read(&archive.entries[index]));
        let decision = match found {
            Some(identity) => {
                if a.count() > 0 && !a_serves {
                    let retired = Some(Status::Retired { by: RetiredBy::OwnReset });
                    upsert(&wrapper, &mut archive, &mut all, installed, Origin::Installed, retired)
                        .await;
                }
                // Owed with the activation, in the same write.
                if !archive.owed.contains(&master) {
                    archive.owed.push(master.clone());
                }
                Decision::Install { identity, owe: true }
            }
            None if a_serves => Decision::Keep,
            None => Decision::Clear,
        };
        // The served tuple and its debt, in this one save.
        let served_tuple = matches!(decision, Decision::Install { .. });
        activate(&wrapper, &mut archive, &all, &master, RetiredBy::OwnReset, served_tuple);
        save(&wrapper, &archive).await?;
        return Ok(decision);
    }

    // The installed keys serve it, but the archive retired them, as when the
    // app stopped after an answer retired them and before they were cleared:
    // they are cleared now, and only a verification puts them back in use.
    let retired = |status: Status| matches!(status, Status::Retired { .. });
    let of_a: Vec<Status> = archive
        .entries
        .iter()
        .zip(&all)
        .filter(|(_, parts)| a.count() > 0 && parts.master() == a.master())
        .map(|(entry, _)| entry.status)
        .collect();
    if a_serves && !of_a.is_empty() && of_a.iter().all(|status| retired(*status)) {
        info!("The installed keys were retired, clearing them");
        return Ok(Decision::Uninstall);
    }

    // The installed keys serve it: they stay, unless an active entry holds
    // more of its keys.
    if a_serves {
        let active = |entry: &Entry| entry.status == Status::Active;
        let fuller = best(&archive, &all, &served, active)
            .filter(|index| all[*index].count() > a.count())
            .and_then(|index| read(&archive.entries[index]));
        for (entry, parts) in archive.entries.iter_mut().zip(&all) {
            if parts.master() == a.master() && entry.status == Status::Active {
                entry.last_active = Some(now);
            }
        }
        // The identity this device's own reset replaced, served again, says
        // nothing of the attempt's outcome; another one established does.
        if !served.master().is_some_and(|master| archive.superseded.iter().any(|s| s == master)) {
            disqualify_ended(&mut archive, served.master());
        }
        save(&wrapper, &archive).await?;
        return Ok(match fuller {
            Some(identity) => Decision::Install { identity, owe: false },
            None => Decision::Keep,
        });
    }

    // An identity this device's own reset superseded: probably an outdated
    // answer. The installed keys are set aside as they are.
    if served.master().is_some_and(|master| archive.superseded.iter().any(|s| s == master)) {
        if a.count() > 0 {
            upsert(&wrapper, &mut archive, &mut all, installed, Origin::Installed, None).await;
        }
        save(&wrapper, &archive).await?;
        info!("An answer serves an identity our own reset replaced, setting ours aside");
        return Ok(Decision::Clear);
    }

    // An active identity an outdated answer set aside, in use recently.
    let recent = |entry: &Entry| {
        entry.status == Status::Active && entry.last_active.unwrap_or(entry.kept) >= oldest
    };
    if let Some(index) = best(&archive, &all, &served, recent)
        && let Some(identity) = read(&archive.entries[index])
    {
        if a.count() > 0 {
            let retired = Some(Status::Retired { by: RetiredBy::OtherIdentity });
            upsert(&wrapper, &mut archive, &mut all, installed, Origin::Installed, retired).await;
        }
        archive.entries[index].last_active = Some(now);
        save(&wrapper, &archive).await?;
        info!("An answer serves our identity again, putting its keys back in use");
        return Ok(Decision::Install { identity, owe: false });
    }

    // Another identity: what is installed is retired, unless it is the open
    // attempt's, and the attempt is closed. So is every active identity an
    // outdated answer set aside: it was in use until this identity replaced
    // it, and only a verification puts it back. An active identity that is
    // the one served stays active: age only ended its automatic use.
    if a.count() > 0 {
        let of_attempt = archive.attempt.as_ref().is_some_and(|attempt| {
            attempt.state == AttemptState::Dispatched && attempt.expected == a
        });
        let status = (!of_attempt).then_some(Status::Retired { by: RetiredBy::OtherIdentity });
        upsert(&wrapper, &mut archive, &mut all, installed, Origin::Installed, status).await;
    }
    for (entry, parts) in archive.entries.iter_mut().zip(&all) {
        if entry.status == Status::Active && parts.master() != served.master() {
            entry.status = Status::Retired { by: RetiredBy::OtherIdentity };
        }
    }
    close(&mut archive, Ended::Conflict);
    disqualify_ended(&mut archive, served.master());
    save(&wrapper, &archive).await?;
    Ok(Decision::Clear)
}

/// Erases every entry but those of the active identity, with the master key
/// `active`: the user kept the new recovery key of a reset, whose secret
/// storage was just read back. The record of superseded identities goes too.
pub(crate) async fn retire_others(store: &Store, active: &str) -> Result<(), CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    let all = parts_of(&archive).await;
    let before = archive.entries.len();
    let mut index = 0;
    archive.entries.retain(|_| {
        let keep = all[index].master() == Some(active);
        index += 1;
        keep
    });
    archive.superseded.clear();
    info!(erased = before - archive.entries.len(), "Erasing the identities a reset replaced");
    save(&wrapper, &archive).await
}

/// Erases the entries, other than active ones, whose every private key is
/// one of `read_back`, the keys read back from secret storage: a recoverable
/// copy of them exists. An entry with a key that was not read back, as a copy
/// with another subkey of the same identity, stays.
pub(crate) async fn forget_recoverable(
    store: &Store,
    read_back: &PrivateCrossSigningIdentity,
) -> Result<(), CryptoStoreError> {
    let read_back = Parts::of(read_back).await;
    if read_back.master().is_none() {
        return Ok(());
    }
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    let all = parts_of(&archive).await;
    let before = archive.entries.len();
    let mut index = 0;
    archive.entries.retain(|entry| {
        let keep = !all[index].serve(&read_back) || entry.status == Status::Active;
        index += 1;
        keep
    });
    if archive.entries.len() != before {
        save(&wrapper, &archive).await?;
    }
    Ok(())
}

/// Whether the identity with the master key `master` is archived.
pub(crate) async fn contains(store: &Store, master: &str) -> Result<bool, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let archive = load(&wrapper).await?;
    Ok(parts_of(&archive).await.iter().any(|parts| parts.master() == Some(master)))
}

/// Whether an answer may put archived keys in use: an attempt is open, or
/// an active identity other than the installed one, with the master key
/// `installed`, is set aside.
pub(crate) async fn awaiting(
    store: &Store,
    installed: Option<&str>,
) -> Result<bool, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let archive = load(&wrapper).await?;
    // An open attempt, or a closed one whose keys an answer would still put
    // in use and are not in use yet.
    let open = archive.attempt.as_ref().is_some_and(|attempt| {
        attempt.state == AttemptState::Dispatched
            || (put_in_use_when_served(attempt.state) && attempt.expected.master() != installed)
    });
    let all = parts_of(&archive).await;
    let set_aside = archive
        .entries
        .iter()
        .zip(&all)
        .any(|(entry, parts)| entry.status == Status::Active && parts.master() != installed);
    Ok(open || set_aside)
}

/// The latest attempt and where it stands.
pub(crate) async fn state(store: &Store) -> Result<ArchiveState, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    expire(&wrapper, &mut archive);
    let active = archive.entries.iter().any(|entry| entry.status == Status::Active);
    let replaced = archive
        .entries
        .iter()
        .any(|entry| entry.status == Status::Retired { by: RetiredBy::OtherIdentity });
    Ok(ArchiveState {
        attempt: archive.attempt.as_ref().map(|attempt| attempt.state),
        generation: archive.generation,
        attempt_master: archive
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.expected.master().map(ToOwned::to_owned)),
        replaced: replaced && !active,
        attempt_tag: archive.attempt.as_ref().and_then(|attempt| attempt.tag),
    })
}

/// Closes the open attempt as cancelled by the user: with `tag`, only one
/// that its caller began with that tag, otherwise whichever is open. Its keys
/// stay archived; an answer that serves them later still puts them in use,
/// see [`put_in_use_when_served()`].
pub(crate) async fn cancel_attempt(
    store: &Store,
    tag: Option<u64>,
    why: Ended,
) -> Result<(), CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    if archive.attempt.as_ref().is_some_and(|attempt| {
        attempt.state == AttemptState::Dispatched && (tag.is_none() || attempt.tag == tag)
    }) {
        close(&mut archive, why);
        save(&wrapper, &archive).await?;
    }
    Ok(())
}

/// The status of each archived identity, by master key, for tests.
#[cfg(any(test, feature = "testing"))]
pub(crate) async fn statuses(store: &Store) -> Result<Vec<(String, Status)>, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let archive = load(&wrapper).await?;
    let all = parts_of(&archive).await;
    Ok(archive
        .entries
        .iter()
        .zip(&all)
        .filter_map(|(entry, parts)| Some((parts.master()?.to_owned(), entry.status)))
        .collect())
}

/// Note that the identity with the master key `master_key` owes this
/// device's signature to the homeserver, see
/// `OlmMachine::owed_reset_signatures()`.
pub(crate) async fn owe_signatures(
    store: &Store,
    master_key: &str,
) -> Result<(), CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    if !archive.owed.iter().any(|owed| owed == master_key) {
        archive.owed.push(master_key.to_owned());
        save(&wrapper, &archive).await?;
    }
    Ok(())
}

/// Like [`owe_signatures()`], for a signature the homeserver had and lost:
/// not again within [`LOST_SIGNATURE_AGAIN`]. Says whether it was noted.
pub(crate) async fn owe_lost_signature(
    store: &Store,
    master_key: &str,
) -> Result<bool, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    let now = now(&wrapper);
    // A time ahead of now is of a clock that was set back since.
    let lately = archive
        .lost_signature
        .is_some_and(|last| last <= now && now - last < LOST_SIGNATURE_AGAIN.as_millis() as u64);
    if lately || archive.owed.iter().any(|owed| owed == master_key) {
        return Ok(false);
    }
    archive.lost_signature = Some(now);
    archive.owed.push(master_key.to_owned());
    save(&wrapper, &archive).await?;
    Ok(true)
}

/// The master keys of the identities whose signature of this device is
/// owed, see [`Archive::owed`].
pub(crate) async fn owed(store: &Store) -> Result<Vec<String>, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    Ok(load(&wrapper).await?.owed)
}

/// Note that the signatures the identity with the master key `master_key`
/// owed are settled: its debt alone is removed, under the archive's lock,
/// and one noted for another identity stays.
pub(crate) async fn signatures_paid(
    store: &Store,
    master_key: &str,
) -> Result<(), CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let mut archive = load(&wrapper).await?;
    let before = archive.owed.len();
    archive.owed.retain(|owed| owed != master_key);
    if archive.owed.len() != before {
        save(&wrapper, &archive).await?;
    }
    Ok(())
}

/// Keeps signatures of the account's own keys to send, see
/// [`Archive::pending`]. Returns their number, for
/// [`unqueue_signatures()`].
pub(crate) async fn queue_signatures(
    db: &CryptoStoreWrapper,
    signed_keys: serde_json::Value,
) -> Result<u64, CryptoStoreError> {
    let _lock = db.lock_kept_identities().await;
    let mut archive = load(db).await?;
    archive.pending_id += 1;
    let id = archive.pending_id;
    archive.pending.push(PendingSignatures { id, signed_keys, failures: 0 });
    save(db, &archive).await?;
    Ok(id)
}

/// Removes the signatures with the number `id`: they went out, or are not to.
pub(crate) async fn unqueue_signatures(
    db: &CryptoStoreWrapper,
    id: u64,
) -> Result<(), CryptoStoreError> {
    let _lock = db.lock_kept_identities().await;
    let mut archive = load(db).await?;
    let before = archive.pending.len();
    archive.pending.retain(|pending| pending.id != id);
    if archive.pending.len() != before {
        save(db, &archive).await?;
    }
    Ok(())
}

/// How many times in a row the homeserver may answer queued signatures with
/// a failure before they are given up.
const MAX_SIGNATURE_FAILURES: u32 = 5;

/// Notes that the homeserver answered the signatures with the number `id`
/// with a failure; they are given up after [`MAX_SIGNATURE_FAILURES`].
/// Says whether they were.
pub(crate) async fn signatures_failed(
    db: &CryptoStoreWrapper,
    id: u64,
) -> Result<bool, CryptoStoreError> {
    let _lock = db.lock_kept_identities().await;
    let mut archive = load(db).await?;
    let mut given_up = false;
    if let Some(pending) = archive.pending.iter_mut().find(|pending| pending.id == id) {
        pending.failures += 1;
        given_up = pending.failures >= MAX_SIGNATURE_FAILURES;
    }
    if given_up {
        archive.pending.retain(|pending| pending.id != id);
    }
    save(db, &archive).await?;
    Ok(given_up)
}

/// The signatures waiting to go out, by number, oldest first.
pub(crate) async fn queued_signatures(
    db: &CryptoStoreWrapper,
) -> Result<Vec<(u64, serde_json::Value)>, CryptoStoreError> {
    let _lock = db.lock_kept_identities().await;
    let archive = load(db).await?;
    Ok(archive.pending.into_iter().map(|pending| (pending.id, pending.signed_keys)).collect())
}

/// Whether one of `keys`, unpadded base64, belongs to an identity the
/// archive has as active: one an outdated answer may have set aside, which
/// can be put back in use.
pub(crate) async fn held_by_active(
    store: &Store,
    keys: &[String],
) -> Result<bool, CryptoStoreError> {
    let wrapper = store.crypto_store();
    let _lock = wrapper.lock_kept_identities().await;
    let archive = load(&wrapper).await?;
    let all = parts_of(&archive).await;
    Ok(archive.entries.iter().zip(&all).any(|(entry, parts)| {
        entry.status == Status::Active && keys.iter().any(|key| parts.holds_served(None, key))
    }))
}

#[cfg(test)]
mod tests {
    use matrix_sdk_test::async_test;
    use ruma::{device_id, events::secret::request::SecretName, user_id};

    use super::{
        Decision, Parts, RetiredBy, Status, begin_attempt, decide, forget_recoverable, imported,
        statuses,
    };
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

    async fn master(identity: &PrivateCrossSigningIdentity) -> String {
        Parts::of(identity).await.master().unwrap().to_owned()
    }

    /// Served, an identity is put in use only as the open attempt's or the
    /// active one; any other archived identity stays out of use.
    #[async_test]
    async fn test_only_the_open_attempt_or_the_active_identity_is_put_in_use() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        let old = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        let new = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        let empty = PrivateCrossSigningIdentity::empty(machine.user_id());
        imported(store, &old).await.unwrap();
        begin_attempt(store, &new, Some(master(&old).await), None, None).await.unwrap();
        let served_new = new.to_public_identity().await.unwrap();
        let served_old = old.to_public_identity().await.unwrap();

        // The old identity is served while the attempt is open: it stays.
        assert!(matches!(decide(store, &served_old, &old).await.unwrap(), Decision::Keep));
        // The attempt's keys are served: they are put in use, once.
        let Decision::Install { identity, owe } =
            decide(store, &served_new, &old).await.unwrap()
        else {
            panic!("the attempt's keys are put in use");
        };
        assert!(owe);
        assert_eq!(master(&identity).await, master(&new).await);
        // An outdated answer: the new keys are set aside, the old ones stay
        // out of use, and the next answer puts the new ones back.
        assert!(matches!(decide(store, &served_old, &new).await.unwrap(), Decision::Clear));
        assert!(matches!(
            decide(store, &served_new, &empty).await.unwrap(),
            Decision::Install { owe: false, .. }
        ));
        let statuses = statuses(store).await.unwrap();
        assert!(statuses.contains(&(master(&new).await, Status::Active)), "{statuses:?}");
        assert!(
            statuses
                .contains(&(master(&old).await, Status::Retired { by: RetiredBy::OwnReset })),
            "{statuses:?}"
        );

        // Another identity: ours is retired, and an archived one that is not
        // active is never put in use by being served.
        let other = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        let served_other = other.to_public_identity().await.unwrap();
        assert!(matches!(decide(store, &served_other, &new).await.unwrap(), Decision::Clear));
        assert!(matches!(decide(store, &served_new, &empty).await.unwrap(), Decision::Clear));
    }

    /// The answer to one identity's owed signatures settles that identity's
    /// debt only: a debt noted for another identity meanwhile stays.
    #[async_test]
    async fn test_only_the_identity_whose_signatures_went_out_is_settled() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        super::owe_signatures(store, "first").await.unwrap();
        super::owe_signatures(store, "second").await.unwrap();

        super::signatures_paid(store, "first").await.unwrap();
        assert_eq!(super::owed(store).await.unwrap(), ["second"]);
        super::signatures_paid(store, "second").await.unwrap();
        assert!(super::owed(store).await.unwrap().is_empty());
    }

    /// The debt an earlier version noted apart is moved into the archive,
    /// once, and the value it was in goes.
    #[async_test]
    async fn test_an_earlier_debt_is_moved_in() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        store.set_custom_value(super::SIGNATURES_OWED, b"earlier".to_vec()).await.unwrap();
        assert_eq!(super::owed(store).await.unwrap(), ["earlier"]);
        assert_eq!(store.get_custom_value(super::SIGNATURES_OWED).await.unwrap(), None);
        assert_eq!(super::owed(store).await.unwrap(), ["earlier"]);
    }

    /// An attempt whose upload was answered with success is active and owes
    /// this device's signature from the same write of the archive on: a stop
    /// right after it cannot leave the identity in use without the debt.
    #[async_test]
    async fn test_activation_and_its_debt_are_one_write() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        let new = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        let empty = PrivateCrossSigningIdentity::empty(machine.user_id());
        begin_attempt(store, &new, None, None, None).await.unwrap();

        assert!(super::complete(store, &empty, &master(&new).await).await.unwrap());
        assert_eq!(super::owed(store).await.unwrap(), [master(&new).await]);
    }

    /// Cancelling the attempt a caller began with its tag closes that one
    /// only: an attempt anything else began stays open.
    #[async_test]
    async fn test_a_tagged_cancel_closes_its_own_attempt_only() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        let new = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        begin_attempt(store, &new, None, None, Some(7)).await.unwrap();

        super::cancel_attempt(store, Some(8), super::Ended::Cancelled).await.unwrap();
        let state = super::state(store).await.unwrap();
        assert_eq!(state.attempt, Some(super::AttemptState::Dispatched));
        assert_eq!(state.attempt_tag, Some(7));

        super::cancel_attempt(store, Some(7), super::Ended::Cancelled).await.unwrap();
        assert_eq!(
            super::state(store).await.unwrap().attempt,
            Some(super::AttemptState::Ended { why: super::Ended::Cancelled })
        );
    }

    /// An attempt closed without anything newer showing (cancelled, refused,
    /// expired) is put in use when an answer serves exactly its keys: the
    /// device holds every key of the identity the homeserver serves. One an
    /// answer of another identity closed is not.
    #[async_test]
    async fn test_a_closed_attempt_whose_keys_are_served_is_put_in_use() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        let empty = PrivateCrossSigningIdentity::empty(machine.user_id());
        for why in [super::Ended::Cancelled, super::Ended::Refused, super::Ended::Expired] {
            let new = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
            begin_attempt(store, &new, None, None, None).await.unwrap();
            super::end_attempt(store, &master(&new).await, why).await.unwrap();
            let served = new.to_public_identity().await.unwrap();
            assert!(
                matches!(
                    decide(store, &served, &empty).await.unwrap(),
                    Decision::Install { owe: true, .. }
                ),
                "{why:?}"
            );
            assert_eq!(
                super::state(store).await.unwrap().attempt,
                Some(super::AttemptState::Activated)
            );
        }

        let new = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        begin_attempt(store, &new, None, None, None).await.unwrap();
        super::end_attempt(store, &master(&new).await, super::Ended::Conflict).await.unwrap();
        let served = new.to_public_identity().await.unwrap();
        assert!(!matches!(decide(store, &served, &empty).await.unwrap(), Decision::Install { .. }));
    }

    /// An attempt that ended (cancelled here) while another identity was
    /// then established, served and in use or imported, is no longer put in
    /// use by an answer that serves its keys later: such an answer is
    /// probably outdated, and only a verification puts them in use. The
    /// identity this device's own reset replaced, served again, changes
    /// nothing of that attempt.
    #[async_test]
    async fn test_an_identity_after_an_ended_attempt_disqualifies_it() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        let empty = PrivateCrossSigningIdentity::empty(machine.user_id());
        let old = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        imported(store, &old).await.unwrap();

        // Served and in use: the predecessor served again changes nothing,
        // another identity established does.
        let x = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        begin_attempt(store, &x, Some(master(&old).await), None, None).await.unwrap();
        super::cancel_attempt(store, None, super::Ended::Cancelled).await.unwrap();
        let served_old = old.to_public_identity().await.unwrap();
        assert!(matches!(decide(store, &served_old, &old).await.unwrap(), Decision::Keep));
        let cancelled = Some(super::AttemptState::Ended { why: super::Ended::Cancelled });
        assert_eq!(super::state(store).await.unwrap().attempt, cancelled);
        let y = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        imported(store, &y).await.unwrap();
        let served_x = x.to_public_identity().await.unwrap();
        assert!(!matches!(decide(store, &served_x, &y).await.unwrap(), Decision::Install { .. }));

        // An identity of another device served while ours was in use.
        let z = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        begin_attempt(store, &z, None, None, None).await.unwrap();
        super::cancel_attempt(store, None, super::Ended::Cancelled).await.unwrap();
        let other = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        let served_other = other.to_public_identity().await.unwrap();
        decide(store, &served_other, &y).await.unwrap();
        let served_z = z.to_public_identity().await.unwrap();
        assert!(!matches!(decide(store, &served_z, &empty).await.unwrap(), Decision::Install { .. }));
    }

    /// Keys of a closed attempt imported, as from recovery or another device,
    /// put the identity in use as an import does, but do not mark the attempt
    /// as established by the homeserver: only an answer that serves exactly
    /// its keys does, with this device's signature owed in the same write.
    #[async_test]
    async fn test_an_import_does_not_establish_a_closed_attempt() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        let x = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        begin_attempt(store, &x, None, None, None).await.unwrap();
        super::cancel_attempt(store, None, super::Ended::Cancelled).await.unwrap();
        imported(store, &x).await.unwrap();
        assert_eq!(
            super::state(store).await.unwrap().attempt,
            Some(super::AttemptState::Ended { why: super::Ended::Cancelled })
        );
        assert!(super::owed(store).await.unwrap().is_empty());
    }

    /// The keys of an open attempt go out again only as that attempt: one
    /// closed between reading them and recording their upload, as when the
    /// user gives up on it meanwhile, is not opened again as a new attempt,
    /// and nothing is to be uploaded.
    #[async_test]
    async fn test_an_attempt_closed_before_its_keys_go_out_again_stays_closed() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let (first, _) = machine.bootstrap_cross_signing_uploading_first().await.unwrap().unwrap();
        let first = first.expect("an attempt for new keys");
        let generation = machine.identity_archive_state().await.unwrap().generation;

        let again = machine.open_attempt_handle().await.unwrap().expect("the open attempt");
        assert_eq!(again.master_key(), first.master_key());
        machine.cancel_identity_attempt().await.unwrap();

        assert_eq!(again.keep().await.unwrap(), None, "a closed attempt is not reopened");
        let state = machine.identity_archive_state().await.unwrap();
        assert_eq!(state.generation, generation);
        assert_eq!(
            state.attempt,
            Some(super::AttemptState::Ended { why: super::Ended::Cancelled })
        );
        assert!(machine.bootstrap_cross_signing_uploading_first().await.unwrap().is_some());
    }

    /// Keys the archive retired but that are still installed, as after an app
    /// that stopped between retiring and clearing them, are cleared by the
    /// next answer, also one that serves them: only a verification puts
    /// them back in use.
    #[async_test]
    async fn test_retired_keys_still_installed_are_cleared() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        let ours = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        let other = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        imported(store, &ours).await.unwrap();
        let served_ours = ours.to_public_identity().await.unwrap();
        let served_other = other.to_public_identity().await.unwrap();

        assert!(matches!(decide(store, &served_other, &ours).await.unwrap(), Decision::Clear));
        assert!(matches!(decide(store, &served_ours, &ours).await.unwrap(), Decision::Uninstall));
        let statuses = statuses(store).await.unwrap();
        assert!(
            statuses
                .contains(&(master(&ours).await, Status::Retired { by: RetiredBy::OtherIdentity })),
            "{statuses:?}"
        );
    }

    /// Only entries whose every key was read back from secret storage are
    /// erased: a copy of the same identity with another subkey stays.
    #[async_test]
    async fn test_only_entries_read_back_whole_are_forgotten() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        let full = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        let other = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        let resigned = with_keys(&full, &[SecretName::CrossSigningMasterKey]).await;
        let other_ssk = other.export_secret(&SecretName::CrossSigningSelfSigningKey).await;
        resigned.import_secrets_unchecked(None, other_ssk.as_deref(), None).await.unwrap();
        imported(store, &resigned).await.unwrap();
        imported(store, &full).await.unwrap();
        imported(store, &other).await.unwrap();
        let of_full = |statuses: &[(String, Status)], master: &str| {
            statuses.iter().filter(|(m, _)| m == master).count()
        };
        let full_master = master(&full).await;
        assert_eq!(of_full(&statuses(store).await.unwrap(), &full_master), 2);

        forget_recoverable(store, &full).await.unwrap();
        let statuses = statuses(store).await.unwrap();
        assert_eq!(of_full(&statuses, &full_master), 1, "the copy not read back stays");
        assert_eq!(statuses.len(), 2, "{statuses:?}");
    }

    /// Copies of one identity with different keys are entries of their own:
    /// the one with the most keys of the served identity is put in use.
    #[async_test]
    async fn test_copies_of_one_identity_are_kept_apart() {
        let machine = OlmMachine::new(user_id!("@alice:example.org"), device_id!("ALICE")).await;
        let store = machine.store();
        let full = PrivateCrossSigningIdentity::new(machine.user_id().to_owned());
        let served = full.to_public_identity().await.unwrap();
        let one = with_keys(
            &full,
            &[SecretName::CrossSigningMasterKey, SecretName::CrossSigningSelfSigningKey],
        )
        .await;
        imported(store, &one).await.unwrap();
        imported(store, &full).await.unwrap();
        imported(store, &one).await.unwrap();
        assert_eq!(statuses(store).await.unwrap().len(), 2, "each copy once, as it is");

        let Decision::Install { identity, .. } = decide(store, &served, &one).await.unwrap() else {
            panic!("the fuller copy is put in use");
        };
        assert_eq!(Parts::of(&identity).await, Parts::served(&served));
    }
}
