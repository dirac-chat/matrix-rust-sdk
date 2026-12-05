// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

//! Changed for Dirac: the rooms that never get plaintext from this client.
//!
//! The store keeps one record per room (`dirac.room_encryption.<room ID>`),
//! in one value, so that a room's requirement and a write of its encryption
//! that may still be on its way are kept together. A requirement is never
//! lifted: the room was created encrypted by this client, encryption was
//! turned on in it from here, or it was seen encrypted. The rooms with a
//! write of their encryption on its way are also listed apart
//! (`dirac.encryption_writes`), so that a later run finishes them.
//!
//! Records of older versions are read as what they mean now: a room expected
//! to be encrypted, or whose encryption was being turned on, must be
//! encrypted, with the write kept. The list of rooms an older version kept
//! (`dirac.expected_room_encryption`) gives each of its rooms a record, then
//! goes. The list of encrypted creations an older version kept
//! (`dirac.encrypted_creates`) names no room: it is left in the store as it
//! is, and decides nothing. Sends an older version held back for encryption
//! go back to their queue, to be decided again.

use std::collections::{BTreeMap, BTreeSet};

use matrix_sdk_base::store::QueueWedgeError;
use ruma::{
    OwnedRoomId, RoomId,
    events::{AnyInitialStateEvent, StateEventType},
    serde::Raw,
    time::Instant,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::warn;

use super::Client;
use crate::{Error, Result, StoreError};

/// Changed for Dirac: whether an event of a room creation's initial state
/// turns encryption on: an `m.room.encryption` event with the empty state key
/// (one that says none is taken as empty). One with another state key is not
/// the room's encryption.
pub fn initial_state_turns_encryption_on(event: &Raw<AnyInitialStateEvent>) -> bool {
    event.get_field::<String>("type").ok().flatten().as_deref() == Some("m.room.encryption")
        && event
            .get_field::<String>("state_key")
            .map_or(true, |key| key.unwrap_or_default().is_empty())
}

/// Changed for Dirac: why nothing went out yet to a room whose encryption is
/// not settled (see [`Error::EncryptionHeld`]).
pub use matrix_sdk_base::store::EncryptionHold;

/// Changed for Dirac: what this client keeps of one room.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Protection {
    /// Nothing goes to the room in plaintext from this client, ever.
    #[serde(default)]
    pub required: bool,
    /// A write of the room's encryption state event, with this content, that
    /// may not have reached the homeserver: finished until the homeserver has
    /// it, takes it, or refuses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Value>,
    /// The homeserver refused the last write of the room's encryption.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refused: bool,
    /// When this device first knew the room as one this account created, in
    /// milliseconds of this device's clock: where its settle time starts when
    /// the homeserver does not say how old the room is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_at: Option<u64>,
    /// The settle time of a room this account created is over.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub settled: bool,
}

impl Protection {
    /// What two records of the room say together: a requirement, a refusal
    /// and a settle time that is over stay; the earlier first sight counts.
    fn merge(self, other: Protection) -> Protection {
        Protection {
            required: self.required || other.required,
            pending: self.pending.or(other.pending),
            refused: self.refused || other.refused,
            seen_at: match (self.seen_at, other.seen_at) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
            settled: self.settled || other.settled,
        }
    }

    /// What a record this owner already read says with what the store says
    /// now: only what never goes back is taken from the store (another owner
    /// of the store, or the removal of the room, may have written it); the
    /// write on its way and its refusal are this owner's.
    fn merge_lasting(self, stored: Protection) -> Protection {
        let pending = self.pending.clone();
        let refused = self.refused;
        Protection { pending, refused, ..self.merge(Protection { pending: None, ..stored }) }
    }
}

/// A record as this version writes it.
#[derive(Serialize, Deserialize)]
struct Stored {
    v: u8,
    #[serde(flatten)]
    protection: Protection,
}

const VERSION: u8 = 2;

/// A record as older versions wrote it.
#[derive(Deserialize)]
#[serde(tag = "intent", rename_all = "snake_case")]
enum Legacy {
    Expected,
    Write { content: Value },
    Unknown,
}

/// Reads a record; whether it must be written again in this version's form.
/// One that cannot be read requires encryption: it may have said so.
fn decode(room_id: &RoomId, value: &[u8]) -> (Protection, bool) {
    if let Ok(stored) = serde_json::from_slice::<Stored>(value)
        && stored.v == VERSION
    {
        return (stored.protection, false);
    }
    let protection = match serde_json::from_slice::<Legacy>(value) {
        Ok(Legacy::Expected | Legacy::Unknown) => {
            Protection { required: true, ..Default::default() }
        }
        Ok(Legacy::Write { content }) => {
            Protection { required: true, pending: Some(content), ..Default::default() }
        }
        Err(_) => {
            warn!(%room_id, "the room's encryption record cannot be read: it is taken as encrypted");
            Protection { required: true, ..Default::default() }
        }
    };
    (protection, true)
}

#[derive(Clone, Debug)]
struct Kept {
    protection: Protection,
    /// Whether the store holds `protection`.
    stored: bool,
    /// Whether the store's record was read into memory.
    loaded: bool,
}

/// Changed for Dirac: what this client keeps of the rooms that never get
/// plaintext from it, read and changed under this one lock.
#[derive(Default)]
pub(crate) struct EncryptionGuards {
    /// Whether the records of older versions were taken over in this run.
    converted: bool,
    /// By room, its record once read, or what changed before it was read.
    rooms: BTreeMap<OwnedRoomId, Kept>,
    /// By room created by this account a moment ago, when its settle time
    /// ends on this run's clock.
    deadlines: BTreeMap<OwnedRoomId, Instant>,
    /// By room, the lock its writes of its encryption take, one at a time.
    writes: BTreeMap<OwnedRoomId, std::sync::Arc<tokio::sync::Mutex<()>>>,
}

const LEGACY_LIST_KEY: &[u8] = b"dirac.expected_room_encryption";
const LEGACY_CREATES_KEY: &[u8] = b"dirac.encrypted_creates";
/// The sends older versions held back for encryption, still to release.
const LEGACY_HELD_ROWS_KEY: &[u8] = b"dirac.encryption_held_rows";
/// The version of the takeover of older records; a device that took over
/// with an earlier one takes over again.
const CONVERTED: u8 = 3;
const WRITES_KEY: &[u8] = b"dirac.encryption_writes";
const CONVERTED_KEY: &[u8] = b"dirac.encryption_records";

fn room_key(room_id: &RoomId) -> Vec<u8> {
    matrix_sdk_base::store::room_protection_key(room_id)
}

/// Whether a queued request's error is how an older version held it back
/// for encryption: typed, or, before that, as text.
fn held_by_an_older_version(error: &QueueWedgeError) -> bool {
    match error {
        QueueWedgeError::EncryptionHeld { .. } => true,
        QueueWedgeError::GenericApiError { msg } => {
            msg.starts_with("the room's encryption is not on")
                || msg.starts_with("Held back until the room is encrypted")
        }
        _ => false,
    }
}

/// Milliseconds of this device's clock.
pub(crate) fn wall_clock_ms() -> u64 {
    ruma::MilliSecondsSinceUnixEpoch::now().get().into()
}

impl Client {
    /// Runs `f` on the guards; `None` if their lock is poisoned.
    fn with_encryption_guards<T>(&self, f: impl FnOnce(&mut EncryptionGuards) -> T) -> Option<T> {
        self.locks().encryption_guards.lock().ok().map(|mut guards| f(&mut guards))
    }

    #[cfg(test)]
    fn encryption_store_fails(&self) -> Result<()> {
        if self.locks().encryption_store_fails.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Backend("the store fails, for the test".into()).into());
        }
        Ok(())
    }

    #[cfg(not(test))]
    fn encryption_store_fails(&self) -> Result<()> {
        Ok(())
    }

    /// Changed for Dirac: takes over, once, what older versions kept of the
    /// rooms that must be encrypted, and lets the sends they held back for
    /// encryption be decided again (see the module's documentation). Called
    /// before the send queue starts; every send's decision calls it too.
    pub async fn prepare_encryption_protection(&self) -> Result<()> {
        let _store = self.locks().encryption_guards_store.lock().await;
        self.convert_encryption_records().await
    }

    /// See [`Client::prepare_encryption_protection`]; held under
    /// `ClientLocks::encryption_guards_store`. A step that fails for one
    /// room (its record or its queue cannot be read) leaves that room to be
    /// decided as its own record says, and the takeover to be done again at
    /// the next start; it never holds another room.
    async fn convert_encryption_records(&self) -> Result<()> {
        if self.with_encryption_guards(|guards| guards.converted) != Some(false) {
            return Ok(());
        }
        self.encryption_store_fails()?;
        let store = self.state_store();
        if store.get_custom_value(CONVERTED_KEY).await?.as_deref() != Some(&[CONVERTED][..]) {
            let mut complete = true;
            // Each record of an older version is written again as this
            // version reads it, in place: nothing is lost if this stops. A
            // room whose state holds an encryption event in any form must
            // be encrypted: older versions kept a redacted or unusable one
            // out of the room's info.
            for room in self.rooms() {
                let room_id = room.room_id();
                let in_state = matches!(
                    store.get_state_event(room_id, StateEventType::RoomEncryption, "").await,
                    Ok(Some(_))
                );
                if let Err(error) = self.load_protection(room_id).await {
                    warn!(%room_id, %error, "could not take over the room's encryption record");
                    complete = false;
                    continue;
                }
                if in_state || room.encryption_ever_seen() {
                    self.change_protection(room_id, |protection| protection.required = true);
                    if self.store_protection(room_id).await.is_err() {
                        complete = false;
                    }
                }
            }
            // The older list goes once each room it names has its record;
            // each room it names that can be read counts, whatever the others.
            if let Some(value) = store.get_custom_value(LEGACY_LIST_KEY).await? {
                match serde_json::from_slice::<Vec<Value>>(&value) {
                    Ok(items) => {
                        let mut kept = true;
                        for item in items {
                            let Some(room_id) = item.as_str().and_then(|id| RoomId::parse(id).ok())
                            else {
                                warn!(
                                    "an entry of the older list of encrypted rooms cannot be read"
                                );
                                continue;
                            };
                            self.change_protection(&room_id, |protection| {
                                protection.required = true
                            });
                            if self.load_protection(&room_id).await.is_err()
                                || self.store_protection(&room_id).await.is_err()
                            {
                                kept = false;
                            }
                        }
                        if kept {
                            store.remove_custom_value(LEGACY_LIST_KEY).await?;
                        } else {
                            complete = false;
                        }
                    }
                    // It names no room that can be read: kept as it is.
                    Err(_) => warn!("the older list of encrypted rooms cannot be read; it is kept"),
                }
            }
            // An older version wedged sends it held back for encryption: they
            // are written down here, and released to be decided again later
            // (`Client::release_rows_held_by_older_versions`), once the page
            // had a chance to finish a move of one of them to another room.
            // A room whose queue cannot be read is left as it is.
            let mut held: Vec<(OwnedRoomId, ruma::OwnedTransactionId)> =
                match store.get_custom_value(LEGACY_HELD_ROWS_KEY).await? {
                    Some(value) => serde_json::from_slice(&value).unwrap_or_default(),
                    None => Vec::new(),
                };
            match store.load_rooms_with_unsent_requests().await {
                Ok(rooms) => {
                    for room_id in rooms {
                        let requests = match store.load_send_queue_requests(&room_id).await {
                            Ok(requests) => requests,
                            Err(error) => {
                                warn!(%room_id, %error, "could not read the room's send queue");
                                complete = false;
                                continue;
                            }
                        };
                        for request in requests {
                            let row = (room_id.clone(), request.transaction_id.clone());
                            if request.error.as_ref().is_some_and(held_by_an_older_version)
                                && !held.contains(&row)
                            {
                                held.push(row);
                            }
                        }
                    }
                }
                Err(_) => complete = false,
            }
            if !held.is_empty() {
                let value = serde_json::to_vec(&held).map_err(StoreError::Json)?;
                store.set_custom_value(LEGACY_HELD_ROWS_KEY, value).await?;
            }
            // Older versions' records of encrypted creations name no room;
            // nothing reads them any more.
            if store.remove_custom_value(LEGACY_CREATES_KEY).await.is_err() {
                complete = false;
            }
            if !complete {
                return Err(StoreError::Backend(
                    "the older encryption records were not all taken over".into(),
                )
                .into());
            }
            store.set_custom_value(CONVERTED_KEY, vec![CONVERTED]).await?;
        }
        self.with_encryption_guards(|guards| guards.converted = true);
        Ok(())
    }

    /// Changed for Dirac: releases the sends older versions held back for
    /// encryption (written down by [`Client::prepare_encryption_protection`]):
    /// each is decided again as any other send, with its content, media and
    /// place in its queue. Called once the page had a chance to finish a
    /// move of one of them to another room, which cancels it first. Returns
    /// whether any remained to release.
    pub async fn release_rows_held_by_older_versions(&self) -> Result<bool> {
        let _store = self.locks().encryption_guards_store.lock().await;
        let store = self.state_store();
        let Some(value) = store.get_custom_value(LEGACY_HELD_ROWS_KEY).await? else {
            return Ok(false);
        };
        let held: Vec<(OwnedRoomId, ruma::OwnedTransactionId)> =
            serde_json::from_slice(&value).unwrap_or_default();
        for (room_id, transaction_id) in &held {
            // One cancelled meanwhile is gone: nothing to release.
            let still_held = store
                .load_send_queue_requests(room_id)
                .await
                .map(|requests| {
                    requests.iter().any(|request| {
                        &request.transaction_id == transaction_id
                            && request.error.as_ref().is_some_and(held_by_an_older_version)
                    })
                })
                .unwrap_or(false);
            if still_held {
                store.update_send_queue_request_status(room_id, transaction_id, None).await?;
            }
            if let Some(room) = self.get_room(room_id) {
                room.send_queue().set_enabled(true);
            }
        }
        store.remove_custom_value(LEGACY_HELD_ROWS_KEY).await?;
        Ok(true)
    }

    /// Reads the room's record into memory, once, and again whenever memory
    /// does not require encryption (another owner of the store, or the
    /// removal of the room, may have written that it must); held under
    /// `ClientLocks::encryption_guards_store`. What changed in memory before
    /// it was read is kept with it, and stored.
    async fn load_protection(&self, room_id: &RoomId) -> Result<()> {
        let loaded = self
            .with_encryption_guards(|guards| {
                guards.rooms.get(room_id).map(|kept| kept.stored && kept.protection.required)
            })
            .ok_or(Error::EncryptionHeld(EncryptionHold::Storage))?;
        if loaded == Some(true) {
            return Ok(());
        }
        self.encryption_store_fails()?;
        let value = self.state_store().get_custom_value(&room_key(room_id)).await?;
        let (read, rewrite) = match value {
            Some(value) => decode(room_id, &value),
            None => (Protection::default(), false),
        };
        let changed = self
            .with_encryption_guards(|guards| {
                let kept = guards.rooms.entry(room_id.to_owned()).or_insert(Kept {
                    protection: Protection::default(),
                    stored: false,
                    loaded: false,
                });
                let merged = if kept.loaded {
                    kept.protection.clone().merge_lasting(read.clone())
                } else {
                    kept.protection.clone().merge(read.clone())
                };
                let changed = merged != read;
                kept.protection = merged;
                kept.loaded = true;
                kept.stored = !changed && !rewrite;
                !kept.stored
            })
            .unwrap_or(false);
        if changed { self.store_protection(room_id).await } else { Ok(()) }
    }

    /// Writes the room's record as memory holds it, and lists it among the
    /// writes on their way or not; held under
    /// `ClientLocks::encryption_guards_store`.
    async fn store_protection(&self, room_id: &RoomId) -> Result<()> {
        let Some(protection) = self
            .with_encryption_guards(|guards| {
                guards.rooms.get(room_id).map(|k| k.protection.clone())
            })
            .flatten()
        else {
            return Ok(());
        };
        self.encryption_store_fails()?;
        let store = self.state_store();
        // Listed before the record says so, and unlisted after: the list may
        // name a room more, never one less.
        let listed = self.pending_writes_in_store().await?;
        let mut rooms = listed.clone();
        if protection.pending.is_some() {
            rooms.insert(room_id.to_owned());
            if rooms != listed {
                store
                    .set_custom_value(
                        WRITES_KEY,
                        serde_json::to_vec(&rooms).map_err(StoreError::Json)?,
                    )
                    .await?;
            }
        }
        let value = serde_json::to_vec(&Stored { v: VERSION, protection: protection.clone() })
            .map_err(StoreError::Json)?;
        store.set_custom_value(&room_key(room_id), value).await?;
        if protection.pending.is_none() && rooms.remove(room_id) {
            store
                .set_custom_value(WRITES_KEY, serde_json::to_vec(&rooms).map_err(StoreError::Json)?)
                .await?;
        }
        self.with_encryption_guards(|guards| {
            // Only what did not change meanwhile counts as kept.
            if let Some(kept) = guards.rooms.get_mut(room_id)
                && kept.protection == protection
            {
                kept.stored = true;
            }
        });
        Ok(())
    }

    async fn pending_writes_in_store(&self) -> Result<BTreeSet<OwnedRoomId>> {
        Ok(match self.state_store().get_custom_value(WRITES_KEY).await? {
            Some(value) => serde_json::from_slice(&value).unwrap_or_else(|_| {
                warn!("the list of encryption writes on their way cannot be read");
                BTreeSet::new()
            }),
            None => BTreeSet::new(),
        })
    }

    /// Changes the room's record in memory at once; the store follows.
    fn change_protection(&self, room_id: &RoomId, change: impl FnOnce(&mut Protection)) {
        self.with_encryption_guards(|guards| {
            let kept = guards.rooms.entry(room_id.to_owned()).or_insert(Kept {
                protection: Protection::default(),
                stored: false,
                loaded: false,
            });
            let before = kept.protection.clone();
            change(&mut kept.protection);
            if kept.protection != before {
                kept.stored = false;
            }
        });
    }

    /// Changed for Dirac: the room's record, read from the store if it was
    /// not yet, after storing again what could not be stored before. Fails
    /// with [`EncryptionHold::Storage`] if the store cannot tell.
    pub(crate) async fn room_protection(&self, room_id: &RoomId) -> Result<Protection> {
        let _store = self.locks().encryption_guards_store.lock().await;
        let held = |error: Error| {
            warn!(%room_id, %error, "could not read the room's encryption record");
            Error::EncryptionHeld(EncryptionHold::Storage)
        };
        // A takeover that could not be done in whole holds no room: what
        // it could read counts, and the rest is taken over again later.
        if let Err(error) = self.convert_encryption_records().await {
            warn!(%error, "could not take over the older encryption records in whole");
        }
        self.load_protection(room_id).await.map_err(held)?;
        let unstored: Vec<OwnedRoomId> = self
            .with_encryption_guards(|guards| {
                guards.rooms.iter().filter(|(_, k)| !k.stored).map(|(id, _)| id.clone()).collect()
            })
            .unwrap_or_default();
        // Each merged with what the store holds of it before it is written,
        // so that a record never read here is not written over.
        for unstored in unstored {
            if let Err(error) = self.load_protection(&unstored).await {
                warn!(room_id = %unstored, %error, "could not store the room's encryption record");
            }
        }
        self.protection_in_memory(room_id).ok_or(Error::EncryptionHeld(EncryptionHold::Storage))
    }

    /// Changed for Dirac: the room's record as memory holds it now; `None`
    /// if it was not read yet, or the lock is poisoned.
    pub(crate) fn protection_in_memory(&self, room_id: &RoomId) -> Option<Protection> {
        self.with_encryption_guards(|guards| {
            guards
                .rooms
                .get(room_id)
                .filter(|kept| kept.stored || kept.protection.required)
                .map(|kept| kept.protection.clone())
        })
        .flatten()
    }

    /// Changed for Dirac: says that the room must never get plaintext from
    /// this client: it was created encrypted here, or seen encrypted. Holds
    /// in memory at once, before this awaits anything; fails if the store
    /// could not keep it, which is tried again before each send.
    pub async fn require_room_encryption(&self, room_id: &RoomId) -> Result<()> {
        self.change_protection(room_id, |protection| protection.required = true);
        let _store = self.locks().encryption_guards_store.lock().await;
        self.load_protection(room_id).await?;
        self.store_protection(room_id).await
    }

    /// Changed for Dirac: whether the room must never get plaintext from this
    /// client, reading what the store keeps of it first: it was seen
    /// encrypted, or its record requires it. Fails if the store cannot tell.
    pub async fn room_requires_encryption(&self, room_id: &RoomId) -> Result<bool> {
        let seen = self.get_room(room_id).is_some_and(|room| room.encryption_ever_seen());
        Ok(seen || self.room_protection(room_id).await?.required)
    }

    /// Changed for Dirac: whether the room must never get plaintext from this
    /// client, as far as memory knows now (see
    /// [`Client::require_room_encryption`]).
    pub fn requires_room_encryption(&self, room_id: &RoomId) -> bool {
        self.with_encryption_guards(|guards| {
            guards.rooms.get(room_id).is_some_and(|kept| kept.protection.required)
        })
        .unwrap_or(true)
    }

    /// Changed for Dirac: says that this account created the room here just
    /// now: a negative answer about its encryption is not taken until its
    /// settle time is over (see [`crate::room::ENCRYPTION_SETTLE_TIME`]).
    pub async fn room_created_here(&self, room_id: &RoomId) -> Result<()> {
        // From when this device first knew the room: a sync can list it
        // well before the creation answers.
        let now = wall_clock_ms();
        let first = self.get_room(room_id).and_then(|room| room.first_seen_ms()).unwrap_or(now);
        self.change_protection(room_id, |protection| {
            let earliest = first.min(now);
            protection.seen_at =
                Some(protection.seen_at.map_or(earliest, |seen| seen.min(earliest)));
        });
        let _store = self.locks().encryption_guards_store.lock().await;
        self.load_protection(room_id).await?;
        self.store_protection(room_id).await
    }

    /// Changed for Dirac: when the settle time of a room this account created
    /// ends, if this run knows it.
    pub(crate) fn settle_deadline(&self, room_id: &RoomId) -> Option<Instant> {
        self.with_encryption_guards(|guards| guards.deadlines.get(room_id).copied()).flatten()
    }

    /// Changed for Dirac: sets when the settle time of a room this account
    /// created ends on this run's clock, and when this device first knew it,
    /// if that was not known yet.
    pub(crate) async fn set_settle_deadline(&self, room_id: &RoomId, deadline: Instant) {
        let now = wall_clock_ms();
        self.with_encryption_guards(|guards| {
            guards.deadlines.entry(room_id.to_owned()).or_insert(deadline);
        });
        self.change_protection(room_id, |protection| {
            protection.seen_at.get_or_insert(now);
        });
        let _store = self.locks().encryption_guards_store.lock().await;
        if let Err(error) = self.load_protection(room_id).await {
            warn!(%room_id, %error, "could not store when the room was first seen");
        }
    }

    /// Changed for Dirac: the settle time of the room is over, for good.
    pub(crate) async fn room_settled(&self, room_id: &RoomId) {
        self.change_protection(room_id, |protection| protection.settled = true);
        self.with_encryption_guards(|guards| guards.deadlines.remove(room_id));
        let _store = self.locks().encryption_guards_store.lock().await;
        if let Err(error) = self.load_protection(room_id).await {
            warn!(%room_id, %error, "could not store that the room's settle time is over");
        }
    }

    /// Changed for Dirac: says that this client is about to write the room's
    /// `m.room.encryption` state event (with the empty state key) with
    /// `content`. From now on the room never gets plaintext from this
    /// client. The store keeps the write with the requirement, in one value,
    /// before this returns, so that a later run finishes it (see
    /// [`crate::Room::finish_encryption_write`]); fails, and nothing should
    /// be written, if the store cannot keep it. Writes of one room's
    /// encryption go one at a time: the returned guard holds the room's turn
    /// until it is told how the write ended.
    pub async fn begin_encryption_write(
        &self,
        room_id: &RoomId,
        content: Value,
    ) -> Result<EncryptionWriteGuard> {
        let turn = self.encryption_write_turn(room_id).await;
        // Required at once, whatever the store says: the user asked.
        self.change_protection(room_id, |protection| protection.required = true);
        let _store = self.locks().encryption_guards_store.lock().await;
        self.load_protection(room_id).await?;
        self.change_protection(room_id, |protection| {
            protection.required = true;
            protection.pending = Some(content.clone());
            protection.refused = false;
        });
        if let Err(error) = self.store_protection(room_id).await {
            // Never sent: no write is on its way, and the requirement stays.
            self.change_protection(room_id, |protection| protection.pending = None);
            return Err(error);
        }
        Ok(EncryptionWriteGuard { client: self.clone(), room_id: room_id.to_owned(), _turn: turn })
    }

    /// Waits for the room's turn to write its encryption.
    pub(crate) async fn encryption_write_turn(
        &self,
        room_id: &RoomId,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self
            .with_encryption_guards(|guards| {
                guards.writes.entry(room_id.to_owned()).or_default().clone()
            })
            .unwrap_or_default();
        lock.lock_owned().await
    }

    /// Changed for Dirac: the rooms with a write of their encryption that
    /// this client began and that may not have reached the homeserver (see
    /// [`crate::Room::finish_encryption_write`]).
    pub async fn rooms_with_encryption_writes(&self) -> Result<Vec<OwnedRoomId>> {
        let _store = self.locks().encryption_guards_store.lock().await;
        self.convert_encryption_records().await?;
        self.encryption_store_fails()?;
        let mut rooms = self.pending_writes_in_store().await?;
        self.with_encryption_guards(|guards| {
            rooms.extend(
                guards
                    .rooms
                    .iter()
                    .filter(|(_, kept)| kept.protection.pending.is_some())
                    .map(|(room_id, _)| room_id.clone()),
            );
        });
        let mut pending = Vec::new();
        for room_id in rooms {
            self.load_protection(&room_id).await?;
            if self.protection_in_memory(&room_id).is_some_and(|p| p.pending.is_some()) {
                pending.push(room_id);
            }
        }
        Ok(pending)
    }

    /// Ends the room's write as it ended: `refused` if the homeserver refused
    /// it, `None` if it is not known whether it arrived (it stays, to be
    /// finished).
    pub(crate) async fn end_encryption_write(&self, room_id: &RoomId, refused: Option<bool>) {
        let Some(refused) = refused else { return };
        let _store = self.locks().encryption_guards_store.lock().await;
        self.change_protection(room_id, |protection| {
            protection.pending = None;
            protection.refused = refused;
        });
        if let Err(error) = self.store_protection(room_id).await {
            // The store still keeps the write, which is finished later: the
            // homeserver then says that the room is encrypted, or refuses
            // again.
            warn!(%room_id, %error, "could not store how the encryption write ended");
        }
    }
}

/// How many of the files a room had uploaded unencrypted are remembered.
const PLAIN_UPLOADS_KEPT: usize = 256;

fn plain_uploads_key(room_id: &RoomId) -> Vec<u8> {
    [b"dirac.plain_uploads.".as_slice(), room_id.as_bytes()].concat()
}

/// The `mxc://` addresses an event's content refers to as media.
fn media_addresses(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                match value {
                    Value::String(address)
                        if (key == "url" || key == "thumbnail_url")
                            && address.starts_with("mxc://") =>
                    {
                        found.push(address.clone())
                    }
                    other => media_addresses(other, found),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| media_addresses(item, found)),
        _ => {}
    }
}

impl Client {
    /// Changed for Dirac: remembers that this client uploaded `address`
    /// unencrypted for the room, so that it is never published in an event
    /// that must be encrypted (see [`Client::refers_to_plain_upload`]).
    pub(crate) async fn record_plain_upload(&self, room_id: &RoomId, address: &str) {
        let key = plain_uploads_key(room_id);
        let store = self.state_store();
        let _store = self.locks().encryption_guards_store.lock().await;
        let mut kept: Vec<String> = match store.get_custom_value(&key).await {
            Ok(Some(value)) => serde_json::from_slice(&value).unwrap_or_default(),
            _ => Vec::new(),
        };
        kept.retain(|kept| kept != address);
        kept.push(address.to_owned());
        let excess = kept.len().saturating_sub(PLAIN_UPLOADS_KEPT);
        kept.drain(..excess);
        if let Ok(value) = serde_json::to_vec(&kept)
            && let Err(error) = store.set_custom_value(&key, value).await
        {
            warn!(%room_id, %error, "could not remember a file uploaded unencrypted");
        }
    }

    /// Changed for Dirac: whether `content` refers to a file this client
    /// uploaded unencrypted for the room (see
    /// [`Client::record_plain_upload`]). Media from elsewhere, such as a
    /// forwarded file, does not count.
    /// Fails with [`EncryptionHold::Storage`] when the store cannot tell.
    pub(crate) async fn refers_to_plain_upload(
        &self,
        room_id: &RoomId,
        content: &Value,
    ) -> Result<bool> {
        let mut addresses = Vec::new();
        media_addresses(content, &mut addresses);
        if addresses.is_empty() {
            return Ok(false);
        }
        let kept: Vec<String> = match self
            .state_store()
            .get_custom_value(&plain_uploads_key(room_id))
            .await
            .map_err(|_| Error::EncryptionHeld(EncryptionHold::Storage))?
        {
            Some(value) => serde_json::from_slice(&value).unwrap_or_default(),
            None => Vec::new(),
        };
        Ok(addresses.iter().any(|address| kept.contains(address)))
    }
}

/// Changed for Dirac: whether an error of a write says that the homeserver
/// refused it for good: a 4xx answer other than 401, 408 and 429. Anything else
/// may have been taken, or may be taken when it is written again.
pub fn encryption_write_refused(error: &Error) -> bool {
    error.as_client_api_error().is_some_and(|error| {
        let status = error.status_code.as_u16();
        // A 401 refuses the access token, not the write: one sent again with
        // a working token may be taken.
        (400..500).contains(&status) && ![401, 408, 429].contains(&status)
    })
}

/// Changed for Dirac: held while this client writes a room's encryption state
/// event (see [`Client::begin_encryption_write`]). Dropped without being told
/// how the write ended, the write stays, to be finished.
#[derive(Debug)]
pub struct EncryptionWriteGuard {
    client: Client,
    room_id: OwnedRoomId,
    _turn: tokio::sync::OwnedMutexGuard<()>,
}

impl EncryptionWriteGuard {
    /// The homeserver took the write. The room stays required to be
    /// encrypted.
    pub async fn succeeded(self) {
        self.client.end_encryption_write(&self.room_id, Some(false)).await;
    }

    /// The homeserver refused the write for good (for a caller that reads
    /// its answer itself): it is not written again; the room stays required
    /// to be encrypted.
    pub async fn refused(self) {
        self.client.end_encryption_write(&self.room_id, Some(true)).await;
    }

    /// Ends the write as its error says (see [`encryption_write_refused`]):
    /// refused, it is not written again; otherwise it stays, to be finished.
    /// Either way the room stays required to be encrypted.
    pub async fn failed(self, error: &Error) {
        let refused = encryption_write_refused(error);
        self.client.end_encryption_write(&self.room_id, refused.then_some(true)).await;
    }
}

#[cfg(test)]
mod tests {
    use ruma::room_id;
    use serde_json::json;

    use super::{Protection, decode};

    #[test]
    fn records_of_older_versions_require_encryption_and_keep_their_write() {
        let room_id = room_id!("!r:example.org");
        let (expected, rewrite) = decode(room_id, br#"{"intent":"expected"}"#);
        assert!(expected.required && expected.pending.is_none() && rewrite);
        let (unknown, _) = decode(room_id, br#"{"intent":"unknown"}"#);
        assert!(unknown.required);
        let (write, _) = decode(
            room_id,
            br#"{"intent":"write","content":{"algorithm":"m.megolm.v1.aes-sha2"}}"#,
        );
        assert!(write.required);
        assert_eq!(write.pending, Some(json!({ "algorithm": "m.megolm.v1.aes-sha2" })));
        // A record that cannot be read may have said "encrypted".
        let (unreadable, rewrite) = decode(room_id, b"not json");
        assert!(unreadable.required && rewrite);
        let (current, rewrite) = decode(room_id, br#"{"v":2,"required":false,"settled":true}"#);
        assert!(!current.required && current.settled && !rewrite);
    }

    #[test]
    fn a_requirement_survives_every_merge() {
        let required = Protection { required: true, ..Default::default() };
        let seen = Protection { seen_at: Some(5), ..Default::default() };
        assert!(required.clone().merge(seen.clone()).required);
        assert!(seen.clone().merge(required).required);
        let earlier = Protection { seen_at: Some(3), ..Default::default() };
        assert_eq!(seen.merge(earlier).seen_at, Some(3));
    }
}
