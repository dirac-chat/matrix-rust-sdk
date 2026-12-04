// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

//! Changed for Dirac: what this client knows of the rooms it made, or is
//! making, encrypted, so that nothing goes out in plaintext to them before
//! their encryption is known here (see [`Client::expect_room_encryption`]).
//!
//! The store keeps one record per room (`dirac.room_encryption.<room ID>`),
//! so that a record that cannot be read holds that room alone, and one list
//! of the encrypted creations on their way (`dirac.encrypted_creates`). An
//! older version kept one list of rooms (`dirac.expected_room_encryption`):
//! it is taken over once.

use std::collections::{BTreeMap, BTreeSet};

use ruma::{OwnedRoomId, RoomId, events::AnyInitialStateEvent, serde::Raw};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::warn;

use super::Client;
use crate::{Error, Result, Room, StoreError};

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

/// Changed for Dirac: why nothing goes out in plaintext to a room whose
/// encryption this client expects but cannot confirm (see
/// [`Error::EncryptionHeld`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EncryptionHold {
    /// What this device keeps of the rooms being made encrypted cannot be
    /// read now. Tried again by itself.
    #[error("this device's store cannot be read")]
    Storage,
    /// Encryption was being turned on in the room when that was cut off, and
    /// the homeserver says it is not on: this client is turning it on
    /// again. Tried again by itself.
    #[error("encryption is being turned on")]
    Finishing,
    /// Encryption was being turned on in the room, or the room created
    /// encrypted, and the homeserver says it is not on; this client no
    /// longer knows enough to finish that by itself:
    /// [`Room::finish_encryption`] does, on the user's word.
    #[error("encryption was being turned on and is not on")]
    NotOn,
    /// Encryption was being turned on in the room, and the homeserver
    /// refused to turn it on now: a room administrator must.
    #[error("the homeserver refused to turn encryption on")]
    Refused,
}

impl EncryptionHold {
    /// Whether the send queue tries again by itself.
    pub fn is_recoverable(self) -> bool {
        matches!(self, Self::Storage | Self::Finishing)
    }
}

/// What the store keeps of one room.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "intent", rename_all = "snake_case")]
enum Intent {
    /// The room is encrypted by this client's doing: expected to be until
    /// its encryption event is known here.
    Expected,
    /// A write of the room's encryption state event with this content was
    /// begun. Found by a later run, or kept after an answer that was lost,
    /// it may never have reached the homeserver.
    Write { content: Value },
    /// Encryption was being turned on, but how is no longer known: a record
    /// that cannot be read, or one taken over from an older version.
    Unknown,
}

/// What is known here of one room's record.
#[derive(Clone, Debug)]
struct Kept {
    intent: Option<Intent>,
    /// Whether the store holds `intent`.
    stored: bool,
}

/// An encrypted creation, as the store keeps it.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredCreate {
    id: String,
    /// The rooms the client knew when it started: none of them is the new
    /// room.
    known: BTreeSet<OwnedRoomId>,
}

/// Where an encrypted creation is.
#[derive(Debug)]
enum CreateState {
    /// On its way in this run; sends into rooms it may have made wait for it.
    Creating(tokio::sync::watch::Receiver<bool>),
    /// Begun by an earlier run, or ended here without saying which room it
    /// made: any room this account created that it did not know may be it.
    Left,
    /// Made this room, whose record the store does not hold yet: the store
    /// keeps the creation until it does.
    Made(OwnedRoomId),
}

#[derive(Debug)]
struct EncryptedCreate {
    stored: StoredCreate,
    state: CreateState,
}

/// Changed for Dirac: what this client knows of the rooms it made, or is
/// making, encrypted, read and changed under this one lock, so that a send
/// never reads a room between two of its steps.
#[derive(Default)]
pub(crate) struct EncryptionGuards {
    /// Whether the store's creations, and the list of an older version, were
    /// read. Until they are, every room is held.
    loaded: bool,
    /// By room, its record once read. A room not read yet is held.
    rooms: BTreeMap<OwnedRoomId, Kept>,
    /// By room, how many writes of its encryption are on their way.
    writes: BTreeMap<OwnedRoomId, usize>,
    /// Rooms whose record is a write this run saw cut off (its answer lost).
    interrupted: BTreeSet<OwnedRoomId>,
    creates: Vec<EncryptedCreate>,
    /// Whether the store holds `creates`.
    creates_stored: bool,
    /// By room, when what the homeserver said of its encryption was last
    /// dropped by this client, for events that happen outside the room's
    /// own state: an answer to a question asked before then is not taken
    /// (see [`matrix_sdk_base::RoomInfo::encryption_moment`]).
    dropped: BTreeMap<OwnedRoomId, u64>,
}

impl EncryptionGuards {
    fn drop_confirmation(&mut self, room_id: &RoomId) {
        self.dropped.insert(room_id.to_owned(), matrix_sdk_base::RoomInfo::encryption_moment());
    }

    fn set(&mut self, room_id: &RoomId, intent: Option<Intent>) {
        self.rooms.insert(room_id.to_owned(), Kept { intent, stored: false });
    }

    fn stored_creates(&self) -> Vec<StoredCreate> {
        self.creates.iter().map(|create| create.stored.clone()).collect()
    }
}

/// Changed for Dirac: why a room cannot get anything in plaintext now, from
/// [`EncryptionGuards`] alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hold {
    /// What the store keeps is not read yet.
    Storage,
    /// Encrypted by this client's doing, or a write of it on its way.
    Expected,
    /// A write of its encryption was cut off: finished on a "not encrypted".
    Write,
    /// Encryption was being turned on, how is no longer known.
    Unknown,
    /// A creation that ended without saying which room it made may have
    /// made this one.
    Created,
}

/// Changed for Dirac: what [`EncryptionGuards`] say of one room, read at one
/// moment.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EncryptionGuardReading {
    /// Why nothing may go in plaintext, if anything says so.
    pub hold: Option<Hold>,
    /// An encrypted room being created now may be this one.
    pub creating: bool,
    /// When what the homeserver said of the room's encryption was last
    /// dropped (0 if never).
    pub dropped_at: u64,
}

impl EncryptionGuardReading {
    const POISONED: Self = Self { hold: Some(Hold::Storage), creating: true, dropped_at: u64::MAX };
}

const LEGACY_KEY: &[u8] = b"dirac.expected_room_encryption";
const CREATES_KEY: &[u8] = b"dirac.encrypted_creates";

fn room_key(room_id: &RoomId) -> Vec<u8> {
    [b"dirac.room_encryption.".as_slice(), room_id.as_bytes()].concat()
}

impl Client {
    /// Changed for Dirac: says that the room is encrypted because this
    /// client made it so (created it with encryption, or turned encryption
    /// on). Until its encryption event is known here, nothing is sent to the
    /// room in plaintext: a send fails with
    /// [`Error::EncryptionStateUnconfirmed`], which the send queue retries.
    ///
    /// Kept in the store, so that it also holds after a restart for what is
    /// still queued. Holds in memory at once; fails if the store could not
    /// keep it, which is tried again before each send.
    pub async fn expect_room_encryption(&self, room_id: &RoomId) -> Result<()> {
        let _store = self.locks().encryption_guards_store.lock().await;
        self.with_encryption_guards(|guards| guards.set(room_id, Some(Intent::Expected)));
        self.store_room_intent(room_id).await
    }

    /// Changed for Dirac: whether anything stops the room from getting
    /// something in plaintext now, whatever the homeserver says: it is
    /// expected to be encrypted (see [`Client::expect_room_encryption`]), a
    /// write of its encryption is on its way or was cut off, or the store
    /// does not tell.
    pub fn expects_room_encryption(&self, room_id: &RoomId) -> bool {
        self.encryption_guard_reading(room_id).hold.is_some()
    }

    /// Changed for Dirac: makes sure that what the store keeps for the room
    /// is known here, and tries again to store what could not be: called
    /// before each decision.
    pub(crate) async fn prepare_encryption_guards(&self, room_id: &RoomId) {
        let _store = self.locks().encryption_guards_store.lock().await;
        if let Err(error) = self.load_encryption_guards().await {
            warn!(%error, "could not load the rooms expected to be encrypted");
            return;
        }
        if let Err(error) = self.load_room_intent(room_id).await {
            warn!(%room_id, %error, "could not load whether the room is expected to be encrypted");
        }
        let unstored: Vec<OwnedRoomId> = self
            .with_encryption_guards(|guards| {
                guards
                    .rooms
                    .iter()
                    .filter(|(_, kept)| !kept.stored)
                    .map(|(room_id, _)| room_id.clone())
                    .collect()
            })
            .unwrap_or_default();
        for room_id in unstored {
            if let Err(error) = self.store_room_intent(&room_id).await {
                warn!(%room_id, %error, "could not store whether the room is expected to be encrypted");
            }
        }
        if self.with_encryption_guards(|guards| guards.creates_stored) == Some(false)
            && let Err(error) = self.store_creates().await
        {
            warn!(%error, "could not store the encrypted rooms being created");
        }
    }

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

    /// Reads, once, the creations the store keeps and the list an older
    /// version kept; held under `ClientLocks::encryption_guards_store`.
    ///
    /// The older list is taken over: each of its rooms gets a record of its
    /// own ([`Intent::Unknown`]: it may have been a write that never
    /// arrived), then the list goes. A list, or a list of creations, that
    /// cannot be decoded leaves the rooms it named unknown: the rooms with
    /// something queued get [`Intent::Unknown`], so that what was queued
    /// under it never goes in plaintext; then the value goes.
    async fn load_encryption_guards(&self) -> Result<()> {
        if self.with_encryption_guards(|guards| guards.loaded) != Some(false) {
            return Ok(());
        }
        self.encryption_store_fails()?;
        let store = self.state_store();
        let legacy = store.get_custom_value(LEGACY_KEY).await?;
        let creates = store.get_custom_value(CREATES_KEY).await?;
        let mut unreadable = false;
        let creates: Vec<StoredCreate> = match creates {
            Some(value) => serde_json::from_slice(&value).unwrap_or_else(|_| {
                unreadable = true;
                Vec::new()
            }),
            None => Vec::new(),
        };
        let mut unknown: BTreeSet<OwnedRoomId> = match &legacy {
            Some(value) => serde_json::from_slice(value).unwrap_or_else(|_| {
                unreadable = true;
                BTreeSet::new()
            }),
            None => BTreeSet::new(),
        };
        if unreadable {
            warn!("the record of the rooms being made encrypted cannot be read");
            unknown.extend(store.load_rooms_with_unsent_requests().await?);
        }
        for room_id in &unknown {
            self.load_room_intent(room_id).await?;
            let taken = self
                .with_encryption_guards(|guards| {
                    let kept = guards.rooms.get(room_id);
                    if kept.is_some_and(|kept| kept.intent.is_some()) {
                        false
                    } else {
                        guards.set(room_id, Some(Intent::Unknown));
                        true
                    }
                })
                .unwrap_or(false);
            if taken {
                self.store_room_intent(room_id).await?;
            }
        }
        if legacy.is_some() {
            store.remove_custom_value(LEGACY_KEY).await?;
        }
        self.with_encryption_guards(|guards| {
            guards.creates.extend(
                creates
                    .into_iter()
                    .map(|stored| EncryptedCreate { stored, state: CreateState::Left }),
            );
            guards.creates_stored = !unreadable;
            guards.loaded = true;
        });
        if unreadable { self.store_creates().await } else { Ok(()) }
    }

    /// Reads the room's record, once; held under
    /// `ClientLocks::encryption_guards_store`. A record that cannot be
    /// decoded is [`Intent::Unknown`]. One that cannot be read is read again
    /// next time; the room is held meanwhile.
    async fn load_room_intent(&self, room_id: &RoomId) -> Result<()> {
        if self.with_encryption_guards(|guards| guards.rooms.contains_key(room_id)) != Some(false) {
            return Ok(());
        }
        self.encryption_store_fails()?;
        let value = self.state_store().get_custom_value(&room_key(room_id)).await?;
        let intent = value.map(|value| {
            serde_json::from_slice(&value).unwrap_or_else(|_| {
                warn!(%room_id, "the room's encryption record cannot be read");
                Intent::Unknown
            })
        });
        self.with_encryption_guards(|guards| {
            guards.rooms.entry(room_id.to_owned()).or_insert(Kept { intent, stored: true });
        });
        Ok(())
    }

    /// Writes the room's record as it is known here; held under
    /// `ClientLocks::encryption_guards_store`. A creation that made the room
    /// leaves the store once it is written.
    async fn store_room_intent(&self, room_id: &RoomId) -> Result<()> {
        let Some(Some(intent)) = self.with_encryption_guards(|guards| {
            guards.rooms.get(room_id).map(|kept| kept.intent.clone())
        }) else {
            return Ok(());
        };
        self.encryption_store_fails()?;
        #[cfg(test)]
        if self.locks().encryption_room_records_fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Backend("the store fails, for the test".into()).into());
        }
        let key = room_key(room_id);
        match &intent {
            Some(intent) => {
                let value = serde_json::to_vec(intent).map_err(StoreError::Json)?;
                self.state_store().set_custom_value(&key, value).await?;
            }
            None => {
                self.state_store().remove_custom_value(&key).await?;
            }
        }
        let made = self
            .with_encryption_guards(|guards| {
                // Only what did not change meanwhile counts as kept.
                if let Some(kept) = guards.rooms.get_mut(room_id)
                    && kept.intent == intent
                {
                    kept.stored = true;
                }
                let before = guards.creates.len();
                guards.creates.retain(
                    |create| !matches!(&create.state, CreateState::Made(made) if made == room_id),
                );
                if guards.creates.len() != before {
                    guards.creates_stored = false;
                }
                !guards.creates_stored
            })
            .unwrap_or(false);
        if made { self.store_creates().await } else { Ok(()) }
    }

    /// Writes the creations as they are known here; held under
    /// `ClientLocks::encryption_guards_store`.
    async fn store_creates(&self) -> Result<()> {
        let Some(creates) = self.with_encryption_guards(|guards| {
            guards.creates_stored = false;
            guards.stored_creates()
        }) else {
            return Err(Error::EncryptionHeld(EncryptionHold::Storage));
        };
        self.encryption_store_fails()?;
        if creates.is_empty() {
            self.state_store().remove_custom_value(CREATES_KEY).await?;
        } else {
            let value = serde_json::to_vec(&creates).map_err(StoreError::Json)?;
            self.state_store().set_custom_value(CREATES_KEY, value).await?;
        }
        // Only creations changed under the store's lock count as kept.
        self.with_encryption_guards(|guards| guards.creates_stored = true);
        Ok(())
    }

    /// Whether this account may have created the room: a room it did not
    /// create is not what a creation of it made. Read before the guards'
    /// lock.
    fn may_have_created(&self, room_id: &RoomId) -> bool {
        let own_user = self.user_id();
        self.get_room(room_id).is_none_or(|room| {
            room.creators().is_none_or(|creators| {
                own_user.is_none_or(|own| creators.iter().any(|creator| creator == own))
            })
        })
    }

    /// Changed for Dirac: what the guards say of the room, read at one
    /// moment.
    pub(crate) fn encryption_guard_reading(&self, room_id: &RoomId) -> EncryptionGuardReading {
        let created_here = self.may_have_created(room_id);
        self.with_encryption_guards(|guards| {
            let writing = guards.writes.get(room_id).is_some_and(|count| *count > 0);
            let kept = guards.rooms.get(room_id);
            let created = created_here
                && guards.creates.iter().any(|create| {
                    matches!(create.state, CreateState::Left)
                        && !create.stored.known.contains(room_id)
                });
            let hold = if !guards.loaded || kept.is_none() {
                Some(Hold::Storage)
            } else if writing {
                Some(Hold::Expected)
            } else {
                match kept.and_then(|kept| kept.intent.as_ref()) {
                    Some(Intent::Expected) => Some(Hold::Expected),
                    Some(Intent::Write { .. }) => Some(Hold::Write),
                    Some(Intent::Unknown) => Some(Hold::Unknown),
                    None if created => Some(Hold::Created),
                    None => None,
                }
            };
            EncryptionGuardReading {
                hold,
                creating: guards.creates.iter().any(|create| {
                    matches!(create.state, CreateState::Creating(_))
                        && !create.stored.known.contains(room_id)
                }),
                dropped_at: guards.dropped.get(room_id).copied().unwrap_or(0),
            }
        })
        .unwrap_or(EncryptionGuardReading::POISONED)
    }

    /// Changed for Dirac: the room's encryption event is known here: nothing
    /// is expected of it any more, and a creation that ended without saying
    /// which room it made no longer holds it. Such a creation keeps holding
    /// every other room it may have made: another encrypted room of the
    /// account, made elsewhere, says nothing of which room it made. In
    /// memory under the guards' one lock, with what the homeserver said of
    /// the room before dropped, so that a send that read the room before its
    /// encryption arrived cannot pair that with the guards emptied after;
    /// then in the store.
    pub(crate) async fn room_encryption_known(&self, room_id: &RoomId) {
        let _store = self.locks().encryption_guards_store.lock().await;
        if !self.retire_encryption_guards(room_id) {
            return;
        }
        if let Err(error) = self.store_room_intent(room_id).await {
            warn!(%room_id, %error, "could not store that the room is known as encrypted");
        }
        if self.with_encryption_guards(|guards| guards.creates_stored) == Some(false)
            && let Err(error) = self.store_creates().await
        {
            warn!(%error, "could not store the encrypted rooms being created");
        }
    }

    /// The part of [`Client::room_encryption_known`] in memory; whether
    /// anything changed.
    pub(crate) fn retire_encryption_guards(&self, room_id: &RoomId) -> bool {
        let created_here = self.may_have_created(room_id);
        self.with_encryption_guards(|guards| {
            let mut changed = false;
            if guards.rooms.get(room_id).is_some_and(|kept| kept.intent.is_some())
                && !guards.writes.contains_key(room_id)
            {
                guards.set(room_id, None);
                guards.interrupted.remove(room_id);
                changed = true;
            }
            if created_here {
                let mut excluded = false;
                for create in &mut guards.creates {
                    if matches!(create.state, CreateState::Left) {
                        excluded |= create.stored.known.insert(room_id.to_owned());
                    }
                }
                if excluded {
                    guards.creates_stored = false;
                    changed = true;
                }
            }
            if changed {
                guards.drop_confirmation(room_id);
            }
            changed
        })
        .unwrap_or(false)
    }

    /// Changed for Dirac: says that this client is about to write the room's
    /// `m.room.encryption` state event (with the empty state key) with
    /// `content`. Until the returned guard is told how the write ended, the
    /// room is expected to be encrypted (see
    /// [`Client::expect_room_encryption`]), and the store keeps the write
    /// before this returns, so that a run after a restart during it finds
    /// it, and finishes it; fails, and nothing should be written, if the
    /// store cannot keep it.
    ///
    /// - [`EncryptionWriteGuard::succeeded`]: the homeserver took it; the room
    ///   is expected to be encrypted from now on.
    /// - [`EncryptionWriteGuard::failed`] with a refusal (a 4xx status): the
    ///   write is forgotten.
    /// - [`EncryptionWriteGuard::failed`] without one, or dropped: the write
    ///   may have been taken, or not. What the homeserver said of the room's
    ///   encryption before is dropped, and the write stays: the next send
    ///   asks again, and writes it again if the room is not encrypted.
    pub async fn begin_encryption_write(
        &self,
        room_id: &RoomId,
        content: Value,
    ) -> Result<EncryptionWriteGuard> {
        let _store = self.locks().encryption_guards_store.lock().await;
        self.load_encryption_guards().await?;
        self.load_room_intent(room_id).await?;
        let before = self
            .with_encryption_guards(|guards| {
                let before = guards.rooms.get(room_id).and_then(|kept| kept.intent.clone());
                *guards.writes.entry(room_id.to_owned()).or_default() += 1;
                guards.set(room_id, Some(Intent::Write { content: content.clone() }));
                before
            })
            .flatten();
        let guard = EncryptionWriteGuard {
            client: self.clone(),
            room_id: room_id.to_owned(),
            forget_on_refusal: before.is_none().then_some(Intent::Write { content }),
            ended: false,
        };
        if let Err(error) = self.store_room_intent(room_id).await {
            // Never sent: the room is as it was.
            self.with_encryption_guards(|guards| {
                guards.rooms.insert(room_id.to_owned(), Kept { intent: before, stored: true });
                guards.end_write(room_id);
            });
            let mut guard = guard;
            guard.ended = true;
            return Err(error);
        }
        Ok(guard)
    }

    /// Changed for Dirac: writes the room's encryption state event again,
    /// with what an earlier write that was cut off asked for (else with the
    /// default), on the user's word or when that write is finished by a send.
    /// A refusal keeps the room held: it does not say what became of the
    /// first write.
    pub(crate) async fn write_room_encryption_again(&self, room: &Room) -> Result<()> {
        let content = self
            .with_encryption_guards(|guards| match guards.rooms.get(room.room_id()) {
                Some(Kept { intent: Some(Intent::Write { content }), .. }) => Some(content.clone()),
                _ => None,
            })
            .flatten()
            .unwrap_or_else(|| serde_json::json!({ "algorithm": "m.megolm.v1.aes-sha2" }));
        let writing = self.begin_encryption_write(room.room_id(), content.clone()).await?;
        match room.send_state_event_raw("m.room.encryption", "", content).await {
            Ok(_) => {
                writing.succeeded().await;
                Ok(())
            }
            Err(error) => {
                writing.failed(&error).await;
                Err(error)
            }
        }
    }

    /// Changed for Dirac: says that this client is about to create an
    /// encrypted room. Kept in the store before this returns, with the rooms
    /// this client knows now, so that a run after a restart during the
    /// creation still holds back plaintext from the room it made; fails, and
    /// nothing should be created, if the store cannot keep it.
    ///
    /// A homeserver can list the new room, and answer that it is not
    /// encrypted, before the creation has returned. Meanwhile a send into a
    /// room that this client did not know when the creation started, which
    /// the homeserver calls unencrypted, waits until the creation has
    /// returned and is decided then.
    pub async fn begin_encrypted_create(&self) -> Result<EncryptedCreateGuard> {
        let _store = self.locks().encryption_guards_store.lock().await;
        self.load_encryption_guards().await?;
        let id = ruma::TransactionId::new().to_string();
        let known = self.rooms().iter().map(|room| room.room_id().to_owned()).collect();
        let (done, waiting) = tokio::sync::watch::channel(false);
        self.with_encryption_guards(|guards| {
            guards.creates.push(EncryptedCreate {
                stored: StoredCreate { id: id.clone(), known },
                state: CreateState::Creating(waiting),
            });
        });
        if let Err(error) = self.store_creates().await {
            self.with_encryption_guards(|guards| {
                guards.creates.retain(|create| create.stored.id != id);
            });
            let _ = done.send(true);
            return Err(error);
        }
        Ok(EncryptedCreateGuard { client: self.clone(), id, done, ended: false })
    }

    /// Changed for Dirac: says that this client created the room without
    /// encryption: no encrypted creation that ended without saying which
    /// room it made made this one.
    pub async fn room_created_unencrypted(&self, room_id: &RoomId) {
        let _store = self.locks().encryption_guards_store.lock().await;
        let changed = self
            .with_encryption_guards(|guards| {
                let mut changed = false;
                for create in &mut guards.creates {
                    changed |= create.stored.known.insert(room_id.to_owned());
                }
                changed
            })
            .unwrap_or(false);
        if changed && let Err(error) = self.store_creates().await {
            warn!(%error, "could not store the encrypted rooms being created");
        }
    }

    /// Changed for Dirac: forgets what the homeserver said of the room's
    /// encryption, also an answer still on its way: the next send asks
    /// again.
    pub(crate) fn drop_encryption_confirmation(&self, room_id: &RoomId) {
        self.with_encryption_guards(|guards| guards.drop_confirmation(room_id));
    }

    /// Changed for Dirac: waits until no encrypted room being created may be
    /// this one.
    pub(crate) async fn after_encrypted_creates(&self, room_id: &RoomId) {
        let waiting: Vec<_> = self
            .with_encryption_guards(|guards| {
                guards
                    .creates
                    .iter()
                    .filter(|create| !create.stored.known.contains(room_id))
                    .filter_map(|create| match &create.state {
                        CreateState::Creating(done) => Some(done.clone()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        for mut done in waiting {
            let _ = done.wait_for(|done| *done).await;
        }
    }

    /// Runs the hook a test set to run once a send decided to go in
    /// plaintext.
    #[cfg(test)]
    pub(crate) async fn run_encryption_decided_hook(&self) {
        let hook = self.locks().encryption_decided_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook().await;
        }
    }

    /// Runs, once, the hook a test set to run between a send's reading of a
    /// room's state and its reading of the guards.
    #[cfg(test)]
    pub(crate) fn run_encryption_read_hook(&self) {
        let hook = self.locks().encryption_read_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

impl EncryptionGuards {
    fn end_write(&mut self, room_id: &RoomId) {
        if let Some(count) = self.writes.get_mut(room_id) {
            *count -= 1;
            if *count == 0 {
                self.writes.remove(room_id);
            }
        }
    }
}

/// Changed for Dirac: held while this client writes a room's encryption state
/// event (see [`Client::begin_encryption_write`]).
#[derive(Debug)]
pub struct EncryptionWriteGuard {
    client: Client,
    room_id: OwnedRoomId,
    /// What this write recorded, if a refusal forgets it: it is the first,
    /// and the room had no record before it. Only that record is forgotten:
    /// not what another write, taken meanwhile, recorded after it.
    forget_on_refusal: Option<Intent>,
    ended: bool,
}

impl EncryptionWriteGuard {
    /// The homeserver took the write: the room is expected to be encrypted
    /// from now on.
    pub async fn succeeded(mut self) {
        self.ended = true;
        let client = self.client.clone();
        let _store = client.locks().encryption_guards_store.lock().await;
        client.with_encryption_guards(|guards| {
            guards.end_write(&self.room_id);
            guards.interrupted.remove(&self.room_id);
            guards.set(&self.room_id, Some(Intent::Expected));
        });
        if let Err(error) = client.store_room_intent(&self.room_id).await {
            // The store still keeps the write, which a later run finishes.
            warn!(room_id = %self.room_id, %error, "could not store that the room is expected to be encrypted");
        }
    }

    /// Ends the write as its error says. A refusal from the homeserver (a 4xx
    /// status) forgets a first write; any other failure may have been taken,
    /// so the write stays, to be asked about and finished (see
    /// [`Client::begin_encryption_write`]).
    pub async fn failed(self, error: &Error) {
        let refused =
            error.as_client_api_error().is_some_and(|error| error.status_code.is_client_error());
        self.ended_as(refused).await;
    }

    /// The homeserver answered that it did not take the write.
    pub async fn refused(self) {
        self.ended_as(true).await;
    }

    async fn ended_as(mut self, refused: bool) {
        self.ended = true;
        let client = self.client.clone();
        let _store = client.locks().encryption_guards_store.lock().await;
        let recorded = self.forget_on_refusal.take();
        let forgotten = client
            .with_encryption_guards(|guards| {
                guards.end_write(&self.room_id);
                if refused {
                    let forget = recorded.is_some_and(|recorded| {
                        guards.rooms.get(&self.room_id).and_then(|kept| kept.intent.as_ref())
                            == Some(&recorded)
                    }) && !guards.writes.contains_key(&self.room_id)
                        && !guards.interrupted.contains(&self.room_id);
                    if forget {
                        guards.set(&self.room_id, None);
                    }
                    forget
                } else {
                    guards.interrupted.insert(self.room_id.clone());
                    guards.drop_confirmation(&self.room_id);
                    false
                }
            })
            .unwrap_or(false);
        if forgotten && let Err(error) = client.store_room_intent(&self.room_id).await {
            warn!(room_id = %self.room_id, %error, "could not store that the encryption write was refused");
        }
    }
}

impl Drop for EncryptionWriteGuard {
    /// Dropped without saying how the write ended: it may have been taken,
    /// or not. The store keeps it, so it is asked about and finished.
    fn drop(&mut self) {
        if self.ended {
            return;
        }
        let room_id = self.room_id.clone();
        self.client.with_encryption_guards(|guards| {
            guards.end_write(&room_id);
            guards.interrupted.insert(room_id.clone());
            guards.drop_confirmation(&room_id);
        });
    }
}

/// Changed for Dirac: held while an encrypted room is being created (see
/// [`Client::begin_encrypted_create`]).
#[derive(Debug)]
pub struct EncryptedCreateGuard {
    client: Client,
    id: String,
    done: tokio::sync::watch::Sender<bool>,
    ended: bool,
}

impl EncryptedCreateGuard {
    /// The room was created: it is expected to be encrypted from now on
    /// ([`Client::expect_room_encryption`]), and the sends waiting for the
    /// creation are decided. In the store, the room's record is written
    /// first and the creation goes after it, so that a failure in between
    /// leaves the creation, which keeps the room held after a restart.
    /// Fails if the store could not keep the room's record.
    pub async fn created(mut self, room_id: &RoomId) -> Result<()> {
        self.ended = true;
        let client = self.client.clone();
        let _store = client.locks().encryption_guards_store.lock().await;
        client.with_encryption_guards(|guards| {
            guards.set(room_id, Some(Intent::Expected));
            for create in &mut guards.creates {
                if create.stored.id == self.id {
                    create.state = CreateState::Made(room_id.to_owned());
                }
            }
        });
        let _ = self.done.send(true);
        client.store_room_intent(room_id).await
    }

    /// The homeserver refused the creation (a 4xx status): it made no room,
    /// and is forgotten. Any other failure may have made one: the guard is
    /// dropped, and the creation stays (see [`EncryptedCreateGuard::drop`]).
    pub async fn refused(mut self) {
        self.ended = true;
        let client = self.client.clone();
        let _store = client.locks().encryption_guards_store.lock().await;
        client.with_encryption_guards(|guards| {
            guards.creates.retain(|create| create.stored.id != self.id);
        });
        let _ = self.done.send(true);
        if let Err(error) = client.store_creates().await {
            warn!(%error, "could not store the encrypted rooms being created");
        }
    }
}

impl Drop for EncryptedCreateGuard {
    /// A creation that ended without saying which room it made (it failed
    /// without a refusal, or its answer was lost) may have made any room
    /// this account created that the client did not know when it started:
    /// such a room is held until it is known as encrypted. What the
    /// homeserver said of the rooms the client came to know meanwhile is
    /// dropped, under the same lock, so that they are asked again.
    fn drop(&mut self) {
        if !self.ended {
            let client = &self.client;
            let rooms = client.rooms();
            client.with_encryption_guards(|guards| {
                let Some(create) =
                    guards.creates.iter_mut().find(|create| create.stored.id == self.id)
                else {
                    return;
                };
                create.state = CreateState::Left;
                let known = create.stored.known.clone();
                for room in &rooms {
                    if !known.contains(room.room_id()) {
                        guards.drop_confirmation(room.room_id());
                    }
                }
            });
        }
        let _ = self.done.send(true);
    }
}
