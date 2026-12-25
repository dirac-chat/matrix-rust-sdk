// Added for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//! What the user took back while the homeserver may have had it already: it is
//! redacted once a sync brings it. The list is kept in the state store, so that
//! this holds when the app closes in between: which event, by its room and
//! transaction ID, and when; never what it said, nor the reason for taking it
//! back.
//!
//! An entry goes once its event was redacted, or its room left. One whose event
//! never comes goes after [`KEPT_FOR`], or when there are more than [`MOST`].

use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

use matrix_sdk_base::store::DynStateStore;
use matrix_sdk_common::locks::Mutex as SyncMutex;
use ruma::{MilliSecondsSinceUnixEpoch, OwnedRoomId, OwnedTransactionId, RoomId, TransactionId};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::warn;

/// Where the state store has the list. A version that does not know it leaves
/// it alone.
const KEY: &[u8] = b"dirac.taken_back";

/// How long an entry waits for its event. A device can be away for weeks before
/// a sync brings it; one that did not arrive never comes.
const KEPT_FOR: Duration = Duration::from_secs(60 * 24 * 60 * 60);

/// The most entries kept, over all rooms: the newest ones.
const MOST: usize = 200;

/// An entry as it is stored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Saved {
    room: OwnedRoomId,
    txn: OwnedTransactionId,
    at: MilliSecondsSinceUnixEpoch,
}

/// Who redacts the event of an entry.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Redacted {
    /// Whoever hears of it first.
    NotYet,
    /// The sync that brought it.
    BySync,
    /// The answer to its last try, which named it.
    ByAnswer,
}

#[derive(Debug)]
struct Entry {
    /// The reason the user gave, known in this run only.
    reason: Option<String>,
    at: MilliSecondsSinceUnixEpoch,
    redacted: Redacted,
}

/// What to do with an event that a sync brings.
pub(super) enum Brought {
    /// It was not taken back.
    Keep,
    /// It is redacted already: nobody is to see it.
    Hide,
    /// It is to be redacted, for this reason.
    Redact(Option<String>),
}

/// The list of one account.
#[derive(Default)]
pub(super) struct TakenBack {
    rooms: SyncMutex<BTreeMap<OwnedRoomId, HashMap<OwnedTransactionId, Entry>>>,
    /// What the store has; none until it was read. Held while it is written.
    stored: Mutex<Option<Vec<Saved>>>,
}

impl TakenBack {
    /// Whether anything of the room is on the list.
    pub fn has_any(&self, room_id: &RoomId) -> bool {
        self.rooms.lock().get(room_id).is_some_and(|room| !room.is_empty())
    }

    pub fn has(&self, room_id: &RoomId, transaction_id: &TransactionId) -> bool {
        self.rooms.lock().get(room_id).is_some_and(|room| room.contains_key(transaction_id))
    }

    /// The rooms with an entry.
    pub fn rooms(&self) -> Vec<OwnedRoomId> {
        self.rooms.lock().keys().cloned().collect()
    }

    /// Puts an event on the list, unless it is there, and stores that.
    pub async fn note(
        &self,
        store: &DynStateStore,
        room_id: &RoomId,
        transaction_id: &TransactionId,
        reason: Option<String>,
    ) {
        {
            let mut rooms = self.rooms.lock();
            let room = rooms.entry(room_id.to_owned()).or_default();
            let entry = room.entry(transaction_id.to_owned()).or_insert_with(|| Entry {
                reason: None,
                at: MilliSecondsSinceUnixEpoch::now(),
                redacted: Redacted::NotYet,
            });
            if reason.is_some() {
                entry.reason = reason;
            }
        }
        self.save(store).await;
    }

    /// Takes an event off the list.
    pub fn forget(&self, room_id: &RoomId, transaction_id: &TransactionId) {
        let mut rooms = self.rooms.lock();
        if let Some(room) = rooms.get_mut(room_id) {
            room.remove(transaction_id);
            if room.is_empty() {
                rooms.remove(room_id);
            }
        }
    }

    pub fn forget_room(&self, room_id: &RoomId) {
        self.rooms.lock().remove(room_id);
    }

    /// Takes an event off the list if it is not redacted yet. Returns whether
    /// it was there.
    pub fn forget_unredacted(&self, room_id: &RoomId, transaction_id: &TransactionId) -> bool {
        let mut rooms = self.rooms.lock();
        let Some(room) = rooms.get_mut(room_id) else { return false };
        let entry = room.get(transaction_id);
        let unredacted = entry.is_some_and(|entry| entry.redacted == Redacted::NotYet);
        if unredacted {
            room.remove(transaction_id);
            if room.is_empty() {
                rooms.remove(room_id);
            }
        }
        unredacted
    }

    /// A sync brings the event.
    pub fn brought(&self, room_id: &RoomId, transaction_id: &TransactionId) -> Brought {
        let mut rooms = self.rooms.lock();
        let entry = rooms.get_mut(room_id).and_then(|room| room.get_mut(transaction_id));
        match entry {
            None => Brought::Keep,
            Some(entry) if entry.redacted != Redacted::NotYet => Brought::Hide,
            Some(entry) => {
                entry.redacted = Redacted::BySync;
                Brought::Redact(entry.reason.clone())
            }
        }
    }

    /// The last try of the event was answered with its ID. Returns whether that
    /// is to redact it: not if a sync did.
    pub fn answered(&self, room_id: &RoomId, transaction_id: &TransactionId) -> bool {
        let mut rooms = self.rooms.lock();
        match rooms.get_mut(room_id).and_then(|room| room.get_mut(transaction_id)) {
            None => true,
            Some(entry) if entry.redacted == Redacted::BySync => false,
            Some(entry) => {
                entry.redacted = Redacted::ByAnswer;
                true
            }
        }
    }

    /// Takes in what the store has, once.
    pub async fn read(&self, store: &DynStateStore) {
        self.read_into(store, &mut *self.stored.lock().await).await;
    }

    async fn read_into(&self, store: &DynStateStore, stored: &mut Option<Vec<Saved>>) {
        if stored.is_some() {
            return;
        }
        let value = match store.get_custom_value(KEY).await {
            Ok(value) => value,
            Err(err) => {
                warn!("couldn't read what was taken back: {err}");
                return;
            }
        };
        let saved: Vec<Saved> = value
            .and_then(|value| {
                serde_json::from_slice(&value)
                    .inspect_err(|err| warn!("what was taken back starts over: {err}"))
                    .ok()
            })
            .unwrap_or_default();
        let now = MilliSecondsSinceUnixEpoch::now();
        let mut rooms = self.rooms.lock();
        for Saved { room, txn, at } in &saved {
            if now.get().saturating_sub(at.get()) > kept_for() {
                continue;
            }
            rooms.entry(room.clone()).or_default().entry(txn.clone()).or_insert(Entry {
                reason: None,
                at: *at,
                redacted: Redacted::NotYet,
            });
        }
        *stored = Some(saved);
    }

    /// Stores the list if it changed. One that cannot be stored holds for this
    /// run.
    pub async fn save(&self, store: &DynStateStore) {
        let mut stored = self.stored.lock().await;
        // Nothing is written over what was not read.
        self.read_into(store, &mut stored).await;
        let Some(before) = stored.as_mut() else { return };
        let now = self.to_store();
        if *before == now {
            return;
        }
        let written = if now.is_empty() {
            store.remove_custom_value(KEY).await.map(drop)
        } else {
            let value = serde_json::to_vec(&now).expect("IDs and times are JSON");
            store.set_custom_value_no_read(KEY, value).await
        };
        match written {
            Ok(()) => *before = now,
            Err(err) => warn!("couldn't store what was taken back: {err}"),
        }
    }

    /// The entries that still wait, the oldest first; those over [`MOST`] are
    /// forgotten.
    fn to_store(&self) -> Vec<Saved> {
        let mut waiting: Vec<_> = self
            .rooms
            .lock()
            .iter()
            .flat_map(|(room, entries)| {
                entries
                    .iter()
                    .filter(|(_, entry)| entry.redacted == Redacted::NotYet)
                    .map(|(txn, entry)| Saved {
                        room: room.clone(),
                        txn: txn.clone(),
                        at: entry.at,
                    })
            })
            .collect();
        waiting.sort_by(|a, b| (a.at, &a.txn).cmp(&(b.at, &b.txn)));
        let too_many = waiting.len().saturating_sub(MOST);
        for Saved { room, txn, .. } in waiting.drain(..too_many) {
            self.forget(&room, &txn);
        }
        waiting
    }
}

fn kept_for() -> ruma::UInt {
    ruma::UInt::try_from(KEPT_FOR.as_millis() as u64).unwrap_or(ruma::UInt::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use matrix_sdk_base::store::{DynStateStore, IntoStateStore as _, MemoryStore};
    use matrix_sdk_test::async_test;
    use ruma::{MilliSecondsSinceUnixEpoch, TransactionId, UInt, room_id};
    use serde_json::json;

    use super::{Brought, KEPT_FOR, KEY, MOST, TakenBack};

    async fn stored(store: &DynStateStore) -> Option<serde_json::Value> {
        let value = store.get_custom_value(KEY).await.unwrap()?;
        Some(serde_json::from_slice(&value).unwrap())
    }

    fn store() -> Arc<DynStateStore> {
        MemoryStore::new().into_state_store()
    }

    #[async_test]
    async fn test_an_entry_outlives_the_run_and_goes_once_it_is_settled() {
        let (store, room) = (store(), room_id!("!a:b.c"));
        let list = TakenBack::default();
        for txn in ["sync", "answer", "waits"] {
            list.note(&store, room, txn.into(), Some("a secret reason".to_owned())).await;
        }
        let kept = stored(&store).await.unwrap();
        assert_eq!(kept.as_array().unwrap().len(), 3);
        assert!(!kept.to_string().contains("secret"));
        for entry in kept.as_array().unwrap() {
            let has: Vec<_> = entry.as_object().unwrap().keys().collect();
            assert_eq!(has, ["at", "room", "txn"]);
        }

        let list = TakenBack::default();
        list.read(&store).await;
        assert!(matches!(list.brought(room, "sync".into()), Brought::Redact(None)));
        assert!(matches!(list.brought(room, "sync".into()), Brought::Hide));
        assert!(!list.answered(room, "sync".into()));
        assert!(list.answered(room, "answer".into()));
        assert!(matches!(list.brought(room, "answer".into()), Brought::Hide));
        assert!(matches!(list.brought(room, "another".into()), Brought::Keep));
        list.save(&store).await;
        assert_eq!(stored(&store).await.unwrap()[0]["txn"], "waits");
        assert_eq!(stored(&store).await.unwrap().as_array().unwrap().len(), 1);
        list.forget_room(room);
        list.save(&store).await;
        assert_eq!(stored(&store).await, None);
    }

    #[async_test]
    async fn test_entries_that_are_never_settled_are_bounded() {
        let (store, room) = (store(), room_id!("!a:b.c"));
        let now = u64::from(MilliSecondsSinceUnixEpoch::now().get());
        let old = now - KEPT_FOR.as_millis() as u64 - 60_000;
        let entry = |txn: &str, at: u64| json!({ "room": room, "txn": txn, "at": at });
        let entries = json!([entry("old", old), entry("recent", now - 60_000)]);
        store.set_custom_value(KEY, serde_json::to_vec(&entries).unwrap()).await.unwrap();
        let list = TakenBack::default();
        list.read(&store).await;
        assert!(!list.has(room, "old".into()) && list.has(room, "recent".into()));

        for _ in 0..MOST {
            list.note(&store, room, &TransactionId::new(), None).await;
        }
        assert!(!list.has(room, "recent".into()), "the oldest one goes first");
        assert_eq!(stored(&store).await.unwrap().as_array().unwrap().len(), MOST);
    }

    #[async_test]
    async fn test_a_list_that_cannot_be_read_starts_over() {
        let (store, room) = (store(), room_id!("!a:b.c"));
        store.set_custom_value(KEY, b"[{\"another\": 1}]".to_vec()).await.unwrap();
        let list = TakenBack::default();
        list.read(&store).await;
        assert!(!list.has_any(room));
        list.note(&store, room, "new".into(), None).await;
        assert_eq!(stored(&store).await.unwrap()[0]["txn"], "new");
        let at = stored(&store).await.unwrap()[0]["at"].as_u64().unwrap();
        assert!(UInt::try_from(at).unwrap() <= MilliSecondsSinceUnixEpoch::now().get());
    }
}
