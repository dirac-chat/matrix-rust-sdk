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

//! Pending redaction targets: the IDs of events this client learned were
//! redacted, kept in the state store until a consumer (a local search
//! index) acknowledges that it applied them.
//!
//! A target is written where the client learns of it, in the same state
//! store transaction as what told it when there is one (a sync's
//! [`StateChanges`](super::StateChanges)). A one-shot fetch has no such
//! transaction: an intent naming its room is written before the request is
//! sent and replaced by the targets of its response in one transaction,
//! before the response is returned to anyone. What the response says was
//! redacted as it came is written before anything else is done with it
//! (decrypted, waited on), so that nothing it makes readable can be kept
//! before that. An intent left by an earlier run then stands for at most
//! a response read and not yet written. One its consumer can ask for again
//! (`replay`: the SDK's own fetches write their request, [`FetchReplay`])
//! is kept, holding its room, until the consumer has asked and retired it
//! ([`RedactionTargets::lost`]): a response read is all that knew of a
//! deletion it carried. Any other is dropped. Nothing turns it into an
//! invalidation of its room, which would delete what a consumer kept of
//! the room.
//!
//! Only IDs are kept, never content. At most [`REDACTION_TARGETS_CAP`]
//! targets are kept: past it, the room with the most has them replaced by
//! one invalidation of the room, and when every room has one, everything is
//! replaced by one invalidation of everything. A replacement always takes a
//! fresh sequence number, so an acknowledgement of older targets never
//! consumes it.
//!
//! [`RedactionTargets`] mirrors which rooms hold targets, in memory, for a
//! reader that must withhold them: a room is published there before the
//! write that records its targets can suspend, and released only once the
//! store holds nothing for it.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use matrix_sdk_common::{deserialized_responses::TimelineEvent, executor::spawn};
use ruma::{OwnedEventId, OwnedRoomId, RoomId, room_version_rules::RedactionRules};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tokio::sync::watch;

use super::{DynStateStore, Result};

/// The most targets kept, over all rooms.
pub const REDACTION_TARGETS_CAP: usize = 100_000;

/// What a pending target names.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RedactionTargetKind {
    /// One event of the room, redacted.
    Event(OwnedEventId),
    /// Everything of the room: its targets are not known one by one.
    Room,
    /// Everything of every room.
    Everything,
}

/// A pending target, in the order it was recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactionTarget {
    /// Its place: acknowledged by it.
    pub seq: u64,
    /// The room, but for [`RedactionTargetKind::Everything`].
    pub room_id: Option<OwnedRoomId>,
    /// What it names.
    pub kind: RedactionTargetKind,
}

/// What one transaction records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedactionTargetsWrite {
    /// Redacted events, by room.
    pub events: BTreeMap<OwnedRoomId, BTreeSet<OwnedEventId>>,
    /// Rooms invalidated whole.
    pub rooms: BTreeSet<OwnedRoomId>,
    /// Everything invalidated.
    pub everything: bool,
    /// The intent these targets answer, deleted in the same transaction.
    pub retire: Option<u64>,
}

impl RedactionTargetsWrite {
    /// Whether it records nothing and retires nothing.
    pub fn is_empty(&self) -> bool {
        self.events.values().all(BTreeSet::is_empty)
            && self.rooms.is_empty()
            && !self.everything
            && self.retire.is_none()
    }

    fn held(&self) -> impl Iterator<Item = &OwnedRoomId> {
        self.events
            .iter()
            .filter(|(_, ids)| !ids.is_empty())
            .map(|(room, _)| room)
            .chain(&self.rooms)
    }
}

/// A request to a store's table of pending targets.
#[derive(Clone, Debug)]
pub enum RedactionTargetsRequest {
    /// Records in one transaction (answers [`RedactionTargetsAnswer::Done`]).
    Record(RedactionTargetsWrite),
    /// Writes an intent for a fetch from `room_id` about to be sent
    /// (answers [`RedactionTargetsAnswer::Intent`]).
    Begin {
        /// The room fetched from.
        room_id: OwnedRoomId,
        /// What is fetched, for the logs.
        operation: String,
        /// The run writing it.
        incarnation: String,
        /// What the consumer needs to ask for the same response again, if
        /// it can (see [`AtLoad`]).
        replay: Option<String>,
    },
    /// The lost fetches, in order ([`RedactionTargetsAnswer::Lost`]).
    Lost,
    /// Drops every intent of another run, but those it keeps as lost
    /// ([`AtLoad`]), and answers the rooms held
    /// ([`RedactionTargetsAnswer::Held`]).
    Load {
        /// This run.
        incarnation: String,
    },
    /// The first `limit` targets, in order, intents left out
    /// ([`RedactionTargetsAnswer::Targets`]). A record that cannot be read
    /// is replaced, in the same transaction, by an invalidation of its room
    /// when the room can be read, else of everything.
    Read {
        /// How many at most.
        limit: usize,
    },
    /// Deletes these targets, and answers the rooms still held
    /// ([`RedactionTargetsAnswer::Held`]).
    Acknowledge {
        /// Their places.
        seqs: Vec<u64>,
    },
}

/// What a store answers to a [`RedactionTargetsRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedactionTargetsAnswer {
    /// Recorded.
    Done,
    /// The intent's place.
    Intent(u64),
    /// The rooms that hold targets.
    Held(HeldRooms),
    /// Targets, in order.
    Targets(Vec<RedactionTarget>),
    /// The lost fetches, in order.
    Lost(Vec<LostFetch>),
}

/// The rooms a store holds targets for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldRooms {
    /// Rooms with a target or an invalidation.
    pub rooms: BTreeSet<OwnedRoomId>,
    /// Whether everything is invalidated.
    pub everything: bool,
}

/// One kept record, as a store serializes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoredRedactionTarget {
    /// A target.
    Target(RedactionTargetKind),
    /// A fetch from the room was sent by `incarnation`.
    Intent {
        /// What was fetched.
        operation: String,
        /// The run that sent it; [`LOST_RUN`] once a later run found it
        /// left, with a `replay`.
        incarnation: String,
        /// What its consumer needs to ask for the same response again, if
        /// it can.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replay: Option<String>,
    },
}

/// How a one-shot fetch of the SDK's is asked for again, as its intent's
/// `replay` holds it, JSON: the path and query of its `GET` request, and
/// when it was sent, in milliseconds since the epoch. The path is empty
/// where the request could not be written down: then only a fetch of the
/// room's whole history stands for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchReplay {
    /// From `/_matrix/` on, with the query.
    pub path: String,
    /// When it was sent.
    pub at: u64,
}

/// The run an intent with a `replay` takes once a later run found it left:
/// it holds its room until its consumer asked for the same response again
/// and retired it.
pub const LOST_RUN: &str = "lost";

/// What a load of the run `incarnation` does with a stored record.
#[derive(Debug, PartialEq, Eq)]
pub enum AtLoad {
    /// Kept as it is: a target, a lost intent, or an intent of this run.
    Keep,
    /// An intent of another run that can be asked for again: kept as
    /// this, lost.
    Lose(StoredRedactionTarget),
    /// An intent of another run that cannot: its response was not kept
    /// anywhere, and it goes.
    Drop,
}

impl StoredRedactionTarget {
    /// What a load of the run `incarnation` does with this record.
    pub fn at_load(&self, incarnation: &str) -> AtLoad {
        match self {
            Self::Intent { incarnation: of, .. } if of == incarnation || of == LOST_RUN => {
                AtLoad::Keep
            }
            Self::Intent { operation, replay: Some(replay), .. } => AtLoad::Lose(Self::Intent {
                operation: operation.clone(),
                incarnation: LOST_RUN.to_owned(),
                replay: Some(replay.clone()),
            }),
            Self::Intent { .. } => AtLoad::Drop,
            Self::Target(_) => AtLoad::Keep,
        }
    }

    /// Whether this is an intent a later run found left, which holds its
    /// room.
    pub fn is_lost(&self) -> bool {
        matches!(self, Self::Intent { incarnation, .. } if incarnation == LOST_RUN)
    }
}

/// A fetch whose run stopped after it was sent and before what its response
/// says was redacted was written: its room is held until its consumer asks
/// for the same response again and retires it with what that one says
/// ([`RedactionTargets::finish`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LostFetch {
    /// The intent's place.
    pub seq: u64,
    /// The room it was fetched from.
    pub room_id: OwnedRoomId,
    /// What was fetched.
    pub operation: String,
    /// What the consumer gave to ask for it again.
    pub replay: String,
}

/// Which rooms a store holding these counts per room must invalidate whole
/// to keep at most [`REDACTION_TARGETS_CAP`] targets: `Some(rooms)` takes
/// the rooms with the most first; `None` means everything.
pub fn redaction_targets_compaction<K>(
    mut counts: Vec<(K, usize)>,
    total: usize,
) -> Option<Vec<K>> {
    let mut total = total;
    let mut rooms = Vec::new();
    counts.sort_by(|a, b| b.1.cmp(&a.1));
    for (room_id, count) in counts {
        if total <= REDACTION_TARGETS_CAP {
            break;
        }
        if count <= 1 {
            return None;
        }
        total -= count - 1;
        rooms.push(room_id);
    }
    if total > REDACTION_TARGETS_CAP { None } else { Some(rooms) }
}

/// How many times a write that landed asks the store which rooms it holds,
/// while what it is told may predate another write that landed.
const SETTLE_ROUNDS: usize = 3;

/// Which rooms are withheld from a reader.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingRooms {
    /// Rooms with targets not acknowledged.
    pub rooms: HashSet<OwnedRoomId>,
    /// Everything is.
    pub everything: bool,
}

impl PendingRooms {
    /// Whether `room_id` is withheld.
    pub fn holds(&self, room_id: &RoomId) -> bool {
        self.everything || self.rooms.contains(room_id)
    }
}

#[derive(Default)]
struct Mirror {
    /// Counts publications and landings.
    generation: u64,
    /// Each room published, with its last publication or landing.
    held: HashMap<OwnedRoomId, u64>,
    everything: Option<u64>,
    /// Rooms whose write failed: held for this run.
    failed: HashSet<OwnedRoomId>,
    failed_everything: bool,
    /// How many writes published each room and have not landed yet.
    writing: HashMap<OwnedRoomId, usize>,
    writing_everything: usize,
    loaded: bool,
}

impl Mirror {
    /// Keeps what the store holds, what was published after `since`, and
    /// what a write not landed yet publishes: its write may not be done.
    /// Whether anything changed, and whether something is kept only for
    /// being published after `since` by a write that landed: the store's
    /// answer may predate that write, so it is to be asked again.
    fn reconcile(&mut self, since: u64, held: &HeldRooms) -> (bool, bool) {
        let before = self.held.len() + usize::from(self.everything.is_some());
        let writing = &self.writing;
        let mut unsure = false;
        self.held.retain(|room_id, at| {
            if held.rooms.contains(room_id) || writing.contains_key(room_id) {
                return true;
            }
            unsure |= *at > since;
            *at > since
        });
        for room_id in &held.rooms {
            self.held.entry(room_id.clone()).or_insert(since);
        }
        if held.everything {
            self.everything.get_or_insert(since);
        } else if self.writing_everything == 0 {
            match self.everything {
                Some(at) if at <= since => self.everything = None,
                Some(_) => unsure = true,
                None => {}
            }
        }
        (before != self.held.len() + usize::from(self.everything.is_some()), unsure)
    }
}

/// The pending targets of a state store, and which rooms they withhold.
#[derive(Clone)]
pub struct RedactionTargets {
    inner: Arc<Inner>,
}

struct Inner {
    store: Arc<DynStateStore>,
    incarnation: String,
    mirror: Mutex<Mirror>,
    narrowed: AtomicU64,
    changed: watch::Sender<u64>,
}

impl std::fmt::Debug for RedactionTargets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedactionTargets").field("incarnation", &self.inner.incarnation).finish()
    }
}

impl RedactionTargets {
    pub(crate) fn new(store: Arc<DynStateStore>) -> Self {
        let incarnation = {
            use std::hash::{BuildHasher, Hasher};
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            let now = u64::from(ruma::MilliSecondsSinceUnixEpoch::now().get());
            hasher.write_u64(now);
            format!("{:016x}{now:016x}", hasher.finish())
        };
        Self {
            inner: Arc::new(Inner {
                store,
                incarnation,
                mirror: Mutex::default(),
                narrowed: AtomicU64::new(0),
                changed: watch::channel(0).0,
            }),
        }
    }

    /// Names this run: intents of another run are dropped or lost.
    pub fn incarnation(&self) -> &str {
        &self.inner.incarnation
    }

    /// Moves when what a reader may show narrows: a room newly withheld.
    pub fn narrowings(&self) -> u64 {
        self.inner.narrowed.load(Ordering::SeqCst)
    }

    /// Moves on every change of what is withheld.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.changed.subscribe()
    }

    /// The rooms withheld, `None` until the store was read ([`Self::load`]).
    pub fn pending(&self) -> Option<PendingRooms> {
        let mirror = self.inner.mirror.lock().unwrap();
        if !mirror.loaded {
            return None;
        }
        let mut rooms: HashSet<OwnedRoomId> = mirror.held.keys().cloned().collect();
        rooms.extend(mirror.failed.iter().cloned());
        Some(PendingRooms {
            rooms,
            everything: mirror.everything.is_some() || mirror.failed_everything,
        })
    }

    /// Withholds these rooms before what records them is written: the
    /// publication's generation.
    pub(crate) fn publish<'a>(
        &self,
        rooms: impl IntoIterator<Item = &'a OwnedRoomId>,
        everything: bool,
    ) -> u64 {
        let mut mirror = self.inner.mirror.lock().unwrap();
        mirror.generation += 1;
        let generation = mirror.generation;
        let mut narrowed = false;
        for room_id in rooms {
            narrowed |= mirror.held.insert(room_id.clone(), generation).is_none();
            *mirror.writing.entry(room_id.clone()).or_default() += 1;
        }
        if everything {
            narrowed |= mirror.everything.replace(generation).is_none();
            mirror.writing_everything += 1;
        }
        if narrowed {
            self.inner.narrowed.fetch_add(1, Ordering::SeqCst);
            self.inner.changed.send_modify(|n| *n += 1);
        }
        generation
    }

    /// Publishes what `changes` records, before the write.
    pub(crate) fn publish_changes(&self, events: &BTreeMap<OwnedRoomId, BTreeSet<OwnedEventId>>) {
        if events.values().any(|ids| !ids.is_empty()) {
            self.publish(events.iter().filter(|(_, ids)| !ids.is_empty()).map(|(r, _)| r), false);
        }
    }

    /// The write of what `changes` records landed (`saved`) or failed.
    pub(crate) async fn changes_landed(
        &self,
        events: &BTreeMap<OwnedRoomId, BTreeSet<OwnedEventId>>,
        saved: bool,
    ) {
        if !events.values().any(|ids| !ids.is_empty()) {
            return;
        }
        let rooms = || events.iter().filter(|(_, ids)| !ids.is_empty()).map(|(r, _)| r);
        if !saved {
            self.failed(rooms(), false);
        }
        self.landed(rooms(), false);
        if saved {
            self.settle().await;
        }
    }

    /// A write that published these rooms is done, written or not. Its
    /// rooms take the landing's generation: an answer of the store asked
    /// before it may not have seen the write, and releases none of them.
    /// Readers are woken: one woken by the publication may have read
    /// before the write.
    fn landed<'a>(&self, rooms: impl IntoIterator<Item = &'a OwnedRoomId>, everything: bool) {
        let mut mirror = self.inner.mirror.lock().unwrap();
        mirror.generation += 1;
        let generation = mirror.generation;
        for room_id in rooms {
            if let Some(count) = mirror.writing.get_mut(room_id) {
                *count -= 1;
                if *count == 0 {
                    mirror.writing.remove(room_id);
                }
            }
            if let Some(at) = mirror.held.get_mut(room_id) {
                *at = generation;
            }
        }
        if everything {
            mirror.writing_everything = mirror.writing_everything.saturating_sub(1);
            if let Some(at) = mirror.everything.as_mut() {
                *at = generation;
            }
        }
        drop(mirror);
        self.inner.changed.send_modify(|n| *n += 1);
    }

    /// Releases what the store no longer holds, once a write landed: one
    /// that added nothing, as its targets were kept already, may have been
    /// published after the acknowledgement that took them.
    async fn settle(&self) {
        // Each round asks after every write it could miss landed, but for
        // those still landing, whose own settling follows.
        for _ in 0..SETTLE_ROUNDS {
            let since = self.inner.mirror.lock().unwrap().generation;
            match self.ask(RedactionTargetsRequest::Acknowledge { seqs: Vec::new() }).await {
                Ok(RedactionTargetsAnswer::Held(held)) => {
                    let (changed, unsure) =
                        self.inner.mirror.lock().unwrap().reconcile(since, &held);
                    if changed {
                        self.inner.changed.send_modify(|n| *n += 1);
                    }
                    if !unsure {
                        return;
                    }
                }
                Ok(_) => return,
                Err(error) => {
                    tracing::warn!(%error, "could not read which rooms hold redaction targets");
                    return;
                }
            }
        }
    }

    /// A write of these rooms' targets failed: they stay withheld for this
    /// run.
    pub(crate) fn failed<'a>(
        &self,
        rooms: impl IntoIterator<Item = &'a OwnedRoomId>,
        everything: bool,
    ) {
        let mut mirror = self.inner.mirror.lock().unwrap();
        mirror.failed.extend(rooms.into_iter().cloned());
        mirror.failed_everything |= everything;
        self.inner.narrowed.fetch_add(1, Ordering::SeqCst);
        self.inner.changed.send_modify(|n| *n += 1);
    }

    async fn ask(&self, request: RedactionTargetsRequest) -> Result<RedactionTargetsAnswer> {
        self.inner.store.redaction_targets(request).await
    }

    /// Records in one transaction, withholding its rooms first. On a
    /// failure they stay withheld.
    ///
    /// The write runs to its end, in a task of its own, also when its caller
    /// is dropped meanwhile (a fetch the user stopped): a room published for
    /// a write that never lands would stay withheld for the whole run.
    pub async fn record(&self, write: RedactionTargetsWrite) -> Result<()> {
        if write.is_empty() {
            return Ok(());
        }
        self.publish(write.held(), write.everything);
        let targets = self.clone();
        spawn(async move { targets.record_published(write).await })
            .await
            .map_err(|error| super::StoreError::backend(std::io::Error::other(error.to_string())))?
    }

    /// Records what [`Self::record`] published.
    async fn record_published(&self, write: RedactionTargetsWrite) -> Result<()> {
        let recorded = self.ask(RedactionTargetsRequest::Record(write.clone())).await;
        if recorded.is_err() {
            self.failed(write.held(), write.everything);
        }
        self.landed(write.held(), write.everything);
        match recorded {
            Ok(_) => {
                self.settle().await;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Records the targets these events of `room_id` carry.
    pub async fn record_events(
        &self,
        room_id: &RoomId,
        rules: &RedactionRules,
        events: &[TimelineEvent],
    ) -> Result<()> {
        let ids = targets_of_events(events, rules);
        if ids.is_empty() {
            return Ok(());
        }
        let mut write = RedactionTargetsWrite::default();
        write.events.insert(room_id.to_owned(), ids);
        self.record(write).await
    }

    /// Writes an intent before a fetch from `room_id` is sent.
    pub async fn begin(&self, room_id: &RoomId, operation: &str) -> Result<u64> {
        self.begin_with(room_id, operation, None).await
    }

    /// Writes an intent before a fetch from `room_id` is sent that its
    /// consumer can ask for again with `replay`: left by a run that stops,
    /// it holds its room at the next start until the consumer did
    /// ([`Self::lost`]).
    pub async fn begin_replayable(
        &self,
        room_id: &RoomId,
        operation: &str,
        replay: String,
    ) -> Result<u64> {
        self.begin_with(room_id, operation, Some(replay)).await
    }

    async fn begin_with(
        &self,
        room_id: &RoomId,
        operation: &str,
        replay: Option<String>,
    ) -> Result<u64> {
        match self
            .ask(RedactionTargetsRequest::Begin {
                room_id: room_id.to_owned(),
                operation: operation.to_owned(),
                incarnation: self.inner.incarnation.clone(),
                replay,
            })
            .await?
        {
            RedactionTargetsAnswer::Intent(seq) => Ok(seq),
            other => Err(super::StoreError::Backend(
                format!("unexpected answer to an intent: {other:?}").into(),
            )),
        }
    }

    /// Replaces the intent by these targets its response carried, in one
    /// transaction.
    pub async fn finish(
        &self,
        intent: u64,
        room_id: &RoomId,
        targets: BTreeSet<OwnedEventId>,
    ) -> Result<()> {
        let mut write = RedactionTargetsWrite { retire: Some(intent), ..Default::default() };
        if !targets.is_empty() {
            write.events.insert(room_id.to_owned(), targets);
        }
        let recorded = self.record(write).await;
        if recorded.is_err() {
            // What the response carried is not written down, and the
            // response is not returned: the room stays withheld for the
            // run, and the next start drops the intent left in the store,
            // or holds its room until it is asked for again.
            self.failed([&room_id.to_owned()], false);
        }
        recorded
    }

    /// Reads which rooms the store holds, dropping or losing another run's
    /// intents first ([`AtLoad`]). Nothing is readable before.
    pub async fn load(&self) -> Result<()> {
        let since = self.inner.mirror.lock().unwrap().generation;
        let answer = self
            .ask(RedactionTargetsRequest::Load { incarnation: self.inner.incarnation.clone() })
            .await?;
        let RedactionTargetsAnswer::Held(held) = answer else {
            return Err(super::StoreError::Backend("unexpected answer to a load".into()));
        };
        {
            let mut mirror = self.inner.mirror.lock().unwrap();
            let _ = mirror.reconcile(since, &held);
            mirror.loaded = true;
        }
        self.inner.narrowed.fetch_add(1, Ordering::SeqCst);
        self.inner.changed.send_modify(|n| *n += 1);
        Ok(())
    }

    /// The fetches a run that stopped left, each holding its room until
    /// its consumer asked for the same response again and wrote what that
    /// says was redacted in its place ([`Self::finish`]).
    pub async fn lost(&self) -> Result<Vec<LostFetch>> {
        match self.ask(RedactionTargetsRequest::Lost).await? {
            RedactionTargetsAnswer::Lost(lost) => Ok(lost),
            other => Err(super::StoreError::Backend(
                format!("unexpected answer to a question for lost fetches: {other:?}").into(),
            )),
        }
    }

    /// The first `limit` targets, in order.
    pub async fn read(&self, limit: usize) -> Result<Vec<RedactionTarget>> {
        match self.ask(RedactionTargetsRequest::Read { limit }).await? {
            RedactionTargetsAnswer::Targets(targets) => Ok(targets),
            other => Err(super::StoreError::Backend(
                format!("unexpected answer to a read: {other:?}").into(),
            )),
        }
    }

    /// The consumer applied these targets: rooms with nothing left are
    /// released.
    pub async fn acknowledge(&self, seqs: Vec<u64>) -> Result<()> {
        if seqs.is_empty() {
            return Ok(());
        }
        let since = self.inner.mirror.lock().unwrap().generation;
        let answer = self.ask(RedactionTargetsRequest::Acknowledge { seqs }).await?;
        let RedactionTargetsAnswer::Held(held) = answer else {
            return Err(super::StoreError::Backend(
                "unexpected answer to an acknowledgement".into(),
            ));
        };
        let (changed, unsure) = self.inner.mirror.lock().unwrap().reconcile(since, &held);
        if changed {
            self.inner.changed.send_modify(|n| *n += 1);
        }
        if unsure {
            self.settle().await;
        }
        Ok(())
    }
}

/// The top level of an event, each part read on its own: a part that
/// cannot be read leaves the others readable.
#[derive(Deserialize)]
struct Peek<'a> {
    #[serde(rename = "type", borrow)]
    kind: Option<&'a RawValue>,
    #[serde(borrow)]
    event_id: Option<&'a RawValue>,
    #[serde(borrow)]
    unsigned: Option<&'a RawValue>,
    #[serde(borrow)]
    redacts: Option<&'a RawValue>,
    #[serde(borrow)]
    content: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct PeekContent<'a> {
    #[serde(borrow)]
    redacts: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct PeekUnsigned<'a> {
    #[serde(borrow)]
    redacted_because: Option<&'a RawValue>,
    #[serde(rename = "m.relations", borrow)]
    relations: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct PeekRelations<'a> {
    #[serde(rename = "m.replace", borrow)]
    replace: Option<&'a RawValue>,
    #[serde(rename = "m.thread", borrow)]
    thread: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct PeekThread<'a> {
    #[serde(borrow)]
    latest_event: Option<&'a RawValue>,
}

fn part<'a, T: Deserialize<'a>>(json: Option<&'a RawValue>) -> Option<T> {
    serde_json::from_str(json?.get()).ok()
}

/// The targets one event carries, its bundled events' included: what a
/// redaction redacts, by the room's rules, and the ID of a copy that is
/// already redacted.
pub fn targets_of_json(json: &RawValue, rules: &RedactionRules, out: &mut BTreeSet<OwnedEventId>) {
    targets_of_json_at(json, rules, out, 0);
}

fn targets_of_json_at(
    json: &RawValue,
    rules: &RedactionRules,
    out: &mut BTreeSet<OwnedEventId>,
    depth: usize,
) {
    let Ok(peek) = serde_json::from_str::<Peek<'_>>(json.get()) else {
        return;
    };
    if part::<String>(peek.kind).as_deref() == Some("m.room.redaction") {
        // Where the room's rules put it, else the other place, as the
        // event's own type reads it.
        let top = part::<OwnedEventId>(peek.redacts);
        let inside =
            part::<PeekContent<'_>>(peek.content).and_then(|c| part::<OwnedEventId>(c.redacts));
        let redacts = if rules.content_field_redacts { inside.or(top) } else { top.or(inside) };
        out.extend(redacts);
    }
    let Some(unsigned) = part::<PeekUnsigned<'_>>(peek.unsigned) else {
        return;
    };
    if unsigned.redacted_because.is_some_and(|because| because.get() != "null")
        && let Some(event_id) = part::<OwnedEventId>(peek.event_id)
    {
        out.insert(event_id);
    }
    // Bundles nest one level in practice; the bound keeps a hostile one
    // from recursing far.
    if depth >= 4 {
        return;
    }
    if let Some(relations) = part::<PeekRelations<'_>>(unsigned.relations) {
        if let Some(replace) = relations.replace {
            targets_of_json_at(replace, rules, out, depth + 1);
        }
        if let Some(latest) = part::<PeekThread<'_>>(relations.thread).and_then(|t| t.latest_event)
        {
            targets_of_json_at(latest, rules, out, depth + 1);
        }
    }
}

/// The targets of these events, in their delivered form (decrypted where
/// they were).
pub fn targets_of_events(
    events: &[TimelineEvent],
    rules: &RedactionRules,
) -> BTreeSet<OwnedEventId> {
    let mut out = BTreeSet::new();
    for event in events {
        targets_of_json(event.raw().json(), rules, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use ruma::{owned_room_id, room_version_rules::RoomVersionRules, serde::Raw};
    use serde_json::json;

    use super::*;

    fn targets(value: serde_json::Value) -> BTreeSet<OwnedEventId> {
        let raw = serde_json::value::to_raw_value(&value).unwrap();
        let mut out = BTreeSet::new();
        targets_of_json(&raw, &RoomVersionRules::V11.redaction, &mut out);
        out
    }

    #[test]
    fn a_redaction_a_redacted_copy_and_a_bundled_redacted_edit_are_targets() {
        let redaction = json!({
            "type": "m.room.redaction", "event_id": "$r", "sender": "@a:x",
            "origin_server_ts": 1, "content": { "redacts": "$gone" },
        });
        assert_eq!(targets(redaction), BTreeSet::from(["$gone".try_into().unwrap()]));

        let copy = json!({
            "type": "m.room.message", "event_id": "$copy", "sender": "@a:x",
            "origin_server_ts": 1, "content": {},
            "unsigned": { "redacted_because": { "type": "m.room.redaction" } },
        });
        assert_eq!(targets(copy), BTreeSet::from(["$copy".try_into().unwrap()]));

        let bundled = json!({
            "type": "m.room.message", "event_id": "$orig", "sender": "@a:x",
            "origin_server_ts": 1, "content": { "body": "hi" },
            "unsigned": { "m.relations": {
                "m.replace": {
                    "type": "m.room.message", "event_id": "$edit", "sender": "@a:x",
                    "origin_server_ts": 2, "content": {},
                    "unsigned": { "redacted_because": {} },
                },
                "m.thread": { "latest_event": {
                    "type": "m.room.redaction", "event_id": "$r2", "sender": "@a:x",
                    "origin_server_ts": 3, "content": { "redacts": "$reply" },
                } },
            } },
        });
        assert_eq!(
            targets(bundled),
            BTreeSet::from(["$edit".try_into().unwrap(), "$reply".try_into().unwrap()])
        );

        // What the event says at its top level is read whatever its
        // bundles hold.
        let copy = json!({
            "type": "m.room.message", "event_id": "$copy", "sender": "@a:x",
            "origin_server_ts": 1, "content": {},
            "unsigned": {
                "redacted_because": { "type": "m.room.redaction" },
                "m.relations": { "m.thread": 42, "m.replace": "not an event" },
            },
        });
        assert_eq!(targets(copy), BTreeSet::from(["$copy".try_into().unwrap()]));
        let redaction = json!({
            "type": "m.room.redaction", "event_id": "$r", "sender": "@a:x",
            "origin_server_ts": 1, "content": { "redacts": "$gone" },
            "unsigned": { "m.relations": { "m.thread": 42 } },
        });
        assert_eq!(targets(redaction), BTreeSet::from(["$gone".try_into().unwrap()]));

        let plain = json!({
            "type": "m.room.message", "event_id": "$p", "sender": "@a:x",
            "origin_server_ts": 1, "content": { "body": "hi" },
        });
        assert!(targets(plain).is_empty());
    }

    /// A redaction the state changes take is a pending target of the same
    /// write, whichever processor found it.
    #[test]
    fn a_redaction_the_state_changes_take_is_a_target() {
        let room = owned_room_id!("!r:x");
        let redaction = Raw::from_json(
            serde_json::value::to_raw_value(&json!({
                "type": "m.room.redaction", "event_id": "$r", "sender": "@a:x",
                "origin_server_ts": 1, "content": { "redacts": "$gone" },
            }))
            .unwrap(),
        );
        let mut changes = crate::StateChanges::default();
        changes.add_redaction(&room, ruma::event_id!("$gone"), redaction);
        assert_eq!(
            changes.redaction_targets.get(&room),
            Some(&BTreeSet::from([ruma::owned_event_id!("$gone")]))
        );
    }

    /// An acknowledgement asked before a write of the target it takes was
    /// published, and answered after that write found the target kept
    /// already: once both are done, nothing holds the room.
    #[matrix_sdk_test::async_test]
    async fn test_a_room_is_released_once_a_write_that_added_nothing_and_its_ack_are_done() {
        use crate::store::{IntoStateStore, MemoryStore};

        let targets = RedactionTargets::new(MemoryStore::new().into_state_store());
        targets.load().await.unwrap();
        let room = owned_room_id!("!r:x");
        let write = || {
            let mut write = RedactionTargetsWrite::default();
            write.events.entry(room.clone()).or_default().insert(ruma::owned_event_id!("$gone"));
            write
        };
        targets.record(write()).await.unwrap();
        assert!(targets.pending().unwrap().holds(&room));
        let seqs: Vec<u64> =
            targets.read(10).await.unwrap().into_iter().map(|target| target.seq).collect();

        // The acknowledgement starts; the same target is written again, and
        // found kept; then the acknowledgement takes it.
        let since = targets.inner.mirror.lock().unwrap().generation;
        targets.record(write()).await.unwrap();
        assert!(targets.pending().unwrap().holds(&room));
        let RedactionTargetsAnswer::Held(held) =
            targets.ask(RedactionTargetsRequest::Acknowledge { seqs }).await.unwrap()
        else {
            panic!("an acknowledgement answers what is held");
        };
        let (_, unsure) = targets.inner.mirror.lock().unwrap().reconcile(since, &held);
        assert!(unsure, "a room kept for a newer publication is to be asked about again");
        targets.settle().await;
        assert!(!targets.pending().unwrap().holds(&room));

        // A write in flight keeps its room whatever the store says.
        let since = targets.inner.mirror.lock().unwrap().generation;
        targets.publish([&room], false);
        let (_, unsure) = targets.inner.mirror.lock().unwrap().reconcile(since + 1, &held);
        assert!(!unsure);
        assert!(targets.pending().unwrap().holds(&room));
        targets.landed([&room], false);
        targets.settle().await;
        assert!(!targets.pending().unwrap().holds(&room));
    }

    /// A reader woken by a publication may read before the write lands,
    /// and find nothing: the landing wakes it again.
    #[matrix_sdk_test::async_test]
    async fn test_a_write_wakes_its_readers_once_it_landed() {
        use crate::store::{IntoStateStore, MemoryStore};

        let targets = RedactionTargets::new(MemoryStore::new().into_state_store());
        targets.load().await.unwrap();
        let room = owned_room_id!("!r:x");
        let events =
            BTreeMap::from([(room.clone(), BTreeSet::from([ruma::owned_event_id!("$gone")]))]);
        let mut woken = targets.subscribe();
        targets.publish_changes(&events);
        assert!(woken.has_changed().unwrap());
        woken.borrow_and_update();
        assert!(targets.read(10).await.unwrap().is_empty(), "the write has not landed");

        let write = RedactionTargetsWrite { events: events.clone(), ..Default::default() };
        targets.ask(RedactionTargetsRequest::Record(write)).await.unwrap();
        targets.changes_landed(&events, true).await;
        assert!(woken.has_changed().unwrap(), "the landing woke nobody");
        assert_eq!(targets.read(10).await.unwrap().len(), 1);
    }

    /// An answer of the store asked after a room was published, but read
    /// before its write landed, does not release the room once the write
    /// landed.
    #[test]
    fn an_answer_read_before_a_write_landed_releases_none_of_its_rooms() {
        use crate::store::{IntoStateStore, MemoryStore};

        let targets = RedactionTargets::new(MemoryStore::new().into_state_store());
        let room = owned_room_id!("!r:x");
        targets.publish([&room], false);
        let since = targets.inner.mirror.lock().unwrap().generation;
        let read_before = HeldRooms::default();
        targets.landed([&room], false);
        let (_, unsure) = targets.inner.mirror.lock().unwrap().reconcile(since, &read_before);
        assert!(targets.inner.mirror.lock().unwrap().held.contains_key(&room));
        assert!(unsure, "the store is to be asked again");
    }

    #[test]
    fn the_cap_takes_the_biggest_rooms_then_everything() {
        let big = owned_room_id!("!big:x");
        let small = owned_room_id!("!small:x");
        let plan = redaction_targets_compaction(
            vec![(small.clone(), 2), (big.clone(), REDACTION_TARGETS_CAP)],
            REDACTION_TARGETS_CAP + 2,
        );
        assert_eq!(plan, Some(vec![big]));
        // Every room has one: only everything at once is under the cap.
        let ones: Vec<_> = (0..=REDACTION_TARGETS_CAP)
            .map(|n| (OwnedRoomId::try_from(format!("!r{n}:x")).unwrap(), 1))
            .collect();
        assert_eq!(redaction_targets_compaction(ones, REDACTION_TARGETS_CAP + 1), None);
        assert_eq!(redaction_targets_compaction(vec![(small, 3)], 3), Some(vec![]));
    }
}
