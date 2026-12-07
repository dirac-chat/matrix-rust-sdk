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

//! The state store's table of pending redaction targets
//! (`matrix_sdk_base::store::redaction_targets`).

use std::collections::BTreeSet;

use matrix_sdk_base::store::redaction_targets::{
    AtLoad, HeldRooms, LostFetch, REDACTION_TARGETS_CAP, RedactionTarget, RedactionTargetKind,
    RedactionTargetsAnswer, RedactionTargetsRequest, RedactionTargetsWrite, StoredRedactionTarget,
    redaction_targets_compaction,
};
use ruma::{EventId, OwnedRoomId, RoomId};
use rusqlite::{OptionalExtension, Transaction, types::ValueRef};
use tracing::warn;

use crate::{
    error::Result,
    state_store::SqliteStateStore,
    utils::{EncryptableStore, SqliteAsyncConnExt},
};

const TABLE: &str = "redaction_targets";

/// A row as read: a cell that is not what was written is `Err`.
struct Row {
    seq: u64,
    room: std::result::Result<Option<Vec<u8>>, ()>,
    data: std::result::Result<Vec<u8>, ()>,
}

/// A cell written as a blob or null, read whatever it holds now.
fn blob_or_null(value: ValueRef<'_>) -> std::result::Result<Option<Vec<u8>>, ()> {
    match value {
        ValueRef::Null => Ok(None),
        ValueRef::Blob(bytes) => Ok(Some(bytes.to_vec())),
        _ => Err(()),
    }
}

/// What a row could be read as.
enum Read {
    Good(Option<OwnedRoomId>, StoredRedactionTarget),
    /// Its room can be read, the rest not.
    BadOfRoom(OwnedRoomId),
    /// Nothing of it can.
    Bad,
}

impl SqliteStateStore {
    fn target_key(&self, room_id: &RoomId, event_id: &EventId) -> Vec<u8> {
        self.encode_key(TABLE, format!("{room_id}\0{event_id}")).to_vec()
    }

    fn target_room_key(&self, room_id: &RoomId) -> Vec<u8> {
        self.encode_key(TABLE, room_id.as_bytes()).to_vec()
    }

    fn insert_target_row(
        &self,
        txn: &Transaction<'_>,
        room_id: Option<&RoomId>,
        target_key: Option<Vec<u8>>,
        row: &StoredRedactionTarget,
    ) -> Result<u64> {
        let intent = matches!(row, StoredRedactionTarget::Intent { .. });
        let room_key = room_id.map(|room_id| self.target_room_key(room_id));
        let room = room_id.map(|room_id| self.serialize_value(&room_id.to_owned())).transpose()?;
        let data = self.serialize_value(row)?;
        let inserted = txn
            .prepare_cached(
                "INSERT OR IGNORE INTO redaction_targets (target_key, room_key, room, intent, data) \
                 VALUES (?, ?, ?, ?, ?)",
            )?
            .execute((target_key, room_key, room, intent, data))?;
        Ok(if inserted == 0 { 0 } else { txn.last_insert_rowid() as u64 })
    }

    fn read_target_row(&self, row: &Row) -> Read {
        let room_id = match &row.room {
            Ok(Some(room)) => match self.deserialize_value::<OwnedRoomId>(room) {
                Ok(room_id) => Some(room_id),
                Err(_) => return Read::Bad,
            },
            Ok(None) => None,
            Err(()) => return Read::Bad,
        };
        let stored = row
            .data
            .as_ref()
            .ok()
            .and_then(|data| self.deserialize_value::<StoredRedactionTarget>(data).ok())
            // A target of an event or of a room names its room.
            .filter(|stored| {
                room_id.is_some()
                    || !matches!(
                        stored,
                        StoredRedactionTarget::Target(
                            RedactionTargetKind::Event(_) | RedactionTargetKind::Room
                        )
                    )
            });
        match (stored, room_id) {
            (Some(stored), room_id) => Read::Good(room_id, stored),
            (None, Some(room_id)) => Read::BadOfRoom(room_id),
            (None, None) => Read::Bad,
        }
    }

    /// The room's targets become one invalidation of it, placed last.
    fn invalidate_target_room(&self, txn: &Transaction<'_>, room_id: &RoomId) -> Result<()> {
        txn.prepare_cached("DELETE FROM redaction_targets WHERE room_key = ? AND intent = 0")?
            .execute([self.target_room_key(room_id)])?;
        self.insert_target_row(
            txn,
            Some(room_id),
            None,
            &StoredRedactionTarget::Target(RedactionTargetKind::Room),
        )?;
        Ok(())
    }

    fn invalidate_target_everything(&self, txn: &Transaction<'_>) -> Result<()> {
        txn.execute("DELETE FROM redaction_targets WHERE intent = 0", ())?;
        self.insert_target_row(
            txn,
            None,
            None,
            &StoredRedactionTarget::Target(RedactionTargetKind::Everything),
        )?;
        Ok(())
    }

    /// Records `write` in `txn`: the sync's or a fetch's transaction.
    pub(crate) fn write_redaction_targets(
        &self,
        txn: &Transaction<'_>,
        write: &RedactionTargetsWrite,
    ) -> Result<()> {
        for (room_id, event_ids) in &write.events {
            for event_id in event_ids {
                self.insert_target_row(
                    txn,
                    Some(room_id),
                    Some(self.target_key(room_id, event_id)),
                    &StoredRedactionTarget::Target(RedactionTargetKind::Event(event_id.clone())),
                )?;
            }
        }
        for room_id in &write.rooms {
            self.invalidate_target_room(txn, room_id)?;
        }
        if write.everything {
            self.invalidate_target_everything(txn)?;
        }
        if let Some(intent) = write.retire {
            txn.prepare_cached("DELETE FROM redaction_targets WHERE seq = ? AND intent = 1")?
                .execute([intent])?;
        }
        self.compact_redaction_targets(txn)
    }

    /// Keeps at most [`REDACTION_TARGETS_CAP`] targets.
    fn compact_redaction_targets(&self, txn: &Transaction<'_>) -> Result<()> {
        let total: usize =
            txn.query_row("SELECT COUNT(*) FROM redaction_targets WHERE intent = 0", (), |row| {
                row.get(0)
            })?;
        if total <= REDACTION_TARGETS_CAP {
            return Ok(());
        }
        let counts: Vec<(Vec<u8>, usize)> = txn
            .prepare(
                "SELECT room_key, COUNT(*) FROM redaction_targets \
                 WHERE intent = 0 AND room_key IS NOT NULL GROUP BY room_key",
            )?
            .query_map((), |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let Some(room_keys) = redaction_targets_compaction(counts, total) else {
            warn!("too many redaction targets in rooms with one each: everything is invalidated");
            return self.invalidate_target_everything(txn);
        };
        for room_key in room_keys {
            let room: Option<Vec<u8>> = txn
                .query_row(
                    "SELECT room FROM redaction_targets WHERE room_key = ? AND intent = 0 LIMIT 1",
                    [&room_key],
                    |row| Ok(blob_or_null(row.get_ref(0)?).ok().flatten()),
                )
                .optional()?
                .flatten();
            match room.and_then(|room| self.deserialize_value::<OwnedRoomId>(&room).ok()) {
                Some(room_id) => {
                    warn!(%room_id, "too many redaction targets: the room is invalidated");
                    self.invalidate_target_room(txn, &room_id)?;
                }
                None => return self.invalidate_target_everything(txn),
            }
        }
        Ok(())
    }

    fn held_redaction_rooms(&self, txn: &Transaction<'_>) -> Result<HeldRooms> {
        let rows: Vec<(Option<Vec<u8>>, Option<Vec<u8>>)> = txn
            .prepare(
                "SELECT room_key, MIN(room) FROM redaction_targets WHERE intent = 0 GROUP BY room_key",
            )?
            .query_map((), |row| {
                Ok((
                    blob_or_null(row.get_ref(0)?).ok().flatten(),
                    blob_or_null(row.get_ref(1)?).ok().flatten(),
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut held = HeldRooms::default();
        for (room_key, room) in rows {
            match (room_key, room.map(|room| self.deserialize_value::<OwnedRoomId>(&room))) {
                (Some(_), Some(Ok(room_id))) => {
                    held.rooms.insert(room_id);
                }
                // An invalidation of everything, or a room that cannot be
                // read: everything is held.
                _ => held.everything = true,
            }
        }
        // A lost fetch holds its room until it is asked for again.
        for lost in self.lost_fetches(txn)? {
            held.rooms.insert(lost.room_id);
        }
        Ok(held)
    }

    /// The lost fetches, in order.
    fn lost_fetches(&self, txn: &Transaction<'_>) -> Result<Vec<LostFetch>> {
        let mut lost = Vec::new();
        for row in self.select_target_rows(txn, true, usize::MAX >> 1)? {
            if let Read::Good(Some(room_id), stored) = self.read_target_row(&row)
                && stored.is_lost()
                && let StoredRedactionTarget::Intent { operation, replay: Some(replay), .. } =
                    &stored
            {
                lost.push(LostFetch {
                    seq: row.seq,
                    room_id,
                    operation: operation.clone(),
                    replay: replay.clone(),
                });
            }
        }
        Ok(lost)
    }

    fn select_target_rows(
        &self,
        txn: &Transaction<'_>,
        intents: bool,
        limit: usize,
    ) -> Result<Vec<Row>> {
        Ok(txn
            .prepare_cached(
                "SELECT seq, room, data FROM redaction_targets WHERE intent = ? ORDER BY seq LIMIT ?",
            )?
            .query_map((intents, limit as i64), |row| {
                Ok(Row {
                    seq: row.get(0)?,
                    room: blob_or_null(row.get_ref(1)?),
                    data: blob_or_null(row.get_ref(2)?).and_then(|data| data.ok_or(())),
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    fn answer_redaction_targets(
        &self,
        txn: &Transaction<'_>,
        request: RedactionTargetsRequest,
    ) -> Result<RedactionTargetsAnswer> {
        Ok(match request {
            RedactionTargetsRequest::Record(write) => {
                self.write_redaction_targets(txn, &write)?;
                RedactionTargetsAnswer::Done
            }
            RedactionTargetsRequest::Begin { room_id, operation, incarnation, replay } => {
                RedactionTargetsAnswer::Intent(self.insert_target_row(
                    txn,
                    Some(&room_id),
                    None,
                    &StoredRedactionTarget::Intent { operation, incarnation, replay },
                )?)
            }
            RedactionTargetsRequest::Lost => RedactionTargetsAnswer::Lost(self.lost_fetches(txn)?),
            RedactionTargetsRequest::Load { incarnation } => {
                let mut rooms = BTreeSet::new();
                let mut everything = false;
                for row in self.select_target_rows(txn, true, usize::MAX >> 1)? {
                    // An intent of another run is dropped or kept as lost
                    // (`AtLoad`). One that cannot be read may be this
                    // run's, or something else: its room is invalidated.
                    let room = match self.read_target_row(&row) {
                        Read::Good(room_id, stored @ StoredRedactionTarget::Intent { .. }) => {
                            match stored.at_load(&incarnation) {
                                AtLoad::Keep => continue,
                                AtLoad::Lose(lost) if room_id.is_some() => {
                                    let data = self.serialize_value(&lost)?;
                                    txn.prepare_cached(
                                        "UPDATE redaction_targets SET data = ? WHERE seq = ?",
                                    )?
                                    .execute((data, row.seq))?;
                                    continue;
                                }
                                // Begin always names the room: one that
                                // does not cannot say what it held.
                                AtLoad::Lose(_) => Some(None),
                                AtLoad::Drop => None,
                            }
                        }
                        Read::Good(Some(room_id), _) | Read::BadOfRoom(room_id) => {
                            Some(Some(room_id))
                        }
                        Read::Good(None, _) | Read::Bad => Some(None),
                    };
                    txn.prepare_cached("DELETE FROM redaction_targets WHERE seq = ?")?
                        .execute([row.seq])?;
                    match room {
                        None => {}
                        Some(Some(room_id)) => {
                            rooms.insert(room_id);
                        }
                        Some(None) => everything = true,
                    }
                }
                self.write_redaction_targets(
                    txn,
                    &RedactionTargetsWrite { rooms, everything, ..Default::default() },
                )?;
                RedactionTargetsAnswer::Held(self.held_redaction_rooms(txn)?)
            }
            RedactionTargetsRequest::Read { limit } => loop {
                let rows = self.select_target_rows(txn, false, limit)?;
                let mut good = Vec::with_capacity(rows.len());
                let mut repair = RedactionTargetsWrite::default();
                let mut bad = Vec::new();
                for row in rows {
                    match self.read_target_row(&row) {
                        Read::Good(room_id, StoredRedactionTarget::Target(kind)) => {
                            good.push(RedactionTarget { seq: row.seq, room_id, kind })
                        }
                        Read::Good(..) => {}
                        Read::BadOfRoom(room_id) => {
                            warn!(%room_id, seq = row.seq, "a redaction target cannot be read: its room is invalidated");
                            repair.rooms.insert(room_id);
                            bad.push(row.seq);
                        }
                        Read::Bad => {
                            warn!(
                                seq = row.seq,
                                "a redaction target cannot be read: everything is invalidated"
                            );
                            repair.everything = true;
                            bad.push(row.seq);
                        }
                    }
                }
                if bad.is_empty() {
                    break RedactionTargetsAnswer::Targets(good);
                }
                for seq in bad {
                    txn.prepare_cached("DELETE FROM redaction_targets WHERE seq = ?")?
                        .execute([seq])?;
                }
                self.write_redaction_targets(txn, &repair)?;
            },
            RedactionTargetsRequest::Acknowledge { seqs } => {
                for seq in seqs {
                    txn.prepare_cached(
                        "DELETE FROM redaction_targets WHERE seq = ? AND intent = 0",
                    )?
                    .execute([seq])?;
                }
                RedactionTargetsAnswer::Held(self.held_redaction_rooms(txn)?)
            }
        })
    }

    /// Answers `request` in one transaction of its own.
    pub(crate) async fn redaction_targets_request(
        &self,
        request: RedactionTargetsRequest,
    ) -> Result<RedactionTargetsAnswer> {
        let this = self.clone();
        self.write()
            .await?
            .with_immediate_transaction(move |txn| this.answer_redaction_targets(txn, request))
            .await
    }
}

#[cfg(test)]
mod tests {
    use matrix_sdk_base::{
        StateChanges, StateStore,
        store::redaction_targets::{
            REDACTION_TARGETS_CAP, RedactionTargetKind, RedactionTargetsAnswer,
            RedactionTargetsRequest, RedactionTargetsWrite,
        },
    };
    use ruma::{OwnedEventId, owned_room_id};
    use tempfile::tempdir;

    use crate::{SqliteStateStore, utils::SqliteAsyncConnExt};

    fn targets(
        answer: RedactionTargetsAnswer,
    ) -> Vec<matrix_sdk_base::store::redaction_targets::RedactionTarget> {
        match answer {
            RedactionTargetsAnswer::Targets(targets) => targets,
            other => panic!("not targets: {other:?}"),
        }
    }

    /// Targets written with a sync outlast the store: reopened, they are
    /// there. The intent of a fetch the run that stopped never finished
    /// names nothing, and is dropped without holding its room; one its
    /// consumer can ask for again is kept as lost, holding its room.
    #[tokio::test]
    async fn targets_and_intents_outlast_the_store() {
        let dir = tempdir().unwrap();
        let room = owned_room_id!("!r:localhost");
        let fetched = owned_room_id!("!f:localhost");
        let paged = owned_room_id!("!p:localhost");
        let replayable;
        {
            let store = SqliteStateStore::open(dir.path(), Some("secret")).await.unwrap();
            let mut changes = StateChanges::default();
            changes
                .redaction_targets
                .entry(room.clone())
                .or_default()
                .insert("$gone".try_into().unwrap());
            store.save_changes(&changes).await.unwrap();
            store
                .redaction_targets(RedactionTargetsRequest::Begin {
                    room_id: fetched.clone(),
                    operation: "messages".into(),
                    incarnation: "before".into(),
                    replay: None,
                })
                .await
                .unwrap();
            let RedactionTargetsAnswer::Intent(seq) = store
                .redaction_targets(RedactionTargetsRequest::Begin {
                    room_id: paged.clone(),
                    operation: "search history".into(),
                    incarnation: "before".into(),
                    replay: Some("from t9".into()),
                })
                .await
                .unwrap()
            else {
                panic!()
            };
            replayable = seq;
        }
        let store = SqliteStateStore::open(dir.path(), Some("secret")).await.unwrap();
        let RedactionTargetsAnswer::Held(held) = store
            .redaction_targets(RedactionTargetsRequest::Load { incarnation: "after".into() })
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(held.rooms, [room.clone(), paged.clone()].into_iter().collect());
        let RedactionTargetsAnswer::Lost(lost) =
            store.redaction_targets(RedactionTargetsRequest::Lost).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(
            lost,
            vec![matrix_sdk_base::store::redaction_targets::LostFetch {
                seq: replayable,
                room_id: paged.clone(),
                operation: "search history".into(),
                replay: "from t9".into(),
            }]
        );
        let read = targets(
            store.redaction_targets(RedactionTargetsRequest::Read { limit: 10 }).await.unwrap(),
        );
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].kind, RedactionTargetKind::Event("$gone".try_into().unwrap()));
        let rows: i64 = store
            .write()
            .await
            .unwrap()
            .query_row("SELECT COUNT(*) FROM redaction_targets WHERE intent = 1", (), |row| {
                row.get(0)
            })
            .await
            .unwrap();
        assert_eq!(rows, 1, "the stale intent was kept, or the lost one dropped");
    }

    /// A record that cannot be read is replaced by an invalidation of its
    /// room when the room can be read, and of everything when it cannot.
    #[tokio::test]
    async fn a_record_that_cannot_be_read_invalidates_what_it_can_name() {
        let dir = tempdir().unwrap();
        let store = SqliteStateStore::open(dir.path(), None).await.unwrap();
        let room = owned_room_id!("!r:localhost");
        let mut write = RedactionTargetsWrite::default();
        write
            .events
            .entry(room.clone())
            .or_default()
            .extend(["$a", "$b"].map(|id| OwnedEventId::try_from(id).unwrap()));
        store.redaction_targets(RedactionTargetsRequest::Record(write)).await.unwrap();
        let conn = store.write().await.unwrap();
        conn.execute("UPDATE redaction_targets SET data = x'00' WHERE seq = 1", ()).await.unwrap();
        drop(conn);
        let read = targets(
            store.redaction_targets(RedactionTargetsRequest::Read { limit: 10 }).await.unwrap(),
        );
        assert_eq!(read.len(), 1);
        assert_eq!(
            (read[0].room_id.as_ref(), &read[0].kind),
            (Some(&room), &RedactionTargetKind::Room)
        );

        let conn = store.write().await.unwrap();
        conn.execute("UPDATE redaction_targets SET room = x'00', data = x'00'", ()).await.unwrap();
        drop(conn);
        let read = targets(
            store.redaction_targets(RedactionTargetsRequest::Read { limit: 10 }).await.unwrap(),
        );
        assert_eq!(read.len(), 1);
        assert_eq!(
            (read[0].room_id.as_ref(), &read[0].kind),
            (None, &RedactionTargetKind::Everything)
        );
    }

    /// A row whose payload is not a blob, or a target of an event that
    /// names no room, is repaired like any record that cannot be read: the
    /// others are still read.
    #[tokio::test]
    async fn a_malformed_row_is_repaired_and_the_rest_read() {
        let dir = tempdir().unwrap();
        let store = SqliteStateStore::open(dir.path(), None).await.unwrap();
        let room = owned_room_id!("!r:localhost");
        let other = owned_room_id!("!o:localhost");
        let mut write = RedactionTargetsWrite::default();
        write.events.entry(room.clone()).or_default().insert("$a".try_into().unwrap());
        write.events.entry(other.clone()).or_default().insert("$b".try_into().unwrap());
        store.redaction_targets(RedactionTargetsRequest::Record(write)).await.unwrap();
        let conn = store.write().await.unwrap();
        conn.execute("UPDATE redaction_targets SET data = 'text' WHERE seq = 2", ()).await.unwrap();
        drop(conn);
        let read = targets(
            store.redaction_targets(RedactionTargetsRequest::Read { limit: 10 }).await.unwrap(),
        );
        let read: Vec<_> = read.into_iter().map(|t| (t.room_id, t.kind)).collect();
        assert_eq!(
            read,
            [
                (Some(other.clone()), RedactionTargetKind::Event("$b".try_into().unwrap())),
                (Some(room.clone()), RedactionTargetKind::Room),
            ]
        );

        // A target of an event whose room is gone names everything.
        let conn = store.write().await.unwrap();
        conn.execute("UPDATE redaction_targets SET room = NULL WHERE seq = 1", ()).await.unwrap();
        drop(conn);
        let read = targets(
            store.redaction_targets(RedactionTargetsRequest::Read { limit: 10 }).await.unwrap(),
        );
        assert_eq!(read.len(), 1);
        assert_eq!(
            (read[0].room_id.as_ref(), &read[0].kind),
            (None, &RedactionTargetKind::Everything)
        );
    }

    /// Past the cap, the room with the most becomes one invalidation with a
    /// fresh place; when every room has one, everything does.
    #[tokio::test]
    async fn past_the_cap_rooms_then_everything_are_invalidated() {
        let dir = tempdir().unwrap();
        let store = SqliteStateStore::open(dir.path(), None).await.unwrap();
        let big = owned_room_id!("!big:localhost");
        let small = owned_room_id!("!small:localhost");
        let mut write = RedactionTargetsWrite::default();
        write.events.entry(small.clone()).or_default().insert("$s".try_into().unwrap());
        write.events.entry(big.clone()).or_default().extend(
            (0..REDACTION_TARGETS_CAP).map(|n| OwnedEventId::try_from(format!("$b{n}")).unwrap()),
        );
        store.redaction_targets(RedactionTargetsRequest::Record(write)).await.unwrap();
        let read = targets(
            store.redaction_targets(RedactionTargetsRequest::Read { limit: 10 }).await.unwrap(),
        );
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].room_id.as_ref(), Some(&small));
        assert_eq!(
            (read[1].room_id.as_ref(), &read[1].kind),
            (Some(&big), &RedactionTargetKind::Room)
        );

        let mut write = RedactionTargetsWrite::default();
        for n in 0..REDACTION_TARGETS_CAP {
            write
                .events
                .entry(format!("!r{n}:localhost").try_into().unwrap())
                .or_default()
                .insert("$one".try_into().unwrap());
        }
        store.redaction_targets(RedactionTargetsRequest::Record(write)).await.unwrap();
        let read = targets(
            store.redaction_targets(RedactionTargetsRequest::Read { limit: 10 }).await.unwrap(),
        );
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].kind, RedactionTargetKind::Everything);
    }
}
