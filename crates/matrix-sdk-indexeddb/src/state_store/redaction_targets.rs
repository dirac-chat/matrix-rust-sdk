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
//! (`matrix_sdk_base::store::redaction_targets`): one object store of
//! records keyed by their place, one of the targets' places keyed by the
//! hashed room and event, and the next place in the key-value store.

use std::collections::{BTreeSet, HashMap};

use indexed_db_futures::{prelude::*, transaction::Transaction};
use matrix_sdk_base::store::redaction_targets::{
    HeldRooms, REDACTION_TARGETS_CAP, RedactionTarget, RedactionTargetKind, RedactionTargetsAnswer,
    RedactionTargetsRequest, RedactionTargetsWrite, StoredRedactionTarget,
    redaction_targets_compaction,
};
use ruma::{OwnedRoomId, RoomId};
use serde::{Deserialize, Serialize};
use tracing::warn;
use wasm_bindgen::JsValue;

use super::{IndexeddbStateStore, Result, keys};

/// The key of the next place, in [`keys::KV`].
const NEXT: &str = "dirac_redaction_targets_next";

#[derive(Serialize, Deserialize)]
struct Record {
    room_id: Option<OwnedRoomId>,
    stored: StoredRedactionTarget,
}

fn seq_key(seq: u64) -> JsValue {
    JsValue::from_f64(seq as f64)
}

impl IndexeddbStateStore {
    fn target_key(&self, room_id: &RoomId, event_id: &ruma::EventId) -> JsValue {
        self.encode_key(keys::REDACTION_TARGET_KEYS, format!("{room_id}\0{event_id}"))
    }

    async fn next_target_place(&self, tx: &Transaction<'_>) -> Result<u64> {
        let kv = tx.object_store(keys::KV)?;
        let key = self.encode_key(keys::KV, NEXT);
        let next = match kv.get(&key).await? {
            Some(value) => self.deserialize_value::<u64>(&value)?,
            None => 0,
        } + 1;
        kv.put(&self.serialize_value(&next)?).with_key(key).build()?;
        Ok(next)
    }

    async fn insert_target_record(
        &self,
        tx: &Transaction<'_>,
        room_id: Option<&RoomId>,
        stored: StoredRedactionTarget,
    ) -> Result<u64> {
        let seq = self.next_target_place(tx).await?;
        let record = Record { room_id: room_id.map(ToOwned::to_owned), stored };
        tx.object_store(keys::REDACTION_TARGETS)?
            .put(&self.serialize_value(&record)?)
            .with_key(seq_key(seq))
            .build()?;
        Ok(seq)
    }

    /// Every record, in order, as read: `None` where it cannot be.
    async fn target_records(&self, tx: &Transaction<'_>) -> Result<Vec<(u64, Option<Record>)>> {
        let store = tx.object_store(keys::REDACTION_TARGETS)?;
        let mut records = Vec::new();
        if let Some(mut cursor) = store.open_cursor().await? {
            while let Some(value) = cursor.next_record::<JsValue>().await? {
                let Some(seq) = cursor.key::<JsValue>()?.and_then(|key| key.as_f64()) else {
                    continue;
                };
                records.push((seq as u64, self.deserialize_value::<Record>(&value).ok()));
            }
        }
        Ok(records)
    }

    async fn delete_target_records(&self, tx: &Transaction<'_>, seqs: &[u64]) -> Result<()> {
        let store = tx.object_store(keys::REDACTION_TARGETS)?;
        for seq in seqs {
            store.delete(&seq_key(*seq)).build()?;
        }
        Ok(())
    }

    async fn invalidate_target_rooms(
        &self,
        tx: &Transaction<'_>,
        rooms: &BTreeSet<OwnedRoomId>,
        everything: bool,
    ) -> Result<()> {
        if rooms.is_empty() && !everything {
            return Ok(());
        }
        let gone: Vec<u64> = self
            .target_records(tx)
            .await?
            .into_iter()
            .filter(|(_, record)| match record {
                Some(Record { stored: StoredRedactionTarget::Intent { .. }, .. }) => false,
                Some(Record { room_id: Some(room_id), .. }) => {
                    everything || rooms.contains(room_id)
                }
                _ => everything,
            })
            .map(|(seq, _)| seq)
            .collect();
        self.delete_target_records(tx, &gone).await?;
        if everything {
            self.insert_target_record(
                tx,
                None,
                StoredRedactionTarget::Target(RedactionTargetKind::Everything),
            )
            .await?;
        } else {
            for room_id in rooms {
                self.insert_target_record(
                    tx,
                    Some(room_id),
                    StoredRedactionTarget::Target(RedactionTargetKind::Room),
                )
                .await?;
            }
        }
        Ok(())
    }

    /// Records `write` in `tx`: the sync's or a fetch's transaction, which
    /// includes [`keys::REDACTION_TARGETS`], [`keys::REDACTION_TARGET_KEYS`]
    /// and [`keys::KV`].
    pub(super) async fn write_redaction_targets(
        &self,
        tx: &Transaction<'_>,
        write: &RedactionTargetsWrite,
    ) -> Result<()> {
        let places = tx.object_store(keys::REDACTION_TARGET_KEYS)?;
        let records = tx.object_store(keys::REDACTION_TARGETS)?;
        for (room_id, event_ids) in &write.events {
            for event_id in event_ids {
                let key = self.target_key(room_id, event_id);
                // A place whose record went (acknowledged, or replaced by an
                // invalidation) no longer keeps the target out.
                let place: Option<JsValue> = places.get(&key).await?;
                let kept: Option<JsValue> = match place.and_then(|seq| seq.as_f64()) {
                    Some(seq) => records.get(&seq_key(seq as u64)).await?,
                    None => None,
                };
                if kept.is_some() {
                    continue;
                }
                let seq = self
                    .insert_target_record(
                        tx,
                        Some(room_id),
                        StoredRedactionTarget::Target(RedactionTargetKind::Event(event_id.clone())),
                    )
                    .await?;
                places.put(&seq_key(seq)).with_key(key).build()?;
            }
        }
        self.invalidate_target_rooms(tx, &write.rooms, write.everything).await?;
        if let Some(intent) = write.retire
            && let Some(value) = records.get(&seq_key(intent)).await?
            && matches!(
                self.deserialize_value::<Record>(&value),
                Ok(Record { stored: StoredRedactionTarget::Intent { .. }, .. })
            )
        {
            records.delete(&seq_key(intent)).build()?;
        }
        self.compact_redaction_targets(tx).await
    }

    async fn compact_redaction_targets(&self, tx: &Transaction<'_>) -> Result<()> {
        if (tx.object_store(keys::REDACTION_TARGETS)?.count().await? as usize)
            <= REDACTION_TARGETS_CAP
        {
            return Ok(());
        }
        let mut counts: HashMap<OwnedRoomId, usize> = HashMap::new();
        let mut total = 0;
        for (_, record) in self.target_records(tx).await? {
            match record {
                Some(Record { stored: StoredRedactionTarget::Intent { .. }, .. }) => {}
                Some(Record { room_id: Some(room_id), .. }) => {
                    total += 1;
                    *counts.entry(room_id).or_default() += 1;
                }
                _ => total += 1,
            }
        }
        if total <= REDACTION_TARGETS_CAP {
            return Ok(());
        }
        match redaction_targets_compaction(counts.into_iter().collect(), total) {
            Some(rooms) => {
                warn!(count = rooms.len(), "too many redaction targets: rooms are invalidated");
                self.invalidate_target_rooms(tx, &rooms.into_iter().collect(), false).await
            }
            None => {
                warn!(
                    "too many redaction targets in rooms with one each: everything is invalidated"
                );
                self.invalidate_target_rooms(tx, &BTreeSet::new(), true).await
            }
        }
    }

    async fn held_redaction_rooms(&self, tx: &Transaction<'_>) -> Result<HeldRooms> {
        let mut held = HeldRooms::default();
        for (_, record) in self.target_records(tx).await? {
            match record {
                Some(Record { stored: StoredRedactionTarget::Intent { .. }, .. }) => {}
                Some(Record { room_id: Some(room_id), .. }) => {
                    held.rooms.insert(room_id);
                }
                _ => held.everything = true,
            }
        }
        Ok(held)
    }

    async fn answer_redaction_targets(
        &self,
        tx: &Transaction<'_>,
        request: RedactionTargetsRequest,
    ) -> Result<RedactionTargetsAnswer> {
        Ok(match request {
            RedactionTargetsRequest::Record(write) => {
                self.write_redaction_targets(tx, &write).await?;
                RedactionTargetsAnswer::Done
            }
            RedactionTargetsRequest::Begin { room_id, operation, incarnation } => {
                RedactionTargetsAnswer::Intent(
                    self.insert_target_record(
                        tx,
                        Some(&room_id),
                        StoredRedactionTarget::Intent { operation, incarnation },
                    )
                    .await?,
                )
            }
            RedactionTargetsRequest::Load { incarnation } => {
                let mut stale = Vec::new();
                let mut repair = RedactionTargetsWrite::default();
                for (seq, record) in self.target_records(tx).await? {
                    match record {
                        Some(Record {
                            stored: StoredRedactionTarget::Intent { incarnation: of, .. },
                            room_id,
                        }) if of != incarnation => {
                            stale.push(seq);
                            match room_id {
                                Some(room_id) => {
                                    repair.rooms.insert(room_id);
                                }
                                None => repair.everything = true,
                            }
                        }
                        _ => {}
                    }
                }
                self.delete_target_records(tx, &stale).await?;
                self.write_redaction_targets(tx, &repair).await?;
                RedactionTargetsAnswer::Held(self.held_redaction_rooms(tx).await?)
            }
            RedactionTargetsRequest::Read { limit } => {
                let mut good = Vec::new();
                let mut bad = Vec::new();
                for (seq, record) in self.target_records(tx).await? {
                    match record {
                        Some(Record { stored: StoredRedactionTarget::Target(kind), room_id }) => {
                            if good.len() < limit {
                                good.push(RedactionTarget { seq, room_id, kind });
                            }
                        }
                        Some(_) => {}
                        None => bad.push(seq),
                    }
                }
                if !bad.is_empty() {
                    // The room is inside what cannot be read here.
                    warn!(
                        count = bad.len(),
                        "redaction targets cannot be read: everything is invalidated"
                    );
                    self.delete_target_records(tx, &bad).await?;
                    self.invalidate_target_rooms(tx, &BTreeSet::new(), true).await?;
                    good = self
                        .target_records(tx)
                        .await?
                        .into_iter()
                        .filter_map(|(seq, record)| match record {
                            Some(Record {
                                stored: StoredRedactionTarget::Target(kind),
                                room_id,
                            }) => Some(RedactionTarget { seq, room_id, kind }),
                            _ => None,
                        })
                        .take(limit)
                        .collect();
                }
                RedactionTargetsAnswer::Targets(good)
            }
            RedactionTargetsRequest::Acknowledge { seqs } => {
                let records = tx.object_store(keys::REDACTION_TARGETS)?;
                for seq in seqs {
                    if let Some(value) = records.get(&seq_key(seq)).await?
                        && !matches!(
                            self.deserialize_value::<Record>(&value),
                            Ok(Record { stored: StoredRedactionTarget::Intent { .. }, .. })
                        )
                    {
                        records.delete(&seq_key(seq)).build()?;
                    }
                }
                RedactionTargetsAnswer::Held(self.held_redaction_rooms(tx).await?)
            }
        })
    }

    /// Answers `request` in one transaction of its own.
    pub(super) async fn redaction_targets_request(
        &self,
        request: RedactionTargetsRequest,
    ) -> Result<RedactionTargetsAnswer> {
        let tx = self
            .inner
            .transaction([keys::REDACTION_TARGETS, keys::REDACTION_TARGET_KEYS, keys::KV])
            .with_mode(indexed_db_futures::transaction::TransactionMode::Readwrite)
            .build()?;
        let answer = self.answer_redaction_targets(&tx, request).await?;
        tx.commit().await?;
        Ok(answer)
    }
}
