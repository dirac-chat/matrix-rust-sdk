// Changed for Dirac: see the history of the `dirac` branch of
// dirac-chat/matrix-rust-sdk. Copyright 2026 Marduk Institute, LLC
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

//! What the threads of a room need to know of the gaps of the room.
//!
//! A sync that skips a part of a room (a limited timeline) may skip replies of
//! any thread of it, and tells of none. Each loaded thread takes the room's
//! gap in as a gap of its own, after the events it holds, see
//! [`ThreadEventCache::take_in_room_gap`]; a thread that is not loaded does it
//! when it is, by this record of the last gap of the room, kept in the state
//! store. The last gap is enough: an event that reaches a thread loads it, so
//! a thread that is not loaded got nothing between two gaps, and reading back
//! from the last reaches everything missing.
//!
//! A sync that skips a part of a room also skips what it deleted there of the
//! events held before, in threads and in the room. No relation tells of a
//! deletion, so none is found by filling a thread's gap: the record says from
//! which event on the room's deletions are still to be read, see
//! [`super::EventCache::read_skipped_deletions`].
//!
//! [`ThreadEventCache::take_in_room_gap`]: super::ThreadEventCache

use std::sync::Arc;

use ruma::{MilliSecondsSinceUnixEpoch, OwnedEventId};
use serde::{Deserialize, Serialize};

use super::{EventCacheError, Result};
use crate::{Client, room::WeakRoom};

/// The last gap of a room.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct RoomGap {
    /// Its token. None for a room no sync skipped anything of.
    pub token: Option<String>,
    /// The token of the last gap after which the homeserver was asked how many
    /// replies the threads of the room have, see
    /// [`super::EventCache::refresh_thread_summaries`].
    #[serde(default)]
    pub counted: Option<String>,
    /// The newest event held before the oldest gap whose deletions were not
    /// read yet. None where they all were.
    #[serde(default)]
    pub deletions_after: Option<Held>,
}

/// An event held before a gap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Held {
    pub event_id: OwnedEventId,
    pub ts: MilliSecondsSinceUnixEpoch,
}

fn key(room: &crate::Room) -> Vec<u8> {
    format!("dirac.room_gap:{}", room.room_id()).into_bytes()
}

fn store_error(error: matrix_sdk_base::StoreError) -> EventCacheError {
    EventCacheError::RoomGaps(Arc::new(error))
}

/// The last gap of the room.
pub(super) async fn load(room: &WeakRoom) -> Result<RoomGap> {
    let Some(room) = room.get() else { return Ok(RoomGap::default()) };
    let client: Client = room.client();
    let value = client.state_store().get_custom_value(&key(&room)).await.map_err(store_error)?;
    Ok(value
        .and_then(|value| matrix_sdk_common::serde_helpers::from_json_slice(&value).ok())
        .unwrap_or_default())
}

async fn save(room: &WeakRoom, gap: &RoomGap) -> Result<()> {
    let Some(room) = room.get() else { return Ok(()) };
    let Ok(value) = serde_json::to_vec(gap) else { return Ok(()) };
    let client: Client = room.client();
    client.state_store().set_custom_value_no_read(&key(&room), value).await.map_err(store_error)
}

/// Keeps `token` as the last gap of the room, after the event `held`. Called
/// before the gap itself is stored, so that no thread can miss it.
///
/// This and what follows change the record under the lock on the room's state.
pub(super) async fn record(room: &WeakRoom, token: &str, held: Option<Held>) -> Result<()> {
    let gap = load(room).await?;
    if gap.token.as_deref() == Some(token) {
        return Ok(());
    }
    let deletions_after = gap.deletions_after.or(held);
    save(room, &RoomGap { token: Some(token.to_owned()), counted: gap.counted, deletions_after })
        .await
}

/// Keeps that the threads were counted after the gap `token`.
pub(super) async fn record_counted(room: &WeakRoom, token: &str) -> Result<()> {
    let gap = load(room).await?;
    save(room, &RoomGap { counted: Some(token.to_owned()), ..gap }).await
}

/// Keeps that the deletions up to the gap `token` were read. Returns whether
/// that is all: false where a sync left another gap meanwhile.
#[cfg(feature = "e2e-encryption")]
pub(super) async fn record_deletions_read(room: &WeakRoom, token: &str) -> Result<bool> {
    let gap = load(room).await?;
    if gap.token.as_deref() != Some(token) {
        return Ok(false);
    }
    save(room, &RoomGap { deletions_after: None, ..gap }).await?;
    Ok(true)
}
