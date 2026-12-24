// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//! Added for Dirac: what a room key goes by after this client was away.
//!
//! A member list stays complete while there is no connection, but whoever was
//! removed meanwhile is still on it until the sync tells. [`Client::was_away`]
//! says that such a time is over or has begun; until the sync told of a room
//! since, no key of it is made or used by a list from before. A start needs
//! none of this: no list stored by an earlier run is taken as complete.

use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use matrix_sdk_base::RoomInfo;
use matrix_sdk_common::timeout::timeout;
use ruma::{OwnedRoomId, RoomId, UInt, api::client::sync::sync_events::msc4186 as http};

use super::Client;
use crate::Room;

/// How long a message waits for the sync to tell of its room, before the
/// room's member list is asked for instead.
const NEWS_WAIT: Duration = Duration::from_secs(3);

/// Since when the sync has not told of the rooms (see [`RoomInfo`]'s
/// `encryption_moment`), if it has not of all, and of which it has.
#[derive(Debug)]
pub(crate) struct Absence {
    since: Option<u64>,
    told: HashSet<OwnedRoomId>,
    news_wait: Duration,
}

impl Default for Absence {
    fn default() -> Self {
        Self { since: None, told: HashSet::new(), news_wait: NEWS_WAIT }
    }
}

impl Absence {
    /// Since when nothing is known of this room, if so.
    fn of(&self, room_id: &RoomId) -> Option<u64> {
        self.since.filter(|_| !self.told.contains(room_id))
    }
}

/// What a sliding sync request asks for, for what its answer tells of.
pub(crate) struct Asked {
    at: u64,
    /// The end of the range of each list that leaves no room out.
    ends: HashMap<String, Option<UInt>>,
    subscribed: Vec<OwnedRoomId>,
}

impl Asked {
    pub(crate) fn new(request: &http::Request) -> Self {
        let ends = request
            .lists
            .iter()
            .filter(|(_, list)| list.filters.as_ref().is_none_or(leaves_none_out))
            .map(|(name, list)| (name.clone(), list.ranges.iter().map(|(_, end)| *end).max()));
        Self {
            at: RoomInfo::encryption_moment(),
            ends: ends.collect(),
            subscribed: request.room_subscriptions.keys().cloned().collect(),
        }
    }

    /// Whether every room is in the range of one of the lists: another may be
    /// for a few of them only.
    fn all_rooms(&self, answer: &HashMap<String, UInt>) -> bool {
        self.ends.iter().any(|(name, end)| {
            answer.get(name).is_some_and(|count| {
                *count == UInt::MIN || end.is_some_and(|end| *count <= end + UInt::from(1u32))
            })
        })
    }
}

/// Whether a list with these filters has every room.
fn leaves_none_out(filters: &http::request::ListFilters) -> bool {
    filters.is_dm.is_none()
        && filters.is_encrypted.is_none()
        && filters.is_invite.is_none()
        && filters.room_types.is_empty()
        && filters.not_room_types.is_empty()
}

/// The rooms and the lists' counts of a sliding sync answer.
pub(crate) struct Told {
    counts: HashMap<String, UInt>,
    rooms: Vec<OwnedRoomId>,
}

impl Told {
    pub(crate) fn new(response: &http::Response) -> Self {
        let counts = response.lists.iter().map(|(name, list)| (name.clone(), list.count));
        Self { counts: counts.collect(), rooms: response.rooms.keys().cloned().collect() }
    }
}

impl Client {
    /// Added for Dirac: to be called when this client has lost touch with the
    /// homeserver or slept: until the sync has told of an encrypted room
    /// since, a message there waits a moment for it, and then asks for the
    /// room's member list, before a room key is made or used.
    pub fn was_away(&self) {
        self.inner.absence.send_modify(|absence| {
            absence.since = Some(RoomInfo::encryption_moment());
            absence.told.clear();
        });
    }

    /// How long to wait for the sync to tell of a room after an absence.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_news_wait_for_testing(&self, news_wait: Duration) {
        self.inner.absence.send_modify(|absence| absence.news_wait = news_wait);
    }

    /// The answer to a sliding sync request has been handled.
    pub(crate) fn sync_told(&self, asked: Asked, told: Told) {
        self.inner.absence.send_if_modified(|absence| {
            if absence.since.is_none_or(|since| asked.at < since) {
                return false;
            }
            if asked.all_rooms(&told.counts) {
                absence.since = None;
                absence.told.clear();
            } else {
                absence.told.extend(asked.subscribed.into_iter().chain(told.rooms));
            }
            true
        });
    }
}

impl Room {
    /// Since when the members stored may lack who left, if so.
    fn untold_since(&self, absence: &Absence) -> Option<u64> {
        absence.of(self.room_id()).filter(|since| !self.members_list_asked_since(*since))
    }

    /// Added for Dirac: whether the members stored lack nobody's leave that
    /// this client could know of: they can be gone by for something that began
    /// at `since` (`Room::members_usable_since()`), and the sync told of the
    /// room, or the list was asked for, since the last absence.
    pub fn members_known_since(&self, since: u64) -> bool {
        self.members_usable_since(since)
            && self.untold_since(&self.client.inner.absence.borrow()).is_none()
    }

    /// Added for Dirac: waits a moment, after an absence of this client
    /// ([`Client::was_away`]), for the sync to tell of the room. False where
    /// it did not and the members stored cannot be gone by.
    pub async fn told_after_absence(&self) -> bool {
        let mut absence = self.client.inner.absence.subscribe();
        let news_wait = absence.borrow().news_wait;
        let told = absence.wait_for(|absence| self.untold_since(absence).is_none());
        timeout(told, news_wait).await.is_ok()
    }

    /// Added for Dirac: waits until the member list stored can be gone by
    /// after an absence of this client ([`Client::was_away`]): the sync told
    /// of the room since, or else the list was asked for since. Does nothing
    /// where the list is not complete: it is asked for anyway.
    pub(crate) async fn catch_up_after_absence(&self) -> crate::Result<()> {
        if !self.are_members_synced() || self.told_after_absence().await {
            return Ok(());
        }
        tracing::info!(room_id = ?self.room_id(), "The sync does not answer, asking for the members");
        // The second for a first one that went with a request from before.
        for _ in 0..2 {
            let since = self.untold_since(&self.client.inner.absence.borrow());
            let Some(since) = since else { return Ok(()) };
            self.load_members_again(since).await?;
        }
        if self.untold_since(&self.client.inner.absence.borrow()).is_some() {
            return Err(crate::Error::RoomKeyRecipientsUnsettled);
        }
        Ok(())
    }
}
