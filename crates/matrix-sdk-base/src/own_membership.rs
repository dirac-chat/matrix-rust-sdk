// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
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

//! The account's own membership of its rooms, when a sync and this client's
//! own requests disagree about it.
//!
//! A sliding sync response can be put together by the homeserver before this
//! client joined, left or knocked on a room, and arrive after the answer to
//! that request. It then says something the homeserver no longer holds: an
//! invitation over a room this client has just joined, or a join over one it
//! has just left. Nothing in such a membership tells whether it is a late
//! copy or a new change: two invitations from the same member with the same
//! content look the same, and clocks cannot order them. Only the homeserver
//! knows.
//!
//! What can be told is which responses may be that old. Each answer to this
//! client's own change is recorded with the room ([`MembershipAction`]), on a
//! clock of the store's; each sliding sync response comes with the time its
//! request position was first sent (a retry at the same position keeps it).
//! A response whose position was sent before the answer crosses the action:
//! if its membership contradicts what the action set, it is not applied. The
//! rest of the room's entry is, the room keeps the state the action set and
//! is marked as in doubt ([`MembershipDoubt`]), and the homeserver is asked
//! what the membership is now; its answer ([`ServerMembership`]) is applied
//! as the truth, whichever way it goes (`BaseClient::settle_own_membership`).
//! A response sent after the answer is news, and is applied as it comes; but
//! not at once: Synapse answers a sync by what every one of its writers has
//! finished, and while another room's events are still being written, a
//! request sent after the answer to a join is answered as if the join had not
//! been. So for [`SYNC_LAG`] after the change, a response that contradicts it
//! is held in doubt as well, unless its stream has shown the change before.
//!
//! Every membership the store takes in advances the room's revision; a
//! question asked before the latest one is out of date
//! ([`MembershipTicket`]).

use std::collections::BTreeMap;

use ruma::{
    OwnedRoomId, RoomId,
    events::{AnyStrippedStateEvent, AnySyncStateEvent},
    serde::Raw,
    time::SystemTime,
};
use serde::{Deserialize, Serialize};

use crate::RoomState;

/// A point on the store's clock of the account's own memberships.
///
/// Taken before a request that changes or asks about a membership, it tells
/// whether the sync or this client changed that membership since; taken when
/// a sliding sync request position is first sent, it tells which of this
/// client's changes that request may have crossed. The clock counts in
/// microseconds and starts, when the store loads, above every point saved in
/// it, so that points saved before a restart compare with later ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MembershipTicket(pub(crate) u64);

/// How long after this client's own change a sliding sync response may still
/// be put together before it, though it was asked for after (measured on a
/// busy Synapse: up to 1.2 s). A contradiction in that time costs one
/// question to the homeserver.
pub(crate) const SYNC_LAG: std::time::Duration = std::time::Duration::from_secs(15);

impl MembershipTicket {
    /// Before every other ticket: the time a request was sent at when it is
    /// not known, such as a request position restored from a store.
    pub const EARLIEST: Self = Self(0);
}

/// What the homeserver said of the account's membership of a room, asked
/// outside the sync.
#[derive(Clone, Debug)]
pub enum ServerMembership {
    /// Joined, with the account's own member event if the answer had it.
    Joined(Option<Raw<AnySyncStateEvent>>),
    /// Invited, with the invitation's stripped state.
    Invited(Vec<Raw<AnyStrippedStateEvent>>),
    /// Knocking, with the knock's stripped state.
    Knocked(Vec<Raw<AnyStrippedStateEvent>>),
    /// Left or kicked, with the account's own member event if the answer had
    /// it.
    Left(Option<Raw<AnySyncStateEvent>>),
    /// Banned, with the account's own member event if the answer had it.
    Banned(Option<Raw<AnySyncStateEvent>>),
    /// No membership at all: the account was never in the room, or forgot
    /// it.
    None,
}

impl ServerMembership {
    /// The room state this answer means.
    pub fn state(&self) -> RoomState {
        match self {
            Self::Joined(_) => RoomState::Joined,
            Self::Invited(_) => RoomState::Invited,
            Self::Knocked(_) => RoomState::Knocked,
            Self::Left(_) | Self::None => RoomState::Left,
            Self::Banned(_) => RoomState::Banned,
        }
    }
}

/// A room whose membership a sync response contradicted: the room keeps the
/// state this client's own change set until the homeserver has said what it
/// is. Stored with the room, so that the question is finished after a
/// restart.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipDoubt {
    /// The room had been forgotten here, and is kept as left only to hold
    /// the doubt: it is forgotten again if the homeserver says it is neither
    /// joined, invited nor knocking.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forgotten: bool,
}

/// The answer to this client's own change of the account's membership of a
/// room: the membership it set, and when on the store's clock. Stored with
/// the room. A sliding sync response whose request position was sent before
/// `stamp` may have been put together before the change, and is not to
/// overturn it; a later one is news.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipAction {
    /// The membership the change set, or the homeserver's answer to a
    /// question since.
    pub expected: RoomState,
    /// When the answer to the change was taken in.
    pub stamp: MembershipTicket,
    /// The sync brought the change itself, before its answer or after: on
    /// that stream, a request sent after it came is news. Kept in memory
    /// only, as the stream ends with the client.
    #[serde(skip)]
    pub echo: Option<SyncEcho>,
}

/// Where the sync brought this client's own membership change: the stream,
/// and when the change was taken in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncEcho {
    /// The sliding sync stream (see [`MembershipAction::crossed_by`]).
    pub stream: u64,
    /// When the stream's change was taken in.
    pub at: MembershipTicket,
}

impl MembershipAction {
    /// Whether a sliding sync response whose request position was first
    /// sent at `sent_at`, on `stream`, may have been put together before
    /// this change. A response that does not say when is taken as one that
    /// may. One whose stream had brought the change itself, and that was sent
    /// after, may not: the stream was past it.
    pub fn crossed_by(&self, sent_at: Option<MembershipTicket>, stream: Option<u64>) -> bool {
        sent_at.is_none_or(|sent_at| sent_at < self.stamp && !self.shown_to(sent_at, stream))
    }

    /// Whether such a response may be as old as that though it was sent after
    /// the change, because the homeserver's sync lags behind ([`SYNC_LAG`]).
    pub(crate) fn may_be_missed_by(
        &self,
        sent_at: Option<MembershipTicket>,
        stream: Option<u64>,
    ) -> bool {
        self.crossed_by(sent_at, stream)
            || (self.is_recent() && !sent_at.is_some_and(|sent_at| self.shown_to(sent_at, stream)))
    }

    /// Whether `stream` had brought the change itself before `sent_at`.
    fn shown_to(&self, sent_at: MembershipTicket, stream: Option<u64>) -> bool {
        self.echo.is_some_and(|echo| Some(echo.stream) == stream && sent_at >= echo.at)
    }

    /// Whether the change was taken in less than [`SYNC_LAG`] ago. The
    /// store's clock runs on the time since the epoch.
    fn is_recent(&self) -> bool {
        let now = u64::try_from(since_epoch().as_micros()).unwrap_or(u64::MAX);
        now.saturating_sub(self.stamp.0) < SYNC_LAG.as_micros() as u64
    }
}

/// A room this client forgot, kept so that a sliding sync response put
/// together before the forget does not bring it back unasked.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct Tombstone {
    /// When the forget was taken in, on the store's clock.
    pub(crate) stamp: MembershipTicket,
    /// When, in seconds since the epoch, for dropping old ones.
    pub(crate) at: u64,
}

/// How long a tombstone is kept: a response put together before a forget
/// arrives within moments of it.
const TOMBSTONE_SECS: u64 = 24 * 60 * 60;

/// The store's clock of the account's own memberships, each room's revision
/// on it, and the rooms forgotten here. Read and written under the state
/// store's lock.
#[derive(Debug, Default)]
pub(crate) struct OwnMemberships {
    /// The last point taken.
    clock: u64,
    /// The point of the last membership each room took in.
    revisions: BTreeMap<OwnedRoomId, u64>,
    /// The last change of each room's membership a sync stream brought:
    /// the stream, when, and the membership it set.
    transitions: BTreeMap<OwnedRoomId, (u64, MembershipTicket, RoomState)>,
    /// The rooms forgotten here, saved in the store.
    tombstones: BTreeMap<OwnedRoomId, Tombstone>,
    /// A room came back since the tombstones were last saved: they are
    /// saved again once the room is ([`Self::take_unsaved`]).
    unsaved: bool,
}

/// The time since the epoch, from the clock that also runs in a browser.
fn since_epoch() -> std::time::Duration {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default()
}

fn tombstones_blob(tombstones: &BTreeMap<OwnedRoomId, Tombstone>) -> Vec<u8> {
    let now = since_epoch().as_secs();
    let kept: BTreeMap<_, _> = tombstones
        .iter()
        .filter(|(_, tombstone)| now.saturating_sub(tombstone.at) < TOMBSTONE_SECS)
        .collect();
    serde_json::to_vec(&kept).unwrap_or_default()
}

impl OwnMemberships {
    /// The key the tombstones are saved under in the state store.
    pub(crate) const TOMBSTONES_KEY: &'static [u8] = b"chat.dirac.forgotten_rooms";

    /// The current point, without moving the clock: a change taken in after
    /// it gets a later one.
    pub(crate) fn ticket(&self) -> MembershipTicket {
        MembershipTicket(self.clock)
    }

    /// Moves the clock on, and returns the new point.
    pub(crate) fn tick(&mut self) -> MembershipTicket {
        let now = u64::try_from(since_epoch().as_micros()).unwrap_or(u64::MAX);
        self.clock = (self.clock + 1).max(now);
        MembershipTicket(self.clock)
    }

    /// Makes the clock run on from a point saved in the store.
    pub(crate) fn observe(&mut self, point: MembershipTicket) {
        self.clock = self.clock.max(point.0);
    }

    /// Notes that a room took in a membership, and returns its new revision.
    pub(crate) fn note_change(&mut self, room_id: &RoomId) -> MembershipTicket {
        let point = self.tick();
        self.revisions.insert(room_id.to_owned(), point.0);
        point
    }

    /// Notes that a sync stream changed the room's membership to `state`,
    /// at `point` (from [`Self::note_change`]).
    pub(crate) fn note_transition(
        &mut self,
        room_id: &RoomId,
        stream: u64,
        point: MembershipTicket,
        state: RoomState,
    ) {
        self.transitions.insert(room_id.to_owned(), (stream, point, state));
    }

    /// Where the sync brought the room's membership to `expected` after
    /// `ticket`, if it is the last change it brought.
    pub(crate) fn echo_since(
        &self,
        room_id: &RoomId,
        ticket: MembershipTicket,
        expected: RoomState,
    ) -> Option<SyncEcho> {
        self.transitions
            .get(room_id)
            .filter(|(_, at, state)| *at > ticket && *state == expected)
            .map(|(stream, at, _)| SyncEcho { stream: *stream, at: *at })
    }

    /// Whether the room took in a membership after `ticket`.
    pub(crate) fn changed_since(&self, room_id: &RoomId, ticket: MembershipTicket) -> bool {
        self.revisions.get(room_id).is_some_and(|point| *point > ticket.0)
    }

    /// The forget of a room, if it was forgotten here.
    pub(crate) fn tombstone(&self, room_id: &RoomId) -> Option<MembershipAction> {
        self.tombstones.get(room_id).map(|tombstone| MembershipAction {
            expected: RoomState::Left,
            stamp: tombstone.stamp,
            echo: None,
        })
    }

    /// The forget of a room now: its tombstone, and the tombstones to save
    /// with it. Taken in by [`Self::buried`] once saved.
    pub(crate) fn bury(&mut self, room_id: &RoomId) -> (Tombstone, Vec<u8>) {
        let stamp = self.note_change(room_id);
        self.transitions.remove(room_id);
        let tombstone = Tombstone { stamp, at: since_epoch().as_secs() };
        let mut tombstones = self.tombstones.clone();
        tombstones.insert(room_id.to_owned(), tombstone);
        self.unsaved = false;
        (tombstone, tombstones_blob(&tombstones))
    }

    /// Takes in a tombstone of [`Self::bury`], saved.
    pub(crate) fn buried(&mut self, room_id: &RoomId, tombstone: Tombstone) {
        self.tombstones.insert(room_id.to_owned(), tombstone);
    }

    /// Drops a room's tombstone, when it is back. Says whether there was
    /// one. The tombstones are saved again once the room is saved
    /// ([`Self::take_unsaved`]): until then, the saved tombstone still
    /// protects the room, and the room that came back is newer than it.
    pub(crate) fn unbury(&mut self, room_id: &RoomId) -> bool {
        let unburied = self.tombstones.remove(room_id).is_some();
        self.unsaved |= unburied;
        unburied
    }

    /// The tombstones to save, once the rooms that came back are saved.
    pub(crate) fn take_unsaved(&mut self) -> Option<Vec<u8>> {
        std::mem::take(&mut self.unsaved).then(|| tombstones_blob(&self.tombstones))
    }

    /// Takes in the tombstones saved in the store, old ones too until
    /// [`Self::drop_old_tombstones`]: a forget cut short is finished however
    /// long ago it was.
    pub(crate) fn load_tombstones(&mut self, blob: &[u8]) {
        let Ok(saved) =
            matrix_sdk_common::serde_helpers::from_json_slice::<BTreeMap<OwnedRoomId, Tombstone>>(
                blob,
            )
        else {
            return;
        };
        for (room_id, tombstone) in saved {
            self.observe(tombstone.stamp);
            self.tombstones.insert(room_id, tombstone);
        }
    }

    /// Drops the tombstones too old to be kept.
    pub(crate) fn drop_old_tombstones(&mut self) {
        let now = since_epoch().as_secs();
        self.tombstones.retain(|_, tombstone| now.saturating_sub(tombstone.at) < TOMBSTONE_SECS);
    }

    /// Whether a room the store still holds was being forgotten when the
    /// client stopped: its tombstone is saved, and is newer than the room's
    /// last own change (a room that came back after a forget has a newer
    /// one). The forget is finished then, whether or not the room was in
    /// doubt.
    pub(crate) fn forget_unfinished(&self, room_info: &crate::RoomInfo) -> bool {
        self.tombstones.get(room_info.room_id()).is_some_and(|tombstone| {
            room_info.membership_action.is_none_or(|action| action.stamp < tombstone.stamp)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
    use matrix_sdk_test::async_test;
    use ruma::{
        RoomId, UserId,
        api::client::sync::sync_events::msc4186 as http,
        events::{
            AnyStrippedStateEvent, AnySyncStateEvent, AnySyncTimelineEvent, StateEventType,
            room::member::MembershipState,
        },
        owned_user_id, room_id,
        serde::Raw,
        user_id,
    };
    use serde_json::json;

    use super::{MembershipDoubt, MembershipTicket, ServerMembership};
    use crate::{
        BaseClient, DmRoomDefinition, RequestedRequiredStates, RoomInfoNotableUpdateReasons,
        RoomState, SessionMeta, ThreadingSupport,
        deserialized_responses::RawAnySyncOrStrippedState,
        store::{MemoryStore, RoomLoadSettings, StateChanges, StateStore, StoreConfig},
        sync::SyncResponse,
    };

    const ME: &str = "@me:localhost";

    fn me() -> &'static UserId {
        user_id!("@me:localhost")
    }

    fn hall() -> &'static RoomId {
        room_id!("!hall:localhost")
    }

    async fn client_on(store: Arc<MemoryStore>) -> BaseClient {
        let client = BaseClient::new(
            StoreConfig::new(CrossProcessLockConfig::multi_process("own-membership-tests"))
                .state_store(store),
            ThreadingSupport::Disabled,
            DmRoomDefinition::default(),
        );
        client
            .activate(
                SessionMeta { user_id: owned_user_id!("@me:localhost"), device_id: "D".into() },
                RoomLoadSettings::default(),
                #[cfg(feature = "e2e-encryption")]
                None,
            )
            .await
            .expect("the client starts");
        client
    }

    async fn client() -> BaseClient {
        client_on(Arc::new(MemoryStore::new())).await
    }

    #[async_test]
    async fn test_restart_after_unsaved_member_mark() {
        let store = Arc::new(MemoryStore::new());
        let client = client_on(store.clone()).await;
        process_sent_at(&client, &own_member("$join", "join"), client.own_membership_ticket())
            .await;
        let room = client.get_room(hall()).unwrap();
        room.mark_members_synced();
        let mut changes = StateChanges::default();
        changes.add_room(room.clone_info());
        store.save_changes(&changes).await.unwrap();

        // Stop immediately after a subscription marked the list incomplete.
        room.mark_members_missing();
        drop(room);
        drop(client);
        let restarted = client_on(store).await;
        let room = restarted.get_room(hall()).unwrap();
        assert!(room.get_member(me()).await.unwrap().is_some(), "cached members stay visible");
        assert!(!room.members_usable_since(room.members_moment()), "lost the unsaved mark");
    }

    /// A sync that skipped events and could not be saved comes again, with
    /// the same timeline: what it skipped is still missing, though the client
    /// has seen the event the timeline ends with.
    #[async_test]
    async fn test_a_gap_whose_sync_was_not_saved_still_marks_the_members() {
        let store = Arc::new(MemoryStore::new());
        let client = client_on(store.clone()).await;
        let timeline = |event_id: &str| {
            let mut room = http::response::Room::new();
            room.limited = true;
            room.timeline.push(
                Raw::new(&json!({
                    "type": "m.room.message", "event_id": event_id, "sender": "@bob:localhost",
                    "origin_server_ts": 1, "content": { "msgtype": "m.text", "body": "x" },
                }))
                .unwrap()
                .cast_unchecked(),
            );
            response(room)
        };
        let process = async |response: &http::Response| {
            let guard = client.state_store_lock().lock().await;
            client.process_sliding_sync(response, &RequestedRequiredStates::default(), &guard).await
        };
        process(&timeline("$before")).await.unwrap();
        let room = client.get_room(hall()).unwrap();
        room.mark_members_synced();

        store.fail_next_save();
        process(&timeline("$after")).await.unwrap_err();
        // Someone loads the members meanwhile, or not: the gap is told again.
        room.mark_members_synced();
        process(&timeline("$after")).await.unwrap();
        assert!(!room.are_members_synced(), "the members missed are forgotten");

        // Saved once, the same timeline skips nothing.
        room.mark_members_synced();
        process(&timeline("$after")).await.unwrap();
        assert!(room.are_members_synced());
    }

    #[async_test]
    async fn test_a_list_cannot_confirm_a_concurrent_join_it_omits() {
        use ruma::api::client::membership::get_member_events::v3 as members;

        let client = client().await;
        let room = client.get_or_create_room(hall(), RoomState::Joined);
        let sent = client.own_membership_ticket();
        let asked_at = room.state_save_counter();
        let moment = room.members_moment();
        process_sent_at(&client, &other_join("@gone:localhost"), sent).await;
        let request = members::Request::new(hall().to_owned());
        let list = members::Response::new(vec![]);
        assert!(
            !client
                .receive_all_members_since(&room, sent, asked_at, moment, &request, &list)
                .await
                .unwrap()
        );
        assert!(!room.members_usable_since(moment));
    }

    fn other_join(user: &str) -> http::Response {
        other_member(user, "join")
    }

    fn other_member(user: &str, membership: &str) -> http::Response {
        let mut entry = http::response::Room::new();
        entry.required_state.push(
            Raw::new(&json!({
                "type": "m.room.member", "state_key": user, "sender": user,
                "event_id": format!("${membership}-{user}"), "origin_server_ts": 1,
                "content": { "membership": membership },
            }))
            .unwrap()
            .cast_unchecked(),
        );
        response(entry)
    }

    /// Whoever left while the account was not in the room is still stored: no
    /// member list from before is gone by once it is back.
    #[async_test]
    async fn test_a_list_from_before_a_leave_is_none_after_the_return() {
        let client = client().await;
        let sync = async |event_id: &str, membership: &str| {
            let sent = client.own_membership_ticket();
            process_sent_at(&client, &own_member(event_id, membership), sent).await;
        };
        sync("$join", "join").await;
        let room = client.get_room(hall()).unwrap();
        room.note_members_list_asked(room.members_moment());
        assert!(room.members_usable_since(0));
        sync("$name", "join").await;
        assert!(room.members_usable_since(0));
        sync("$leave", "leave").await;
        sync("$return", "join").await;
        assert!(!room.members_usable_since(0));
    }

    #[async_test]
    async fn test_member_grant_crossing_a_full_list() {
        use ruma::api::client::membership::get_member_events::v3 as members;

        let client = client().await;
        let room = client.get_or_create_room(hall(), RoomState::Joined);
        let sent = client.own_membership_ticket();
        let since = room.members_moment();
        let request = members::Request::new(hall().to_owned());
        let list = members::Response::new(vec![]);
        assert!(
            client
                .receive_all_members_since(
                    &room,
                    sent,
                    room.state_save_counter(),
                    room.members_moment(),
                    &request,
                    &list,
                )
                .await
                .unwrap()
        );

        // A later request can bring a new member without another list.
        let later = client.own_membership_ticket();
        process_sent_at(&client, &other_join("@new:localhost"), later).await;
        assert!(room.are_members_synced());
        // A repeated join changes no recipients, even on an older request.
        process_sent_at(&client, &other_join("@new:localhost"), sent).await;
        assert!(room.are_members_synced());
        // An older request adds a member absent from the list. Even a check
        // that began before the list cannot use it after that overwrite.
        process_sent_at(&client, &other_join("@gone:localhost"), sent).await;
        assert!(!room.members_usable_since(since));
    }

    fn stripped_invite(inviter: &str) -> Raw<AnyStrippedStateEvent> {
        Raw::new(&json!({
            "type": "m.room.member",
            "sender": inviter,
            "state_key": ME,
            "content": { "membership": "invite" },
        }))
        .unwrap()
        .cast_unchecked()
    }

    fn member(event_id: &str, membership: &str, sender: &str) -> Raw<AnySyncStateEvent> {
        Raw::new(&json!({
            "type": "m.room.member",
            "sender": sender,
            "state_key": ME,
            "event_id": event_id,
            "origin_server_ts": 1,
            "content": { "membership": membership, "displayname": "Me" },
        }))
        .unwrap()
        .cast_unchecked()
    }

    fn message(event_id: &str) -> Raw<AnySyncTimelineEvent> {
        Raw::new(&json!({
            "type": "m.room.message",
            "sender": "@frank:localhost",
            "event_id": event_id,
            "origin_server_ts": 1,
            "content": { "msgtype": "m.text", "body": "hello" },
        }))
        .unwrap()
        .cast_unchecked()
    }

    /// A sliding sync response with the room as an invitation from `inviter`,
    /// as Synapse and Tuwunel send it: stripped, so that a late copy and a
    /// new invitation from the same member look the same.
    fn invitation(inviter: &str) -> http::Response {
        let mut room = http::response::Room::new();
        room.invite_state = Some(vec![stripped_invite(inviter)]);
        response(room)
    }

    /// A sliding sync response with the account's own member event in the
    /// room's required state, and a message in its timeline.
    fn own_member(event_id: &str, membership: &str) -> http::Response {
        let mut room = http::response::Room::new();
        room.required_state = vec![member(event_id, membership, ME)];
        room.timeline = vec![message(&format!("{event_id}-message"))];
        response(room)
    }

    fn response(room: http::response::Room) -> http::Response {
        let mut response = http::Response::new("1".to_owned());
        response.rooms.insert(hall().to_owned(), room);
        response
    }

    /// Processes a response whose request position was first sent at
    /// `sent_at`.
    async fn process_sent_at(
        client: &BaseClient,
        response: &http::Response,
        sent_at: MembershipTicket,
    ) -> SyncResponse {
        client
            .process_sliding_sync_sent_at(
                response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
                Some(sent_at),
            )
            .await
            .expect("the response is processed")
    }

    /// Processes a response whose request position was first sent at
    /// `sent_at` on the sliding sync stream `stream`.
    async fn process_on(
        client: &BaseClient,
        response: &http::Response,
        sent_at: MembershipTicket,
        stream: u64,
    ) -> SyncResponse {
        client
            .process_sliding_sync_sent_at_noting(
                response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
                Some(sent_at),
                Some(stream),
                &mut |_| {},
            )
            .await
            .expect("the response is processed")
    }

    /// Processes a response sent now: after every answer so far.
    async fn process(client: &BaseClient, response: &http::Response) -> SyncResponse {
        process_sent_at(client, response, client.own_membership_ticket()).await
    }

    fn state(client: &BaseClient) -> (RoomState, Option<MembershipDoubt>) {
        let room = client.get_room(hall()).expect("the room is known");
        (room.state(), room.membership_doubt())
    }

    async fn settle(client: &BaseClient, ticket: MembershipTicket, said: ServerMembership) -> bool {
        let room = client.get_room(hall()).unwrap();
        client.settle_own_membership(&room, ticket, said, || true).await.unwrap()
    }

    /// Makes this client's own changes so far older than the time in which the
    /// homeserver's sync may lag behind them.
    async fn lag_passes(client: &BaseClient) {
        let lag = super::SYNC_LAG.as_micros() as u64;
        for tombstone in client.state_store.own_memberships.lock().tombstones.values_mut() {
            tombstone.stamp.0 -= lag;
        }
        for room in client.rooms() {
            room.update_and_save_room_info(|mut info| {
                if let Some(action) = &mut info.membership_action {
                    action.stamp.0 -= lag;
                }
                (info, RoomInfoNotableUpdateReasons::empty())
            })
            .await
            .unwrap();
        }
    }

    const DOUBT: Option<MembershipDoubt> = Some(MembershipDoubt { forgotten: false });
    const FORGOTTEN: Option<MembershipDoubt> = Some(MembershipDoubt { forgotten: true });

    /// The invitation, accepted. Returns when the sliding sync request that
    /// was out during the join was sent.
    async fn invited_then_joined(client: &BaseClient) -> MembershipTicket {
        process(client, &invitation("@frank:localhost")).await;
        assert_eq!(state(client), (RoomState::Invited, None));
        let sent = client.own_membership_ticket();
        let ticket = client.own_membership_ticket();
        client.room_joined_since(hall(), None, Some(ticket)).await.unwrap();
        assert_eq!(state(client), (RoomState::Joined, None));
        sent
    }

    #[async_test]
    async fn test_a_crossing_invitation_is_held_in_doubt_until_settled() {
        let client = client().await;
        let sent = invited_then_joined(&client).await;
        let mut updates = client.room_info_notable_update_receiver();

        // The response to the request that was out during the join, and a
        // retry at its position.
        for _ in 0..2 {
            let sync = process_sent_at(&client, &invitation("@frank:localhost"), sent).await;
            assert_eq!(state(&client), (RoomState::Joined, DOUBT));
            // The invitation was not taken in.
            assert!(sync.rooms.invited.is_empty());
            let update = updates.try_recv().expect("the doubt is notified with the response");
            assert_eq!(update.room_id, hall());
            assert!(update.reasons.contains(RoomInfoNotableUpdateReasons::MEMBERSHIP_DOUBT));
        }
        let room = client.get_room(hall()).unwrap();

        // The homeserver says joined.
        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Joined(None)).await);
        assert_eq!(state(&client), (RoomState::Joined, None));
        assert_eq!(room.state(), RoomState::Joined);
    }

    #[async_test]
    async fn test_a_kick_long_after_the_join_is_news() {
        let client = client().await;
        invited_then_joined(&client).await;
        lag_passes(&client).await;

        process(&client, &own_member("$kick", "leave")).await;
        assert_eq!(state(&client), (RoomState::Left, None));
    }

    /// A busy Synapse answers a sync asked for after the join was answered as
    /// if the join had not been.
    #[async_test]
    async fn test_a_sync_that_lags_behind_the_join_does_not_undo_it() {
        let client = client().await;
        invited_then_joined(&client).await;
        for _ in 0..2 {
            let sent = client.own_membership_ticket();
            let sync = process_on(&client, &invitation("@frank:localhost"), sent, 1).await;
            assert_eq!(state(&client), (RoomState::Joined, DOUBT));
            assert!(sync.rooms.invited.is_empty());
            // The homeserver is asked, and says joined.
            let ticket = client.own_membership_ticket();
            assert!(settle(&client, ticket, ServerMembership::Joined(None)).await);
            assert_eq!(state(&client), (RoomState::Joined, None));
        }

        // The sync catches up. From then on what the same stream brings is
        // news at once, on another it is asked about.
        process_on(&client, &own_member("$join", "join"), client.own_membership_ticket(), 1).await;
        assert_eq!(state(&client), (RoomState::Joined, None));
        let sent = client.own_membership_ticket();
        process_on(&client, &invitation("@frank:localhost"), sent, 2).await;
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
        process_on(&client, &own_member("$kick", "leave"), sent, 1).await;
        assert_eq!(state(&client), (RoomState::Left, None));
    }

    /// Somebody removes the account right after it joined, before any sync
    /// showed the join: the homeserver is asked, and its answer counts.
    #[async_test]
    async fn test_a_kick_right_after_the_join_shows_once_asked() {
        let client = client().await;
        invited_then_joined(&client).await;
        process(&client, &own_member("$kick", "leave")).await;
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Left(None)).await);
        assert_eq!(state(&client), (RoomState::Left, None));
    }

    /// The same lag behind a leave: the room does not come back for a moment.
    #[async_test]
    async fn test_a_sync_that_lags_behind_a_leave_does_not_undo_it() {
        let client = client().await;
        process(&client, &own_member("$join", "join")).await;
        let ticket = client.own_membership_ticket();
        client.room_left_since(hall(), Some(ticket)).await.unwrap();
        process(&client, &own_member("$again", "join")).await;
        assert_eq!(state(&client), (RoomState::Left, DOUBT));

        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Left(None)).await);
        client.forget_room(hall()).await.unwrap();
        process(&client, &own_member("$again", "join")).await;
        assert_eq!(state(&client), (RoomState::Left, FORGOTTEN));
    }

    #[async_test]
    async fn test_news_ends_a_doubt() {
        let client = client().await;
        let sent = invited_then_joined(&client).await;
        process_sent_at(&client, &invitation("@frank:localhost"), sent).await;
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
        let ticket = client.own_membership_ticket();

        process(&client, &own_member("$join", "join")).await;
        assert_eq!(state(&client), (RoomState::Joined, None));

        // An answer to the question asked before is out of date.
        assert!(!settle(&client, ticket, ServerMembership::Left(None)).await);
        assert_eq!(state(&client), (RoomState::Joined, None));
    }

    #[async_test]
    async fn test_a_crossing_response_that_agrees_is_applied() {
        let client = client().await;
        let sent = invited_then_joined(&client).await;

        process_sent_at(&client, &own_member("$join", "join"), sent).await;
        assert_eq!(state(&client), (RoomState::Joined, None));
        let room = client.get_room(hall()).unwrap();
        let member = room.get_member(me()).await.unwrap().unwrap();
        assert_eq!(member.event().event_id().map(|id| id.as_str()), Some("$join"));
    }

    #[async_test]
    async fn test_an_echo_before_the_answer_still_records_the_join() {
        let client = client().await;
        process(&client, &invitation("@frank:localhost")).await;
        let ticket = client.own_membership_ticket();

        // The sync brings the join before its answer, on another stream than
        // the one a response is still out on.
        process_on(&client, &own_member("$join", "join"), ticket, 1).await;
        assert_eq!(state(&client), (RoomState::Joined, None));
        let sent = client.own_membership_ticket();
        client.room_joined_since(hall(), None, Some(ticket)).await.unwrap();
        assert_eq!(state(&client), (RoomState::Joined, None));
        let room = client.get_room(hall()).unwrap();
        let action = room.clone_info().membership_action().copied();
        assert_eq!(action.map(|action| action.expected), Some(RoomState::Joined));

        // A response of another stream whose request was out before the
        // answer still cannot undo the join unasked, nor one of the stream
        // that brought the join whose request was out before it.
        process_on(&client, &invitation("@frank:localhost"), sent, 2).await;
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
        process_on(&client, &invitation("@frank:localhost"), ticket, 1).await;
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
        // A later one is news.
        lag_passes(&client).await;
        process(&client, &invitation("@grace:localhost")).await;
        assert_eq!(state(&client), (RoomState::Invited, None));
    }

    #[async_test]
    async fn test_a_stream_past_the_join_brings_a_kick_or_invitation_at_once() {
        for (membership, expected) in
            [("leave", RoomState::Left), ("ban", RoomState::Banned), ("invite", RoomState::Invited)]
        {
            let client = client().await;
            process_on(&client, &invitation("@frank:localhost"), MembershipTicket::EARLIEST, 1)
                .await;
            let ticket = client.own_membership_ticket();

            // The stream brings the join itself, then its next request goes
            // out before the join's answer comes.
            process_on(&client, &own_member("$join", "join"), ticket, 1).await;
            let next = client.own_membership_ticket();
            client.room_joined_since(hall(), None, Some(ticket)).await.unwrap();
            assert_eq!(state(&client), (RoomState::Joined, None));

            // What that request brings is newer than the join: a kick, a ban
            // or a new invitation shows at once, with nothing to ask.
            let response = if membership == "invite" {
                invitation("@grace:localhost")
            } else {
                own_member("$kick", membership)
            };
            process_on(&client, &response, next, 1).await;
            assert_eq!(state(&client), (expected, None), "{membership}");
        }
    }

    #[async_test]
    async fn test_the_same_membership_brought_again_while_joining_is_no_echo() {
        let client = client().await;
        // Shown as joined, though the homeserver kicked the account and
        // invited it again; the user joins again.
        process_on(&client, &own_member("$join", "join"), MembershipTicket::EARLIEST, 1).await;
        let ticket = client.own_membership_ticket();
        // An older response brings the old join again while the join is on
        // its way.
        process_on(&client, &own_member("$join", "join"), ticket, 1).await;
        let sent = client.own_membership_ticket();
        client.room_joined_since(hall(), None, Some(ticket)).await.unwrap();
        assert_eq!(state(&client), (RoomState::Joined, None));

        // The response to the request out during the join has the invitation
        // the homeserver held before it took the join.
        process_on(&client, &invitation("@frank:localhost"), sent, 1).await;
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
    }

    #[async_test]
    async fn test_an_accepted_or_declined_invitation_shows_the_answer_while_asked() {
        for expected in [RoomState::Joined, RoomState::Left] {
            let client = client().await;
            process(&client, &invitation("@frank:localhost")).await;
            let ticket = client.own_membership_ticket();
            // The invitation comes again while the request is on its way.
            process(&client, &invitation("@frank:localhost")).await;
            if expected == RoomState::Joined {
                client.room_joined_since(hall(), None, Some(ticket)).await.unwrap();
            } else {
                client.room_left_since(hall(), Some(ticket)).await.unwrap();
            }
            // The homeserver took the request: the room shows what it set,
            // while the homeserver is asked whether the invitation is newer.
            assert_eq!(state(&client), (expected, DOUBT), "{expected:?}");
        }
    }

    #[async_test]
    async fn test_an_answer_after_a_different_change_marks_the_doubt() {
        let client = client().await;
        process(&client, &own_member("$join", "join")).await;
        let ticket = client.own_membership_ticket();
        client.room_left_since(hall(), Some(ticket)).await.unwrap();
        assert_eq!(state(&client), (RoomState::Left, None));
        lag_passes(&client).await;

        // A join, while a new invitation comes through the sync.
        let ticket = client.own_membership_ticket();
        process(&client, &invitation("@grace:localhost")).await;
        assert_eq!(state(&client), (RoomState::Invited, None));
        client.room_joined_since(hall(), None, Some(ticket)).await.unwrap();
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
        let room = client.get_room(hall()).unwrap();
        let action = *room.clone_info().membership_action().unwrap();
        assert_eq!(action.expected, RoomState::Joined);

        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Joined(None)).await);
        assert_eq!(state(&client), (RoomState::Joined, None));
    }

    #[async_test]
    async fn test_an_answer_out_of_date_does_not_clear_a_newer_doubt() {
        let client = client().await;
        let sent = invited_then_joined(&client).await;
        process_sent_at(&client, &invitation("@frank:localhost"), sent).await;
        let ticket = client.own_membership_ticket();

        // Another crossing response while the homeserver is asked.
        process_sent_at(&client, &invitation("@frank:localhost"), sent).await;
        assert!(!settle(&client, ticket, ServerMembership::Joined(None)).await);
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));

        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Joined(None)).await);
        assert_eq!(state(&client), (RoomState::Joined, None));
    }

    #[async_test]
    async fn test_a_settled_answer_is_not_undone_by_a_crossing_response() {
        let client = client().await;
        // Held as invited, though the account is in the room: the question
        // comes from outside the sync, with no join of this client's.
        process(&client, &invitation("@frank:localhost")).await;
        let sent = client.own_membership_ticket();
        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Joined(None)).await);
        assert_eq!(state(&client), (RoomState::Joined, None));

        // The response to the request out while asking still has the
        // invitation.
        process_sent_at(&client, &invitation("@frank:localhost"), sent).await;
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
    }

    #[async_test]
    async fn test_a_restart_keeps_the_doubt_and_the_protection() {
        let store = Arc::new(MemoryStore::new());
        let client = client_on(store.clone()).await;
        let sent = invited_then_joined(&client).await;
        process_sent_at(&client, &invitation("@frank:localhost"), sent).await;
        let stamp =
            client.get_room(hall()).unwrap().clone_info().membership_action().unwrap().stamp;
        drop(client);

        let client = client_on(store).await;
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
        assert!(client.own_membership_ticket() >= stamp);

        // A retry of the position saved before the restart.
        process_sent_at(&client, &invitation("@frank:localhost"), MembershipTicket::EARLIEST).await;
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));

        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Joined(None)).await);
        assert_eq!(state(&client), (RoomState::Joined, None));
    }

    #[async_test]
    async fn test_a_crossing_response_does_not_bring_back_a_forgotten_room() {
        let store = Arc::new(MemoryStore::new());
        let client = client_on(store.clone()).await;
        process(&client, &own_member("$join", "join")).await;
        let sent = client.own_membership_ticket();
        let ticket = client.own_membership_ticket();
        client.room_left_since(hall(), Some(ticket)).await.unwrap();
        client.forget_room(hall()).await.unwrap();
        assert!(client.get_room(hall()).is_none());

        // A late copy of the leave changes nothing, and keeps the forget for
        // the next copy.
        process_sent_at(&client, &own_member("$leave", "leave"), sent).await;
        assert!(client.get_room(hall()).is_none());

        // The response to the request out before the leave.
        process_sent_at(&client, &own_member("$join", "join"), sent).await;
        assert_eq!(state(&client), (RoomState::Left, FORGOTTEN));
        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::None).await);
        assert!(client.get_room(hall()).is_none());

        // The same after a restart.
        drop(client);
        let client = client_on(store).await;
        assert!(client.get_room(hall()).is_none());
        process_sent_at(&client, &own_member("$join", "join"), MembershipTicket::EARLIEST).await;
        assert_eq!(state(&client), (RoomState::Left, FORGOTTEN));

        // The homeserver has a new invitation: it is shown.
        let ticket = client.own_membership_ticket();
        let said = ServerMembership::Invited(vec![stripped_invite("@frank:localhost")]);
        assert!(settle(&client, ticket, said).await);
        assert_eq!(state(&client), (RoomState::Invited, None));
    }

    #[async_test]
    async fn test_a_forget_overtaken_by_the_sync_keeps_the_room_until_asked() {
        let client = client().await;
        process(&client, &own_member("$join", "join")).await;
        let ticket = client.own_membership_ticket();
        client.room_left_since(hall(), Some(ticket)).await.unwrap();
        lag_passes(&client).await;

        // A new invitation comes while the forget is on its way: it may be
        // newer than the forget, and stays until the homeserver is asked.
        let ticket = client.own_membership_ticket();
        process(&client, &invitation("@grace:localhost")).await;
        assert!(!client.forget_room_since(hall(), ticket).await.unwrap());
        assert_eq!(state(&client), (RoomState::Invited, FORGOTTEN));
        let ticket = client.own_membership_ticket();
        let said = ServerMembership::Invited(vec![stripped_invite("@grace:localhost")]);
        assert!(settle(&client, ticket, said).await);
        assert_eq!(state(&client), (RoomState::Invited, None));

        // Declined, and forgotten while a late copy of the invitation comes:
        // the room goes once the homeserver says it has the account as left.
        let ticket = client.own_membership_ticket();
        client.room_left_since(hall(), Some(ticket)).await.unwrap();
        let ticket = client.own_membership_ticket();
        process(&client, &invitation("@grace:localhost")).await;
        assert!(!client.forget_room_since(hall(), ticket).await.unwrap());
        assert_eq!(state(&client).1, FORGOTTEN);
        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Left(None)).await);
        assert!(client.get_room(hall()).is_none());

        // With nothing in between, the forget goes through.
        process(&client, &own_member("$leave", "leave")).await;
        let ticket = client.own_membership_ticket();
        assert!(client.forget_room_since(hall(), ticket).await.unwrap());
        assert!(client.get_room(hall()).is_none());
    }

    #[async_test]
    async fn test_a_forget_cut_short_is_finished_when_the_store_loads() {
        let store = Arc::new(MemoryStore::new());
        let client = client_on(store.clone()).await;
        process(&client, &own_member("$join", "join")).await;
        let ticket = client.own_membership_ticket();
        client.room_left_since(hall(), Some(ticket)).await.unwrap();
        let info = client.get_room(hall()).unwrap().clone_info();
        client.forget_room(hall()).await.unwrap();
        // The client stopped once the forget was saved, before the room
        // went from the store.
        let mut changes = StateChanges::default();
        changes.add_room(info);
        store.save_changes(&changes).await.unwrap();
        drop(client);

        let client = client_on(store.clone()).await;
        assert!(client.get_room(hall()).is_none());
        assert!(store.get_room_infos(&RoomLoadSettings::default()).await.unwrap().is_empty());
        // And it is still guarded against a late copy of the join.
        process_sent_at(&client, &own_member("$join", "join"), MembershipTicket::EARLIEST).await;
        assert_eq!(state(&client), (RoomState::Left, FORGOTTEN));

        // A room held for a doubt is no forget cut short.
        drop(client);
        let client = client_on(store).await;
        assert_eq!(state(&client), (RoomState::Left, FORGOTTEN));
    }

    #[async_test]
    async fn test_a_forget_of_a_room_in_doubt_cut_short_is_finished() {
        for old in [false, true] {
            let store = Arc::new(MemoryStore::new());
            let client = client_on(store.clone()).await;
            let sent = invited_then_joined(&client).await;
            process_sent_at(&client, &invitation("@frank:localhost"), sent).await;
            assert_eq!(state(&client), (RoomState::Joined, DOUBT));
            let info = client.get_room(hall()).unwrap().clone_info();
            let ticket = client.own_membership_ticket();
            assert!(client.forget_room_since(hall(), ticket).await.unwrap());
            // The client stopped once the forget was saved, before the room
            // went from the store; perhaps not started again for days.
            let mut changes = StateChanges::default();
            changes.add_room(info);
            store.save_changes(&changes).await.unwrap();
            if old {
                let blob = store
                    .get_custom_value(super::OwnMemberships::TOMBSTONES_KEY)
                    .await
                    .unwrap()
                    .unwrap();
                let mut saved: serde_json::Value = serde_json::from_slice(&blob).unwrap();
                saved[hall().as_str()]["at"] = json!(1);
                store
                    .set_custom_value(
                        super::OwnMemberships::TOMBSTONES_KEY,
                        serde_json::to_vec(&saved).unwrap(),
                    )
                    .await
                    .unwrap();
            }
            drop(client);

            let client = client_on(store.clone()).await;
            assert!(client.get_room(hall()).is_none(), "old: {old}");
            assert!(store.get_room_infos(&RoomLoadSettings::default()).await.unwrap().is_empty());
        }
    }

    #[async_test]
    async fn test_a_room_back_after_a_forget_survives_a_stop_before_the_forget_goes() {
        let store = Arc::new(MemoryStore::new());
        let client = client_on(store.clone()).await;
        process(&client, &own_member("$join", "join")).await;
        let ticket = client.own_membership_ticket();
        client.room_left_since(hall(), Some(ticket)).await.unwrap();
        client.forget_room(hall()).await.unwrap();
        let forgotten =
            store.get_custom_value(super::OwnMemberships::TOMBSTONES_KEY).await.unwrap();

        lag_passes(&client).await;

        // A new invitation brings the room back. The client stops after the
        // room is saved, before its tombstone goes.
        process(&client, &invitation("@grace:localhost")).await;
        assert_eq!(state(&client), (RoomState::Invited, None));
        store
            .set_custom_value(super::OwnMemberships::TOMBSTONES_KEY, forgotten.unwrap())
            .await
            .unwrap();
        drop(client);

        let client = client_on(store).await;
        assert_eq!(state(&client), (RoomState::Invited, None));
    }

    #[async_test]
    async fn test_no_membership_on_the_homeserver_forgets_the_room() {
        let store = Arc::new(MemoryStore::new());
        let client = client_on(store.clone()).await;
        process(&client, &own_member("$join", "join")).await;
        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::None).await);
        // Nothing stays that says the account joined.
        assert!(client.get_room(hall()).is_none());
        assert!(
            client
                .state_store()
                .get_state_event(hall(), StateEventType::RoomMember, ME)
                .await
                .unwrap()
                .is_none()
        );
        drop(client);
        let client = client_on(store).await;
        assert!(client.get_room(hall()).is_none());
    }

    #[async_test]
    async fn test_a_forgotten_room_comes_back_as_news() {
        let client = client().await;
        process(&client, &own_member("$join", "join")).await;
        let ticket = client.own_membership_ticket();
        client.room_left_since(hall(), Some(ticket)).await.unwrap();
        client.forget_room(hall()).await.unwrap();
        lag_passes(&client).await;

        process(&client, &invitation("@frank:localhost")).await;
        assert_eq!(state(&client), (RoomState::Invited, None));
    }

    #[async_test]
    async fn test_a_disputed_entry_keeps_its_timeline() {
        let client = client().await;
        process(&client, &own_member("$join", "join")).await;
        let sent = client.own_membership_ticket();
        let ticket = client.own_membership_ticket();
        client.room_left_since(hall(), Some(ticket)).await.unwrap();

        // A response put together before the leave, with a message.
        let sync = process_sent_at(&client, &own_member("$old", "join"), sent).await;
        assert_eq!(state(&client), (RoomState::Left, DOUBT));
        let update = sync.rooms.left.get(hall()).expect("the room's entry went through");
        let event_ids: Vec<_> = update
            .timeline
            .events
            .iter()
            .filter_map(|event| event.raw().get_field::<String>("event_id").ok().flatten())
            .collect();
        assert_eq!(event_ids, ["$old-message"]);
    }

    #[async_test]
    async fn test_settling_goes_through_the_sync_paths_and_saves() {
        let store = Arc::new(MemoryStore::new());
        let client = client_on(store.clone()).await;
        let sent = invited_then_joined(&client).await;
        process_sent_at(&client, &invitation("@frank:localhost"), sent).await;

        let ticket = client.own_membership_ticket();
        let join = member("$join", "join", ME);
        assert!(settle(&client, ticket, ServerMembership::Joined(Some(join))).await);
        let room = client.get_room(hall()).unwrap();
        let own = room.get_member(me()).await.unwrap().expect("the own member is recorded");
        assert_eq!(*own.membership(), MembershipState::Join);
        assert_eq!(own.display_name(), Some("Me"));
        assert!(room.joined_user_ids().await.unwrap().iter().any(|user| user == me()));

        let ticket = client.own_membership_ticket();
        let ban = member("$ban", "ban", "@boss:localhost");
        assert!(settle(&client, ticket, ServerMembership::Banned(Some(ban))).await);
        assert_eq!(room.state(), RoomState::Banned);
        let own = room.get_member(me()).await.unwrap().unwrap();
        assert_eq!(*own.membership(), MembershipState::Ban);

        let ticket = client.own_membership_ticket();
        let said = ServerMembership::Invited(vec![stripped_invite("@frank:localhost")]);
        assert!(settle(&client, ticket, said).await);
        assert!(matches!(
            client
                .state_store()
                .get_state_event(hall(), StateEventType::RoomMember, ME)
                .await
                .unwrap(),
            Some(RawAnySyncOrStrippedState::Stripped(_))
        ));

        drop(client);
        let client = client_on(store).await;
        assert_eq!(state(&client), (RoomState::Invited, None));
    }

    #[async_test]
    async fn test_an_answer_without_the_own_member_event_removes_what_it_contradicts() {
        let store = Arc::new(MemoryStore::new());
        let client = client_on(store.clone()).await;
        process(&client, &own_member("$join", "join")).await;
        let room = client.get_room(hall()).unwrap();
        assert!(room.joined_user_ids().await.unwrap().iter().any(|user| user == me()));

        // Kicked, by an answer that came without the member event: the stored
        // join does not stay to say otherwise, and the member list is fetched
        // again.
        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Left(None)).await);
        assert!(
            client
                .state_store()
                .get_state_event(hall(), StateEventType::RoomMember, ME)
                .await
                .unwrap()
                .is_none()
        );
        assert!(!room.joined_user_ids().await.unwrap().iter().any(|user| user == me()));
        assert!(!room.are_members_synced());

        // Invited, then joined by an answer without the member event: the
        // invitation's stripped state goes.
        let ticket = client.own_membership_ticket();
        let name = Raw::new(&json!({
            "type": "m.room.name",
            "sender": "@frank:localhost",
            "state_key": "",
            "content": { "name": "Invitation" },
        }))
        .unwrap()
        .cast_unchecked();
        let said = ServerMembership::Invited(vec![stripped_invite("@frank:localhost"), name]);
        assert!(settle(&client, ticket, said).await);
        assert!(
            client
                .state_store()
                .get_state_event(hall(), StateEventType::RoomName, "")
                .await
                .unwrap()
                .is_some()
        );
        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Joined(None)).await);
        assert!(
            client
                .state_store()
                .get_state_event(hall(), StateEventType::RoomName, "")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            client
                .state_store()
                .get_state_event(hall(), StateEventType::RoomMember, ME)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store.get_user_ids(hall(), crate::RoomMemberships::all()).await.unwrap().is_empty()
        );

        // A stored member event that agrees stays.
        process(&client, &own_member("$join2", "join")).await;
        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Joined(None)).await);
        let own = room.get_member(me()).await.unwrap().expect("the join stays");
        assert_eq!(own.event().event_id().map(|id| id.as_str()), Some("$join2"));
    }

    #[async_test]
    async fn test_a_disputed_invitation_or_knock_hands_its_timeline_on() {
        for expected in [RoomState::Invited, RoomState::Knocked] {
            let client = client().await;
            // Held as invited or knocking by the homeserver's answer.
            process(&client, &own_member("$join", "join")).await;
            let sent = client.own_membership_ticket();
            if expected == RoomState::Invited {
                let ticket = client.own_membership_ticket();
                let said = ServerMembership::Invited(vec![stripped_invite("@frank:localhost")]);
                assert!(settle(&client, ticket, said).await);
            } else {
                let ticket = client.own_membership_ticket();
                client.room_knocked_since(hall(), Some(ticket)).await.unwrap();
            }
            assert_eq!(state(&client), (expected, None));

            // A response put together before, with a message.
            let sync = process_sent_at(&client, &own_member("$old", "join"), sent).await;
            assert_eq!(state(&client), (expected, DOUBT));
            let timeline = sync.rooms.held_timelines.get(hall()).expect("the timeline is kept");
            let event_ids: Vec<_> = timeline
                .events
                .iter()
                .filter_map(|event| event.raw().get_field::<String>("event_id").ok().flatten())
                .collect();
            assert_eq!(event_ids, ["$old-message"], "{expected:?}");
            match expected {
                RoomState::Invited => assert!(sync.rooms.invited.contains_key(hall())),
                _ => assert!(sync.rooms.knocked.contains_key(hall())),
            }
        }
    }

    #[async_test]
    async fn test_an_answer_is_not_applied_when_out_of_date_or_refused() {
        let client = client().await;
        let sent = invited_then_joined(&client).await;
        process_sent_at(&client, &invitation("@frank:localhost"), sent).await;
        let room = client.get_room(hall()).unwrap();

        // The caller can refuse under the lock.
        let ticket = client.own_membership_ticket();
        assert!(
            !client
                .settle_own_membership(&room, ticket, ServerMembership::Left(None), || false)
                .await
                .unwrap()
        );
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));

        // Someone else's member event is refused.
        let ticket = client.own_membership_ticket();
        let other: Raw<AnySyncStateEvent> = Raw::new(&json!({
            "type": "m.room.member",
            "sender": "@frank:localhost",
            "state_key": "@frank:localhost",
            "event_id": "$other",
            "origin_server_ts": 1,
            "content": { "membership": "ban" },
        }))
        .unwrap()
        .cast_unchecked();
        client
            .settle_own_membership(&room, ticket, ServerMembership::Banned(Some(other)), || true)
            .await
            .unwrap_err();
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));

        // A room handle forgotten since is never brought back.
        client.forget_room(hall()).await.unwrap();
        let ticket = client.own_membership_ticket();
        assert!(
            !client
                .settle_own_membership(&room, ticket, ServerMembership::Joined(None), || true)
                .await
                .unwrap()
        );
        assert!(client.get_room(hall()).is_none());
    }

    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_history_key_acceptance_follows_the_doubt() {
        let frank = owned_user_id!("@frank:localhost");
        let client = client().await;
        process(&client, &invitation("@frank:localhost")).await;

        // The join's answer finds the invitation brought again meanwhile: the
        // inviter is kept across the doubt.
        let ticket = client.own_membership_ticket();
        process(&client, &invitation("@frank:localhost")).await;
        client.room_joined_since(hall(), Some(frank.clone()), Some(ticket)).await.unwrap();
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
        let details = client.get_pending_key_bundle_details_for_room(hall()).await.unwrap();
        assert_eq!(details.map(|details| details.inviter), Some(frank.clone()));

        // Joined: kept.
        let ticket = client.own_membership_ticket();
        assert!(settle(&client, ticket, ServerMembership::Joined(None)).await);
        assert!(client.get_pending_key_bundle_details_for_room(hall()).await.unwrap().is_some());

        // A crossing response that disagrees changes nothing of it.
        let sent = MembershipTicket::EARLIEST;
        process_sent_at(&client, &invitation("@frank:localhost"), sent).await;
        assert_eq!(state(&client), (RoomState::Joined, DOUBT));
        assert!(client.get_pending_key_bundle_details_for_room(hall()).await.unwrap().is_some());

        // Anything but joined clears it.
        let ticket = client.own_membership_ticket();
        let said = ServerMembership::Invited(vec![stripped_invite("@frank:localhost")]);
        assert!(settle(&client, ticket, said).await);
        assert!(client.get_pending_key_bundle_details_for_room(hall()).await.unwrap().is_none());

        // The sync brings the join before the join's answer: the acceptance
        // is recorded all the same.
        let ticket = client.own_membership_ticket();
        process(&client, &own_member("$join", "join")).await;
        client.room_joined_since(hall(), Some(frank.clone()), Some(ticket)).await.unwrap();
        let details = client.get_pending_key_bundle_details_for_room(hall()).await.unwrap();
        assert_eq!(details.map(|details| details.inviter), Some(frank));
    }

    #[test]
    fn test_the_clock_only_goes_forward() {
        let mut own = super::OwnMemberships::default();
        own.observe(MembershipTicket(u64::MAX - 10));
        let first = own.tick();
        let second = own.tick();
        assert!(second > first);
        let ticket = own.ticket();
        assert!(!own.changed_since(room_id!("!a:b"), ticket));
        own.note_change(room_id!("!a:b"));
        assert!(own.changed_since(room_id!("!a:b"), ticket));
    }

    /// One member's event is kept without the whole list, and never over what
    /// a sync brought while it was asked for.
    #[async_test]
    async fn test_one_member_is_taken_in_without_the_list() {
        let client = client().await;
        let room = client.get_or_create_room(hall(), RoomState::Joined);
        let event = |membership: &str, name: &str| {
            Raw::from_json_string(
                serde_json::json!({
                    "type": "m.room.member", "state_key": me(), "sender": me(),
                    "room_id": hall(), "event_id": format!("${name}"), "origin_server_ts": 1,
                    "content": { "membership": membership, "displayname": name },
                })
                .to_string(),
            )
            .unwrap()
        };
        let sent = client.own_membership_ticket();
        let asked_at = room.state_save_counter();
        assert!(room.get_member(me()).await.unwrap().is_none());

        // The event of someone else, or none at all.
        let other = user_id!("@other:localhost");
        assert!(
            !client
                .receive_member(&room, other, sent, asked_at, &event("join", "me"))
                .await
                .unwrap()
        );
        let content = Raw::from_json_string(r#"{"membership":"join"}"#.to_owned()).unwrap();
        assert!(!client.receive_member(&room, me(), sent, asked_at, &content).await.unwrap());
        assert!(room.get_member(me()).await.unwrap().is_none());

        assert!(
            client.receive_member(&room, me(), sent, asked_at, &event("join", "me")).await.unwrap()
        );
        let member = room.get_member(me()).await.unwrap().expect("the member");
        assert_eq!(member.display_name(), Some("me"));
        assert!(!room.are_members_synced(), "one member is not the list");

        // An answer to what was asked before that.
        assert!(
            client
                .receive_member(&room, me(), sent, asked_at, &event("join", "old"))
                .await
                .unwrap()
        );
        let member = room.get_member(me()).await.unwrap().expect("the member");
        assert_eq!(member.display_name(), Some("me"));
    }

    /// A member read alone changes what the list does: who shares a name, and
    /// that a sync sent before it may be older. One of another room is none.
    #[async_test]
    async fn test_one_member_read_alone_counts_as_the_list_does() {
        let client = client().await;
        let room = client.get_or_create_room(hall(), RoomState::Joined);
        let (ann, bob) = (user_id!("@ann:localhost"), user_id!("@bob:localhost"));
        let take_in = async |room_id: &RoomId, user: &UserId, membership: &str, name: &str| {
            let event = serde_json::json!({
                "type": "m.room.member", "state_key": user, "sender": user, "room_id": room_id,
                "event_id": format!("${name}-{membership}-{}", user.localpart()),
                "origin_server_ts": 1,
                "content": { "membership": membership, "displayname": name },
            });
            let event = Raw::from_json_string(event.to_string()).unwrap();
            let (ticket, asked_at) = (client.own_membership_ticket(), room.state_save_counter());
            client.receive_member(&room, user, ticket, asked_at, &event).await.unwrap()
        };
        let shares_name =
            async || room.get_member(bob).await.unwrap().expect("bob").name_ambiguous();

        assert!(!take_in(room_id!("!other:localhost"), ann, "join", "Sam").await);
        assert!(room.get_member(ann).await.unwrap().is_none());

        let sent = client.own_membership_ticket();
        room.note_members_list_asked(room.members_moment());
        assert!(take_in(hall(), ann, "join", "Sam").await);
        // That request brings news of others.
        process_sent_at(&client, &other_join("@new:localhost"), sent).await;
        assert!(room.members_usable_since(0));
        // What it says of the member read alone may be older.
        process_sent_at(&client, &other_member(ann.as_str(), "leave"), sent).await;
        assert!(!room.members_usable_since(0));
        assert!(take_in(hall(), ann, "join", "Sam").await);
        assert!(take_in(hall(), bob, "join", "Sam").await);
        assert!(shares_name().await);
        assert!(take_in(hall(), ann, "join", "Ann").await);
        assert!(!shares_name().await);
        assert!(take_in(hall(), ann, "join", "Sam").await);
        assert!(shares_name().await);
        assert!(take_in(hall(), ann, "leave", "Sam").await);
        assert!(!shares_name().await);
    }
}
