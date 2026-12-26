// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2025 The Matrix.org Foundation C.I.C.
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

pub mod extensions;

use std::collections::{BTreeMap, BTreeSet};

use as_variant::as_variant;
use matrix_sdk_common::timer;
use ruma::{
    EventId, JsOption, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UserId,
    api::client::sync::sync_events::{
        msc4186 as http,
        v3::{InviteState, InvitedRoom, KnockState, KnockedRoom},
    },
    assign,
    events::{
        AnyRoomAccountDataEvent, AnyStrippedStateEvent, AnySyncStateEvent, StateEventType,
        room::member::{MembershipState, RoomMemberEventContent, SyncRoomMemberEvent},
    },
    serde::Raw,
};
use tracing::debug;

#[cfg(feature = "e2e-encryption")]
use super::super::e2ee;
use super::{
    super::{Context, notification, state_events, timeline},
    RoomCreationData,
};
use crate::{
    MembershipAction, MembershipDoubt, MembershipTicket, Result, Room, RoomHero, RoomInfo,
    RoomInfoNotableUpdateReasons, RoomState, SyncEcho,
    deserialized_responses::RawAnySyncOrStrippedState,
    store::{BaseStateStore, StateStore, StateStoreExt as _},
    sync::{
        InvitedRoomUpdate, JoinedRoomUpdate, KnockedRoomUpdate, LeftRoomUpdate, State, Timeline,
    },
    utils::RawStateEventWithKeys,
};

/// Represent any kind of room updates.
pub enum RoomUpdateKind {
    Joined(JoinedRoomUpdate),
    Left(LeftRoomUpdate),
    Invited(InvitedRoomUpdate),
    Knocked(KnockedRoomUpdate),
}

#[allow(clippy::too_many_arguments)]
pub async fn update_any_room(
    context: &mut Context,
    user_id: &UserId,
    room_creation_data: RoomCreationData<'_>,
    room_response: &http::response::Room,
    rooms_account_data: &BTreeMap<OwnedRoomId, Vec<Raw<AnyRoomAccountDataEvent>>>,
    #[cfg(feature = "e2e-encryption")] e2ee: e2ee::E2EE<'_>,
    notification: notification::Notification<'_>,
    sent_at: Option<MembershipTicket>,
    stream: Option<u64>,
) -> Result<Option<(RoomInfo, RoomUpdateKind, Option<Timeline>)>> {
    let _timer = timer!(tracing::Level::TRACE, "update_any_room");

    let RoomCreationData { room_id, requested_required_states, ambiguity_cache, avatar_cache } =
        room_creation_data;

    // Read state events from the `required_state` field.
    //
    // Don't read state events from the `timeline` field, because they might be
    // incomplete or staled already. We must only read state events from
    // `required_state`. Changed for Dirac: but for leaves and names, see
    // `leaves_only_in_timeline` and `names_only_in_timeline`.
    let mut state = State::from_msc4186(room_response.required_state.clone());
    let mut raw_state_events = state.collect(&[]);

    let state_store = notification.state_store;

    // Find or create the room in the store
    let is_new_room = !state_store.room_exists(room_id);

    if is_new_room && state_store.holds_no_state_for(room_id).await {
        // The store holds no state for this room: the member and power level
        // lookups below can skip it, which saves a few store reads per room
        // when many rooms come at once, as after a login.
        context.rooms_new_to_store.insert(room_id.to_owned());
        ambiguity_cache.add_room_new_to_store(room_id);
        avatar_cache.add_room_new_to_store(room_id);
    }

    let mut raw_invite_state_events =
        room_response.invite_state.as_ref().map(|events| state_events::stripped::collect(events));

    // The account's own membership of the room, as this response says it,
    // against this client's last own change of it (or its forget). A response
    // whose request position was sent before the answer to that change may
    // have been put together before it, and so may one that comes right after
    // it: if it says otherwise, its membership is not taken in (the
    // rest of the room's entry is), and the room is marked as in doubt for
    // the homeserver to be asked. A later response is news.
    let mut disputed = None;
    let mut shown = false;
    let mut news = false;
    let mut changed_at = None;
    let mut came_back = false;
    let previous =
        (!is_new_room).then(|| state_store.room(room_id).map(|room| room.state())).flatten();
    let synced = synced_membership(
        &mut raw_state_events,
        raw_invite_state_events.as_deref_mut(),
        user_id,
        is_new_room,
    );
    // Changed for Dirac: the account's own member event that this client
    // already has, brought again (homeservers send it with most syncs), is no
    // change of its membership.
    let synced = match synced {
        Some(synced) if previous == Some(synced) => {
            let event_id = |json: &str| {
                serde_json::from_str::<serde_json::Value>(json)
                    .ok()
                    .and_then(|event| event["event_id"].as_str().map(str::to_owned))
            };
            let brought = raw_state_events
                .iter()
                .rev()
                .find(|raw| is_own_member(&raw.raw, user_id))
                .and_then(|raw| event_id(raw.raw.json().get()));
            let stored = state_store
                .get_state_event(room_id, StateEventType::RoomMember, user_id.as_str())
                .await?
                .and_then(|raw| match raw {
                    RawAnySyncOrStrippedState::Sync(raw) => event_id(raw.json().get()),
                    RawAnySyncOrStrippedState::Stripped(_) => None,
                });
            (brought.is_none() || brought != stored).then_some(synced)
        }
        synced => synced,
    };
    if let Some(synced) = synced {
        let action = if is_new_room {
            state_store.own_memberships.lock().tombstone(room_id)
        } else {
            state_store.room(room_id).and_then(|room| room.clone_info().membership_action)
        };
        match action.filter(|action| action.may_be_missed_by(sent_at, stream)) {
            Some(action) if action.expected != synced => {
                debug!(
                    ?room_id,
                    ?action,
                    ?synced,
                    "A sync response that may be older than this client's own membership \
                     change contradicts it; the homeserver is to be asked"
                );
                disputed = Some(action);
            }
            Some(_) if is_new_room => {
                // A late copy of the leave of a room forgotten here: it stays
                // forgotten, and its tombstone stays for the next copy.
                state_store.own_memberships.lock().note_change(room_id);
                return Ok(None);
            }
            // This stream shows the change: what it sends next is news.
            Some(action) => {
                shown = true;
                news = !action.crossed_by(sent_at, stream);
            }
            None => news = true,
        }
        let mut own = state_store.own_memberships.lock();
        changed_at = Some(own.note_change(room_id));
        came_back = is_new_room && disputed.is_none() && own.unbury(room_id);
    }
    if disputed.is_some() {
        let kept: Vec<_> = room_response
            .required_state
            .iter()
            .filter(|raw| !is_own_member(raw, user_id))
            .cloned()
            .collect();
        state = State::from_msc4186(kept);
        raw_state_events = state.collect(&[]);
        raw_invite_state_events = None;
        if is_new_room {
            // Forgotten here: kept as left while the homeserver is asked.
            state_store.get_or_create_room(room_id, RoomState::Left);
        }
    }

    #[allow(unused_mut)] // Required for some feature flag combinations
    let (mut room, mut room_info, maybe_room_update_kind) = membership(
        context,
        &mut raw_state_events,
        raw_invite_state_events.as_deref_mut(),
        state_store,
        user_id,
        room_id,
    );

    if came_back && let (Some(expected), Some(stamp)) = (synced, changed_at) {
        // Back after a forget here: newer than the forget, which is saved
        // until this room is (`OwnMemberships::take_unsaved`).
        let echo = stream.map(|stream| SyncEcho { stream, at: stamp });
        room_info.membership_action = Some(MembershipAction { expected, stamp, echo });
    }
    if shown
        && let (Some(stream), Some(at)) = (stream, changed_at)
        && let Some(action) = &mut room_info.membership_action
    {
        action.echo = Some(SyncEcho { stream, at });
    }
    if let Some(action) = disputed {
        let doubt = room_info.membership_doubt.get_or_insert_with(MembershipDoubt::default);
        doubt.forgotten |= is_new_room;
        if is_new_room {
            room_info.membership_action = Some(action);
        }
        context
            .room_info_notable_updates
            .entry(room_id.to_owned())
            .or_default()
            .insert(RoomInfoNotableUpdateReasons::MEMBERSHIP_DOUBT);
    } else if let (Some(synced), Some(point), Some(stream)) = (synced, changed_at, stream)
        && previous != Some(synced)
        && room_info.state() == synced
    {
        // A change the sync brought itself, on this stream: if it is the
        // echo of this client's own change, the stream is past that change.
        state_store.own_memberships.lock().note_transition(room_id, stream, point, synced);
    }
    if disputed.is_none() && news && room_info.membership_doubt.take().is_some() {
        // News settles a doubt: it is newer than any answer still to come.
        context
            .room_info_notable_updates
            .entry(room_id.to_owned())
            .or_default()
            .insert(RoomInfoNotableUpdateReasons::MEMBERSHIP_DOUBT);
    }

    // If we are not joined to the room, we cannot be waiting for a key bundle:
    // clear any flag that we are.
    #[cfg(feature = "e2e-encryption")]
    if room_info.state() != RoomState::Joined
        && let Some(olm) = e2ee.olm_machine
    {
        olm.store().clear_room_pending_key_bundle(room_info.room_id()).await?
    }

    room_info.mark_state_partially_synced();
    room_info.handle_encryption_state(requested_required_states.for_room(room_id));

    #[cfg(feature = "e2e-encryption")]
    let mut new_user_ids = BTreeSet::new();

    #[cfg(not(feature = "e2e-encryption"))]
    let mut new_user_ids = ();

    // Changed for Dirac: a limited timeline that has the last event synced
    // before skipped nothing, so no membership was missed either. What comes
    // after that event is new; before it are events synced earlier.
    let timeline_ids: Vec<_> = room_response
        .timeline
        .iter()
        .map(|event| event.get_field::<OwnedEventId>("event_id").ok().flatten())
        .collect();
    let last_synced = room.last_synced_among(&timeline_ids);
    // For the memberships, only an event of this run will do.
    let skipped_events = room_response.limited && last_synced.is_none();
    let new_from = last_synced.map_or(0, |last| last + 1);
    // Added for Dirac: also after a restart, for the timeline alone.
    let goes_on = last_synced.is_some() || room.stored_among(&timeline_ids).is_some();
    let goes_on_from = last_synced.and_then(|at| timeline_ids[at].clone());
    // Added for Dirac: a list or a subscription that asks for more events of a
    // room than before gets known ones again. Synapse sorts such a timeline by
    // the room's history and not by when the events came, so that a membership
    // that is new here may be too far back to be in it. It then sends the count
    // of the members, which an answer that is not a room's first on a
    // connection has only when a membership changed. The other homeservers
    // always send the count, but no such answer, or call it a first one.
    let membership_may_be_missing = room_response.limited
        && goes_on
        && room_response.initial != Some(true)
        && room_response.joined_count.is_some();

    // Added for Dirac: who left by the timeline alone is stored as gone. Not
    // where events were skipped, or where nothing tells the new events from old
    // ones: who left long ago may be back.
    let (leaves, mut leave_not_taken) = leaves_only_in_timeline(room_response, new_from, user_id);
    if room.has_synced_events() && !skipped_events {
        raw_state_events.extend(leaves);
    } else {
        leave_not_taken |= !leaves.is_empty();
    }

    // Added for Dirac: a new name or picture that came by the timeline alone
    // is stored beside the member event, which stays. Before the leaves are,
    // which end it.
    for (event, left) in names_only_in_timeline(&room, room_response, new_from).await? {
        ambiguity_cache.handle_event(&context.state_changes, room_id, &event).await?;
        avatar_cache.handle_event(&context.state_changes, room_id, &event).await?;
        let (user, sent) = (event.state_key().clone(), event.origin_server_ts());
        let changes = &mut context.state_changes;
        changes.profiles_told.entry(room_id.to_owned()).or_default().insert(user.clone(), sent);
        changes.profiles.entry(room_id.to_owned()).or_default().insert(user, event.into());
        // Nobody shares the name with who has left, stored as gone or not.
        if let Some(left) = left {
            ambiguity_cache.handle_event(&context.state_changes, room_id, &left).await?;
        }
    }

    // A sync already in flight when /members, or one member's event, landed
    // may bring back a departed member, or undo a real rejoin. Invalidate
    // before the store can expose that change, including for checks predating
    // the list.
    if crossing_recipients(&room, &mut raw_state_events, sent_at).await? {
        room.invalidate_member_list();
    }

    // Changed for Dirac: fewer members than those before make with the joins
    // and leaves that came: a leave is missing, as after skipped events. More
    // of them only leave the list to be loaded again (see `properties`).
    let mut leave_missing = false;
    if let Some(count) = room_response.joined_count.map(u64::from) {
        let before = room_info.joined_members_count();
        if skipped_events || before == 0 {
            // Nothing to compare the count with.
            room.note_untold_joins(0);
        } else {
            let (joined, left) = joined_and_left(&room, room_response, new_from).await?;
            // The homeserver may count someone in the answer before the one
            // that brings the join.
            let untold = (count + left).saturating_sub(before + joined);
            let counted_early = room.note_untold_joins(untold);
            leave_missing = count + left < before + joined.saturating_sub(counted_early);
        }
    }

    state_events::sync::dispatch(
        context,
        raw_state_events,
        &mut room_info,
        ambiguity_cache,
        avatar_cache,
        &mut new_user_ids,
        state_store,
        #[cfg(feature = "experimental-encrypted-state-events")]
        &e2ee,
    )
    .await?;

    // This will be used for both invited and knocked rooms.
    if let Some(raw_state_events) = raw_invite_state_events {
        state_events::stripped::dispatch_invite_or_knock(
            context,
            raw_state_events,
            &room,
            &mut room_info,
            user_id,
            notification::Notification::new(
                notification.push_rules,
                notification.notifications,
                notification.state_store,
            ),
        )
        .await?;
    }

    if skipped_events || leave_missing || leave_not_taken {
        room.note_members_gap();
        room_info.mark_members_missing();
    } else if membership_may_be_missing {
        // The list is loaded again before a room key goes out.
        room_info.mark_members_missing();
    }
    if let Some(newest) = timeline_ids.into_iter().flatten().next_back() {
        room_info.last_synced_event = Some(newest);
    }

    if membership_untold(&room, room_response).await? {
        room_info.mark_members_missing();
    }
    properties(context, room_id, room_response, &mut room_info, is_new_room, skipped_events);

    let timeline = timeline::build(
        context,
        &room,
        &mut room_info,
        timeline::builder::Timeline::from(room_response),
        notification,
        #[cfg(feature = "e2e-encryption")]
        &e2ee,
    )
    .await?;

    #[cfg(feature = "e2e-encryption")]
    e2ee::tracked_users::update_or_set_if_room_is_newly_encrypted(
        e2ee.olm_machine,
        &new_user_ids,
        room_info.encryption_state(),
        room.encryption_state(),
        room_id,
        state_store,
    )
    .await?;

    let notification_count = room_response.unread_notifications.clone().into();
    room_info.update_notification_count(notification_count);

    let ambiguity_changes = ambiguity_cache.changes.remove(room_id).unwrap_or_default();
    let avatar_changes = avatar_cache.remove_changes(room_id);
    let room_account_data = rooms_account_data.get(room_id);

    // A room kept as invited or knocking while its membership is in doubt
    // has no timeline in its update: the response's timeline goes to the
    // event cache on its own.
    let held = |timeline: Timeline| {
        (disputed.is_some() && !timeline.events.is_empty()).then_some(timeline)
    };

    match (room_info.state(), maybe_room_update_kind) {
        (RoomState::Joined, None) => {
            // Ephemeral events are added separately, because we might not have
            // a room subsection in the response, yet we may have receipts for
            // that room.
            let ephemeral = Vec::new();
            let mut update = JoinedRoomUpdate::new(
                timeline,
                state,
                room_account_data.cloned().unwrap_or_default(),
                ephemeral,
                notification_count,
                ambiguity_changes,
                avatar_changes,
            );
            update.goes_on = goes_on;
            update.goes_on_from = goes_on_from;

            Ok(Some((room_info, RoomUpdateKind::Joined(update), None)))
        }

        (RoomState::Left, None) | (RoomState::Banned, None) => Ok(Some((
            room_info,
            RoomUpdateKind::Left(LeftRoomUpdate::new(
                timeline,
                state,
                room_account_data.cloned().unwrap_or_default(),
                ambiguity_changes,
            )),
            None,
        ))),

        (RoomState::Invited, Some(update @ RoomUpdateKind::Invited(_)))
        | (RoomState::Knocked, Some(update @ RoomUpdateKind::Knocked(_))) => {
            Ok(Some((room_info, update, None)))
        }

        (RoomState::Invited, None) => {
            Ok(Some((room_info, RoomUpdateKind::Invited(InvitedRoom::default()), held(timeline))))
        }
        (RoomState::Knocked, None) => {
            Ok(Some((room_info, RoomUpdateKind::Knocked(KnockedRoom::default()), held(timeline))))
        }

        _ => Ok(None),
    }
}

/// Look through the sliding sync data for this room, find/create it in the
/// store, and process any invite information.
///
/// If there are any invite state events, the room can be considered an invited
/// or knocked room, depending of the membership event (if any).
///
/// Otherwise, we assume that a new unknown room is joined. But a known room
/// keeps the state it already has (with no assumption about it being joined).
fn membership(
    context: &mut Context,
    state_events: &mut [RawStateEventWithKeys<AnySyncStateEvent>],
    invite_state_events: Option<&mut [RawStateEventWithKeys<AnyStrippedStateEvent>]>,
    store: &BaseStateStore,
    user_id: &UserId,
    room_id: &RoomId,
) -> (Room, RoomInfo, Option<RoomUpdateKind>) {
    // There are invite state events. It means the room can be:
    //
    // 1. either an invited room,
    // 2. or a knocked room.
    //
    // Let's find out.
    if let Some(state_events) = invite_state_events {
        // We need to find the membership event since it could be for either an
        // invited or knocked room.
        let own_membership = state_events.iter_mut().find_map(|raw_event| {
            if raw_event.event_type == StateEventType::RoomMember
                && raw_event.state_key == user_id.as_str()
            {
                raw_event
                    .deserialize_as(|any_event| {
                        as_variant!(any_event, AnyStrippedStateEvent::RoomMember)
                    })
                    .map(|event| event.content.membership.clone())
            } else {
                None
            }
        });

        let raw_events = state_events.iter().map(|event| event.raw.clone()).collect();

        match own_membership {
            // There is a membership event indicating it's a knocked room.
            Some(MembershipState::Knock) => {
                let room = store.get_or_create_room(room_id, RoomState::Knocked);
                let mut room_info = room.clone_info();
                // Override the room state if the room already exists.
                room_info.mark_as_knocked();

                let knock_state = assign!(KnockState::default(), { events: raw_events });
                let knocked_room = assign!(KnockedRoom::default(), { knock_state: knock_state });

                (room, room_info, Some(RoomUpdateKind::Knocked(knocked_room)))
            }

            // Otherwise, assume it's an invited room because there are invite state events.
            _ => {
                let room = store.get_or_create_room(room_id, RoomState::Invited);
                let mut room_info = room.clone_info();
                // Override the room state if the room already exists.
                room_info.mark_as_invited();

                let invited_room = InvitedRoom::from(InviteState::from(raw_events));

                (room, room_info, Some(RoomUpdateKind::Invited(invited_room)))
            }
        }
    }
    // No invite state events.
    else {
        // A new unknown room is assumed to be joined, but not a known room. The
        // homeserver only sends the invite state once, so just because we don't
        // have any invite state does _not_ mean that the room is joined.
        let room = store.get_or_create_room(room_id, RoomState::Joined);
        let mut room_info = room.clone_info();

        // We don't need to do this in a v2 sync, because the membership of a
        // room can be figured out by whether the room is in the `join`, `leave`
        // etc. property. In sliding sync we only have `invite_state`,
        // `required_state` and `timeline`, so we must process `required_state`
        // and `timeline` looking for relevant membership events.
        state_events::sync::own_membership_and_update_room_state(
            context,
            user_id,
            state_events,
            &mut room_info,
        );

        (room, room_info, None)
    }
}

/// The account's own membership of the room as a response says it: from
/// `invite_state` if there is one, else from the account's own member event in
/// `required_state`. A room this client does not know is taken as joined, as
/// [`membership`] does. `None` when the response says nothing about it.
fn synced_membership(
    state_events: &mut [RawStateEventWithKeys<AnySyncStateEvent>],
    invite_state_events: Option<&mut [RawStateEventWithKeys<AnyStrippedStateEvent>]>,
    user_id: &UserId,
    is_new_room: bool,
) -> Option<RoomState> {
    if let Some(invite_state_events) = invite_state_events {
        let knocked = invite_state_events.iter_mut().any(|raw_event| {
            raw_event.event_type == StateEventType::RoomMember
                && raw_event.state_key == user_id.as_str()
                && raw_event
                    .deserialize_as(|any_event| {
                        as_variant!(any_event, AnyStrippedStateEvent::RoomMember)
                    })
                    .is_some_and(|event| event.content.membership == MembershipState::Knock)
        });
        return Some(if knocked { RoomState::Knocked } else { RoomState::Invited });
    }
    let own = state_events.iter_mut().rev().find_map(|raw_event| {
        if raw_event.event_type == StateEventType::RoomMember
            && raw_event.state_key == user_id.as_str()
        {
            raw_event
                .deserialize_as(|any_event| as_variant!(any_event, AnySyncStateEvent::RoomMember))
                .map(|event| RoomState::from(event.membership()))
        } else {
            None
        }
    });
    own.or(is_new_room.then_some(RoomState::Joined))
}

/// Whether a sync changes who gets keys against a list, or one member's event,
/// that landed after it was sent. Compare only membership states that affect
/// key sharing. A repeated join or a profile update needs no new list. Invites
/// and joins differ because the room's history may be visible only to joined
/// members.
async fn crossing_recipients(
    room: &Room,
    events: &mut [RawStateEventWithKeys<AnySyncStateEvent>],
    sent_at: Option<MembershipTicket>,
) -> Result<bool> {
    let mut incoming = BTreeMap::new();
    for raw in events {
        if raw.event_type != StateEventType::RoomMember
            || raw.state_key == room.own_user_id().as_str()
            || !room.sync_crossed_member(&raw.state_key, sent_at)
        {
            continue;
        }
        let Some(event) = raw.deserialize_as(|e| as_variant!(e, AnySyncStateEvent::RoomMember))
        else {
            return Ok(true);
        };
        incoming.insert(event.state_key().clone(), event.membership().clone());
    }
    if incoming.is_empty() {
        return Ok(false);
    }

    let stored = room
        .store
        .get_state_events_for_keys_static::<RoomMemberEventContent, _, _>(
            room.room_id(),
            incoming.keys(),
        )
        .await?;
    let active = |m: &MembershipState| matches!(m, MembershipState::Join | MembershipState::Invite);
    for raw in stored {
        let Ok(member) = raw.deserialize() else { return Ok(true) };
        if let Some(new) = incoming.remove(member.user_id())
            && &new != member.membership()
            && (active(&new) || active(member.membership()))
        {
            return Ok(true);
        }
    }
    Ok(incoming.values().any(active))
}

/// Changed for Dirac: how many members joined and how many left by what an
/// answer that skipped nothing tells itself. What is new is in its timeline
/// from the event `new_from` on. Its state alone also has members of long ago,
/// sent along with a message of theirs, so a join only there is none; a leave
/// there is one if the user is stored as joined.
async fn joined_and_left(
    room: &Room,
    room_response: &http::response::Room,
    new_from: usize,
) -> Result<(u64, u64)> {
    #[derive(serde::Deserialize)]
    struct Event {
        #[serde(rename = "type")]
        event_type: String,
        state_key: Option<OwnedUserId>,
        content: Content,
        unsigned: Option<Unsigned>,
    }
    #[derive(serde::Deserialize)]
    struct Unsigned {
        prev_content: Option<Content>,
    }
    #[derive(serde::Deserialize)]
    struct Content {
        membership: Option<MembershipState>,
    }
    fn members<'a, T: 'a>(
        events: impl Iterator<Item = &'a Raw<T>>,
    ) -> impl Iterator<Item = (OwnedUserId, bool, Option<bool>)> {
        let is_joined = |content: Content| content.membership == Some(MembershipState::Join);
        events
            .filter_map(|raw| serde_json::from_str::<Event>(raw.json().get()).ok())
            .filter(|event| event.event_type == "m.room.member")
            .filter_map(move |event| {
                let before = event.unsigned.and_then(|unsigned| unsigned.prev_content);
                Some((event.state_key?, is_joined(event.content), before.map(is_joined)))
            })
    }

    // Of each user, whether they were joined and whether they are.
    let mut changes = BTreeMap::new();
    for (user, is, was) in members(room_response.timeline.iter().skip(new_from)) {
        changes.entry(user).or_insert((was.unwrap_or(false), is)).1 = is;
    }
    for (user, is, _) in members(room_response.required_state.iter()) {
        if !is {
            changes.entry(user).or_insert((false, false));
        }
    }
    let stored = room
        .store
        .get_state_events_for_keys_static::<RoomMemberEventContent, _, _>(
            room.room_id(),
            changes.keys(),
        )
        .await?;
    // A member list may have told of a change before the sync does, or the
    // user may not be stored yet: either one is enough for having been joined.
    for member in stored.iter().filter_map(|raw| raw.deserialize().ok()) {
        if *member.membership() == MembershipState::Join
            && let Some((was, _)) = changes.get_mut(member.user_id())
        {
            *was = true;
        }
    }
    let count = |change| changes.values().filter(|found| **found == change).count() as u64;
    Ok((count((false, true)), count((true, false))))
}

/// Whether a state event is the account's own member event.
fn is_own_member(raw: &Raw<AnySyncStateEvent>, user_id: &UserId) -> bool {
    raw.get_field::<String>("type").ok().flatten().as_deref() == Some("m.room.member")
        && raw.get_field::<String>("state_key").ok().flatten().as_deref() == Some(user_id.as_str())
}

fn properties(
    context: &mut Context,
    room_id: &RoomId,
    room_response: &http::response::Room,
    room_info: &mut RoomInfo,
    is_new_room: bool,
    skipped_events: bool,
) {
    // Handle the room's avatar.
    //
    // It can be updated via the state events, or via the
    // [`http::ResponseRoom::avatar`] field. This part of the code handles the
    // latter case. The former case is handled by [`BaseClient::handle_state`].
    match &room_response.avatar {
        // A new avatar!
        JsOption::Some(avatar_uri) => room_info.update_avatar(Some(avatar_uri.to_owned())),
        // Avatar must be removed.
        JsOption::Null => room_info.update_avatar(None),
        // Nothing to do.
        JsOption::Undefined => {}
    }

    // Changed for Dirac: a change of the member counts says the stored members
    // fell behind: they are loaded again before a room key goes out. So does a
    // membership in the timeline, see `membership_untold`.
    let counts_changed = room_response
        .joined_count
        .is_some_and(|count| u64::from(count) != room_info.joined_members_count())
        || room_response
            .invited_count
            .is_some_and(|count| u64::from(count) != room_info.invited_members_count());
    if counts_changed {
        room_info.mark_members_missing();
    }

    // Sliding sync doesn't have a room summary, nevertheless it contains the
    // joined and invited member counts, in addition to the heroes.
    if let Some(count) = room_response.joined_count {
        room_info.update_joined_member_count(count.into());
    }
    if let Some(count) = room_response.invited_count {
        room_info.update_invited_member_count(count.into());
    }

    if let Some(heroes) = &room_response.heroes {
        room_info.update_heroes(
            heroes
                .iter()
                .map(|hero| RoomHero {
                    user_id: hero.user_id.clone(),
                    display_name: hero.name.clone(),
                    avatar_url: hero.avatar.clone(),
                })
                .collect(),
        );
    }

    room_info.set_prev_batch(room_response.prev_batch.as_deref());

    if skipped_events {
        room_info.mark_members_missing();
    }

    if let Some(recency_stamp) = &room_response.bump_stamp {
        let recency_stamp = u64::from(*recency_stamp).into();

        if room_info.recency_stamp.as_ref() != Some(&recency_stamp) {
            room_info.update_recency_stamp(recency_stamp);

            // If it's not a new room, let's emit a `RECENCY_STAMP` update. For
            // a new room, the room will appear as new, so we don't care about
            // this update.
            if !is_new_room {
                context
                    .room_info_notable_updates
                    .entry(room_id.to_owned())
                    .or_default()
                    .insert(RoomInfoNotableUpdateReasons::RECENCY_STAMP);
            }
        }
    }
}

impl State {
    /// Construct a [`State`] from the state changes for a joined or left room
    /// from a response of the Simplified Sliding Sync endpoint.
    fn from_msc4186(events: Vec<Raw<AnySyncStateEvent>>) -> Self {
        Self::After(events)
    }
}

/// Changed for Dirac: whether a membership is one of a user who gets no room
/// key any more.
fn is_departure(membership: Option<&str>) -> bool {
    !matches!(membership, Some("join" | "invite"))
}

/// Added for Dirac: the leaves the response's timeline has, from its event
/// `from` on, of users its required state says nothing of, where nothing in
/// the timeline follows for them. And whether it has a leave only there that is
/// none of these: the account's own, or one of who came back.
fn leaves_only_in_timeline(
    room_response: &http::response::Room,
    from: usize,
    own_user: &UserId,
) -> (Vec<RawStateEventWithKeys<AnySyncStateEvent>>, bool) {
    let mut left: BTreeSet<String> = memberships_only_in_timeline(room_response, from)
        .filter(|told| is_departure(told.membership.as_deref()))
        .map(|told| told.user)
        .collect();
    if left.is_empty() {
        return (Vec::new(), false);
    }
    let is_member = |event_type: &StateEventType| matches!(event_type, StateEventType::RoomMember);
    let in_state: BTreeSet<String> = room_response
        .required_state
        .iter()
        .filter_map(|raw| RawStateEventWithKeys::try_from_raw_state_event(raw.clone()))
        .filter(|event| is_member(&event.event_type))
        .map(|event| event.state_key)
        .collect();
    let mut last = BTreeMap::new();
    for raw in room_response.timeline.iter().skip(from) {
        if let Some(event) = RawStateEventWithKeys::try_from_raw_timeline_event(raw)
            && is_member(&event.event_type)
            && left.contains(&event.state_key)
        {
            last.insert(event.state_key.clone(), event);
        }
    }
    last.retain(|user, event| {
        let membership = event.deserialize().and_then(|event| match event {
            AnySyncStateEvent::RoomMember(event) => Some(event.membership().as_str().to_owned()),
            _ => None,
        });
        user != own_user.as_str()
            && !in_state.contains(user)
            && membership.is_some_and(|membership| is_departure(Some(&membership)))
    });
    left.retain(|user| !last.contains_key(user));
    (last.into_values().collect(), !left.is_empty())
}

/// Added for Dirac: whether the response's timeline tells of a membership that
/// neither its required state nor the store has: the stored members are then
/// behind.
///
/// Homeservers send a room whole again, to a connection made anew for one, and
/// its timeline then has memberships known long ago. They are told by the
/// store, not by their place before the last event synced: Synapse sorts such a
/// timeline by the room's history and not by when the events came, so that a
/// leave that is new here may stand before that event, and before a join of the
/// same user that it undoes. So a user's stored event has to be the last of
/// theirs in the timeline, and every departure in it has to be a stored event:
/// whoever left and came back counts as untold, as nothing here tells that old
/// leave from a new one.
///
/// This holds without the count of the members, too: Synapse leaves it out
/// where no membership in the room's current state changed since its last
/// answer on this connection.
async fn membership_untold(room: &Room, room_response: &http::response::Room) -> Result<bool> {
    let mut last = BTreeMap::new();
    let mut departures = Vec::new();
    for told in memberships_only_in_timeline(room_response, 0) {
        let Ok(user) = OwnedUserId::try_from(told.user) else { return Ok(true) };
        if is_departure(told.membership.as_deref()) {
            departures.push((user.clone(), told.event_id.clone()));
        }
        last.insert(user, told.event_id);
    }
    if last.is_empty() {
        return Ok(false);
    }
    let stored = room
        .store
        .get_state_events_for_keys_static::<RoomMemberEventContent, _, _>(
            room.room_id(),
            last.keys(),
        )
        .await?;
    for member in stored.iter().filter_map(|raw| raw.deserialize().ok()) {
        let known = member.event_id().map(|event_id| event_id.as_str());
        if known.is_some() {
            if last.get(member.user_id()).map(Option::as_deref) == Some(known) {
                last.remove(member.user_id());
            }
            departures.retain(|(user, event_id)| {
                user != member.user_id() || event_id.as_deref() != known
            });
        }
    }
    Ok(!last.is_empty() || !departures.is_empty())
}

/// Added for Dirac: a membership event of a timeline.
struct ToldMembership {
    user: String,
    event_id: Option<String>,
    membership: Option<String>,
}

/// Added for Dirac: the last member event the response's timeline has, from its
/// event `from` on, in which each user gave themself a name and a picture,
/// where its required state says nothing of them, and who is stored as joined
/// or not at all, as where a homeserver sends no state for them. Only one that
/// is no older than what is stored: all are the user's own, by the clock
/// of their homeserver, so this also holds where events were skipped or
/// nothing tells the new events from old ones. When a name was sent that was
/// stored before this start is not known: then an event that replaced the
/// stored member event, as that name did, is an old one that comes late.
///
/// With it comes the leave that follows it there, of a user who is not stored.
async fn names_only_in_timeline(
    room: &Room,
    room_response: &http::response::Room,
    from: usize,
) -> Result<Vec<(SyncRoomMemberEvent, Option<SyncRoomMemberEvent>)>> {
    #[derive(serde::Deserialize)]
    struct Replacing {
        unsigned: Option<Replaced>,
    }
    #[derive(serde::Deserialize)]
    struct Replaced {
        replaces_state: Option<OwnedEventId>,
    }
    let replaced =
        |raw: &Raw<_>| raw.deserialize_as_unchecked::<Replacing>().ok()?.unsigned?.replaces_state;

    let member = StateEventType::RoomMember;
    let mut last = BTreeMap::new();
    for raw in room_response.timeline.iter().skip(from) {
        let Some(event) = RawStateEventWithKeys::try_from_raw_timeline_event(raw)
            .filter(|event| event.event_type == member)
            .and_then(|mut event| {
                event.deserialize_as(|e| as_variant!(e, AnySyncStateEvent::RoomMember)).cloned()
            })
        else {
            continue;
        };
        match event.membership() {
            MembershipState::Join if event.sender() == event.state_key() => {
                last.insert(event.state_key().clone(), (event, replaced(raw), None));
            }
            // Who left keeps the name they had.
            MembershipState::Leave => {
                if let Some((_, _, left)) = last.get_mut(event.state_key()) {
                    *left = Some(event);
                }
            }
            _ => {
                last.remove(event.state_key());
            }
        }
    }
    for raw in &room_response.required_state {
        if let Some(event) = RawStateEventWithKeys::try_from_raw_state_event(raw.clone())
            && event.event_type == member
        {
            last.retain(|user, _| user.as_str() != event.state_key);
        }
    }
    if last.is_empty() {
        return Ok(Vec::new());
    }

    let users: Vec<_> = last.keys().cloned().collect();
    let stored = room
        .store
        .get_state_events_for_keys_static::<RoomMemberEventContent, _, _>(room.room_id(), &users)
        .await?;
    let profiles = room.store.get_profiles(room.room_id(), &users).await?;
    let mut members = BTreeMap::new();
    for raw in stored {
        // One that cannot be read counts as none, as where names are compared.
        let Ok(member) = raw.deserialize() else { continue };
        members.insert(member.user_id().to_owned(), member);
    }
    let is_news = |user: &UserId, event: &SyncRoomMemberEvent, replaced: Option<&EventId>| {
        let named_by = profiles.get(user).and_then(|profile| profile.event_id.as_deref());
        if named_by == Some(event.event_id()) {
            return false;
        }
        let told = room.store.profile_told(room.room_id(), user);
        if told.is_some_and(|(_, sent)| sent > event.origin_server_ts()) {
            return false;
        }
        let Some(stored) = members.get(user) else { return true };
        *stored.membership() == MembershipState::Join
            && stored.origin_server_ts().is_some_and(|sent| sent <= event.origin_server_ts())
            && (told.is_some() || named_by == stored.event_id() || replaced != stored.event_id())
    };
    last.retain(|user, (event, replaced, _)| is_news(user, event, replaced.as_deref()));
    let names = last.into_iter().map(|(user, (event, _, left))| {
        let stored = members.contains_key(&user);
        (event, left.filter(|_| !stored))
    });
    Ok(names.collect())
}

/// Changed for Dirac: the membership events the response's timeline has, from
/// its event `from` on, that its required state does not have for the same
/// user. State is only taken from the required state, but for the last leaves
/// (see [`leaves_only_in_timeline`]), so the stored member is then behind,
/// unless it is that very event (see [`membership_untold`]).
fn memberships_only_in_timeline(
    room_response: &http::response::Room,
    from: usize,
) -> impl Iterator<Item = ToldMembership> + '_ {
    #[derive(serde::Deserialize)]
    struct Event {
        #[serde(rename = "type")]
        event_type: String,
        state_key: Option<String>,
        event_id: Option<String>,
        content: Option<Content>,
    }
    #[derive(serde::Deserialize)]
    struct Content {
        membership: Option<String>,
    }
    let parse = |json: &str| serde_json::from_str::<Event>(json).ok();
    let in_state: BTreeSet<(String, Option<String>)> = room_response
        .required_state
        .iter()
        .filter_map(|raw| parse(raw.json().get()))
        .filter(|event| event.event_type == "m.room.member")
        .filter_map(|event| event.state_key.map(|key| (key, event.event_id)))
        .collect();
    room_response
        .timeline
        .iter()
        .skip(from)
        .filter_map(move |raw| parse(raw.json().get()))
        .filter(|event| event.event_type == "m.room.member")
        .filter_map(|event| {
            let membership = event.content.and_then(|content| content.membership);
            event.state_key.map(|key| ((key, event.event_id), membership))
        })
        .filter(move |(member, _)| !in_state.contains(member))
        .map(|((user, event_id), membership)| ToldMembership { user, event_id, membership })
}
