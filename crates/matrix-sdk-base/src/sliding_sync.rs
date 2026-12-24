// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2023 The Matrix.org Foundation C.I.C.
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

//! Extend `BaseClient` with capabilities to handle MSC4186.

#[cfg(feature = "e2e-encryption")]
use matrix_sdk_common::deserialized_responses::ProcessedToDeviceEvent;
use matrix_sdk_common::timer;
use ruma::{
    OwnedEventId, OwnedRoomId, api::client::sync::sync_events::msc4186 as http,
    events::receipt::SyncReceiptEvent, serde::Raw,
};
use tokio::sync::MutexGuard;
use tracing::{instrument, trace};

use super::BaseClient;
use crate::{
    MembershipTicket, RequestedRequiredStates,
    error::Result,
    response_processors as processors,
    store::{AvatarCache, ambiguity_map::AmbiguityCache},
    sync::{RoomUpdates, SyncResponse},
};

impl BaseClient {
    /// Processes the E2EE-related events from the Sliding Sync response.
    ///
    /// In addition to writes to the crypto store, this may also write into the
    /// state store, in particular it may write latest-events to the state
    /// store.
    ///
    /// Returns whether any change happened.
    #[cfg(feature = "e2e-encryption")]
    pub async fn process_sliding_sync_e2ee(
        &self,
        to_device: Option<&http::response::ToDevice>,
        e2ee: &http::response::E2EE,
        state_store_guard: &MutexGuard<'_, ()>,
    ) -> Result<Option<Vec<ProcessedToDeviceEvent>>> {
        if to_device.is_none() && e2ee.is_empty() {
            return Ok(None);
        }

        trace!(
            to_device_events =
                to_device.map(|to_device| to_device.events.len()).unwrap_or_default(),
            device_one_time_keys_count = e2ee.device_one_time_keys_count.len(),
            device_unused_fallback_key_types =
                e2ee.device_unused_fallback_key_types.as_ref().map(|v| v.len()),
            "Processing sliding sync e2ee events",
        );

        let olm_machine = self.olm_machine().await;

        let context = processors::Context::default();

        let processors::e2ee::to_device::Output { processed_to_device_events } =
            processors::e2ee::to_device::from_msc4186(
                to_device,
                e2ee,
                olm_machine.as_ref(),
                &self.decryption_settings,
            )
            .await?;

        processors::changes::save_and_apply(
            context,
            &self.state_store,
            state_store_guard,
            &self.ignore_user_list_changes,
            None,
        )
        .await?;

        Ok(Some(processed_to_device_events))
    }

    /// Process a response from a sliding sync call.
    ///
    /// # Arguments
    ///
    /// - `response` - The response that we received after a successful sliding
    ///   sync.
    #[instrument(skip_all, level = "trace")]
    pub async fn process_sliding_sync(
        &self,
        response: &http::Response,
        requested_required_states: &RequestedRequiredStates,
        state_store_guard: &MutexGuard<'_, ()>,
    ) -> Result<SyncResponse> {
        self.process_sliding_sync_sent_at_noting(
            response,
            requested_required_states,
            state_store_guard,
            None,
            None,
            &mut |_| {},
        )
        .await
    }

    /// Changed for Dirac: [`Self::process_sliding_sync`], calling `stored`
    /// with the response's room updates as soon as the stores hold the
    /// response and the room infos in memory show it: from then on, the
    /// response is taken in even if what follows fails or is cancelled.
    pub async fn process_sliding_sync_noting(
        &self,
        response: &http::Response,
        requested_required_states: &RequestedRequiredStates,
        state_store_guard: &MutexGuard<'_, ()>,
        stored: &mut (dyn FnMut(&RoomUpdates) + Send),
    ) -> Result<SyncResponse> {
        self.process_sliding_sync_sent_at_noting(
            response,
            requested_required_states,
            state_store_guard,
            None,
            None,
            stored,
        )
        .await
    }

    /// Process a response from a sliding sync call, knowing when the position
    /// it answers was first sent.
    ///
    /// `sent_at` is [`BaseClient::membership_ticket`] taken when the request's
    /// position was first sent, and kept across retries at that position.
    /// A response whose position was sent before the answer to this client's
    /// own membership change of a room may have been put together before that
    /// change: if it contradicts it, its membership of the room is not taken
    /// in and the room is marked as in doubt (see
    /// [`RoomInfo::membership_doubt`](crate::RoomInfo::membership_doubt)).
    /// `None` means unknown, and counts as sent before everything.
    pub async fn process_sliding_sync_sent_at(
        &self,
        response: &http::Response,
        requested_required_states: &RequestedRequiredStates,
        state_store_guard: &MutexGuard<'_, ()>,
        sent_at: Option<MembershipTicket>,
    ) -> Result<SyncResponse> {
        self.process_sliding_sync_sent_at_noting(
            response,
            requested_required_states,
            state_store_guard,
            sent_at,
            None,
            &mut |_| {},
        )
        .await
    }

    /// Changed for Dirac: [`Self::process_sliding_sync_sent_at`] and
    /// [`Self::process_sliding_sync_noting`] in one: `sent_at` orders the
    /// response's memberships, `stream` names the sliding sync it came on
    /// (see [`MembershipAction::crossed_by`](crate::MembershipAction::crossed_by)),
    /// and `stored` is called once the stores hold the response.
    #[instrument(skip_all, level = "trace")]
    pub async fn process_sliding_sync_sent_at_noting(
        &self,
        response: &http::Response,
        requested_required_states: &RequestedRequiredStates,
        state_store_guard: &MutexGuard<'_, ()>,
        sent_at: Option<MembershipTicket>,
        stream: Option<u64>,
        stored: &mut (dyn FnMut(&RoomUpdates) + Send),
    ) -> Result<SyncResponse> {
        let http::Response { rooms, lists, extensions, .. } = response;

        trace!(
            rooms = rooms.len(),
            lists = lists.len(),
            has_extensions = !extensions.is_empty(),
            "Processing sliding sync room events"
        );

        if rooms.is_empty() && extensions.is_empty() {
            // we received a room reshuffling event only, there won't be
            // anything for us to process. stop early
            return Ok(SyncResponse::default());
        }

        let _timer = timer!(tracing::Level::TRACE, "_method");

        let mut context = processors::Context::default();

        let state_store = self.state_store.clone();
        let mut ambiguity_cache = AmbiguityCache::new(state_store.inner.clone());
        let mut avatar_cache = AvatarCache::new(state_store.inner.clone());

        let global_account_data_processor =
            processors::account_data::global(&extensions.account_data.global);
        let push_rules = self.get_push_rules(&global_account_data_processor).await?;

        let mut room_updates = RoomUpdates::default();
        let mut notifications = Default::default();

        let user_id = self
            .session_meta()
            .expect("Sliding sync shouldn't run without an authenticated user")
            .user_id
            .to_owned();

        for (room_id, room_response) in rooms {
            let Some((room_info, room_update, held_timeline)) =
                processors::room::msc4186::update_any_room(
                    &mut context,
                    &user_id,
                    processors::room::RoomCreationData::new(
                        room_id,
                        requested_required_states,
                        &mut ambiguity_cache,
                        &mut avatar_cache,
                    ),
                    room_response,
                    &extensions.account_data.rooms,
                    #[cfg(feature = "e2e-encryption")]
                    processors::e2ee::E2EE::new(
                        self.olm_machine().await.as_ref(),
                        &self.decryption_settings,
                        self.handle_verification_events,
                    ),
                    processors::notification::Notification::new(
                        &push_rules,
                        &mut notifications,
                        &self.state_store,
                    ),
                    sent_at,
                    stream,
                )
                .await?
            else {
                continue;
            };

            context.state_changes.add_room(room_info);

            let room_id = room_id.to_owned();
            if let Some(timeline) = held_timeline {
                room_updates.held_timelines.insert(room_id.clone(), timeline);
            }

            use processors::room::msc4186::RoomUpdateKind;

            match room_update {
                RoomUpdateKind::Joined(joined_room_update) => {
                    if let Some(count) = room_response.num_live {
                        room_updates.num_live.insert(room_id.clone(), count.into());
                    }
                    room_updates.joined.insert(room_id, joined_room_update);
                }
                RoomUpdateKind::Left(left_room_update) => {
                    room_updates.left.insert(room_id, left_room_update);
                }
                RoomUpdateKind::Invited(invited_room_update) => {
                    room_updates.invited.insert(room_id, invited_room_update);
                }
                RoomUpdateKind::Knocked(knocked_room_update) => {
                    room_updates.knocked.insert(room_id, knocked_room_update);
                }
            }
        }

        // Persist any global profile updates received through the profiles
        // extension.
        context.state_changes.global_profiles = extensions.profiles.users.clone();

        let members_updates =
            processors::members_updates::collect(&context.state_changes, &self.state_store).await;

        // Handle read receipts and typing notifications independently of the
        // rooms: these both live in a different subsection of the server's
        // response, so they may exist without any update for the associated
        // room.
        processors::room::msc4186::extensions::dispatch_typing_ephemeral_events(
            &extensions.typing,
            &mut room_updates.joined,
        );

        // Handle room account data.
        processors::room::msc4186::extensions::room_account_data(
            &mut context,
            &extensions.account_data,
            &mut room_updates,
            &self.state_store,
        );

        global_account_data_processor.apply(&mut context, &state_store).await;

        context.state_changes.ambiguity_maps = ambiguity_cache.cache;

        // Save the changes and apply them.
        processors::changes::save_and_apply_noting(
            context,
            &self.state_store,
            state_store_guard,
            &self.ignore_user_list_changes,
            None,
            || stored(&room_updates),
        )
        .await?;
        // Changed for Dirac: now that all of it is saved, the next timelines
        // go on from these, see `Room::last_synced_among`.
        for (room_id, room_response) in rooms {
            let newest = room_response
                .timeline
                .iter()
                .rev()
                .find_map(|event| event.get_field::<OwnedEventId>("event_id").ok().flatten());
            if let (Some(newest), Some(room)) = (newest, self.state_store.room(room_id)) {
                room.note_synced_to(newest);
            }
        }
        // Changed for Dirac: a room back after a forget is saved; its
        // tombstone may go.
        self.state_store.save_unsaved_tombstones().await?;

        // Profile-only updates don't modify any rooms, so nothing else
        // broadcasts them. Surface the change so subscribers can react
        // accordingly.
        self.notify_global_profile_updates(
            extensions.profiles.users.keys().cloned().collect(),
            state_store_guard,
        )?;

        // Handle sticky events, now that the rooms are saved and their state is
        // up to date.
        #[cfg(feature = "unstable-msc4354")]
        {
            #[cfg(feature = "e2e-encryption")]
            let olm_machine = self.olm_machine().await;

            processors::room::msc4186::extensions::sticky_events(
                &extensions.sticky_events,
                rooms,
                &room_updates.joined,
                &self.state_store,
                #[cfg(feature = "e2e-encryption")]
                &processors::e2ee::E2EE::new(
                    olm_machine.as_ref(),
                    &self.decryption_settings,
                    false,
                ),
            )
            .await;
        }

        let mut context = processors::Context::default();

        // Now that all the rooms information have been saved, update the
        // display name of the updated rooms (which relies on information stored
        // in the database).
        processors::room::display_name::update_for_rooms(
            &mut context,
            &room_updates,
            &self.state_store,
        )
        .await;

        // Save the new display name updates if any.
        processors::changes::save_only(context, &self.state_store, state_store_guard).await?;

        processors::members_updates::send(members_updates, &self.state_store);

        Ok(SyncResponse {
            rooms: room_updates,
            notifications,
            presence: Default::default(),
            account_data: extensions.account_data.global.clone(),
            to_device: Default::default(),
        })
    }

    /// Process the `receipts` extension, and compute (and save) the unread
    /// counts based on read receipts, for a particular room.
    #[doc(hidden)]
    pub async fn process_sliding_sync_receipts_extension_for_room(
        &self,
        room_id: &OwnedRoomId,
        response: &http::Response,
        state_store_guard: &MutexGuard<'_, ()>,
    ) -> Result<Option<Raw<SyncReceiptEvent>>> {
        let mut context = processors::Context::default();

        let mut save_context = false;

        // Handle the receipt ephemeral event.
        let receipt_ephemeral_event = if let Some(receipt_ephemeral_event) =
            response.extensions.receipts.rooms.get(room_id)
        {
            processors::room::msc4186::extensions::dispatch_receipt_ephemeral_event_for_room(
                &mut context,
                room_id,
                receipt_ephemeral_event,
            );
            save_context = true;
            Some(receipt_ephemeral_event.clone())
        } else {
            None
        };

        // Save the new `RoomInfo` if updated.
        if save_context {
            processors::changes::save_only(context, &self.state_store, state_store_guard).await?;
        }

        Ok(receipt_ephemeral_event)
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashSet};

    use assert_matches::assert_matches;
    use matrix_sdk_test::async_test;
    #[cfg(feature = "unstable-msc4354")]
    use ruma::events::AnySyncTimelineEvent;
    use ruma::{
        JsOption, MxcUri, OwnedRoomId, OwnedUserId, RoomAliasId, RoomId, UserId,
        api::client::sync::sync_events::UnreadNotificationsCount,
        assign, event_id,
        events::{
            GlobalAccountDataEventContent, StateEventContent, StateEventType,
            direct::{DirectEventContent, DirectUserIdentifier, OwnedDirectUserIdentifier},
            room::{
                avatar::RoomAvatarEventContent,
                canonical_alias::RoomCanonicalAliasEventContent,
                encryption::RoomEncryptionEventContent,
                member::{MembershipState, RoomMemberEventContent},
                name::RoomNameEventContent,
                pinned_events::RoomPinnedEventsEventContent,
                power_levels::RoomPowerLevelsEventContent,
            },
        },
        mxc_uri, owned_event_id, owned_mxc_uri, owned_user_id,
        profile::{ProfileFieldName, UserProfileChanges, UserProfileUpdate},
        room_alias_id, room_id,
        room_version_rules::AuthorizationRules,
        serde::Raw,
        uint, user_id,
    };
    use serde_json::json;
    #[cfg(feature = "unstable-msc4426")]
    use stream_assert::{assert_pending, assert_ready};

    use super::http;
    use crate::{
        BaseClient, DmRoomDefinition, EncryptionState, RequestedRequiredStates,
        RoomInfoNotableUpdate, RoomMembersUpdate, RoomState, SessionMeta, StateChanges,
        client::ThreadingSupport,
        deserialized_responses::DisplayName,
        room::{RoomHero, RoomInfoNotableUpdateReasons},
        store::{RoomLoadSettings, StoreConfig},
        test_utils::logged_in_base_client,
    };

    #[async_test]
    async fn test_sliding_sync_preserves_live_timeline_event_count() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!live:e.uk");
        for count in [Some(uint!(1)), Some(uint!(0)), None] {
            let mut room = http::response::Room::new();
            room.num_live = count;
            room.timeline = ["$one", "$two"]
                .into_iter()
                .map(|event_id| {
                    Raw::from_json_string(
                        json!({
                            "type": "m.room.message",
                            "event_id": event_id,
                            "sender": "@alice:e.uk",
                            "origin_server_ts": 1,
                            "content": { "msgtype": "m.text", "body": "Example" },
                        })
                        .to_string(),
                    )
                    .unwrap()
                })
                .collect();

            let updates = client
                .process_sliding_sync(
                    &response_with_room(room_id, room),
                    &RequestedRequiredStates::default(),
                    &client.state_store_lock().lock().await,
                )
                .await
                .unwrap();
            let timeline = &updates.rooms.joined[room_id].timeline;
            assert_eq!(timeline.events.len(), 2);
            assert_eq!(updates.rooms.num_live.get(room_id).copied(), count.map(u64::from));
        }
    }

    #[async_test]
    async fn test_invited_state_without_update_emits_invited_room() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!invite:e.uk");
        let user_id = client.session_meta().unwrap().user_id.to_owned();

        let mut room = http::response::Room::new();
        room.invite_state = Some(invite_state_for(&user_id, MembershipState::Invite));

        let response = response_with_room(room_id, room);

        let sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .unwrap();

        assert!(sync_resp.rooms.invited.contains_key(room_id));
    }

    // Changed for Dirac: a sync handled while a join records the invite it
    // accepted waits for the room to be marked joined, so it does not find
    // the room still invited and clear the record.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_sync_during_a_join_keeps_the_invite_it_accepted() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!raced:e.uk");
        let inviter = user_id!("@ingrid:e.uk");
        let user_id = client.session_meta().unwrap().user_id.to_owned();

        let mut room = http::response::Room::new();
        room.invite_state = Some(vec![
            Raw::from_json_string(
                json!({
                    "type": "m.room.member",
                    "state_key": user_id,
                    "sender": inviter,
                    "content": { "membership": "invite" },
                })
                .to_string(),
            )
            .unwrap(),
        ]);
        client
            .process_sliding_sync(
                &response_with_room(room_id, room),
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .unwrap();
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Invited);

        // The join queues for the state store's lock behind this test, and a
        // sync of the room that says nothing of its membership behind the
        // join: the lock is fair.
        let held = client.state_store_lock().lock().await;
        let join = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .room_joined_accepting_invite(
                        room_id,
                        inviter,
                        ruma::MilliSecondsSinceUnixEpoch::now(),
                    )
                    .await
                    .unwrap();
            }
        });
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        let sync = tokio::spawn({
            let client = client.clone();
            async move {
                let guard = client.state_store_lock().lock().await;
                client
                    .process_sliding_sync(
                        &response_with_room(room_id, http::response::Room::new()),
                        &RequestedRequiredStates::default(),
                        &guard,
                    )
                    .await
                    .unwrap();
            }
        });
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        drop(held);
        join.await.unwrap();
        sync.await.unwrap();

        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Joined);
        let details = client.get_pending_key_bundle_details_for_room(room_id).await.unwrap();
        assert_eq!(details.map(|details| details.inviter), Some(inviter.to_owned()));
    }

    use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
    use ruma::events::AnyStrippedStateEvent;

    fn invite_state_for(
        user_id: &UserId,
        membership: MembershipState,
    ) -> Vec<Raw<AnyStrippedStateEvent>> {
        let content = RoomMemberEventContent::new(membership);

        let raw: Raw<AnyStrippedStateEvent> = Raw::from_json_string(
            serde_json::json!({
                "type": "m.room.member",
                "state_key": user_id,
                "content": content,
            })
            .to_string(),
        )
        .unwrap();

        vec![raw]
    }

    #[async_test]
    async fn test_knocked_state_emits_invited_room() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!knock:e.uk");
        let user_id = client.session_meta().unwrap().user_id.to_owned();

        let mut room = http::response::Room::new();
        room.invite_state = Some(invite_state_for(&user_id, MembershipState::Knock));

        let response = response_with_room(room_id, room);

        let sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .unwrap();

        // ✅ Knocked rooms surface as invited rooms in Sliding Sync
        assert!(sync_resp.rooms.invited.contains_key(room_id));
    }

    #[async_test]
    async fn test_notification_count_set() {
        let client = logged_in_base_client(None).await;

        let mut response = http::Response::new("42".to_owned());
        let room_id = room_id!("!room:example.org");
        let count = assign!(UnreadNotificationsCount::default(), {
            highlight_count: Some(uint!(13)),
            notification_count: Some(uint!(37)),
        });

        response.rooms.insert(
            room_id.to_owned(),
            assign!(http::response::Room::new(), {
                unread_notifications: count.clone()
            }),
        );

        let sync_response = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Check it's present in the response.
        let room = sync_response.rooms.joined.get(room_id).unwrap();
        assert_eq!(room.unread_notifications, count.clone().into());

        // Check it's been updated in the store.
        let room = client.get_room(room_id).expect("found room");
        assert_eq!(room.unread_notification_counts(), count.into());
    }

    #[async_test]
    async fn test_mention_without_own_member_event_is_highlighted() {
        // Some homeservers never send our own member event with sliding sync.
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!room:example.org");

        let mut room = http::response::Room::new();
        room.timeline.push(
            Raw::new(&json!({
                "type": "m.room.message",
                "sender": "@alice:example.org",
                "event_id": "$mention:example.org",
                "origin_server_ts": 1,
                "content": {
                    "msgtype": "m.text",
                    "body": "hello",
                    "m.mentions": { "user_ids": ["@u:e.uk"] },
                },
            }))
            .unwrap()
            .cast_unchecked(),
        );

        let sync_response = client
            .process_sliding_sync(
                &response_with_room(room_id, room),
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room = sync_response.rooms.joined.get(room_id).unwrap();
        let actions = room.timeline.events[0].push_actions().expect("push actions are computed");
        assert!(actions.iter().any(|action| action.is_highlight()));
    }

    #[async_test]
    async fn test_can_process_empty_sliding_sync_response() {
        let client = logged_in_base_client(None).await;
        let empty_response = http::Response::new("5".to_owned());
        client
            .process_sliding_sync(
                &empty_response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");
    }

    /// A sticky `m.rtc.member` event sent by Alice, sticky for 10 minutes from
    /// now according to the server.
    #[cfg(feature = "unstable-msc4354")]
    fn sticky_event(event_id: &str, content: serde_json::Value) -> Raw<AnySyncTimelineEvent> {
        serde_json::from_value(json!({
            "type": "m.rtc.member",
            "sender": "@alice:example.org",
            "event_id": event_id,
            "origin_server_ts": 1,
            "content": content,
            "msc4354_sticky": { "duration_ms": 600_000 },
            "unsigned": { "msc4354_sticky_duration_ttl_ms": 600_000 },
        }))
        .unwrap()
    }

    #[cfg(feature = "unstable-msc4354")]
    #[async_test]
    async fn test_sticky_events_are_ingested_from_the_timeline() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!room:example.org");

        let mut room = http::response::Room::new();
        room.timeline.push(sticky_event(
            "$a:example.org",
            json!({ "msc4354_sticky_key": "slot", "application": "m.call" }),
        ));

        client
            .process_sliding_sync(
                &response_with_room(room_id, room),
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room = client.get_room(room_id).expect("found room");
        let live = room.sticky_events().live();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].key.sender, "@alice:example.org");
        assert_eq!(live[0].key.sticky_key, "slot");
        assert_eq!(live[0].event_id, "$a:example.org");
        assert!(live[0].encryption_info().is_none());
    }

    #[cfg(feature = "unstable-msc4354")]
    #[async_test]
    async fn test_sticky_events_are_ingested_from_the_extension() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!room:example.org");

        // The room must be known for its sticky events to be tracked.
        let mut response = response_with_room(room_id, http::response::Room::new());

        let mut sticky_room = http::response::StickyEventsRoom::default();
        sticky_room.events = vec![
            sticky_event(
                "$a:example.org",
                json!({ "msc4354_sticky_key": "laptop", "application": "m.call" }),
            ),
            sticky_event(
                "$b:example.org",
                json!({ "msc4354_sticky_key": "phone", "application": "m.call" }),
            ),
        ];
        response.extensions.sticky_events.rooms.insert(room_id.to_owned(), sticky_room);

        // Sticky events for a room we don't know about are ignored.
        let mut unknown_room = http::response::StickyEventsRoom::default();
        unknown_room.events = vec![sticky_event(
            "$c:example.org",
            json!({ "msc4354_sticky_key": "slot", "application": "m.call" }),
        )];
        response
            .extensions
            .sticky_events
            .rooms
            .insert(room_id!("!unknown:example.org").to_owned(), unknown_room);

        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room = client.get_room(room_id).expect("found room");
        let mut live = room.sticky_events().live();
        live.sort_by(|a, b| a.key.sticky_key.cmp(&b.key.sticky_key));
        assert_eq!(live.len(), 2);
        assert_eq!(live[0].key.sticky_key, "laptop");
        assert_eq!(live[1].key.sticky_key, "phone");

        assert!(client.get_room(room_id!("!unknown:example.org")).is_none());
    }

    #[cfg(feature = "unstable-msc4354")]
    #[async_test]
    async fn test_sticky_events_are_forgotten_when_leaving_the_room() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!room:example.org");
        let user_id = client.session_meta().unwrap().user_id.to_owned();

        let mut room = http::response::Room::new();
        set_room_joined(&mut room, &user_id);
        room.timeline.push(sticky_event(
            "$a:example.org",
            json!({ "msc4354_sticky_key": "slot", "application": "m.call" }),
        ));

        client
            .process_sliding_sync(
                &response_with_room(room_id, room),
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room = client.get_room(room_id).expect("found room");
        let mut subscriber = room.sticky_events().subscribe();
        assert_eq!(room.sticky_events().live().len(), 1);

        // We leave the room.
        let mut room_response = http::response::Room::new();
        set_room_left(&mut room_response, &user_id);

        client
            .process_sliding_sync(
                &response_with_room(room_id, room_response),
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        assert_eq!(room.state(), RoomState::Left);
        assert!(room.sticky_events().live().is_empty());

        let update = subscriber.try_recv().unwrap();
        assert_matches!(
            update.removed.as_slice(),
            [crate::sticky::StickyEventRemoval {
                key,
                reason: crate::sticky::RemovalReason::RoomLeft,
                tombstone: None
            }] => {
                assert_eq!(key.sticky_key, "slot");
            }
        );
    }

    #[cfg(all(feature = "unstable-msc4354", feature = "e2e-encryption"))]
    #[async_test]
    async fn test_undecryptable_sticky_event_is_kept_aside_not_mapped() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!room:example.org");

        // An encrypted sticky event for which we have no room key.
        let encrypted: Raw<AnySyncTimelineEvent> = serde_json::from_value(json!({
            "type": "m.room.encrypted",
            "sender": "@alice:example.org",
            "event_id": "$enc:example.org",
            "origin_server_ts": 1,
            "content": {
                "algorithm": "m.megolm.v1.aes-sha2",
                "ciphertext": "AAAA",
                "sender_key": "senderkey",
                "session_id": "session",
                "device_id": "DEV",
            },
            "msc4354_sticky": { "duration_ms": 600_000 },
            "unsigned": { "msc4354_sticky_duration_ttl_ms": 600_000 },
        }))
        .unwrap();

        let mut room = http::response::Room::new();
        room.timeline.push(encrypted.clone());
        let mut response = response_with_room(room_id, room);

        // Once in the timeline, once in the extension: neither may end up in
        // the map as an `m.room.encrypted` entry, its real type and key
        // are unknown.
        let mut sticky_room = http::response::StickyEventsRoom::default();
        sticky_room.events = vec![encrypted];
        response.extensions.sticky_events.rooms.insert(room_id.to_owned(), sticky_room);

        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room = client.get_room(room_id).expect("found room");
        assert!(room.sticky_events().live().is_empty());
        assert!(room.sticky_events().has_pending());
    }

    #[async_test]
    async fn test_profiles_extension_is_persisted_from_sliding_sync() {
        let client = logged_in_base_client(None).await;

        let alice = user_id!("@alice:e.uk");
        let bob = user_id!("@bob:e.uk");

        // Given a sliding sync response carrying the profiles extension
        // (MSC4262) for two users, and no rooms.
        let mut response = http::Response::new("0".to_owned());
        response.extensions.profiles.users.insert(
            alice.to_owned(),
            make_profile_update(ProfileFieldName::DisplayName, json!("Alice")),
        );
        response.extensions.profiles.users.insert(
            bob.to_owned(),
            make_profile_update(ProfileFieldName::DisplayName, json!("Bob")),
        );

        // When the response is processed.
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then both users' global profiles are persisted in the store.
        let store = client.state_store();

        let alice_profile = store
            .get_global_profile(alice)
            .await
            .expect("Failed to read profile")
            .expect("Alice's profile should be saved");
        let alice_map: BTreeMap<String, serde_json::Value> = alice_profile.into_iter().collect();
        assert_eq!(alice_map.get("displayname"), Some(&json!("Alice")));

        let bob_profile = store
            .get_global_profile(bob)
            .await
            .expect("Failed to read profile")
            .expect("Bob's profile should be saved");
        let bob_map: BTreeMap<String, serde_json::Value> = bob_profile.into_iter().collect();
        assert_eq!(bob_map.get("displayname"), Some(&json!("Bob")));

        // When a subsequent response only carries an update for Alice.
        let mut response = http::Response::new("1".to_owned());
        response.extensions.profiles.users.insert(
            alice.to_owned(),
            make_profile_update(ProfileFieldName::DisplayName, json!("Alice Updated")),
        );

        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then Alice's profile is updated, and Bob's remains unchanged.
        let alice_profile = store
            .get_global_profile(alice)
            .await
            .expect("Failed to read profile")
            .expect("Alice's profile should be saved");
        let alice_map: BTreeMap<String, serde_json::Value> = alice_profile.into_iter().collect();
        assert_eq!(alice_map.get("displayname"), Some(&json!("Alice Updated")));

        let bob_profile = store
            .get_global_profile(bob)
            .await
            .expect("Failed to read profile")
            .expect("Bob's profile should still be saved");
        let bob_map: BTreeMap<String, serde_json::Value> = bob_profile.into_iter().collect();
        assert_eq!(bob_map.get("displayname"), Some(&json!("Bob")));
    }

    #[async_test]
    async fn test_profiles_extension_broadcasts_global_profile_updates() {
        let client = logged_in_base_client(None).await;

        let alice = user_id!("@alice:e.uk");
        let bob = user_id!("@bob:e.uk");

        // Given a subscriber to global profile updates.
        let mut global_profile_updates = client.subscribe_to_global_profile_updates();

        // When a sliding sync response carries the profiles extension for two
        // users.
        let mut response = http::Response::new("0".to_owned());
        response.extensions.profiles.users.insert(
            alice.to_owned(),
            make_profile_update(ProfileFieldName::DisplayName, json!("Alice")),
        );
        response.extensions.profiles.users.insert(
            bob.to_owned(),
            make_profile_update(ProfileFieldName::DisplayName, json!("Bob")),
        );
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the changed user IDs are broadcast.
        let users =
            global_profile_updates.recv().await.expect("should receive a global profile update");
        assert_eq!(users.len(), 2);
        assert!(users.contains(alice));
        assert!(users.contains(bob));

        // When a subsequent response only carries an update for Alice.
        let mut response = http::Response::new("1".to_owned());
        response.extensions.profiles.users.insert(
            alice.to_owned(),
            make_profile_update(ProfileFieldName::DisplayName, json!("Alice Updated")),
        );
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then only Alice is broadcast.
        let users =
            global_profile_updates.recv().await.expect("should receive a global profile update");
        assert_eq!(users.len(), 1);
        assert!(users.contains(alice));
    }

    /// Changed for Dirac: a change of the member counts, or a membership
    /// event in the timeline whose state did not come with it, leaves the
    /// member list to be loaded again before a room key goes out.
    #[async_test]
    async fn test_a_count_change_or_a_membership_only_in_the_timeline_makes_members_missing() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let alice = user_id!("@alice:e.uk");
        let process = |room: http::response::Room| {
            let client = &client;
            async move {
                client
                    .process_sliding_sync(
                        &response_with_room(room_id, room),
                        &RequestedRequiredStates::default(),
                        &client.state_store_lock().lock().await,
                    )
                    .await
                    .expect("Failed to process sync");
            }
        };

        let mut room = http::response::Room::new();
        room.joined_count = Some(uint!(2));
        process(room).await;
        let client_room = client.get_room(room_id).expect("No room found");
        client_room.mark_members_synced();

        // The same count: nothing to load again.
        let mut room = http::response::Room::new();
        room.joined_count = Some(uint!(2));
        process(room).await;
        assert!(client_room.are_members_synced());

        // Another count, with no member event: someone joined or left.
        let mut room = http::response::Room::new();
        room.joined_count = Some(uint!(3));
        process(room).await;
        assert!(!client_room.are_members_synced(), "the count changed");

        // A membership in the timeline only.
        client_room.mark_members_synced();
        let mut room = http::response::Room::new();
        room.timeline.push(make_membership_event(alice, MembershipState::Leave));
        process(room).await;
        assert!(!client_room.are_members_synced(), "a membership came in the timeline only");

        // A sender's member event, unchanged, as homeservers send it as state
        // with most syncs: what is stored is current.
        client_room.mark_members_synced();
        let mut room = http::response::Room::new();
        room.required_state.push(make_membership_event(alice, MembershipState::Join));
        process(room).await;
        assert!(client_room.are_members_synced(), "a sender's member event came as state");

        // Another count beside a changed display name, which explains nothing
        // of it: someone else joined or left.
        let mut renamed = RoomMemberEventContent::new(MembershipState::Join);
        renamed.displayname = Some("Alice".to_owned());
        let mut room = http::response::Room::new();
        room.joined_count = Some(uint!(4));
        room.timeline.push(make_state_event(alice, alice.as_str(), renamed.clone(), None));
        room.required_state.push(make_state_event(alice, alice.as_str(), renamed, None));
        process(room).await;
        assert!(!client_room.are_members_synced(), "the count changed beside a new name");
    }

    /// Changed for Dirac: a member list from before the count of joined members
    /// fell is one from before a gap if no leave came that tells why.
    #[async_test]
    async fn test_a_fallen_count_is_a_gap_unless_the_leaves_came() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let (alice, bob) = (user_id!("@alice:e.uk"), user_id!("@bob:e.uk"));
        let gap_after = |count: u32, members: Vec<(&'static UserId, MembershipState)>| {
            let client = &client;
            async move {
                let before = client.get_room(room_id).map(|room| room.members_gap_at());
                let mut room = http::response::Room::new();
                room.joined_count = Some(count.into());
                for (user, membership) in members {
                    room.required_state.push(make_membership_event(user, membership));
                }
                client
                    .process_sliding_sync(
                        &response_with_room(room_id, room),
                        &RequestedRequiredStates::default(),
                        &client.state_store_lock().lock().await,
                    )
                    .await
                    .expect("Failed to process sync");
                let after = client.get_room(room_id).map(|room| room.members_gap_at());
                before.is_some_and(|before| after != Some(before))
            }
        };
        let (join, leave) = (MembershipState::Join, MembershipState::Leave);
        gap_after(5, vec![(alice, join.clone()), (bob, join.clone())]).await;
        assert!(!gap_after(6, vec![]).await, "someone joined");
        assert!(!gap_after(5, vec![(alice, leave.clone())]).await, "Alice left");
        assert!(gap_after(4, vec![]).await, "who left?");
        assert!(gap_after(3, vec![(bob, join)]).await, "not Bob");
        assert!(gap_after(1, vec![(bob, leave.clone())]).await, "Bob, and who else?");
        assert!(gap_after(0, vec![(bob, leave)]).await, "Bob had left already");
    }

    /// A member event as a homeserver sends it, `before` being the membership
    /// the user had.
    fn member_event<K>(
        event_id: &str,
        user: &str,
        membership: &str,
        before: Option<&str>,
    ) -> Raw<K> {
        let user = format!("@{user}:e.uk");
        let unsigned = match before {
            Some(before) => json!({ "prev_content": { "membership": before } }),
            None => json!({}),
        };
        Raw::new(&json!({
            "type": "m.room.member", "state_key": user, "sender": user,
            "event_id": event_id, "origin_server_ts": 1,
            "content": { "membership": membership }, "unsigned": unsigned,
        }))
        .unwrap()
        .cast_unchecked()
    }

    /// An answer that counts `count` members, with new member events: they come
    /// in the timeline and as state.
    fn counted(count: u32, news: &[(&str, &str, &str, Option<&str>)]) -> http::response::Room {
        let mut room = http::response::Room::new();
        room.joined_count = Some(count.into());
        for (event_id, user, membership, before) in news {
            room.timeline.push(member_event(event_id, user, membership, *before));
            room.required_state.push(member_event(event_id, user, membership, *before));
        }
        room
    }

    /// Whether a member list has to be asked for again after `room`, also by a
    /// check that has one asked for just before.
    async fn is_gap(client: &BaseClient, room: http::response::Room) -> bool {
        let room_id = room_id!("!r:e.uk");
        let before = client.get_room(room_id).map(|room| room.members_gap_at());
        client
            .process_sliding_sync(
                &response_with_room(room_id, room),
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");
        let room = client.get_room(room_id).unwrap();
        before.is_some_and(|before| room.members_gap_at() != before)
    }

    /// Changed for Dirac: neither an invite nor a join hides that someone left
    /// whose leave did not come.
    #[async_test]
    async fn test_a_missing_leave_is_a_gap_whatever_came_with_it() {
        let (join, invite, leave) = ("join", "invite", "leave");
        let client = logged_in_base_client(None).await;
        let first = [("$1", "alice", join, None), ("$2", "bob", join, None)];
        is_gap(&client, counted(9, &first)).await;
        let room = client.get_room(room_id!("!r:e.uk")).unwrap();

        assert!(is_gap(&client, counted(8, &[("$3", "carol", invite, None)])).await, "invite");
        assert!(is_gap(&client, counted(7, &[("$4", "dan", "knock", None)])).await, "knock");

        // One joined and another left: the count is the same.
        room.mark_members_synced();
        assert!(is_gap(&client, counted(7, &[("$5", "erin", join, None)])).await, "join");
        assert!(!room.are_members_synced(), "the stored members are not whole");
        assert!(
            is_gap(&client, counted(7, &[("$6", "carol", join, Some(invite))])).await,
            "an invite taken"
        );
        // Also with a leave that came, and with one of someone never joined.
        let news = [("$7", "frank", join, Some(leave)), ("$8", "bob", leave, Some(join))];
        assert!(is_gap(&client, counted(6, &news)).await, "a join and a leave");
        let news = [("$9", "grace", leave, Some(invite))];
        assert!(is_gap(&client, counted(5, &news)).await, "an invite refused");
        // More members than were told: no one has a key who should not.
        assert!(!is_gap(&client, counted(6, &[])).await);
        assert!(!room.are_members_synced(), "but someone is not stored yet");
        assert!(is_gap(&client, counted(5, &[])).await, "and one of them left");
    }

    /// Added for Dirac: who leaves by the timeline alone is stored as gone, and
    /// no list is missing for it. It stays a gap where the leave may be an old
    /// one, where the user came back, and for the account itself.
    #[async_test]
    async fn test_a_leave_only_in_the_timeline_is_stored() {
        let told = |count: u32, news: &[(&str, &str, &str)]| {
            let mut room = counted(count, &[]);
            for (event_id, user, membership) in news {
                room.timeline.push(member_event(event_id, user, membership, None));
            }
            room
        };
        let client = logged_in_base_client(None).await;
        let everyone = ["alice", "bob", "carol", "dan"];
        let first = everyone.map(|user| (user, format!("${user}")));
        let first: Vec<_> =
            first.iter().map(|(user, id)| (id.as_str(), *user, "join", None)).collect();
        let mut start = counted(5, &first);
        start.timeline.clear();
        is_gap(&client, start).await;
        let room = client.get_room(room_id!("!r:e.uk")).unwrap();
        let stored = async |user: &str| {
            let user = UserId::parse(format!("@{user}:e.uk")).unwrap();
            room.get_member(&user).await.unwrap().unwrap().membership().as_str().to_owned()
        };

        // Nothing says that these events are new.
        assert!(is_gap(&client, told(5, &[("$old", "alice", "leave")])).await, "may be old");
        assert_eq!(stored("alice").await, "join");

        assert!(!is_gap(&client, told(4, &[("$5", "bob", "leave")])).await, "left");
        assert_eq!(stored("bob").await, "leave");
        assert!(!is_gap(&client, told(3, &[("$6", "carol", "ban")])).await, "banned");
        assert_eq!(stored("carol").await, "ban");

        let news = [("$7", "dan", "leave"), ("$8", "dan", "join")];
        assert!(is_gap(&client, told(3, &news)).await, "came back");
        assert_eq!(stored("dan").await, "join");
        let mut skipped = told(2, &[("$9", "dan", "leave")]);
        skipped.limited = true;
        assert!(is_gap(&client, skipped).await, "events were skipped");
        assert_eq!(stored("dan").await, "join");

        let own = client.session_meta().unwrap().user_id.clone();
        let mut room = told(2, &[]);
        room.timeline.push(make_membership_event(&own, MembershipState::Leave));
        assert!(is_gap(&client, room).await, "the account's own");
    }

    /// A member event of `user` with a name, or without one.
    fn named<K>(id: &str, user: &str, membership: &str, name: Option<&str>, at: u32) -> Raw<K> {
        let mut content = json!({ "membership": membership });
        if let Some(name) = name {
            content["displayname"] = json!(name);
            content["avatar_url"] = json!(format!("mxc://e.uk/{name}"));
        }
        Raw::new(&json!({
            "type": "m.room.member", "state_key": user, "sender": user, "room_id": "!r:e.uk",
            "event_id": id, "origin_server_ts": at, "content": content,
        }))
        .unwrap()
        .cast_unchecked()
    }

    /// The membership someone is stored with, the event it is from, their
    /// name, and whether others have it.
    async fn stored(room: &crate::Room, user: &str) -> (String, String, Option<String>, bool) {
        let user = UserId::parse(user).unwrap();
        let member = room.get_member(&user).await.unwrap().unwrap();
        let all = room.members(crate::RoomMemberships::all()).await.unwrap();
        let listed = all.iter().find(|member| member.user_id() == user).unwrap();
        assert_eq!(listed.display_name(), member.display_name());
        assert_eq!(listed.name_ambiguous(), member.name_ambiguous());
        (
            member.membership().as_str().to_owned(),
            member.event().event_id().unwrap().to_string(),
            member.display_name().map(ToOwned::to_owned),
            member.name_ambiguous(),
        )
    }

    /// Added for Dirac: a new name that comes by the timeline alone is stored
    /// and compared with the others', and the member event stays. Not an old
    /// one, not over what the state of the same answer says, and never as a
    /// change of who is there.
    #[async_test]
    async fn test_a_new_name_only_in_the_timeline_is_stored_beside_the_member() {
        let client = logged_in_base_client(None).await;
        let (alice, bob, carol, dan) = ("@alice:e.uk", "@bob:e.uk", "@carol:e.uk", "@dan:e.uk");
        let mut start = counted(3, &[]);
        start.required_state.push(named("$a", alice, "join", Some("Al"), 10));
        start.required_state.push(named("$b", bob, "join", Some("Bob"), 10));
        start.required_state.push(named("$c", carol, "invite", Some("Carol"), 10));
        start.required_state.push(named("$d", dan, "leave", None, 10));
        is_gap(&client, start).await;
        let room = client.get_room(room_id!("!r:e.uk")).unwrap();
        let answer = |timeline: Vec<Raw<_>>| {
            let mut room = counted(3, &[]);
            room.timeline = timeline;
            room
        };
        let is = |id: &str, name: Option<&str>, shared: bool| {
            ("join".to_owned(), id.to_owned(), name.map(ToOwned::to_owned), shared)
        };

        // One with a name as Bob has it, after another.
        let news = vec![
            named("$1", alice, "join", Some("Ali"), 20),
            named("$2", alice, "join", Some("Bob"), 21),
        ];
        assert!(!is_gap(&client, answer(news)).await);
        assert_eq!(stored(&room, alice).await, is("$a", Some("Bob"), true));
        assert_eq!(stored(&room, bob).await, is("$b", Some("Bob"), true));
        assert!(!room.are_members_synced(), "the list is still behind");
        // An older one, though it comes late, and also where events were
        // skipped, as after a new sign-in.
        for limited in [false, true] {
            let mut old = answer(vec![named("$3", alice, "join", Some("Old"), 15)]);
            old.limited = limited;
            is_gap(&client, old).await;
            assert_eq!(stored(&room, alice).await, is("$a", Some("Bob"), true));
        }
        // No name any more, back to one, and an empty one.
        is_gap(&client, answer(vec![named("$4", alice, "join", None, 30)])).await;
        assert_eq!(stored(&room, alice).await, is("$a", None, false));
        assert_eq!(stored(&room, bob).await, is("$b", Some("Bob"), false));
        is_gap(&client, answer(vec![named("$5", alice, "join", Some("Bob"), 31)])).await;
        assert_eq!(stored(&room, bob).await, is("$b", Some("Bob"), true));
        is_gap(&client, answer(vec![named("$6", alice, "join", Some(""), 32)])).await;
        assert_eq!(stored(&room, alice).await.2.as_deref(), Some(""));
        assert_eq!(stored(&room, bob).await, is("$b", Some("Bob"), false));
        // One among the last events, where others were skipped.
        let mut skipped = answer(vec![named("$7", alice, "join", Some("Bob"), 40)]);
        skipped.limited = true;
        is_gap(&client, skipped).await;
        assert_eq!(stored(&room, alice).await, is("$a", Some("Bob"), true));

        // The state of the same answer knows better.
        let mut both = answer(vec![named("$8", alice, "join", Some("Passing"), 50)]);
        both.required_state.push(named("$9", alice, "join", Some("Alice"), 49));
        is_gap(&client, both).await;
        assert_eq!(stored(&room, alice).await, is("$9", Some("Alice"), false));
        assert_eq!(stored(&room, bob).await, is("$b", Some("Bob"), false));

        // Someone the state never told of: their name alone is kept, and
        // counts beside the others'.
        let erin = "@erin:e.uk";
        let kept = async || {
            let user = UserId::parse(erin).unwrap();
            assert!(room.get_member(&user).await.unwrap().is_none());
            let profile = client.state_store().get_profile(room.room_id(), &user).await.unwrap();
            profile.unwrap().content.displayname
        };
        is_gap(&client, answer(vec![named("$e", erin, "join", Some("Bob"), 50)])).await;
        assert_eq!(kept().await.as_deref(), Some("Bob"));
        assert_eq!(stored(&room, bob).await, is("$b", Some("Bob"), true));
        is_gap(&client, answer(vec![named("$f", erin, "join", None, 51)])).await;
        assert_eq!(kept().await, None);
        assert_eq!(stored(&room, bob).await, is("$b", Some("Bob"), false));

        // Who comes is for the state to tell, and nobody names another.
        let mut by_another = named::<serde_json::Value>("$12", bob, "join", Some("Forged"), 60)
            .deserialize_as_unchecked::<serde_json::Value>()
            .unwrap();
        by_another["sender"] = json!(alice);
        let news = vec![
            named("$10", carol, "join", Some("Here"), 60),
            named("$11", dan, "join", Some("Here"), 60),
            Raw::new(&by_another).unwrap().cast_unchecked(),
        ];
        is_gap(&client, answer(news)).await;
        assert_eq!(stored(&room, carol).await.0, "invite");
        assert_eq!(stored(&room, carol).await.2.as_deref(), Some("Carol"));
        assert_eq!(stored(&room, dan).await.0, "leave");
        assert_eq!(stored(&room, dan).await.2, None);
        assert_eq!(stored(&room, bob).await, is("$b", Some("Bob"), false));

        // Who leaves keeps the name, whether both come together or not, and
        // nobody shares it with them any more.
        let news = vec![
            named("$13", alice, "join", Some("Bob"), 70),
            named("$14", alice, "leave", None, 71),
        ];
        is_gap(&client, answer(news)).await;
        let left = ("leave".to_owned(), "$14".to_owned(), Some("Bob".to_owned()));
        let now = stored(&room, alice).await;
        assert_eq!((now.0, now.1, now.2), left);
        assert_eq!(stored(&room, bob).await, is("$b", Some("Bob"), false));
        is_gap(&client, answer(vec![named("$15", bob, "join", Some("Rob"), 80)])).await;
        is_gap(&client, answer(vec![named("$16", bob, "leave", None, 81)])).await;
        let now = stored(&room, bob).await;
        assert_eq!((now.0.as_str(), now.2.as_deref()), ("leave", Some("Rob")));
    }

    /// Added for Dirac: a new name comes in beside a stored member event that
    /// cannot be read, and who took a name and left in one answer does not
    /// share it with the next to take it: whether the room is new, nothing tells
    /// that the leave is, or it is taken in.
    #[async_test]
    async fn test_a_new_name_of_someone_not_stored() {
        let (bob, frank, gail) = ("@bob:e.uk", "@frank:e.uk", "@gail:e.uk");
        for (new_room, sure) in [(true, false), (false, false), (false, true)] {
            let what = format!("new room {new_room}, sure {sure}");
            let client = logged_in_base_client(None).await;
            let mut start = counted(3, &[]);
            start.required_state.push(named("$b", bob, "join", Some("Bob"), 10));
            let mut unreadable = named::<serde_json::Value>("$f", frank, "join", None, 10)
                .deserialize_as_unchecked::<serde_json::Value>()
                .unwrap();
            unreadable["content"] = json!({ "membership": 5 });
            start.required_state.push(Raw::new(&unreadable).unwrap().cast_unchecked());
            let left = vec![
                named("$1", gail, "join", Some("Same"), 20),
                named("$2", gail, "leave", None, 21),
            ];
            if sure {
                start.timeline = vec![named("$b", bob, "join", Some("Bob"), 10)];
            }
            if new_room {
                start.timeline = left;
                is_gap(&client, start).await;
            } else {
                is_gap(&client, start).await;
                let mut news = counted(2, &[]);
                news.timeline = left;
                is_gap(&client, news).await;
            }
            let mut news = counted(2, &[]);
            news.timeline = vec![
                named("$3", frank, "join", Some("Frank"), 30),
                named("$4", bob, "join", Some("Same"), 30),
            ];
            is_gap(&client, news).await;

            let room = client.get_room(room_id!("!r:e.uk")).unwrap();
            let user = UserId::parse(frank).unwrap();
            let profile = client.state_store().get_profile(room.room_id(), &user).await.unwrap();
            assert_eq!(profile.unwrap().content.displayname.as_deref(), Some("Frank"));
            let now = stored(&room, bob).await;
            assert_eq!((now.2.as_deref(), now.3), (Some("Same"), false), "{what}");
            let gail = UserId::parse(gail).unwrap();
            assert_eq!(room.get_member(&gail).await.unwrap().is_some(), sure, "{what}");
        }
    }

    /// Added for Dirac: a name that is kept beside a member list is compared
    /// with the names in that list, not with those it replaces, and with the
    /// first part of the ID of who has none.
    #[async_test]
    async fn test_a_kept_name_is_compared_with_the_names_of_the_list() {
        use ruma::api::client::membership::get_member_events::v3 as members;

        let (alice, bob) = ("@alice:e.uk", "@bob:e.uk");
        for (listed, shared) in [(Some("Robert"), false), (Some("bob"), true), (None, true)] {
            let client = logged_in_base_client(None).await;
            let mut start = counted(2, &[]);
            start.required_state.push(named("$a", alice, "join", Some("Al"), 5));
            start.required_state.push(named("$b", bob, "join", Some("bob"), 5));
            is_gap(&client, start).await;
            let room = client.get_room(room_id!("!r:e.uk")).unwrap();
            let (ticket, saves, moment) =
                (client.own_membership_ticket(), room.state_save_counter(), room.members_moment());
            let mut news = counted(2, &[]);
            news.timeline = vec![named("$1", alice, "join", Some("bob"), 20)];
            is_gap(&client, news).await;
            assert!(stored(&room, alice).await.3);

            let list = vec![
                named("$a", alice, "join", Some("Al"), 5),
                named("$c", bob, "join", listed, 15),
            ];
            let request = members::Request::new(room.room_id().to_owned());
            let list = members::Response::new(list);
            client
                .receive_all_members_since(&room, ticket, saves, moment, &request, &list)
                .await
                .unwrap();
            let now = stored(&room, alice).await;
            assert_eq!((now.2.as_deref(), now.3), (Some("bob"), shared), "{listed:?}");
            assert_eq!(stored(&room, bob).await.3, shared, "{listed:?}");
        }
    }

    /// Added for Dirac: a new name is there after a restart or a new sign-in on
    /// the same store, and an old one that comes late does not win over it.
    #[async_test]
    async fn test_an_old_name_does_not_win_after_a_restart() {
        let store = std::sync::Arc::new(crate::store::MemoryStore::new());
        let started = async || {
            let holder = CrossProcessLockConfig::multi_process("holder");
            let client = BaseClient::new(
                StoreConfig::new(holder).state_store(store.clone()),
                ThreadingSupport::Disabled,
                DmRoomDefinition::default(),
            );
            let user_id = ruma::owned_user_id!("@u:e.uk");
            client
                .activate(
                    SessionMeta { user_id, device_id: "FOOBAR".into() },
                    RoomLoadSettings::default(),
                    #[cfg(feature = "e2e-encryption")]
                    None,
                )
                .await
                .unwrap();
            client
        };
        let alice = "@alice:e.uk";
        let told = |id: &str, name: &str, at: u32, replaced: &str| {
            let event = named::<serde_json::Value>(id, alice, "join", Some(name), at);
            let mut event = event.deserialize_as_unchecked::<serde_json::Value>().unwrap();
            event["unsigned"] = json!({ "replaces_state": replaced });
            let mut room = counted(1, &[]);
            room.timeline = vec![Raw::new(&event).unwrap().cast_unchecked()];
            room.limited = true;
            room
        };
        let name = async |client: &BaseClient| {
            stored(&client.get_room(room_id!("!r:e.uk")).unwrap(), alice).await.2.unwrap()
        };

        let client = started().await;
        let mut start = counted(1, &[]);
        start.required_state.push(named("$a", alice, "join", Some("Al"), 10));
        is_gap(&client, start).await;
        is_gap(&client, told("$2", "Second", 30, "$1")).await;
        assert_eq!(name(&client).await, "Second");

        let client = started().await;
        assert_eq!(name(&client).await, "Second");
        is_gap(&client, told("$1", "First", 20, "$a")).await;
        assert_eq!(name(&client).await, "Second");
        is_gap(&client, told("$4", "Fourth", 50, "$3")).await;
        assert_eq!(name(&client).await, "Fourth");
    }

    /// Added for Dirac: a member list, or one member, that was asked for before
    /// a new name came does not bring the old name back, nor hide that two have
    /// the same. One asked for after it counts, and so does a newer name in it.
    #[async_test]
    async fn test_a_list_on_its_way_does_not_bring_an_old_name_back() {
        use ruma::api::client::membership::get_member_events::v3 as members;

        let (alice, bob) = ("@alice:e.uk", "@bob:e.uk");
        for (alone, sent, asked_before, name) in [
            (false, 10, true, "Bob"),
            (false, 30, true, "Listed"),
            (false, 10, false, "Listed"),
            (true, 10, true, "Bob"),
            (true, 30, true, "Listed"),
            (true, 10, false, "Listed"),
        ] {
            let what = format!("alone {alone}, sent {sent}, asked before {asked_before}");
            let client = logged_in_base_client(None).await;
            let mut start = counted(2, &[]);
            start.required_state.push(named("$a", alice, "join", Some("Al"), 5));
            start.required_state.push(named("$b", bob, "join", Some("Bob"), 5));
            is_gap(&client, start).await;
            let room = client.get_room(room_id!("!r:e.uk")).unwrap();
            let asked = || {
                (client.own_membership_ticket(), room.state_save_counter(), room.members_moment())
            };
            let before = asked();
            let mut news = counted(2, &[]);
            news.timeline = vec![named("$1", alice, "join", Some("Bob"), 20)];
            is_gap(&client, news).await;
            assert_eq!(stored(&room, alice).await.2.as_deref(), Some("Bob"), "{what}");

            let (ticket, saves, moment) = if asked_before { before } else { asked() };
            let listed = named("$l", alice, "join", Some("Listed"), sent);
            if alone {
                let user = UserId::parse(alice).unwrap();
                client.receive_member(&room, &user, ticket, saves, &listed).await.unwrap();
            } else {
                let list = vec![listed, named("$b", bob, "join", Some("Bob"), 5)];
                let request = members::Request::new(room.room_id().to_owned());
                let list = members::Response::new(list);
                let taken =
                    client.receive_all_members_since(&room, ticket, saves, moment, &request, &list);
                taken.await.unwrap();
            }
            let shared = name == "Bob";
            let now = stored(&room, alice).await;
            let expected = ("join".to_owned(), "$l".to_owned(), Some(name.to_owned()), shared);
            assert_eq!(now, expected, "{what}");
            assert_eq!(stored(&room, bob).await.3, shared, "{what}");
        }
    }

    /// Added for Dirac: a join counted before it was told hides no leave: not
    /// where the count fell, and not once a member list had that join.
    #[async_test]
    async fn test_a_join_counted_early_hides_no_leave() {
        use ruma::api::client::membership::get_member_events::v3 as members;

        for listed in [false, true] {
            let client = logged_in_base_client(None).await;
            let first = [("$1", "alice", "join", None), ("$2", "bob", "join", None)];
            is_gap(&client, counted(2, &first)).await;
            let room = client.get_room(room_id!("!r:e.uk")).unwrap();
            assert!(!is_gap(&client, counted(3, &[])).await, "carol, counted early");
            if listed {
                let member = |id, user| {
                    let event = member_event::<serde_json::Value>(id, user, "join", None);
                    let mut event: serde_json::Value =
                        serde_json::from_str(event.json().get()).unwrap();
                    event["room_id"] = json!("!r:e.uk");
                    Raw::new(&event).unwrap().cast_unchecked()
                };
                let everyone = [("$1", "alice"), ("$2", "bob"), ("$3", "carol")];
                let list = everyone.map(|(id, user)| member(id, user)).to_vec();
                let whole = client
                    .receive_all_members_since(
                        &room,
                        client.own_membership_ticket(),
                        room.state_save_counter(),
                        room.members_moment(),
                        &members::Request::new(room.room_id().to_owned()),
                        &members::Response::new(list),
                    )
                    .await
                    .unwrap();
                assert!(whole);
                // One more joined, and yet there are as many.
                assert!(is_gap(&client, counted(3, &[("$4", "dan", "join", None)])).await);
            } else {
                assert!(is_gap(&client, counted(2, &[("$3", "carol", "join", None)])).await);
            }
        }
    }

    /// Changed for Dirac: nothing that happens in a busy room is taken for a
    /// missing leave, with members that are stored or not.
    #[async_test]
    async fn test_the_member_traffic_of_a_busy_room_is_no_gap() {
        let (join, invite, leave, ban) = ("join", "invite", "leave", "ban");
        let client = logged_in_base_client(None).await;
        let first = [("$1", "alice", join, None), ("$2", "bob", join, None)];
        is_gap(&client, counted(500, &first)).await;
        let room = client.get_room(room_id!("!r:e.uk")).unwrap();
        room.mark_members_synced();

        // Senders whose member events come with their messages: one who is
        // there for long, one who left long ago.
        let mut senders = counted(500, &[]);
        senders.required_state.push(member_event("$old1", "carol", join, None));
        senders.required_state.push(member_event("$old2", "dan", leave, Some(join)));
        assert!(!is_gap(&client, senders).await, "senders");
        assert!(room.are_members_synced(), "nothing to load for any of them");

        for (count, news, what) in [
            (500, vec![("$3", "alice", join, Some(join))], "a new name"),
            (500, vec![("$4", "erin", join, Some(join))], "a new name of someone not stored"),
            (500, vec![("$5", "frank", invite, None)], "an invite"),
            (500, vec![("$6", "frank", leave, Some(invite))], "an invite refused"),
        ] {
            assert!(!is_gap(&client, counted(count, &news)).await, "{what}");
            assert!(room.are_members_synced(), "nothing to load for {what}");
        }
        for (count, news, what) in [
            (501, vec![("$7", "grace", join, None)], "a join"),
            (502, vec![("$8", "frank", join, Some(leave))], "a return"),
            (501, vec![("$9", "bob", leave, Some(join))], "a leave"),
            (500, vec![("$10", "heidi", ban, Some(join))], "a ban of someone not stored"),
            (500, vec![("$11", "heidi", leave, Some(ban))], "a ban taken back"),
            (
                500,
                vec![("$12", "ivan", join, None), ("$13", "alice", leave, Some(join))],
                "a join and a leave",
            ),
            (
                500,
                vec![("$14", "judy", join, None), ("$15", "judy", leave, Some(join))],
                "someone passing through",
            ),
            (
                500,
                vec![("$16", "grace", leave, Some(join)), ("$17", "grace", join, Some(leave))],
                "a leave and a return",
            ),
            // The count is ahead of the events by one join.
            (501, vec![], "a join counted early"),
            (501, vec![("$18", "kim", join, None)], "the join that was counted"),
            (502, vec![("$19", "leo", join, None)], "the next one"),
        ] {
            assert!(!is_gap(&client, counted(count, &news)).await, "{what}");
        }

        // A subscription brings events again that the list brought before.
        let mut again = counted(503, &[("$19", "leo", join, None), ("$20", "mia", join, None)]);
        again.limited = true;
        assert!(!is_gap(&client, again).await, "a join brought again");

        // A member list that landed first has what the sync brings then.
        room.mark_members_synced();
        let mut landed = http::response::Room::new();
        landed.required_state.push(member_event("$21", "mia", leave, Some(join)));
        assert!(!is_gap(&client, landed).await);
        let news = [("$21", "mia", leave, Some(join))];
        assert!(!is_gap(&client, counted(502, &news)).await, "a leave known from the list");
    }

    /// Changed for Dirac: a limited timeline says the member list fell behind
    /// only if it skipped something: not if it has the last event synced
    /// before, as the answer to a subscription that asks for more events of a
    /// listed room does.
    #[async_test]
    async fn test_a_limited_timeline_that_skipped_nothing_keeps_the_members() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let alice = user_id!("@alice:e.uk");
        let message = |event_id: &str| {
            Raw::from_json_string(
                json!({
                    "type": "m.room.message", "event_id": event_id, "sender": alice,
                    "origin_server_ts": 1, "content": { "msgtype": "m.text", "body": "x" },
                })
                .to_string(),
            )
            .unwrap()
        };
        let limited = |event_ids: &[&str]| {
            let mut room = http::response::Room::new();
            room.limited = true;
            room.timeline = event_ids.iter().map(|event_id| message(event_id)).collect();
            room
        };
        let process = |room: http::response::Room| {
            let client = &client;
            async move {
                client
                    .process_sliding_sync(
                        &response_with_room(room_id, room),
                        &RequestedRequiredStates::default(),
                        &client.state_store_lock().lock().await,
                    )
                    .await
                    .expect("Failed to process sync");
            }
        };

        // The list's first answer: the newest event alone.
        process(limited(&["$3"])).await;
        let client_room = client.get_room(room_id).expect("No room found");
        assert!(!client_room.are_members_synced(), "nothing is known of what came before");
        client_room.mark_members_synced();

        // The subscription's: the same event with those before it, then also
        // with one after it.
        process(limited(&["$1", "$2", "$3"])).await;
        assert!(client_room.are_members_synced(), "nothing was skipped");
        process(limited(&["$2", "$3", "$4"])).await;
        assert!(client_room.are_members_synced(), "nothing was skipped before the new event");

        // No event since the last one: what came between is not known.
        process(limited(&["$8", "$9"])).await;
        assert!(!client_room.are_members_synced(), "events were skipped");
        client_room.mark_members_synced();

        // Also not by a timeline that ends before the last event.
        process(limited(&["$3", "$4"])).await;
        assert!(!client_room.are_members_synced(), "older events prove nothing");

        // A member event in such a timeline still counts.
        process(limited(&["$9"])).await;
        client_room.mark_members_synced();
        let mut room = limited(&["$9"]);
        room.timeline.push(make_membership_event(alice, MembershipState::Leave));
        process(room).await;
        assert!(!client_room.are_members_synced(), "a membership came in the timeline only");
    }

    /// Added for Dirac: a room sent whole again, as to a connection made anew,
    /// has memberships in its timeline that are known. They leave the member
    /// list as it is, and any other does not, wherever it stands: Synapse sorts
    /// such a timeline by the room's history, so that a leave that came late is
    /// before the last event synced.
    #[async_test]
    async fn test_a_room_sent_whole_again_keeps_the_members_it_does_not_change() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let (alice, bob, carol) =
            (user_id!("@alice:e.uk"), user_id!("@bob:e.uk"), user_id!("@carol:e.uk"));
        fn member<T>(user: &UserId, membership: &str, event_id: &str) -> Raw<T> {
            Raw::new(&json!({
                "type": "m.room.member", "state_key": user, "event_id": event_id,
                "sender": user, "origin_server_ts": 1, "content": { "membership": membership },
            }))
            .unwrap()
            .cast_unchecked()
        }
        fn message<T>(event_id: &str) -> Raw<T> {
            Raw::new(&json!({
                "type": "m.room.message", "event_id": event_id, "sender": "@alice:e.uk",
                "origin_server_ts": 1, "content": { "msgtype": "m.text", "body": "x" },
            }))
            .unwrap()
            .cast_unchecked()
        }
        let whole = |timeline| {
            let mut room = http::response::Room::new();
            room.initial = Some(true);
            room.joined_count = Some(uint!(2));
            room.timeline = timeline;
            room
        };
        let process = |room: http::response::Room| {
            let client = &client;
            async move {
                client
                    .process_sliding_sync(
                        &response_with_room(room_id, room),
                        &RequestedRequiredStates::default(),
                        &client.state_store_lock().lock().await,
                    )
                    .await
                    .expect("Failed to process sync");
            }
        };

        let mut room = whole(vec![message("$1")]);
        room.required_state = vec![member(alice, "join", "$alice"), member(bob, "join", "$bob")];
        process(room).await;
        let client_room = client.get_room(room_id).expect("No room found");
        client_room.mark_members_synced();

        // What is stored, an invitation before a join, and a new message.
        let known = || {
            vec![
                member(alice, "join", "$alice"),
                member(bob, "invite", "$bobs_invite"),
                member(bob, "join", "$bob"),
            ]
        };
        let mut timeline = known();
        timeline.extend([message("$1"), message("$2")]);
        process(whole(timeline)).await;
        assert!(client_room.are_members_synced(), "nothing of it is new");

        // Bob left and Carol joined, so that the count is the same, and both
        // stand before the last event synced.
        let mut timeline = known();
        timeline.extend([
            member(bob, "leave", "$bobs_leave"),
            member(carol, "join", "$carol"),
            message("$2"),
        ]);
        process(whole(timeline)).await;
        assert!(!client_room.are_members_synced(), "a leave came late");

        // The leave alone, as where the join is not in the timeline.
        client_room.mark_members_synced();
        let mut timeline = known();
        timeline.extend([member(bob, "leave", "$bobs_leave"), message("$2")]);
        process(whole(timeline)).await;
        assert!(!client_room.are_members_synced(), "the join before the leave is over");

        // Someone who is not stored.
        client_room.mark_members_synced();
        let mut timeline = known();
        timeline.extend([member(carol, "join", "$carol"), message("$2")]);
        process(whole(timeline)).await;
        assert!(!client_room.are_members_synced(), "a join came late");

        // A ban before the join that is stored, whatever the count says.
        for (what, count) in
            [("fell", Some(uint!(1))), ("is the same", Some(uint!(2))), ("is not given", None)]
        {
            let mut room = whole(vec![message("$2")]);
            room.required_state =
                vec![member(alice, "join", "$alice"), member(bob, "join", "$bob")];
            process(room).await;
            client_room.mark_members_synced();
            let mut room = whole(vec![
                member(bob, "ban", "$bobs_ban"),
                member(bob, "join", "$bob"),
                message("$2"),
            ]);
            room.joined_count = count;
            process(room).await;
            assert!(!client_room.are_members_synced(), "a ban came late, and the count {what}");
        }

        // Known memberships without a count.
        let mut room = whole(vec![message("$2")]);
        room.required_state = vec![member(alice, "join", "$alice"), member(bob, "join", "$bob")];
        process(room).await;
        client_room.mark_members_synced();
        let mut timeline = known();
        timeline.push(message("$2"));
        let mut room = whole(timeline);
        process(room.clone()).await;
        assert!(client_room.are_members_synced(), "nothing of it is new");
        room.joined_count = None;
        process(room).await;
        assert!(client_room.are_members_synced(), "nothing of it is new, with no count either");

        // Without a count, whatever is not the stored event of its user.
        for (what, told) in [
            ("someone not stored", vec![member(carol, "join", "$carols_other_join")]),
            ("another join of someone stored", vec![member(bob, "join", "$bobs_other_join")]),
            ("only what was before the stored join", vec![member(bob, "invite", "$bobs_invite")]),
            (
                "a leave after the stored join",
                vec![member(bob, "join", "$bob"), member(bob, "leave", "$bobs_other_leave")],
            ),
            (
                "a leave before the stored join",
                vec![member(bob, "leave", "$bobs_other_leave"), member(bob, "join", "$bob")],
            ),
        ] {
            let mut room = whole(vec![message("$2")]);
            room.required_state =
                vec![member(alice, "join", "$alice"), member(bob, "join", "$bob")];
            process(room).await;
            client_room.mark_members_synced();
            let mut timeline = told;
            timeline.push(message("$2"));
            let mut room = whole(timeline);
            room.joined_count = None;
            process(room).await;
            assert!(!client_room.are_members_synced(), "{what}");
        }

        // A departure that is stored is known.
        let mut room = whole(vec![message("$2")]);
        room.joined_count = Some(uint!(1));
        room.required_state = vec![member(alice, "join", "$alice"), member(bob, "ban", "$ban")];
        process(room).await;
        client_room.mark_members_synced();
        let mut room =
            whole(vec![member(bob, "join", "$bob"), member(bob, "ban", "$ban"), message("$2")]);
        room.joined_count = Some(uint!(1));
        process(room).await;
        assert!(client_room.are_members_synced(), "the ban is stored");
    }

    /// Added for Dirac: a timeline that brings known events again goes on from
    /// them, also after a restart. The member list goes by an event of this run
    /// only, and with a count of the members in an answer that is not a room's
    /// first, a membership changed that may not be in the timeline.
    #[async_test]
    async fn test_a_timeline_with_known_events_goes_on_after_a_restart() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let answer = |event_ids: &[&str], count: Option<u32>, initial: Option<bool>| {
            let mut room = http::response::Room::new();
            room.limited = true;
            room.initial = initial;
            room.joined_count = count.map(Into::into);
            room.timeline = event_ids
                .iter()
                .map(|event_id| {
                    let event = json!({
                        "type": "m.room.message", "event_id": event_id, "sender": "@alice:e.uk",
                        "origin_server_ts": 1, "content": { "msgtype": "m.text", "body": "x" },
                    });
                    Raw::from_json_string(event.to_string()).unwrap()
                })
                .collect();
            room
        };
        // Whether the answer skipped events, for the timeline.
        let skipped = |room: http::response::Room| {
            let client = &client;
            async move {
                let response = client
                    .process_sliding_sync(
                        &response_with_room(room_id, room),
                        &RequestedRequiredStates::default(),
                        &client.state_store_lock().lock().await,
                    )
                    .await
                    .expect("Failed to process sync");
                response.rooms.joined[room_id].skipped_events()
            }
        };

        assert!(skipped(answer(&["$1"], Some(2), Some(true))).await, "nothing was known before");
        let room = client.get_room(room_id).expect("No room found");

        for (event_ids, count, initial, restarted, members, what) in [
            (["$0", "$1", "$2"], None, None, false, true, "no membership changed"),
            (["$1", "$2", "$3"], None, None, true, false, "not known after a restart"),
            (["$2", "$3", "$4"], Some(2), None, false, false, "one changed, and is not told"),
            (["$3", "$4", "$5"], Some(2), None, true, false, "the same after a restart"),
            (["$4", "$5", "$6"], Some(2), Some(true), false, true, "counts always sent"),
            (["$5", "$6", "$7"], Some(2), Some(true), true, false, "nor with counts"),
        ] {
            room.mark_members_synced();
            if restarted {
                room.forget_synced_events();
            }
            assert!(!skipped(answer(&event_ids, count, initial)).await, "{what}");
            assert_eq!(room.are_members_synced(), members, "{what}");
        }

        for restarted in [false, true] {
            room.mark_members_synced();
            if restarted {
                room.forget_synced_events();
            }
            let far = if restarted { ["$20", "$21"] } else { ["$10", "$11"] };
            assert!(skipped(answer(&far, None, None)).await, "events were skipped");
            assert!(!room.are_members_synced(), "events were skipped");
        }
    }

    /// Changed for Dirac: the account's own member event that a sync brings
    /// again, the one already stored, is no change of its membership: a member
    /// list asked for meanwhile is not refused for it.
    #[async_test]
    async fn test_an_own_member_event_brought_again_is_no_change_of_membership() {
        let user_id = user_id!("@me:e.uk");
        let client = logged_in_base_client(Some(user_id)).await;
        let room_id = room_id!("!r:e.uk");
        let own = |event_id: &str| {
            Raw::new(&json!({
                "type": "m.room.member", "state_key": user_id, "sender": user_id,
                "event_id": event_id, "origin_server_ts": 1,
                "content": { "membership": "join" },
            }))
            .unwrap()
            .cast_unchecked()
        };
        let process = |event_id: &'static str| {
            let client = &client;
            async move {
                let mut room = http::response::Room::new();
                room.required_state.push(own(event_id));
                client
                    .process_sliding_sync(
                        &response_with_room(room_id, room),
                        &RequestedRequiredStates::default(),
                        &client.state_store_lock().lock().await,
                    )
                    .await
                    .expect("Failed to process sync");
            }
        };
        process("$join").await;
        let ticket = client.own_membership_ticket();
        process("$join").await;
        assert!(!client.own_membership_changed_since(room_id, ticket), "the same event again");
        process("$join-again").await;
        assert!(client.own_membership_changed_since(room_id, ticket), "a new event");
    }

    #[async_test]
    async fn test_room_with_unspecified_state_is_added_to_client_and_joined_list() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");

        // When I send sliding sync response containing a room (with
        // identifiable data in joined_count)
        let mut room = http::response::Room::new();
        room.joined_count = Some(uint!(41));
        let response = response_with_room(room_id, room);
        let sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room appears in the client (with the same joined count)
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.room_id(), room_id);
        assert_eq!(client_room.joined_members_count(), 41);
        assert_eq!(client_room.state(), RoomState::Joined);

        // And it is added to the list of joined rooms only.
        assert!(sync_resp.rooms.joined.contains_key(room_id));
        assert!(!sync_resp.rooms.left.contains_key(room_id));
        assert!(!sync_resp.rooms.invited.contains_key(room_id));
    }

    #[async_test]
    async fn test_missing_room_name_event() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");

        // When I send sliding sync response containing a room with a name set
        // in the sliding sync response,
        let mut room = http::response::Room::new();
        room.name = Some("little room".to_owned());
        let response = response_with_room(room_id, room);
        let sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // No m.room.name event, no heroes, no members => considered an empty
        // room!
        let client_room = client.get_room(room_id).expect("No room found");
        assert!(client_room.name().is_none());
        assert_eq!(
            client_room.compute_display_name().await.unwrap().into_inner().to_string(),
            "Empty Room"
        );
        assert_eq!(client_room.state(), RoomState::Joined);

        // And it is added to the list of joined rooms only.
        assert!(sync_resp.rooms.joined.contains_key(room_id));
        assert!(!sync_resp.rooms.left.contains_key(room_id));
        assert!(!sync_resp.rooms.invited.contains_key(room_id));
        assert!(!sync_resp.rooms.knocked.contains_key(room_id));
    }

    #[async_test]
    async fn test_room_name_event() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");

        // When I send sliding sync response containing a room with a name set
        // in the sliding sync response, and a m.room.name event,
        let mut room = http::response::Room::new();

        room.name = Some("little room".to_owned());
        set_room_name(&mut room, user_id!("@a:b.c"), "The Name".to_owned());

        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // The name is known.
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.name().as_deref(), Some("The Name"));
        assert_eq!(
            client_room.compute_display_name().await.unwrap().into_inner().to_string(),
            "The Name"
        );
    }

    #[async_test]
    async fn test_missing_invited_room_name_event() {
        // Given a logged-in client,
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@w:e.uk");
        let inviter = user_id!("@john:mastodon.org");

        // When I send sliding sync response containing a room with a name set
        // in the sliding sync response,
        let mut room = http::response::Room::new();
        set_room_invited(&mut room, inviter, user_id);
        room.name = Some("name from sliding sync response".to_owned());
        let response = response_with_room(room_id, room);
        let sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room doesn't have the name in the client.
        let client_room = client.get_room(room_id).expect("No room found");
        assert!(client_room.name().is_none());

        // No m.room.name event, no heroes => using the invited member.
        assert_eq!(client_room.compute_display_name().await.unwrap().into_inner().to_string(), "w");

        assert_eq!(client_room.state(), RoomState::Invited);

        // And it is added to the list of invited rooms only.
        assert!(!sync_resp.rooms.joined.contains_key(room_id));
        assert!(!sync_resp.rooms.left.contains_key(room_id));
        assert!(sync_resp.rooms.invited.contains_key(room_id));
        assert!(!sync_resp.rooms.knocked.contains_key(room_id));
    }

    #[async_test]
    async fn test_invited_room_name_event() {
        // Given a logged-in client,
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@w:e.uk");
        let inviter = user_id!("@john:mastodon.org");

        // When I send sliding sync response containing a room with a name set
        // in the sliding sync response, and a m.room.name event,
        let mut room = http::response::Room::new();

        set_room_invited(&mut room, inviter, user_id);

        room.name = Some("name from sliding sync response".to_owned());
        set_room_name(&mut room, user_id!("@a:b.c"), "The Name".to_owned());

        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // The name is known.
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.name().as_deref(), Some("The Name"));
        assert_eq!(
            client_room.compute_display_name().await.unwrap().into_inner().to_string(),
            "The Name"
        );
    }

    #[async_test]
    async fn test_receiving_a_knocked_room_membership_event_creates_a_knocked_room() {
        // Given a logged-in client,
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = client.session_meta().unwrap().user_id.to_owned();

        // When the room is properly set as knocked with the current user id as
        // state key,
        let mut room = http::response::Room::new();
        set_room_knocked(&mut room, &user_id);

        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // The room is knocked.
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.state(), RoomState::Knocked);
    }

    #[async_test]
    async fn test_receiving_a_knocked_room_membership_event_with_wrong_state_key_creates_an_invited_room()
     {
        // Given a logged-in client,
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@w:e.uk");

        // When the room is set as knocked with a random user id as state key,
        let mut room = http::response::Room::new();
        set_room_knocked(&mut room, user_id);

        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // The room is invited since the membership event doesn't belong to the
        // current user.
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.state(), RoomState::Invited);
    }

    #[async_test]
    async fn test_receiving_an_unknown_room_membership_event_in_invite_state_creates_an_invited_room()
     {
        // Given a logged-in client,
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = client.session_meta().unwrap().user_id.to_owned();

        // When the room has the wrong membership state in its invite_state
        let mut room = http::response::Room::new();
        let event = Raw::new(&json!({
            "type": "m.room.member",
            "sender": user_id,
            "content": {
                "is_direct": true,
                "membership": "join",
            },
            "state_key": user_id,
        }))
        .expect("Failed to make raw event")
        .cast_unchecked();
        room.invite_state = Some(vec![event]);

        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // The room is marked as invited.
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.state(), RoomState::Invited);
    }

    #[async_test]
    async fn test_left_a_room_from_required_state_event() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");

        // When I join…
        let mut room = http::response::Room::new();
        set_room_joined(&mut room, user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Joined);

        // And then leave with a `required_state` state event…
        let mut room = http::response::Room::new();
        set_room_left(&mut room, user_id);
        let response = response_with_room(room_id, room);
        let sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // The room is left.
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Left);

        // And it is added to the list of left rooms only.
        assert!(!sync_resp.rooms.joined.contains_key(room_id));
        assert!(sync_resp.rooms.left.contains_key(room_id));
        assert!(!sync_resp.rooms.invited.contains_key(room_id));
        assert!(!sync_resp.rooms.knocked.contains_key(room_id));
    }

    #[async_test]
    async fn test_members_updates_from_membership_event() {
        // Given a logged-in client in a room whose members updates are
        // subscribed to.
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");
        let other_user_id = user_id!("@o:e.uk");
        update_room_membership(&client, room_id, user_id, MembershipState::Join).await;

        let mut receiver = client.get_room(room_id).unwrap().room_member_updates_sender.subscribe();

        // When another user joins.
        update_room_membership(&client, room_id, other_user_id, MembershipState::Join).await;

        // Then a partial update with their user ID is sent.
        assert_matches!(
            receiver.try_recv(),
            Ok(RoomMembersUpdate::Partial { user_ids, power_levels_changed: false }) => {
                assert_eq!(user_ids, BTreeSet::from([other_user_id.to_owned()]));
            }
        );
        assert!(receiver.is_empty());

        // When the other user changes their display name.
        let mut room = http::response::Room::new();
        room.required_state.push(make_state_event(
            other_user_id,
            other_user_id.as_str(),
            assign!(RoomMemberEventContent::new(MembershipState::Join), {
                displayname: Some("Other".to_owned()),
            }),
            None,
        ));
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a partial update with their user ID is sent.
        assert_matches!(
            receiver.try_recv(),
            Ok(RoomMembersUpdate::Partial { user_ids, power_levels_changed: false }) => {
                assert_eq!(user_ids, BTreeSet::from([other_user_id.to_owned()]));
            }
        );
        assert!(receiver.is_empty());

        // And the new display name can already be read from the store.
        let member =
            client.get_room(room_id).unwrap().get_member(other_user_id).await.unwrap().unwrap();
        assert_eq!(member.display_name(), Some("Other"));

        // When the room is updated without any member events.
        let mut room = http::response::Room::new();
        room.required_state.push(make_state_event(
            user_id,
            "",
            RoomNameEventContent::new("Room".to_owned()),
            None,
        ));
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then nothing is sent.
        assert!(receiver.is_empty());
    }

    #[async_test]
    async fn test_members_updates_from_power_levels_event() {
        // Given a logged-in client in a room whose members updates are
        // subscribed to.
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");
        let other_user_id = user_id!("@o:e.uk");
        update_room_membership(&client, room_id, user_id, MembershipState::Join).await;

        let mut receiver = client.get_room(room_id).unwrap().room_member_updates_sender.subscribe();

        // When the power levels change.
        let mut room = http::response::Room::new();
        room.required_state.push(make_state_event(
            user_id,
            "",
            RoomPowerLevelsEventContent::new(&AuthorizationRules::V1),
            None,
        ));
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a partial update with the power levels flag is sent.
        assert_matches!(
            receiver.try_recv(),
            Ok(RoomMembersUpdate::Partial { user_ids, power_levels_changed: true }) => {
                assert!(user_ids.is_empty());
            }
        );
        assert!(receiver.is_empty());

        // When another user joins and the power levels change in the same
        // response.
        let mut room = http::response::Room::new();
        room.required_state.push(make_membership_event(other_user_id, MembershipState::Join));
        room.required_state.push(make_state_event(
            user_id,
            "",
            RoomPowerLevelsEventContent::new(&AuthorizationRules::V1),
            None,
        ));
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a single partial update is sent to cover both changes.
        assert_matches!(
            receiver.try_recv(),
            Ok(RoomMembersUpdate::Partial { user_ids, power_levels_changed: true }) => {
                assert_eq!(user_ids, BTreeSet::from([other_user_id.to_owned()]));
            }
        );
        assert!(receiver.is_empty());
    }

    #[async_test]
    async fn test_members_updates_from_global_profiles() {
        // Given a logged-in client in a room with another member, whose members
        // updates are subscribed to.
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");
        let other_user_id = user_id!("@o:e.uk");
        let new_user_id = user_id!("@n:e.uk");
        let stranger_id = user_id!("@s:e.uk");
        update_room_membership(&client, room_id, user_id, MembershipState::Join).await;
        update_room_membership(&client, room_id, other_user_id, MembershipState::Join).await;

        let mut receiver = client.get_room(room_id).unwrap().room_member_updates_sender.subscribe();

        // When the global profiles of the other member and of a user who isn't
        // in the room change.
        let mut response = http::Response::new("0".to_owned());
        response.extensions.profiles.users.insert(
            other_user_id.to_owned(),
            make_profile_update(ProfileFieldName::DisplayName, json!("Other")),
        );
        response.extensions.profiles.users.insert(
            stranger_id.to_owned(),
            make_profile_update(ProfileFieldName::DisplayName, json!("Stranger")),
        );
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a partial update with only the member's user ID is sent.
        assert_matches!(
            receiver.try_recv(),
            Ok(RoomMembersUpdate::Partial { user_ids, power_levels_changed: false }) => {
                assert_eq!(user_ids, BTreeSet::from([other_user_id.to_owned()]));
            }
        );
        assert!(receiver.is_empty());

        // When a new user joins and the other member's global profile changes
        // in the same response.
        let mut room = http::response::Room::new();
        room.required_state.push(make_membership_event(new_user_id, MembershipState::Join));
        let mut response = response_with_room(room_id, room);
        response.extensions.profiles.users.insert(
            other_user_id.to_owned(),
            make_profile_update(ProfileFieldName::DisplayName, json!("Other Updated")),
        );
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a single partial update is sent to cover both changes.
        assert_matches!(
            receiver.try_recv(),
            Ok(RoomMembersUpdate::Partial { user_ids, power_levels_changed: false }) => {
                assert_eq!(
                    user_ids,
                    BTreeSet::from([new_user_id.to_owned(), other_user_id.to_owned()])
                );
            }
        );
        assert!(receiver.is_empty());

        // When the current user's own global profile is updated.
        client
            .own_profile_updated(make_profile_update(ProfileFieldName::DisplayName, json!("Me")))
            .await
            .expect("Failed to update the own profile");

        // Then a partial update with their user ID is sent.
        assert_matches!(
            receiver.try_recv(),
            Ok(RoomMembersUpdate::Partial { user_ids, power_levels_changed: false }) => {
                assert_eq!(user_ids, BTreeSet::from([user_id.to_owned()]));
            }
        );
        assert!(receiver.is_empty());
    }

    #[async_test]
    async fn test_kick_or_ban_updates_room_to_left() {
        for membership in [MembershipState::Leave, MembershipState::Ban] {
            let room_id = room_id!("!r:e.uk");
            let user_a_id = user_id!("@a:e.uk");
            let user_b_id = user_id!("@b:e.uk");
            let client = logged_in_base_client(Some(user_a_id)).await;

            // When I join…
            let mut room = http::response::Room::new();
            set_room_joined(&mut room, user_a_id);
            let response = response_with_room(room_id, room);
            client
                .process_sliding_sync(
                    &response,
                    &RequestedRequiredStates::default(),
                    &client.state_store_lock().lock().await,
                )
                .await
                .expect("Failed to process sync");
            assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Joined);

            // And then get kicked/banned with a `required_state` state event…
            let mut room = http::response::Room::new();
            room.required_state.push(make_state_event(
                user_b_id,
                user_a_id.as_str(),
                RoomMemberEventContent::new(membership.clone()),
                None,
            ));
            let response = response_with_room(room_id, room);
            let sync_resp = client
                .process_sliding_sync(
                    &response,
                    &RequestedRequiredStates::default(),
                    &client.state_store_lock().lock().await,
                )
                .await
                .expect("Failed to process sync");

            match membership {
                MembershipState::Leave => {
                    // The room is left.
                    assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Left);
                }
                MembershipState::Ban => {
                    // The room is banned.
                    assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Banned);
                }
                _ => panic!("Unexpected membership state found: {membership}"),
            }

            // And it is added to the list of left rooms only.
            assert!(!sync_resp.rooms.joined.contains_key(room_id));
            assert!(sync_resp.rooms.left.contains_key(room_id));
            assert!(!sync_resp.rooms.invited.contains_key(room_id));
            assert!(!sync_resp.rooms.knocked.contains_key(room_id));
        }
    }

    #[async_test]
    async fn test_left_a_room_from_timeline_state_event() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");

        // When I join…
        let mut room = http::response::Room::new();
        set_room_joined(&mut room, user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Joined);

        // And then leave with a `timeline` state event…
        let mut room = http::response::Room::new();
        set_room_left_as_timeline_event(&mut room, user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // The room is NOT left because state events from `timeline` must be
        // IGNORED!
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Joined);
    }

    #[async_test]
    async fn test_can_be_reinvited_to_a_left_room() {
        // See https://github.com/matrix-org/matrix-rust-sdk/issues/1834

        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");

        // When I join...
        let mut room = http::response::Room::new();
        set_room_joined(&mut room, user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");
        // (sanity: state is join)
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Joined);

        // And then leave...
        let mut room = http::response::Room::new();
        set_room_left(&mut room, user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");
        // (sanity: state is left)
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Left);

        // And then get invited back
        let mut room = http::response::Room::new();
        set_room_invited(&mut room, user_id, user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room is in the invite state
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Invited);
    }

    #[async_test]
    async fn test_other_person_leaving_a_dm_is_reflected_in_their_membership_and_direct_targets() {
        let room_id = room_id!("!r:e.uk");
        let user_a_id = user_id!("@a:e.uk");
        let user_b_id = user_id!("@b:e.uk");

        // Given we have a DM with B, who is joined
        let client = logged_in_base_client(None).await;
        create_dm(&client, room_id, user_a_id, user_b_id, MembershipState::Join).await;

        // (Sanity: B is a direct target, and is in Join state)
        assert!(
            direct_targets(&client, room_id).contains(<&DirectUserIdentifier>::from(user_b_id))
        );
        assert_eq!(membership(&client, room_id, user_b_id).await, MembershipState::Join);

        // When B leaves
        update_room_membership(&client, room_id, user_b_id, MembershipState::Leave).await;

        // Then B is still a direct target, and is in Leave state (B is a direct
        // target because we want to return to our old DM in the UI even if the
        // other user left, so we can reinvite them. See
        // https://github.com/matrix-org/matrix-rust-sdk/issues/2017)
        assert!(
            direct_targets(&client, room_id).contains(<&DirectUserIdentifier>::from(user_b_id))
        );
        assert_eq!(membership(&client, room_id, user_b_id).await, MembershipState::Leave);
    }

    #[async_test]
    async fn test_other_person_refusing_invite_to_a_dm_is_reflected_in_their_membership_and_direct_targets()
     {
        let room_id = room_id!("!r:e.uk");
        let user_a_id = user_id!("@a:e.uk");
        let user_b_id = user_id!("@b:e.uk");

        // Given I have invited B to a DM
        let client = logged_in_base_client(None).await;
        create_dm(&client, room_id, user_a_id, user_b_id, MembershipState::Invite).await;

        // (Sanity: B is a direct target, and is in Invite state)
        assert!(
            direct_targets(&client, room_id).contains(<&DirectUserIdentifier>::from(user_b_id))
        );
        assert_eq!(membership(&client, room_id, user_b_id).await, MembershipState::Invite);

        // When B declines the invitation (i.e. leaves)
        update_room_membership(&client, room_id, user_b_id, MembershipState::Leave).await;

        // Then B is still a direct target, and is in Leave state (B is a direct
        // target because we want to return to our old DM in the UI even if the
        // other user left, so we can reinvite them. See
        // https://github.com/matrix-org/matrix-rust-sdk/issues/2017)
        assert!(
            direct_targets(&client, room_id).contains(<&DirectUserIdentifier>::from(user_b_id))
        );
        assert_eq!(membership(&client, room_id, user_b_id).await, MembershipState::Leave);
    }

    #[async_test]
    async fn test_members_count_in_a_dm_where_other_person_has_joined() {
        let room_id = room_id!("!r:bar.org");
        let user_a_id = user_id!("@a:bar.org");
        let user_b_id = user_id!("@b:bar.org");

        // Given we have a DM with B, who is joined
        let client = logged_in_base_client(None).await;
        create_dm(&client, room_id, user_a_id, user_b_id, MembershipState::Join).await;

        // (Sanity: A is in Join state)
        assert_eq!(membership(&client, room_id, user_a_id).await, MembershipState::Join);

        // (Sanity: B is a direct target, and is in Join state)
        assert!(
            direct_targets(&client, room_id).contains(<&DirectUserIdentifier>::from(user_b_id))
        );
        assert_eq!(membership(&client, room_id, user_b_id).await, MembershipState::Join);

        let room = client.get_room(room_id).unwrap();

        assert_eq!(room.active_members_count(), 2);
        assert_eq!(room.joined_members_count(), 2);
        assert_eq!(room.invited_members_count(), 0);
    }

    #[async_test]
    async fn test_members_count_in_a_dm_where_other_person_is_invited() {
        let room_id = room_id!("!r:bar.org");
        let user_a_id = user_id!("@a:bar.org");
        let user_b_id = user_id!("@b:bar.org");

        // Given we have a DM with B, who is joined
        let client = logged_in_base_client(None).await;
        create_dm(&client, room_id, user_a_id, user_b_id, MembershipState::Invite).await;

        // (Sanity: A is in Join state)
        assert_eq!(membership(&client, room_id, user_a_id).await, MembershipState::Join);

        // (Sanity: B is a direct target, and is in Join state)
        assert!(
            direct_targets(&client, room_id).contains(<&DirectUserIdentifier>::from(user_b_id))
        );
        assert_eq!(membership(&client, room_id, user_b_id).await, MembershipState::Invite);

        let room = client.get_room(room_id).unwrap();

        assert_eq!(room.active_members_count(), 2);
        assert_eq!(room.joined_members_count(), 1);
        assert_eq!(room.invited_members_count(), 1);
    }

    #[async_test]
    async fn test_avatar_is_found_when_processing_sliding_sync_response() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");

        // When I send sliding sync response containing a room with an avatar
        let room = {
            let mut room = http::response::Room::new();
            room.avatar = JsOption::from_option(Some(owned_mxc_uri!("mxc://e.uk/med1")));

            room
        };
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room in the client has the avatar
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(
            client_room.avatar_url().expect("No avatar URL").media_id().expect("No media ID"),
            "med1"
        );
    }

    #[async_test]
    async fn test_avatar_can_be_unset_when_processing_sliding_sync_response() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");

        // Set the avatar.

        // When I send sliding sync response containing a room with an avatar
        let room = {
            let mut room = http::response::Room::new();
            room.avatar = JsOption::from_option(Some(owned_mxc_uri!("mxc://e.uk/med1")));

            room
        };
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room in the client has the avatar
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(
            client_room.avatar_url().expect("No avatar URL").media_id().expect("No media ID"),
            "med1"
        );

        // No avatar. Still here.

        // When I send sliding sync response containing no avatar.
        let room = http::response::Room::new();
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room in the client still has the avatar
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(
            client_room.avatar_url().expect("No avatar URL").media_id().expect("No media ID"),
            "med1"
        );

        // Avatar is unset.

        // When I send sliding sync response containing an avatar set to `null`
        // (!).
        let room = {
            let mut room = http::response::Room::new();
            room.avatar = JsOption::Null;

            room
        };
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room in the client has no more avatar
        let client_room = client.get_room(room_id).expect("No room found");
        assert!(client_room.avatar_url().is_none());
    }

    #[async_test]
    async fn test_avatar_is_found_from_required_state_when_processing_sliding_sync_response() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");

        // When I send sliding sync response containing a room with an avatar
        let room = room_with_avatar(mxc_uri!("mxc://e.uk/med1"), user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room in the client has the avatar
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(
            client_room.avatar_url().expect("No avatar URL").media_id().expect("No media ID"),
            "med1"
        );
    }

    #[async_test]
    async fn test_invitation_room_is_added_to_client_and_invite_list() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");

        let mut room_info_notable_update = client.room_info_notable_update_receiver();

        // When I send sliding sync response containing an invited room
        let mut room = http::response::Room::new();
        set_room_invited(&mut room, user_id, user_id);
        let response = response_with_room(room_id, room);
        let sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room is added to the client
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.room_id(), room_id);
        assert_eq!(client_room.state(), RoomState::Invited);

        // And it is added to the list of invited rooms, not the joined ones
        assert!(!sync_resp.rooms.invited[room_id].invite_state.is_empty());
        assert!(!sync_resp.rooms.joined.contains_key(room_id));

        assert_matches!(
            room_info_notable_update.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons }) => {
                assert_eq!(received_room_id, room_id);
                // The reason we are looking for :-].
                assert!(reasons.contains(RoomInfoNotableUpdateReasons::MEMBERSHIP));
            }
        );
        assert_matches!(
            room_info_notable_update.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons }) => {
                assert_eq!(received_room_id, room_id);
                // The reason we are looking for :-].
                assert!(reasons.contains(RoomInfoNotableUpdateReasons::DISPLAY_NAME));
            }
        );
        assert!(room_info_notable_update.is_empty());
    }

    #[async_test]
    async fn test_knock_room_is_added_to_client_and_knock_list() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");

        let mut room_info_notable_update = client.room_info_notable_update_receiver();

        // When I send sliding sync response containing an invited room
        let mut room = http::response::Room::new();
        set_room_knocked(&mut room, user_id);
        let response = response_with_room(room_id, room);
        let sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room is added to the client
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.room_id(), room_id);
        assert_eq!(client_room.state(), RoomState::Knocked);

        // And it is added to the list of invited rooms, not the joined ones
        assert!(!sync_resp.rooms.knocked[room_id].knock_state.is_empty());
        assert!(!sync_resp.rooms.joined.contains_key(room_id));

        assert_matches!(
            room_info_notable_update.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons }) => {
                assert_eq!(received_room_id, room_id);
                // The reason we are looking for :-].
                assert!(reasons.contains(RoomInfoNotableUpdateReasons::MEMBERSHIP));
            }
        );
        assert_matches!(
            room_info_notable_update.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons }) => {
                assert_eq!(received_room_id, room_id);
                // The reason we are looking for :-].
                assert!(reasons.contains(RoomInfoNotableUpdateReasons::DISPLAY_NAME));
            }
        );
        assert!(room_info_notable_update.is_empty());
    }

    #[async_test]
    async fn test_invited_room_stays_invited_when_a_later_response_has_no_invite_state() {
        // Given a logged-in client that knows about an invited room…
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");

        let mut room = http::response::Room::new();
        set_room_invited(&mut room, user_id, user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // (sanity: state is invite)
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Invited);

        // When a later response mentions the room again, but has no
        // `invite_state` and no membership event…
        let response = response_with_room(room_id, http::response::Room::new());
        let sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // … the room is still invited, and still reported as such.
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Invited);
        assert!(sync_resp.rooms.invited.contains_key(room_id));
        assert!(!sync_resp.rooms.joined.contains_key(room_id));
    }

    #[async_test]
    async fn test_invited_room_becomes_joined_from_required_state_event() {
        // Given a logged-in client that knows about an invited room…
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");

        let mut room = http::response::Room::new();
        set_room_invited(&mut room, user_id, user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // (sanity: state is invite)
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Invited);

        let mut room_info_notable_update = client.room_info_notable_update_receiver();

        // When the invite is accepted, the server sends the new membership
        // event in `required_state`…
        let mut room = http::response::Room::new();
        set_room_joined(&mut room, user_id);
        let response = response_with_room(room_id, room);
        let sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // … and the room becomes joined.
        assert_eq!(client.get_room(room_id).unwrap().state(), RoomState::Joined);

        assert!(sync_resp.rooms.joined.contains_key(room_id));
        assert!(!sync_resp.rooms.invited.contains_key(room_id));

        // The membership change is notable.
        assert_matches!(
            room_info_notable_update.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(reasons.contains(RoomInfoNotableUpdateReasons::MEMBERSHIP));
            }
        );
    }

    #[async_test]
    async fn test_avatar_is_found_in_invitation_room_when_processing_sliding_sync_response() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");

        // When I send sliding sync response containing an invited room with an
        // avatar
        let mut room = room_with_avatar(mxc_uri!("mxc://e.uk/med1"), user_id);
        set_room_invited(&mut room, user_id, user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room in the client has the avatar
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(
            client_room.avatar_url().expect("No avatar URL").media_id().expect("No media ID"),
            "med1"
        );
    }

    #[async_test]
    async fn test_canonical_alias_is_found_in_invitation_room_when_processing_sliding_sync_response()
     {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");
        let room_alias_id = room_alias_id!("#myroom:e.uk");

        // When I send sliding sync response containing an invited room with an
        // avatar
        let mut room = room_with_canonical_alias(room_alias_id, user_id);
        set_room_invited(&mut room, user_id, user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room in the client has the avatar
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.canonical_alias(), Some(room_alias_id.to_owned()));
    }

    #[async_test]
    async fn test_display_name_from_sliding_sync_doesnt_override_alias() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let user_id = user_id!("@u:e.uk");
        let room_alias_id = room_alias_id!("#myroom:e.uk");

        // When the sliding sync response contains an explicit room name as well
        // as an alias
        let mut room = room_with_canonical_alias(room_alias_id, user_id);
        room.name = Some("This came from the server".to_owned());
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room's name is NOT overridden by the server-computed display
        // name.
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(
            client_room.compute_display_name().await.unwrap().into_inner().to_string(),
            "myroom"
        );
        assert!(client_room.name().is_none());
    }

    #[async_test]
    async fn test_display_name_is_cached_and_emits_a_notable_update_reason() {
        let client = logged_in_base_client(None).await;
        let user_id = user_id!("@u:e.uk");
        let room_id = room_id!("!r:e.uk");

        let mut room_info_notable_update = client.room_info_notable_update_receiver();

        let room = room_with_name("Hello World", user_id);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room = client.get_room(room_id).expect("No room found");
        assert_eq!(room.cached_display_name().unwrap().to_string(), "Hello World");

        assert_matches!(
            room_info_notable_update.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(reasons.contains(RoomInfoNotableUpdateReasons::NONE));
            }
        );
        assert_matches!(
            room_info_notable_update.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons }) => {
                assert_eq!(received_room_id, room_id);
                // The reason we are looking for :-].
                assert!(reasons.contains(RoomInfoNotableUpdateReasons::DISPLAY_NAME));
            }
        );
        assert!(room_info_notable_update.is_empty());
    }

    #[async_test]
    async fn test_display_name_is_persisted_from_sliding_sync() {
        let user_id = user_id!("@u:e.uk");
        let room_id = room_id!("!r:e.uk");
        let session_meta = SessionMeta { user_id: user_id.to_owned(), device_id: "FOOBAR".into() };
        let state_store;

        {
            let client = {
                let store = StoreConfig::new(CrossProcessLockConfig::SingleProcess);
                state_store = store.state_store.clone();

                let client =
                    BaseClient::new(store, ThreadingSupport::Disabled, DmRoomDefinition::default());
                client
                    .activate(
                        session_meta.clone(),
                        RoomLoadSettings::default(),
                        #[cfg(feature = "e2e-encryption")]
                        None,
                    )
                    .await
                    .expect("`activate` failed!");

                client
            };

            // When the sliding sync response contains an explicit room name as
            // well as an alias
            let room = room_with_name("Hello World", user_id);
            let response = response_with_room(room_id, room);
            client
                .process_sliding_sync(
                    &response,
                    &RequestedRequiredStates::default(),
                    &client.state_store_lock().lock().await,
                )
                .await
                .expect("Failed to process sync");

            let room = client.get_room(room_id).expect("No room found");
            assert_eq!(room.cached_display_name().unwrap().to_string(), "Hello World");
        }

        {
            let client = {
                let mut store = StoreConfig::new(CrossProcessLockConfig::SingleProcess);
                store.state_store = state_store;
                let client =
                    BaseClient::new(store, ThreadingSupport::Disabled, DmRoomDefinition::default());
                client
                    .activate(
                        session_meta,
                        RoomLoadSettings::default(),
                        #[cfg(feature = "e2e-encryption")]
                        None,
                    )
                    .await
                    .expect("`activate` failed!");

                client
            };

            let room = client.get_room(room_id).expect("No room found");
            assert_eq!(room.cached_display_name().unwrap().to_string(), "Hello World");
        }
    }

    #[async_test]
    async fn test_compute_heroes_from_sliding_sync() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let gordon = owned_user_id!("@gordon:e.uk");
        let alice = owned_user_id!("@alice:e.uk");

        // When I send sliding sync response containing a room (with
        // identifiable data in `heroes`)
        let mut room = http::response::Room::new();
        room.heroes = Some(vec![
            assign!(http::response::Hero::new(gordon), {
                name: Some("Gordon".to_owned()),
            }),
            assign!(http::response::Hero::new(alice), {
                name: Some("Alice".to_owned()),
                avatar: Some(owned_mxc_uri!("mxc://e.uk/med1"))
            }),
        ]);
        let response = response_with_room(room_id, room);
        let _sync_resp = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room appears in the client.
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.room_id(), room_id);
        assert_eq!(client_room.state(), RoomState::Joined);

        // And heroes are part of the summary.
        assert_eq!(
            client_room.clone_info().summary.heroes(),
            &[
                RoomHero {
                    user_id: owned_user_id!("@gordon:e.uk"),
                    display_name: Some("Gordon".to_owned()),
                    avatar_url: None
                },
                RoomHero {
                    user_id: owned_user_id!("@alice:e.uk"),
                    display_name: Some("Alice".to_owned()),
                    avatar_url: Some(owned_mxc_uri!("mxc://e.uk/med1"))
                },
            ]
        );
    }

    #[cfg(feature = "unstable-msc4426")]
    #[async_test]
    async fn test_hero_global_profile_update_triggers_notable_update() {
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");
        let alice = owned_user_id!("@alice:e.uk");

        // Given a room where Alice is a hero.
        let mut room = http::response::Room::new();
        room.heroes = Some(vec![assign!(http::response::Hero::new(alice.clone()), {
            name: Some("Alice".to_owned()),
        })]);
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room = client.get_room(room_id).expect("The room should be known");
        let mut room_info_subscriber = room.subscribe_info();
        let mut room_info_notable_update = client.room_info_notable_update_receiver();

        assert_pending!(room_info_subscriber);

        // When a subsequent sync carries only a profiles-extension update for
        // Alice.
        let mut response = http::Response::new("1".to_owned());
        response.extensions.profiles.users.insert(
            alice.clone(),
            make_profile_update(ProfileFieldName::Status, json!({ "text": "Away", "emoji": "🌴" })),
        );
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a `HEROES` notable update is emitted for the room, so consumers
        // re-read the hero profiles.
        assert_matches!(
            room_info_notable_update.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(reasons.contains(RoomInfoNotableUpdateReasons::HEROES));
            }
        );
        assert!(room_info_notable_update.is_empty());

        // And the `RoomInfo` observable is notified too, so that subscribers of
        // `Room::subscribe_info` re-read the hero profiles as well.
        assert_ready!(room_info_subscriber);
        assert_pending!(room_info_subscriber);

        // Sanity check: Alice's hero carries the new status.
        let heroes = room.heroes().await;
        assert_eq!(heroes.len(), 1);
        assert_eq!(heroes[0].user_id, alice);
        let status = heroes[0].status.as_ref().expect("Alice's status should be set");
        assert_eq!(status.text, "Away");
        assert_eq!(status.emoji, "🌴");
    }

    #[async_test]
    async fn test_recency_stamp_is_found_when_processing_sliding_sync_response() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");

        // When I send sliding sync response containing a room with a recency
        // stamp
        let room = assign!(http::response::Room::new(), {
            bump_stamp: Some(42u32.into()),
        });
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then the room in the client has the recency stamp
        let client_room = client.get_room(room_id).expect("No room found");
        assert_eq!(client_room.recency_stamp().expect("No recency stamp"), 42.into());
    }

    #[async_test]
    async fn test_recency_stamp_can_be_overwritten_when_present_in_a_sliding_sync_response() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let room_id = room_id!("!r:e.uk");

        {
            // When I send sliding sync response containing a room with a
            // recency stamp
            let room = assign!(http::response::Room::new(), {
                bump_stamp: Some(42u32.into()),
            });
            let response = response_with_room(room_id, room);
            client
                .process_sliding_sync(
                    &response,
                    &RequestedRequiredStates::default(),
                    &client.state_store_lock().lock().await,
                )
                .await
                .expect("Failed to process sync");

            // Then the room in the client has the recency stamp
            let client_room = client.get_room(room_id).expect("No room found");
            assert_eq!(client_room.recency_stamp().expect("No recency stamp"), 42.into());
        }

        {
            // When I send sliding sync response containing a room with NO
            // recency stamp
            let room = assign!(http::response::Room::new(), {
                bump_stamp: None,
            });
            let response = response_with_room(room_id, room);
            client
                .process_sliding_sync(
                    &response,
                    &RequestedRequiredStates::default(),
                    &client.state_store_lock().lock().await,
                )
                .await
                .expect("Failed to process sync");

            // Then the room in the client has the previous recency stamp
            let client_room = client.get_room(room_id).expect("No room found");
            assert_eq!(client_room.recency_stamp().expect("No recency stamp"), 42.into());
        }

        {
            // When I send sliding sync response containing a room with a NEW
            // recency timestamp
            let room = assign!(http::response::Room::new(), {
                bump_stamp: Some(153u32.into()),
            });
            let response = response_with_room(room_id, room);
            client
                .process_sliding_sync(
                    &response,
                    &RequestedRequiredStates::default(),
                    &client.state_store_lock().lock().await,
                )
                .await
                .expect("Failed to process sync");

            // Then the room in the client has the recency stamp
            let client_room = client.get_room(room_id).expect("No room found");
            assert_eq!(client_room.recency_stamp().expect("No recency stamp"), 153.into());
        }
    }

    #[async_test]
    async fn test_recency_stamp_can_trigger_a_notable_update_reason() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let mut room_info_notable_update_stream = client.room_info_notable_update_receiver();
        let room_id = room_id!("!r:e.uk");

        // When I send sliding sync response containing a room with a recency
        // stamp.
        let room = assign!(http::response::Room::new(), {
            bump_stamp: Some(42u32.into()),
        });
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a room info notable update is NOT received, because it's the
        // first time the room is seen.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(!received_reasons.contains(RoomInfoNotableUpdateReasons::RECENCY_STAMP));
            }
        );
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::DISPLAY_NAME));
            }
        );
        assert!(room_info_notable_update_stream.is_empty());

        // When I send sliding sync response containing a room with a recency
        // stamp.
        let room = assign!(http::response::Room::new(), {
            bump_stamp: Some(43u32.into()),
        });
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a room info notable update is received.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::RECENCY_STAMP));
            }
        );
        assert!(room_info_notable_update_stream.is_empty());
    }

    #[async_test]
    async fn test_leaving_room_can_trigger_a_notable_update_reason() {
        // Given a logged-in client
        let client = logged_in_base_client(None).await;
        let mut room_info_notable_update_stream = client.room_info_notable_update_receiver();

        // When I send sliding sync response containing a new room.
        let room_id = room_id!("!r:e.uk");
        let room = http::response::Room::new();
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Other notable update reason. We don't really care about them here.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::NONE));
            }
        );
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::DISPLAY_NAME));
            }
        );

        // Send sliding sync response containing a membership event with 'join'
        // value.
        let room_id = room_id!("!r:e.uk");
        let events = vec![
            Raw::from_json_string(
                json!({
                    "type": "m.room.member",
                    "event_id": "$3",
                    "content": { "membership": "join" },
                    "sender": "@u:h.uk",
                    "origin_server_ts": 12344445,
                    "state_key": "@u:e.uk",
                })
                .to_string(),
            )
            .unwrap(),
        ];
        let room = assign!(http::response::Room::new(), {
            required_state: events,
        });
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Room was already joined, no `MEMBERSHIP` update should be triggered
        // here
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::NONE));
            }
        );
        assert!(room_info_notable_update_stream.is_empty());

        let events = vec![
            Raw::from_json_string(
                json!({
                    "type": "m.room.member",
                    "event_id": "$3",
                    "content": { "membership": "leave" },
                    "sender": "@u:h.uk",
                    "origin_server_ts": 12344445,
                    "state_key": "@u:e.uk",
                })
                .to_string(),
            )
            .unwrap(),
        ];
        let room = assign!(http::response::Room::new(), {
            required_state: events,
        });
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a room info notable update is received.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::MEMBERSHIP));
            }
        );
        assert!(room_info_notable_update_stream.is_empty());
    }

    #[async_test]
    async fn test_unread_marker_can_trigger_a_notable_update_reason() {
        // Given a logged-in client,
        let client = logged_in_base_client(None).await;
        let mut room_info_notable_update_stream = client.room_info_notable_update_receiver();

        // When I receive a sliding sync response containing a new room,
        let room_id = room_id!("!r:e.uk");
        let room = http::response::Room::new();
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Other notable updates are received, but not the ones we are
        // interested by.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::NONE), "{received_reasons:?}");
            }
        );
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::DISPLAY_NAME), "{received_reasons:?}");
            }
        );
        assert!(room_info_notable_update_stream.is_empty());

        // When I receive a sliding sync response containing one update about an
        // unread marker,
        let room_id = room_id!("!r:e.uk");
        let room_account_data_events = vec![
            Raw::from_json_string(
                json!({
                    "type": "m.marked_unread",
                    "event_id": "$1",
                    "content": { "unread": true },
                    "sender": client.session_meta().unwrap().user_id,
                    "origin_server_ts": 12344445,
                })
                .to_string(),
            )
            .unwrap(),
        ];
        let mut response = response_with_room(room_id, http::response::Room::new());
        response.extensions.account_data.rooms.insert(room_id.to_owned(), room_account_data_events);

        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a room info notable update is received.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::UNREAD_MARKER), "{received_reasons:?}");
            }
        );

        // But getting it again won't trigger a new notable update…
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::NONE), "{received_reasons:?}");
            }
        );
        assert!(room_info_notable_update_stream.is_empty());

        // …Unless its value changes!
        let room_account_data_events = vec![
            Raw::from_json_string(
                json!({
                    "type": "m.marked_unread",
                    "event_id": "$1",
                    "content": { "unread": false },
                    "sender": client.session_meta().unwrap().user_id,
                    "origin_server_ts": 12344445,
                })
                .to_string(),
            )
            .unwrap(),
        ];
        response.extensions.account_data.rooms.insert(room_id.to_owned(), room_account_data_events);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::UNREAD_MARKER));
            }
        );
        assert!(room_info_notable_update_stream.is_empty());
    }

    #[async_test]
    async fn test_empty_room_account_data_does_not_create_a_room_update() {
        let client = logged_in_base_client(None).await;

        let room_id_a = room_id!("!a:e.uk");
        let room_id_b = room_id!("!b:e.uk");
        let user_id = client.session_meta().unwrap().user_id.clone();

        let mut response = http::Response::new("0".to_owned());
        for room_id in [room_id_a, room_id_b] {
            let mut room = http::response::Room::new();
            set_room_joined(&mut room, &user_id);
            response.rooms.insert(room_id.to_owned(), room);
        }
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let mut response = response_with_room(room_id_a, http::response::Room::new());
        response.extensions.account_data.rooms.insert(room_id_b.to_owned(), vec![]);

        let sync_response = client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        assert!(sync_response.rooms.joined.contains_key(room_id_a));
        assert!(!sync_response.rooms.joined.contains_key(room_id_b));
        assert!(sync_response.rooms.left.is_empty());
    }

    #[async_test]
    async fn test_unstable_unread_marker_is_ignored_after_stable() {
        // Given a logged-in client,
        let client = logged_in_base_client(None).await;
        let mut room_info_notable_update_stream = client.room_info_notable_update_receiver();

        // When I receive a sliding sync response containing a new room,
        let room_id = room_id!("!r:e.uk");
        let room = http::response::Room::new();
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Other notable updates are received, but not the ones we are
        // interested by.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::NONE), "{received_reasons:?}");
            }
        );
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::DISPLAY_NAME), "{received_reasons:?}");
            }
        );
        assert!(room_info_notable_update_stream.is_empty());

        // When I receive a sliding sync response containing one update about an
        // unstable unread marker,
        let room_id = room_id!("!r:e.uk");
        let unstable_room_account_data_events = vec![
            Raw::from_json_string(
                json!({
                    "type": "com.famedly.marked_unread",
                    "event_id": "$1",
                    "content": { "unread": true },
                    "sender": client.session_meta().unwrap().user_id,
                    "origin_server_ts": 12344445,
                })
                .to_string(),
            )
            .unwrap(),
        ];
        let mut response = response_with_room(room_id, http::response::Room::new());
        response
            .extensions
            .account_data
            .rooms
            .insert(room_id.to_owned(), unstable_room_account_data_events.clone());

        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a room info notable update is received.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::UNREAD_MARKER), "{received_reasons:?}");
            }
        );
        assert!(room_info_notable_update_stream.is_empty());

        // When I receive a sliding sync response with a stable unread marker
        // update,
        let stable_room_account_data_events = vec![
            Raw::from_json_string(
                json!({
                    "type": "m.marked_unread",
                    "event_id": "$1",
                    "content": { "unread": false },
                    "sender": client.session_meta().unwrap().user_id,
                    "origin_server_ts": 12344445,
                })
                .to_string(),
            )
            .unwrap(),
        ];
        response
            .extensions
            .account_data
            .rooms
            .insert(room_id.to_owned(), stable_room_account_data_events);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a room info notable update is received.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::UNREAD_MARKER));
            }
        );
        assert!(room_info_notable_update_stream.is_empty());

        // When I receive a sliding sync response with an unstable unread marker
        // update again,
        response
            .extensions
            .account_data
            .rooms
            .insert(room_id.to_owned(), unstable_room_account_data_events);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // There is no notable update.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::NONE), "{received_reasons:?}");
            }
        );
        assert!(room_info_notable_update_stream.is_empty());

        // Finally, when I receive a sliding sync response with a stable unread
        // marker update again,
        let stable_room_account_data_events = vec![
            Raw::from_json_string(
                json!({
                    "type": "m.marked_unread",
                    "event_id": "$3",
                    "content": { "unread": true },
                    "sender": client.session_meta().unwrap().user_id,
                    "origin_server_ts": 12344445,
                })
                .to_string(),
            )
            .unwrap(),
        ];
        response
            .extensions
            .account_data
            .rooms
            .insert(room_id.to_owned(), stable_room_account_data_events);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Then a room info notable update is received.
        assert_matches!(
            room_info_notable_update_stream.recv().await,
            Ok(RoomInfoNotableUpdate { room_id: received_room_id, reasons: received_reasons }) => {
                assert_eq!(received_room_id, room_id);
                assert!(received_reasons.contains(RoomInfoNotableUpdateReasons::UNREAD_MARKER));
            }
        );
        assert!(room_info_notable_update_stream.is_empty());
    }

    #[async_test]
    async fn test_pinned_events_are_updated_on_sync() {
        let user_a_id = user_id!("@a:e.uk");
        let client = logged_in_base_client(Some(user_a_id)).await;
        let room_id = room_id!("!r:e.uk");
        let pinned_event_id = owned_event_id!("$an-id:e.uk");

        // Create room
        let mut room_response = http::response::Room::new();
        set_room_joined(&mut room_response, user_a_id);
        let response = response_with_room(room_id, room_response);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // The newly created room has no pinned event ids
        let room = client.get_room(room_id).unwrap();
        let pinned_event_ids = room.pinned_event_ids();
        assert_matches!(pinned_event_ids, None);

        // Load new pinned event id
        let mut room_response = http::response::Room::new();
        room_response.required_state.push(make_state_event(
            user_a_id,
            "",
            RoomPinnedEventsEventContent::new(vec![pinned_event_id.clone()]),
            None,
        ));
        let response = response_with_room(room_id, room_response);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let pinned_event_ids = room.pinned_event_ids().unwrap_or_default();
        assert_eq!(pinned_event_ids.len(), 1);
        assert_eq!(pinned_event_ids[0], pinned_event_id);

        // Pinned event ids are now empty
        let mut room_response = http::response::Room::new();
        room_response.required_state.push(make_state_event(
            user_a_id,
            "",
            RoomPinnedEventsEventContent::new(Vec::new()),
            None,
        ));
        let response = response_with_room(room_id, room_response);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");
        let pinned_event_ids = room.pinned_event_ids().unwrap();
        assert!(pinned_event_ids.is_empty());
    }

    #[async_test]
    async fn test_dms_are_processed_in_any_sync_response() {
        let current_user_id = user_id!("@current:e.uk");
        let client = logged_in_base_client(Some(current_user_id)).await;
        let user_a_id = user_id!("@a:e.uk");
        let user_b_id = user_id!("@b:e.uk");
        let room_id_1 = room_id!("!r:e.uk");
        let room_id_2 = room_id!("!s:e.uk");

        let mut room_response = http::response::Room::new();
        set_room_joined(&mut room_response, user_a_id);
        let mut response = response_with_room(room_id_1, room_response);
        let mut direct_content: BTreeMap<OwnedDirectUserIdentifier, Vec<OwnedRoomId>> =
            BTreeMap::new();
        direct_content.insert(user_a_id.into(), vec![room_id_1.to_owned()]);
        direct_content.insert(user_b_id.into(), vec![room_id_2.to_owned()]);
        response
            .extensions
            .account_data
            .global
            .push(make_global_account_data_event(DirectEventContent(direct_content)));
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room_1 = client.get_room(room_id_1).unwrap();
        assert!(room_1.is_direct().await.unwrap());

        // Now perform a sync without new account data
        let mut room_response = http::response::Room::new();
        set_room_joined(&mut room_response, user_b_id);
        let response = response_with_room(room_id_2, room_response);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room_2 = client.get_room(room_id_2).unwrap();
        assert!(room_2.is_direct().await.unwrap());
    }

    #[async_test]
    async fn test_room_encryption_state_is_and_is_not_encrypted() {
        let user_id = user_id!("@raclette:patate");
        let client = logged_in_base_client(Some(user_id)).await;
        let room_id_0 = room_id!("!r0");
        let room_id_1 = room_id!("!r1");
        let room_id_2 = room_id!("!r2");

        // A room is considered encrypted when it receives a `m.room.encryption`
        // event, period.
        //
        // A room is considered **not** encrypted when it receives no
        // `m.room.encryption` event but it was requested, period.
        //
        // We are going to test three rooms:
        //
        // - two of them receive a `m.room.encryption` event
        // - the last one does not receive a `m.room.encryption`.
        // - the first one is configured with a `required_state` for this event,
        //   the others have nothing.
        //
        // The trick is that, since sliding sync makes an union of all the
        // `required_state`s, then all rooms are technically requesting a
        // `m.room.encryption`.
        let requested_required_states = RequestedRequiredStates::from(&{
            let mut request = http::Request::new();

            request.room_subscriptions.insert(room_id_0.to_owned(), {
                let mut room_subscription = http::request::RoomSubscription::default();

                room_subscription
                    .required_state
                    .push((StateEventType::RoomEncryption, "".to_owned()));

                room_subscription
            });

            request
        });

        let mut response = http::Response::new("0".to_owned());

        // Create two rooms that are encrypted, i.e. they have a
        // `m.room.encryption` state event in their `required_state`. Create a
        // third room that is not encrypted, i.e. it doesn't have a
        // `m.room.encryption` state event.
        {
            let not_encrypted_room = http::response::Room::new();
            let mut encrypted_room = http::response::Room::new();
            set_room_is_encrypted(&mut encrypted_room, user_id);

            response.rooms.insert(room_id_0.to_owned(), encrypted_room.clone());
            response.rooms.insert(room_id_1.to_owned(), encrypted_room);
            response.rooms.insert(room_id_2.to_owned(), not_encrypted_room);
        }

        client
            .process_sliding_sync(
                &response,
                &requested_required_states,
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // They are both encrypted, yepee.
        assert_matches!(
            client.get_room(room_id_0).unwrap().encryption_state(),
            EncryptionState::Encrypted
        );
        assert_matches!(
            client.get_room(room_id_1).unwrap().encryption_state(),
            EncryptionState::Encrypted
        );
        // This one is not encrypted because it has received nothing.
        assert_matches!(
            client.get_room(room_id_2).unwrap().encryption_state(),
            EncryptionState::NotEncrypted
        )
    }

    #[async_test]
    async fn test_room_encryption_state_is_unknown() {
        let user_id = user_id!("@raclette:patate");
        let client = logged_in_base_client(Some(user_id)).await;
        let room_id_0 = room_id!("!r0");
        let room_id_1 = room_id!("!r1");

        // A room is considered encrypted when it receives a `m.room.encryption`
        // event, period.
        //
        // A room is considered **not** encrypted when it receives no
        // `m.room.encryption` event but it was requested, period.
        //
        // We are going to test two rooms:
        //
        // - one that receives a `m.room.encryption` event,
        // - one that receives nothing,
        // - none of them have requested the state event.

        let requested_required_states = RequestedRequiredStates::from(&http::Request::new());

        let mut response = http::Response::new("0".to_owned());

        // Create two rooms with and without a `m.room.encryption` event.
        {
            let not_encrypted_room = http::response::Room::new();
            let mut encrypted_room = http::response::Room::new();
            set_room_is_encrypted(&mut encrypted_room, user_id);

            response.rooms.insert(room_id_0.to_owned(), encrypted_room);
            response.rooms.insert(room_id_1.to_owned(), not_encrypted_room);
        }

        client
            .process_sliding_sync(
                &response,
                &requested_required_states,
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        // Encrypted, because the presence of a `m.room.encryption` always mean
        // the room is encrypted.
        assert_matches!(
            client.get_room(room_id_0).unwrap().encryption_state(),
            EncryptionState::Encrypted
        );
        // Unknown, because the absence of `m.room.encryption` when not
        // requested means we don't know what the state is.
        assert_matches!(
            client.get_room(room_id_1).unwrap().encryption_state(),
            EncryptionState::Unknown
        );
    }

    async fn membership(
        client: &BaseClient,
        room_id: &RoomId,
        user_id: &UserId,
    ) -> MembershipState {
        let room = client.get_room(room_id).expect("Room not found!");
        let member = room.get_member(user_id).await.unwrap().expect("B not in room");
        member.membership().clone()
    }

    fn direct_targets(client: &BaseClient, room_id: &RoomId) -> HashSet<OwnedDirectUserIdentifier> {
        let room = client.get_room(room_id).expect("Room not found!");
        room.direct_targets()
    }

    /// Create a DM with the other user, setting our membership to Join and
    /// theirs to other_state
    async fn create_dm(
        client: &BaseClient,
        room_id: &RoomId,
        my_id: &UserId,
        their_id: &UserId,
        other_state: MembershipState,
    ) {
        let mut room = http::response::Room::new();
        set_room_joined(&mut room, my_id);

        match other_state {
            MembershipState::Join => {
                room.joined_count = Some(uint!(2));
                room.invited_count = None;
            }

            MembershipState::Invite => {
                room.joined_count = Some(uint!(1));
                room.invited_count = Some(uint!(1));
            }

            _ => {
                room.joined_count = Some(uint!(1));
                room.invited_count = None;
            }
        }

        room.required_state.push(make_membership_event(their_id, other_state));

        let mut response = response_with_room(room_id, room);
        set_direct_with(&mut response, their_id.to_owned(), vec![room_id.to_owned()]);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");
    }

    /// Set this user's membership within this room to new_state
    async fn update_room_membership(
        client: &BaseClient,
        room_id: &RoomId,
        user_id: &UserId,
        new_state: MembershipState,
    ) {
        let mut room = http::response::Room::new();
        room.required_state.push(make_membership_event(user_id, new_state));
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");
    }

    fn set_direct_with(
        response: &mut http::Response,
        user_id: OwnedUserId,
        room_ids: Vec<OwnedRoomId>,
    ) {
        let mut direct_content: BTreeMap<OwnedDirectUserIdentifier, Vec<OwnedRoomId>> =
            BTreeMap::new();
        direct_content.insert(user_id.into(), room_ids);
        response
            .extensions
            .account_data
            .global
            .push(make_global_account_data_event(DirectEventContent(direct_content)));
    }

    fn response_with_room(room_id: &RoomId, room: http::response::Room) -> http::Response {
        let mut response = http::Response::new("5".to_owned());
        response.rooms.insert(room_id.to_owned(), room);
        response
    }

    fn room_with_avatar(avatar_uri: &MxcUri, user_id: &UserId) -> http::response::Room {
        let mut room = http::response::Room::new();

        let mut avatar_event_content = RoomAvatarEventContent::new();
        avatar_event_content.url = Some(avatar_uri.to_owned());

        room.required_state.push(make_state_event(user_id, "", avatar_event_content, None));

        room
    }

    fn room_with_canonical_alias(
        room_alias_id: &RoomAliasId,
        user_id: &UserId,
    ) -> http::response::Room {
        let mut room = http::response::Room::new();

        let mut canonical_alias_event_content = RoomCanonicalAliasEventContent::new();
        canonical_alias_event_content.alias = Some(room_alias_id.to_owned());

        room.required_state.push(make_state_event(
            user_id,
            "",
            canonical_alias_event_content,
            None,
        ));

        room
    }

    fn room_with_name(name: &str, user_id: &UserId) -> http::response::Room {
        let mut room = http::response::Room::new();

        let name_event_content = RoomNameEventContent::new(name.to_owned());

        room.required_state.push(make_state_event(user_id, "", name_event_content, None));

        room
    }

    fn set_room_name(room: &mut http::response::Room, sender: &UserId, name: String) {
        room.required_state.push(make_state_event(
            sender,
            "",
            RoomNameEventContent::new(name),
            None,
        ));
    }

    fn set_room_invited(room: &mut http::response::Room, inviter: &UserId, invitee: &UserId) {
        // Sliding Sync shows an almost-empty event to indicate that we are
        // invited to a room. Just the type is supplied.

        let evt = Raw::new(&json!({
            "type": "m.room.member",
            "sender": inviter,
            "content": {
                "is_direct": true,
                "membership": "invite",
            },
            "state_key": invitee,
        }))
        .expect("Failed to make raw event")
        .cast_unchecked();

        room.invite_state = Some(vec![evt]);

        // We expect that there will also be an invite event in the
        // required_state, assuming you've asked for this type of event.
        room.required_state.push(make_state_event(
            inviter,
            invitee.as_str(),
            RoomMemberEventContent::new(MembershipState::Invite),
            None,
        ));
    }

    fn set_room_knocked(room: &mut http::response::Room, knocker: &UserId) {
        // Sliding Sync shows an almost-empty event to indicate that we are
        // invited to a room. Just the type is supplied.

        let evt = Raw::new(&json!({
            "type": "m.room.member",
            "sender": knocker,
            "content": {
                "is_direct": true,
                "membership": "knock",
            },
            "state_key": knocker,
        }))
        .expect("Failed to make raw event")
        .cast_unchecked();

        room.invite_state = Some(vec![evt]);
    }

    fn set_room_joined(room: &mut http::response::Room, user_id: &UserId) {
        room.required_state.push(make_membership_event(user_id, MembershipState::Join));
    }

    fn set_room_left(room: &mut http::response::Room, user_id: &UserId) {
        room.required_state.push(make_membership_event(user_id, MembershipState::Leave));
    }

    fn set_room_left_as_timeline_event(room: &mut http::response::Room, user_id: &UserId) {
        room.timeline.push(make_membership_event(user_id, MembershipState::Leave));
    }

    fn set_room_is_encrypted(room: &mut http::response::Room, user_id: &UserId) {
        room.required_state.push(make_encryption_event(user_id));
    }

    fn make_membership_event<K>(user_id: &UserId, state: MembershipState) -> Raw<K> {
        make_state_event(user_id, user_id.as_str(), RoomMemberEventContent::new(state), None)
    }

    fn make_encryption_event<K>(user_id: &UserId) -> Raw<K> {
        make_state_event(user_id, "", RoomEncryptionEventContent::with_recommended_defaults(), None)
    }

    fn make_global_account_data_event<C: GlobalAccountDataEventContent, E>(content: C) -> Raw<E> {
        Raw::new(&json!({
            "type": content.event_type(),
            "content": content,
        }))
        .expect("Failed to create account data event")
        .cast_unchecked()
    }

    fn make_state_event<C: StateEventContent, E>(
        sender: &UserId,
        state_key: &str,
        content: C,
        prev_content: Option<C>,
    ) -> Raw<E> {
        let unsigned = if let Some(prev_content) = prev_content {
            json!({ "prev_content": prev_content })
        } else {
            json!({})
        };

        Raw::new(&json!({
            "type": content.event_type(),
            "state_key": state_key,
            "content": content,
            "event_id": event_id!("$evt"),
            "sender": sender,
            "origin_server_ts": 10,
            "unsigned": unsigned,
        }))
        .expect("Failed to create state event")
        .cast_unchecked()
    }

    fn member_named<K>(user_id: &UserId, display_name: &str, event_id: &str) -> Raw<K> {
        Raw::new(&json!({
            "type": "m.room.member",
            "state_key": user_id,
            "content": { "membership": "join", "displayname": display_name },
            "event_id": event_id,
            "sender": user_id,
            "origin_server_ts": 10,
        }))
        .expect("Failed to create member event")
        .cast_unchecked()
    }

    /// A logged-in client built as the only user of its stores.
    async fn logged_in_exclusive_base_client() -> BaseClient {
        let client = BaseClient::new(
            StoreConfig::new(CrossProcessLockConfig::SingleProcess).exclusive_store_access(),
            ThreadingSupport::Disabled,
            DmRoomDefinition::default(),
        );
        client
            .activate(
                SessionMeta { user_id: owned_user_id!("@u:e.uk"), device_id: "FOOBAR".into() },
                RoomLoadSettings::default(),
                #[cfg(feature = "e2e-encryption")]
                None,
            )
            .await
            .expect("`activate` failed!");
        client
    }

    #[async_test]
    async fn test_members_of_a_room_new_to_the_store_are_disambiguated() {
        // The client skips reading the members of a room new to its store.
        let client = logged_in_exclusive_base_client().await;
        let room_id = room_id!("!r:e.uk");
        let alice = user_id!("@alice:e.uk");
        let other_alice = user_id!("@other-alice:e.uk");
        let third_alice = user_id!("@third-alice:e.uk");

        // The first response of a room brings two members with the same name.
        let mut room = http::response::Room::new();
        room.required_state.push(member_named(alice, "Alice", "$a"));
        room.required_state.push(member_named(other_alice, "Alice", "$b"));
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room = client.get_room(room_id).unwrap();
        assert!(room.get_member(alice).await.unwrap().unwrap().name_ambiguous());
        assert!(room.get_member(other_alice).await.unwrap().unwrap().name_ambiguous());

        // The room is in the store now: a later member with the same name is
        // compared with the stored ones.
        let mut room = http::response::Room::new();
        room.required_state.push(member_named(third_alice, "Alice", "$c"));
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room = client.get_room(room_id).unwrap();
        assert!(room.get_member(third_alice).await.unwrap().unwrap().name_ambiguous());
    }

    #[async_test]
    async fn test_a_room_another_client_stored_is_read_from_the_store() {
        a_room_another_client_stored_is_read_from_the_store(logged_in_base_client(None).await)
            .await;
    }

    #[async_test]
    async fn test_a_room_the_store_holds_is_read_with_exclusive_store_access() {
        a_room_another_client_stored_is_read_from_the_store(
            logged_in_exclusive_base_client().await,
        )
        .await;
    }

    async fn a_room_another_client_stored_is_read_from_the_store(client: BaseClient) {
        let room_id = room_id!("!r:e.uk");
        let alice = user_id!("@alice:e.uk");
        let other_alice = user_id!("@other-alice:e.uk");

        // Behind the client's back, as another client on the same store would,
        // the store gets a member named Alice in a room the client does not
        // know.
        let mut changes = StateChanges::default();
        changes.ambiguity_maps.insert(
            room_id.to_owned(),
            [(DisplayName::new("Alice"), [alice.to_owned()].into())].into(),
        );
        client.state_store().save_changes(&changes).await.unwrap();

        // The first response of that room brings another Alice: the store says
        // it holds something of the room, so it is read, and the stored Alice
        // survives next to the new one.
        let mut room = http::response::Room::new();
        room.required_state.push(member_named(other_alice, "Alice", "$b"));
        let response = response_with_room(room_id, room);
        client
            .process_sliding_sync(
                &response,
                &RequestedRequiredStates::default(),
                &client.state_store_lock().lock().await,
            )
            .await
            .expect("Failed to process sync");

        let room = client.get_room(room_id).unwrap();
        assert!(room.get_member(other_alice).await.unwrap().unwrap().name_ambiguous());
        assert_eq!(
            client
                .state_store()
                .get_users_with_display_name(room_id, &DisplayName::new("Alice"))
                .await
                .unwrap(),
            [alice.to_owned(), other_alice.to_owned()].into()
        );
    }

    fn make_profile_update(field: ProfileFieldName, value: serde_json::Value) -> UserProfileUpdate {
        let mut changes = UserProfileChanges::new();
        changes.updated.insert(field, value);
        UserProfileUpdate::Updated(changes)
    }
}
