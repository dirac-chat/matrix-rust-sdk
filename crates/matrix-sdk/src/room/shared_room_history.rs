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

use std::{collections::HashSet, iter, time::Duration};

use matrix_sdk_base::{
    RoomState,
    crypto::{
        store::types::{Changes, RoomKeyBundleInfo, RoomPendingKeyBundleDetails},
        types::{events::room_key_bundle::RoomKeyBundleContent, requests::ToDeviceRequest},
    },
    media::{MediaFormat, MediaRequestParameters},
};
use ruma::{
    MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedUserId, RoomId, UserId,
    api::{
        client::{
            membership::get_member_events,
            room::get_room_event,
            state::get_state_event_for_key::{self, v3::StateEventFormat},
        },
        error::ErrorKind,
    },
    events::{
        StateEventType,
        room::{
            MediaSource,
            history_visibility::HistoryVisibility,
            member::{MembershipState, RoomMemberEventContent},
        },
    },
};
use serde_json::Value;
use tracing::{debug, info, instrument, warn};

use crate::{Client, Error, HistoryNotShared, Result, Room, config::RequestConfig};

/// Changed for Dirac: a user's whole member event in a room as the homeserver
/// has it now, or `None` when the user has none or the homeserver does not
/// say. `config` bounds the requests' retries, when given.
async fn current_member_event(
    client: &Client,
    room_id: &RoomId,
    user_id: &UserId,
    config: Option<RequestConfig>,
) -> Result<Option<Value>> {
    let mut request = get_state_event_for_key::v3::Request::new(
        room_id.to_owned(),
        StateEventType::RoomMember,
        user_id.to_string(),
    );
    request.format = StateEventFormat::Event;
    let answer: Value = match client.send(request).with_request_config(config).await {
        Ok(response) => serde_json::from_str(response.event_or_content.get())?,
        Err(err) if err.client_api_error_kind() == Some(&ErrorKind::NotFound) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    // A member event's content always has its membership at the top, and a
    // whole event never does: whatever else the content holds, the two
    // cannot be mistaken for each other.
    if answer.get("membership").is_none() && is_member_event_of(&answer, user_id) {
        return Ok(Some(answer));
    }
    // A homeserver that does not know the format answers with the content
    // alone; the member list has the whole event.
    let response = client
        .send(get_member_events::v3::Request::new(room_id.to_owned()))
        .with_request_config(config)
        .await?;
    Ok(response
        .chunk
        .iter()
        .filter_map(|event| serde_json::from_str::<Value>(event.json().get()).ok())
        .find(|event| is_member_event_of(event, user_id)))
}

/// Changed for Dirac: whether `event` is a whole member event of `user_id`.
fn is_member_event_of(event: &Value, user_id: &UserId) -> bool {
    event["type"] == "m.room.member"
        && event["state_key"] == user_id.as_str()
        && event["event_id"].is_string()
        && event.pointer("/content/membership").is_some_and(Value::is_string)
}

/// Changed for Dirac: a user's membership in the room as the homeserver has
/// it now, from the content of their member event, which every homeserver
/// answers alike, or `None` when they have none.
async fn current_membership(room: &Room, user_id: &UserId) -> Result<Option<MembershipState>> {
    let mut request = get_state_event_for_key::v3::Request::new(
        room.room_id().to_owned(),
        StateEventType::RoomMember,
        user_id.to_string(),
    );
    request.format = StateEventFormat::Content;
    match room.client.send(request).await {
        Ok(response) => {
            let content: RoomMemberEventContent =
                serde_json::from_str(response.event_or_content.get())?;
            Ok(Some(content.membership))
        }
        Err(err) if err.client_api_error_kind() == Some(&ErrorKind::NotFound) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Changed for Dirac: whether the room's history may go from this account
/// to `user_id` now, as the homeserver says: this account is in the room,
/// and the user is invited to it, or in it for no longer than their device
/// takes it ([`HISTORY_ACCEPTED_FOR`]). Nothing else binds a share: any
/// member may share a room's history that is shared.
async fn may_share(room: &Room, user_id: &UserId) -> Result<()> {
    if current_membership(room, room.own_user_id()).await? != Some(MembershipState::Join) {
        return Err(Error::HistoryNotShared(HistoryNotShared::NotInRoom));
    }
    match current_membership(room, user_id).await? {
        Some(MembershipState::Invite) => Ok(()),
        Some(MembershipState::Join) if joined_long_ago(room, user_id).await => {
            Err(Error::HistoryNotShared(HistoryNotShared::JoinedLongAgo))
        }
        Some(MembershipState::Join) => Ok(()),
        _ => Err(Error::HistoryRecipientNotInRoom),
    }
}

/// Changed for Dirac: the membership a whole member event gives.
fn membership_of(event: &Value) -> Option<&str> {
    event.pointer("/content/membership")?.as_str()
}

/// Changed for Dirac: whether a user who is in the room joined it longer ago
/// than their device takes its history. Their member event may only change
/// their name or picture: what it replaced is asked for until the join itself
/// is found, or anything old enough. Where the homeserver does not say, the
/// oldest event seen stands for the join.
async fn joined_long_ago(room: &Room, user_id: &UserId) -> bool {
    /// How many changes of a name are gone back.
    const CHANGES: usize = 20;

    let config = Some(RequestConfig::short_retry());
    let mut event = match current_member_event(&room.client, room.room_id(), user_id, config).await
    {
        Ok(Some(event)) => event,
        Ok(None) => return false,
        Err(error) => {
            debug!(%error, "Could not read when the user joined");
            return false;
        }
    };
    for _ in 0..CHANGES {
        let at =
            serde_json::from_value::<MilliSecondsSinceUnixEpoch>(event["origin_server_ts"].clone());
        if at.is_ok_and(|at| !history_is_accepted(at)) {
            return true;
        }
        let before = event.pointer("/unsigned/prev_content/membership").and_then(Value::as_str);
        if before.is_some_and(|before| before != "join") {
            return false;
        }
        let Some(replaced) = event
            .pointer("/unsigned/replaces_state")
            .and_then(Value::as_str)
            .and_then(|id| OwnedEventId::try_from(id).ok())
        else {
            return false;
        };
        let request = get_room_event::v3::Request::new(room.room_id().to_owned(), replaced);
        let replaced = match room.client.send(request).with_request_config(config).await {
            Ok(response) => serde_json::from_str::<Value>(response.event.json().get()).ok(),
            Err(error) => {
                debug!(%error, "Could not read what a member event replaced");
                None
            }
        };
        match replaced {
            Some(replaced) if membership_of(&replaced) == Some("join") => event = replaced,
            _ => return false,
        }
    }
    false
}

/// Changed for Dirac: how long after somebody joined a room by an invite
/// their device takes the room's history from the inviter.
pub const HISTORY_ACCEPTED_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// Changed for Dirac: whether a device that joined at `joined_at` takes the
/// room's history now.
fn history_is_accepted(joined_at: MilliSecondsSinceUnixEpoch) -> bool {
    joined_at
        .to_system_time()
        .and_then(|joined_at| joined_at.elapsed().ok())
        .is_none_or(|since| since < HISTORY_ACCEPTED_FOR)
}

/// Changed for Dirac: who sent the invite that this account's join in the
/// room accepted, and when the join was, as the homeserver says after the
/// join: the event the own join replaced, when that was an invite, and the
/// own join's time. `None` when the homeserver does not say, or the join
/// followed no invite; nothing known before the join stands in for it. The
/// join waits for the answer, so a homeserver that keeps failing is asked a
/// few times only.
pub(crate) async fn invite_accepted_by_join(
    client: &Client,
    room_id: &RoomId,
) -> Option<(OwnedUserId, MilliSecondsSinceUnixEpoch)> {
    let own = client.user_id()?;
    let config = Some(RequestConfig::short_retry());
    let event = match current_member_event(client, room_id, own, config).await {
        Ok(Some(event)) => event,
        Ok(None) => return None,
        Err(error) => {
            warn!(%error, "Could not read the own member event after the join");
            return None;
        }
    };
    if event.pointer("/content/membership") != Some(&Value::from("join")) {
        return None;
    }
    let joined_at = serde_json::from_value(event["origin_server_ts"].clone()).ok()?;
    let replaced = event.pointer("/unsigned/replaces_state").and_then(Value::as_str)?;
    let replaced = OwnedEventId::try_from(replaced).ok()?;
    let request = get_room_event::v3::Request::new(room_id.to_owned(), replaced.clone());
    let replaced: Value = match client.send(request).with_request_config(config).await {
        Ok(response) => serde_json::from_str(response.event.json().get()).ok()?,
        Err(error) => {
            warn!(%error, %replaced, "Could not read the event the own join replaced");
            return None;
        }
    };
    let is_own_invite = replaced["type"] == "m.room.member"
        && replaced["state_key"] == own.as_str()
        && replaced.pointer("/content/membership") == Some(&Value::from("invite"));
    if !is_own_invite {
        return None;
    }
    let inviter =
        replaced["sender"].as_str().and_then(|sender| OwnedUserId::try_from(sender).ok())?;
    Some((inviter, joined_at))
}

/// Changed for Dirac: a key bundle that is built and uploaded, and not yet
/// sent to anyone.
pub(super) struct PreparedRoomHistory {
    content: RoomKeyBundleContent,
}

/// Changed for Dirac: the first part of sharing a room's history as per
/// [MSC4268], which sends nothing to the recipient: it builds the room's key
/// bundle and uploads it encrypted, or says why there is nothing to share.
/// Only where there is something, it fails for a user whose identity was
/// verified and has been replaced since ([`refuse_replaced`]), and, when it is
/// shared again after the invite (`again`), for one it cannot reach, before
/// anything is uploaded.
/// An invite runs this before `/invite`, and [`deliver_room_history`] only
/// once the invite was taken, so the bundle's key never reaches someone the
/// homeserver did not invite.
///
/// [MSC4268]: https://github.com/matrix-org/matrix-spec-proposals/pull/4268
#[instrument(skip_all, fields(room_id = ?room.room_id()))]
pub(super) async fn prepare_room_history(
    room: &Room,
    user_id: &UserId,
    again: bool,
) -> Result<std::result::Result<PreparedRoomHistory, HistoryNotShared>> {
    let client = &room.client;

    // 0.a. We can only share room history if our user has set up cross signing
    let own_identity = match client.user_id() {
        Some(own_user) => client.encryption().get_user_identity(own_user).await?,
        None => None,
    };

    if own_identity.is_none() {
        warn!("Not sharing message history as cross-signing is not set up");
        return Ok(Err(HistoryNotShared::NoCrossSigning));
    }

    // 0.b. We should only share room history if the _current_ visibility allows
    // it. Note: the specification states we should assume `shared` if no event
    // exists, see
    // https://spec.matrix.org/v1.17/client-server-api/#server-behaviour-7.
    if matches!(
        room.history_visibility_or_default(),
        HistoryVisibility::Joined | HistoryVisibility::Invited
    ) {
        debug!("Not sharing message history as the room history visibility is currently unshared");
        return Ok(Err(HistoryNotShared::NotVisible));
    }

    info!("Sharing message history");

    let olm_machine = client.olm_machine().await;
    let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

    // 1. Download all available room keys from backup if we haven't already.
    if !olm_machine.store().has_downloaded_all_room_keys(room.room_id()).await? {
        debug!("Downloading room keys for room");
        client.encryption().backups().download_room_keys_for_room(room.room_id()).await?;
        olm_machine
            .store()
            .save_changes(Changes {
                room_key_backups_fully_downloaded: HashSet::from_iter([room.room_id().to_owned()]),
                ..Default::default()
            })
            .await?;
    }

    // 2. Construct the key bundle
    let bundle = olm_machine.store().build_room_key_bundle(room.room_id()).await?;

    // Changed for Dirac: a bundle of withheld notices alone gives the
    // recipient no key to read anything with.
    if bundle.room_keys.is_empty() {
        info!("No keys to share");
        return Ok(Err(HistoryNotShared::NoKeys));
    }

    // As far as is known: asked again before anything goes to them.
    refuse_replaced(room, user_id).await?;
    if again {
        may_share(room, user_id).await?;
        let (req_id, request) = olm_machine.query_keys_for_users(iter::once(user_id));
        client.keys_query(&req_id, request.device_keys).await?;
        let devices = client.encryption().get_user_devices(user_id).await?;
        if !devices.devices().any(|device| device.is_cross_signed_by_owner()) {
            return Ok(Err(HistoryNotShared::NoDevices));
        }
    }

    // 3. Upload to the server as an encrypted file
    let json = serde_json::to_vec(&bundle)?;
    let upload = client.upload_encrypted_file(&mut (json.as_slice())).await?;

    info!(
        media_url = ?upload.url,
        shared_keys = bundle.room_keys.len(),
        withheld_keys = bundle.withheld.len(),
        "Uploaded encrypted key blob"
    );

    Ok(Ok(PreparedRoomHistory {
        content: RoomKeyBundleContent { room_id: room.room_id().to_owned(), file: upload },
    }))
}

/// Changed for Dirac: fails with `HistoryNotShared::IdentityReplaced` while
/// the user has another identity than the one that was verified, as far as is
/// known here. No request.
pub(super) async fn refuse_replaced(room: &Room, user_id: &UserId) -> Result<()> {
    let olm = room.client.olm_machine().await;
    let olm = olm.as_ref().ok_or(Error::NoOlmMachine)?;
    if olm.users_replaced_after_verification(&[user_id]).await?.is_empty() {
        return Ok(());
    }
    info!("Not sharing message history: the identity that was verified was replaced");
    Err(Error::HistoryNotShared(HistoryNotShared::IdentityReplaced))
}

/// Changed for Dirac: the second part of sharing a room's history: sends the
/// prepared bundle's location and key to every device of the recipient that
/// can receive it, and answers how many devices the homeserver took it for.
/// Nothing is sent unless the homeserver, asked right before the first
/// batch, says this account is in the room and the recipient invited to it
/// or in it, nor to someone whose identity was verified and has been replaced
/// since. A batch that fails after others went out gives
/// `Error::HistorySentInPart`.
#[instrument(skip(room, prepared), fields(room_id = ?room.room_id()))]
pub(super) async fn deliver_room_history(
    room: &Room,
    user_id: &UserId,
    prepared: PreparedRoomHistory,
) -> Result<usize> {
    let client = &room.client;
    let olm_machine = client.olm_machine().await;
    let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;

    // 4. Ensure that we get a fresh list of devices for the invited user.
    let (req_id, request) = olm_machine.query_keys_for_users(iter::once(user_id));

    if !request.device_keys.is_empty() {
        room.client.keys_query(&req_id, request.device_keys).await?;
    }
    refuse_replaced(room, user_id).await?;

    // 5. Establish Olm sessions with all of the recipient's devices.
    client.claim_one_time_keys(iter::once(user_id)).await?;

    // 6. Send to-device messages to the recipient to share the keys.
    let content = prepared.content;
    let requests = {
        let olm_machine = client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(Error::NoOlmMachine)?;
        olm_machine
            .share_room_key_bundle_data(
                user_id,
                &client.base_client().room_key_recipient_strategy,
                content,
            )
            .await?
    };

    let devices: usize = requests
        .iter()
        .flat_map(|request| request.messages.values())
        .map(|devices| devices.len())
        .sum();
    if devices == 0 {
        return Err(Error::HistoryNotShared(HistoryNotShared::NoDevices));
    }

    // 7. Ask the homeserver right before the keys leave: someone who is no
    // longer invited or in the room, or an account that left it, sends or
    // gets nothing. What remains is the moment between this answer and the
    // send.
    may_share(room, user_id).await?;

    send_in_batches(requests, |request| async move {
        // The devices are those of the identity they had when they were
        // collected: another one may have come since.
        refuse_replaced(room, user_id).await?;
        let response = client.send_to_device(&request).await?;
        if let Err(error) = client.mark_request_as_sent(&request.txn_id, &response).await {
            // The homeserver took the batch: it counts as sent.
            warn!(%error, "Could not mark the history keys' to-device request as sent");
        }
        Ok(())
    })
    .await
}

/// Changed for Dirac: sends the to-device batches one after the other and
/// answers how many devices they were for. A batch that fails after others
/// went out gives `Error::HistorySentInPart` with the devices sent to.
async fn send_in_batches<F, Fut>(requests: Vec<ToDeviceRequest>, mut send: F) -> Result<usize>
where
    F: FnMut(ToDeviceRequest) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let mut sent = 0;
    for request in requests {
        let batch: usize = request.messages.values().map(|devices| devices.len()).sum();
        if let Err(error) = send(request).await {
            return Err(if sent > 0 {
                Error::HistorySentInPart { devices: sent, error: Box::new(error) }
            } else {
                error
            });
        }
        sent += batch;
    }
    Ok(sent)
}

/// Determines whether a room key bundle should be accepted for a given room.
///
/// This function checks if the client has recorded invite acceptance details
/// for the room and ensures that the bundle sender matches the inviter.
/// Additionally, it verifies that the room is in a joined state and that the
/// bundle is received within one day of the invite being accepted.
///
/// # Arguments
///
/// - `room` - The room for which the key bundle acceptance is being evaluated.
/// - `bundle_info` - Information about the room key bundle being evaluated.
///
/// # Returns
///
/// Returns `true` if the key bundle should be accepted, otherwise `false`.
pub(crate) async fn should_accept_key_bundle(room: &Room, bundle_info: &RoomKeyBundleInfo) -> bool {
    // If we don't have any invite acceptance details, then this client wasn't
    // the one that accepted the invite.
    let Ok(Some(details)) =
        room.client.base_client().get_pending_key_bundle_details_for_room(room.room_id()).await
    else {
        debug!("Not accepting key bundle as there are no recorded invite acceptance details");
        return false;
    };

    if !should_process_room_pending_key_bundle_details(&details) {
        return false;
    }

    let state = room.state();
    let bundle_sender = &bundle_info.sender;

    match state {
        // Changed for Dirac: not while the homeserver is asked whether the
        // account is in the room.
        RoomState::Joined => bundle_sender == &details.inviter && room.membership_doubt().is_none(),
        RoomState::Left | RoomState::Invited | RoomState::Knocked | RoomState::Banned => false,
    }
}

/// Determines whether the pending key bundle details for a room should be
/// processed.
///
/// This function checks if the invite acceptance timestamp is within the
/// allowed time window (one day). If the elapsed time since the invite was
/// accepted exceeds this window, the pending key bundle details will not be
/// processed.
///
/// # Arguments
///
/// - `details` - The details of the pending key bundle, including the invite
///   acceptance timestamp.
///
/// # Returns
///
/// Returns `true` if the pending key bundle details should be processed,
/// otherwise `false`.
pub(crate) fn should_process_room_pending_key_bundle_details(
    details: &RoomPendingKeyBundleDetails,
) -> bool {
    // We accept historic room key bundles up to one day after we have accepted
    // an invite.
    details
        .invite_accepted_at
        .to_system_time()
        .and_then(|t| t.elapsed().ok())
        .map(|elapsed_since_join| elapsed_since_join < HISTORY_ACCEPTED_FOR)
        .unwrap_or(false)
}

/// Having accepted an invite for the given room from the given user, attempt to
/// find a information about a room key bundle and, if found, download the
/// bundle and import the room keys, as per [MSC4268].
///
/// # Arguments
///
/// - `room` - The room we were invited to, for which we want to check if a room
///   key bundle was received.
///
/// - `inviter` - The user who invited us to the room and is expected to have
///   sent the room key bundle.
///
/// [MSC4268]: https://github.com/matrix-org/matrix-spec-proposals/pull/4268
#[instrument(skip(room), fields(room_id = ?room.room_id(), bundle_sender))]
pub(crate) async fn maybe_accept_key_bundle(room: &Room, inviter: &UserId) -> Result<()> {
    // TODO: retry this if it gets interrupted or it fails. TODO: do this in the
    // background.

    // Changed for Dirac: the acceptance stays pending while the homeserver is
    // asked whether the account is in the room, and the bundle is taken once
    // it says joined (`BundleReceiverTask::settled_task`).
    if room.membership_doubt().is_some() {
        info!("Not taking the room key bundle while the room's membership is in doubt");
        return Ok(());
    }

    let client = &room.client;
    let olm_machine = client.olm_machine().await;

    let Some(olm_machine) = olm_machine.as_ref() else {
        warn!("Not fetching room key bundle as the Olm machine is not available");
        return Ok(());
    };

    let Some(bundle_info) =
        olm_machine.store().get_received_room_key_bundle_data(room.room_id(), inviter).await?
    else {
        // No bundle received (yet).
        info!("No room key bundle from inviter found");
        return Ok(());
    };

    tracing::Span::current().record("bundle_sender", bundle_info.sender_user.as_str());

    // Ensure that we get a fresh list of devices for the inviter, in case we
    // need to recalculate the `SenderData`. XXX: is this necessary, given (with
    // exclude-insecure-devices), we should have checked that the inviter device
    // was cross-signed when we received the to-device message?
    let (req_id, request) =
        olm_machine.query_keys_for_users(iter::once(bundle_info.sender_user.as_ref()));

    if !request.device_keys.is_empty() {
        room.client.keys_query(&req_id, request.device_keys).await?;
    }

    let bundle_content = match client
        .media()
        .get_media_content(
            &MediaRequestParameters {
                source: MediaSource::Encrypted(Box::new(bundle_info.bundle_data.file.clone())),
                format: MediaFormat::File,
            },
            false,
        )
        .await
    {
        Ok(bundle_content) => bundle_content,
        Err(err) => {
            // If we encountered an HTTP client error, we should check the
            // status code to see if we have been sent a bogus link.
            let Some(err) = err.client_api_error_kind() else {
                // Some other error occurred, which we may be able to recover
                // from at the next client startup.
                return Ok(());
            };

            if ErrorKind::NotFound == *err {
                // Clear the pending flag since checking these details again at
                // startup are guaranteed to fail.
                olm_machine.store().clear_room_pending_key_bundle(room.room_id()).await?;
            }

            return Ok(());
        }
    };

    match matrix_sdk_common::serde_helpers::from_json_slice(&bundle_content) {
        Ok(bundle) => {
            olm_machine
                .store()
                .receive_room_key_bundle(
                    &bundle_info,
                    bundle,
                    // TODO: Use the progress listener and expose an argument for it.
                    |_, _| {},
                )
                .await?;
        }
        Err(err) => {
            warn!("Failed to deserialize room key bundle: {err}");
        }
    }

    // TODO: Now that we downloaded and imported the bundle, or the bundle was
    // invalid, we can safely remove the info about the bundle.
    // olm_machine.store().clear_received_room_key_bundle_data(room.room_id(),
    // user_id).await?;

    // If we have reached this point, the bundle was either successfully
    // imported, or was malformed and failed to deserialise. In either case, we
    // can clear the room pending state.
    olm_machine.store().clear_room_pending_key_bundle(room.room_id()).await?;

    Ok(())
}

#[cfg(all(test, not(target_family = "wasm")))]
mod test {
    use matrix_sdk_base::crypto::store::types::RoomKeyBundleInfo;
    use matrix_sdk_test::{
        InvitedRoomBuilder, JoinedRoomBuilder, async_test, event_factory::EventFactory,
    };
    use ruma::{room_id, user_id};
    use serde_json::json;
    use vodozemac::Curve25519PublicKey;
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path_regex, query_param},
    };

    use crate::{room::shared_room_history, test_utils::mocks::MatrixMockServer};

    /// Test that ensures that we only accept a bundle if a certain set of
    /// conditions is met.
    #[async_test]
    async fn test_should_accept_bundle() {
        let server = MatrixMockServer::new().await;

        let alice_user_id = user_id!("@alice:localhost");
        let bob_user_id = user_id!("@bob:localhost");
        let joined_room_id = room_id!("!joined:localhost");
        let invited_rom_id = room_id!("!invited:localhost");

        let client = server
            .client_builder()
            .logged_in_with_token("ABCD".to_owned(), alice_user_id.into(), "DEVICEID".into())
            .build()
            .await;

        let event_factory = EventFactory::new().room(invited_rom_id);
        let bob_member_event = event_factory.member(bob_user_id);
        let alice_member_event = event_factory.member(bob_user_id).invited(alice_user_id);

        server
            .mock_sync()
            .ok_and_run(&client, |builder| {
                builder.add_joined_room(JoinedRoomBuilder::new(joined_room_id)).add_invited_room(
                    InvitedRoomBuilder::new(invited_rom_id)
                        .add_state_event(bob_member_event)
                        .add_state_event(alice_member_event),
                );
            })
            .await;

        let room =
            client.get_room(joined_room_id).expect("We should have access to our joined room now");

        assert!(
            client
                .base_client()
                .get_pending_key_bundle_details_for_room(room.room_id())
                .await
                .unwrap()
                .is_none(),
            "We shouldn't have any invite acceptance details if we didn't join the room on this Client"
        );

        let bundle_info = RoomKeyBundleInfo {
            sender: bob_user_id.to_owned(),
            sender_key: Curve25519PublicKey::from_bytes([0u8; 32]),
            room_id: joined_room_id.to_owned(),
        };

        assert!(
            !shared_room_history::should_accept_key_bundle(&room, &bundle_info).await,
            "We should not accept a bundle if we did not join the room from this Client"
        );

        let invited_room =
            client.get_room(invited_rom_id).expect("We should have access to our invited room now");

        assert!(
            !shared_room_history::should_accept_key_bundle(&invited_room, &bundle_info).await,
            "We should not accept a bundle if we didn't join the room."
        );

        // Changed for Dirac: the homeserver names the invite the join
        // replaced, where the inviter of a join comes from.
        let now: u64 = ruma::MilliSecondsSinceUnixEpoch::now().get().into();
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/[^/]+/state/m\.room\.member/[^/]+$"))
            .and(query_param("format", "event"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "type": "m.room.member",
                "room_id": invited_rom_id,
                "state_key": alice_user_id,
                "sender": alice_user_id,
                "event_id": "$alice-join",
                "origin_server_ts": now,
                "content": { "membership": "join" },
                "unsigned": { "replaces_state": "$alice-invite" },
            })))
            .mount(server.server())
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/[^/]+/event/[^/]+$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "type": "m.room.member",
                "room_id": invited_rom_id,
                "state_key": alice_user_id,
                "sender": bob_user_id,
                "event_id": "$alice-invite",
                "origin_server_ts": 0,
                "content": { "membership": "invite" },
            })))
            .mount(server.server())
            .await;
        server.mock_room_join(invited_rom_id).ok().mock_once().mount().await;

        let room = client
            .join_room_by_id(invited_rom_id)
            .await
            .expect("We should be able to join the invited room");

        let details = client
            .base_client()
            .get_pending_key_bundle_details_for_room(room.room_id())
            .await
            .unwrap()
            .expect("We should have stored the invite acceptance details");
        assert_eq!(details.inviter, bob_user_id, "We should have recorded that Bob has invited us");

        assert!(
            shared_room_history::should_accept_key_bundle(&room, &bundle_info).await,
            "We should accept a bundle if we just joined the room and did so from this very Client object"
        );
    }
}

#[cfg(test)]
mod dirac_tests {
    use matrix_sdk_base::crypto::types::requests::ToDeviceRequest;
    use matrix_sdk_test::async_test;
    use ruma::{OwnedDeviceId, serde::Raw, user_id};

    use super::send_in_batches;
    use crate::{Error, HistoryNotShared};

    fn batch(devices: &[&str]) -> ToDeviceRequest {
        let content =
            Raw::from_json(serde_json::value::to_raw_value(&serde_json::json!({})).unwrap());
        let mut request = ToDeviceRequest::new(
            user_id!("@bob:localhost"),
            OwnedDeviceId::from(devices[0]),
            "m.room_key_bundle",
            content.clone(),
        );
        let messages = request.messages.values_mut().next().unwrap();
        for device in &devices[1..] {
            messages.insert(OwnedDeviceId::from(*device).into(), content.clone());
        }
        request
    }

    // A later batch failing after an earlier one went out is a share in
    // part, with the devices the earlier ones reached; a first batch failing
    // is the failure itself.
    #[async_test]
    async fn test_a_batch_failing_after_another_went_out_is_a_share_in_part() {
        let requests = vec![batch(&["ONE", "TWO"]), batch(&["THREE"])];
        let mut calls = 0;
        let error = send_in_batches(requests, |_| {
            calls += 1;
            let ok = calls == 1;
            async move { if ok { Ok(()) } else { Err(Error::InsufficientData) } }
        })
        .await
        .unwrap_err();
        assert!(
            matches!(&error, Error::HistorySentInPart { devices: 2, error } if matches!(**error, Error::InsufficientData)),
            "{error:?}"
        );

        let error = send_in_batches(vec![batch(&["ONE"]), batch(&["TWO"])], |_| async {
            Err(Error::HistoryNotShared(HistoryNotShared::NoDevices))
        })
        .await
        .unwrap_err();
        assert!(matches!(error, Error::HistoryNotShared(HistoryNotShared::NoDevices)), "{error:?}");

        let sent =
            send_in_batches(vec![batch(&["ONE", "TWO"]), batch(&["THREE"])], |_| async { Ok(()) })
                .await
                .unwrap();
        assert_eq!(sent, 3);
    }
}
