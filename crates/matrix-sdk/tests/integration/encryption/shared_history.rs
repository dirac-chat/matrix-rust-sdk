// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
use std::time::Duration;

use futures_util::{FutureExt, StreamExt};
use matrix_sdk::{
    Client, HistoryNotShared, assert_decrypted_message_eq, assert_next_matches_with_timeout,
    deserialized_responses::{TimelineEvent, UnableToDecryptInfo, UnableToDecryptReason},
    encryption::EncryptionSettings,
    test_utils::mocks::MatrixMockServer,
};
use matrix_sdk_base::crypto::types::events::room::encrypted::EncryptedToDeviceEvent;
use matrix_sdk_test::{
    InvitedRoomBuilder, JoinedRoomBuilder, async_test, event_factory::EventFactory,
};
use ruma::{
    OwnedEventId, RoomId, RoomVersionId, UserId, device_id, event_id,
    events::{
        AnySyncTimelineEvent, StateEventType,
        room::{
            history_visibility::HistoryVisibility, member::MembershipState,
            message::RoomMessageEventContent,
        },
    },
    mxc_uri, room_id,
    serde::Raw,
    user_id,
};
use tempfile::tempdir;
use tokio::time::{sleep, timeout};

/// Helper struct to collect test data together.
struct Test {
    matrix_mock_server: MatrixMockServer,
    alice: Client,
    bob: Client,
    bob_room: matrix_sdk::Room,
    /// The encrypted event Alice sent before Bob joined.
    event_id: OwnedEventId,
    /// The raw bytes of the uploaded key bundle.
    bundle: Vec<u8>,
    /// The captured to-device event carrying bundle info.
    bundle_info: Raw<EncryptedToDeviceEvent>,
    /// Receiver for the original event sent by Alice.
    event_receiver: tokio::sync::oneshot::Receiver<Raw<AnySyncTimelineEvent>>,
}

/// Sets up the shared-history scenario up to the point where Bob has joined the
/// room and the bundle info to-device event is ready to be delivered.
///
/// Both tests below share this identical preamble:
///
/// - Server + Alice + Bob clients created
/// - E2EE identities exchanged
/// - Alice creates an encrypted room and sends a message
/// - Alice invites Bob, triggering key bundle upload
/// - Bob syncs the invite and joins
/// - Bundle details are verified
async fn setup_shared_history(
    bob_builder_fn: impl FnOnce(matrix_sdk::ClientBuilder) -> matrix_sdk::ClientBuilder,
) -> Test {
    setup_shared_history_accepting(bob_builder_fn, user_id!("@alice:localhost")).await
}

/// Changed for Dirac: as `setup_shared_history`, with the homeserver saying
/// after Bob's join that the invite it replaced was sent by `inviter`.
async fn setup_shared_history_accepting(
    bob_builder_fn: impl FnOnce(matrix_sdk::ClientBuilder) -> matrix_sdk::ClientBuilder,
    inviter: &UserId,
) -> Test {
    let room_id = room_id!("!test:localhost");
    let mxid = mxc_uri!("mxc://localhost/12345");

    let alice_user_id = user_id!("@alice:localhost");
    let alice_device_id = device_id!("ALICEDEVICE");
    let bob_user_id = user_id!("@bob:localhost");
    let bob_device_id = device_id!("BOBDEVICE");

    let matrix_mock_server = MatrixMockServer::new().await;
    matrix_mock_server.mock_crypto_endpoints_preset().await;
    matrix_mock_server.mock_invite_user_by_id().ok().mock_once().mount().await;

    let encryption_settings =
        EncryptionSettings { auto_enable_cross_signing: true, ..Default::default() };

    let alice = matrix_mock_server
        .client_builder_for_crypto_end_to_end(alice_user_id, alice_device_id)
        .on_builder(|builder| {
            builder
                .with_enable_share_history_on_invite(true)
                .with_encryption_settings(encryption_settings)
        })
        .build()
        .await;

    let bob = matrix_mock_server
        .client_builder_for_crypto_end_to_end(bob_user_id, bob_device_id)
        .on_builder(|builder| {
            bob_builder_fn(builder)
                .with_enable_share_history_on_invite(true)
                .with_encryption_settings(encryption_settings)
        })
        .build()
        .await;

    matrix_mock_server.exchange_e2ee_identities(&alice, &bob).await;

    let event_factory = EventFactory::new().room(room_id).sender(alice_user_id);
    let alice_member_event = event_factory.member(alice_user_id).into_raw();

    matrix_mock_server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(event_factory.create(alice_user_id, RoomVersionId::V1))
                    .add_state_event(event_factory.room_encryption())
                    .add_state_event(
                        event_factory.room_history_visibility(HistoryVisibility::Shared),
                    ),
            );
        })
        .await;

    let room =
        alice.get_room(room_id).expect("Alice should have access to the room now that we synced");

    let event_id = event_id!("$some_id");
    let (event_receiver, mock) =
        matrix_mock_server.mock_room_send().ok_with_capture(event_id, alice_user_id);

    mock.mock_once().named("send").mount().await;

    matrix_mock_server
        .mock_get_members()
        .ok(vec![alice_member_event.clone()])
        .mock_once()
        .mount()
        .await;

    let event_id = room
        .send(RoomMessageEventContent::text_plain("It's a secret to everybody"))
        .await
        .expect("We should be able to send an initial message")
        .response
        .event_id;

    matrix_mock_server
        .mock_authenticated_media_config()
        .ok_default()
        .mock_once()
        .named("media_config")
        .mount()
        .await;

    let (receiver, upload_mock) = matrix_mock_server.mock_upload().ok_with_capture(mxid);
    upload_mock.mock_once().mount().await;

    let (_guard, bundle_info) = matrix_mock_server.mock_capture_put_to_device(alice_user_id).await;

    // Changed for Dirac: the client asks the homeserver whether Bob is still
    // invited right before it sends him the bundle.
    let members = members_as_the_homeserver_has_them(&matrix_mock_server, "$bob-invite").await;
    room.invite_user_by_id(bob_user_id).await.expect("We should be able to invite Bob");
    let bundle = receiver.await.expect("We should have received a bundle now.");
    drop(members);

    let bob_member_event = event_factory.member(alice_user_id).invited(bob_user_id);

    matrix_mock_server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder.add_invited_room(
                InvitedRoomBuilder::new(room_id)
                    .add_state_event(alice_member_event.cast())
                    .add_state_event(bob_member_event)
                    .add_state_event(
                        event_factory.room_history_visibility(HistoryVisibility::Shared),
                    ),
            );
        })
        .await;

    let bob_room = bob.get_room(room_id).expect("Bob should have access to the invited room");

    matrix_mock_server.mock_room_join(room_id).ok().mock_once().named("join").mount().await;
    // Changed for Dirac: after the join, Bob's client asks the homeserver
    // which invite the join replaced, and who sent it.
    join_replacing_invite(&matrix_mock_server, room_id, bob_user_id, "$bob-invite", inviter).await;
    bob_room.join().await.expect("Bob should be able to join the room");

    let details = bob
        .get_pending_key_bundle_details_for_room(room_id)
        .await
        .expect("Bob should be able to get the pending key bundle details for the room")
        .expect("We should have stored invite acceptance details");

    assert_eq!(details.inviter, inviter, "We should have recorded who invited us");

    let bundle_info = bundle_info.await;

    Test { matrix_mock_server, alice, bob, bob_room, event_id, bundle, bundle_info, event_receiver }
}

#[async_test]
async fn test_shared_history_out_of_order() {
    let room_id = room_id!("!test:localhost");
    let alice_user_id = user_id!("@alice:localhost");
    let alice_device_id = device_id!("ALICEDEVICE");

    let Test {
        matrix_mock_server,
        bob,
        bob_room,
        event_id,
        bundle,
        bundle_info,
        event_receiver,
        ..
    } = setup_shared_history(|builder| builder).await;

    let mut bundle_stream = bob
        .encryption()
        .historic_room_key_stream()
        .await
        .expect("We should be able to get the bundle stream");

    matrix_mock_server
        .mock_authed_media_download()
        .expect_any_access_token()
        .ok_bytes(bundle)
        .mock_once()
        .named("media_download")
        .mount()
        .await;

    let mut room_key_stream = bob
        .encryption()
        .room_keys_received_stream()
        .await
        .expect("We should be able to listen to received room keys");

    matrix_mock_server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder.add_to_device_event(
                bundle_info
                    .deserialize_as()
                    .expect("We should be able to deserialize the bundle info"),
            );
        })
        .await;

    let bundle_notification = bundle_stream
        .next()
        .now_or_never()
        .flatten()
        .expect("We should have been notiifed about the received bundle");

    assert_eq!(bundle_notification.sender, alice_user_id);
    assert_eq!(bundle_notification.room_id, room_id);

    assert_next_matches_with_timeout!(room_key_stream, 30_000, Ok(room_key_infos) => assert_eq!(room_key_infos.len(), 1));

    let event = event_receiver.await.expect("We should have received Alice's event");

    matrix_mock_server
        .mock_room_event()
        .expect_any_access_token()
        .room(room_id)
        .match_event_id()
        .ok(TimelineEvent::from_utd(
            event,
            UnableToDecryptInfo { session_id: None, reason: UnableToDecryptReason::Unknown },
        ))
        .mock_once()
        .mount()
        .await;

    let event = bob_room
        .event(&event_id, None)
        .await
        .expect("Bob should be able to fetch the event Alice has sent");

    let encryption_info = event.encryption_info().expect("Event did not have encryption info");

    // Check Bob stored information about the key forwarder.
    let forwarder_info = encryption_info.forwarder.as_ref().unwrap();
    assert_eq!(forwarder_info.user_id, alice_user_id);
    assert_eq!(forwarder_info.device_id, alice_device_id);

    assert_decrypted_message_eq!(
        event,
        "It's a secret to everybody",
        "The decrypted event should match the message Alice has sent"
    );
}

/// Changed for Dirac: a bundle that arrives while the homeserver is asked
/// whether Bob's join stands waits for the answer: taken if it says joined,
/// never if it says Bob is not in the room.
#[async_test]
async fn test_shared_history_waits_while_the_join_is_in_doubt() {
    use matrix_sdk::RoomState;
    use matrix_sdk_base::{RequestedRequiredStates, ServerMembership};
    use ruma::api::client::sync::sync_events::msc4186 as http;

    for joined in [true, false] {
        let Test { matrix_mock_server, bob, bob_room, bundle, bundle_info, .. } =
            setup_shared_history(|builder| builder).await;

        // A sliding sync response put together before the join brings the
        // invitation again: the join is in doubt.
        let mut room = http::response::Room::new();
        room.invite_state = Some(vec![
            Raw::new(&serde_json::json!({
                "type": "m.room.member", "sender": "@alice:localhost",
                "state_key": "@bob:localhost", "content": { "membership": "invite" },
            }))
            .unwrap()
            .cast_unchecked(),
        ]);
        let mut response = http::Response::new("1".to_owned());
        response.rooms.insert(bob_room.room_id().to_owned(), room);
        bob.process_sliding_sync_test_helper(&response, &RequestedRequiredStates::default())
            .await
            .unwrap();
        assert_eq!(bob_room.state(), RoomState::Joined);
        assert!(bob_room.membership_doubt().is_some());

        matrix_mock_server
            .mock_authed_media_download()
            .expect_any_access_token()
            .ok_bytes(bundle)
            .named("media_download")
            .mount()
            .await;
        let mut room_key_stream = bob
            .encryption()
            .room_keys_received_stream()
            .await
            .expect("We should be able to listen to received room keys");

        // The bundle comes while the homeserver is asked: it waits.
        matrix_mock_server
            .mock_sync()
            .ok_and_run(&bob, |builder| {
                builder.add_to_device_event(
                    bundle_info
                        .deserialize_as()
                        .expect("We should be able to deserialize the bundle info"),
                );
            })
            .await;
        assert!(
            timeout(Duration::from_millis(500), room_key_stream.next()).await.is_err(),
            "no key is taken while the join is in doubt"
        );

        let ticket = bob.own_membership_ticket();
        let said =
            if joined { ServerMembership::Joined(None) } else { ServerMembership::Left(None) };
        assert!(bob_room.settle_own_membership(ticket, said, || true).await.unwrap());
        if joined {
            assert_next_matches_with_timeout!(room_key_stream, 30_000, Ok(room_key_infos) => assert_eq!(room_key_infos.len(), 1));
        } else {
            assert!(
                timeout(Duration::from_millis(500), room_key_stream.next()).await.is_err(),
                "no key is taken once the homeserver says Bob is not in the room"
            );
        }
    }
}

#[cfg(feature = "sqlite")]
#[async_test]
async fn test_shared_history_crash_before_import() {
    let room_id = room_id!("!test:localhost");
    let alice_user_id = user_id!("@alice:localhost");
    let alice_device_id = device_id!("ALICEDEVICE");
    let bob_user_id = user_id!("@bob:localhost");
    let bob_device_id = device_id!("BOBDEVICE");

    // Use a common store path for Bob so we can persist invite acceptance
    // details over the crash.
    let bob_sqlite_path = tempdir().unwrap();
    let encryption_settings =
        EncryptionSettings { auto_enable_cross_signing: true, ..Default::default() };

    let Test {
        matrix_mock_server, alice, bob, event_id, bundle, bundle_info, event_receiver, ..
    } = setup_shared_history(|builder| builder.sqlite_store(bob_sqlite_path.path(), None)).await;

    // Changed for Dirac: the restarted client imports the bundle on its own as
    // it starts. The bundle takes a while to come, so that the test looks at
    // the pending details and listens for the keys before that is done.
    matrix_mock_server
        .mock_authed_media_download()
        .expect_any_access_token()
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_raw(bundle, "application/octet-stream")
                .set_delay(Duration::from_secs(3)),
        )
        .mock_once()
        .named("media_download")
        .mount()
        .await;

    let mut bundle_stream = bob
        .encryption()
        .historic_room_key_stream()
        .await
        .expect("We should be able to get the bundle stream");

    // Abort the bundle receiver, so we can properly test the crash recovery
    // mechanism.
    bob.abort_bundle_receiver_task();

    // Bob now receives the bundle info ...
    matrix_mock_server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder.add_to_device_event(
                bundle_info
                    .deserialize_as()
                    .expect("We should be able to deserialize the bundle info"),
            );
        })
        .await;

    let bundle_notification = bundle_stream
        .next()
        .now_or_never()
        .flatten()
        .expect("We should have been notified about the received bundle");

    assert_eq!(bundle_notification.sender, alice_user_id);
    assert_eq!(bundle_notification.room_id, room_id);

    // .. but crashes before they finish importing the bundle.
    drop(bob);

    // Bob restarts their client.
    let bob_restarted = matrix_mock_server
        .client_builder_for_crypto_end_to_end(bob_user_id, bob_device_id)
        .on_builder(|builder| {
            builder
                .sqlite_store(bob_sqlite_path.path(), None)
                .with_enable_share_history_on_invite(true)
                .with_encryption_settings(encryption_settings)
        })
        .build()
        .await;

    // Bob's restarted client should be able to access the persisted pending key
    // bundle details.
    let details = bob_restarted
        .get_pending_key_bundle_details_for_room(room_id)
        .await
        .expect("Bob should be able to get the pending key bundle details for the room")
        .expect("We should have stored invite acceptance details");

    assert_eq!(
        details.inviter,
        alice.user_id().unwrap(),
        "The persisted pending key bundle details should be identical"
    );

    // Bob's restarted client should successfully import the room keys.
    let mut room_key_stream = bob_restarted
        .encryption()
        .room_keys_received_stream()
        .await
        .expect("We should be able to listen to received room keys");

    assert_next_matches_with_timeout!(room_key_stream, 30_000, Ok(room_key_infos) => assert_eq!(room_key_infos.len(), 1));

    let event = event_receiver.await.expect("We should have received Alice's event");

    matrix_mock_server
        .mock_room_event()
        .expect_any_access_token()
        .room(room_id)
        .match_event_id()
        .ok(TimelineEvent::from_utd(
            event,
            UnableToDecryptInfo { session_id: None, reason: UnableToDecryptReason::Unknown },
        ))
        .mock_once()
        .mount()
        .await;

    let event = bob_restarted
        .get_room(room_id)
        .expect("Bob should have access to the room after restart")
        .event(&event_id, None)
        .await
        .expect("Bob should be able to fetch the event Alice has sent");

    let encryption_info = event.encryption_info().expect("Event did not have encryption info");

    // Check Bob stored information about the key forwarder.
    let forwarder_info = encryption_info.forwarder.as_ref().unwrap();
    assert_eq!(forwarder_info.user_id, alice_user_id);
    assert_eq!(forwarder_info.device_id, alice_device_id);

    assert_decrypted_message_eq!(
        event,
        "It's a secret to everybody",
        "The decrypted event should match the message Alice has sent"
    );

    // The pending details are cleared by the background import task after the
    // room keys are received, so it may take some time to clear the bundle
    // details.
    timeout(Duration::from_secs(30), async {
        while bob_restarted
            .get_pending_key_bundle_details_for_room(room_id)
            .await
            .expect("Bob should be able to get the pending key bundle details for the room")
            .is_some()
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Bob should have cleared the pending key bundle details for the room");
}

/// Verifies that the Megolm session is rotated when a member leave is delivered
/// only as a state snapshot inside a gappy (limited) sync, not as an explicit
/// timeline event.
#[async_test]
async fn test_room_key_rotation_on_gappy_sync_v3() {
    let room_id = room_id!("!test:localhost");

    let alice_id = user_id!("@alice:localhost");
    let bob_id = user_id!("@bob:localhost");

    let matrix_mock_server = MatrixMockServer::new().await;
    matrix_mock_server.mock_crypto_endpoints_preset().await;

    let encryption_settings =
        EncryptionSettings { auto_enable_cross_signing: true, ..Default::default() };

    let alice = matrix_mock_server
        .client_builder_for_crypto_end_to_end(alice_id, device_id!("BOBDEVICE"))
        .on_builder(|builder| builder.with_encryption_settings(encryption_settings))
        .build()
        .await;

    let alice_factory = EventFactory::new().room(room_id).sender(alice_id);
    let bob_factory = EventFactory::new().room(room_id).sender(bob_id);

    // Alice and Bob are in a room. Since this is the first sync, Alice should
    // load the member list.
    matrix_mock_server
        .mock_get_members()
        .ok(vec![alice_factory.member(alice_id).into_raw()])
        .mock_once()
        .named("members_post_bob")
        .mount()
        .await;
    matrix_mock_server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(alice_factory.create(alice_id, RoomVersionId::V1))
                    .add_state_event(alice_factory.room_encryption())
                    .add_state_event(alice_factory.member(alice_id))
                    .add_state_event(alice_factory.member(bob_id)),
            );
        })
        .await;

    let alice_room = alice.get_room(room_id).expect("Alice should have access to the room");

    // Alice sends M1.
    let event_id_1 = event_id!("$m1");
    let (m1_receiver, m1_mock) =
        matrix_mock_server.mock_room_send().ok_with_capture(event_id_1, alice_id);
    m1_mock.mock_once().named("send_m1").mount().await;

    alice_room
        .send(RoomMessageEventContent::text_plain("Before"))
        .await
        .expect("Alice should be able to send M1");

    let m1_event = m1_receiver.await.expect("M1 should have been captured by the mock");
    let m1_session_id = megolm_session_id(&m1_event);

    // Bob leaves, but we get a gappy sync. Alice should fully reload the room
    // member list.
    //
    // (Note: any update to the membership, even a Join, will trigger a reload
    // of the room member list and discard the session.)
    matrix_mock_server
        .mock_get_members()
        .ok(vec![alice_factory.member(alice_id).into_raw()])
        .mock_once()
        .named("members_post_bob")
        .mount()
        .await;
    matrix_mock_server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .set_timeline_limited()
                    .set_timeline_prev_batch("gap_token".to_owned())
                    // Event only appears in state, not the timeline
                    .add_state_event(bob_factory.member(bob_id).membership(MembershipState::Leave)),
            );
        })
        .await;

    // Alice sends M2, which should use a new session.
    let event_id_2 = event_id!("$m2");
    let (m2_receiver, m2_mock) =
        matrix_mock_server.mock_room_send().ok_with_capture(event_id_2, alice_id);
    m2_mock.mock_once().named("send_m2").mount().await;

    alice_room
        .send(RoomMessageEventContent::text_plain("After"))
        .await
        .expect("Alice should be able to send M2");

    let m2_event = m2_receiver.await.expect("M2 should have been captured by the mock");
    let m2_session_id = megolm_session_id(&m2_event);

    assert_ne!(m1_session_id, m2_session_id, "Session was not rotated");
}

/// Extract the Megolm `session_id` from a captured `m.room.encrypted` event.
fn megolm_session_id(raw: &Raw<AnySyncTimelineEvent>) -> String {
    let content: serde_json::Value = raw
        .get_field("content")
        .expect("`content` field should be deserializable")
        .expect("`content` field should be present in a room-send event");

    content["session_id"]
        .as_str()
        .expect("Encrypted event content should have `session_id` field")
        .to_owned()
}

// Changed for Dirac: who invited us is asked from the homeserver after the
// join, so it is known also when the inviter's member event is not in the
// invite.
#[async_test]
async fn test_join_remembers_an_inviter_whose_member_event_is_missing() {
    let room_id = room_id!("!quiet:localhost");
    let alice_user_id = user_id!("@alice:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let bob = server
        .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBDEVICE"))
        .on_builder(|builder| builder.with_enable_share_history_on_invite(true))
        .build()
        .await;

    // The invite carries Bob's own member event only.
    let f = EventFactory::new().room(room_id).sender(alice_user_id);
    server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder.add_invited_room(
                InvitedRoomBuilder::new(room_id)
                    .add_state_event(f.member(alice_user_id).invited(bob_user_id)),
            );
        })
        .await;

    server.mock_room_join(room_id).ok().mock_once().mount().await;
    join_replacing_invite(&server, room_id, bob_user_id, "$bob-invite", alice_user_id).await;
    bob.get_room(room_id).unwrap().join().await.expect("Bob should be able to join");

    let details = bob
        .get_pending_key_bundle_details_for_room(room_id)
        .await
        .unwrap()
        .expect("the accepted invite should be remembered");
    assert_eq!(details.inviter, alice_user_id);
}

// Changed for Dirac: the invite a join accepts is the one the homeserver
// says it replaced. Alice's invite seen before the join was replaced by
// Oskar's: Oskar is recorded, and Alice's bundle is not imported.
#[async_test]
async fn test_join_accepting_a_replacement_invite_takes_only_the_replacer_bundle() {
    let room_id = room_id!("!test:localhost");
    let oskar_user_id = user_id!("@oskar:localhost");

    let Test { matrix_mock_server, bob, bundle, bundle_info, .. } =
        setup_shared_history_accepting(|builder| builder, oskar_user_id).await;

    matrix_mock_server
        .mock_authed_media_download()
        .expect_any_access_token()
        .ok_bytes(bundle)
        .mount()
        .await;
    let mut room_key_stream = bob
        .encryption()
        .room_keys_received_stream()
        .await
        .expect("We should be able to listen to received room keys");

    // Alice's bundle arrives: it is not from whoever sent the accepted invite.
    matrix_mock_server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder.add_to_device_event(
                bundle_info
                    .deserialize_as()
                    .expect("We should be able to deserialize the bundle info"),
            );
        })
        .await;

    assert!(
        timeout(Duration::from_millis(500), room_key_stream.next()).await.is_err(),
        "no key of Alice's bundle should have been imported"
    );
    let details = bob
        .get_pending_key_bundle_details_for_room(room_id)
        .await
        .unwrap()
        .expect("the accepted invite should still wait for its bundle");
    assert_eq!(details.inviter, oskar_user_id);
}

// Changed for Dirac: a join of a room this client is in already accepts no
// invite: the homeserver is not even asked, and nothing is recorded.
#[async_test]
async fn test_a_join_of_a_joined_room_accepts_no_invite() {
    let room_id = room_id!("!joined:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let bob = server
        .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBDEVICE"))
        .on_builder(|builder| builder.with_enable_share_history_on_invite(true))
        .build()
        .await;
    let f = EventFactory::new().room(room_id).sender(bob_user_id);
    server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id).add_state_event(f.member(bob_user_id)),
            );
        })
        .await;

    server.mock_room_join(room_id).ok().mock_once().mount().await;
    let _not_asked = server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*")
        .expect_any_access_token()
        .respond_with_code_and_json(200, serde_json::json!({}))
        .never()
        .mount_as_scoped()
        .await;
    bob.join_room_by_id(room_id).await.expect("Bob should be able to join again");

    let details = bob.get_pending_key_bundle_details_for_room(room_id).await.unwrap();
    assert!(details.is_none(), "no invite should be accepted: {details:?}");
}

// Changed for Dirac: the accepted invite is dated by the join the homeserver
// names, not by the call: a join of a room that this client still takes for
// an invite, while the account joined it two days ago, finds that old join
// and opens no new window for a bundle.
#[async_test]
async fn test_a_repeated_join_keeps_the_time_of_the_first() {
    let room_id = room_id!("!stale:localhost");
    let alice_user_id = user_id!("@alice:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let bob = server
        .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBDEVICE"))
        .on_builder(|builder| builder.with_enable_share_history_on_invite(true))
        .build()
        .await;
    let f = EventFactory::new().room(room_id).sender(alice_user_id);
    server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder.add_invited_room(
                InvitedRoomBuilder::new(room_id)
                    .add_state_event(f.member(alice_user_id).invited(bob_user_id)),
            );
        })
        .await;

    let two_days_ago = now_ms() - 2 * 24 * 60 * 60 * 1000;
    server.mock_room_join(room_id).ok().mock_once().mount().await;
    join_at_replacing_invite(
        &server,
        room_id,
        bob_user_id,
        "$bob-invite",
        alice_user_id,
        two_days_ago,
    )
    .await;
    bob.get_room(room_id).unwrap().join().await.expect("Bob should be able to join");

    let details = bob.get_pending_key_bundle_details_for_room(room_id).await.unwrap();
    assert!(
        details
            .as_ref()
            .is_none_or(|details| u64::from(details.invite_accepted_at.get()) == two_days_ago),
        "the window should be the first join's: {details:?}"
    );
}

// Changed for Dirac: an invite the homeserver proves after the join counts
// also when this client never saw it: the join was the first it heard of
// the room.
#[async_test]
async fn test_a_join_before_the_invite_synced_remembers_the_proven_invite() {
    let room_id = room_id!("!unseen:localhost");
    let alice_user_id = user_id!("@alice:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let bob = server
        .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBDEVICE"))
        .on_builder(|builder| builder.with_enable_share_history_on_invite(true))
        .build()
        .await;
    assert!(bob.get_room(room_id).is_none());

    server.mock_room_join(room_id).ok().mock_once().mount().await;
    join_replacing_invite(&server, room_id, bob_user_id, "$bob-invite", alice_user_id).await;
    bob.join_room_by_id(room_id).await.expect("Bob should be able to join");

    let details = bob
        .get_pending_key_bundle_details_for_room(room_id)
        .await
        .unwrap()
        .expect("the proven invite should be remembered");
    assert_eq!(details.inviter, alice_user_id);
}

// Changed for Dirac: a homeserver that does not say which invite the join
// replaced leaves nothing to import from: no inviter is guessed.
#[async_test]
async fn test_join_without_the_homeserver_naming_the_invite_records_no_inviter() {
    let room_id = room_id!("!quiet:localhost");
    let alice_user_id = user_id!("@alice:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let bob = server
        .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBDEVICE"))
        .on_builder(|builder| builder.with_enable_share_history_on_invite(true))
        .build()
        .await;

    let f = EventFactory::new().room(room_id).sender(alice_user_id);
    server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder.add_invited_room(
                InvitedRoomBuilder::new(room_id)
                    .add_state_event(f.member(alice_user_id))
                    .add_state_event(f.member(alice_user_id).invited(bob_user_id)),
            );
        })
        .await;

    server.mock_room_join(room_id).ok().mock_once().mount().await;
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*bob.*")
        .expect_any_access_token()
        .respond_with(as_asked(member_event(
            "@bob:localhost",
            "@bob:localhost",
            "join",
            "$bob-join",
        )))
        .mount()
        .await;
    bob.get_room(room_id).unwrap().join().await.expect("Bob should be able to join");

    let details = bob.get_pending_key_bundle_details_for_room(room_id).await.unwrap();
    assert!(details.is_none(), "no inviter should be recorded: {details:?}");
}

// Changed for Dirac: an answer about the own member event that is a content,
// as from a homeserver that answers with the content alone, does not pass
// for a whole event whatever it holds: the member list's whole event says
// which invite the join replaced.
#[async_test]
async fn test_join_reads_the_member_list_when_the_answer_is_a_content() {
    let room_id = room_id!("!quiet:localhost");
    let alice_user_id = user_id!("@alice:localhost");
    let mallory_user_id = user_id!("@mallory:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let bob = server
        .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBDEVICE"))
        .on_builder(|builder| builder.with_enable_share_history_on_invite(true))
        .build()
        .await;

    let f = EventFactory::new().room(room_id).sender(alice_user_id);
    server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder.add_invited_room(
                InvitedRoomBuilder::new(room_id)
                    .add_state_event(f.member(alice_user_id).invited(bob_user_id)),
            );
        })
        .await;

    server.mock_room_join(room_id).ok().mock_once().mount().await;
    // A content that carries fields of an event, naming Mallory's invite.
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*bob.*")
        .expect_any_access_token()
        .respond_with_code_and_json(
            200,
            serde_json::json!({
                "membership": "join",
                "type": "m.room.member",
                "state_key": "@bob:localhost",
                "event_id": "$looks-like-an-event",
                "content": { "membership": "join" },
                "unsigned": { "replaces_state": "$mallory-invite" },
            }),
        )
        .mount()
        .await;
    let mut join = member_event("@bob:localhost", "@bob:localhost", "join", "$the-join");
    join["origin_server_ts"] = now_ms().into();
    join["unsigned"] = serde_json::json!({ "replaces_state": "$bob-invite" });
    server.mock_get_members().ok(vec![Raw::new(&join).unwrap().cast_unchecked()]).mount().await;
    for (inviter, invite) in [(alice_user_id, "$bob-invite"), (mallory_user_id, "$mallory-invite")]
    {
        let invite = EventFactory::new()
            .room(room_id)
            .sender(inviter)
            .member(inviter)
            .invited(bob_user_id)
            .event_id(OwnedEventId::try_from(invite).unwrap())
            .into_event();
        server
            .mock_room_event()
            .expect_any_access_token()
            .room(room_id)
            .match_event_id()
            .ok(invite)
            .mount()
            .await;
    }
    bob.get_room(room_id).unwrap().join().await.expect("Bob should be able to join");

    let details = bob
        .get_pending_key_bundle_details_for_room(room_id)
        .await
        .unwrap()
        .expect("the accepted invite should be remembered");
    assert_eq!(details.inviter, alice_user_id);
}

// Changed for Dirac: the join waits for the homeserver's word on the invite
// it accepted, but not for long: a homeserver that keeps failing to answer
// is asked a few times, and the join completes without an inviter.
#[async_test]
async fn test_join_does_not_wait_long_on_a_failing_answer_about_the_invite() {
    let room_id = room_id!("!failing:localhost");
    let alice_user_id = user_id!("@alice:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    // A client that tries a failing request again without end, as the
    // default configuration does.
    let bob = server
        .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBDEVICE"))
        .on_builder(|builder| {
            builder
                .with_enable_share_history_on_invite(true)
                .request_config(matrix_sdk::config::RequestConfig::new())
        })
        .build()
        .await;

    let f = EventFactory::new().room(room_id).sender(alice_user_id);
    server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder.add_invited_room(
                InvitedRoomBuilder::new(room_id)
                    .add_state_event(f.member(alice_user_id))
                    .add_state_event(f.member(alice_user_id).invited(bob_user_id)),
            );
        })
        .await;

    server.mock_room_join(room_id).ok().mock_once().mount().await;
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*bob.*")
        .expect_any_access_token()
        .respond_with_code_and_json(
            500,
            serde_json::json!({ "errcode": "M_UNKNOWN", "error": "try again later" }),
        )
        .mount()
        .await;
    timeout(Duration::from_secs(60), bob.get_room(room_id).unwrap().join())
        .await
        .expect("the join should not wait for an answer that never comes")
        .expect("Bob should be able to join");

    let details = bob.get_pending_key_bundle_details_for_room(room_id).await.unwrap();
    assert!(details.is_none(), "no inviter should be recorded: {details:?}");
}

// Changed for Dirac: a join by alias that lands in another room than the one
// the alias pointed at keeps nothing of the first room's invite.
#[async_test]
async fn test_join_by_alias_into_another_room_keeps_no_inviter() {
    let room_a = room_id!("!first:localhost");
    let room_b = room_id!("!second:localhost");
    let alias = ruma::room_alias_id!("#moving:localhost");
    let alice_user_id = user_id!("@alice:localhost");
    let eve_user_id = user_id!("@eve:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let bob = server
        .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBDEVICE"))
        .on_builder(|builder| builder.with_enable_share_history_on_invite(true))
        .build()
        .await;

    // Alice invited Bob to the first room, Eve to the second.
    let fa = EventFactory::new().room(room_a).sender(alice_user_id);
    let fb = EventFactory::new().room(room_b).sender(eve_user_id);
    server
        .mock_sync()
        .ok_and_run(&bob, |builder| {
            builder
                .add_invited_room(
                    InvitedRoomBuilder::new(room_a)
                        .add_state_event(fa.member(alice_user_id))
                        .add_state_event(fa.member(alice_user_id).invited(bob_user_id)),
                )
                .add_invited_room(
                    InvitedRoomBuilder::new(room_b)
                        .add_state_event(fb.member(eve_user_id))
                        .add_state_event(fb.member(eve_user_id).invited(bob_user_id)),
                );
        })
        .await;

    // The alias points at the first room when asked, and the join by alias
    // lands in the second.
    server
        .mock_room_directory_resolve_alias()
        .ok(room_a.as_str(), vec!["localhost".to_owned()])
        .mock_once()
        .mount()
        .await;
    server.mock_room_join_by_id_or_alias(alias).ok(room_b).mock_once().mount().await;

    let room = bob.join_room_by_id_or_alias(alias.into(), &[]).await.unwrap();
    assert_eq!(room.room_id(), room_b);

    let details = bob.get_pending_key_bundle_details_for_room(room_b).await.unwrap();
    assert!(
        details.as_ref().is_none_or(|d| d.inviter != alice_user_id),
        "the second room must not be taken as an invite from Alice: {details:?}"
    );
}

/// Changed for Dirac: Alice in an encrypted room with shared history and one
/// message in it, Bob known to her, sharing history on invite.
async fn alice_room_with_history() -> (MatrixMockServer, Client, matrix_sdk::Room) {
    alice_room(true).await
}

/// Changed for Dirac: as `alice_room_with_history`, where Alice sent a
/// message before inviting only when `with_message` is set.
async fn alice_room(with_message: bool) -> (MatrixMockServer, Client, matrix_sdk::Room) {
    let room_id = room_id!("!history:localhost");
    let alice_user_id = user_id!("@alice:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let encryption_settings =
        EncryptionSettings { auto_enable_cross_signing: true, ..Default::default() };
    let alice = server
        .client_builder_for_crypto_end_to_end(alice_user_id, device_id!("ALICEDEVICE"))
        .on_builder(|builder| {
            builder
                .with_enable_share_history_on_invite(true)
                .with_encryption_settings(encryption_settings)
        })
        .build()
        .await;
    let bob = server
        .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBDEVICE"))
        .on_builder(|builder| builder.with_encryption_settings(encryption_settings))
        .build()
        .await;
    server.exchange_e2ee_identities(&alice, &bob).await;

    let f = EventFactory::new().room(room_id).sender(alice_user_id);
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(f.create(alice_user_id, RoomVersionId::V1))
                    .add_state_event(f.room_encryption())
                    .add_state_event(f.room_history_visibility(HistoryVisibility::Shared)),
            );
        })
        .await;
    let room = alice.get_room(room_id).unwrap();

    if with_message {
        server.mock_room_send().ok(event_id!("$earlier")).mock_once().mount().await;
        server
            .mock_get_members()
            .ok(vec![f.member(alice_user_id).into_raw()])
            .mock_once()
            .mount()
            .await;
        room.send(RoomMessageEventContent::text_plain("Before Bob")).await.unwrap();
    }

    server.mock_authenticated_media_config().ok_default().mount().await;
    server.mock_upload().ok(mxc_uri!("mxc://localhost/bundle")).mount().await;

    (server, alice, room)
}

// Changed for Dirac: the key of the history bundle goes out only once the
// homeserver took the invite.
#[async_test]
async fn test_refused_invite_sends_no_history_key() {
    let (server, _alice, room) = alice_room_with_history().await;

    server
        .mock_invite_user_by_id()
        .respond_with_code_and_json(
            403,
            serde_json::json!({ "errcode": "M_FORBIDDEN", "error": "No" }),
        )
        .mock_once()
        .mount()
        .await;
    let _no_key =
        server.mock_send_to_device().expect_any_access_token().ok().never().mount_as_scoped().await;

    let error = room.invite_user_by_id(user_id!("@bob:localhost")).await.unwrap_err();
    assert!(
        !matches!(error, matrix_sdk::Error::InvitedWithoutHistory(_)),
        "a refused invite is not an invite: {error:?}"
    );
}

/// Changed for Dirac: the time now, in milliseconds since the epoch.
fn now_ms() -> u64 {
    ruma::MilliSecondsSinceUnixEpoch::now().get().into()
}

/// Changed for Dirac: a member event of `user` in the history room, as the
/// homeserver answers it when asked for the whole event.
fn member_event(user: &str, sender: &str, membership: &str, event_id: &str) -> serde_json::Value {
    serde_json::json!({
        "type": "m.room.member",
        "room_id": "!history:localhost",
        "state_key": user,
        "sender": sender,
        "event_id": event_id,
        "origin_server_ts": 1,
        "content": { "membership": membership },
    })
}

/// Changed for Dirac: answers a request for a member event as a homeserver
/// does: with the whole `event` when asked for the event format, with its
/// content otherwise.
fn as_asked(event: serde_json::Value) -> impl wiremock::Respond {
    move |request: &wiremock::Request| {
        let whole =
            request.url.query_pairs().any(|(name, value)| name == "format" && value == "event");
        wiremock::ResponseTemplate::new(200).set_body_json(if whole {
            event.clone()
        } else {
            event["content"].clone()
        })
    }
}

/// Changed for Dirac: the homeserver's answers about Alice, who is in the
/// room, and about Bob, invited by `invite`, while the guards are kept.
async fn members_as_the_homeserver_has_them(
    server: &MatrixMockServer,
    invite: &str,
) -> [wiremock::MockGuard; 2] {
    [
        alice_in_the_room(server).await,
        server
            .mock_get_room_state_event(&StateEventType::RoomMember, ".*bob.*")
            .expect_any_access_token()
            .respond_with(as_asked(member_event(
                "@bob:localhost",
                "@alice:localhost",
                "invite",
                invite,
            )))
            .mount_as_scoped()
            .await,
    ]
}

/// Changed for Dirac: the homeserver says Alice is in the room, while the
/// guard is kept.
async fn alice_in_the_room(server: &MatrixMockServer) -> wiremock::MockGuard {
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*alice.*")
        .expect_any_access_token()
        .respond_with(as_asked(member_event(
            "@alice:localhost",
            "@alice:localhost",
            "join",
            "$alice-join",
        )))
        .mount_as_scoped()
        .await
}

/// Changed for Dirac: the homeserver's answers after `user` joined: their
/// member event, which replaced the invite `invite`, and that invite, sent
/// by `inviter`.
async fn join_replacing_invite(
    server: &MatrixMockServer,
    room_id: &RoomId,
    user: &UserId,
    invite: &str,
    inviter: &UserId,
) {
    join_at_replacing_invite(server, room_id, user, invite, inviter, now_ms()).await;
}

/// Changed for Dirac: as `join_replacing_invite`, for a join at `joined_at`
/// (milliseconds since the epoch).
async fn join_at_replacing_invite(
    server: &MatrixMockServer,
    room_id: &RoomId,
    user: &UserId,
    invite: &str,
    inviter: &UserId,
    joined_at: u64,
) {
    let mut join = member_event(user.as_str(), user.as_str(), "join", "$the-join");
    join["origin_server_ts"] = joined_at.into();
    join["unsigned"] = serde_json::json!({ "replaces_state": invite });
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, format!(".*{}.*", user.localpart()))
        .expect_any_access_token()
        .respond_with(as_asked(join))
        .mount()
        .await;
    let invite = EventFactory::new()
        .room(room_id)
        .sender(inviter)
        .member(inviter)
        .invited(user)
        .event_id(OwnedEventId::try_from(invite).unwrap())
        .into_event();
    server
        .mock_room_event()
        .expect_any_access_token()
        .room(room_id)
        .match_event_id()
        .ok(invite)
        .mount()
        .await;
}

/// Changed for Dirac: a verification request to someone who left the direct
/// chat invites them again without the room's history, which nobody asked to
/// share. An invite the user makes there does share it.
#[async_test]
async fn test_an_invite_for_a_verification_request_shares_no_history() {
    let (server, alice, room) = alice_room_with_history().await;
    let alice_user_id = user_id!("@alice:localhost");
    let bob_user_id = user_id!("@bob:localhost");
    let f = EventFactory::new().room(room.room_id()).sender(alice_user_id);

    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_global_account_data(f.direct().add_user(bob_user_id, room.room_id()));
        })
        .await;
    server.mock_invite_user_by_id().ok().expect(2).mount().await;
    server
        .mock_get_members()
        .ok(vec![
            f.member(alice_user_id).into_raw(),
            f.member(alice_user_id).invited(bob_user_id).into_raw(),
        ])
        .mount()
        .await;
    server.mock_send_to_device().expect_any_access_token().ok().mount().await;
    server.mock_room_send().ok(event_id!("$request")).mock_once().mount().await;
    let _members = members_as_the_homeserver_has_them(&server, "$bob-invite").await;
    let bundles = async || {
        let requests = server.server().received_requests().await.unwrap();
        requests.iter().filter(|r| r.url.path().contains("/media/v3/upload")).count()
    };

    let bob = alice.encryption().get_user_identity(bob_user_id).await.unwrap().unwrap();
    bob.request_verification().await.unwrap();
    assert_eq!(bundles().await, 0, "the room's history was shared");

    room.invite_user_by_id(bob_user_id).await.unwrap();
    assert_eq!(bundles().await, 1);
}

// Changed for Dirac: an invite whose history could not be delivered stands,
// says so, and the history can be shared again while the homeserver says
// the user is invited; nothing binds it to one attempt.
#[async_test]
async fn test_invite_without_delivered_history_stands_and_can_be_shared_again() {
    let (server, alice, room) = alice_room_with_history().await;
    let alice_user_id = user_id!("@alice:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    server.mock_invite_user_by_id().ok().mock_once().mount().await;
    let _members = members_as_the_homeserver_has_them(&server, "$bob-invite").await;
    server.mock_send_to_device().expect_any_access_token().error500().mock_once().mount().await;

    let error = room.invite_user_sharing_history(bob_user_id, None).await.unwrap_err();
    assert!(
        matches!(error, matrix_sdk::Error::InvitedWithoutHistory(_)),
        "the invite went through, its history did not: {error:?}"
    );

    // Bob is invited now, as the homeserver says, while this client has not
    // heard of the invite yet; sharing again sends the bundle to his device.
    let f = EventFactory::new().room(room.room_id()).sender(alice_user_id);
    server.mock_get_members().ok(vec![f.member(alice_user_id).into_raw()]).mount().await;
    let (first, sent) = server.mock_capture_put_to_device(alice_user_id).await;
    let devices = room.share_history_with(bob_user_id).await.expect("sharing again should work");
    assert_eq!(devices, 1);
    timeout(Duration::from_secs(30), sent).await.expect("the bundle should have been sent");
    drop(first);

    // Sharing once more sends it once more.
    let (_guard, sent) = server.mock_capture_put_to_device(alice_user_id).await;
    assert_eq!(room.share_history_with(bob_user_id).await.expect("and again"), 1);
    timeout(Duration::from_secs(30), sent).await.expect("the bundle should have been sent again");
    drop(alice);
}

// Changed for Dirac: an invite withdrawn, rejected or replaced between the
// invite and the moment the keys would leave gets none: the homeserver is
// asked right before.
#[async_test]
async fn test_history_is_not_sent_once_the_invite_is_gone() {
    let (server, _alice, room) = alice_room_with_history().await;
    let bob_user_id = user_id!("@bob:localhost");

    server.mock_invite_user_by_id().ok().mock_once().mount().await;
    let _alice_in = alice_in_the_room(&server).await;
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*bob.*")
        .expect_any_access_token()
        .respond_with(as_asked(member_event(
            "@bob:localhost",
            "@alice:localhost",
            "leave",
            "$bob-withdrawn",
        )))
        .mount()
        .await;
    let _no_key =
        server.mock_send_to_device().expect_any_access_token().ok().never().mount_as_scoped().await;

    let error = room.invite_user_sharing_history(bob_user_id, None).await.unwrap_err();
    assert_matches::assert_matches!(
        error,
        matrix_sdk::Error::InvitedWithoutHistory(inner)
            if matches!(*inner, matrix_sdk::Error::HistoryRecipientNotInRoom)
    );
}

// Changed for Dirac: whether someone may get the keys is read from the top
// of their member event's content. A content that holds fields of an event,
// as a homeserver that answers with the content alone gives it, does not
// pass for one: Bob has left, whatever his content carries inside it.
#[async_test]
async fn test_a_member_content_that_looks_like_an_event_is_read_as_content() {
    let (server, _alice, room) = alice_room_with_history().await;
    let bob_user_id = user_id!("@bob:localhost");

    let _alice_in = alice_in_the_room(&server).await;
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*bob.*")
        .expect_any_access_token()
        .respond_with_code_and_json(
            200,
            serde_json::json!({
                "membership": "leave",
                "type": "m.room.member",
                "state_key": "@bob:localhost",
                "event_id": "$looks-like-an-event",
                "content": { "membership": "invite" },
            }),
        )
        .mount()
        .await;
    let _no_key =
        server.mock_send_to_device().expect_any_access_token().ok().never().mount_as_scoped().await;

    let error = room.share_history_with(bob_user_id).await.unwrap_err();
    assert!(matches!(error, matrix_sdk::Error::HistoryRecipientNotInRoom), "{error:?}");
}

// Changed for Dirac: the first share binds to no invite. Bob's invite was
// replaced by Oskar's before the client asked: Bob is invited, so the keys
// go. Once Alice has left, as the homeserver says, nothing is shared.
#[async_test]
async fn test_sharing_needs_the_user_invited_or_in_and_the_account_in_the_room() {
    let (server, _alice, room) = alice_room_with_history().await;
    let alice_user_id = user_id!("@alice:localhost");
    let bob_user_id = user_id!("@bob:localhost");

    server.mock_invite_user_by_id().ok().mock_once().mount().await;
    let alice_in = alice_in_the_room(&server).await;
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*bob.*")
        .expect_any_access_token()
        .respond_with(as_asked(member_event(
            "@bob:localhost",
            "@oskar:localhost",
            "invite",
            "$oskar-invite",
        )))
        .mount()
        .await;
    let (_guard, sent) = server.mock_capture_put_to_device(alice_user_id).await;
    let history = room
        .invite_user_sharing_history(bob_user_id, None)
        .await
        .expect("the invite and its history should go");
    assert_eq!(history, matrix_sdk::InviteHistory::Sent(1));
    timeout(Duration::from_secs(30), sent).await.expect("the bundle should have been sent");

    // Alice has left, as the homeserver says: nothing is shared.
    drop(alice_in);
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*alice.*")
        .expect_any_access_token()
        .respond_with(as_asked(member_event(
            "@alice:localhost",
            "@alice:localhost",
            "leave",
            "$alice-left",
        )))
        .mount()
        .await;
    let _no_key =
        server.mock_send_to_device().expect_any_access_token().ok().never().mount_as_scoped().await;
    let error = room.share_history_with(bob_user_id).await.unwrap_err();
    assert!(
        matches!(error, matrix_sdk::Error::HistoryNotShared(HistoryNotShared::NotInRoom)),
        "{error:?}"
    );
}

// Changed for Dirac: an invitee none of whose devices can receive the keys
// gets the invite, and the error says why the history did not go with it.
#[async_test]
async fn test_invite_of_someone_without_devices_says_no_device_could_receive() {
    let (server, _alice, room) = alice_room_with_history().await;
    let carol_user_id = user_id!("@carol:localhost");

    server.mock_invite_user_by_id().ok().mock_once().mount().await;
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*carol.*")
        .expect_any_access_token()
        .respond_with(as_asked(member_event(
            "@carol:localhost",
            "@alice:localhost",
            "invite",
            "$carol-invite",
        )))
        .mount()
        .await;
    let _no_key =
        server.mock_send_to_device().expect_any_access_token().ok().never().mount_as_scoped().await;

    let error = room.invite_user_sharing_history(carol_user_id, None).await.unwrap_err();
    assert_matches::assert_matches!(
        error,
        matrix_sdk::Error::InvitedWithoutHistory(inner)
            if matches!(*inner, matrix_sdk::Error::HistoryNotShared(HistoryNotShared::NoDevices))
    );
}

// Changed for Dirac: the plain invite answers that the invite went through
// when the homeserver took it, even when the history could not go with it:
// a caller that knows nothing of the history does not try the invite again.
#[async_test]
async fn test_the_plain_invite_succeeds_once_the_invite_is_taken() {
    let (server, _alice, room) = alice_room_with_history().await;
    let carol_user_id = user_id!("@carol:localhost");

    server.mock_invite_user_by_id().ok().mock_once().mount().await;
    let _alice_in = alice_in_the_room(&server).await;
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*carol.*")
        .expect_any_access_token()
        .respond_with(as_asked(member_event(
            "@carol:localhost",
            "@alice:localhost",
            "invite",
            "$carol-invite",
        )))
        .mount()
        .await;

    room.invite_user_by_id(carol_user_id).await.expect("the invite went through");
}

// Changed for Dirac: the history that cannot even be prepared keeps no one
// out: the invite goes, and the error says the history did not.
#[async_test]
async fn test_an_invite_goes_when_its_history_cannot_be_prepared() {
    let (server, _alice, room) = alice_room_with_history().await;
    let bob_user_id = user_id!("@bob:localhost");

    server.mock_upload().error500().with_priority(1).mount().await;
    server.mock_invite_user_by_id().ok().expect(1).mount().await;
    let _no_key =
        server.mock_send_to_device().expect_any_access_token().ok().never().mount_as_scoped().await;

    let error = room.invite_user_sharing_history(bob_user_id, None).await.unwrap_err();
    assert!(matches!(error, matrix_sdk::Error::InvitedWithoutHistory(_)), "{error:?}");
}

// Changed for Dirac: an invite into a room this device holds no keys of
// stands and says that there were none to share; nothing is sent.
#[async_test]
async fn test_invite_without_keys_says_there_were_none() {
    let (server, _alice, room) = alice_room(false).await;
    let bob_user_id = user_id!("@bob:localhost");

    server.mock_invite_user_by_id().ok().mock_once().mount().await;
    let _no_key =
        server.mock_send_to_device().expect_any_access_token().ok().never().mount_as_scoped().await;

    let history = room.invite_user_sharing_history(bob_user_id, None).await.unwrap();
    assert_eq!(history, matrix_sdk::InviteHistory::NotShared(HistoryNotShared::NoKeys));
}

// Changed for Dirac: the history stays here while the invitee has another
// identity than the one that was verified, also when that is only learned as
// it is about to go; the invite itself goes. Once the verification is given
// up it can be shared.
#[async_test]
async fn test_the_history_waits_for_someone_whose_verified_identity_was_replaced() {
    for known_before in [false, true] {
        let (server, alice, room) = alice_room_with_history().await;
        let bob_user_id = user_id!("@bob:localhost");
        let bob = async || {
            let bob = alice.encryption().request_user_identity(bob_user_id).await.unwrap();
            bob.expect("Bob should have an identity")
        };
        bob().await.verify().await.unwrap();
        assert!(bob().await.is_verified());

        // Bob sets up everything anew.
        let settings = EncryptionSettings { auto_enable_cross_signing: true, ..Default::default() };
        let anew = server
            .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBANEW"))
            .on_builder(|builder| builder.with_encryption_settings(settings))
            .build()
            .await;
        anew.encryption().bootstrap_cross_signing(None).await.unwrap();
        server.mock_sync().ok_and_run(&anew, |_| {}).await;
        if known_before {
            assert!(bob().await.was_replaced_after_verification());
        }

        server.mock_invite_user_by_id().ok().mock_once().mount().await;
        let _members = members_as_the_homeserver_has_them(&server, "$bob-invite").await;
        let held = |error: &matrix_sdk::Error| {
            matches!(error, matrix_sdk::Error::HistoryNotShared(HistoryNotShared::IdentityReplaced))
        };
        {
            let _no_key = server
                .mock_send_to_device()
                .expect_any_access_token()
                .ok()
                .never()
                .mount_as_scoped()
                .await;
            let error = room.invite_user_sharing_history(bob_user_id, None).await.unwrap_err();
            assert_matches::assert_matches!(
                error,
                matrix_sdk::Error::InvitedWithoutHistory(inner) if held(&inner)
            );
            let error = room.share_history_with(bob_user_id).await.unwrap_err();
            assert!(held(&error), "{error:?}");
        }

        bob().await.withdraw_verification().await.unwrap();
        server.mock_send_to_device().expect_any_access_token().ok().mount().await;
        assert!(room.share_history_with(bob_user_id).await.unwrap() >= 1);
    }
}

// Changed for Dirac: nothing is held for somebody whose verified identity was
// replaced where the room's history is not for new members anyway.
#[async_test]
async fn test_a_history_nobody_new_may_read_waits_for_nobody() {
    let (server, alice, room) = alice_room_with_history().await;
    let bob_user_id = user_id!("@bob:localhost");
    let bob = alice.encryption().request_user_identity(bob_user_id).await.unwrap().unwrap();
    bob.verify().await.unwrap();
    alice.encryption().request_user_identity(bob_user_id).await.unwrap();
    let settings = EncryptionSettings { auto_enable_cross_signing: true, ..Default::default() };
    let anew = server
        .client_builder_for_crypto_end_to_end(bob_user_id, device_id!("BOBANEW"))
        .on_builder(|builder| builder.with_encryption_settings(settings))
        .build()
        .await;
    anew.encryption().bootstrap_cross_signing(None).await.unwrap();
    server.mock_sync().ok_and_run(&anew, |_| {}).await;
    let bob = alice.encryption().request_user_identity(bob_user_id).await.unwrap().unwrap();
    assert!(bob.was_replaced_after_verification());

    let f = EventFactory::new().room(room.room_id()).sender(user_id!("@alice:localhost"));
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room.room_id())
                    .add_state_event(f.room_history_visibility(HistoryVisibility::Joined)),
            );
        })
        .await;
    server.mock_invite_user_by_id().ok().mock_once().mount().await;
    assert_eq!(
        room.invite_user_sharing_history(bob_user_id, None).await.unwrap(),
        matrix_sdk::InviteHistory::NotShared(HistoryNotShared::NotVisible)
    );
}

// Changed for Dirac: a device takes a room's history for a day after it
// joined. Later nothing is sent, also where the user's member event is newer
// than their join, as it changes their name.
#[async_test]
async fn test_history_is_not_sent_long_after_the_user_joined() {
    const HOUR: u64 = 60 * 60 * 1000;
    let bob_user_id = user_id!("@bob:localhost");
    for (joined, renamed, goes) in [(2, None, true), (25, None, false), (25, Some(1), false)] {
        let (server, _alice, room) = alice_room_with_history().await;
        let _alice_in = alice_in_the_room(&server).await;
        let ago = |hours: u64| serde_json::Value::from(now_ms() - hours * HOUR);
        let mut join = member_event("@bob:localhost", "@bob:localhost", "join", "$the-join");
        join["origin_server_ts"] = ago(joined);
        let now = match renamed {
            None => join,
            Some(renamed) => {
                server
                    .mock_room_event()
                    .expect_any_access_token()
                    .room(room.room_id())
                    .match_event_id()
                    .ok(TimelineEvent::from_plaintext(Raw::new(&join).unwrap().cast_unchecked()))
                    .mount()
                    .await;
                let mut name = member_event("@bob:localhost", "@bob:localhost", "join", "$renamed");
                name["origin_server_ts"] = ago(renamed);
                name["unsigned"] = serde_json::json!({ "replaces_state": "$the-join" });
                name
            }
        };
        server
            .mock_get_room_state_event(&StateEventType::RoomMember, ".*bob.*")
            .expect_any_access_token()
            .respond_with(as_asked(now))
            .mount()
            .await;
        server
            .mock_send_to_device()
            .expect_any_access_token()
            .ok()
            .expect(u64::from(goes))
            .mount()
            .await;
        let shared = room.share_history_with(bob_user_id).await;
        if goes {
            assert_eq!(shared.unwrap(), 1);
        } else {
            assert_matches::assert_matches!(
                shared.unwrap_err(),
                matrix_sdk::Error::HistoryNotShared(HistoryNotShared::JoinedLongAgo)
            );
        }
        let requests = server.server().received_requests().await.unwrap();
        let uploads = requests.iter().filter(|r| r.url.path().contains("/media/v3/upload"));
        assert_eq!(uploads.count(), usize::from(goes), "uploaded for nobody");
    }
}
