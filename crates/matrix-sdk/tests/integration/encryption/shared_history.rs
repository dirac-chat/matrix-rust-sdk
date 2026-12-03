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
    OwnedEventId, RoomVersionId, device_id, event_id,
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
    bob_room.join().await.expect("Bob should be able to join the room");

    let details = bob
        .get_pending_key_bundle_details_for_room(room_id)
        .await
        .expect("Bob should be able to get the pending key bundle details for the room")
        .expect("We should have stored invite acceptance details");

    assert_eq!(
        details.inviter,
        alice.user_id().unwrap(),
        "We should have recorded that Alice has invited us"
    );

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

    assert_next_matches_with_timeout!(room_key_stream, 1000, Ok(room_key_infos) => assert_eq!(room_key_infos.len(), 1));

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

    matrix_mock_server
        .mock_authed_media_download()
        .expect_any_access_token()
        .ok_bytes(bundle)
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

    assert_next_matches_with_timeout!(room_key_stream, 1000, Ok(room_key_infos) => assert_eq!(room_key_infos.len(), 1));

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
    timeout(Duration::from_secs(5), async {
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

// Changed for Dirac: who invited us is taken from our own invite event, so
// it is known also when the inviter's member event is not in the invite.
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
    bob.get_room(room_id).unwrap().join().await.expect("Bob should be able to join");

    let details = bob
        .get_pending_key_bundle_details_for_room(room_id)
        .await
        .unwrap()
        .expect("the accepted invite should be remembered");
    assert_eq!(details.inviter, alice_user_id);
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
            .respond_with_code_and_json(
                200,
                member_event("@bob:localhost", "@alice:localhost", "invite", invite),
            )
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
        .respond_with_code_and_json(
            200,
            member_event("@alice:localhost", "@alice:localhost", "join", "$alice-join"),
        )
        .mount_as_scoped()
        .await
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

    let error = room.invite_user_by_id(bob_user_id).await.unwrap_err();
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
    timeout(Duration::from_secs(5), sent).await.expect("the bundle should have been sent");
    drop(first);

    // Sharing once more sends it once more.
    let (_guard, sent) = server.mock_capture_put_to_device(alice_user_id).await;
    assert_eq!(room.share_history_with(bob_user_id).await.expect("and again"), 1);
    timeout(Duration::from_secs(5), sent).await.expect("the bundle should have been sent again");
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
        .respond_with_code_and_json(
            200,
            member_event("@bob:localhost", "@alice:localhost", "leave", "$bob-withdrawn"),
        )
        .mount()
        .await;
    let _no_key =
        server.mock_send_to_device().expect_any_access_token().ok().never().mount_as_scoped().await;

    let error = room.invite_user_by_id(bob_user_id).await.unwrap_err();
    assert_matches::assert_matches!(
        error,
        matrix_sdk::Error::InvitedWithoutHistory(inner)
            if matches!(*inner, matrix_sdk::Error::HistoryRecipientNotInRoom)
    );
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
        .respond_with_code_and_json(
            200,
            member_event("@bob:localhost", "@oskar:localhost", "invite", "$oskar-invite"),
        )
        .mount()
        .await;
    let (_guard, sent) = server.mock_capture_put_to_device(alice_user_id).await;
    let history = room
        .invite_user_sharing_history(bob_user_id, None)
        .await
        .expect("the invite and its history should go");
    assert_eq!(history, matrix_sdk::InviteHistory::Sent(1));
    timeout(Duration::from_secs(5), sent).await.expect("the bundle should have been sent");

    // Alice has left, as the homeserver says: nothing is shared.
    drop(alice_in);
    server
        .mock_get_room_state_event(&StateEventType::RoomMember, ".*alice.*")
        .expect_any_access_token()
        .respond_with_code_and_json(
            200,
            member_event("@alice:localhost", "@alice:localhost", "leave", "$alice-left"),
        )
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
        .respond_with_code_and_json(
            200,
            member_event("@carol:localhost", "@alice:localhost", "invite", "$carol-invite"),
        )
        .mount()
        .await;
    let _no_key =
        server.mock_send_to_device().expect_any_access_token().ok().never().mount_as_scoped().await;

    let error = room.invite_user_by_id(carol_user_id).await.unwrap_err();
    assert_matches::assert_matches!(
        error,
        matrix_sdk::Error::InvitedWithoutHistory(inner)
            if matches!(*inner, matrix_sdk::Error::HistoryNotShared(HistoryNotShared::NoDevices))
    );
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
