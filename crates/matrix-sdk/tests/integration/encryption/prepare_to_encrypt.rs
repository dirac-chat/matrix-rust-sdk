// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

//! Getting a room ready for encryption before the first message is sent.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::Duration,
};

use matrix_sdk::{Client, Room, test_utils::mocks::MatrixMockServer};
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{
    OwnedDeviceId, OwnedUserId, RoomId, UserId, device_id,
    events::room::message::RoomMessageEventContent, owned_device_id, room_id, user_id,
};
use serde_json::{Value, json};
use wiremock::{
    Mock, Request, ResponseTemplate,
    matchers::{method, path_regex},
};

/// The devices each room key share went to, one set per request.
type Shares = Arc<Mutex<Vec<BTreeSet<(OwnedUserId, OwnedDeviceId)>>>>;

/// Answers every to-device message carrying a room key, and records which
/// devices it was for. Answered with `status` while `failing` holds a
/// count above zero, which each answer lowers.
async fn record_shares(server: &MatrixMockServer, failing: Arc<Mutex<usize>>) -> Shares {
    let shares = Shares::default();
    let recorded = shares.clone();
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/.*/sendToDevice/m.room.encrypted/.*"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let devices = body["messages"]
                .as_object()
                .unwrap()
                .iter()
                .flat_map(|(user, devices)| {
                    devices.as_object().unwrap().keys().map(move |device| {
                        (
                            UserId::parse(user.as_str()).unwrap(),
                            OwnedDeviceId::from(device.as_str()),
                        )
                    })
                })
                .collect();
            recorded.lock().unwrap().push(devices);
            let mut failing = failing.lock().unwrap();
            if *failing > 0 {
                *failing -= 1;
                return ResponseTemplate::new(500)
                    .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "test" }));
            }
            ResponseTemplate::new(200).set_body_json(json!({}))
        })
        .mount(server.server())
        .await;
    shares
}

/// Alice and Bob, each with one device, in an encrypted room whose members
/// the homeserver answers with `members`.
async fn encrypted_room(
    server: &MatrixMockServer,
    room_id: &RoomId,
    members: &[&UserId],
) -> (Client, Client, Room) {
    server.mock_crypto_endpoints_preset().await;
    let alice_id = user_id!("@alice:localhost");
    let bob_id = user_id!("@bob:localhost");
    let alice = server
        .client_builder_for_crypto_end_to_end(alice_id, device_id!("ALICEDEVICE"))
        .build()
        .await;
    let bob =
        server.client_builder_for_crypto_end_to_end(bob_id, device_id!("BOBDEVICE")).build().await;
    server.exchange_e2ee_identities(&alice, &bob).await;

    let f = EventFactory::new().room(room_id);
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            let mut room = JoinedRoomBuilder::new(room_id);
            for member in members {
                room = room.add_state_event(f.member(*member).sender(*member));
            }
            builder.add_joined_room(room.add_state_event(f.room_encryption().sender(alice_id)));
        })
        .await;
    server
        .mock_get_members()
        .expect_any_access_token()
        .ok(members.iter().map(|member| f.member(*member).sender(*member).into_raw()).collect())
        .mount()
        .await;
    let room = alice.get_room(room_id).expect("Alice should know the room");
    (alice, bob, room)
}

/// Mocks the room's send endpoint for encrypted events, and returns what was
/// sent there.
async fn record_messages(server: &MatrixMockServer) -> Arc<Mutex<Vec<Value>>> {
    let messages = Arc::new(Mutex::new(Vec::new()));
    let recorded = messages.clone();
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/.*/rooms/.*/send/m.room.encrypted/.*"))
        .respond_with(move |request: &Request| {
            recorded.lock().unwrap().push(request.body_json::<Value>().unwrap());
            ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$message" }))
        })
        .mount(server.server())
        .await;
    messages
}

fn devices(pairs: &[(&UserId, &str)]) -> BTreeSet<(OwnedUserId, OwnedDeviceId)> {
    pairs.iter().map(|(user, device)| ((*user).to_owned(), OwnedDeviceId::from(*device))).collect()
}

/// Preparing a room shares its key with every member's device once, so that
/// the message sent next goes out without sharing anything first, with that
/// same key.
#[async_test]
async fn test_prepare_to_encrypt_shares_the_room_key_before_the_message() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (_alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    // Preparing shares the room key with Bob's device, and preparing again
    // shares nothing more.
    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert!(room.prepare_to_encrypt().await.expect("preparing again should do nothing"));
    assert_eq!(*shares.lock().unwrap(), vec![devices(&[(bob_id, "BOBDEVICE")])]);

    // The message then goes out without any key sharing before it.
    room.send(RoomMessageEventContent::text_plain("the hall is open"))
        .await
        .expect("the message should be sent");
    assert_eq!(shares.lock().unwrap().len(), 1, "nothing is shared for the message");
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// In a room that is not known to be encrypted, preparing does nothing at
/// all: it asks the homeserver nothing and shares nothing.
#[async_test]
async fn test_prepare_to_encrypt_does_nothing_in_an_unencrypted_room() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;

    let alice_id = user_id!("@alice:localhost");
    let alice = server
        .client_builder_for_crypto_end_to_end(alice_id, device_id!("ALICEDEVICE"))
        .build()
        .await;

    let room_id = room_id!("!lobby:localhost");
    let f = EventFactory::new().room(room_id);
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(f.member(alice_id).sender(alice_id))
                    .add_state_event(f.room_name("Lobby").sender(alice_id)),
            );
        })
        .await;
    let room = alice.get_room(room_id).expect("Alice should know the room");

    server.mock_room_state_encryption().expect_any_access_token().plain().never().mount().await;
    server.mock_get_members().expect_any_access_token().ok(vec![]).never().mount().await;
    server.mock_send_to_device().expect_any_access_token().ok().never().mount().await;

    assert!(!room.prepare_to_encrypt().await.expect("preparing should succeed"));
}

/// A device that appears between the preparation and the message gets the
/// room key with the message, and only it: the others had it already.
#[async_test]
async fn test_a_device_that_appears_after_preparing_gets_the_key() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert_eq!(*shares.lock().unwrap(), vec![devices(&[(bob_id, "BOBDEVICE")])]);

    assert!(room.encryption_ready_unchanged().await);
    let _second = server
        .set_up_new_device_for_encryption(&bob, &owned_device_id!("BOBPHONE"), vec![&alice])
        .await;
    assert!(!room.encryption_ready_unchanged().await, "Bob's devices changed");

    room.send(RoomMessageEventContent::text_plain("welcome, phone"))
        .await
        .expect("the message should be sent");
    assert_eq!(
        *shares.lock().unwrap(),
        vec![devices(&[(bob_id, "BOBDEVICE")]), devices(&[(bob_id, "BOBPHONE")])],
        "the new device gets the room key, with no new key for the others"
    );
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// A member who leaves between the preparation and the message does not get
/// the key of the message: it is a new one, given to those still there.
#[async_test]
async fn test_a_member_who_left_after_preparing_does_not_get_the_key() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    let carl_id = carl.user_id().unwrap().to_owned();
    let carl_device = carl.device_id().unwrap().to_owned();
    let f = EventFactory::new().room(room_id);
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(f.member(carl_id.clone()).sender(&*carl_id)),
            );
        })
        .await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert_eq!(
        *shares.lock().unwrap(),
        vec![devices(&[(bob_id, "BOBDEVICE"), (&carl_id, carl_device.as_str())])]
    );

    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(f.member(carl_id.clone()).sender(&*carl_id).leave()),
            );
        })
        .await;
    assert!(!room.encryption_ready_unchanged().await, "the members changed");

    room.send(RoomMessageEventContent::text_plain("just us now"))
        .await
        .expect("the message should be sent");
    let shares = shares.lock().unwrap().clone();
    assert_eq!(shares.len(), 2, "{shares:?}");
    assert_eq!(shares[1], devices(&[(bob_id, "BOBDEVICE")]), "a new key, not for Carl");
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// A preparation whose key share fails does not fail the message: its send
/// shares a key itself.
#[async_test]
async fn test_a_failed_preparation_does_not_fail_the_message() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (_alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let failing = Arc::new(Mutex::new(1));
    let shares = record_shares(&server, failing).await;
    let messages = record_messages(&server).await;

    room.prepare_to_encrypt().await.expect_err("the share fails");
    room.send(RoomMessageEventContent::text_plain("second try"))
        .await
        .expect("the message should be sent");
    assert_eq!(
        *shares.lock().unwrap(),
        vec![devices(&[(bob_id, "BOBDEVICE")]), devices(&[(bob_id, "BOBDEVICE")])]
    );
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// A message sent while a preparation still runs waits for it, then checks
/// the room for itself: a device that appeared meanwhile gets the key, and
/// those the preparation gave it to get nothing again.
#[async_test]
async fn test_a_message_sent_during_a_preparation_checks_for_itself() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = Shares::default();
    let recorded = shares.clone();
    let first = Arc::new(Mutex::new(true));
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/.*/sendToDevice/m.room.encrypted/.*"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let devices = body["messages"]
                .as_object()
                .unwrap()
                .iter()
                .flat_map(|(user, devices)| {
                    devices.as_object().unwrap().keys().map(move |device| {
                        (
                            UserId::parse(user.as_str()).unwrap(),
                            OwnedDeviceId::from(device.as_str()),
                        )
                    })
                })
                .collect();
            recorded.lock().unwrap().push(devices);
            // The preparation's share takes its time.
            let delay = if std::mem::take(&mut *first.lock().unwrap()) { 1000 } else { 0 };
            ResponseTemplate::new(200)
                .set_body_json(json!({}))
                .set_delay(Duration::from_millis(delay))
        })
        .mount(server.server())
        .await;
    let messages = record_messages(&server).await;

    let preparing = {
        let room = room.clone();
        tokio::spawn(async move { room.prepare_to_encrypt().await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(shares.lock().unwrap().len(), 1, "the preparation's share is under way");
    let _second = server
        .set_up_new_device_for_encryption(&bob, &owned_device_id!("BOBPHONE"), vec![&alice])
        .await;
    room.send(RoomMessageEventContent::text_plain("right away"))
        .await
        .expect("the message should be sent");
    assert!(preparing.await.unwrap().expect("the preparation should succeed"));
    assert_eq!(
        *shares.lock().unwrap(),
        vec![devices(&[(bob_id, "BOBDEVICE")]), devices(&[(bob_id, "BOBPHONE")])]
    );
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// Opening a room reloads its members. A reload that finds the same members
/// keeps the room key the preparation shared, so the message after it
/// shares nothing; one that finds a member gone changes the key.
#[async_test]
async fn test_a_reload_of_the_same_members_keeps_the_key() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert_eq!(*shares.lock().unwrap(), vec![devices(&[(bob_id, "BOBDEVICE")])]);

    // A gap in the room's timeline: its members are loaded again before the
    // message, and they are the same.
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .set_timeline_limited()
                    .set_timeline_prev_batch("gap".to_owned()),
            );
        })
        .await;
    assert!(!room.are_members_synced());
    room.send(RoomMessageEventContent::text_plain("still us"))
        .await
        .expect("the message should be sent");
    assert!(room.are_members_synced());
    assert_eq!(shares.lock().unwrap().len(), 1, "the same key, shared with nobody again");
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// Learning the devices of the members, as the room's member list loads,
/// asks the homeserver for the keys of members whose devices are not known
/// and shares nothing; the preparation after it shares the key without
/// asking for those keys again.
#[async_test]
async fn test_querying_the_member_devices_shares_nothing() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let alice_id = user_id!("@alice:localhost");
    let bob_id = user_id!("@bob:localhost");
    let dan_id = user_id!("@dan:localhost");
    let alice = server
        .client_builder_for_crypto_end_to_end(alice_id, device_id!("ALICEDEVICE"))
        .build()
        .await;
    let bob =
        server.client_builder_for_crypto_end_to_end(bob_id, device_id!("BOBDEVICE")).build().await;
    server.exchange_e2ee_identities(&alice, &bob).await;
    // Dan's device has keys on the homeserver, and Alice has never seen it.
    let dan =
        server.client_builder_for_crypto_end_to_end(dan_id, device_id!("DANDEVICE")).build().await;
    server.mock_sync().ok_and_run(&dan, |_| {}).await;

    let room_id = room_id!("!hall:localhost");
    let f = EventFactory::new().room(room_id);
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(f.member(alice_id).sender(alice_id))
                    .add_state_event(f.member(bob_id).sender(bob_id))
                    .add_state_event(f.room_encryption().sender(alice_id)),
            );
        })
        .await;
    server
        .mock_get_members()
        .expect_any_access_token()
        .ok([alice_id, bob_id, dan_id]
            .iter()
            .map(|member| f.member(*member).sender(*member).into_raw())
            .collect())
        .mount()
        .await;
    let shares = record_shares(&server, Default::default()).await;
    let room = alice.get_room(room_id).expect("Alice should know the room");
    let dan_queries = || async {
        server
            .server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| {
                request.url.path().ends_with("/keys/query")
                    && String::from_utf8_lossy(&request.body).contains(dan_id.as_str())
            })
            .count()
    };

    room.sync_members().await.expect("the members should load");
    room.query_member_devices().await.expect("the devices should be learned");
    assert!(
        alice
            .encryption()
            .get_device(dan_id, device_id!("DANDEVICE"))
            .await
            .expect("the store should answer")
            .is_some(),
        "Dan's device is known"
    );
    let asked = dan_queries().await;
    assert!(asked >= 1, "Dan's keys were asked for");
    assert!(shares.lock().unwrap().is_empty(), "nothing is shared");

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert_eq!(dan_queries().await, asked, "Dan's keys are not asked for again");
    assert_eq!(
        *shares.lock().unwrap(),
        vec![devices(&[(bob_id, "BOBDEVICE"), (dan_id, "DANDEVICE")])]
    );
}

/// The requests the homeserver received to learn or reach the room's
/// devices: member lists, key queries and claims, and to-device messages.
async fn recipient_requests(server: &MatrixMockServer) -> Vec<String> {
    server
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| request.url.path().to_owned())
        .filter(|path| {
            path.ends_with("/members")
                || path.ends_with("/keys/query")
                || path.ends_with("/keys/claim")
                || path.contains("/sendToDevice/")
        })
        .collect()
}

/// When nothing changed since the preparation, the message uses what the
/// preparation found: it asks the homeserver nothing about the members or
/// their devices, and shares nothing.
#[async_test]
async fn test_a_message_after_preparing_asks_the_homeserver_nothing() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (_alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert!(room.encryption_ready_unchanged().await, "the message can go on the preparation");
    let before = recipient_requests(&server).await;

    room.send(RoomMessageEventContent::text_plain("first"))
        .await
        .expect("the message should be sent");
    room.send(RoomMessageEventContent::text_plain("second"))
        .await
        .expect("the message should be sent");
    assert_eq!(recipient_requests(&server).await, before, "nothing asked after the preparation");
    assert!(room.encryption_ready_unchanged().await);
    assert_eq!(*shares.lock().unwrap(), vec![devices(&[(bob_id, "BOBDEVICE")])]);
    assert_eq!(messages.lock().unwrap().len(), 2);
}

/// A device deleted between the preparation and the message does not get the
/// key of the message: its user's devices are asked for again, and a new key
/// goes to the devices still there.
#[async_test]
async fn test_a_device_deleted_after_preparing_does_not_get_the_key() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let _phone = server
        .set_up_new_device_for_encryption(&bob, &owned_device_id!("BOBPHONE"), vec![&alice])
        .await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert_eq!(
        *shares.lock().unwrap(),
        vec![devices(&[(bob_id, "BOBDEVICE"), (bob_id, "BOBPHONE")])]
    );

    server.delete_device_keys(bob_id, device_id!("BOBPHONE"));
    server.mock_sync().ok_and_run(&alice, |builder| {
        builder.add_change_device(bob_id);
    }).await;
    assert!(!room.encryption_ready_unchanged().await, "Bob's devices changed");

    room.send(RoomMessageEventContent::text_plain("phone gone"))
        .await
        .expect("the message should be sent");
    let shares = shares.lock().unwrap().clone();
    assert_eq!(shares.len(), 2, "{shares:?}");
    assert_eq!(shares[1], devices(&[(bob_id, "BOBDEVICE")]), "a new key, not for the phone");
    assert!(
        alice.encryption().get_device(bob_id, device_id!("BOBPHONE")).await.unwrap().is_none(),
        "the deleted device is forgotten"
    );
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// A member who joins between the preparation and the message gets the key
/// with the message, and nobody else is asked about again.
#[async_test]
async fn test_a_member_who_joined_after_preparing_gets_the_key() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    let carl_id = carl.user_id().unwrap().to_owned();
    let carl_device = carl.device_id().unwrap().to_owned();
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert_eq!(*shares.lock().unwrap(), vec![devices(&[(bob_id, "BOBDEVICE")])]);

    let f = EventFactory::new().room(room_id);
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(f.member(carl_id.clone()).sender(&*carl_id)),
            );
        })
        .await;
    assert!(!room.encryption_ready_unchanged().await, "the members changed");

    room.send(RoomMessageEventContent::text_plain("welcome, Carl"))
        .await
        .expect("the message should be sent");
    let shares = shares.lock().unwrap().clone();
    assert_eq!(shares.len(), 2, "{shares:?}");
    assert_eq!(shares[1], devices(&[(&carl_id, carl_device.as_str())]), "only Carl gets the key");
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// A sync with a gap after the preparation, which brings the members' and the
/// encryption events again and leaves the member list to be loaded again: the message loads it
/// again, finds the same members, and goes on what the preparation found,
/// asking nothing else and sharing nothing.
#[async_test]
async fn test_a_gap_that_finds_the_same_members_keeps_the_preparation() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert!(room.encryption_ready_unchanged().await);
    let before = recipient_requests(&server).await;

    let f = EventFactory::new().room(room_id);
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .set_timeline_limited()
                    .set_timeline_prev_batch("gap_token".to_owned())
                    .add_state_event(f.member(bob_id).sender(bob_id))
                    .add_state_event(f.member(alice_id).sender(alice_id))
                    .add_state_event(f.room_encryption().sender(alice_id)),
            );
        })
        .await;
    assert!(!room.are_members_synced(), "the gap leaves the member list to load again");
    assert!(!room.encryption_ready_unchanged().await, "not before the members are loaded again");
    room.sync_members().await.expect("the members should load again");
    assert!(
        room.encryption_ready_unchanged().await,
        "the same members, and the same encryption settings, change nothing"
    );

    room.send(RoomMessageEventContent::text_plain("still us"))
        .await
        .expect("the message should be sent");
    let after = recipient_requests(&server).await;
    assert_eq!(after.len(), before.len() + 1, "{after:?}");
    assert!(after.last().unwrap().ends_with("/members"), "only the member list again: {after:?}");
    assert_eq!(*shares.lock().unwrap(), vec![devices(&[(bob_id, "BOBDEVICE")])]);
    assert_eq!(messages.lock().unwrap().len(), 1);
    assert!(room.encryption_ready_unchanged().await);
}
