// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

//! Getting a room ready for encryption before the first message is sent.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use futures_util::StreamExt as _;
use matrix_sdk::{
    Client, Room, SlidingSync, SlidingSyncList, SlidingSyncMode, config::RequestConfig,
    send_queue::RoomSendQueueUpdate, test_utils::mocks::MatrixMockServer,
};
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{
    OwnedDeviceId, OwnedUserId, RoomId, UserId,
    api::client::sync::sync_events::msc4186::request::{E2EE, ListFilters},
    assign, device_id,
    events::{
        poll::unstable_response::UnstablePollResponseEventContent,
        room::{
            history_visibility::HistoryVisibility, member::MembershipState,
            message::RoomMessageEventContent,
        },
    },
    owned_device_id, owned_event_id, room_id, user_id,
};
use serde_json::{Value, json};
use wiremock::{
    Mock, Request, ResponseTemplate,
    matchers::{method, path_regex},
};

/// The devices each room key share went to, one set per request.
type Shares = Arc<Mutex<Vec<BTreeSet<(OwnedUserId, OwnedDeviceId)>>>>;

/// How long an answer is held back that something has to happen before:
/// more than that takes on a busy machine.
const HELD_BACK: Duration = Duration::from_secs(5);

/// Waits until the server was `asked`.
async fn until(asked: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(60), async {
        while !asked() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the request should reach the server");
}

/// Waits until the first room key share reached the server.
async fn first_share(shares: &Shares) {
    until(|| !shares.lock().unwrap().is_empty()).await;
}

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
    encrypted_room_asked_with(server, room_id, members, RequestConfig::new().disable_retry()).await
}

/// The same, with what Alice's requests do when they fail.
async fn encrypted_room_asked_with(
    server: &MatrixMockServer,
    room_id: &RoomId,
    members: &[&UserId],
    config: RequestConfig,
) -> (Client, Client, Room) {
    server.mock_crypto_endpoints_preset().await;
    let alice_id = user_id!("@alice:localhost");
    let bob_id = user_id!("@bob:localhost");
    let alice = server
        .client_builder_for_crypto_end_to_end(alice_id, device_id!("ALICEDEVICE"))
        .on_builder(|builder| builder.request_config(config))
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

/// Serves the room's full member list as `members` say (user, membership),
/// over what `encrypted_room` mounted, for as long as the guard lives.
async fn serve_members(
    server: &MatrixMockServer,
    members: &[(&UserId, &str)],
) -> wiremock::MockGuard {
    let chunk: Vec<Value> = members
        .iter()
        .enumerate()
        .map(|(n, (user, membership))| {
            json!({
                "type": "m.room.member",
                "room_id": "!hall:localhost",
                "state_key": user.as_str(),
                "sender": user.as_str(),
                "event_id": format!("$member{n}"),
                "origin_server_ts": 1,
                "content": { "membership": membership },
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "chunk": chunk })))
        .with_priority(1)
        .mount_as_scoped(server.server())
        .await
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
    let _roster =
        serve_members(&server, &[(alice_id, "join"), (bob_id, "join"), (&carl_id, "join")]).await;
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
            let first = std::mem::take(&mut *first.lock().unwrap());
            let delay = if first { HELD_BACK } else { Duration::ZERO };
            ResponseTemplate::new(200)
                .set_body_json(json!({}))
                .set_delay(delay)
        })
        .mount(server.server())
        .await;
    let messages = record_messages(&server).await;

    let preparing = {
        let room = room.clone();
        tokio::spawn(async move { room.prepare_to_encrypt().await })
    };
    first_share(&shares).await;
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

/// A member who joined, got the room's history and left while this client
/// missed the room's events (a sync with a gap) never gets a message sent
/// after: the list loaded after the gap shows only who is there at its end,
/// so the room key the preparation shared is not used again. The message
/// goes with a new key, to those still there.
#[async_test]
async fn test_a_member_hidden_in_a_gap_never_gets_the_next_message() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    let carl_id = carl.user_id().unwrap().to_owned();
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert_eq!(*shares.lock().unwrap(), vec![devices(&[(bob_id, "BOBDEVICE")])]);
    let prepared = alice
        .olm_machine_for_testing()
        .await
        .as_ref()
        .unwrap()
        .shared_room_key(room_id)
        .await
        .expect("a shared key");

    // Carl joins, gets the history and leaves during a gap: the sync after
    // it says nothing of him, and the full member list has him as left.
    let _roster = serve_members(
        &server,
        &[(alice_id, "join"), (bob_id, "join"), (&carl_id, "leave")],
    )
    .await;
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

    room.send(RoomMessageEventContent::text_plain("after the gap"))
        .await
        .expect("the message should be sent");
    let shares = shares.lock().unwrap().clone();
    assert_eq!(shares.len(), 2, "a new key after the gap: {shares:?}");
    assert_eq!(shares[1], devices(&[(bob_id, "BOBDEVICE")]), "only to those still there");
    let sent = messages.lock().unwrap()[0]["session_id"].as_str().unwrap().to_owned();
    assert_ne!(sent, prepared, "the key shared before the gap is not used again");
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

/// A room key the homeserver did not take is sent again, after the wait it
/// asked for, only if its recipients still are those of the room: not to a
/// device deleted meanwhile, which a new key is made without. While nothing
/// changed the same packet goes again, also when everything to the homeserver
/// had to wait.
#[async_test]
async fn test_a_room_key_sent_again_goes_to_who_may_have_it_then() {
    for (deleted, status, answer) in [
        (true, 429, json!({ "errcode": "M_LIMIT_EXCEEDED", "error": "", "retry_after_ms": 3000 })),
        (false, 503, json!({ "errcode": "M_UNKNOWN", "error": "", "retry_after_ms": 1000 })),
    ] {
        let server = MatrixMockServer::new().await;
        let room_id = room_id!("!hall:localhost");
        let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
        let config = RequestConfig::new().retry_limit(3);
        let (alice, bob, room) =
            encrypted_room_asked_with(&server, room_id, &[alice_id, bob_id], config).await;
        let _phone = server
            .set_up_new_device_for_encryption(&bob, &owned_device_id!("BOBPHONE"), vec![&alice])
            .await;
        let shares = record_shares(&server, Default::default()).await;
        let packets = Arc::new(Mutex::new(Vec::new()));
        let recorded = packets.clone();
        Mock::given(method("PUT"))
            .and(path_regex(r"^/_matrix/client/.*/sendToDevice/m.room.encrypted/.*"))
            .respond_with(move |request: &Request| {
                recorded.lock().unwrap().push(request.url.path().to_owned());
                ResponseTemplate::new(status).set_body_json(&answer)
            })
            .up_to_n_times(1)
            .with_priority(1)
            .mount(server.server())
            .await;

        let preparing = tokio::spawn({
            let room = room.clone();
            async move { room.prepare_to_encrypt().await }
        });
        until(|| !packets.lock().unwrap().is_empty()).await;
        if deleted {
            server.delete_device_keys(bob_id, device_id!("BOBPHONE"));
            server.mock_sync().ok_and_run(&alice, |builder| {
                builder.add_change_device(bob_id);
            }).await;
            alice.encryption().request_user_identity(bob_id).await.unwrap();
        }
        assert!(preparing.await.unwrap().expect("the room should get ready"));

        let shares = shares.lock().unwrap().clone();
        let mut expected = devices(&[(bob_id, "BOBDEVICE"), (bob_id, "BOBPHONE")]);
        if deleted {
            expected = devices(&[(bob_id, "BOBDEVICE")]);
        }
        assert_eq!(shares, vec![expected], "deleted: {deleted}");
        let first = packets.lock().unwrap()[0].clone();
        let same = server
            .server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == first)
            .count();
        assert_eq!(same, if deleted { 1 } else { 2 }, "the same packet, or another");
    }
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

/// A member list the homeserver put together before a sync brought a
/// member's leave does not bring the member back, and the next key does not
/// go to them: where the list and the newer sync disagree, the list is not
/// taken in.
#[async_test]
async fn test_a_member_list_older_than_a_leave_does_not_bring_the_member_back() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;
    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));

    // A reload of the list is asked for while Bob is still in the room...
    let chunk = json!({ "chunk": [
        { "type": "m.room.member", "room_id": room_id, "state_key": alice_id, "sender": alice_id,
          "event_id": "$a", "origin_server_ts": 1, "content": { "membership": "join" } },
        { "type": "m.room.member", "room_id": room_id, "state_key": bob_id, "sender": bob_id,
          "event_id": "$b", "origin_server_ts": 1, "content": { "membership": "join" } },
    ]});
    let asked = Arc::new(Mutex::new(false));
    let noted = asked.clone();
    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
        .respond_with(move |_: &Request| {
            *noted.lock().unwrap() = true;
            ResponseTemplate::new(200).set_body_json(&chunk).set_delay(HELD_BACK)
        })
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server.server())
        .await;
    room.mark_members_missing();
    let reload = {
        let room = room.clone();
        tokio::spawn(async move { room.sync_members().await })
    };
    until(|| *asked.lock().unwrap()).await;

    // ...and his leave comes by sync before its answer.
    let f = EventFactory::new().room(room_id);
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id).add_state_event(f.member(bob_id).leave()),
            );
        })
        .await;
    reload.await.unwrap().expect("the reload should end");

    let bob = room.get_member_no_sync(bob_id).await.unwrap().expect("Bob is known");
    assert_eq!(*bob.membership(), MembershipState::Leave, "the leave stays");
    assert!(!room.are_members_synced(), "the older list was not taken in");

    let _roster = serve_members(&server, &[(alice_id, "join"), (bob_id, "leave")]).await;
    let before = shares.lock().unwrap().len();
    room.send(RoomMessageEventContent::text_plain("Bob is gone"))
        .await
        .expect("the message should be sent");
    assert!(
        !shares.lock().unwrap()[before..].iter().any(|share| share.iter().any(|(u, _)| u == bob_id)),
        "no key for Bob after his leave"
    );
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// A user the store has as joined, whom the full member list does not name
/// at all, is no member: the key does not go to them.
#[async_test]
async fn test_a_user_the_full_member_list_does_not_name_gets_no_key() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    let carl_id = carl.user_id().unwrap().to_owned();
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
    let _roster = serve_members(&server, &[(alice_id, "join"), (bob_id, "join")]).await;
    let shares = record_shares(&server, Default::default()).await;

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert_eq!(*shares.lock().unwrap(), vec![devices(&[(bob_id, "BOBDEVICE")])]);
    assert!(room.get_member_no_sync(&carl_id).await.unwrap().is_none(), "Carl is no member");
}

/// A preparation whose key query leaves a member the key goes to out of date
/// (the homeserver did not answer for them) is not kept: the next message
/// checks the room again.
#[async_test]
async fn test_a_preparation_with_a_member_out_of_date_is_not_kept() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let _shares = record_shares(&server, Default::default()).await;

    // Bob's devices changed, and the homeserver answers nothing about him.
    let _silent = Mock::given(method("POST"))
        .and(path_regex(r"^/_matrix/client/.*/keys/query"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "device_keys": {}, "failures": {} })),
        )
        .with_priority(1)
        .mount_as_scoped(server.server())
        .await;
    server.mock_sync().ok_and_run(&alice, |builder| {
        builder.add_change_device(bob_id);
    }).await;

    assert!(room.prepare_to_encrypt().await.expect("the preparation should end"));
    assert!(!room.encryption_ready_unchanged().await, "nothing is kept while Bob is out of date");
}

/// In a room whose history only joined members see, an invited user does not
/// get the room key, and the preparation makes no Olm session with their
/// devices: their one-time keys are not used up.
#[async_test]
async fn test_an_invited_user_who_gets_no_key_keeps_their_one_time_keys() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    let carl_id = carl.user_id().unwrap().to_owned();
    let f = EventFactory::new().room(room_id);
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(
                        f.room_history_visibility(HistoryVisibility::Joined).sender(alice_id),
                    )
                    .add_state_event(f.member(alice_id).invited(carl_id.clone())),
            );
        })
        .await;
    let _roster =
        serve_members(&server, &[(alice_id, "join"), (bob_id, "join"), (&carl_id, "invite")]).await;
    let shares = record_shares(&server, Default::default()).await;

    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    assert_eq!(*shares.lock().unwrap(), vec![devices(&[(bob_id, "BOBDEVICE")])]);
    let claimed_for_carl = server
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path().ends_with("/keys/claim"))
        .any(|request| String::from_utf8_lossy(&request.body).contains(carl_id.as_str()));
    assert!(!claimed_for_carl, "no one-time key of Carl's is claimed");
}

/// A vote whose room key the homeserver keeps failing at does not stop the
/// message sent after it, no more than one it fails at itself.
#[async_test]
async fn test_a_vote_whose_key_share_keeps_failing_lets_messages_pass() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let config = RequestConfig::new();
    let (_alice, _bob, room) =
        encrypted_room_asked_with(&server, room_id, &[alice_id, bob_id], config).await;
    let failing = Arc::new(Mutex::new(usize::MAX));
    let _shares = record_shares(&server, failing.clone()).await;
    let messages = record_messages(&server).await;

    let queue = room.send_queue();
    let (_, mut updates) = queue.subscribe().await.unwrap();
    let vote =
        UnstablePollResponseEventContent::new(vec!["yes".to_owned()], owned_event_id!("$poll"));
    let vote = queue.send(vote.into()).await.unwrap().transaction_id().to_owned();
    let message = RoomMessageEventContent::text_plain("behind the vote");
    let message = queue.send(message.into()).await.unwrap().transaction_id().to_owned();

    let mut next = async || loop {
        let update = tokio::time::timeout(Duration::from_secs(30), updates.recv()).await;
        match update.expect("in time").unwrap() {
            RoomSendQueueUpdate::SentEvent { transaction_id, .. } => return (transaction_id, true),
            RoomSendQueueUpdate::SendError { transaction_id, is_recoverable, .. } => {
                assert!(is_recoverable);
                *failing.lock().unwrap() = 0;
                return (transaction_id, false);
            }
            _ => {}
        }
    };
    assert_eq!(next().await, (vote.clone(), false));
    assert_eq!(next().await, (message, true));
    assert_eq!(messages.lock().unwrap().len(), 1);

    // The vote is tried again when the queue is started.
    assert!(queue.is_enabled() && queue.needs_restart());
    queue.set_enabled(true);
    assert_eq!(next().await, (vote, true));
}

/// Records the room key shares as `record_shares` does, answering the first
/// one only after `delay`, so that a test can change the room while it is
/// being shared.
async fn record_shares_slowly(server: &MatrixMockServer, delay: Duration) -> Shares {
    let shares = Shares::default();
    let recorded = shares.clone();
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/.*/sendToDevice/m.room.encrypted/.*"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let devices: BTreeSet<_> = body["messages"]
                .as_object()
                .unwrap()
                .iter()
                .flat_map(|(user, devices)| {
                    devices.as_object().unwrap().keys().map(move |device| {
                        (UserId::parse(user.as_str()).unwrap(), OwnedDeviceId::from(device.as_str()))
                    })
                })
                .collect();
            let mut recorded = recorded.lock().unwrap();
            recorded.push(devices);
            let response = ResponseTemplate::new(200).set_body_json(json!({}));
            if recorded.len() == 1 { response.set_delay(delay) } else { response }
        })
        .with_priority(1)
        .mount(server.server())
        .await;
    shares
}

/// A device deleted while the message's key is being shared does not read
/// the message: the send checks the room again, collects again and sends
/// with a new key, which the deleted device does not get.
#[async_test]
async fn test_a_device_deleted_during_the_share_does_not_get_the_message() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let _phone = server
        .set_up_new_device_for_encryption(&bob, &owned_device_id!("BOBPHONE"), vec![&alice])
        .await;
    let shares = record_shares_slowly(&server, HELD_BACK).await;
    let messages = record_messages(&server).await;

    let send = {
        let room = room.clone();
        tokio::spawn(async move { room.send(RoomMessageEventContent::text_plain("the plan")).await })
    };
    first_share(&shares).await;
    assert_eq!(*shares.lock().unwrap(), vec![devices(&[(bob_id, "BOBDEVICE"), (bob_id, "BOBPHONE")])]);
    server.delete_device_keys(bob_id, device_id!("BOBPHONE"));
    server.mock_sync().ok_and_run(&alice, |builder| {
        builder.add_change_device(bob_id);
    }).await;
    send.await.unwrap().expect("the message should be sent");

    let shares = shares.lock().unwrap().clone();
    assert_eq!(shares.len(), 2, "a new key after the deletion: {shares:?}");
    assert_eq!(shares[1], devices(&[(bob_id, "BOBDEVICE")]), "not for the deleted phone");
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// A history visibility tightened to joined members while the key is being
/// shared with an invited user: the message goes with a new key, which the
/// invited user does not get.
#[async_test]
async fn test_a_visibility_tightened_during_the_share_keeps_the_message_from_an_invitee() {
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
                    .add_state_event(f.member(alice_id).invited(carl_id.clone())),
            );
        })
        .await;
    let _roster =
        serve_members(&server, &[(alice_id, "join"), (bob_id, "join"), (&carl_id, "invite")]).await;
    let shares = record_shares_slowly(&server, HELD_BACK).await;
    let messages = record_messages(&server).await;

    let send = {
        let room = room.clone();
        tokio::spawn(async move { room.send(RoomMessageEventContent::text_plain("members only")).await })
    };
    first_share(&shares).await;
    assert!(
        shares.lock().unwrap()[0].contains(&(carl_id.clone(), carl_device.clone())),
        "the first key goes to the invitee"
    );
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(JoinedRoomBuilder::new(room_id).add_state_event(
                f.room_history_visibility(HistoryVisibility::Joined).sender(alice_id),
            ));
        })
        .await;
    send.await.unwrap().expect("the message should be sent");

    let shares = shares.lock().unwrap().clone();
    assert_eq!(shares.len(), 2, "a new key after the change: {shares:?}");
    assert_eq!(shares[1], devices(&[(bob_id, "BOBDEVICE")]), "not for the invitee");
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// A room whose key may encrypt one message only sends every message, each
/// with a key of its own.
#[async_test]
async fn test_a_room_with_one_message_per_key_sends() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let f = EventFactory::new().room(room_id);
    let mut content =
        ruma::events::room::encryption::RoomEncryptionEventContent::with_recommended_defaults();
    content.rotation_period_msgs = Some(ruma::uint!(1));
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_joined_room(
                JoinedRoomBuilder::new(room_id)
                    .add_state_event(f.event(content.clone()).state_key("").sender(alice_id)),
            );
        })
        .await;
    let _shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    room.send(RoomMessageEventContent::text_plain("one")).await.expect("the first message");
    room.send(RoomMessageEventContent::text_plain("two")).await.expect("the second message");
    let messages = messages.lock().unwrap().clone();
    assert_eq!(messages.len(), 2);
    assert_ne!(messages[0]["session_id"], messages[1]["session_id"], "a key each");
}

/// Accepting an in-room request to verify another user first gets the room
/// ready to encrypt: when that fails, nothing is accepted and the request is
/// still Requested, so that the user can accept again, which then goes out.
#[async_test]
async fn test_an_accept_whose_room_cannot_get_ready_leaves_the_request_requested() {
    use matrix_sdk::encryption::verification::VerificationRequestState;
    use ruma::{MilliSecondsSinceUnixEpoch, events::AnySyncMessageLikeEvent};

    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, _room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let failing = Arc::new(Mutex::new(0));
    let _shares = record_shares(&server, failing.clone()).await;
    let messages = record_messages(&server).await;
    let event_id = "$asked";
    let asked: AnySyncMessageLikeEvent = serde_json::from_value(json!({
        "type": "m.room.message",
        "event_id": event_id,
        "sender": bob_id,
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "content": {
            "msgtype": "m.key.verification.request",
            "body": "Bob is asking to verify your key",
            "from_device": "BOBDEVICE",
            "methods": ["m.sas.v1"],
            "to": alice_id,
        },
    }))
    .unwrap();
    alice.encryption().receive_room_verification_event(room_id, &asked, None).await.unwrap();
    let request = alice
        .encryption()
        .get_verification_request(bob_id, event_id)
        .await
        .expect("Alice should know the request");

    // The room key cannot be shared for now.
    *failing.lock().unwrap() = usize::MAX;
    request.accept().await.expect_err("the room cannot get ready");
    assert!(
        matches!(request.state(), VerificationRequestState::Requested { .. }),
        "the request is still to be accepted: {:?}",
        request.state()
    );
    assert!(messages.lock().unwrap().is_empty(), "nothing was sent");

    *failing.lock().unwrap() = 0;
    request.accept().await.expect("the room gets ready this time");
    assert!(
        matches!(request.state(), VerificationRequestState::Ready { .. }),
        "accepted: {:?}",
        request.state()
    );
    assert_eq!(messages.lock().unwrap().len(), 1, "the acceptance went out once");
}

/// Changed for Dirac: a member list marked incomplete after the room's
/// check, while the devices of the members are asked for, is no list to
/// share a key by: no one-time key is claimed and no key is shared by it,
/// and the key goes by the list loaded again. Before, the check's snapshot
/// already said "incomplete" and stayed so, which was taken for "nothing
/// changed": Carl, who had left, got the key.
#[async_test]
async fn test_a_member_list_marked_incomplete_during_the_key_query_shares_nothing_by_it() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    let carl_id = carl.user_id().unwrap().to_owned();
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;
    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));

    // Carl joins, as a sync stores it, and the list is complete with him.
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
    room.mark_members_synced();
    // The devices are asked for again by the send's check (a sync said
    // they changed).
    alice
        .olm_machine_for_testing()
        .await
        .as_ref()
        .unwrap()
        .mark_all_tracked_users_as_dirty()
        .await
        .unwrap();

    // While his devices are asked for, the list is marked incomplete (an
    // invite sent, a new subscription), and he has left by then.
    let _left =
        serve_members(&server, &[(alice_id, "join"), (bob_id, "join"), (&carl_id, "leave")]).await;
    let marked = Arc::new(Mutex::new(false));
    let _query = server
        .mock_keys_query_calling({
            let room = room.clone();
            let marked = marked.clone();
            move || {
                let mut marked = marked.lock().unwrap();
                if !*marked {
                    *marked = true;
                    room.mark_members_missing();
                }
            }
        })
        .await;

    room.send(RoomMessageEventContent::text_plain("who is here"))
        .await
        .expect("the message should be sent");
    assert!(*marked.lock().unwrap(), "Carl's devices were asked for");
    assert!(
        !shares
            .lock()
            .unwrap()
            .iter()
            .skip(1)
            .any(|share| share.iter().any(|(u, _)| *u == carl_id)),
        "no key for Carl by the list marked incomplete: {:?}",
        shares.lock().unwrap()
    );
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// A sliding sync response that shows `events` only in the room's
/// timeline, as some homeservers do, and says the timeline has a gap if
/// `limited`.
fn shown_only_in_the_timeline(
    room_id: &RoomId,
    events: &[Value],
    limited: bool,
) -> ruma::api::client::sync::sync_events::msc4186::Response {
    use ruma::{api::client::sync::sync_events::msc4186 as http, serde::Raw};
    let mut room = http::response::Room::new();
    room.timeline = events.iter().map(|event| Raw::new(event).unwrap().cast_unchecked()).collect();
    room.limited = limited;
    let mut response = http::Response::new("shown".to_owned());
    response.rooms.insert(room_id.to_owned(), room);
    response
}

fn membership(room_id: &RoomId, user: &UserId, event_id: &str, membership: &str) -> Value {
    json!({
        "type": "m.room.member", "room_id": room_id, "state_key": user, "sender": user,
        "event_id": event_id, "origin_server_ts": 2, "content": { "membership": membership },
    })
}

/// A sliding sync response that says only how many members the room has: the
/// member list is behind then, and nobody is known to have left.
fn members_counted(
    room_id: &RoomId,
    joined: u32,
) -> ruma::api::client::sync::sync_events::msc4186::Response {
    let mut response = shown_only_in_the_timeline(room_id, &[], false);
    response.rooms.get_mut(room_id).unwrap().joined_count = Some(joined.into());
    response
}

/// How many times the room's member list was asked for.
async fn member_requests(server: &MatrixMockServer) -> usize {
    server
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path().ends_with("/members"))
        .count()
}

/// Whether a share went to one of `user`'s devices.
fn shared_with(shares: &Shares, user: &UserId) -> bool {
    shares.lock().unwrap().iter().any(|share| share.iter().any(|(u, _)| u == user))
}

/// A delayed sync can carry the join from before the member list, or a
/// real rejoin. Only the latter should receive the new room key.
#[async_test]
async fn test_a_late_join_crossing_a_full_list() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;
    let mut delayed = shown_only_in_the_timeline(room_id, &[], false);
    delayed.rooms.get_mut(room_id).unwrap().required_state.push(
        ruma::serde::Raw::new(&membership(room_id, bob_id, "$old", "join"))
            .unwrap()
            .cast_unchecked(),
    );

    let _roster = serve_members(&server, &[(alice_id, "join"), (bob_id, "leave")]).await;
    room.sync_members().await.unwrap();
    assert!(room.are_members_synced());
    alice.process_sliding_sync_test_helper(&delayed, &Default::default()).await.unwrap();
    room.send(RoomMessageEventContent::text_plain("after the leave")).await.unwrap();
    assert!(!shared_with(&shares, bob_id), "the old join gave Bob the key");
    let requests = member_requests(&server).await;
    room.send(RoomMessageEventContent::text_plain("still away")).await.unwrap();
    assert_eq!(member_requests(&server).await, requests);
    assert!(!shared_with(&shares, bob_id));
    assert_eq!(messages.lock().unwrap().len(), 2);
}

#[async_test]
async fn test_a_real_rejoin_crossing_a_full_list() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;
    room.sync_members().await.unwrap();
    assert!(room.are_members_synced());

    let _now = serve_members(&server, &[(alice_id, "join"), (bob_id, "join")]).await;
    let mut delayed = shown_only_in_the_timeline(room_id, &[], false);
    delayed.rooms.get_mut(room_id).unwrap().required_state.push(
        ruma::serde::Raw::new(&membership(room_id, bob_id, "$back", "join"))
            .unwrap()
            .cast_unchecked(),
    );
    alice.process_sliding_sync_test_helper(&delayed, &Default::default()).await.unwrap();
    room.send(RoomMessageEventContent::text_plain("welcome back")).await.unwrap();
    assert!(shared_with(&shares, bob_id), "the rejoin needs the key");
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// Changed for Dirac: membership changes a sync shows only in its timeline
/// before a message is sent decide its key: the member who left gets none,
/// the one who joined does, and the key is a new one.
#[async_test]
async fn test_changes_shown_before_the_send_decide_its_key() {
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
    let prepared = alice
        .olm_machine_for_testing()
        .await
        .as_ref()
        .unwrap()
        .shared_room_key(room_id)
        .await
        .expect("a shared key");
    shares.lock().unwrap().clear();

    let _now =
        serve_members(&server, &[(alice_id, "join"), (bob_id, "leave"), (&carl_id, "join")]).await;
    let shown = shown_only_in_the_timeline(
        room_id,
        &[
            membership(room_id, &carl_id, "$carl", "join"),
            membership(room_id, bob_id, "$bob-left", "leave"),
        ],
        false,
    );
    alice.process_sliding_sync_test_helper(&shown, &Default::default()).await.unwrap();
    let asked_before = member_requests(&server).await;

    room.send(RoomMessageEventContent::text_plain("welcome, Carl"))
        .await
        .expect("the message should be sent");
    assert_eq!(member_requests(&server).await - asked_before, 1);
    assert_eq!(
        *shares.lock().unwrap(),
        vec![devices(&[(&carl_id, carl_device.as_str())])],
        "the new key goes to Carl and not to Bob"
    );
    let sent = messages.lock().unwrap()[0]["session_id"].as_str().unwrap().to_owned();
    assert_ne!(sent, prepared, "a new key after Bob left");
}

/// Changed for Dirac: a timeline that a sync widens while the member list is
/// on its way brings old member events, an old leave of Carl, who is in the
/// room, and an old join of Bob, who has left: they only leave the list to
/// be asked for again, and the key goes by what the homeserver says, to Carl
/// and not to Bob. Before, the old events were put over the list: Bob got
/// the key, and Carl did not.
#[async_test]
async fn test_old_member_events_of_a_widened_timeline_do_not_decide_the_key() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    let carl_id = carl.user_id().unwrap().to_owned();
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;

    // What the homeserver says, the first time held back.
    let now = json!({ "chunk": [
        membership(room_id, alice_id, "$a", "join"),
        membership(room_id, bob_id, "$bob-left", "leave"),
        membership(room_id, &carl_id, "$carl-back", "join"),
    ]});
    let held = Arc::new(Mutex::new(false));
    let noted = held.clone();
    let first = now.clone();
    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
        .respond_with(move |_: &Request| {
            *noted.lock().unwrap() = true;
            ResponseTemplate::new(200).set_body_json(&first).set_delay(HELD_BACK)
        })
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&now))
        .with_priority(2)
        .mount(server.server())
        .await;

    room.mark_members_missing();
    let send = {
        let room = room.clone();
        tokio::spawn(async move { room.send(RoomMessageEventContent::text_plain("hello")).await })
    };
    until(|| *held.lock().unwrap()).await;
    let widened = shown_only_in_the_timeline(
        room_id,
        &[
            membership(room_id, &carl_id, "$carl-left", "leave"),
            membership(room_id, bob_id, "$bob-joined", "join"),
        ],
        false,
    );
    alice.process_sliding_sync_test_helper(&widened, &Default::default()).await.unwrap();
    send.await.unwrap().expect("the message should be sent");

    assert!(shared_with(&shares, &carl_id), "Carl gets the key: {:?}", shares.lock().unwrap());
    assert!(!shared_with(&shares, bob_id), "Bob gets no key: {:?}", shares.lock().unwrap());
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// What the homeserver says of the room's members, and what it is asked: each
/// request's query for the list, or whom one member's event was asked of.
struct MembersSaid {
    /// Each member's event, as it is now.
    now: Arc<Mutex<Vec<Value>>>,
    /// Whom the list without those who left lacks although they are there.
    lacking: Arc<Mutex<Vec<OwnedUserId>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl MembersSaid {
    /// Serves the list as a homeserver does, without those who left where it is
    /// asked to, and each member's event with the status `alone`.
    async fn serve(server: &MatrixMockServer, now: Vec<Value>, alone: u16) -> Self {
        let now = Arc::new(Mutex::new(now));
        let said = Self { now, lacking: Default::default(), asked: Default::default() };
        let (now, asked, lacking) = (said.now.clone(), said.asked.clone(), said.lacking.clone());
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
            .respond_with(move |request: &Request| {
                let query = request.url.query().unwrap_or_default().to_owned();
                let without = query.contains("not_membership=leave");
                let mut chunk = now.lock().unwrap().clone();
                chunk.retain(|member| !without || member["content"]["membership"] != "leave");
                if without {
                    let lacking = lacking.lock().unwrap();
                    chunk.retain(|member| {
                        !lacking.iter().any(|user| member["state_key"] == user.as_str())
                    });
                }
                asked.lock().unwrap().push(format!("list {query}"));
                ResponseTemplate::new(200).set_body_json(json!({ "chunk": chunk }))
            })
            .with_priority(1)
            .mount(server.server())
            .await;
        let (now, asked) = (said.now.clone(), said.asked.clone());
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/.*/state/m.room.member/.*$"))
            .respond_with(move |request: &Request| {
                let user = request.url.path().rsplit('/').next().unwrap().replace("%40", "@");
                let user = user.replace("%3A", ":");
                asked.lock().unwrap().push(format!("one {user}"));
                let now = now.lock().unwrap();
                match now.iter().find(|member| member["state_key"] == user.as_str()) {
                    Some(member) if alone == 200 => {
                        ResponseTemplate::new(200).set_body_json(member)
                    }
                    _ => ResponseTemplate::new(alone)
                        .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "test" })),
                }
            })
            .with_priority(1)
            .mount(server.server())
            .await;
        said
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }

    fn set(&self, member: Value) {
        let mut now = self.now.lock().unwrap();
        now.retain(|known| known["state_key"] != member["state_key"]);
        now.push(member);
    }
}

/// Added for Dirac: once the room's whole list was here, it is asked for
/// without those who left. Whom it does not name anymore is asked about alone,
/// and is gone with what the homeserver says of them: no key goes to them, and
/// their name and who removed them stay known. Bans and invitations are in it.
#[async_test]
async fn test_a_list_without_those_who_left_keeps_the_key_from_them() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (eve_id, dan_id) = (user_id!("@eve:localhost"), user_id!("@dan:localhost"));
    let gone_id = user_id!("@gone:localhost");
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    let carl_id = carl.user_id().unwrap().to_owned();
    let shares = record_shares(&server, Default::default()).await;
    let _messages = record_messages(&server).await;

    let mut bob_here = membership(room_id, bob_id, "$b", "join");
    bob_here["content"]["displayname"] = "Bobby".into();
    let said = MembersSaid::serve(
        &server,
        vec![
            membership(room_id, alice_id, "$a", "join"),
            bob_here,
            membership(room_id, &carl_id, "$c", "join"),
            membership(room_id, gone_id, "$g", "leave"),
        ],
        200,
    )
    .await;

    room.mark_members_missing();
    room.send(RoomMessageEventContent::text_plain("one")).await.unwrap();
    assert_eq!(said.asked(), ["list "], "the first list names everyone");
    assert!(shared_with(&shares, bob_id));
    assert!(room.departed_listed() && !room.departed_may_be_missing());

    // Bob is kicked, Eve is banned and Dan invited, and no sync tells.
    shares.lock().unwrap().clear();
    let mut kicked = membership(room_id, bob_id, "$b2", "leave");
    kicked["sender"] = alice_id.as_str().into();
    said.set(kicked);
    said.set(membership(room_id, eve_id, "$e", "ban"));
    said.set(membership(room_id, dan_id, "$d", "invite"));
    room.mark_members_missing();
    room.send(RoomMessageEventContent::text_plain("two")).await.unwrap();
    assert_eq!(said.asked(), ["list not_membership=leave", "one @bob:localhost"]);
    assert!(shared_with(&shares, &carl_id), "a new key goes out: {:?}", shares.lock().unwrap());
    assert!(!shared_with(&shares, bob_id), "Bob gets no key: {:?}", shares.lock().unwrap());
    let of = async |user: &UserId| room.get_member_no_sync(user).await.unwrap().unwrap();
    let bob_gone = of(bob_id).await;
    assert_eq!(*bob_gone.membership(), MembershipState::Leave);
    assert_eq!(bob_gone.display_name(), Some("Bobby"), "the name beside old messages stays");
    assert_eq!(bob_gone.event().sender(), alice_id);
    assert_eq!(*of(eve_id).await.membership(), MembershipState::Ban);
    assert_eq!(*of(dan_id).await.membership(), MembershipState::Invite);
    assert_eq!(*of(gone_id).await.membership(), MembershipState::Leave);

    // Those who left are asked for where they are wanted, once.
    assert!(room.departed_may_be_missing());
    room.load_departed().await.unwrap();
    room.load_departed().await.unwrap();
    assert_eq!(said.asked(), ["list "]);

    // Nobody to ask about: the list alone.
    room.mark_members_missing();
    room.sync_members().await.unwrap();
    assert_eq!(said.asked(), ["list not_membership=leave"]);
}

/// Added for Dirac: someone a list does not name although they are in the room
/// is no reason to take them for gone, and a list that lacks them is not whole:
/// the whole one is asked for. So it is where the homeserver does not say of
/// them alone, where it names nobody, and where asking about each costs more.
/// A failure ends the attempt, and the next one asks for the whole list.
#[async_test]
async fn test_silence_about_a_member_does_not_take_them_for_gone() {
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    for (alone, lacking) in [
        (200, vec![bob_id]),
        (200, vec![alice_id, bob_id]),
        (403, vec![bob_id]),
        (404, vec![alice_id, bob_id]),
        (500, vec![bob_id]),
    ] {
        let case = format!("{alone}, {lacking:?}");
        let server = MatrixMockServer::new().await;
        let room_id = room_id!("!hall:localhost");
        let (_alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
        let here = [
            membership(room_id, alice_id, "$a", "join"),
            membership(room_id, bob_id, "$b", "join"),
        ];
        let said = MembersSaid::serve(&server, here.to_vec(), alone).await;
        let failed = alone == 500;
        room.mark_members_missing();
        room.sync_members().await.unwrap();
        assert_eq!(said.asked(), ["list "], "{case}");

        // Carl joined, and this client does not know: a list that lacks Bob may
        // lack him, too.
        let carl_id = user_id!("@carl:localhost");
        said.set(membership(room_id, carl_id, "$c", "join"));
        *said.lacking.lock().unwrap() =
            lacking.iter().copied().chain([carl_id]).map(ToOwned::to_owned).collect();
        room.mark_members_missing();
        let loaded = room.sync_members().await;
        let asked = said.asked();
        assert_eq!(asked[0], "list not_membership=leave", "{case}");
        // In a small room the whole list costs less than two single answers.
        let alone = asked.iter().filter(|asked| asked.starts_with("one ")).count();
        assert_eq!(alone, usize::from(lacking.len() == 1), "{case}: {asked:?}");
        let lists = asked.iter().filter(|asked| *asked == "list ").count();
        assert_eq!((loaded.is_err(), lists), (failed, usize::from(!failed)), "{case}: {asked:?}");
        assert_eq!(room.are_members_synced(), !failed, "{case}");
        let bob = room.get_member_no_sync(bob_id).await.unwrap().unwrap();
        assert_eq!(*bob.membership(), MembershipState::Join, "{case}");
        let carl = room.get_member_no_sync(carl_id).await.unwrap();
        assert_eq!(carl.is_some(), !failed, "{case}");
        if failed {
            room.sync_members().await.unwrap();
            assert_eq!(said.asked(), ["list "], "the next attempt goes without them alone");
            assert!(room.get_member_no_sync(carl_id).await.unwrap().is_some());
        }
    }
}

/// Changed for Dirac: Bob leaves after the member list a send goes by came,
/// and before the key is shared. `shown` is what the sync brings of it, `lists`
/// how many member lists the send asks for.
async fn leaves_during_the_key_query(
    shown: impl Fn(&RoomId) -> ruma::api::client::sync::sync_events::msc4186::Response,
    lists: usize,
) {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    let carl_id = carl.user_id().unwrap().to_owned();
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;
    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    shares.lock().unwrap().clear();
    let before = shown_only_in_the_timeline(
        room_id,
        &[json!({
            "type": "m.room.message", "event_id": "$before", "sender": bob_id,
            "origin_server_ts": 1, "content": { "msgtype": "m.text", "body": "bye" },
        })],
        false,
    );
    alice.process_sliding_sync_test_helper(&before, &Default::default()).await.unwrap();
    let counted = members_counted(room_id, 3);
    alice.process_sliding_sync_test_helper(&counted, &Default::default()).await.unwrap();

    // The list is loaded for the send, with Bob, and then the devices are
    // asked for.
    let asked_before = member_requests(&server).await;
    let everyone = json!({ "chunk": [
        membership(room_id, alice_id, "$a", "join"),
        membership(room_id, bob_id, "$b", "join"),
        membership(room_id, &carl_id, "$c", "join"),
    ]});
    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(everyone))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server.server())
        .await;
    let without_bob = json!({ "chunk": [
        membership(room_id, alice_id, "$a", "join"),
        membership(room_id, bob_id, "$bob-left", "leave"),
        membership(room_id, &carl_id, "$c", "join"),
    ]});
    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(without_bob))
        .with_priority(2)
        .mount(server.server())
        .await;
    room.mark_members_missing();
    alice
        .olm_machine_for_testing()
        .await
        .as_ref()
        .unwrap()
        .mark_all_tracked_users_as_dirty()
        .await
        .unwrap();
    let left = Arc::new(Mutex::new(false));
    let _query = server
        .mock_keys_query_calling({
            let (alice, left, shown) = (alice.clone(), left.clone(), shown(room_id));
            let runtime = tokio::runtime::Handle::current();
            move || {
                if std::mem::replace(&mut *left.lock().unwrap(), true) {
                    return;
                }
                let (alice, shown, runtime) = (alice.clone(), shown.clone(), runtime.clone());
                std::thread::spawn(move || {
                    runtime.block_on(async {
                        // Asked for after the list came.
                        let sent_at = Some(alice.own_membership_ticket());
                        let states = Default::default();
                        alice
                            .process_sliding_sync_sent_at_test_helper(&shown, &states, sent_at)
                            .await
                            .unwrap();
                    });
                })
                .join()
                .unwrap();
            }
        })
        .await;

    room.send(RoomMessageEventContent::text_plain("without Bob"))
        .await
        .expect("the message should be sent");
    assert!(*left.lock().unwrap(), "the devices were asked for");
    assert!(shared_with(&shares, &carl_id), "Carl gets the key: {:?}", shares.lock().unwrap());
    assert!(!shared_with(&shares, bob_id), "Bob gets no key: {:?}", shares.lock().unwrap());
    assert_eq!(member_requests(&server).await - asked_before, lists);
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// Changed for Dirac: a sync that skipped events after the member list was
/// asked for may have skipped a leave: the list is no list to share a key by,
/// also for a message sent before. Before, it was enough for that message, and
/// Bob got the key.
#[async_test]
async fn test_a_member_who_leaves_in_a_gap_during_a_send_gets_no_key() {
    leaves_during_the_key_query(|room_id| shown_only_in_the_timeline(room_id, &[], true), 2).await;
}

/// Changed for Dirac: the same for a leave that comes in the timeline without
/// the room's state, as some homeservers send it. It says who left: that needs
/// no other list.
#[async_test]
async fn test_a_member_whose_leave_is_only_shown_during_a_send_gets_no_key() {
    let shown = |room_id: &RoomId| {
        let left = membership(room_id, user_id!("@bob:localhost"), "$bob-left", "leave");
        shown_only_in_the_timeline(room_id, &[left], false)
    };
    leaves_during_the_key_query(shown, 1).await;
}

/// Changed for Dirac: the same for a member count that falls while no leave
/// says why: whoever left, the list from before still has them.
#[async_test]
async fn test_a_member_whose_leave_only_the_count_tells_during_a_send_gets_no_key() {
    let shown = |room_id: &RoomId| {
        let mut fewer = members_counted(room_id, 2);
        // Counted at three before that.
        fewer.pos = "fewer".to_owned();
        fewer
    };
    leaves_during_the_key_query(shown, 2).await;
}

/// Changed for Dirac: Bob leaves while the key is being shared, and the count
/// tells that somebody else came, which leaves the list to be loaded again.
/// Not for this message: its check runs again for the leave, by the list it
/// asked for.
#[async_test]
async fn test_a_check_that_runs_again_asks_for_no_other_member_list() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let carl_id = user_id!("@carlg:example.org");
    let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id, carl_id]).await;
    let _carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    let shares = record_shares_slowly(&server, HELD_BACK).await;
    let messages = record_messages(&server).await;
    // A leave in the timeline is new only after an event synced before.
    let mut before = shown_only_in_the_timeline(
        room_id,
        &[json!({
            "type": "m.room.message", "event_id": "$before", "sender": bob_id,
            "origin_server_ts": 1, "content": { "msgtype": "m.text", "body": "bye" },
        })],
        false,
    );
    before.rooms.get_mut(room_id).unwrap().joined_count = Some(3_u32.into());
    alice.process_sliding_sync_test_helper(&before, &Default::default()).await.unwrap();
    room.mark_members_missing();
    let asked_before = member_requests(&server).await;

    let send = {
        let room = room.clone();
        tokio::spawn(async move { room.send(RoomMessageEventContent::text_plain("the plan")).await })
    };
    first_share(&shares).await;
    assert!(shared_with(&shares, bob_id), "Bob is there: {:?}", shares.lock().unwrap());
    let left = membership(room_id, bob_id, "$bob-left", "leave");
    let mut shown = shown_only_in_the_timeline(room_id, &[left], false);
    shown.rooms.get_mut(room_id).unwrap().joined_count = Some(4_u32.into());
    let (states, sent_at) = (Default::default(), Some(alice.own_membership_ticket()));
    alice.process_sliding_sync_sent_at_test_helper(&shown, &states, sent_at).await.unwrap();
    assert!(!room.are_members_synced(), "the list is behind");

    send.await.unwrap().expect("the message should be sent");
    shares.lock().unwrap().remove(0);
    assert!(shared_with(&shares, carl_id), "Carl gets the new key: {:?}", shares.lock().unwrap());
    assert!(!shared_with(&shares, bob_id), "Bob does not: {:?}", shares.lock().unwrap());
    assert_eq!(member_requests(&server).await - asked_before, 1);
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// Changed for Dirac: while every member list is overtaken by a gap, nobody
/// can tell who is still in the room: nothing goes out, and nobody gets a key.
/// The error leaves the message in the send queue, and once a list is not
/// overtaken it goes.
#[async_test]
async fn test_a_message_waits_while_gaps_overtake_every_member_list() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;
    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    shares.lock().unwrap().clear();
    let chunk = json!({ "chunk": [
        membership(room_id, alice_id, "$a", "join"),
        membership(room_id, bob_id, "$b", "leave"),
    ]});
    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(chunk).set_delay(Duration::from_millis(500)),
        )
        .with_priority(1)
        .mount(server.server())
        .await;
    let gap = shown_only_in_the_timeline(room_id, &[], true);
    alice.process_sliding_sync_test_helper(&gap, &Default::default()).await.unwrap();
    let asked_before = member_requests(&server).await;
    let gaps = tokio::spawn({
        let alice = alice.clone();
        async move {
            loop {
                alice.process_sliding_sync_test_helper(&gap, &Default::default()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    });

    let error = room.send(RoomMessageEventContent::text_plain("who is here")).await.unwrap_err();
    assert!(matches!(error, matrix_sdk::Error::RoomKeyRecipientsUnsettled), "{error:?}");
    let asked = member_requests(&server).await - asked_before;
    assert!(asked <= 4, "{asked} member lists for one try");
    assert!(shares.lock().unwrap().is_empty(), "{:?}", shares.lock().unwrap());
    assert!(messages.lock().unwrap().is_empty());

    gaps.abort();
    let _ = gaps.await;
    room.send(RoomMessageEventContent::text_plain("still here"))
        .await
        .expect("the message should be sent");
    assert!(!shared_with(&shares, bob_id), "no key for Bob, who left");
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// Changed for Dirac: a message in a room whose member list is marked behind
/// each time it is asked for, without end, by a growing count of its members,
/// goes out through the send queue: a list asked for after the send's check
/// began is enough for it, one is asked for, and Bob, who left before it was
/// sent, gets no key. Before, the send gave up after its tries, the queue
/// started over, and the message never went.
#[async_test]
async fn test_a_message_is_sent_while_changes_overtake_every_member_list() {
    use matrix_sdk::send_queue::RoomSendQueueUpdate;

    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;
    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    shares.lock().unwrap().clear();

    let chunk = json!({ "chunk": [
        membership(room_id, alice_id, "$a", "join"),
        membership(room_id, bob_id, "$b", "leave"),
    ]});
    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(chunk).set_delay(Duration::from_millis(500)),
        )
        .with_priority(1)
        .mount(server.server())
        .await;

    // Bob leaves in a gap, and the count never stops changing.
    let gap = shown_only_in_the_timeline(room_id, &[], true);
    alice.process_sliding_sync_test_helper(&gap, &Default::default()).await.unwrap();
    let asked_before = member_requests(&server).await;
    let changes = tokio::spawn({
        let alice = alice.clone();
        async move {
            for count in 3..10_000 {
                let counted = members_counted(room_id, count);
                alice
                    .process_sliding_sync_test_helper(&counted, &Default::default())
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    });

    alice.send_queue().set_enabled(true).await;
    let queue = room.send_queue();
    let (_, mut updates) = queue.subscribe().await.unwrap();
    queue.send(RoomMessageEventContent::text_plain("still here").into()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let RoomSendQueueUpdate::SentEvent { .. } = updates.recv().await.unwrap() {
                break;
            }
        }
    })
    .await
    .expect("the message should be sent while the changes go on");
    changes.abort();

    assert!(!room.are_members_synced(), "the changes went on");
    assert_eq!(member_requests(&server).await - asked_before, 1, "one list for the message");
    assert!(!shared_with(&shares, bob_id), "no key for Bob, who left");
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// Changed for Dirac: a member list asked for after a message's check began,
/// which a changed count of the members overtook on its way, is enough for the
/// message: it goes out
/// with no second request, so that a second one that fails cannot stop it.
/// Before, the second request was made, and its failure failed the message.
#[async_test]
async fn test_a_failed_request_after_a_usable_member_list_does_not_stop_a_message() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;
    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    shares.lock().unwrap().clear();

    // The first list comes held back; any after it fails.
    let held = Arc::new(Mutex::new(false));
    let noted = held.clone();
    let chunk = json!({ "chunk": [
        membership(room_id, alice_id, "$a", "join"),
        membership(room_id, bob_id, "$b", "leave"),
    ]});
    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
        .respond_with(move |_: &Request| {
            *noted.lock().unwrap() = true;
            ResponseTemplate::new(200).set_body_json(&chunk).set_delay(HELD_BACK)
        })
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "errcode": "M_FORBIDDEN", "error": "not now",
        })))
        .with_priority(2)
        .mount(server.server())
        .await;

    let gap = shown_only_in_the_timeline(room_id, &[], true);
    alice.process_sliding_sync_test_helper(&gap, &Default::default()).await.unwrap();
    let asked_before = member_requests(&server).await;
    let send = {
        let room = room.clone();
        tokio::spawn(async move { room.send(RoomMessageEventContent::text_plain("hello")).await })
    };
    until(|| *held.lock().unwrap()).await;
    let counted = members_counted(room_id, 3);
    alice.process_sliding_sync_test_helper(&counted, &Default::default()).await.unwrap();
    send.await.unwrap().expect("the message should be sent");

    assert_eq!(member_requests(&server).await - asked_before, 1);
    assert!(!shared_with(&shares, bob_id), "no key for Bob, who left");
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// Answers each event sent to the room with the next of `answers`, with an
/// event ID after these, and returns the path and body of each.
async fn answer_messages(
    server: &MatrixMockServer,
    answers: Vec<ResponseTemplate>,
) -> Arc<Mutex<Vec<(String, Value)>>> {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let recorded = sent.clone();
    let answers = Mutex::new(answers.into_iter());
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/.*/rooms/.*/send/.*"))
        .respond_with(move |request: &Request| {
            recorded
                .lock()
                .unwrap()
                .push((request.url.path().to_owned(), request.body_json().unwrap()));
            answers.lock().unwrap().next().unwrap_or_else(|| {
                ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$message" }))
            })
        })
        .mount(server.server())
        .await;
    sent
}

/// Changed for Dirac: an encrypted message that failed and goes again is
/// encrypted again first, under the same transaction ID: someone who left the
/// room meanwhile does not get to read it.
#[async_test]
async fn test_a_message_sent_again_is_encrypted_with_a_key_that_is_valid_then() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    record_shares(&server, Default::default()).await;
    let sent = answer_messages(
        &server,
        vec![
            ResponseTemplate::new(500)
                .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "test" }))
                .set_delay(Duration::from_secs(1)),
        ],
    )
    .await;

    let sending = tokio::spawn(async move {
        room.send(RoomMessageEventContent::text_plain("secret"))
            .with_request_config(RequestConfig::new().retry_limit(3))
            .await
    });
    until(|| !sent.lock().unwrap().is_empty()).await;
    let f = EventFactory::new().room(room_id);
    server
        .sync_room(
            &alice,
            JoinedRoomBuilder::new(room_id)
                .add_state_event(f.member(bob_id).membership(MembershipState::Leave)),
        )
        .await;
    sending.await.unwrap().unwrap();

    let sent = sent.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].0, sent[1].0, "the transaction ID is the same");
    assert_ne!(sent[0].1["session_id"], sent[1].1["session_id"], "Bob has this key");
}

/// Changed for Dirac: an encrypted message that was made ready, and then has
/// to wait until the homeserver takes messages again, is made ready again
/// when it goes, under the same transaction ID.
#[async_test]
async fn test_a_message_held_by_a_refusal_is_encrypted_again_when_it_goes() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (_alice, _bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
    let shares = record_shares(&server, Default::default()).await;
    let sent = answer_messages(
        &server,
        vec![ResponseTemplate::new(503).insert_header("Retry-After", "3")],
    )
    .await;
    // The key is shared, and the homeserver has enough.
    room.send(RoomMessageEventContent::text_plain("first")).await.unwrap_err();
    assert_eq!(shares.lock().unwrap().len(), 1);
    let session = sent.lock().unwrap()[0].1["session_id"].clone();

    let sending = tokio::spawn({
        let room = room.clone();
        async move { room.send(RoomMessageEventContent::text_plain("secret")).await }
    });
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(sent.lock().unwrap().len(), 1, "it waits");
    room.discard_room_key().await.unwrap();
    sending.await.unwrap().unwrap();

    {
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_ne!(sent[1].1["session_id"], session, "this key is not used anymore");
    }

    // One that waits for nothing asks for nothing more than itself.
    let before = server.server().received_requests().await.unwrap().len();
    room.send(RoomMessageEventContent::text_plain("last")).await.unwrap();
    assert_eq!(server.server().received_requests().await.unwrap().len(), before + 1);
}

/// Changed for Dirac: when the homeserver asks for a long wait before a
/// request that a room's check needs (its members, their devices, one-time
/// keys, the room key's own packet), the wait is not spent under the lock that
/// every other check of the room needs. No other check sends it before.
#[async_test]
async fn test_a_long_wait_the_homeserver_asks_for_does_not_hold_the_room() {
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    for (verb, path) in [
        ("GET", r"/members$"),
        ("POST", r"/keys/query$"),
        ("POST", r"/keys/claim$"),
        ("PUT", r"/sendToDevice/m\.room\.encrypted/"),
    ] {
        let server = MatrixMockServer::new().await;
        let (alice, _bob, room) =
            encrypted_room_asked_with(&server, room_id, &[alice_id, bob_id], RequestConfig::new())
                .await;
        record_shares(&server, Default::default()).await;
        // The devices are asked for again by the send's check.
        let machine = alice.olm_machine_for_testing().await;
        machine.as_ref().unwrap().mark_all_tracked_users_as_dirty().await.unwrap();
        drop(machine);
        let refused = Arc::new(Mutex::new(0));
        let noted = refused.clone();
        Mock::given(method(verb))
            .and(path_regex(path))
            .respond_with(move |_: &Request| {
                *noted.lock().unwrap() += 1;
                ResponseTemplate::new(429).set_body_json(json!({
                    "errcode": "M_LIMIT_EXCEEDED", "error": "later", "retry_after_ms": 100_000,
                }))
            })
            .with_priority(1)
            .mount(server.server())
            .await;

        let sending = {
            let room = room.clone();
            tokio::spawn(async move { room.send(RoomMessageEventContent::text_plain("hi")).await })
        };
        until(|| *refused.lock().unwrap() > 0).await;
        for _ in 0..3 {
            let ready = room.prepare_to_encrypt();
            let ready = tokio::time::timeout(Duration::from_secs(30), ready).await;
            let ready = ready.unwrap_or_else(|_| panic!("{path}: the room is held"));
            let error = ready.expect_err("not before the homeserver takes it");
            let left = error.asked_to_wait().expect("it says until when");
            assert!(left > Duration::from_secs(90), "{path}: {left:?}");
        }
        assert_eq!(*refused.lock().unwrap(), 1, "{path}: asked again");
        assert!(!sending.is_finished(), "{path}: the message waits as asked");
        sending.abort();
    }
}

/// Changed for Dirac: a room key's packet that the homeserver refuses for long
/// stops the send queue, which keeps the wait it asked for. The next check
/// sends the same packet: a new key would have to go to every device again.
#[async_test]
async fn test_a_room_key_refused_for_long_leaves_the_wait_to_the_send_queue() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (alice, _bob, room) =
        encrypted_room_asked_with(&server, room_id, &[alice_id, bob_id], RequestConfig::new())
            .await;
    record_shares(&server, Default::default()).await;
    Mock::given(method("PUT"))
        .and(path_regex(r"/sendToDevice/m\.room\.encrypted/"))
        .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "600"))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server.server())
        .await;

    alice.send_queue().set_enabled(true).await;
    let queue = room.send_queue();
    queue.send(RoomMessageEventContent::text_plain("hi").into()).await.unwrap();
    until(|| !queue.is_enabled()).await;
    let asked = queue.asked_to_wait();
    // A minute at most: what refused it is not the homeserver's own limit.
    assert!(asked > Duration::from_secs(50), "the queue knows of the wait: {asked:?}");
    assert!(asked <= Duration::from_secs(60), "{asked:?}");

    matrix_sdk::forget_homeserver(&server.uri());
    assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
    let packets: Vec<_> = server
        .server()
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path().contains("/sendToDevice/m.room.encrypted/"))
        .map(|request| (request.url.path().to_owned(), request.body))
        .collect();
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0], packets[1], "the same key, to the same devices");
}

/// Changed for Dirac: a room key's packet refused again and again, each time
/// for a few seconds, does not hold the room for longer than one refused once
/// for long.
#[async_test]
async fn test_a_room_key_refused_again_and_again_does_not_hold_the_room() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (_alice, _bob, room) =
        encrypted_room_asked_with(&server, room_id, &[alice_id, bob_id], RequestConfig::new())
            .await;
    let refused = Arc::new(Mutex::new(0));
    let noted = refused.clone();
    Mock::given(method("PUT"))
        .and(path_regex(r"/sendToDevice/m\.room\.encrypted/"))
        .respond_with(move |_: &Request| {
            *noted.lock().unwrap() += 1;
            ResponseTemplate::new(429).set_body_json(json!({
                "errcode": "M_LIMIT_EXCEEDED", "error": "later", "retry_after_ms": 4_000,
            }))
        })
        .mount(server.server())
        .await;
    let started = std::time::Instant::now();
    let ready = tokio::time::timeout(Duration::from_secs(20), room.prepare_to_encrypt()).await;
    ready.expect("the room is held").expect_err("the key did not go");
    assert!(started.elapsed() < Duration::from_secs(11), "{:?}", started.elapsed());
    assert_eq!(*refused.lock().unwrap(), 3, "it was sent again meanwhile, as asked");
}

/// Changed for Dirac: a message sent directly waits as long as the homeserver
/// asked its room's check to, and then goes, as does a member list asked for
/// by itself.
#[async_test]
async fn test_a_message_goes_after_the_long_wait_its_check_was_asked_for() {
    let server = MatrixMockServer::new().await;
    let room_id = room_id!("!hall:localhost");
    let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
    let (_alice, _bob, room) =
        encrypted_room_asked_with(&server, room_id, &[alice_id, bob_id], RequestConfig::new())
            .await;
    record_shares(&server, Default::default()).await;
    let messages = record_messages(&server).await;
    for path in [r"/members$", r"/keys/claim$"] {
        Mock::given(path_regex(path))
            .respond_with(ResponseTemplate::new(429).set_body_json(json!({
                "errcode": "M_LIMIT_EXCEEDED", "error": "later", "retry_after_ms": 11_000,
            })))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(server.server())
            .await;
    }
    let started = std::time::Instant::now();
    // The second one shares the first one's request.
    let (first, second) = tokio::join!(room.sync_members(), room.sync_members());
    first.expect("the members come after the wait");
    second.expect("for everyone who asked");
    assert!(started.elapsed() >= Duration::from_secs(11));
    room.send(RoomMessageEventContent::text_plain("hi")).await.expect("the message should go");
    assert!(started.elapsed() >= Duration::from_secs(22));
    assert_eq!(messages.lock().unwrap().len(), 1);
}

/// Longer than any test here runs, however busy the machine: a wait for the
/// sync that ends by itself is not taken for one that it ended.
const LONG: Duration = Duration::from_secs(600);

/// Added for Dirac: Alice was away from a room whose key Bob and Carl have
/// and whose member list is complete, and Carl was removed meanwhile.
struct Away {
    server: MatrixMockServer,
    alice: Client,
    room: Room,
    carl_id: OwnedUserId,
    shares: Shares,
    messages: Arc<Mutex<Vec<Value>>>,
    sync: SlidingSync,
    /// How often the member list was asked for before.
    lists: usize,
    /// What the member list says of Carl, and how long it takes.
    members: Arc<Mutex<(&'static str, Duration)>>,
}

const HALL: &str = "!hall:localhost";

impl Away {
    async fn new() -> Self {
        let server = MatrixMockServer::new().await;
        let room_id = room_id!("!hall:localhost");
        let (alice_id, bob_id) = (user_id!("@alice:localhost"), user_id!("@bob:localhost"));
        let (alice, bob, room) = encrypted_room(&server, room_id, &[alice_id, bob_id]).await;
        let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
        let carl_id = carl.user_id().unwrap().to_owned();
        let members = Arc::new(Mutex::new(("join", Duration::ZERO)));
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/v3/rooms/.*/members$"))
            .respond_with({
                let (members, carl_id) = (members.clone(), carl_id.clone());
                move |_: &Request| {
                    let (carl, takes) = *members.lock().unwrap();
                    ResponseTemplate::new(200).set_delay(takes).set_body_json(json!({ "chunk": [
                        membership(room_id, alice_id, "$a", "join"),
                        membership(room_id, bob_id, "$b", "join"),
                        membership(room_id, &carl_id, &format!("$carl-{carl}"), carl),
                    ]}))
                }
            })
            .with_priority(1)
            .mount(server.server())
            .await;
        let shares = record_shares(&server, Default::default()).await;
        let messages = record_messages(&server).await;
        assert!(room.prepare_to_encrypt().await.expect("the room should get ready"));
        assert!(shared_with(&shares, &carl_id));
        assert!(room.are_members_synced());
        shares.lock().unwrap().clear();
        members.lock().unwrap().0 = "leave";

        let list = SlidingSyncList::builder("all")
            .sync_mode(SlidingSyncMode::new_selective().range(0..=19));
        // One for a few of the rooms, as the room list service has beside it.
        let newest = SlidingSyncList::builder("newest")
            .sync_mode(SlidingSyncMode::new_selective().range(0..=9));
        // And one that has all it wants, but leaves rooms out.
        let direct = SlidingSyncList::builder("direct")
            .sync_mode(SlidingSyncMode::new_selective().range(0..=19))
            .filters(Some(assign!(ListFilters::default(), { is_dm: Some(true) })));
        let sync = alice.sliding_sync("rooms").unwrap().add_list(list).add_list(newest);
        let sync = sync.add_list(direct).build().await.unwrap();
        let lists = member_requests(&server).await;
        alice.set_news_wait_for_testing(LONG);
        alice.was_away();
        Self { server, alice, room, carl_id, shares, messages, sync, lists, members }
    }

    /// What the sync says of Carl, who was removed.
    fn removed(&self) -> Value {
        let left = membership(self.room.room_id(), &self.carl_id, "$carl-leave", "leave");
        json!({ HALL: { "required_state": [left] } })
    }

    /// The next sync request is answered after `delay`, with `rooms` out of
    /// `count`.
    async fn sync(&self, delay: Duration, count: u32, rooms: Value) {
        let lists = json!({
            "all": { "count": count }, "newest": { "count": count }, "direct": { "count": 1 },
        });
        let answer = json!({ "pos": "1", "lists": lists, "rooms": rooms });
        Mock::given(method("POST"))
            .and(path_regex(r"/org.matrix.simplified_msc3575/sync$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer).set_delay(delay))
            .up_to_n_times(1)
            .mount(self.server.server())
            .await;
        let sync = self.sync.clone();
        let mut answers = Box::pin(sync.sync());
        answers.next().await.expect("an answer").expect("no error");
    }

    /// Sends a message, and says how long that took.
    async fn send(&self) -> Duration {
        let began = Instant::now();
        self.room
            .send(RoomMessageEventContent::text_plain("are you there"))
            .await
            .expect("the message should be sent");
        began.elapsed()
    }

    fn sent(&self) -> usize {
        self.messages.lock().unwrap().len()
    }

    async fn lists_asked(&self) -> usize {
        member_requests(&self.server).await - self.lists
    }

    /// Carl got no key, and Bob got a new one.
    fn check_new_key(&self) {
        let shares = self.shares.lock().unwrap().clone();
        let bob = devices(&[(user_id!("@bob:localhost"), "BOBDEVICE")]);
        assert_eq!(shares, [bob], "a new key, not for Carl");
    }
}

/// Added for Dirac: after an absence a message waits for the sync to tell who
/// left meanwhile, and nothing more is asked for.
#[async_test]
async fn test_after_an_absence_a_message_waits_for_the_sync() {
    let away = Away::new().await;
    let (took, ()) =
        tokio::join!(away.send(), away.sync(Duration::from_millis(700), 1, away.removed()));
    assert!(took >= Duration::from_millis(700), "{took:?}");
    away.check_new_key();
    assert_eq!(away.sent(), 1);
    assert_eq!(away.lists_asked().await, 0);
}

/// Added for Dirac: so does what gets the room ready before a message.
#[async_test]
async fn test_after_an_absence_a_preparation_waits_for_the_sync() {
    let away = Away::new().await;
    let (prepared, ()) = tokio::join!(
        away.room.prepare_to_encrypt(),
        away.sync(Duration::from_millis(700), 1, away.removed())
    );
    assert!(prepared.unwrap());
    away.check_new_key();
    assert_eq!(away.lists_asked().await, 0);
}

/// Added for Dirac: where nothing happened meanwhile, the first answer lets
/// the message go with the key there is, and nothing is asked for.
#[async_test]
async fn test_after_an_absence_without_news_the_key_is_used_on() {
    let away = Away::new().await;
    away.sync(Duration::ZERO, 20, json!({})).await;
    let took = away.send().await;
    assert!(took < LONG, "{took:?}");
    assert_eq!(away.sent(), 1);
    assert!(away.shares.lock().unwrap().is_empty());
    assert_eq!(away.lists_asked().await, 0);
}

/// Added for Dirac: an answer that covers only the first of the rooms says
/// nothing of the others; the next one does.
#[async_test]
async fn test_after_an_absence_an_answer_without_the_room_does_not_count() {
    let away = Away::new().await;
    let sending = async {
        let took = away.send().await;
        assert!(took < LONG, "{took:?}");
    };
    let syncing = async {
        away.sync(Duration::ZERO, 21, json!({})).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(away.sent(), 0, "the sync has not told of the room");
        away.sync(Duration::ZERO, 21, away.removed()).await;
    };
    tokio::join!(sending, syncing);
    away.check_new_key();
    assert_eq!(away.lists_asked().await, 0);
}

/// Added for Dirac: the answer to a request from before the absence does not
/// count either.
#[async_test]
async fn test_after_an_absence_an_answer_from_before_does_not_count() {
    let away = Away::new().await;
    away.alice.set_news_wait_for_testing(Duration::from_secs(3));
    let sending = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        away.alice.was_away();
        away.send().await;
    };
    let syncing = away.sync(Duration::from_millis(600), 1, json!({}));
    tokio::join!(sending, syncing);
    away.check_new_key();
    assert_eq!(away.lists_asked().await, 1);
}

/// Added for Dirac: while the sync gets no answer, the member list of the
/// room is asked for instead, once, and the next message goes at once.
#[async_test]
async fn test_after_an_absence_without_a_sync_the_member_list_is_asked_for() {
    let away = Away::new().await;
    away.alice.set_news_wait_for_testing(Duration::from_secs(3));
    let took = away.send().await;
    assert!(took >= Duration::from_secs(3), "{took:?}");
    away.check_new_key();
    assert_eq!(away.lists_asked().await, 1);
    away.alice.set_news_wait_for_testing(LONG);
    let took = away.send().await;
    assert!(took < LONG, "{took:?}");
    assert_eq!(away.sent(), 2);
    assert_eq!(away.lists_asked().await, 1);
}

/// Added for Dirac: a member list asked for before the absence and still on
/// its way does not count either: another is asked for.
#[async_test]
async fn test_after_an_absence_a_list_asked_for_before_does_not_count() {
    let away = Away::new().await;
    away.alice.set_news_wait_for_testing(Duration::from_secs(3));
    *away.members.lock().unwrap() = ("join", Duration::from_secs(1));
    away.room.mark_members_missing();
    let loading = async { away.room.sync_members().await.unwrap() };
    let sending = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        *away.members.lock().unwrap() = ("leave", Duration::ZERO);
        away.alice.was_away();
        away.send().await;
    };
    tokio::join!(loading, sending);
    away.check_new_key();
    assert_eq!(away.lists_asked().await, 2);
}

/// Added for Dirac: a message in a room that is not encrypted waits for
/// nothing.
#[async_test]
async fn test_after_an_absence_an_unencrypted_room_does_not_wait() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room = server.sync_joined_room(&client, room_id!("!lobby:localhost")).await;
    room.mark_members_synced();
    server.mock_room_state_encryption().plain().mount().await;
    server.mock_room_send().ok(ruma::event_id!("$sent")).mount().await;
    client.was_away();
    let began = Instant::now();
    room.send(RoomMessageEventContent::text_plain("hello")).await.unwrap();
    assert!(began.elapsed() < Duration::from_secs(2));
}

/// Added for Dirac: Alice's room is ready and her sync that tells of other
/// users' devices fails, while Bob signs in with a phone nobody tells her of.
struct Untold {
    server: MatrixMockServer,
    alice: Client,
    bob: Client,
    room: Room,
    shares: Shares,
    messages: Arc<Mutex<Vec<Value>>>,
    /// Whether the sync fails.
    fails: Arc<Mutex<bool>>,
    /// How often devices were asked for before.
    queries: usize,
    syncing: tokio::task::JoinHandle<()>,
}

impl Drop for Untold {
    fn drop(&mut self) {
        self.syncing.abort();
    }
}

impl Untold {
    async fn new(config: RequestConfig) -> Self {
        let server = MatrixMockServer::new().await;
        let room_id = room_id!("!hall:localhost");
        let members = [user_id!("@alice:localhost"), user_id!("@bob:localhost")];
        let (alice, bob, room) =
            encrypted_room_asked_with(&server, room_id, &members, config).await;
        let shares = record_shares(&server, Default::default()).await;
        let messages = record_messages(&server).await;

        let fails = Arc::new(Mutex::new(false));
        Mock::given(method("POST"))
            .and(path_regex(r"/org.matrix.simplified_msc3575/sync$"))
            .respond_with({
                let fails = fails.clone();
                move |_: &Request| match *fails.lock().unwrap() {
                    true => ResponseTemplate::new(500)
                        .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "test" })),
                    false => ResponseTemplate::new(200)
                        .set_body_json(json!({ "pos": "1", "lists": {}, "rooms": {} }))
                        .set_delay(Duration::from_millis(50)),
                }
            })
            .mount(server.server())
            .await;
        let sync = alice
            .sliding_sync("enc")
            .unwrap()
            .with_e2ee_extension(assign!(E2EE::default(), { enabled: true }))
            .build()
            .await
            .unwrap();
        let syncing = tokio::spawn(async move {
            // The loop may end over failures that last: it is begun again.
            loop {
                let mut answers = Box::pin(sync.sync());
                while answers.next().await.is_some() {}
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let mut untold =
            Self { server, alice, bob, room, shares, messages, fails, queries: 0, syncing };
        // The sync has a position before it fails: without one, everyone's
        // devices are out of date anyway.
        untold.answered().await;
        assert!(untold.room.prepare_to_encrypt().await.expect("the room should get ready"));
        untold.shares.lock().unwrap().clear();
        untold
            .server
            .set_up_new_device_for_encryption(
                &untold.bob,
                &owned_device_id!("BOBPHONE"),
                Vec::new(),
            )
            .await;
        assert!(untold.room.encryption_ready_unchanged().await, "nothing was told");
        untold.queries = untold.asked().await.len();
        *untold.fails.lock().unwrap() = true;
        untold.answered().await;
        untold
    }

    /// Waits until the sync was answered a few times more, however.
    async fn answered(&self) {
        let received = async || {
            let all = self.server.server().received_requests().await.unwrap();
            all.iter().filter(|request| request.url.path().ends_with("/sync")).count()
        };
        let before = received().await;
        tokio::time::timeout(Duration::from_secs(60), async {
            while received().await < before + 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the sync should go on");
    }

    /// Whose devices Alice asked for since, request by request.
    async fn asked(&self) -> Vec<Vec<String>> {
        let token = format!("Bearer {}", self.alice.access_token().expect("she is signed in"));
        let requests = self.server.server().received_requests().await.unwrap();
        let queries = requests.iter().filter(|request| {
            request.url.path().ends_with("/keys/query")
                && request.headers.get("authorization").is_some_and(|value| value == token.as_str())
        });
        let users = queries.map(|request| {
            let body = request.body_json::<Value>().unwrap();
            body["device_keys"].as_object().unwrap().keys().cloned().collect()
        });
        users.skip(self.queries).collect()
    }

    /// Waits until the sync let the room's readiness stand, or no longer.
    async fn until_ready(&self, ready: bool) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while self.room.encryption_ready_unchanged().await != ready {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the sync should have come to it")
    }

    /// Alice's other room, with `other` in it.
    async fn attic_with(&self, other: &UserId) -> Room {
        let (alice, attic) = (user_id!("@alice:localhost"), room_id!("!attic:localhost"));
        let f = EventFactory::new().room(attic);
        Mock::given(method("GET"))
            .and(path_regex(r"attic.*/members$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "chunk": [
                f.member(alice).sender(alice).into_raw::<Value>(),
                f.member(other).sender(other).into_raw::<Value>(),
            ] })))
            .with_priority(1)
            .mount(self.server.server())
            .await;
        self.server
            .mock_sync()
            .ok_and_run(&self.alice, |builder| {
                builder.add_joined_room(
                    JoinedRoomBuilder::new(attic)
                        .add_state_event(f.member(alice).sender(alice))
                        .add_state_event(f.member(other).sender(other))
                        .add_state_event(f.room_encryption().sender(alice)),
                );
            })
            .await;
        self.alice.get_room(attic).expect("Alice should know the room")
    }

    /// From now on, the homeserver fails over `times` questions for devices:
    /// one is asked four times within its five seconds.
    async fn fail_over_devices(&self, times: u64) {
        Mock::given(method("POST"))
            .and(path_regex(r"/keys/query$"))
            .respond_with(
                ResponseTemplate::new(500)
                    .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "test" })),
            )
            .up_to_n_times(times)
            .with_priority(1)
            .mount(self.server.server())
            .await;
    }

    /// From now on, the first question for devices is answered `after` a while.
    async fn answer_about_devices_after(&self, after: Duration) {
        // What the homeserver answers.
        let answer = reqwest::Client::new()
            .post(self.alice.homeserver().join("/_matrix/client/v3/keys/query").unwrap())
            .bearer_auth(self.bob.access_token().expect("he is signed in"))
            .header("content-type", "application/json")
            .body(r#"{"device_keys":{"@alice:localhost":[],"@bob:localhost":[]}}"#)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let answer: Value = serde_json::from_slice(&answer).unwrap();
        Mock::given(method("POST"))
            .and(path_regex(r"/keys/query$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer).set_delay(after))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(self.server.server())
            .await;
    }

    /// From now on, `times` questions for devices get no answer.
    async fn say_nothing_of_devices(&self, times: u64) {
        Mock::given(method("POST"))
            .and(path_regex(r"/keys/query$"))
            .respond_with(ResponseTemplate::new(500).set_delay(Duration::from_secs(60)))
            .up_to_n_times(times)
            .with_priority(1)
            .mount(self.server.server())
            .await;
    }

    /// From now on, the connection of `times` such requests is lost.
    async fn cut_off(&self, path: &str, times: u64) {
        Mock::given(path_regex(path))
            .respond_with_err(|_: &Request| {
                std::io::Error::from(std::io::ErrorKind::ConnectionReset)
            })
            .up_to_n_times(times)
            .with_priority(1)
            .mount(self.server.server())
            .await;
    }

    /// How long a message to the room is held.
    async fn held(&self, body: &str) -> Duration {
        let began = Instant::now();
        self.say(&self.room, body).await;
        began.elapsed()
    }

    async fn say(&self, room: &Room, body: &str) {
        room.send(RoomMessageEventContent::text_plain(body))
            .await
            .expect("the message should be sent");
    }
}

/// Added for Dirac: while the sync that tells of other users' devices fails,
/// a device that signed in meanwhile gets the key of the next message too: the
/// members' devices are asked for, nobody's twice within a minute.
#[async_test]
async fn test_a_device_nothing_told_of_while_the_sync_fails_gets_the_key() {
    let untold = Untold::new(RequestConfig::new().disable_retry()).await;
    let bob_id = user_id!("@bob:localhost");
    untold.say(&untold.room, "to the phone as well").await;
    assert_eq!(*untold.shares.lock().unwrap(), [devices(&[(bob_id, "BOBPHONE")])]);
    let everyone = vec!["@alice:localhost", "@bob:localhost"];
    assert_eq!(untold.asked().await, [everyone.clone()]);
    untold.say(&untold.room, "and again").await;
    assert_eq!(untold.asked().await, [everyone.clone()], "asked once");

    // Another room with him in it: he was asked about.
    let attic = untold.attic_with(bob_id).await;
    untold.say(&attic, "up here").await;
    assert_eq!(untold.asked().await, [everyone.clone()], "nobody is asked about twice");
    assert_eq!(
        untold.shares.lock().unwrap().last(),
        Some(&devices(&[(bob_id, "BOBDEVICE"), (bob_id, "BOBPHONE")]))
    );

    // The sync answers for a while, and then fails again.
    let shared = untold.shares.lock().unwrap().len();
    *untold.fails.lock().unwrap() = false;
    untold.answered().await;
    untold.say(&untold.room, "while it answers").await;
    assert_eq!(untold.asked().await, [everyone.clone()], "nothing to ask for");
    *untold.fails.lock().unwrap() = true;
    untold.until_ready(false).await;
    untold.say(&untold.room, "once more").await;
    assert_eq!(untold.asked().await, [everyone.clone(), everyone]);
    assert_eq!(untold.shares.lock().unwrap().len(), shared, "everyone had the key");
    assert_eq!(untold.messages.lock().unwrap().len(), 5);
}

/// Added for Dirac: a device that signed in after that question gets the key
/// once a minute has passed, by one request for everyone asked about before it,
/// at most one a minute for all rooms.
#[async_test]
async fn test_untold_devices_are_asked_for_again_after_a_minute() {
    let untold = Untold::new(RequestConfig::new().disable_retry()).await;
    let bob_id = user_id!("@bob:localhost");
    let carol_id = user_id!("@carol:localhost");
    let carol = untold
        .server
        .client_builder_for_crypto_end_to_end(carol_id, device_id!("CAROLDEVICE"))
        .build()
        .await;
    untold.server.mock_sync().ok_and_run(&carol, |_| {}).await;
    let attic = untold.attic_with(carol_id).await;
    untold.say(&untold.room, "to the phone as well").await;
    untold.say(&attic, "up here").await;
    let before = untold.asked().await.len();

    untold
        .server
        .set_up_new_device_for_encryption(&untold.bob, &owned_device_id!("BOBTABLET"), Vec::new())
        .await;
    untold.alice.age_device_news(Duration::from_secs(50));
    untold.say(&untold.room, "too early").await;
    assert_eq!(untold.asked().await.len(), before);

    untold.alice.age_device_news(Duration::from_secs(10));
    untold.say(&untold.room, "to the tablet as well").await;
    let everyone = vec!["@alice:localhost", "@bob:localhost", "@carol:localhost"];
    assert_eq!(untold.asked().await[before..], [everyone]);
    assert_eq!(untold.shares.lock().unwrap().last(), Some(&devices(&[(bob_id, "BOBTABLET")])));
    untold.say(&attic, "and here").await;
    untold.say(&untold.room, "and again").await;
    assert_eq!(untold.asked().await.len(), before + 1, "once a minute for all rooms");
}

/// Added for Dirac: a question that fails is asked again for the same message
/// first; one that goes on failing, or is not answered, does not hold the
/// message for long, and the next one waits for a while.
#[async_test]
async fn test_a_failed_question_for_untold_devices_holds_no_message() {
    // A question is given up after six seconds.
    let untold = Untold::new(RequestConfig::new().timeout(Duration::from_secs(6))).await;
    let phone = devices(&[(user_id!("@bob:localhost"), "BOBPHONE")]);
    untold.say_nothing_of_devices(1).await;
    let began = Instant::now();
    untold.say(&untold.room, "without an answer").await;
    assert!(began.elapsed() < Duration::from_secs(9), "{:?}", began.elapsed());
    untold.say(&untold.room, "and again").await;
    assert_eq!(untold.asked().await.len(), 1, "not asked again at once");
    assert!(untold.shares.lock().unwrap().is_empty());
    assert_eq!(untold.messages.lock().unwrap().len(), 2);

    tokio::time::sleep(Duration::from_secs(2)).await;
    untold.alice.age_device_news(Duration::from_secs(5));
    Mock::given(method("POST"))
        .and(path_regex(r"/keys/query$"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "test" })),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(untold.server.server())
        .await;
    untold.say(&untold.room, "it takes a moment").await;
    assert_eq!(untold.asked().await.len(), 3);
    assert_eq!(*untold.shares.lock().unwrap(), [phone]);
    assert_eq!(untold.messages.lock().unwrap().len(), 3);
}

/// Added for Dirac: while another room's question for devices, whose members
/// have to be known, is not answered, one message waits for it, and those
/// after it go at once.
#[async_test]
async fn test_a_question_of_another_room_holds_one_message() {
    let untold = Untold::new(RequestConfig::new()).await;
    let dave = "@dave:localhost";
    let attic = untold.attic_with(user_id!("@dave:localhost")).await;
    untold.say_nothing_of_devices(u64::MAX).await;
    let needed = tokio::spawn(async move { attic.prepare_to_encrypt().await.is_ok() });
    // The attic's, not one that the sync sends for him alone.
    tokio::time::timeout(Duration::from_secs(60), async {
        while !untold.asked().await.contains(&vec!["@alice:localhost".to_owned(), dave.to_owned()])
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the attic's devices should be asked for");
    assert!(untold.held("behind the attic").await < Duration::from_secs(9));
    let next = untold.held("and again").await + untold.held("and once more").await;
    assert!(next < Duration::from_secs(2), "{next:?}");
    assert!(!needed.is_finished(), "the attic's question goes on");
    needed.abort();
}

/// Added for Dirac: while no question for devices is answered, the pause after
/// one grows also when the sync answers in between.
#[async_test]
async fn test_the_pause_after_an_unanswered_question_outlasts_an_answer_of_the_sync() {
    // A question is given up after six seconds.
    let untold = Untold::new(RequestConfig::new().timeout(Duration::from_secs(6))).await;
    untold.say_nothing_of_devices(u64::MAX).await;
    // After the third in a row the pause is 20 seconds.
    for body in ["first", "second", "third"] {
        untold.alice.age_device_news(Duration::from_secs(60));
        let held = untold.held(body).await;
        assert!(held < Duration::from_secs(9), "{body}: {held:?}");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert_eq!(untold.asked().await.len(), 3);
    let since = Instant::now();
    *untold.fails.lock().unwrap() = false;
    untold.answered().await;
    *untold.fails.lock().unwrap() = true;
    untold.answered().await;
    assert!(since.elapsed() < Duration::from_secs(20), "too slow to tell: {:?}", since.elapsed());
    let held = untold.held("in the pause").await;
    assert!(held < Duration::from_secs(2), "{held:?}");
    assert_eq!(untold.asked().await.len(), 3);
}

/// Added for Dirac: a question for devices whose connection is lost is sent
/// again before the message goes.
#[async_test]
async fn test_a_question_for_untold_devices_is_asked_again_over_a_new_connection() {
    let untold = Untold::new(RequestConfig::new()).await;
    untold.cut_off(r"/keys/query$", 1).await;
    untold.say(&untold.room, "to the phone as well").await;
    let phone = devices(&[(user_id!("@bob:localhost"), "BOBPHONE")]);
    assert_eq!(*untold.shares.lock().unwrap(), [phone]);
    assert_eq!(untold.messages.lock().unwrap().len(), 1);
}

/// Added for Dirac: when the devices were asked for in vain while a message
/// was written, they are asked for again before it goes.
#[async_test]
async fn test_a_message_asks_again_for_devices_asked_for_in_vain_before_it() {
    let untold = Untold::new(RequestConfig::new()).await;
    untold.fail_over_devices(4).await;
    assert!(untold.room.prepare_to_encrypt().await.expect("it goes on without"));
    let asked = untold.asked().await.len();
    assert!(asked > 0);
    assert!(untold.room.prepare_to_encrypt().await.expect("it goes on without"));
    assert_eq!(untold.asked().await.len(), asked, "not again before a message");
    assert!(untold.shares.lock().unwrap().is_empty());

    untold.say(&untold.room, "to the phone as well").await;
    let phone = devices(&[(user_id!("@bob:localhost"), "BOBPHONE")]);
    assert_eq!(*untold.shares.lock().unwrap(), [phone]);
}

/// Added for Dirac: a message written while the room is got ready does not
/// wait for the devices once more after that waited for them.
#[async_test]
async fn test_a_message_behind_an_unanswered_question_waits_no_longer_in_all() {
    let untold = Untold::new(RequestConfig::new()).await;
    untold.say_nothing_of_devices(u64::MAX).await;
    let room = untold.room.clone();
    let ready = tokio::spawn(async move { room.prepare_to_encrypt().await });
    tokio::time::timeout(Duration::from_secs(60), async {
        while untold.asked().await.is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the devices should be asked for");
    let held = untold.held("behind it").await;
    assert!(held < Duration::from_secs(9), "{held:?}");
    let next = untold.held("and again").await;
    assert!(next < Duration::from_secs(2), "{next:?}");
    assert_eq!(untold.asked().await.len(), 1);
    assert!(ready.await.unwrap().expect("it goes on without"));
}

/// Added for Dirac: an answer about devices that comes after the message went
/// without it counts for the next one, without another question.
#[async_test]
async fn test_a_late_answer_about_untold_devices_is_kept() {
    let untold = Untold::new(RequestConfig::new()).await;
    untold.answer_about_devices_after(Duration::from_secs(8)).await;
    let held = untold.held("without an answer").await;
    assert!(held < Duration::from_millis(7500), "{held:?}");
    assert!(untold.shares.lock().unwrap().is_empty());

    let phone = devices(&[(user_id!("@bob:localhost"), "BOBPHONE")]);
    tokio::time::timeout(Duration::from_secs(60), async {
        while untold.shares.lock().unwrap().is_empty() {
            untold.say(&untold.room, "once it is there").await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the phone should get the key");
    assert_eq!(*untold.shares.lock().unwrap(), [phone]);
    assert_eq!(untold.asked().await.len(), 1, "one question");
}

/// Added for Dirac: a message that did not go out asks for the devices again
/// when it is sent again.
#[async_test]
async fn test_a_message_that_did_not_go_out_asks_for_untold_devices_again() {
    let untold = Untold::new(RequestConfig::new()).await;
    untold.fail_over_devices(4).await;
    untold.cut_off(r"/send/m.room.encrypted/", 1).await;
    let words = || RoomMessageEventContent::text_plain("over a lost connection");
    untold.room.send(words()).await.expect_err("nothing gets through");
    assert!(untold.shares.lock().unwrap().is_empty());

    untold.room.send(words()).await.expect("the message should be sent");
    let phone = devices(&[(user_id!("@bob:localhost"), "BOBPHONE")]);
    assert_eq!(*untold.shares.lock().unwrap(), [phone]);
    assert_eq!(untold.messages.lock().unwrap().len(), 1);
}

/// Added for Dirac: a question that is only late is not asked a second time: a
/// message right after the preparation gave up waits for the same answer.
#[async_test]
async fn test_a_message_waits_for_the_late_answer_a_preparation_asked_for() {
    let untold = Untold::new(RequestConfig::new()).await;
    untold.answer_about_devices_after(Duration::from_secs(8)).await;
    assert!(untold.room.prepare_to_encrypt().await.expect("it goes on without"));
    assert!(untold.shares.lock().unwrap().is_empty());
    let held = untold.held("to the phone as well").await;
    assert!(held < Duration::from_millis(4900), "as soon as it is there: {held:?}");
    let phone = devices(&[(user_id!("@bob:localhost"), "BOBPHONE")]);
    assert_eq!(*untold.shares.lock().unwrap(), [phone]);
    assert_eq!(untold.asked().await.len(), 1);
}

/// Added for Dirac: while a question is under way nobody asks a second time, and
/// one message waits for it, no longer than five seconds.
#[async_test]
async fn test_nobody_asks_about_devices_again_while_a_question_is_under_way() {
    let untold = Untold::new(RequestConfig::new()).await;
    untold.answer_about_devices_after(Duration::from_secs(25)).await;
    let began = Instant::now();
    assert!(untold.room.prepare_to_encrypt().await.expect("it goes on without"));
    let first = untold.held("the first").await;
    assert!(first < Duration::from_secs(7), "{first:?}");
    while began.elapsed() < Duration::from_secs(20) {
        let held = untold.held("one more").await;
        assert!(held < Duration::from_secs(2), "{held:?}");
        assert!(untold.room.prepare_to_encrypt().await.expect("it goes on without"));
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert!(began.elapsed() < Duration::from_secs(25), "too slow to tell");
    assert_eq!(untold.asked().await.len(), 1);
}

/// Added for Dirac: what a message waited for after an absence counts: it waits
/// five seconds in all.
#[async_test]
async fn test_a_message_after_an_absence_waits_no_longer_for_untold_devices() {
    let untold = Untold::new(RequestConfig::new()).await;
    untold.say_nothing_of_devices(u64::MAX).await;
    untold.alice.was_away();
    let held = untold.held("back").await;
    assert!(held < Duration::from_secs(7), "{held:?}");
    assert_eq!(untold.asked().await.len(), 1);
}
