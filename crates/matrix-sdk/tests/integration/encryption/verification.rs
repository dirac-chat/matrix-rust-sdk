// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

use std::{
    assert_matches,
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::FutureExt;
use matrix_sdk::{
    Client,
    config::RequestConfig,
    encryption::{
        VerificationState,
        verification::{Verification, VerificationRequestState},
    },
    test_utils::{
        logged_in_client_with_server,
        mocks::{
            MatrixMockServer,
            encryption::{Lost, PendingToDeviceMessages},
        },
    },
};
use matrix_sdk_base::crypto::vodozemac::{
    Curve25519PublicKey, Curve25519SecretKey, Ed25519SecretKey, sas::Sas as OlmSas,
};
use matrix_sdk_test::{JoinedRoomBuilder, async_test, test_json::keys_query_sets::sign_json};
use ruma::{
    CanonicalJsonValue, DeviceId, MilliSecondsSinceUnixEpoch, UserId,
    api::client::keys::get_keys,
    device_id,
    events::{AnySyncMessageLikeEvent, key::verification::VerificationMethod},
    owned_device_id, owned_user_id, room_id, user_id,
};
use serde_json::{Value, json};
use strass::assert_let;
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{body_json, header, method, path, path_regex},
};

async fn bootstrap_cross_signing(client: &Client) {
    client.encryption().bootstrap_cross_signing(None).await.unwrap();

    let status = client.encryption().cross_signing_status().await.unwrap();
    assert!(status.is_complete());
}

#[async_test]
async fn test_own_verification() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;

    let user_id = owned_user_id!("@alice:example.org");
    let device_id = owned_device_id!("4L1C3");
    let alice = server.client_builder_for_crypto_end_to_end(&user_id, &device_id).build().await;
    // Subscribe to verification state updates
    let mut verification_state_subscriber = alice.encryption().verification_state();
    assert_eq!(alice.encryption().verification_state().get(), VerificationState::Unknown);

    // We don't know our own identity yet, so the state stays unknown rather
    // than flashing unverified.
    alice.encryption().wait_for_e2ee_initialization_tasks().await;
    assert_eq!(alice.encryption().verification_state().get(), VerificationState::Unknown);

    // Have Alice bootstrap cross-signing.
    bootstrap_cross_signing(&alice).await;

    // The local device is considered verified by default, we need a keys query
    // to run
    let own_device = alice.encryption().get_device(&user_id, &device_id).await.unwrap().unwrap();
    assert!(own_device.is_verified());
    assert!(!own_device.is_deleted());

    // Bootstrapping re-queries our own keys, so the device is cross-signed
    // straight away.
    assert_eq!(
        verification_state_subscriber.next().now_or_never().flatten().unwrap(),
        VerificationState::Verified
    );
    assert_eq!(alice.encryption().verification_state().get(), VerificationState::Verified);

    // Manually re-verifying doesn't change the outcome.
    own_device.verify().await.unwrap();
    assert!(own_device.is_verified());

    // Bootstrapping signed the user identity we created.
    let user_identity = alice.encryption().get_user_identity(&user_id).await.unwrap().unwrap();

    assert_eq!(user_identity.user_id(), user_id);
    assert!(user_identity.is_verified());

    let master_pub_key = user_identity.master_key();
    assert_eq!(master_pub_key.user_id(), user_id);
    assert!(!master_pub_key.keys().is_empty());
    assert_eq!(master_pub_key.keys().iter().count(), 1);

    // Manually re-verifying doesn't change the outcome.
    user_identity.verify().await.unwrap();
    assert!(user_identity.is_verified());
}

#[async_test]
async fn test_bootstrap_cross_signing_succeeds_when_querying_own_keys_fails() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    // Only the keys query made by the bootstrap fails, later ones reach the
    // preset.
    server
        .mock_query_keys()
        .expect_any_access_token()
        .error500()
        .with_priority(1)
        .up_to_n_times(1)
        .mount()
        .await;

    let user_id = owned_user_id!("@alice:example.org");
    let device_id = owned_device_id!("4L1C3");
    let alice = server.client_builder_for_crypto_end_to_end(&user_id, &device_id).build().await;
    alice.encryption().wait_for_e2ee_initialization_tasks().await;

    // The signatures were uploaded, so failing to query our own keys afterwards
    // doesn't fail the bootstrap. The state isn't recomputed, so it stays
    // unknown.
    bootstrap_cross_signing(&alice).await;
    assert_eq!(alice.encryption().verification_state().get(), VerificationState::Unknown);

    // A later keys query, triggered by a sync, still picks up the cross-signing
    // state.
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    assert_eq!(alice.encryption().verification_state().get(), VerificationState::Verified);
}

#[async_test]
async fn test_reset_cross_signing_resets_verification() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;

    let user_id = owned_user_id!("@alice:example.org");
    let device_id = owned_device_id!("4L1C3");
    let alice = server.client_builder_for_crypto_end_to_end(&user_id, &device_id).build().await;

    // Subscribe to verification state updates
    let mut verification_state_subscriber = alice.encryption().verification_state();
    assert_eq!(alice.encryption().verification_state().get(), VerificationState::Unknown);

    // Have Alice bootstrap cross-signing.
    bootstrap_cross_signing(&alice).await;

    // The device is cross-signed straight away.
    assert_eq!(
        verification_state_subscriber.next().now_or_never().unwrap().unwrap(),
        VerificationState::Verified
    );
    assert_eq!(alice.encryption().verification_state().get(), VerificationState::Verified);

    let device_id = owned_device_id!("AliceDevice2");
    let alice2 = server.client_builder_for_crypto_end_to_end(&user_id, &device_id).build().await;

    // Have Alice bootstrap cross-signing again, this time on her second device.
    bootstrap_cross_signing(&alice2).await;

    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;

    // The device shouldn't be cross-signed anymore.
    assert_eq!(alice.encryption().verification_state().get(), VerificationState::Unverified);
    assert_eq!(
        verification_state_subscriber.next().now_or_never().unwrap().unwrap(),
        VerificationState::Unverified
    );
}

#[async_test]
async fn test_unchecked_mutual_verification() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;

    let user_id = owned_user_id!("@alice:example.org");
    let device_id = owned_device_id!("4L1C3");
    let alice = server.client_builder_for_crypto_end_to_end(&user_id, &device_id).build().await;

    let bob_user_id = owned_user_id!("@bob:example.org");
    let bob_device_id = owned_device_id!("B0B0B0B0B");

    let bob =
        server.client_builder_for_crypto_end_to_end(&bob_user_id, &bob_device_id).build().await;

    let alice_verifies_bob =
        alice.encryption().get_verification(bob.user_id().unwrap(), "flow_id").await;
    assert!(alice_verifies_bob.is_none());

    let alice_verifies_bob_request =
        alice.encryption().get_verification_request(&bob_user_id, "flow_id").await;
    assert!(alice_verifies_bob_request.is_none());

    let alice_bob_device =
        alice.encryption().get_device(&bob_user_id, &bob_device_id).await.unwrap();
    assert!(alice_bob_device.is_none());

    // Have both Alice and Bob bootstrap cross-signing.
    bootstrap_cross_signing(&alice).await;
    bootstrap_cross_signing(&bob).await;

    // Have Alice and Bob upload their signed device keys.
    server.mock_sync().ok_and_run(&alice, |_builder| {}).await;
    server.mock_sync().ok_and_run(&bob, |_builder| {}).await;

    // Have Alice track Bob, so she queries his keys later.
    {
        let alice_olm = alice.olm_machine_for_testing().await;
        let alice_olm = alice_olm.as_ref().unwrap();
        alice_olm.update_tracked_users([bob_user_id.as_ref()]).await.unwrap();
    }

    // Run a sync so we do send outgoing requests, including the /keys/query for
    // getting bob's identity.
    server.mock_sync().ok_and_run(&alice, |_builder| {}).await;

    // From the point of view of Alice, Bob now has a device.
    let alice_bob_device = alice
        .encryption()
        .get_device(&bob_user_id, &bob_device_id)
        .await
        .unwrap()
        .expect("alice sees bob's device");

    assert!(!alice_bob_device.is_verified());
    assert!(!alice_bob_device.is_deleted());
    assert!(alice_bob_device.verify().await.is_err(), "can't sign the device of another user");

    let alice_bob_ident = alice
        .encryption()
        .get_user_identity(&bob_user_id)
        .await
        .unwrap()
        .expect("alice sees bob's identity");

    alice_bob_ident.verify().await.unwrap();

    // Notify Alice's devices that some identify changed, so it does another
    // /keys/query request.
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_change_device(&bob_user_id);
        })
        .await;

    let alice_bob_ident = alice
        .encryption()
        .get_user_identity(&bob_user_id)
        .await
        .unwrap()
        .expect("alice sees bob's identity");
    assert_eq!(alice_bob_ident.user_id(), bob_user_id);
    assert!(alice_bob_ident.is_verified());

    let master_pub_key = alice_bob_ident.master_key();
    assert_eq!(master_pub_key.user_id(), bob_user_id);
    assert!(!master_pub_key.keys().is_empty());
    assert_eq!(master_pub_key.keys().iter().count(), 1);

    let alice_bob_device = alice
        .encryption()
        .get_device(&bob_user_id, &bob_device_id)
        .await
        .unwrap()
        .expect("alice sees bob's device");
    assert!(alice_bob_device.is_verified());
    assert!(alice_bob_device.is_verified_with_cross_signing());
}

// Changed for Dirac: a request read from the room's history is taken in.
#[async_test]
async fn test_request_read_from_the_history_is_taken_in() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;

    let alice_id = owned_user_id!("@alice:example.org");
    let alice = server
        .client_builder_for_crypto_end_to_end(&alice_id, &owned_device_id!("4L1C3"))
        .build()
        .await;
    let bob_id = owned_user_id!("@bob:example.org");
    let bob_device_id = owned_device_id!("B0B0B0B0B");
    let bob = server.client_builder_for_crypto_end_to_end(&bob_id, &bob_device_id).build().await;
    bootstrap_cross_signing(&alice).await;
    bootstrap_cross_signing(&bob).await;
    server.mock_sync().ok_and_run(&alice, |_builder| {}).await;
    server.mock_sync().ok_and_run(&bob, |_builder| {}).await;
    {
        let olm = alice.olm_machine_for_testing().await;
        olm.as_ref().unwrap().update_tracked_users([bob_id.as_ref()]).await.unwrap();
    }
    server.mock_sync().ok_and_run(&alice, |_builder| {}).await;
    assert!(alice.encryption().get_device(&bob_id, &bob_device_id).await.unwrap().is_some());

    // Bob asked in their direct chat before Alice joined it, so no sync
    // brought it.
    let room_id = room_id!("!direct:example.org");
    let member = |user: &str| -> serde_json::Value {
        json!({
            "type": "m.room.member",
            "event_id": format!("$member_{}", &user[1..6]),
            "sender": user,
            "state_key": user,
            "origin_server_ts": 1,
            "content": { "membership": "join" },
        })
    };
    let in_room = |users: &[&str], room_id: &ruma::RoomId| {
        let events: Vec<serde_json::Value> = users.iter().map(|user| member(user)).collect();
        let state = events.iter().map(|event| serde_json::from_value(event.clone()).unwrap());
        let room = JoinedRoomBuilder::new(room_id)
            .add_state_bulk(state.collect::<Vec<_>>())
            .set_joined_members_count(users.len() as u32);
        let chunk = events.into_iter().map(|event| serde_json::from_value(event).unwrap());
        (room, chunk.collect::<Vec<_>>())
    };
    let (direct, members) = in_room(&[alice_id.as_str(), bob_id.as_str()], room_id);
    server.mock_get_members().ok(members).mount().await;
    server.sync_room(&alice, direct).await;

    let request = |event_id: &str, sender: &str| -> AnySyncMessageLikeEvent {
        serde_json::from_value(json!({
            "type": "m.room.message",
            "event_id": event_id,
            "sender": sender,
            "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
            "content": {
                "msgtype": "m.key.verification.request",
                "body": "Bob is asking to verify your key",
                "from_device": bob_device_id,
                "methods": ["m.sas.v1"],
                "to": alice_id,
            },
        }))
        .unwrap()
    };
    let event_id = "$request_before_the_join";
    assert!(alice.encryption().get_verification_request(&bob_id, event_id).await.is_none());

    let asked = request(event_id, bob_id.as_str());
    alice.encryption().receive_room_verification_event(room_id, &asked, None).await.unwrap();

    let taken = alice
        .encryption()
        .get_verification_request(&bob_id, event_id)
        .await
        .expect("the request read from the history is known");
    assert_eq!(taken.room_id(), Some(room_id));
    assert!(!taken.we_started());
    assert!(!taken.is_cancelled());

    // Bob cancelled it later in the same history: the request is over.
    let cancel: AnySyncMessageLikeEvent = serde_json::from_value(json!({
        "type": "m.key.verification.cancel",
        "event_id": "$cancelled_before_the_join",
        "sender": bob_id,
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "content": {
            "code": "m.user",
            "reason": "Bob changed his mind",
            "m.relates_to": { "rel_type": "m.reference", "event_id": event_id },
        },
    }))
    .unwrap();
    alice.encryption().receive_room_verification_event(room_id, &cancel, None).await.unwrap();
    assert!(taken.is_cancelled(), "the cancel later in the history ends the request");

    // A message that is not a request is not one.
    let message: AnySyncMessageLikeEvent = serde_json::from_value(json!({
        "type": "m.room.message",
        "event_id": "$hello",
        "sender": bob_id,
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "content": { "msgtype": "m.text", "body": "hello" },
    }))
    .unwrap();
    alice.encryption().receive_room_verification_event(room_id, &message, None).await.unwrap();
    assert!(alice.encryption().get_verification_request(&bob_id, "$hello").await.is_none());

    // Nor is a request from someone who is not the other member of the
    // direct chat.
    let carol = "@carol:example.org";
    let from_carol = request("$from_carol", carol);
    alice.encryption().receive_room_verification_event(room_id, &from_carol, None).await.unwrap();
    let carol_id = user_id!("@carol:example.org");
    assert!(alice.encryption().get_verification_request(carol_id, "$from_carol").await.is_none());

    // A group room's history is not read for requests.
    let group_id = room_id!("!group:example.org");
    let (group, members) = in_room(&[alice_id.as_str(), bob_id.as_str(), carol], group_id);
    server.mock_get_members().ok(members).mount().await;
    server.sync_room(&alice, group).await;
    let in_a_group = request("$in_a_group", bob_id.as_str());
    alice.encryption().receive_room_verification_event(group_id, &in_a_group, None).await.unwrap();
    assert!(alice.encryption().get_verification_request(&bob_id, "$in_a_group").await.is_none());

    // Changed for Dirac: Bob asks again, and another device of Alice's
    // answers, which this device reads only late, from the request's
    // relations, say. The request ends here, sending nothing, and Bob's next
    // request is not cancelled with it. An answer from a device Alice's does
    // not know ends nothing.
    let other_id = owned_device_id!("0TH3R");
    let other = server.client_builder_for_crypto_end_to_end(&alice_id, &other_id).build().await;
    server.mock_sync().ok_and_run(&other, |_builder| {}).await;
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_change_device(&alice_id);
        })
        .await;
    assert!(alice.encryption().get_device(&alice_id, &other_id).await.unwrap().is_some());

    let asked = request("$asked_again", bob_id.as_str());
    alice.encryption().receive_room_verification_event(room_id, &asked, None).await.unwrap();
    let asked = alice.encryption().get_verification_request(&bob_id, "$asked_again").await.unwrap();
    assert!(!asked.is_cancelled(), "the request Bob cancelled before is over");

    let answer = |event_id: &str, device: &str| -> AnySyncMessageLikeEvent {
        serde_json::from_value(json!({
            "type": "m.key.verification.ready",
            "event_id": event_id,
            "sender": alice_id,
            "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
            "content": {
                "from_device": device,
                "methods": ["m.sas.v1"],
                "m.relates_to": { "rel_type": "m.reference", "event_id": "$asked_again" },
            },
        }))
        .unwrap()
    };
    let sent_by = |device: &str| matrix_sdk::deserialized_responses::EncryptionInfo {
        sender: alice_id.clone(),
        sender_device: Some(device.into()),
        forwarder: None,
        algorithm_info: matrix_sdk::deserialized_responses::AlgorithmInfo::MegolmV1AesSha2 {
            curve25519_key: "key".to_owned(),
            sender_claimed_keys: Default::default(),
            session_id: None,
            ratchet_id: None,
        },
        verification_state: matrix_sdk::deserialized_responses::VerificationState::Verified,
    };
    let unknown = sent_by("UNKN0WN");
    let from_unknown = answer("$from_unknown", "UNKN0WN");
    alice
        .encryption()
        .receive_room_verification_event(room_id, &from_unknown, Some(&unknown))
        .await
        .unwrap();
    assert!(!asked.is_cancelled(), "an unknown device's answer ends nothing");

    let other_info = sent_by("0TH3R");
    let from_other = answer("$from_other", "0TH3R");
    alice
        .encryption()
        .receive_room_verification_event(room_id, &from_other, Some(&other_info))
        .await
        .unwrap();
    assert!(asked.is_cancelled());
    let ended = asked.ended_elsewhere().expect("the other device took it up");
    assert_eq!(ended.device_id.as_deref(), Some(other_id.as_ref()));
    assert_eq!(ended.action, matrix_sdk::encryption::verification::ElsewhereAction::Answered);

    let next = request("$asked_once_more", bob_id.as_str());
    alice.encryption().receive_room_verification_event(room_id, &next, None).await.unwrap();
    let next = alice.encryption().get_verification_request(&bob_id, "$asked_once_more").await;
    assert!(!next.unwrap().is_cancelled(), "the request that ended here does not cancel the next");

    // Changed for Dirac: an answer in plaintext names no device of Alice's
    // unless the homeserver itself says the room is not encrypted: the sync
    // alone, which brought no encryption event here, does not tell. This
    // homeserver says the room is encrypted, so the answer ends nothing.
    let bob_cancels: AnySyncMessageLikeEvent = serde_json::from_value(json!({
        "type": "m.key.verification.cancel",
        "event_id": "$cancelled_once_more",
        "sender": bob_id,
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "content": {
            "code": "m.user",
            "reason": "Bob changed his mind",
            "m.relates_to": { "rel_type": "m.reference", "event_id": "$asked_once_more" },
        },
    }))
    .unwrap();
    alice.encryption().receive_room_verification_event(room_id, &bob_cancels, None).await.unwrap();
    let secret_id = room_id!("!secret:example.org");
    let (secret, members) = in_room(&[alice_id.as_str(), bob_id.as_str()], secret_id);
    server.mock_get_members().ok(members).mount().await;
    server.sync_room(&alice, secret).await;
    server.mock_room_state_encryption().encrypted().mount().await;
    let asked = request("$asked_in_secret", bob_id.as_str());
    alice.encryption().receive_room_verification_event(secret_id, &asked, None).await.unwrap();
    let asked =
        alice.encryption().get_verification_request(&bob_id, "$asked_in_secret").await.unwrap();
    assert!(!asked.is_cancelled(), "no other request of Bob's goes on");
    let plaintext: AnySyncMessageLikeEvent = serde_json::from_value(json!({
        "type": "m.key.verification.ready",
        "event_id": "$plaintext_answer",
        "sender": alice_id,
        "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
        "content": {
            "from_device": "0TH3R",
            "methods": ["m.sas.v1"],
            "m.relates_to": { "rel_type": "m.reference", "event_id": "$asked_in_secret" },
        },
    }))
    .unwrap();
    alice.encryption().receive_room_verification_event(secret_id, &plaintext, None).await.unwrap();
    assert!(!asked.is_cancelled(), "a plaintext answer in an encrypted room names no device");
}

/// Changed for Dirac: the cancels for `flow_id` queued to be sent.
async fn queued_cancels(client: &Client, flow_id: &str) -> usize {
    use matrix_sdk_base::crypto::types::requests::AnyOutgoingRequest;

    let olm = client.olm_machine_for_testing().await;
    let requests = olm.as_ref().unwrap().outgoing_requests().await.unwrap();
    requests
        .iter()
        .filter(|request| match request.request() {
            AnyOutgoingRequest::ToDeviceRequest(r) => {
                r.event_type.to_string() == "m.key.verification.cancel"
                    && serde_json::to_string(&r.messages).unwrap().contains(flow_id)
            }
            _ => false,
        })
        .count()
}

/// Changed for Dirac: waits, by the real clock, until `ended()` says so;
/// the client's own task ends a verification that timed out every five
/// seconds.
async fn wait_until(what: &str, ended: impl Fn() -> bool) {
    for _ in 0..150 {
        if ended() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("{what} did not end");
}

/// Changed for Dirac: the client ends the verifications that time out by
/// its own clock, while no sync comes, as when offline. A request, a
/// comparison of emoji and a verification by QR code each end once,
/// cancelled for the timeout with their request, and the cancel is queued
/// to be sent. The comparison ends at its own deadline, the QR code
/// verification at its request's.
#[async_test]
#[cfg(feature = "qrcode")]
async fn test_verifications_time_out_without_a_sync() {
    use ruma::{events::key::verification::cancel::CancelCode, time::Instant};

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    server.mock_send_to_device().expect_any_access_token().ok().mount().await;
    let user_id = owned_user_id!("@alice:example.org");
    let first = server
        .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("F1RST"))
        .build()
        .await;
    bootstrap_cross_signing(&first).await;
    let second_id = owned_device_id!("SEC0ND");
    let second = server.client_builder_for_crypto_end_to_end(&user_id, &second_id).build().await;
    second.encryption().wait_for_e2ee_initialization_tasks().await;
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;
    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    let device = first.encryption().get_device(&user_id, &second_id).await.unwrap().unwrap();
    let older = |minutes: u64| Instant::now() - std::time::Duration::from_secs(60 * minutes);
    let ready = async |flow_id: &str| {
        let ready = json!({
            "sender": user_id,
            "type": "m.key.verification.ready",
            "content": {
                "from_device": "SEC0ND",
                "methods": [
                    "m.sas.v1",
                    "m.qr_code.show.v1",
                    "m.qr_code.scan.v1",
                    "m.reciprocate.v1",
                ],
                "transaction_id": flow_id,
            },
        });
        server
            .mock_sync()
            .ok_and_run(&first, |builder| {
                builder.add_to_device_event(ready);
            })
            .await;
    };
    let timed_out = |info: Option<matrix_sdk::encryption::verification::CancelInfo>| {
        info.is_some_and(|info| {
            info.cancel_code() == &CancelCode::Timeout && info.cancelled_by_us()
        })
    };

    // A request nobody answered, past its ten minutes.
    let request = device.request_verification().await.unwrap();
    let crypto = |flow_id: &str| {
        let flow_id = flow_id.to_owned();
        let user_id = user_id.clone();
        let first = first.clone();
        async move {
            let olm = first.olm_machine_for_testing().await;
            olm.as_ref().unwrap().get_verification_request(&user_id, &flow_id).unwrap()
        }
    };
    crypto(request.flow_id()).await.set_creation_time(older(11));
    wait_until("the request", || request.is_cancelled()).await;
    assert!(timed_out(request.cancel_info()), "{:?}", request.cancel_info());
    assert_eq!(queued_cancels(&first, request.flow_id()).await, 1);

    // A comparison of emoji, past its five minutes.
    let request = device.request_verification().await.unwrap();
    ready(request.flow_id()).await;
    let sas = request.start_sas().await.unwrap().expect("a comparison");
    let olm_sas = {
        let olm = first.olm_machine_for_testing().await;
        olm.as_ref().unwrap().get_verification(&user_id, request.flow_id()).unwrap()
    };
    olm_sas.sas_v1().expect("the comparison").set_creation_time(older(6));
    wait_until("the comparison", || sas.is_cancelled()).await;
    assert!(timed_out(sas.cancel_info()), "{:?}", sas.cancel_info());
    assert!(request.is_cancelled(), "with its request");
    assert_eq!(queued_cancels(&first, request.flow_id()).await, 1);

    // A verification by QR code, whose request passes its ten minutes.
    let request = device.request_verification().await.unwrap();
    ready(request.flow_id()).await;
    let qr = request.generate_qr_code().await.unwrap().expect("a code");
    crypto(request.flow_id()).await.set_creation_time(older(11));
    wait_until("the verification by QR code", || qr.is_cancelled()).await;
    assert!(timed_out(qr.cancel_info()) || timed_out(request.cancel_info()));
    assert!(request.is_cancelled(), "with its request");
    assert_eq!(queued_cancels(&first, request.flow_id()).await, 1);
}

// Changed for Dirac: a device asks again for the secrets it misses once
// another device has signed it, since a request sent before that is refused.
#[async_test]
async fn test_secrets_are_asked_for_again_once_signed() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    server.mock_send_to_device().expect_any_access_token().ok().mount().await;

    let user_id = owned_user_id!("@alice:example.org");
    let first = server
        .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("F1RST"))
        .build()
        .await;
    bootstrap_cross_signing(&first).await;

    let second_id = owned_device_id!("SEC0ND");
    let second = server.client_builder_for_crypto_end_to_end(&user_id, &second_id).build().await;
    second.encryption().wait_for_e2ee_initialization_tasks().await;
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;
    assert_eq!(second.encryption().verification_state().get(), VerificationState::Unverified);

    let secret_requests = || async {
        server
            .server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path().contains("/sendToDevice/m.secret.request/"))
            .count()
    };
    assert_eq!(secret_requests().await, 0, "an unverified device asks for nothing");

    // The first device signs the second one.
    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    let second_seen_by_first =
        first.encryption().get_device(&user_id, &second_id).await.unwrap().unwrap();
    second_seen_by_first.verify().await.unwrap();
    // As an interactive verification with the first device does.
    trust_own_identity(&second).await;

    // The second device sees the signature, and asks with its next requests.
    server
        .mock_sync()
        .ok_and_run(&second, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    assert_eq!(second.encryption().verification_state().get(), VerificationState::Verified);
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;
    let asked = secret_requests().await;
    assert!(asked > 0, "the signed device asks for the secrets it misses");
    // The account has no key backup: its key is not asked for.
    assert!(
        !secret_request_names(&server, "SEC0ND").await.iter().any(|name| name == BACKUP_KEY),
        "the key of a backup that does not exist is asked for"
    );

    // It asks once, not on every later keys query.
    server
        .mock_sync()
        .ok_and_run(&second, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;
    assert_eq!(secret_requests().await, asked);
}

/// Changed for Dirac: the request IDs of the secret requests the mock
/// homeserver received from the given device, sent or refused.
async fn secret_request_ids(server: &MatrixMockServer, device: &str) -> Vec<String> {
    fn collect(value: &serde_json::Value, device: &str, ids: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if let (Some(serde_json::Value::String(id)), Some(from)) =
                    (map.get("request_id"), map.get("requesting_device_id"))
                {
                    if from == device {
                        ids.push(id.clone());
                    }
                    return;
                }
                map.values().for_each(|value| collect(value, device, ids));
            }
            serde_json::Value::Array(values) => {
                values.iter().for_each(|value| collect(value, device, ids))
            }
            _ => {}
        }
    }
    let mut ids = Vec::new();
    for request in server.server().received_requests().await.unwrap() {
        if request.url.path().contains("/sendToDevice/m.secret.request/") {
            collect(&request.body_json::<serde_json::Value>().unwrap(), device, &mut ids);
        }
    }
    ids
}

/// Changed for Dirac: the name of the secret that holds the key of the key
/// backup.
const BACKUP_KEY: &str = "m.megolm_backup.v1";

/// Changed for Dirac: the names of the secrets the given device asked for,
/// as the mock homeserver received the requests.
async fn secret_request_names(server: &MatrixMockServer, device: &str) -> Vec<String> {
    fn collect(value: &serde_json::Value, device: &str, names: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if let (Some(serde_json::Value::String(name)), Some(from)) =
                    (map.get("name"), map.get("requesting_device_id"))
                {
                    if from == device {
                        names.push(name.clone());
                    }
                    return;
                }
                map.values().for_each(|value| collect(value, device, names));
            }
            serde_json::Value::Array(values) => {
                values.iter().for_each(|value| collect(value, device, names))
            }
            _ => {}
        }
    }
    let mut names = Vec::new();
    for request in server.server().received_requests().await.unwrap() {
        if request.url.path().contains("/sendToDevice/m.secret.request/") {
            collect(&request.body_json::<serde_json::Value>().unwrap(), device, &mut names);
        }
    }
    names
}

/// Changed for Dirac: whether the device sends a secret request that is not
/// among `known` within a few syncs. Requests made while a sync's requests go
/// out are sent with the next one.
async fn asks_anew(server: &MatrixMockServer, client: &Client, known: &[String]) -> bool {
    for _ in 0..3 {
        server.mock_sync().ok_and_run(client, |_builder| {}).await;
        let device = client.device_id().unwrap().as_str();
        if secret_request_ids(server, device).await.iter().any(|id| !known.contains(id)) {
            return true;
        }
    }
    false
}

// Changed for Dirac: a secret request whose answer the homeserver has not
// given yet when the device is signed may have reached the other devices
// before they trusted this one; it is replaced, not counted as asked.
#[async_test]
async fn test_secrets_are_asked_anew_over_an_unacknowledged_request() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    server.mock_send_to_device().expect_any_access_token().ok().mount().await;

    let user_id = owned_user_id!("@alice:example.org");
    let first = server
        .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("F1RST"))
        .build()
        .await;
    bootstrap_cross_signing(&first).await;

    let second_id = owned_device_id!("SEC0ND");
    let second = server.client_builder_for_crypto_end_to_end(&user_id, &second_id).build().await;
    second.encryption().wait_for_e2ee_initialization_tasks().await;
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;

    // The verification asks as it finishes, and its request goes out without
    // an answer being processed: here the homeserver's answers fail.
    let unanswered = Mock::given(method("PUT"))
        .and(wiremock::matchers::path_regex(r"/sendToDevice/m\.secret\.request/"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "errcode": "M_UNKNOWN",
            "error": "no answer processed",
        })))
        .with_priority(1)
        .mount_as_scoped(server.server())
        .await;
    {
        let olm = second.olm_machine_for_testing().await;
        assert!(olm.as_ref().unwrap().query_missing_secrets_from_other_sessions().await.unwrap());
    }
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;
    let first_ids = secret_request_ids(&server, "SEC0ND").await;
    assert!(!first_ids.is_empty(), "the verification's request went out");

    // The first device signs the second one, which sees it.
    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    first
        .encryption()
        .get_device(&user_id, &second_id)
        .await
        .unwrap()
        .unwrap()
        .verify()
        .await
        .unwrap();
    // As an interactive verification with the first device does.
    trust_own_identity(&second).await;
    server
        .mock_sync()
        .ok_and_run(&second, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    assert_eq!(second.encryption().verification_state().get(), VerificationState::Verified);
    drop(unanswered);

    assert!(
        asks_anew(&server, &second, &first_ids).await,
        "the signed device asks with new requests, not only the unanswered ones again"
    );
}

// Changed for Dirac: a device that starts verified while it misses secrets,
// whose requests of an earlier run went unanswered, asks for them again.
#[cfg(feature = "sqlite")]
#[async_test]
async fn test_a_verified_device_missing_secrets_asks_at_start() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    server.mock_send_to_device().expect_any_access_token().ok().mount().await;
    let dir = tempfile::tempdir().unwrap();

    let user_id = owned_user_id!("@alice:example.org");
    let first = server
        .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("F1RST"))
        .build()
        .await;
    bootstrap_cross_signing(&first).await;

    let second_id = owned_device_id!("SEC0ND");
    let second = server
        .client_builder_for_crypto_end_to_end(&user_id, &second_id)
        .on_builder(|builder| builder.sqlite_store(dir.path(), None))
        .build()
        .await;
    second.encryption().wait_for_e2ee_initialization_tasks().await;
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;

    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    first
        .encryption()
        .get_device(&user_id, &second_id)
        .await
        .unwrap()
        .unwrap()
        .verify()
        .await
        .unwrap();
    // As an interactive verification with the first device does.
    trust_own_identity(&second).await;
    server
        .mock_sync()
        .ok_and_run(&second, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    assert_eq!(second.encryption().verification_state().get(), VerificationState::Verified);
    // Every request made so far goes out, so that none is left to be sent
    // after the restart.
    for _ in 0..3 {
        server.mock_sync().ok_and_run(&second, |_builder| {}).await;
    }
    let asked = secret_request_ids(&server, "SEC0ND").await;
    assert!(!asked.is_empty());
    drop(second);

    // Nobody answered. The device starts again, signed already. The homeserver
    // can't tell whether the account has a backup, so the device asks again
    // later too; the setup at start does not wait for that.
    let second = server
        .client_builder_for_crypto_end_to_end(&user_id, &second_id)
        .on_builder(|builder| builder.sqlite_store(dir.path(), None))
        .build()
        .await;
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        second.encryption().wait_for_e2ee_initialization_tasks(),
    )
    .await
    .expect("the setup at start should not wait for the later attempts");
    assert_eq!(second.encryption().verification_state().get(), VerificationState::Verified);
    assert!(
        asks_anew(&server, &second, &asked).await,
        "the device asks again for the secrets it misses when it starts"
    );
}

#[async_test]
async fn test_request_user_identity() {
    let (client, server) = logged_in_client_with_server().await;
    let bob_id = user_id!("@bob:example.org");

    Mock::given(method("POST"))
        .and(path("/_matrix/client/r0/keys/query"))
        .and(body_json(json!({ "device_keys": { bob_id: []}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "failures": {},
            "device_keys": {
                "@bob:example.org": {
                    "B0B0B0B0B": {
                        "user_id": "@bob:example.org",
                        "device_id": "B0B0B0B0B",
                        "algorithms": [
                            "m.olm.v1.curve25519-aes-sha2",
                            "m.megolm.v1.aes-sha2"
                        ],
                        "keys": {
                            "curve25519:B0B0B0B0B": "I3YsPwqMZQXHkSQbjFNEs7b529uac2xBpI83eN3LUXo",
                            "ed25519:B0B0B0B0B": "qzdW3F5IMPFl0HQgz5w/L5Oi/npKUFn8Um84acIHfPY"
                        },
                        "signatures": {
                            "@bob:example.org": {
                                "ed25519:5JpU6BNHsBZbf4Y3t0IvpIWa7kKDSGy3b+DjVjUuJmc": "MpU1mqNNWymS2mWYsBH0HFxizIVWDgTRmh+qXzXZVdD0dvhwyLKaUAZF/jrbrdyPvjikBtRQGRAk/hhj7DOjDg",
                                "ed25519:B0B0B0B0B": "jU36UPWk8rrCOUR+v1MN7CsjThmFn4doNR5rFEO2fTERku4zLpAR9oG3OLgRcs+L1Vc8Hqm5++wv9bYuJhp2Bg"
                            }
                        }
                    },
                },
            },
            "master_keys": {
                "@bob:example.org": {
                    "user_id": "@bob:example.org",
                    "usage": ["master"],
                    "keys": {
                        "ed25519:3NZwYz0VjFrhONhYT2iBWCYdEYF266jn/vmZqc6QdDU": "3NZwYz0VjFrhONhYT2iBWCYdEYF266jn/vmZqc6QdDU"
                    },
                    "signatures": {
                        "@bob:example.org": {
                            "ed25519:3NZwYz0VjFrhONhYT2iBWCYdEYF266jn/vmZqc6QdDU": "TCnq8/vy6lp56cF5J9PmsqTnLjKcvsNYN7qFpD6isYWmEFLFBfml8B2ceBzlu9NLwi0xT9jpQV7SYRQt4ZnICQ",
                            "ed25519:B0B0B0B0B": "yCQFDN+1sJQ+qhqfubOnmPOu/agHT8k17SaD886QmVDwEXCeFFDSZKY29oBDaCRJZJ2BvE2WSK+GACXv5t2FDw"
                        }
                    }
                },
            },
            "self_signing_keys": {
                "@bob:example.org": {
                    "user_id": "@bob:example.org",
                    "usage": ["self_signing"],
                    "keys": {
                        "ed25519:5JpU6BNHsBZbf4Y3t0IvpIWa7kKDSGy3b+DjVjUuJmc": "5JpU6BNHsBZbf4Y3t0IvpIWa7kKDSGy3b+DjVjUuJmc"
                    },
                    "signatures": {
                        "@bob:example.org": {
                            "ed25519:3NZwYz0VjFrhONhYT2iBWCYdEYF266jn/vmZqc6QdDU": "yre3bDdzSYNQweNRRB0BXSaaM8n9IA2puathxXSDGebyF6Bh1+Kd6Q8/tl271LwM4Wdar4vgPwrgExW7k2hLBg"
                        }
                    }
                },
            },
            "user_signing_keys": {
                "@bob:example.org": {
                    "user_id": "@bob:example.org",
                    "usage": ["user_signing"],
                    "keys": {
                        "ed25519:JIKwmV4DJMn4/OY/WuNQrJpNOT8zJSq7fWebLdBq4E8": "JIKwmV4DJMn4/OY/WuNQrJpNOT8zJSq7fWebLdBq4E8"
                    },
                    "signatures": {
                        "@bob:example.org": {
                            "ed25519:3NZwYz0VjFrhONhYT2iBWCYdEYF266jn/vmZqc6QdDU": "pd0MbRNyh9riLeA9yqEBo+Dk0TUVkdrxyEqkwExKEsP5e3LhPAd6t6f9g7fZv68rxUWjJ2lDbw2xRu3SJghaDA"
                        }
                    }
                },
            },
        })))
        .expect(1)
        .mount(&server)
        .await;

    let encryption = client.encryption();

    // We don't have Bob's identity yet.
    assert_matches!(encryption.get_user_identity(bob_id).await, Ok(None));

    assert_matches!(encryption.request_user_identity(bob_id).await, Ok(Some(_)));
    assert_matches!(encryption.get_user_identity(bob_id).await, Ok(Some(_)));
}

// Changed for Dirac: a device whose account uses a key backup asks for its
// key with the rest, once verified.
#[async_test]
async fn test_the_backup_key_is_asked_for_when_a_backup_is_in_use() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    server.mock_send_to_device().expect_any_access_token().ok().mount().await;
    server.mock_room_keys_version().expect_any_access_token().exists().mount().await;
    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(r"/user/.*/account_data/"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "no such account data",
        })))
        .mount(server.server())
        .await;

    let user_id = owned_user_id!("@alice:example.org");
    let first = server
        .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("F1RST"))
        .build()
        .await;
    bootstrap_cross_signing(&first).await;

    let second_id = owned_device_id!("SEC0ND");
    let second = server.client_builder_for_crypto_end_to_end(&user_id, &second_id).build().await;
    second.encryption().wait_for_e2ee_initialization_tasks().await;
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;

    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    first
        .encryption()
        .get_device(&user_id, &second_id)
        .await
        .unwrap()
        .unwrap()
        .verify()
        .await
        .unwrap();
    // As an interactive verification with the first device does.
    trust_own_identity(&second).await;
    server
        .mock_sync()
        .ok_and_run(&second, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    assert_eq!(second.encryption().verification_state().get(), VerificationState::Verified);

    let mut names = Vec::new();
    for _ in 0..3 {
        server.mock_sync().ok_and_run(&second, |_builder| {}).await;
        names = secret_request_names(&server, "SEC0ND").await;
        if names.iter().any(|name| name == BACKUP_KEY) {
            break;
        }
    }
    assert!(names.iter().any(|name| name == BACKUP_KEY), "{names:?}");
}

// Changed for Dirac: a device whose account uses a key backup becomes
// verified while the homeserver can't say whether there is a backup. It asks
// for the other secrets, and for the backup's key once it can tell, later.
#[async_test]
async fn test_the_backup_key_is_asked_for_once_the_backup_can_be_told() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    server.mock_send_to_device().expect_any_access_token().ok().mount().await;
    server.mock_room_keys_version().expect_any_access_token().exists().mount().await;
    let failing = matrix_sdk::test_utils::mocks::encryption::MockSwitch::new();
    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(r"/room_keys/version"))
        .and(failing.matcher())
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "errcode": "M_UNKNOWN",
            "error": "try again later",
        })))
        .with_priority(1)
        .mount(server.server())
        .await;
    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(r"/user/.*/account_data/"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "no such account data",
        })))
        .mount(server.server())
        .await;

    let user_id = owned_user_id!("@alice:example.org");
    let first = server
        .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("F1RST"))
        .build()
        .await;
    bootstrap_cross_signing(&first).await;

    let second_id = owned_device_id!("SEC0ND");
    let second = server.client_builder_for_crypto_end_to_end(&user_id, &second_id).build().await;
    second.encryption().wait_for_e2ee_initialization_tasks().await;
    second.encryption().cap_secrets_retry_for_testing(std::time::Duration::from_millis(500));
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;

    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    first
        .encryption()
        .get_device(&user_id, &second_id)
        .await
        .unwrap()
        .unwrap()
        .verify()
        .await
        .unwrap();
    // As an interactive verification with the first device does.
    trust_own_identity(&second).await;
    server
        .mock_sync()
        .ok_and_run(&second, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    assert_eq!(second.encryption().verification_state().get(), VerificationState::Verified);

    let mut names = Vec::new();
    for _ in 0..3 {
        server.mock_sync().ok_and_run(&second, |_builder| {}).await;
        names = secret_request_names(&server, "SEC0ND").await;
        if !names.is_empty() {
            break;
        }
    }
    assert!(!names.is_empty(), "the other secrets are asked for");
    assert!(!names.iter().any(|name| name == BACKUP_KEY), "{names:?}");

    drop(failing);
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        server.mock_sync().ok_and_run(&second, |_builder| {}).await;
        names = secret_request_names(&server, "SEC0ND").await;
        if names.iter().any(|name| name == BACKUP_KEY) {
            break;
        }
    }
    assert!(names.iter().any(|name| name == BACKUP_KEY), "{names:?}");
}

// Changed for Dirac: a device that does not know its identity yet, and
// learns at its first answer that it is verified, asks for the secrets it
// misses as one that was unverified does.
#[async_test]
async fn test_a_device_verified_before_it_knew_its_identity_asks() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    server.mock_send_to_device().expect_any_access_token().ok().mount().await;

    // The second device logs in before the account has an identity: it does
    // not know one.
    let user_id = owned_user_id!("@alice:example.org");
    let first = server
        .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("F1RST"))
        .build()
        .await;
    let second_id = owned_device_id!("SEC0ND");
    let second = server.client_builder_for_crypto_end_to_end(&user_id, &second_id).build().await;
    second.encryption().wait_for_e2ee_initialization_tasks().await;
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;
    assert_eq!(second.encryption().verification_state().get(), VerificationState::Unknown);

    // The first device sets one up and signs it meanwhile.
    bootstrap_cross_signing(&first).await;
    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    first
        .encryption()
        .get_device(&user_id, &second_id)
        .await
        .unwrap()
        .unwrap()
        .verify()
        .await
        .unwrap();

    server
        .mock_sync()
        .ok_and_run(&second, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    assert_eq!(second.encryption().verification_state().get(), VerificationState::Verified);
    // Signed by an identity it did not verify, it asks for nothing yet.
    assert!(!asks_anew(&server, &second, &[]).await, "nothing asked under an unverified identity");
    // It verifies its identity, as an interactive verification does, and
    // asks once it sees itself verified under it.
    trust_own_identity(&second).await;
    server
        .mock_sync()
        .ok_and_run(&second, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    assert!(asks_anew(&server, &second, &[]).await, "the device asks for the secrets it misses");
}

// Changed for Dirac: a device signed by an identity it never verified, as one
// another device or the homeserver put in place of the identity it knew,
// asks our other devices for none of its keys: any device it trusted from
// before would send them, and the device would take that identity in as
// verified without the user verifying it again. Once it verifies the
// identity itself, it asks.
#[async_test]
async fn test_a_device_signed_by_an_identity_it_never_verified_asks_for_nothing() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    server.mock_send_to_device().expect_any_access_token().ok().mount().await;

    let user_id = owned_user_id!("@alice:example.org");
    let first = server
        .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("F1RST"))
        .build()
        .await;
    bootstrap_cross_signing(&first).await;
    let second_id = owned_device_id!("SEC0ND");
    let second = server.client_builder_for_crypto_end_to_end(&user_id, &second_id).build().await;
    second.encryption().wait_for_e2ee_initialization_tasks().await;
    server.mock_sync().ok_and_run(&second, |_builder| {}).await;

    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    first
        .encryption()
        .get_device(&user_id, &second_id)
        .await
        .unwrap()
        .unwrap()
        .verify()
        .await
        .unwrap();
    server
        .mock_sync()
        .ok_and_run(&second, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    // Signed by the identity: the state the SDK reports is verified.
    assert_eq!(second.encryption().verification_state().get(), VerificationState::Verified);
    assert!(
        secret_request_ids(&server, "SEC0ND").await.is_empty()
            && !asks_anew(&server, &second, &[]).await,
        "nothing asked under an identity this device never verified"
    );

    trust_own_identity(&second).await;
    server
        .mock_sync()
        .ok_and_run(&second, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;
    assert!(asks_anew(&server, &second, &[]).await, "asked once the identity is verified here");
}

/// Changed for Dirac: marks the client's own identity as verified, as an
/// interactive verification with another of its devices does: only a device
/// verified under an identity it verified asks for the secrets it misses.
async fn trust_own_identity(client: &Client) {
    let user_id = client.user_id().unwrap();
    let identity =
        client.encryption().get_user_identity(user_id).await.unwrap().expect("our identity");
    identity.verify().await.unwrap();
}

/// Create device keys for the given device, signed by the given Ed25519 key,
/// like a malicious homeserver could do to inject a device.
fn fake_device_keys(
    user_id: &UserId,
    device_id: &DeviceId,
    signing_key: &Ed25519SecretKey,
) -> Value {
    let curve25519_key = Curve25519PublicKey::from(&Curve25519SecretKey::new());

    let mut device_keys = json!({
        "user_id": user_id,
        "device_id": device_id,
        "algorithms": ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
        "keys": {
            format!("curve25519:{device_id}"): curve25519_key.to_base64(),
            format!("ed25519:{device_id}"): signing_key.public_key().to_base64(),
        },
    });

    let canonical_json = CanonicalJsonValue::try_from(device_keys.clone()).unwrap().to_string();
    let signature = signing_key.sign(canonical_json.as_bytes());

    device_keys["signatures"] =
        json!({ user_id: { format!("ed25519:{device_id}"): signature.to_base64() } });

    device_keys
}

/// Take all the to-device events the homeserver has captured for the given
/// device, removing them from the queue.
fn take_to_device_events(
    queue: &Mutex<PendingToDeviceMessages>,
    user_id: &UserId,
    device_id: &DeviceId,
) -> Vec<Value> {
    queue
        .lock()
        .unwrap()
        .get_mut(user_id)
        .and_then(|devices| devices.remove(device_id))
        .unwrap_or_default()
        .into_iter()
        .map(|event| serde_json::from_str(event.json().get()).unwrap())
        .collect()
}

/// Get the ephemeral key from the last `m.key.verification.key` event in the
/// given to-device events, if there is one.
fn last_verification_key(events: &[Value]) -> Option<String> {
    events
        .iter()
        .filter(|event| event["type"] == "m.key.verification.key")
        .filter_map(|event| event["content"]["key"].as_str().map(ToOwned::to_owned))
        .next_back()
}

/// Deliver all the captured to-device events for the given client with a
/// sync.
async fn deliver_to_device_events(
    server: &MatrixMockServer,
    queue: &Mutex<PendingToDeviceMessages>,
    client: &Client,
) {
    let events =
        take_to_device_events(queue, client.user_id().unwrap(), client.device_id().unwrap());
    deliver_events(server, client, events).await;
}

/// Deliver the given to-device events to the given client with a sync.
async fn deliver_events(server: &MatrixMockServer, client: &Client, events: Vec<Value>) {
    server
        .mock_sync()
        .ok_and_run(client, |builder| {
            for event in events {
                builder.add_to_device_event(event);
            }
        })
        .await;
}

/// A malicious homeserver attempts to get a device it injected verified:
///
/// 1. The first device, with the device ID `C`, bootstraps cross-signing. Its
///    device ID is lexicographically larger than the device ID of the second
///    device, `A`.
/// 2. The homeserver serves the first device fake device keys for the second
///    device, the homeserver holds the private part of the fake keys.
/// 3. The second device sends a verification request to our other devices, the
///    first device accepts it and starts an emoji based SAS verification. The
///    two devices proceed until the keys have been exchanged.
/// 4. The homeserver sends a `m.key.verification.start` event, pretending to be
///    the second device, to the first device.
/// 5. The first device keeps the original SAS verification, and no other one
///    takes its place. The homeserver sends its own ephemeral key. It knows the first device's one from the original key
///    exchange, since verification events are not encrypted.
/// 6. The user keeps looking at the emojis of the original SAS verification,
///    which match, and confirms it. The homeserver sends a
///    `m.key.verification.mac` event for the fake device keys.
///
/// The fake device keys must not get verified.
#[async_test]
async fn test_homeserver_cannot_hijack_sas_verification_with_an_injected_device() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;

    let user_id = owned_user_id!("@alice:example.org");
    let first_device_id = owned_device_id!("C");
    let second_device_id = owned_device_id!("A");

    let to_device_queue = Arc::new(Mutex::new(PendingToDeviceMessages::default()));
    let _to_device_guard = server.capture_put_to_device_traffic(to_device_queue.clone()).await;

    // The first device bootstraps cross-signing.
    let first =
        server.client_builder_for_crypto_end_to_end(&user_id, &first_device_id).build().await;
    first.encryption().wait_for_e2ee_initialization_tasks().await;
    bootstrap_cross_signing(&first).await;

    // The second device logs in and uploads its device keys.
    let second =
        server.client_builder_for_crypto_end_to_end(&user_id, &second_device_id).build().await;
    second.encryption().wait_for_e2ee_initialization_tasks().await;
    server.mock_sync().ok_and_run(&second, |_| {}).await;

    assert!(
        second.encryption().get_device(&user_id, &first_device_id).await.unwrap().is_some(),
        "The second device should know about the first device"
    );

    // The homeserver replaces the device keys of the second device with fake
    // ones, but only in the `/keys/query` responses for the first device.
    let mut request = get_keys::v3::Request::new();
    request.device_keys = BTreeMap::from([(user_id.clone(), Vec::new())]);
    let response = second.send(request).await.unwrap();

    let fake_signing_key = Ed25519SecretKey::new();
    let mut device_keys = serde_json::to_value(&response.device_keys).unwrap();
    device_keys[user_id.as_str()][second_device_id.as_str()] =
        fake_device_keys(&user_id, &second_device_id, &fake_signing_key);

    Mock::given(method("POST"))
        .and(path_regex(r"^/_matrix/client/.*/keys/query"))
        .and(header("authorization", format!("Bearer {}", first.access_token().unwrap())))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_keys": device_keys,
            "master_keys": response.master_keys,
            "self_signing_keys": response.self_signing_keys,
            "user_signing_keys": response.user_signing_keys,
            "failures": {},
        })))
        .with_priority(1)
        .mount(server.server())
        .await;

    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_change_device(&user_id);
        })
        .await;

    let firsts_second_device = first
        .encryption()
        .get_device(&user_id, &second_device_id)
        .await
        .unwrap()
        .expect("The first device should know about the (fake) second device");

    // Let us check that the first device sees the wrong keys.
    assert_eq!(
        firsts_second_device.ed25519_key().unwrap().to_base64(),
        fake_signing_key.public_key().to_base64(),
        "The first device should have received the fake device keys"
    );

    // The second device sends a verification request to our other devices.
    let seconds_request = second
        .encryption()
        .get_user_identity(&user_id)
        .await
        .unwrap()
        .expect("The second device should know about our identity")
        .request_verification_with_methods(vec![VerificationMethod::SasV1])
        .await
        .unwrap();
    let flow_id = seconds_request.flow_id().to_owned();

    deliver_to_device_events(&server, &to_device_queue, &first).await;

    let firsts_request = first
        .encryption()
        .get_verification_request(&user_id, &flow_id)
        .await
        .expect("The first device should have received the verification request");

    firsts_request.accept().await.unwrap();
    deliver_to_device_events(&server, &to_device_queue, &second).await;

    assert_matches!(seconds_request.state(), VerificationRequestState::Ready { .. });

    // The first device starts the emoji based SAS verification.
    let firsts_sas = firsts_request
        .start_sas()
        .await
        .unwrap()
        .expect("The first device should be able to start a SAS verification");

    deliver_to_device_events(&server, &to_device_queue, &second).await;
    assert_let!(
        VerificationRequestState::Transitioned { verification: Verification::SasV1(seconds_sas) } =
            seconds_request.state()
    );

    seconds_sas.accept().await.unwrap();

    // Exchange the accept and key events. Verification events aren't
    // encrypted, the homeserver learns the ephemeral key of the first device
    // while relaying it to the second device.
    deliver_to_device_events(&server, &to_device_queue, &first).await;
    let events_for_second = take_to_device_events(&to_device_queue, &user_id, &second_device_id);
    let firsts_original_ephemeral_key = last_verification_key(&events_for_second)
        .expect("The first device should have sent its ephemeral key");
    deliver_events(&server, &second, events_for_second).await;
    deliver_to_device_events(&server, &to_device_queue, &first).await;

    assert_eq!(
        firsts_sas.emoji().expect("The first SAS should be presentable"),
        seconds_sas.emoji().expect("The second SAS should be presentable"),
        "The emojis should match"
    );

    // The homeserver now attempts to hijack the verification, pretending to be
    // the second device.
    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_to_device_event(json!({
                "sender": user_id,
                "type": "m.key.verification.start",
                "content": {
                    "from_device": second_device_id,
                    "transaction_id": flow_id,
                    "method": "m.sas.v1",
                    "key_agreement_protocols": ["curve25519-hkdf-sha256"],
                    "hashes": ["sha256"],
                    "message_authentication_codes": ["hkdf-hmac-sha256.v2"],
                    "short_authentication_string": ["decimal", "emoji"],
                },
            }));
        })
        .await;

    // Changed for Dirac: a start out of order changes nothing. The request goes
    // on with the verification whose emojis are shown, and with no other one.
    assert_let!(
        VerificationRequestState::Transitioned { verification: Verification::SasV1(current) } =
            firsts_request.state()
    );
    let kept = first.encryption().get_verification(&user_id, &flow_id).await;
    let kept = kept.and_then(|verification| verification.sas()).unwrap();
    for sas in [&firsts_sas, &current, &kept] {
        assert_eq!(sas.emoji().expect("still presentable"), seconds_sas.emoji().unwrap());
    }

    // The homeserver sends its own ephemeral key.
    let homeserver_sas = OlmSas::new();

    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_to_device_event(json!({
                "sender": user_id,
                "type": "m.key.verification.key",
                "content": {
                    "transaction_id": flow_id,
                    "key": homeserver_sas.public_key().to_base64(),
                },
            }));
        })
        .await;

    // The first device sent no new ephemeral key, the homeserver uses the one
    // from the original key exchange.
    let sent = take_to_device_events(&to_device_queue, &user_id, &second_device_id);
    assert!(last_verification_key(&sent).is_none());

    // The user is still looking at the emojis of the original SAS
    // verification, which match, and presses the "the emojis match" button.
    firsts_sas.confirm().await.unwrap();

    // The homeserver can now calculate the MAC for its fake device keys.
    let established_sas = homeserver_sas
        .diffie_hellman(Curve25519PublicKey::from_base64(&firsts_original_ephemeral_key).unwrap())
        .unwrap();

    // This is duplicating a bit of the logic we have in the the crypto
    // crate, but eh, the alternative would be to have these test helpers
    // moved to the crypto crate.
    let info = format!(
        "MATRIX_KEY_VERIFICATION_MAC{user_id}{second_device_id}{user_id}{first_device_id}{flow_id}"
    );
    let key_id = format!("ed25519:{second_device_id}");

    let key_mac = established_sas
        .calculate_mac(&fake_signing_key.public_key().to_base64(), &format!("{info}{key_id}"))
        .to_base64();
    let keys_mac = established_sas.calculate_mac(&key_id, &format!("{info}KEY_IDS")).to_base64();

    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_to_device_event(json!({
                "sender": user_id,
                "type": "m.key.verification.mac",
                "content": {
                    "transaction_id": flow_id,
                    "mac": { key_id: key_mac },
                    "keys": keys_mac,
                },
            }));
        })
        .await;

    // And finishes the verification.
    server
        .mock_sync()
        .ok_and_run(&first, |builder| {
            builder.add_to_device_event(json!({
                "sender": user_id,
                "type": "m.key.verification.done",
                "content": { "transaction_id": flow_id },
            }));
        })
        .await;

    // Let the first device send out any pending requests.
    server.mock_sync().ok_and_run(&first, |_| {}).await;

    let firsts_second_device = first
        .encryption()
        .get_device(&user_id, &second_device_id)
        .await
        .unwrap()
        .expect("The first device should still know about the (fake) second device");

    assert_eq!(
        firsts_second_device.ed25519_key().unwrap().to_base64(),
        fake_signing_key.public_key().to_base64()
    );
    assert!(
        !firsts_second_device.is_verified(),
        "The fake device keys injected by the homeserver should not be verified"
    );
    assert!(!firsts_sas.is_done(), "The SAS verification with the homeserver should not succeed");
    assert!(firsts_sas.is_cancelled() && current.is_cancelled() && kept.is_cancelled());
}

/// The key ID of an Ed25519 cross-signing key.
fn cross_signing_key_id(key: &Ed25519SecretKey) -> String {
    format!("ed25519:{}", key.public_key().to_base64())
}

/// SAS verification only puts the key IDs and the keys it verifies into the
/// `m.key.verification.mac` event, not the whole cross-signing key object. A
/// master key object can contain more than one key, while signatures of the
/// master key are checked using only one of them.
///
/// A malicious homeserver tries to abuse this:
///
/// 1. Alice and Bob both set up cross-signing.
/// 2. The homeserver serves Alice a modified copy of Bob's identity: his master
///    key object contains his real master key and an additional key the
///    homeserver controls, which sorts first. The additional key signs a
///    self-signing key the homeserver controls, which in turn signs a device
///    the homeserver injected for Bob.
/// 3. Alice verifies Bob's real device using SAS. Bob's device includes his
///    real master key in its `m.key.verification.mac` event.
///
/// Alice must not end up trusting the injected device.
#[async_test]
async fn test_sas_verification_does_not_trust_additional_master_keys() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;

    let alice_id = owned_user_id!("@alice:example.org");
    let bob_id = owned_user_id!("@bob:example.org");
    let bob_device_id = owned_device_id!("B0B");
    let fake_device_id = owned_device_id!("FAKE");

    let alice = server
        .client_builder_for_crypto_end_to_end(&alice_id, &owned_device_id!("4L1C3"))
        .build()
        .await;
    let bob = server.client_builder_for_crypto_end_to_end(&bob_id, &bob_device_id).build().await;

    alice.encryption().wait_for_e2ee_initialization_tasks().await;
    bob.encryption().wait_for_e2ee_initialization_tasks().await;

    bootstrap_cross_signing(&alice).await;
    bootstrap_cross_signing(&bob).await;

    let to_device_queue = Arc::new(Mutex::new(PendingToDeviceMessages::default()));
    let _guard = server.capture_put_to_device_traffic(to_device_queue.clone()).await;

    // Bob needs to know about Alice's device to accept her verification
    // request.
    bob.encryption().request_user_identity(&alice_id).await.unwrap();

    // The homeserver modifies Bob's identity in the `/keys/query` responses for
    // Alice.
    let mut request = get_keys::v3::Request::new();
    request.device_keys =
        BTreeMap::from([(alice_id.clone(), Vec::new()), (bob_id.clone(), Vec::new())]);
    let response = bob.send(request).await.unwrap();

    let mut master_keys = serde_json::to_value(&response.master_keys).unwrap();
    let mut self_signing_keys = serde_json::to_value(&response.self_signing_keys).unwrap();
    let mut device_keys = serde_json::to_value(&response.device_keys).unwrap();

    // An additional master key. Its key ID needs to sort before the key ID of
    // Bob's real master key so that it's the one used to check signatures. The
    // key ID isn't checked against the key, and `+` is the lowest base64
    // character, so this key ID always sorts first.
    let fake_master_key = Ed25519SecretKey::new();
    let fake_master_key_name = "+";

    let bob_master_key = &mut master_keys[bob_id.as_str()];
    bob_master_key["keys"][format!("ed25519:{fake_master_key_name}")] =
        json!(fake_master_key.public_key().to_base64());
    sign_json(bob_master_key, &fake_master_key, &bob_id, fake_master_key_name);

    // A self-signing key, signed by the additional master key.
    let fake_self_signing_key = Ed25519SecretKey::new();
    let mut self_signing_key = json!({
        "user_id": bob_id,
        "usage": ["self_signing"],
        "keys": {
            cross_signing_key_id(&fake_self_signing_key):
                fake_self_signing_key.public_key().to_base64(),
        },
    });
    sign_json(&mut self_signing_key, &fake_master_key, &bob_id, fake_master_key_name);
    self_signing_keys[bob_id.as_str()] = self_signing_key;

    // A device for Bob, signed by the self-signing key.
    let fake_device_key = Ed25519SecretKey::new();
    let mut fake_device = json!({
        "user_id": bob_id,
        "device_id": fake_device_id,
        "algorithms": ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
        "keys": {
            format!("curve25519:{fake_device_id}"):
                Curve25519PublicKey::from(&Curve25519SecretKey::new()).to_base64(),
            format!("ed25519:{fake_device_id}"): fake_device_key.public_key().to_base64(),
        },
    });
    sign_json(&mut fake_device, &fake_device_key, &bob_id, fake_device_id.as_str());
    sign_json(
        &mut fake_device,
        &fake_self_signing_key,
        &bob_id,
        &fake_self_signing_key.public_key().to_base64(),
    );
    device_keys[bob_id.as_str()][fake_device_id.as_str()] = fake_device;

    let keys_query_response = Arc::new(Mutex::new(json!({
        "device_keys": device_keys,
        "master_keys": master_keys,
        "self_signing_keys": self_signing_keys,
        "user_signing_keys": response.user_signing_keys,
        "failures": {},
    })));

    Mock::given(method("POST"))
        .and(path_regex(r"^/_matrix/client/.*/keys/query"))
        .and(header("authorization", format!("Bearer {}", alice.access_token().unwrap())))
        .respond_with({
            let keys_query_response = keys_query_response.clone();
            move |_: &wiremock::Request| {
                ResponseTemplate::new(200)
                    .set_body_json(keys_query_response.lock().unwrap().clone())
            }
        })
        .with_priority(1)
        .mount(server.server())
        .await;

    // Like a real homeserver, the homeserver serves the signatures Alice
    // uploads for Bob's master key in its `/keys/query` responses.
    Mock::given(method("POST"))
        .and(path_regex(r"^/_matrix/client/.*/keys/signatures/upload"))
        .and(header("authorization", format!("Bearer {}", alice.access_token().unwrap())))
        .respond_with({
            let keys_query_response = keys_query_response.clone();
            let alice_id = alice_id.clone();
            let bob_id = bob_id.clone();

            move |request: &wiremock::Request| {
                let body: Value = request.body_json().unwrap();
                let mut response = keys_query_response.lock().unwrap();

                for signed_key in
                    body[bob_id.as_str()].as_object().into_iter().flat_map(|k| k.values())
                {
                    let is_master_key = signed_key["usage"]
                        .as_array()
                        .is_some_and(|usage| usage.contains(&json!("master")));

                    if let (true, Some(signatures)) =
                        (is_master_key, signed_key["signatures"][alice_id.as_str()].as_object())
                    {
                        let master_key_signatures =
                            &mut response["master_keys"][bob_id.as_str()]["signatures"];

                        for (key_id, signature) in signatures {
                            master_key_signatures[alice_id.as_str()][key_id] = signature.clone();
                        }
                    }
                }

                ResponseTemplate::new(200).set_body_json(json!({ "failures": {} }))
            }
        })
        .with_priority(1)
        .mount(server.server())
        .await;

    alice.encryption().request_user_identity(&bob_id).await.unwrap();

    // Alice verifies Bob's real device using SAS.
    let alices_request = alice
        .encryption()
        .get_device(&bob_id, &bob_device_id)
        .await
        .unwrap()
        .expect("Alice should know about Bob's device")
        .request_verification_with_methods(vec![VerificationMethod::SasV1])
        .await
        .unwrap();
    let flow_id = alices_request.flow_id().to_owned();

    server.sync_back_pending_to_device_messages(to_device_queue.clone(), &bob).await;

    let bobs_request = bob
        .encryption()
        .get_verification_request(&alice_id, &flow_id)
        .await
        .expect("Bob should have received the verification request");
    bobs_request.accept().await.unwrap();

    server.sync_back_pending_to_device_messages(to_device_queue.clone(), &alice).await;
    assert_matches!(alices_request.state(), VerificationRequestState::Ready { .. });

    let alices_sas = alices_request
        .start_sas()
        .await
        .unwrap()
        .expect("Alice should be able to start a SAS verification");

    server.sync_back_pending_to_device_messages(to_device_queue.clone(), &bob).await;
    assert_let!(
        VerificationRequestState::Transitioned { verification: Verification::SasV1(bobs_sas) } =
            bobs_request.state()
    );
    bobs_sas.accept().await.unwrap();

    // Exchange the accept and key events.
    server.sync_back_pending_to_device_messages(to_device_queue.clone(), &alice).await;
    server.sync_back_pending_to_device_messages(to_device_queue.clone(), &bob).await;
    server.sync_back_pending_to_device_messages(to_device_queue.clone(), &alice).await;

    assert_eq!(
        alices_sas.emoji().expect("Alice's SAS should be presentable"),
        bobs_sas.emoji().expect("Bob's SAS should be presentable"),
        "The emojis should match"
    );

    // Both users confirm that the emojis match, exchange the MAC and done
    // events.
    alices_sas.confirm().await.unwrap();
    bobs_sas.confirm().await.unwrap();

    for _ in 0..2 {
        server.sync_back_pending_to_device_messages(to_device_queue.clone(), &alice).await;
        server.sync_back_pending_to_device_messages(to_device_queue.clone(), &bob).await;
    }

    // Bob's real device has been verified by the SAS verification.
    assert!(alices_sas.is_done(), "The SAS verification should have succeeded");
    let bobs_device = alice
        .encryption()
        .get_device(&bob_id, &bob_device_id)
        .await
        .unwrap()
        .expect("Alice should know about Bob's device");
    assert!(bobs_device.is_verified(), "Bob's real device should be verified");

    // Let Alice fetch Bob's keys again, including the signatures she uploaded.
    alice.encryption().request_user_identity(&bob_id).await.unwrap();

    // The device the homeserver injected must not be trusted.
    let fake_device = alice.encryption().get_device(&bob_id, &fake_device_id).await.unwrap();

    if let Some(fake_device) = fake_device {
        assert!(
            !fake_device.is_verified(),
            "The device signed by the additional master key should not be verified"
        );
    }
}

/// Changed for Dirac: each message this side sends once in a comparison is
/// lost, or its answer is, and the call that made it is repeated, or
/// `send_unsent()` called. It goes out again, under the transaction ID it had
/// (the server takes no message twice), and both sides finish.
#[async_test]
async fn test_a_message_that_was_lost_is_sent_again() {
    let mut cases = Vec::new();
    for kind in ["ready", "start", "accept", "mac", "done"] {
        for lost in [Lost::Message, Lost::Answer] {
            for by_repeating in [true, false] {
                cases.push(finishes_after_losing(kind, lost, by_repeating));
            }
        }
    }
    // Side by side: each has a server and two devices of its own.
    futures_util::future::join_all(cases).await;
}

async fn finishes_after_losing(kind: &'static str, what: Lost, by_repeating: bool) {
    let case = format!("{kind}, {what:?}, by repeating: {by_repeating}");
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let queue = Arc::new(Mutex::new(PendingToDeviceMessages::default()));
    let left = Arc::new(Mutex::new(Some(what)));
    let to_lose = left.clone();
    let _guard = server
        .capture_put_to_device_traffic_losing(queue.clone(), move |sent, _| {
            (sent == format!("m.key.verification.{kind}"))
                .then(|| to_lose.lock().unwrap().take())
                .flatten()
        })
        .await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    let alice_id = alice.user_id().unwrap().to_owned();
    let bob_id = bob.user_id().unwrap().to_owned();

    let alices = alice
        .encryption()
        .get_device(&bob_id, bob.device_id().unwrap())
        .await
        .unwrap()
        .unwrap()
        .request_verification_with_methods(vec![VerificationMethod::SasV1])
        .await
        .unwrap();
    let flow_id = alices.flow_id().to_owned();
    deliver_to_device_events(&server, &queue, &bob).await;
    let bobs = bob.encryption().get_verification_request(&alice_id, &flow_id).await.unwrap();

    // Bob accepts and starts; Alice accepts the comparison.
    if bobs.accept().await.is_err() {
        assert_eq!(kind, "ready", "{case}");
        if by_repeating {
            bobs.accept().await.unwrap();
        } else {
            assert!(bobs.send_unsent().await.unwrap(), "{case}");
        }
    }
    deliver_to_device_events(&server, &queue, &alice).await;
    let bobs_sas = match bobs.start_sas().await {
        Ok(sas) => sas.unwrap(),
        Err(_) => {
            assert_eq!(kind, "start", "{case}");
            if !by_repeating {
                assert!(bobs.send_unsent().await.unwrap(), "{case}");
            } else {
                assert!(bobs.start_sas().await.unwrap().is_some(), "{case}");
            }
            assert_let!(
                VerificationRequestState::Transitioned { verification: Verification::SasV1(sas) } =
                    bobs.state()
            );
            sas
        }
    };
    deliver_to_device_events(&server, &queue, &alice).await;
    assert_let!(
        VerificationRequestState::Transitioned { verification: Verification::SasV1(alices_sas) } =
            alices.state()
    );
    if alices_sas.accept().await.is_err() {
        assert_eq!(kind, "accept", "{case}");
        if by_repeating {
            alices_sas.accept().await.unwrap();
        } else {
            assert!(alices_sas.send_unsent().await.unwrap(), "{case}");
        }
    }
    for client in [&bob, &alice, &bob] {
        deliver_to_device_events(&server, &queue, client).await;
    }
    assert_eq!(bobs_sas.emoji().expect(&case), alices_sas.emoji().expect(&case));

    // Bob confirms first. Alice's confirmation then holds her MAC and her
    // done, of which the done never goes out before the MAC.
    if bobs_sas.confirm().await.is_err() {
        assert_eq!(kind, "mac", "{case}");
        bobs_sas.confirm().await.unwrap();
    }
    deliver_to_device_events(&server, &queue, &alice).await;
    if alices_sas.confirm().await.is_err() {
        if by_repeating {
            alices_sas.confirm().await.unwrap();
        } else {
            assert!(alices_sas.send_unsent().await.unwrap(), "{case}");
        }
    }
    for client in [&bob, &alice, &bob] {
        deliver_to_device_events(&server, &queue, client).await;
    }

    assert!(left.lock().unwrap().is_none(), "{case}: it was lost");
    assert!(bobs_sas.is_done() && alices_sas.is_done(), "{case}");
    assert!(!bobs_sas.send_unsent().await.unwrap(), "{case}: nothing is left");
    assert!(!alices_sas.send_unsent().await.unwrap(), "{case}: nothing is left");
}

/// Changed for Dirac: what could not be sent in a verification that is
/// cancelled meanwhile is not sent any more.
#[async_test]
async fn test_what_a_cancelled_verification_had_to_send_is_dropped() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let queue = Arc::new(Mutex::new(PendingToDeviceMessages::default()));
    let _guard = server
        .capture_put_to_device_traffic_losing(queue.clone(), |sent, _| {
            (sent == "m.key.verification.ready").then_some(Lost::Message)
        })
        .await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    let alices = alice
        .encryption()
        .get_device(bob.user_id().unwrap(), bob.device_id().unwrap())
        .await
        .unwrap()
        .unwrap()
        .request_verification()
        .await
        .unwrap();
    deliver_to_device_events(&server, &queue, &bob).await;
    let bobs = bob
        .encryption()
        .get_verification_request(alice.user_id().unwrap(), alices.flow_id())
        .await
        .unwrap();

    bobs.accept().await.unwrap_err();
    bobs.accept().await.unwrap_err();
    bobs.cancel().await.unwrap();
    // The server would refuse it still.
    assert!(!bobs.send_unsent().await.unwrap());
}

/// Changed for Dirac: Bob's acceptance waits to go out again, as the server
/// was busy, when he cancels: it does not go out after the cancel, whenever
/// the server takes messages again.
#[async_test]
async fn test_nothing_waits_to_go_out_after_a_cancel() {
    for what in [Lost::Failed, Lost::Limited] {
        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let queue = Arc::new(Mutex::new(PendingToDeviceMessages::default()));
        let left = Arc::new(Mutex::new(Some(what)));
        let to_lose = left.clone();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let seen = sent.clone();
        let _guard = server
            .capture_put_to_device_traffic_losing(queue.clone(), move |kind, _| {
                seen.lock().unwrap().push(kind.to_owned());
                (kind == "m.key.verification.ready")
                    .then(|| to_lose.lock().unwrap().take())
                    .flatten()
            })
            .await;
        let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
        // Bob's app, whose requests are sent again as they are by default.
        let bob = server
            .client_builder_for_crypto_end_to_end(bob.user_id().unwrap(), device_id!("PATIENT"))
            .on_builder(|builder| builder.request_config(RequestConfig::new()))
            .build()
            .await;
        server.mock_sync().ok_and_run(&bob, |_| {}).await;
        for (client, other) in [(&alice, &bob), (&bob, &alice)] {
            client.encryption().request_user_identity(other.user_id().unwrap()).await.unwrap();
        }
        let alices = alice
            .encryption()
            .get_device(bob.user_id().unwrap(), bob.device_id().unwrap())
            .await
            .unwrap()
            .unwrap()
            .request_verification()
            .await
            .unwrap();
        deliver_to_device_events(&server, &queue, &bob).await;
        let bobs = bob
            .encryption()
            .get_verification_request(alice.user_id().unwrap(), alices.flow_id())
            .await
            .unwrap();

        let accepting = tokio::spawn({
            let bobs = bobs.clone();
            async move {
                // As an app does that goes on trying.
                while bobs.accept().await.is_err() {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        });
        while left.lock().unwrap().is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        bobs.cancel().await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let sent = sent.lock().unwrap().clone();
        let after = sent.iter().skip_while(|kind| *kind != "m.key.verification.cancel").count();
        assert_eq!(after, 1, "{what:?}: {sent:?}");
        accepting.await.unwrap();
    }
}

/// Changed for Dirac: Bob's acceptance is unsent when he leaves the room of
/// the verification, and forgets it: that fails, and nothing is left to send.
#[async_test]
async fn test_a_verification_in_a_room_that_was_left_sends_nothing() {
    for forgets in [false, true] {
        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let alice_id = owned_user_id!("@alice:example.org");
        let bob_id = owned_user_id!("@bob:example.org");
        let alice_device_id = owned_device_id!("4L1C3");
        let alice =
            server.client_builder_for_crypto_end_to_end(&alice_id, &alice_device_id).build().await;
        let bob = server
            .client_builder_for_crypto_end_to_end(&bob_id, &owned_device_id!("B0B0B0B0B"))
            .build()
            .await;
        for client in [&alice, &bob] {
            bootstrap_cross_signing(client).await;
        }
        bob.encryption().request_user_identity(&alice_id).await.unwrap().unwrap();

        let room_id = room_id!("!direct:example.org");
        server.mock_room_state_encryption().expect_any_access_token().plain().mount().await;
        let members: Vec<Value> = [&alice_id, &bob_id]
            .into_iter()
            .map(|user| {
                json!({
                    "type": "m.room.member", "event_id": format!("${}", user.localpart()),
                    "sender": user, "state_key": user, "origin_server_ts": 1,
                    "content": { "membership": "join" },
                })
            })
            .collect();
        let state = |event: &Value| serde_json::from_value(event.clone()).unwrap();
        let joined = JoinedRoomBuilder::new(room_id)
            .add_state_bulk(members.iter().map(state))
            .set_joined_members_count(2);
        let members =
            members.into_iter().map(|event| serde_json::from_value(event).unwrap()).collect();
        server.mock_get_members().ok(members).mount().await;
        let room = server.sync_room(&bob, joined).await;
        let asked: AnySyncMessageLikeEvent = serde_json::from_value(json!({
            "type": "m.room.message", "event_id": "$asked", "sender": alice_id,
            "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
            "content": {
                "msgtype": "m.key.verification.request", "body": "Verify?",
                "from_device": alice_device_id, "methods": ["m.sas.v1"], "to": bob_id,
            },
        }))
        .unwrap();
        bob.encryption().receive_room_verification_event(room_id, &asked, None).await.unwrap();
        let bobs =
            bob.encryption().get_verification_request(&alice_id, "$asked").await.expect("known");

        Mock::given(method("PUT"))
            .and(path_regex(r"^/_matrix/client/.*/rooms/.*/send/.*"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(json!({ "errcode": "M_FORBIDDEN", "error": "no" })),
            )
            .expect(1)
            .mount(server.server())
            .await;
        bobs.accept().await.unwrap_err();

        server.mock_room_leave().expect_any_access_token().ok(room_id).mount().await;
        server.mock_room_forget().expect_any_access_token().ok().mount().await;
        room.leave().await.unwrap();
        if forgets {
            room.forget().await.unwrap();
            assert!(bob.get_room(room_id).is_none());
        }
        assert_matches!(bobs.send_unsent().await, Err(matrix_sdk::Error::WrongRoomState(_)));
        assert!(!bobs.send_unsent().await.unwrap());
        // Nor is it taken for sent when the user tries again.
        for _ in 0..2 {
            assert_matches!(bobs.accept().await, Err(matrix_sdk::Error::WrongRoomState(_)));
        }
        // The cancel cannot be sent either, and ends it here.
        assert_matches!(bobs.cancel().await, Err(matrix_sdk::Error::WrongRoomState(_)));
        assert!(bobs.is_cancelled());
    }
}

/// Changed for Dirac: Alice's word that her code was scanned is unsent when
/// she cancels: it is not sent any more.
#[async_test]
async fn test_a_cancelled_scan_is_not_confirmed() {
    use matrix_sdk::encryption::verification::QrVerificationData;

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let queue = Arc::new(Mutex::new(PendingToDeviceMessages::default()));
    let left = Arc::new(Mutex::new(Some(Lost::Message)));
    let to_lose = left.clone();
    let _guard = server
        .capture_put_to_device_traffic_losing(queue.clone(), move |sent, _| {
            (sent == "m.key.verification.done").then(|| to_lose.lock().unwrap().take()).flatten()
        })
        .await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    let (alice_id, bob_id) = (alice.user_id().unwrap(), bob.user_id().unwrap());
    for client in [&alice, &bob] {
        bootstrap_cross_signing(client).await;
    }
    for (client, other) in [(&alice, bob_id), (&bob, alice_id)] {
        client.encryption().request_user_identity(other).await.unwrap().unwrap();
    }
    let methods = vec![
        VerificationMethod::QrCodeShowV1,
        VerificationMethod::QrCodeScanV1,
        VerificationMethod::ReciprocateV1,
    ];
    let alices = alice
        .encryption()
        .get_device(bob_id, bob.device_id().unwrap())
        .await
        .unwrap()
        .unwrap()
        .request_verification_with_methods(methods.clone())
        .await
        .unwrap();
    deliver_to_device_events(&server, &queue, &bob).await;
    let bobs = bob.encryption().get_verification_request(alice_id, alices.flow_id()).await.unwrap();
    bobs.accept_with_methods(methods).await.unwrap();
    deliver_to_device_events(&server, &queue, &alice).await;
    let shown = alices.generate_qr_code().await.unwrap().expect("a code to show");
    let code = QrVerificationData::from_bytes(shown.to_bytes().unwrap()).unwrap();
    let scanned = bobs.scan_qr_code(code).await.unwrap().expect("the code is taken");
    deliver_to_device_events(&server, &queue, &alice).await;

    shown.confirm().await.unwrap_err();
    assert!(shown.has_been_confirmed());
    alices.cancel().await.unwrap();
    assert!(shown.is_cancelled());
    shown.confirm().await.unwrap();
    assert!(!alices.send_unsent().await.unwrap());
    let waiting = take_to_device_events(&queue, bob_id, bob.device_id().unwrap());
    let kinds: Vec<_> = waiting.iter().map(|event| event["type"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["m.key.verification.cancel"]);
    deliver_events(&server, &bob, waiting).await;
    assert!(scanned.is_cancelled());
}

/// Changed for Dirac: in a verification by QR code, the word of the side
/// that showed the code is lost, or its answer is: confirming again sends it
/// again, and both sides finish.
#[async_test]
async fn test_a_lost_confirmation_of_a_scan_is_sent_again() {
    use matrix_sdk::encryption::verification::QrVerificationData;

    for what in [Lost::Message, Lost::Answer] {
        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let queue = Arc::new(Mutex::new(PendingToDeviceMessages::default()));
        let left = Arc::new(Mutex::new(Some(what)));
        let to_lose = left.clone();
        let _guard = server
            .capture_put_to_device_traffic_losing(queue.clone(), move |sent, _| {
                (sent == "m.key.verification.done")
                    .then(|| to_lose.lock().unwrap().take())
                    .flatten()
            })
            .await;
        let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
        let alice_id = alice.user_id().unwrap().to_owned();
        let bob_id = bob.user_id().unwrap().to_owned();
        for client in [&alice, &bob] {
            bootstrap_cross_signing(client).await;
        }
        for (client, other) in [(&alice, &bob_id), (&bob, &alice_id)] {
            assert!(client.encryption().request_user_identity(other).await.unwrap().is_some());
        }

        let methods = vec![
            VerificationMethod::QrCodeShowV1,
            VerificationMethod::QrCodeScanV1,
            VerificationMethod::ReciprocateV1,
        ];
        let alices = alice
            .encryption()
            .get_device(&bob_id, bob.device_id().unwrap())
            .await
            .unwrap()
            .unwrap()
            .request_verification_with_methods(methods.clone())
            .await
            .unwrap();
        deliver_to_device_events(&server, &queue, &bob).await;
        let bobs =
            bob.encryption().get_verification_request(&alice_id, alices.flow_id()).await.unwrap();
        bobs.accept_with_methods(methods).await.unwrap();
        deliver_to_device_events(&server, &queue, &alice).await;

        let shown = alices.generate_qr_code().await.unwrap().expect("a code to show");
        let code = QrVerificationData::from_bytes(shown.to_bytes().unwrap()).unwrap();
        let scanned = bobs.scan_qr_code(code).await.unwrap().expect("the code is taken");
        deliver_to_device_events(&server, &queue, &alice).await;
        assert!(shown.has_been_scanned());

        shown.confirm().await.unwrap_err();
        shown.confirm().await.unwrap();
        for client in [&bob, &alice, &bob] {
            deliver_to_device_events(&server, &queue, client).await;
        }
        assert!(left.lock().unwrap().is_none());
        assert!(shown.is_done() && scanned.is_done(), "{what:?}");
    }
}
