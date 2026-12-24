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
// See the License for that specific language governing permissions and
// limitations under the License.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use assert_matches::assert_matches;
use matrix_sdk::{assert_next_matches_with_timeout, test_utils::mocks::MatrixMockServer};
use matrix_sdk_test::async_test;
use matrix_sdk_ui::sync_service::{State, SyncService};
use ruma::presence::PresenceState;
use serde_json::json;
use stream_assert::{assert_next_matches, assert_pending};
use tokio::{sync::Notify, time::timeout};
use wiremock::{Match as _, Mock, MockGuard, MockServer, Request, ResponseTemplate};

use crate::sliding_sync::{
    PartialSlidingSyncRequest, SlidingSyncMatcher, assert_sliding_sync_presence_for_conn_ids,
};

/// Sets up a sliding sync server that use different `pos` values for the
/// encryption and the room sync.
async fn setup_mocking_sliding_sync_server(
    server: &MockServer,
    encryption_pos: Arc<Mutex<i32>>,
    room_pos: Arc<Mutex<i32>>,
) -> MockGuard {
    Mock::given(SlidingSyncMatcher)
        .respond_with(move |request: &Request| {
            let partial_request: PartialSlidingSyncRequest = request.body_json().unwrap();
            // Repeat the transaction id in the response, to validate sticky
            // parameters.
            let mut pos = match partial_request.conn_id.as_deref() {
                Some("encryption") => encryption_pos.lock().unwrap(),
                Some("room-list") => room_pos.lock().unwrap(),
                _ => panic!("unexpected conn id {:?}", partial_request.conn_id),
            };

            *pos += 1;
            let pos_as_str = (*pos).to_string();

            ResponseTemplate::new(200)
                .set_body_json(json!({
                    "txn_id": partial_request.txn_id,
                    "pos": pos_as_str
                }))
                .set_delay(Duration::from_millis(50))
        })
        .mount_as_scoped(server)
        .await
}

/// Changed for Dirac: a mock server of the test's own, outside wiremock's
/// pool, for a test that counts every request its server received: a pooled
/// one can still get requests from the client of a test that ran on it
/// before, as long as that client's tasks run on.
async fn own_server() -> MatrixMockServer {
    MatrixMockServer::from_server(MockServer::builder().start().await)
}

/// Changed for Dirac: waits until both connections reached the server once
/// (a set 150 ms was too short under load), for up to 30 seconds.
async fn both_syncs_reached(encryption_pos: &Mutex<i32>, room_pos: &Mutex<i32>) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while *encryption_pos.lock().unwrap() < 1 || *room_pos.lock().unwrap() < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both sync connections reached the server");
}

#[async_test]
async fn test_sync_service_state() -> anyhow::Result<()> {
    let server = own_server().await;
    let client = server.client_builder().build().await;

    let encryption_pos = Arc::new(Mutex::new(0));
    let room_pos = Arc::new(Mutex::new(0));
    let guard =
        setup_mocking_sliding_sync_server(&server, encryption_pos.clone(), room_pos.clone()).await;

    // The supervisor runs separate jobs for the two connections. Wait for
    // both to reach the mock server without requiring them to keep pace.
    let wait_for_syncs = async |expected_encryption_pos, expected_room_pos| {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let encryption_ready = *encryption_pos.lock().unwrap() >= expected_encryption_pos;
                let room_ready = *room_pos.lock().unwrap() >= expected_room_pos;
                if encryption_ready && room_ready {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both sync connections should make progress");
    };

    let sync_service = SyncService::builder(client).build().await.unwrap();

    let mut state_stream = sync_service.state();

    // At first, the sync service is sleeping.
    assert_matches!(state_stream.get(), State::Idle);
    assert!(server.received_requests().await.unwrap().is_empty());
    assert!(!sync_service.is_supervisor_running().await);
    assert!(sync_service.try_get_encryption_sync_permit().is_some());

    // After starting, the sync service is, well, running.
    sync_service.start().await;
    assert_next_matches!(state_stream, State::Running);
    assert!(sync_service.is_supervisor_running().await);
    assert!(sync_service.try_get_encryption_sync_permit().is_none());

    // Restarting while started doesn't change the current state.
    sync_service.start().await;
    assert_pending!(state_stream);
    assert!(sync_service.is_supervisor_running().await);
    assert!(sync_service.try_get_encryption_sync_permit().is_none());

    wait_for_syncs(2, 2).await;

    // The permit is still held while the encryption sync is running.
    assert!(sync_service.try_get_encryption_sync_permit().is_none());

    // Pausing will stop both syncs, after a bit of delay.
    sync_service.stop().await;
    assert_next_matches!(state_stream, State::Idle);
    assert!(!sync_service.is_supervisor_running().await);
    assert!(sync_service.try_get_encryption_sync_permit().is_some());

    let mut num_encryption_sync_requests: i32 = 0;
    let mut num_room_list_requests = 0;
    let mut latest_room_list_pos = None;
    for request in &server.received_requests().await.expect("Request recording has been disabled") {
        if !SlidingSyncMatcher.matches(request) {
            continue;
        }

        let mut json_value = serde_json::from_slice::<serde_json::Value>(&request.body).unwrap();

        if let Some(root) = json_value.as_object_mut()
            && let Some(conn_id) = root.get("conn_id").and_then(|obj| obj.as_str())
        {
            if conn_id == "encryption" {
                num_encryption_sync_requests += 1;
            } else if conn_id == "room-list" {
                num_room_list_requests += 1;

                // Retrieve the position used in the query.
                for (key, val) in request.url.query_pairs() {
                    if key == "pos" {
                        latest_room_list_pos = Some(val.to_string());
                    }
                }
            } else {
                panic!("unexpected conn id seen server side: {conn_id}");
            }
        }
    }

    assert!(num_encryption_sync_requests > 0);
    assert!(num_room_list_requests > 0);
    assert!(latest_room_list_pos.is_some());

    // Now reset the server, wait for a bit that it doesn't receive extra
    // requests.
    drop(guard);
    server.reset().await;
    let _guard =
        setup_mocking_sliding_sync_server(&server, encryption_pos.clone(), room_pos.clone()).await;

    tokio::time::sleep(Duration::from_millis(100)).await;

    assert!(server.received_requests().await.unwrap().is_empty());

    // When restarting, both connections make requests again. The room-list
    // connection starts from its last processed position.
    let next_encryption_pos = *encryption_pos.lock().unwrap() + 1;
    let next_room_pos = *room_pos.lock().unwrap() + 1;
    sync_service.start().await;
    assert_next_matches!(state_stream, State::Running);
    assert!(sync_service.is_supervisor_running().await);
    assert!(sync_service.try_get_encryption_sync_permit().is_none());

    wait_for_syncs(next_encryption_pos, next_room_pos).await;

    num_encryption_sync_requests = 0;
    num_room_list_requests = 0;

    for request in &server.received_requests().await.expect("Request recording has been disabled") {
        if !SlidingSyncMatcher.matches(request) {
            continue;
        }

        let mut json_value = serde_json::from_slice::<serde_json::Value>(&request.body).unwrap();

        if let Some(root) = json_value.as_object_mut()
            && let Some(conn_id) = root.get("conn_id").and_then(|obj| obj.as_str())
        {
            if conn_id == "encryption" {
                num_encryption_sync_requests += 1;
            } else if conn_id == "room-list" {
                if num_room_list_requests == 0 {
                    // Either it's the same pos, or it's the next one if the
                    // request could be processed by the client.
                    let mut current_pos = None;
                    for (key, val) in request.url.query_pairs() {
                        if key == "pos" {
                            current_pos = Some(val);
                        }
                    }
                    let current_pos: i32 = current_pos.unwrap().parse()?;
                    let prev_pos: i32 = latest_room_list_pos.take().unwrap().parse()?;
                    assert!((current_pos - prev_pos).abs() <= 1);
                }

                num_room_list_requests += 1;
            } else {
                panic!("unexpected conn id seen server side: {conn_id}");
            }
        }
    }

    assert!(num_encryption_sync_requests > 0);
    assert!(num_room_list_requests > 0);

    assert_pending!(state_stream);

    Ok(())
}

#[async_test]
async fn test_sync_service_client_sync_presence_is_used_by_both_syncs() -> anyhow::Result<()> {
    let server = own_server().await;
    let client = server.client_builder().build().await;

    let encryption_pos = Arc::new(Mutex::new(0));
    let room_pos = Arc::new(Mutex::new(0));
    let _guard =
        setup_mocking_sliding_sync_server(&server, encryption_pos.clone(), room_pos.clone()).await;

    let sync_service = SyncService::builder(client).build().await.unwrap();
    sync_service.start().await;

    both_syncs_reached(&encryption_pos, &room_pos).await;

    sync_service.stop().await;

    assert_sliding_sync_presence_for_conn_ids(&server, None, &["encryption", "room-list"]).await;

    let server = own_server().await;
    let client = server.client_builder().build().await;
    client.set_presence(PresenceState::Offline, None, false).await?;

    let encryption_pos = Arc::new(Mutex::new(0));
    let room_pos = Arc::new(Mutex::new(0));
    let _guard =
        setup_mocking_sliding_sync_server(&server, encryption_pos.clone(), room_pos.clone()).await;

    let sync_service = SyncService::builder(client).build().await.unwrap();
    sync_service.start().await;

    both_syncs_reached(&encryption_pos, &room_pos).await;

    sync_service.stop().await;

    assert_sliding_sync_presence_for_conn_ids(
        &server,
        Some("offline"),
        &["encryption", "room-list"],
    )
    .await;

    Ok(())
}

#[async_test]
async fn test_sync_service_offline_mode() {
    let mock_server = MatrixMockServer::new().await;
    let client = mock_server.client_builder().build().await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    let mut states = sync_service.state();

    mock_server.mock_sliding_sync().error_unrecognized().expect(1..).mount().await;

    {
        let _versions_guard = mock_server.mock_versions().error500().mount_as_scoped().await;

        sync_service.start().await;
        assert_next_matches!(states, State::Running);
        assert_next_matches_with_timeout!(states, 2000, State::Offline);
    }

    mock_server.mock_versions().ok().expect(1..).mount().await;

    assert_next_matches_with_timeout!(states, 2000, State::Running);
}

// Changed for Dirac: the longer a homeserver is away, the less often it is
// asked whether it is back; whoever opens the app or sends something does not
// wait for the next time.
#[async_test]
async fn test_a_homeserver_that_is_away_is_asked_at_once_when_someone_waits() {
    let mock_server = own_server().await;
    let client = mock_server.client_builder().build().await;
    let sync_service =
        SyncService::builder(client.clone()).with_offline_mode().build().await.unwrap();
    let mut states = sync_service.state();

    mock_server.mock_sliding_sync().error_unrecognized().mount().await;
    let away = mock_server.mock_versions().error500().mount_as_scoped().await;
    sync_service.start().await;
    assert_next_matches!(states, State::Running);
    assert_next_matches_with_timeout!(states, 2000, State::Offline);

    let asked = async || {
        let requests = mock_server.server().received_requests().await.unwrap();
        requests.iter().filter(|request| request.url.path().ends_with("/versions")).count()
    };
    // Between two checks that are seconds apart, with nothing asked just now
    // (a check asks twice, a moment apart).
    let quiet = async || {
        let mut before = asked().await;
        let mut since = tokio::time::Instant::now();
        while since.elapsed() < Duration::from_millis(1000) {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let now = asked().await;
            if now != before {
                (before, since) = (now, tokio::time::Instant::now());
            }
        }
        before
    };
    tokio::time::sleep(Duration::from_millis(5000)).await;
    let before = quiet().await;

    // The app comes into view.
    client.set_sync_in_view(true);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(asked().await > before, "it is asked at once");
    // Being in view is nothing new.
    let before = quiet().await;
    client.set_sync_in_view(true);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(asked().await, before);

    // Something is sent.
    drop(away);
    mock_server.mock_versions().ok().mount().await;
    client.want_sync();
    assert_next_matches_with_timeout!(states, 1000, State::Running);
}

#[async_test]
async fn test_sync_service_offline_mode_stopping() {
    let mock_server = MatrixMockServer::new().await;
    let client = mock_server.client_builder().build().await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    let mut states = sync_service.state();

    mock_server.mock_sliding_sync().error_unrecognized().expect(1..).mount().await;
    mock_server.mock_versions().error500().mount().await;

    sync_service.start().await;
    assert_next_matches!(states, State::Running);

    assert_next_matches_with_timeout!(states, 2000, State::Offline);
    sync_service.stop().await;
    assert_next_matches_with_timeout!(states, 2000, State::Idle);
}

#[async_test]
async fn test_sync_service_offline_mode_unknown_token_encryption() {
    let mock_server = MatrixMockServer::new().await;
    let client = mock_server.client_builder().build().await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();

    let mut states = sync_service.state();

    // Encryption fails with 401.
    Mock::given(SlidingSyncMatcher)
        .respond_with(|request: &Request| {
            let partial_request: PartialSlidingSyncRequest = request.body_json().unwrap();

            match partial_request.conn_id.as_deref() {
                Some("encryption") => ResponseTemplate::new(401).set_body_json(json!({
                    "errcode": "M_UNKNOWN_TOKEN",
                    "error": "Revoked token",
                    "soft_logout": false,
                })),

                Some("room-list") => ResponseTemplate::new(200).set_body_json(json!({
                    "pos": "1",
                })),

                _ => panic!("unexpected conn id"),
            }
        })
        .mount(&mock_server)
        .await;

    sync_service.start().await;

    assert_next_matches!(states, State::Running);

    assert_next_matches_with_timeout!(
        states,
        2000,
        State::Error(error) => {
            assert!(matches!(
                error.as_ref(),
                matrix_sdk_ui::sync_service::Error::EncryptionSync(_)
            ));
        }
    );
}

#[async_test]
async fn test_sync_service_offline_mode_unknown_token_room_list() {
    let mock_server = MatrixMockServer::new().await;
    let client = mock_server.client_builder().build().await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();

    let mut states = sync_service.state();

    // Room-list fails with 401.
    Mock::given(SlidingSyncMatcher)
        .respond_with(|request: &Request| {
            let partial_request: PartialSlidingSyncRequest = request.body_json().unwrap();

            match partial_request.conn_id.as_deref() {
                Some("room-list") => ResponseTemplate::new(401).set_body_json(json!({
                    "errcode": "M_UNKNOWN_TOKEN",
                    "error": "Revoked token",
                    "soft_logout": false,
                })),

                Some("encryption") => ResponseTemplate::new(200).set_body_json(json!({
                    "pos": "1",
                })),

                _ => panic!("unexpected conn id"),
            }
        })
        .mount(&mock_server)
        .await;

    sync_service.start().await;

    assert_next_matches!(states, State::Running);

    assert_next_matches_with_timeout!(
        states,
        2000,
        State::Error(error) => {
            assert!(matches!(
                error.as_ref(),
                matrix_sdk_ui::sync_service::Error::RoomList(_)
            ));
        }
    );
}

#[async_test]
async fn test_sync_service_offline_mode_reconnects_with_revoked_token() {
    use wiremock::matchers::{method, path};

    let mock_server = MatrixMockServer::new().await;
    let client = mock_server.client_builder().build().await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    let mut states = sync_service.state();

    // Enter Offline.
    {
        let _sync_guard =
            mock_server.mock_sliding_sync().error_unrecognized().mount_as_scoped().await;

        let _versions_guard = mock_server.mock_versions().error500().mount_as_scoped().await;

        sync_service.start().await;

        assert_next_matches!(states, State::Running);
        assert_next_matches_with_timeout!(states, 2000, State::Offline);
    }

    // Revoke access token.
    mock_server.mock_sliding_sync().error_unknown_token(false).mount().await;

    // The server is reachable again, but rejects the revoked token.
    Mock::given(method("GET"))
        .and(path("/_matrix/client/versions"))
        .respond_with(|request: &Request| {
            if request.headers.contains_key("authorization") {
                ResponseTemplate::new(401).set_body_json(json!({
                    "errcode": "M_UNKNOWN_TOKEN",
                    "error": "Revoked token",
                    "soft_logout": false,
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "versions": ["v1.1"],
                    "unstable_features": {},
                }))
            }
        })
        .mount(&mock_server)
        .await;

    // The versions check succeeds, we're back running.
    assert_next_matches_with_timeout!(states, 2000, State::Running);

    // Sync fails because of the revoked token and terminates.
    assert_next_matches_with_timeout!(states, 2000, State::Error(_));
}

#[async_test]
async fn test_sync_service_offline_mode_restarting() {
    let mock_server = MatrixMockServer::new().await;
    let client = mock_server.client_builder().build().await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    let mut states = sync_service.state();

    mock_server.mock_sliding_sync().error_unrecognized().expect(1..).mount().await;
    mock_server.mock_versions().error500().mount().await;

    sync_service.start().await;
    assert_next_matches!(states, State::Running);
    assert_next_matches_with_timeout!(states, 2000, State::Offline);

    sync_service.start().await;

    assert_next_matches_with_timeout!(states, 2000, State::Running);
    assert_next_matches_with_timeout!(states, 2000, State::Offline);
}

#[async_test]
async fn test_sync_service_stop_right_after_start() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    let _guard = setup_mocking_sliding_sync_server(
        &server,
        Arc::new(Mutex::new(0)),
        Arc::new(Mutex::new(0)),
    )
    .await;

    let sync_service = SyncService::builder(client).build().await.unwrap();
    let mut states = sync_service.state();

    // Stop before either sync loop had the chance to run.
    sync_service.start().await;
    assert_next_matches!(states, State::Running);
    matrix_sdk::timeout::timeout(sync_service.stop(), Duration::from_secs(5))
        .await
        .expect("the stop was lost before the sync loops started");

    assert_next_matches!(states, State::Idle);
    assert!(!sync_service.is_supervisor_running().await);
    assert!(sync_service.try_get_encryption_sync_permit().is_some());
}

/// One sync request the mock homeserver received from the encryption sync.
#[derive(Clone, Debug)]
struct EncryptionRequest {
    pos: Option<String>,
    to_device_since: Option<String>,
}

/// Mounts a room list sync that always answers, and an encryption sync that
/// `respond` answers, with every encryption request kept in the returned list.
async fn mock_encryption_sync(
    server: &MatrixMockServer,
    respond: impl Fn(&EncryptionRequest, &[EncryptionRequest]) -> ResponseTemplate
    + Send
    + Sync
    + 'static,
) -> Arc<Mutex<Vec<EncryptionRequest>>> {
    let requests = Arc::new(Mutex::new(Vec::<EncryptionRequest>::new()));
    let room_list_pos = Mutex::new(0);
    let seen = requests.clone();

    Mock::given(SlidingSyncMatcher)
        .respond_with(move |request: &Request| {
            let body: serde_json::Value = request.body_json().unwrap();
            match body["conn_id"].as_str() {
                Some("room-list") => {
                    let mut pos = room_list_pos.lock().unwrap();
                    *pos += 1;
                    ResponseTemplate::new(200)
                        .set_body_json(json!({ "pos": pos.to_string() }))
                        .set_delay(Duration::from_millis(50))
                }
                Some("encryption") => {
                    let this = EncryptionRequest {
                        pos: request
                            .url
                            .query_pairs()
                            .find(|(key, _)| key == "pos")
                            .map(|(_, value)| value.into_owned()),
                        to_device_since: body["extensions"]["to_device"]["since"]
                            .as_str()
                            .map(ToOwned::to_owned),
                    };
                    let mut requests = seen.lock().unwrap();
                    let response = respond(&this, &requests);
                    requests.push(this);
                    response
                }
                other => panic!("unexpected conn id {other:?}"),
            }
        })
        .mount(server.server())
        .await;

    server.mock_versions().ok().mount().await;

    requests
}

fn server_error() -> ResponseTemplate {
    ResponseTemplate::new(500)
        .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "Internal server error" }))
}

fn encryption_response(pos: &str, to_device: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(json!({
            "pos": pos,
            "extensions": { "to_device": { "next_batch": to_device, "events": [] } },
        }))
        .set_delay(Duration::from_millis(50))
}

/// Waits until `check` holds for the requests seen, for up to 30 seconds.
async fn requests_until(
    requests: &Mutex<Vec<EncryptionRequest>>,
    check: impl Fn(&[EncryptionRequest]) -> bool,
) -> Vec<EncryptionRequest> {
    for _ in 0..300 {
        {
            let requests = requests.lock().unwrap();
            if check(&requests) {
                return requests.clone();
            }
        }
        matrix_sdk::sleep::sleep(Duration::from_millis(100)).await;
    }
    panic!("the requests never got there: {:?}", requests.lock().unwrap());
}

// Changed for Dirac: an overloaded proxy in front of the homeserver answers
// 429 with `M_UNKNOWN` for a while. The syncs go on asking rather than end,
// which told the user the connection was lost after a second of it. Only the
// one that brings the rooms does so at its pace, and the other follows as soon
// as that got through.
#[async_test]
async fn test_sync_service_stays_running_while_the_homeserver_refuses_for_a_while() {
    #[derive(Default)]
    struct Seen {
        rooms_refused: usize,
        other_refused: usize,
        rooms_answered: Option<Instant>,
        other_answered: Option<Instant>,
        pos: usize,
    }

    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    let seen = Arc::new(Mutex::new(Seen::default()));
    let on_request = seen.clone();
    Mock::given(SlidingSyncMatcher)
        .respond_with(move |request: &Request| {
            let body: serde_json::Value = request.body_json().unwrap();
            let rooms = body["conn_id"] == "room-list";
            let mut seen = on_request.lock().unwrap();
            // Everything is refused until the room list was more often than
            // the three times a request may fail otherwise.
            if seen.rooms_refused < 4 {
                if rooms {
                    seen.rooms_refused += 1;
                } else {
                    seen.other_refused += 1;
                }
                return ResponseTemplate::new(429).set_body_json(json!({
                    "errcode": "M_UNKNOWN",
                    "error": "Server is unavailable",
                }));
            }
            let answered = if rooms { &mut seen.rooms_answered } else { &mut seen.other_answered };
            answered.get_or_insert_with(Instant::now);
            seen.pos += 1;
            ResponseTemplate::new(200)
                .set_body_json(json!({ "txn_id": body["txn_id"], "pos": seen.pos.to_string() }))
                .set_delay(Duration::from_millis(50))
        })
        .mount(&server)
        .await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    let mut states = sync_service.state();
    sync_service.start().await;
    assert_next_matches!(states, State::Running);

    // Both connections get through once the refusals stop.
    let (rooms, other) = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            {
                let seen = seen.lock().unwrap();
                if let (Some(rooms), Some(other)) = (seen.rooms_answered, seen.other_answered) {
                    break (rooms, other);
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the syncs got through");
    assert!(
        other.saturating_duration_since(rooms) < Duration::from_secs(1),
        "the other sync came {:?} after the room list",
        other.saturating_duration_since(rooms)
    );
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.rooms_refused, 4);
        // Twice if it was refused before the room list was.
        assert!((1..=2).contains(&seen.other_refused), "{} refused", seen.other_refused);
    }

    // And the state never left `Running`.
    assert_pending!(states);
    assert_matches!(sync_service.state().get(), State::Running);

    sync_service.stop().await;
}

// Changed for Dirac: a homeserver that fails every request at one position
// (Continuwuity's sliding sync, at a position right after a room's creation
// in a room the user joined since) held the encryption sync there for good,
// and with it every room key sent to the device since.
#[async_test]
async fn test_sync_service_encryption_sync_leaves_a_position_the_server_keeps_failing() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    let requests = mock_encryption_sync(&server, |request, before| {
        let stuck = before.iter().any(|r| r.pos.as_deref() == Some("stuck"));
        match request.pos.as_deref() {
            None if !stuck => encryption_response("stuck", "td-1"),
            Some("stuck") => server_error(),
            None => encryption_response("fresh", "td-2"),
            Some(_) => encryption_response("fresh", "td-2"),
        }
    })
    .await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    sync_service.start().await;

    // The encryption sync starts over without the position, once.
    let seen = requests_until(&requests, |requests| {
        requests.iter().skip_while(|r| r.pos.as_deref() != Some("stuck")).any(|r| r.pos.is_none())
    })
    .await;
    let failed = seen.iter().filter(|r| r.pos.as_deref() == Some("stuck")).count();
    // Three failed syncs; each one is up to three requests on platforms that
    // retry a server error.
    assert!((3..=9).contains(&failed), "{failed} requests at the failing position: {seen:?}");

    // The to-device token was kept: nothing the position held back is lost.
    let fresh =
        seen.iter().skip_while(|r| r.pos.as_deref() != Some("stuck")).find(|r| r.pos.is_none());
    assert_eq!(fresh.unwrap().to_device_since.as_deref(), Some("td-1"));

    // And it syncs on from there.
    requests_until(&requests, |requests| {
        requests.iter().any(|r| r.pos.as_deref() == Some("fresh"))
    })
    .await;
    assert_eq!(
        requests.lock().unwrap().iter().filter(|r| r.pos.as_deref() == Some("stuck")).count(),
        failed
    );
    assert_matches!(sync_service.state().get(), State::Running);

    sync_service.stop().await;
}

/// Waits until the encryption sync failed so many times since its last answer,
/// and that was taken in.
async fn encryption_failed(sync_service: &SyncService, times: u32) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while sync_service.health().encryption.failed < times {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the encryption sync should fail");
    tokio::time::sleep(Duration::from_millis(200)).await;
}

// Added for Dirac: where the room list sync may go on alone, it does when the
// homeserver fails over the encryption sync, which is asked for once, and runs
// again when the syncs are started for good.
#[async_test]
async fn test_sync_service_room_list_goes_on_alone() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    let fails = Arc::new(Mutex::new(true));
    let requests = mock_encryption_sync(&server, {
        let fails = fails.clone();
        move |_, _| match *fails.lock().unwrap() {
            true => server_error(),
            false => encryption_response("next", "td-1"),
        }
    })
    .await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    sync_service.room_list_may_go_on_alone(true).await;
    let mut states = sync_service.state();
    sync_service.start().await;
    assert_next_matches!(states, State::Running);
    let answered = async || {
        let all = server.server().received_requests().await.unwrap();
        let room_list = |request: &&Request| {
            let body = request.body_json::<serde_json::Value>().unwrap_or_default();
            body["conn_id"] == "room-list"
        };
        all.iter().filter(room_list).count()
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        while answered().await < 5 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the room list should go on");
    // It gives up after its third request.
    encryption_failed(&sync_service, 3).await;
    assert_pending!(states);
    let failed = requests.lock().unwrap().len();

    // Still for a few moments only: nothing changes.
    sync_service.start().await;
    let before = answered().await;
    matrix_sdk::sleep::sleep(Duration::from_millis(1500)).await;
    assert!(answered().await > before);
    assert_pending!(states);
    assert_eq!(requests.lock().unwrap().len(), failed);

    // For good.
    *fails.lock().unwrap() = false;
    sync_service.room_list_may_go_on_alone(false).await;
    sync_service.start().await;
    requests_until(&requests, |requests| requests.len() >= failed + 2).await;
    assert_matches!(sync_service.state().get(), State::Running);
    sync_service.stop().await;
    assert_matches!(sync_service.state().get(), State::Idle);
}

// Added for Dirac: while the syncs run, a homeserver that fails at each position
// it gives is asked for one new one, not for one after another. Once it
// answers again, the sync goes on from the position it has.
#[async_test]
async fn test_sync_service_takes_one_new_position_in_a_long_run() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let fails = Arc::new(Mutex::new(true));
    let requests = mock_encryption_sync(&server, {
        let fails = fails.clone();
        move |request, before| match &request.pos {
            None => encryption_response(&format!("p{}", before.len()), "td"),
            Some(_) if *fails.lock().unwrap() => server_error(),
            Some(pos) => encryption_response(pos, "td"),
        }
    })
    .await;
    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    sync_service.start().await;
    matrix_sdk::sleep::sleep(Duration::from_secs(25)).await;
    let new = |requests: &[EncryptionRequest]| requests.iter().filter(|r| r.pos.is_none()).count();
    {
        let requests = requests.lock().unwrap();
        assert_eq!(new(&requests), 2, "{requests:?}");
    }

    *fails.lock().unwrap() = false;
    let before = requests.lock().unwrap().len();
    // The next try is at most eight seconds and its repeats away.
    let answered = Instant::now();
    let seen = requests_until(&requests, |requests| requests.len() >= before + 5).await;
    assert!(answered.elapsed() < Duration::from_secs(15), "{:?}", answered.elapsed());
    assert_eq!(new(&seen), 2, "{seen:?}");
    assert_eq!(sync_service.health().encryption.failed, 0);
    sync_service.stop().await;
}

// Added for Dirac: a position that was good for a while before the homeserver
// failed at it is left as the first was, also soon after that one: a homeserver
// can fail at a position for good and be well otherwise.
#[async_test]
async fn test_sync_service_leaves_a_second_position_that_was_good_at_once() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let requests = mock_encryption_sync(&server, |request, before| {
        let given = before.iter().filter(|r| r.pos.is_none()).count();
        let asked = before.iter().filter(|r| r.pos == request.pos).count();
        match &request.pos {
            None => encryption_response(&format!("p{given}"), "td"),
            // Each is good for three answers.
            Some(_) if asked >= 3 => server_error(),
            Some(pos) => encryption_response(pos, "td"),
        }
    })
    .await;
    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    sync_service.start().await;
    let began = Instant::now();
    requests_until(&requests, |requests| requests.iter().any(|r| r.pos.as_deref() == Some("p2")))
        .await;
    assert!(began.elapsed() < Duration::from_secs(25), "{:?}", began.elapsed());
    sync_service.stop().await;
}

// Added for Dirac: a homeserver that no longer knows a position is asked for a new
// one at once, also right after one was left for its failures.
#[async_test]
async fn test_sync_service_replaces_an_unknown_position_after_one_it_left() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let requests = mock_encryption_sync(&server, |request, before| {
        let given = before.iter().filter(|r| r.pos.is_none()).count();
        match request.pos.as_deref() {
            None => encryption_response(&format!("p{given}"), "td"),
            // The first fails, the second is forgotten, the third is good.
            Some("p0") => server_error(),
            Some("p1") => ResponseTemplate::new(400)
                .set_body_json(json!({ "errcode": "M_UNKNOWN_POS", "error": "test" })),
            Some(pos) => encryption_response(pos, "td"),
        }
    })
    .await;
    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    sync_service.start().await;
    requests_until(&requests, |requests| requests.iter().any(|r| r.pos.as_deref() == Some("p1")))
        .await;
    let forgotten = Instant::now();
    requests_until(&requests, |requests| requests.iter().any(|r| r.pos.as_deref() == Some("p2")))
        .await;
    assert!(forgotten.elapsed() < Duration::from_secs(3), "{:?}", forgotten.elapsed());
    sync_service.stop().await;
}

// Added for Dirac: a homeserver that fails at each position it gives is asked for
// a new one neither at each opening of the app, nor in the background.
#[async_test]
async fn test_sync_service_takes_no_new_position_at_each_opening() {
    for (alone, failures) in [(false, 1), (false, 2), (false, 3), (false, 4), (true, 1)] {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let requests = mock_encryption_sync(&server, |request, before| match request.pos {
            None => encryption_response(&format!("p{}", before.len()), "td"),
            Some(_) => server_error(),
        })
        .await;
        let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
        sync_service.room_list_may_go_on_alone(alone).await;
        for _ in 0..6 {
            let before = requests.lock().unwrap().len();
            sync_service.start().await;
            requests_until(&requests, |all| {
                all[before..].iter().filter(|r| r.pos.is_some()).count() >= failures
            })
            .await;
            sync_service.stop().await;
        }
        let requests = requests.lock().unwrap();
        let new = requests.iter().filter(|r| r.pos.is_none()).count();
        assert_eq!(new, 1, "alone {alone}, {failures} failures: {requests:?}");
    }
}

// Changed for Dirac: server errors that each come at a new position are not
// a position the homeserver keeps failing at.
#[async_test]
async fn test_sync_service_encryption_sync_keeps_positions_that_move_on() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    // Each position fails a sync's worth of requests (three, on platforms
    // that retry), then answers with the next position.
    let requests = mock_encryption_sync(&server, |request, before| {
        let Some(pos) = request.pos.as_deref() else {
            return encryption_response("1", "td-1");
        };
        let at_pos = before.iter().filter(|r| r.pos.as_deref() == Some(pos)).count();
        let retries = if cfg!(target_family = "wasm") { 1 } else { 3 };
        let n: u32 = pos.parse().unwrap();
        if n <= 4 && at_pos < retries {
            server_error()
        } else {
            encryption_response(&(n + 1).to_string(), "td-1")
        }
    })
    .await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    sync_service.start().await;

    let seen = requests_until(&requests, |requests| {
        requests.iter().any(|r| r.pos.as_deref() == Some("6"))
    })
    .await;

    // Only the first request went without a position.
    assert_eq!(seen.iter().filter(|r| r.pos.is_none()).count(), 1, "{seen:?}");

    sync_service.stop().await;
}

// Changed for Dirac: a homeserver that does not know the position of one sync
// anymore says nothing about the other's: that one goes on from where it was,
// instead of having everything put together again.
#[async_test]
async fn test_sync_service_keeps_the_position_of_the_sync_the_homeserver_still_knows() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let seen = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let recorded = seen.clone();
    Mock::given(SlidingSyncMatcher)
        .respond_with(move |request: &Request| {
            let body: serde_json::Value = request.body_json().unwrap();
            let conn = body["conn_id"].as_str().unwrap().to_owned();
            let pos = request.url.query_pairs().find(|(key, _)| key == "pos");
            let pos = pos.map(|(_, value)| value.into_owned());
            let mut seen = recorded.lock().unwrap();
            let before = seen.iter().filter(|(other, _)| *other == conn).count();
            seen.push((conn.clone(), pos));
            if conn == "encryption" && before == 3 {
                return ResponseTemplate::new(400).set_body_json(json!({
                    "errcode": "M_UNKNOWN_POS",
                    "error": "Unknown position",
                }));
            }
            ResponseTemplate::new(200)
                .set_body_json(json!({ "pos": before.to_string() }))
                .set_delay(Duration::from_millis(50))
        })
        .mount(server.server())
        .await;
    server.mock_versions().ok().mount().await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    sync_service.start().await;
    let from_the_start = |seen: &[(String, Option<String>)], conn: &str| {
        seen.iter().filter(|(other, pos)| other == conn && pos.is_none()).count()
    };
    // Until the encryption sync began anew, and both went on after it.
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            {
                let seen = seen.lock().unwrap();
                let anew =
                    seen.iter().rposition(|(conn, pos)| conn == "encryption" && pos.is_none());
                let after = seen.get(anew.unwrap_or(0) + 1..).unwrap_or_default();
                let goes_on =
                    |conn: &str| after.iter().filter(|(other, _)| other == conn).count() > 2;
                if from_the_start(&seen, "encryption") == 2
                    && goes_on("encryption")
                    && goes_on("room-list")
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("both syncs should go on");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(from_the_start(&seen, "room-list"), 1, "{seen:?}");
    sync_service.stop().await;
}

#[async_test]
async fn test_sync_service_expired_room_list_session_restarts() {
    assert_expired_session_restarts("room-list", false).await;
}

#[async_test]
async fn test_sync_service_expired_encryption_session_restarts() {
    assert_expired_session_restarts("encryption", false).await;
}

#[async_test]
async fn test_sync_service_offline_mode_expired_session_restarts() {
    assert_expired_session_restarts("room-list", true).await;
}

/// Fails the first request of the `expired_conn_id` connection with an expired
/// session, and asserts the sync service restarts without changing its state.
async fn assert_expired_session_restarts(expired_conn_id: &'static str, offline_mode: bool) {
    let mock_server = MatrixMockServer::new().await;
    let client = mock_server.client_builder().build().await;

    let mut builder = SyncService::builder(client);
    if offline_mode {
        builder = builder.with_offline_mode();
    }
    let sync_service = builder.build().await.unwrap();
    let mut states = sync_service.state();

    let expired = AtomicBool::new(false);
    let restarted = Arc::new(Notify::new());

    Mock::given(SlidingSyncMatcher)
        .respond_with({
            let restarted = restarted.clone();
            move |request: &Request| {
                let partial_request: PartialSlidingSyncRequest = request.body_json().unwrap();
                let conn_id = partial_request.conn_id.as_deref();
                assert_matches!(conn_id, Some("room-list" | "encryption"));

                if conn_id == Some(expired_conn_id) {
                    if !expired.swap(true, Ordering::SeqCst) {
                        return ResponseTemplate::new(400).set_body_json(json!({
                            "errcode": "M_UNKNOWN_POS",
                            "error": "Unknown position",
                        }));
                    }

                    // The connection is back after the expired session.
                    restarted.notify_one();
                }

                ResponseTemplate::new(200)
                    .set_body_json(json!({ "pos": "1" }))
                    .set_delay(Duration::from_millis(50))
            }
        })
        .mount(&mock_server)
        .await;

    sync_service.start().await;
    assert_next_matches!(states, State::Running);

    timeout(Duration::from_secs(2), restarted.notified()).await.expect("sync never restarted");

    // The session restarted without ever leaving the running state.
    assert_pending!(states);
}

// Changed for Dirac: each new session makes the homeserver put everything
// together again, so a session that expires again before any response waits
// before the next one, and says so.
#[async_test]
async fn test_sync_service_sessions_that_keep_expiring_wait() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let asked = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let recorded = asked.clone();
    Mock::given(SlidingSyncMatcher)
        .respond_with(move |request: &Request| {
            let body: serde_json::Value = request.body_json().unwrap();
            if body["conn_id"] == "room-list" {
                recorded.lock().unwrap().push(Instant::now());
                return ResponseTemplate::new(400).set_body_json(json!({
                    "errcode": "M_UNKNOWN_POS",
                    "error": "Unknown position",
                }));
            }
            ResponseTemplate::new(200)
                .set_body_json(json!({ "pos": "1" }))
                .set_delay(Duration::from_millis(50))
        })
        .mount(server.server())
        .await;
    server.mock_versions().ok().mount().await;

    let sync_service = SyncService::builder(client).with_offline_mode().build().await.unwrap();
    let mut states = sync_service.state();
    sync_service.start().await;
    assert_next_matches!(states, State::Running);
    assert_next_matches_with_timeout!(states, 5000, State::Offline);

    timeout(Duration::from_secs(30), async {
        while asked.lock().unwrap().len() < 4 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the sync goes on asking");
    sync_service.stop().await;

    let asked = asked.lock().unwrap().clone();
    assert!(asked[2] - asked[1] >= Duration::from_millis(500), "{asked:?}");
    assert!(asked[3] - asked[2] >= Duration::from_secs(1), "{asked:?}");
}
