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

use std::{fs::File, io::Write, pin::pin, sync::Arc, time::Duration};

use anyhow::Result;
use assert_matches::assert_matches;
use futures_util::{FutureExt, StreamExt};
use matrix_sdk::{
    Client, SessionMeta,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    encryption::{
        BackupDownloadStrategy, EncryptionSettings,
        backups::{
            BackupRestore, BackupState, RestoreError, RestorePolicy, UploadState,
            futures::SteadyStateError,
        },
        secret_storage::{SecretStorageError, SecretStore},
    },
    test_utils::{
        client::mock_session_tokens, no_retry_test_client_with_server,
        test_client_builder_with_server,
    },
};
use matrix_sdk_base::crypto::{
    olm::{InboundGroupSession, OutboundGroupSession, SenderData, SessionCreationError},
    store::types::BackupDecryptionKey,
    types::EventEncryptionAlgorithm,
};
use matrix_sdk_common::timeout::timeout;
use matrix_sdk_test::{JoinedRoomBuilder, SyncResponseBuilder, TestResult, async_test};
use ruma::{
    EventId, RoomId, TransactionId,
    api::client::room::create_room::v3::Request as CreateRoomRequest,
    assign, event_id,
    events::room::message::{RoomMessageEvent, RoomMessageEventContent},
    owned_device_id, owned_user_id, room_id, user_id,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::spawn;
use vodozemac::{
    Curve25519PublicKey, Curve25519SecretKey, Ed25519PublicKey, Ed25519SecretKey, olm::IdentityKeys,
};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{header, method, path, path_regex, query_param},
};

use crate::{
    encryption::{BACKUP_DECRYPTION_KEY_BASE64, mock_secret_store_with_backup_key},
    mock_sync,
};

const ROOM_KEY: &[u8] = b"\
        -----BEGIN MEGOLM SESSION DATA-----\n\
        ASKcWoiAVUM97482UAi83Avce62hSLce7i5JhsqoF6xeAAAACqt2Cg3nyJPRWTTMXxXH7TXnkfdlmBXbQtq5\
        bpHo3LRijcq2Gc6TXilESCmJN14pIsfKRJrWjZ0squ/XsoTFytuVLWwkNaW3QF6obeg2IoVtJXLMPdw3b2vO\
        vgwGY3OMP0XafH13j1vcb6YLzvgLkZQLnYvd47hv3yK/9GmKS9tokuaQ7dCVYckYcIOS09EDTs70YdxUd5WG\
        rQynATCLFP1p/NAGv70r9MK7Cy/mNpjD0r4qC7UEDIoi1kOWzHgnLo19wtvwsb8Fg8ATxcs3Wmtj8hIUYpDx\
        ia4sM10zbytUuaPUAfCDf42IyxdmOnGe1CueXhgI71y+RW0s0argNqUt7jB70JT0o9CyX6UBGRaqLk2MPY9T\
        hUu5J8X3UgIa6rcbWigzohzWm9rdbEHFrSWqjpfQYMaAKQQgETrjSy4XTrp2RhC2oNqG/hylI4ab+F4X6fpH\
        DYP1NqNMP5g36xNu7LhDnrUB5qsPjYOmWORxGLfudpF3oLYCSlr3DgHqEIB6HjQblLZ3KQuPBse3zxyROTnS\
        AhdPH4a/z1wioFtKNVph3hecsiKEdqnz4Y2coSIdhz58mJ9JWNQoFAENE5CSsoEZAGvafYZVpW4C75YY2zq1\
        wIeiFi1dT43/jLAUGkslsi1VvnyfUu8qO404RxYO3XHoGLMFoFLOO+lZ+VGci2Vz10AhxJhEBHxRKxw4k2uB\
        HztoSJUr/2Y\n\
        -----END MEGOLM SESSION DATA-----";

fn matrix_session_example() -> MatrixSession {
    MatrixSession {
        meta: SessionMeta {
            user_id: owned_user_id!("@example:morpheus.localhost"),
            device_id: owned_device_id!("DEVICEID"),
        },
        tokens: mock_session_tokens(),
    }
}

fn matrix_session_example2() -> MatrixSession {
    MatrixSession {
        meta: SessionMeta {
            user_id: owned_user_id!("@example2:morpheus.localhost"),
            device_id: owned_device_id!("DEVICEID"),
        },
        tokens: mock_session_tokens(),
    }
}

async fn mount_and_assert_called_once(
    server: &wiremock::MockServer,
    method_argument: &str,
    path_argument: &str,
    response: ResponseTemplate,
) {
    Mock::given(method(method_argument))
        .and(path(path_argument))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(response)
        .expect(1)
        .mount(server)
        .await;
}

#[async_test]
async fn test_create() -> TestResult {
    let session = matrix_session_example();

    let (client, server) = no_retry_test_client_with_server().await;

    assert!(
        !client.encryption().backups().are_enabled().await,
        "Backups can't be enabled before we logged in"
    );

    client.restore_session(session).await?;

    mount_and_assert_called_once(
        &server,
        "POST",
        "_matrix/client/unstable/room_keys/version",
        ResponseTemplate::new(200).set_body_json(json!({ "version": "1"})),
    )
    .await;

    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Unknown,
        "We should initially be in the unknown state"
    );

    let mut states = client.encryption().backups().state_stream();

    let task = spawn(async move {
        let mut counter = 0;

        while let Some(state) = states.next().await {
            let Ok(state) = state else { panic!("Error while receiving backup state updates") };

            match state {
                BackupState::Unknown => {
                    assert_eq!(counter, 0, "The initial state should be unknown");
                    counter += 1;
                }
                BackupState::Creating => {
                    assert_eq!(counter, 1, "The second state should be the creation state");
                    counter += 1;
                }
                BackupState::Enabled => {
                    assert_eq!(counter, 2, "The third and final state should be the enabled state");
                    counter += 1;
                    break;
                }
                state => {
                    panic!("Received an invalid state for the creation of the backp {state:?}")
                }
            }
        }

        assert_eq!(counter, 3, "We should have gone through 3 states");
    });

    client.encryption().backups().create().await.expect("We should be able to create a new backup");

    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Enabled,
        "Backups should be enabled after the create call"
    );

    task.await?;
    server.verify().await;

    Ok(())
}

#[async_test]
async fn test_creation_failure() -> TestResult {
    let session = matrix_session_example();
    let (client, server) = no_retry_test_client_with_server().await;
    client.restore_session(session).await?;

    mount_and_assert_called_once(
        &server,
        "POST",
        "_matrix/client/unstable/room_keys/version",
        ResponseTemplate::new(200).set_body_json(json!({
            "errcode": "M_LIMIT_EXCEEDED",
            "error": "Too many requests",
            "retry_after_ms": 2000
        })),
    )
    .await;

    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Unknown,
        "We should initially be in the unknown state"
    );

    let states = client.encryption().backups().state_stream();

    let task = spawn(async move {
        let mut states = pin!(states);

        let mut counter = 0;
        let mut unknown_counter = 0;

        while let Some(state) = states.next().await {
            let Ok(state) = state else { panic!("Error while receiving backup state updates") };

            match state {
                BackupState::Creating => {
                    assert_eq!(counter, 1, "The second state should be the creation state");
                    counter += 1;
                }
                BackupState::Unknown => {
                    counter += 1;
                    unknown_counter += 1;

                    if counter == 3 {
                        break;
                    }
                }
                state => {
                    panic!("Received an invalid state for the creation of the backp {state:?}")
                }
            }
        }

        assert_eq!(unknown_counter, 2, "We should have gone through 2 Unknown states");
        assert_eq!(counter, 3, "We should have gone through 3 states");
    });

    client
        .encryption()
        .backups()
        .create()
        .await
        .expect_err("Creating a new backup should have failed");

    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Unknown,
        "Backups should not be enabled since the creation step failed"
    );

    task.await?;
    server.verify().await;

    Ok(())
}

#[async_test]
async fn test_disabling() -> TestResult {
    let session = matrix_session_example();
    let (client, server) = no_retry_test_client_with_server().await;
    client.restore_session(session).await?;

    mount_and_assert_called_once(
        &server,
        "POST",
        "_matrix/client/unstable/room_keys/version",
        ResponseTemplate::new(200).set_body_json(json!({ "version": "1"})),
    )
    .await;

    mount_and_assert_called_once(
        &server,
        "DELETE",
        "_matrix/client/r0/room_keys/version/1",
        ResponseTemplate::new(200).set_body_json(json!({})),
    )
    .await;

    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Unknown,
        "We should initially be in the unknown state"
    );

    client.encryption().backups().create().await.expect("We should be able to create a new backup");

    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Enabled,
        "Backups should be enabled after they were created"
    );

    let states = client.encryption().backups().state_stream();

    client.encryption().backups().disable().await.expect("We should be able to disable our backup");

    let task = spawn(async move {
        let mut states = pin!(states);

        let mut counter = 0;

        while let Some(state) = states.next().await {
            let Ok(state) = state else { panic!("Error while receiving backup state updates") };

            match state {
                BackupState::Enabled => {
                    assert_eq!(counter, 0, "The initial state should be the enabled state");
                    counter += 1;
                }
                BackupState::Disabling => {
                    assert_eq!(counter, 1, "The second state should be the disabling state");
                    counter += 1;
                }
                BackupState::Unknown => {
                    assert_eq!(counter, 2, "The final state should be the disabled state");
                    counter += 1;
                    break;
                }
                state => {
                    panic!("Received an invalid state for the creation of the backp {state:?}")
                }
            }
        }

        assert_eq!(counter, 3, "We should have gone through 3 states");
    });

    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Unknown,
        "Backups should be in the unknown state."
    );

    task.await?;
    server.verify().await;

    Ok(())
}

#[async_test]
async fn test_disable_if_only_enabled_remotely() -> TestResult {
    let session = matrix_session_example();
    let (client, server) = no_retry_test_client_with_server().await;
    client.restore_session(session).await?;

    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Unknown,
        "We should initially be in the unknown state"
    );

    // Disabling backups should result in an error and keep the error in unknown
    // state

    client.encryption().backups().disable().await.expect_err("Disabling backups should fail");

    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Unknown,
        "Backups should be in the unknown state."
    );

    server.verify().await;
    Ok(())
}

#[async_test]
#[cfg(feature = "sqlite")]
async fn test_backup_resumption() -> TestResult {
    use tempfile::tempdir;

    let dir = tempdir()?;

    let (builder, server) = test_client_builder_with_server().await;
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .sqlite_store(dir.path(), None)
        .build()
        .await?;

    let session = matrix_session_example();

    Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "version": "1" })))
        .expect(1)
        .mount(&server)
        .await;

    client.restore_session(session.to_owned()).await?;

    client.encryption().backups().create().await.expect("We should be able to create a new backup");

    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert!(client.encryption().backups().are_enabled().await);

    drop(client);

    let builder = Client::builder()
        .homeserver_url(server.uri())
        .server_versions([ruma::api::MatrixVersion::V1_0]);

    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .sqlite_store(dir.path(), None)
        .build()
        .await?;

    client.restore_session(session).await?;
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert!(client.encryption().backups().are_enabled().await);

    Ok(())
}

/// Changed for Dirac: the server creates the backup version but its answer is
/// lost, and the app exits; the next start adopts that version with the key it
/// kept, instead of leaving a version nobody can read.
#[async_test]
#[cfg(feature = "sqlite")]
async fn test_backup_whose_creation_answer_was_lost_is_adopted() -> TestResult {
    use std::sync::{Arc, Mutex};

    let dir = tempdir()?;
    let (builder, server) = test_client_builder_with_server().await;
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .sqlite_store(dir.path(), None)
        .build()
        .await?;
    let session = matrix_session_example();

    // The server keeps what it was sent, and the answer never arrives.
    let created = Arc::new(Mutex::new(None::<Value>));
    Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/room_keys/version"))
        .respond_with({
            let created = created.clone();
            move |request: &wiremock::Request| {
                *created.lock().unwrap() = Some(request.body_json().unwrap());
                ResponseTemplate::new(500)
                    .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "Lost" }))
            }
        })
        .expect(1)
        .mount(&server)
        .await;

    client.restore_session(session.to_owned()).await?;
    client.encryption().backups().create().await.unwrap_err();
    assert!(!client.encryption().backups().are_enabled().await);
    drop(client);

    let body = created.lock().unwrap().clone().expect("the version was sent");
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": body["algorithm"],
            "auth_data": body["auth_data"],
            "count": 0,
            "etag": "1",
            "version": "7",
        })))
        .mount(&server)
        .await;

    let client = Client::builder()
        .homeserver_url(server.uri())
        .server_versions([ruma::api::MatrixVersion::V1_0])
        .request_config(RequestConfig::new().disable_retry())
        .sqlite_store(dir.path(), None)
        .build()
        .await?;
    client.restore_session(session).await?;
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert!(client.encryption().backups().are_enabled().await);
    let olm = client.olm_machine_for_testing().await;
    let keys = olm.as_ref().unwrap().backup_machine().get_backup_keys().await?;
    assert_eq!(keys.backup_version.as_deref(), Some("7"));
    assert!(keys.decryption_key.is_some());

    Ok(())
}

/// Changed for Dirac: the server creates the backup version but its answer is
/// lost, and the user tries again without a restart: the version is taken up
/// with the key kept for it, instead of being found as one of somebody else.
#[async_test]
async fn test_backup_whose_creation_answer_was_lost_is_taken_up_by_trying_again() -> TestResult {
    use std::sync::{Arc, Mutex};

    let (builder, server) = test_client_builder_with_server().await;
    let client = builder.request_config(RequestConfig::new().disable_retry()).build().await?;

    let created = Arc::new(Mutex::new(None::<Value>));
    Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/room_keys/version"))
        .respond_with({
            let created = created.clone();
            move |request: &wiremock::Request| {
                *created.lock().unwrap() = Some(request.body_json().unwrap());
                ResponseTemplate::new(500)
                    .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "Lost" }))
            }
        })
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with({
            let created = created.clone();
            move |_: &wiremock::Request| match &*created.lock().unwrap() {
                Some(body) => ResponseTemplate::new(200).set_body_json(json!({
                    "algorithm": body["algorithm"],
                    "auth_data": body["auth_data"],
                    "count": 0,
                    "etag": "1",
                    "version": "7",
                })),
                None => ResponseTemplate::new(404)
                    .set_body_json(json!({ "errcode": "M_NOT_FOUND", "error": "None" })),
            }
        })
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/r0/user/.*/account_data/.*$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    client.restore_session(matrix_session_example()).await?;
    client.encryption().wait_for_e2ee_initialization_tasks().await;
    let recovery = client.encryption().recovery();
    recovery.enable_backup().await.unwrap_err();
    assert!(!client.encryption().backups().are_enabled().await);

    recovery.enable_backup().await?;
    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    let olm = client.olm_machine_for_testing().await;
    let keys = olm.as_ref().unwrap().backup_machine().get_backup_keys().await?;
    assert_eq!(keys.backup_version.as_deref(), Some("7"));

    Ok(())
}

async fn setup_backups(client: &Client, server: &wiremock::MockServer) {
    let dir = tempdir().unwrap();
    let mut room_key_path = dir.path().to_owned();
    room_key_path.push("room_key.txt");

    {
        let mut file =
            File::create(&room_key_path).expect("We should be able to create a temporary file");
        file.write_all(ROOM_KEY).unwrap();
    }

    client.encryption().import_room_keys(room_key_path, "1234").await.unwrap();

    mount_and_assert_called_once(
        server,
        "POST",
        "_matrix/client/unstable/room_keys/version",
        ResponseTemplate::new(200).set_body_json(json!({ "version": "1"})),
    )
    .await;

    let backups = client.encryption().backups();

    assert_eq!(
        backups.state(),
        BackupState::Unknown,
        "We should initially be in the unknown state"
    );

    backups.create().await.expect("We should be able to create a new backup");

    assert_eq!(
        backups.state(),
        BackupState::Enabled,
        "Backups should be enabled after the create call"
    );
}

#[async_test]
async fn test_steady_state_waiting() -> TestResult {
    let session = matrix_session_example();
    let (client, server) = no_retry_test_client_with_server().await;
    client.restore_session(session).await?;

    setup_backups(&client, &server).await;

    mount_and_assert_called_once(
        &server,
        "PUT",
        "_matrix/client/unstable/room_keys/keys",
        ResponseTemplate::new(200).set_body_json(json!({
            "count": 1,
            "etag": "abcdefg",
        }
        )),
    )
    .await;

    let backups = client.encryption().backups();

    let wait_for_steady_state = backups.wait_for_steady_state();

    let mut progress_stream = wait_for_steady_state.subscribe_to_progress();

    wait_for_steady_state
        .await
        .expect("The waiting for the steady state should return successfully");

    let task = spawn(async move {
        let mut counter = 0;

        while let Some(state) = progress_stream.next().await {
            let Ok(state) = state else { panic!("Error while waiting for the upload state") };

            match state {
                UploadState::Idle => {
                    assert_eq!(counter, 0, "The initial state should be the idle state");
                    counter += 1;
                }
                UploadState::Uploading(counts) => {
                    assert_eq!(counter, 1, "The third state should be the upload state");
                    assert_eq!(counts.total, 1, "We should have one room key in total");
                    assert_eq!(counts.backed_up, 1, "All room keys should be uploaded");
                    counter += 1;
                }
                UploadState::Done => {
                    assert_eq!(counter, 2, "The final state should be the Done state");
                    counter += 1;
                    break;
                }
                UploadState::Error => panic!("We should not have entered the error state"),
            }
        }

        assert_eq!(counter, 3, "We should have gone through 3 states, counter: {counter}");
    });

    task.await?;
    server.verify().await;

    Ok(())
}

async fn setup_create_room_and_send_message_mocks(server: &wiremock::MockServer) {
    Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "version": "1"})))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("_matrix/client/r0/createRoom"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "room_id": "!sefiuhWgwghwWgh:localhost"})),
        )
        .mount(server)
        .await;

    let state = json!(
        {
            "algorithm": "m.megolm.v1.aes-sha2",
            "rotation_period_ms": 604800000,
            "rotation_period_msgs": 100
        }
    );

    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/rooms/!sefiuhWgwghwWgh:localhost/state/m.room.encryption/"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(state))
        .mount(server)
        .await;

    Mock::given(method("GET"))
    .and(path("_matrix/client/r0/user/@example:morpheus.localhost/account_data/m.secret_storage.default_key"))
    .and(header("authorization", "Bearer 1234"))
    .respond_with(
        ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found."
        }))
    )
    .mount(server)
    .await;

    Mock::given(method("POST"))
        .and(path("/_matrix/client/r0/keys/upload"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "one_time_key_counts": {
                "curve25519": 50,
                "signed_curve25519": 50
            }
        })))
        .mount(server)
        .await;

    let members = json!({
        "chunk": [
            {
                "content": {
                    "avatar_url": null,
                    "displayname": "example",
                    "membership": "join"
                },
                "event_id": "$151800140517rfvjc:localhost",
                "membership": "join",
                "origin_server_ts": 151800140,
                "room_id": "!sefiuhWgwghwWgh:localhost",
                "sender": "@example:morpheus.localhost",
                "state_key": "@example:morpheus.localhost",
                "type": "m.room.member",
                "unsigned": {
                    "age": 2970366,
                }
            }
        ]
    });

    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/rooms/!sefiuhWgwghwWgh:localhost/members"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(members))
        .mount(server)
        .await;

    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/r0/rooms/.*/send/.*"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
        {
            "event_id": "$foo:localhost"
        })))
        .mount(server)
        .await;

    // we can just return an empty response here, we just encrypt to ourself
    Mock::given(method("POST"))
        .and(path("/_matrix/client/r0/keys/query"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_keys": {
                "@alice:example.org": {}
            }
        })))
        .mount(server)
        .await;
}

/// Test that new room keys are uploaded to backup when they are known/imported.
/// Current implementation of the backup module will try to trigger a backup
/// upload at the end of a sync. For simplicity we are testing here that the
/// upload is triggered when a new outbound room key is created. But it would
/// work for a key received via a to device event as well.
#[async_test]
async fn test_incremental_upload_of_keys() -> TestResult {
    let session = matrix_session_example();
    let (client, server) = no_retry_test_client_with_server().await;
    client.restore_session(session).await?;

    let backups = client.encryption().backups();

    // This is the call we want to check. The newly created outbound session
    // should be uploaded to backup.
    mount_and_assert_called_once(
        &server,
        "PUT",
        "_matrix/client/unstable/room_keys/keys",
        ResponseTemplate::new(200).set_body_json(json!({
            "count": 1,
            "etag": "abcdefg",
        }
        )),
    )
    .await;

    setup_create_room_and_send_message_mocks(&server).await;

    backups.create().await.expect("We should be able to create a new backup");

    let alice_room = client
        .create_room(assign!(CreateRoomRequest::new(), {
            invite: vec![],
            is_direct: true,
        }))
        .await?;

    alice_room.enable_encryption().await?;

    assert!(alice_room.latest_encryption_state().await?.is_encrypted(), "room should be encrypted");

    // Send a message to create an outbound session that should be uploaded to
    // backup
    let content = RoomMessageEventContent::text_plain("Hello world");
    let txn_id = TransactionId::new();
    let _ = alice_room.send(content).with_transaction_id(txn_id).await?;

    Mock::given(method("GET"))
        .and(path("/_matrix/client/r0/sync"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "next_batch": "sfooBar",
            "device_one_time_keys_count": {
                "signed_curve25519": 50
            },
            "org.matrix.msc2732.device_unused_fallback_key_types": [
                "signed_curve25519"
            ],
            "device_unused_fallback_key_types": [
                "signed_curve25519"
            ]
        })))
        .mount(&server)
        .await;

    client.sync_once(Default::default()).await?;

    server.verify().await;
    Ok(())
}

#[async_test]
async fn test_incremental_upload_of_keys_sliding_sync() -> TestResult {
    use tokio::task::spawn_blocking;

    let session = matrix_session_example();
    let server = wiremock::MockServer::start().await;
    let builder = Client::builder()
        .homeserver_url(server.uri())
        .server_versions([ruma::api::MatrixVersion::V1_0]);

    let client = builder.request_config(RequestConfig::new().disable_retry()).build().await?;

    client.restore_session(session).await?;

    let backups = client.encryption().backups();

    // This is the call we want to check. The newly created outbound session
    // should be uploaded to backup.
    let (endpoint_called_sender, endpoint_called_receiver) = std::sync::mpsc::channel();
    Mock::given(method("PUT"))
        .and(path("_matrix/client/unstable/room_keys/keys"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(move |_req: &wiremock::Request| {
            let _ = endpoint_called_sender.send(());
            ResponseTemplate::new(200).set_body_json(json!({
                "count": 1,
                "etag": "abcdefg",
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    setup_create_room_and_send_message_mocks(&server).await;

    backups.create().await.expect("We should be able to create a new backup");

    let invite = vec![];
    let request = assign!(CreateRoomRequest::new(), {
        invite,
        is_direct: true,
    });

    let alice_room = client.create_room(request).await?;

    alice_room.enable_encryption().await?;

    assert!(alice_room.latest_encryption_state().await?.is_encrypted(), "room should be encrypted");

    // Send a message to create an outbound session that should be uploaded to
    // backup
    let content = RoomMessageEventContent::text_plain("Hello world");
    let txn_id = TransactionId::new();
    let _ = alice_room.send(content).with_transaction_id(txn_id).await?;

    // Set up sliding sync.
    let sliding = client
        .sliding_sync("main")?
        .with_all_extensions()
        .poll_timeout(Duration::from_secs(3))
        .network_timeout(Duration::from_secs(3))
        .add_list(
            matrix_sdk::SlidingSyncList::builder("all")
                .sync_mode(matrix_sdk::SlidingSyncMode::new_selective().range(0..=20)),
        )
        .build()
        .await?;

    let sync_task = spawn(async move {
        let stream = sliding.sync();
        let mut stream = pin!(stream);
        while let Some(up) = stream.next().await {
            tracing::warn!("received update: {up:?}");
        }
    });

    Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/org.matrix.simplified_msc3575/sync"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "pos": "5",
            "extensions": {
                "e2ee": {
                    "device_one_time_keys_count": {
                        "signed_curve25519": 50
                    },
                    "org.matrix.msc2732.device_unused_fallback_key_types": [
                        "signed_curve25519"
                    ],
                    "device_unused_fallback_key_types": [
                        "signed_curve25519"
                    ]
                }
            }
        })))
        .mount(&server)
        .await;

    // Wait for the endpoint to be called, at most for 10 seconds.
    //
    // Don't plain use `recv_timeout()` on the main task, since this would
    // prevent forward progress of the wiremock code.
    timeout(
        spawn_blocking(move || endpoint_called_receiver.recv().unwrap()),
        Duration::from_secs(10),
    )
    .await
    .expect("timeout waiting for the key backup endpoint to be called")
    .expect("join error (internal timeout)");

    sync_task.abort();

    server.verify().await;
    Ok(())
}

#[async_test]
async fn test_steady_state_waiting_errors() -> TestResult {
    let session = matrix_session_example();
    let (client, server) = no_retry_test_client_with_server().await;
    client.restore_session(session).await?;

    let result = client.encryption().backups().wait_for_steady_state().await;

    assert_matches!(
        result,
        Err(SteadyStateError::BackupDisabled),
        "The steady state method should tell us that the backup is not yet enabled"
    );

    setup_backups(&client, &server).await;
    let backups = client.encryption().backups();

    let result = backups.wait_for_steady_state().await;

    assert_matches!(
        result,
        Err(SteadyStateError::Connection),
        "The steady state method should tell us that it couldn't reach the homeserver"
    );

    mount_and_assert_called_once(
        &server,
        "PUT",
        "_matrix/client/unstable/room_keys/keys",
        ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "No current backup version"
        })),
    )
    .await;

    let wait_for_steady_state = backups.wait_for_steady_state();
    let mut progress_stream = wait_for_steady_state.subscribe_to_progress();

    let task = spawn(async move {
        let mut counter = 0;

        while let Some(state) = progress_stream.next().await {
            let Ok(state) = state else { panic!("Error while waiting for the upload state") };

            match state {
                UploadState::Idle => {
                    if counter != 0 && counter != 2 {
                        panic!("the first and third state should be the idle states");
                    }
                    counter += 1;
                    if counter == 3 {
                        break;
                    }
                }
                UploadState::Error => {
                    assert_eq!(counter, 1, "The second state should be the error state");
                    counter += 1;
                }
                _ => panic!("We should not have entered any other state"),
            }
        }

        assert_eq!(counter, 3, "We should have gone through 3 states, counter: {counter}");
    });

    let result = wait_for_steady_state.await;

    assert_matches!(
        result,
        Err(SteadyStateError::BackupDisabled),
        "The steady state method should tell us that the backup is deleted"
    );

    task.await?;
    Ok(())
}

#[async_test]
async fn test_enable_from_secret_storage() -> TestResult {
    const SECRET_STORE_KEY: &str = "mypassphrase";
    const KEY_ID: &str = "yJWwBm2Ts8jHygTBslKpABFyykavhhfA";

    let user_id = user_id!("@example2:morpheus.localhost");
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let event_id = event_id!("$JbFHtZpEJiH8uaajZjPLz0QUZc1xtBR9rPGBOjF6WFM");

    let session = matrix_session_example2();
    let (builder, server) = test_client_builder_with_server().await;
    let encryption_settings = EncryptionSettings {
        backup_download_strategy: BackupDownloadStrategy::OneShot,
        ..Default::default()
    };
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .with_encryption_settings(encryption_settings)
        .build()
        .await?;

    client.restore_session(session).await?;

    mock_secret_store_with_backup_key(user_id, KEY_ID, &server).await;

    let sync = SyncResponseBuilder::new()
        .add_joined_room(JoinedRoomBuilder::new(room_id))
        .build_json_sync_response();
    mock_sync(&server, sync, None).await;

    client.sync_once(Default::default()).await.expect("We should be able to sync with the server");

    let event_content = json!({
        "algorithm": "m.megolm.v1.aes-sha2",
        "ciphertext": "AwgAEpABhetEzzZzyYrxtEVUtlJnZtJcURBlQUQJ9irVeklCTs06LwgTMQj61PMUS4Vy\
                       YOX+PD67+hhU40/8olOww+Ud0m2afjMjC3wFX+4fFfSkoWPVHEmRVucfcdSF1RSB4EmK\
                       PIP4eo1X6x8kCIMewBvxl2sI9j4VNvDvAN7M3zkLJfFLOFHbBviI4FN7hSFHFeM739Zg\
                       iwxEs3hIkUXEiAfrobzaMEM/zY7SDrTdyffZndgJo7CZOVhoV6vuaOhmAy4X2t4UnbuV\
                       JGJjKfV57NAhp8W+9oT7ugwO",
        "device_id": "KIUVQQSDTM",
        "sender_key": "LvryVyoCjdONdBCi2vvoSbI34yTOx7YrCFACUEKoXnc",
        "session_id": "64H7XKokIx0ASkYDHZKlT5zd/Zccz/cQspPNdvnNULA"
    });
    mock_get_event(room_id, event_id, event_content, &server).await;

    let room = client.get_room(room_id).expect("We should have access to the room after the sync");
    let event =
        room.event(event_id, None).await.expect("We should be able to fetch our encrypted event");

    assert_matches!(
        event.encryption_info(),
        None,
        "We should not be able to decrypt our encrypted event before we import the room keys from \
         the backup"
    );

    let secret_storage = client.encryption().secret_storage();

    let store = secret_storage
        .open_secret_store(SECRET_STORE_KEY)
        .await
        .expect("We should be able to open our secret store");

    mock_query_key_backup(&server).await;

    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/keys"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rooms": {
                room_id: {
                    "sessions": {
                        "64H7XKokIx0ASkYDHZKlT5zd/Zccz/cQspPNdvnNULA": {
                            "first_message_index": 0,
                            "forwarded_count": 0,
                            "is_verified": true,
                            "session_data": {
                                "ciphertext": "UaxxJxPZN5jqhSoFw59s83KlK0k77KJRxowPUC3P2/bS+TIBXw2y\
                                               qMHCpv01s+8mE95XU6RZO2/elktHiW1/mzx/2vqb4pFuARtj3rxF\
                                               zCBO7cpVhmrSU6uKW9KH2HirZMZzyXLqr3v6xoOTe5roIF5scPR0\
                                               cWxPcS/4+BZz4xGhGCVuTPFjWDszY1/iz4JAVosAF7XZLGh7aVhF\
                                               +ciDDoaaqwkD2nnMUlGEl2uchWuZv7v2q9Pmmd+qzRCdLx5c+GK3\
                                               OyT8qCSxubOvuSruwTliBl++drlMnh4vRO8UKPTuMNvEN89YKiSC\
                                               MVzXVDCS6tnjligxUENYkyUqYCKdASLDFs1cCXJDED16oQGonkU8\
                                               Lf7ccGg6XboJCmJfobrmDc3s/9IymtKaxquA2Vw2pW8Otoy4x9PK\
                                               17xHLo2nT2nf3Amp6xaCYx+tblGkLIqw8H3YZZVPVuKAVpPdAhgC\
                                               +aJA9n8qow3BLcCJSdGRMSV9MquidGgbEA/DCd6Eq3jokshcXR4v\
                                               Ma5nT4CokeZ6OdAtMWgZSaGltyNNoc+b6hk6AqcYaoMslG58DC32\
                                               EVSiFFwtSpKx7I6+J+hlV813Vx6IK0DoqTcYyVm4kFMvKnIoyAKJ\
                                               yoCSik4NQpL7DcokDhs56UJ1LcDgQTnGLqhH2Q",
                                "ephemeral": "+KmnQw7ECkCD+s2Hc0hhntT8n9zTLJvFHgX7g3XKBjs",
                                "mac": "xdzih3IkRv4"
                            }
                        }
                    }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let room_key_stream = client.encryption().backups().room_keys_for_room_stream(room_id);
    let mut room_key_stream = pin!(room_key_stream);

    store
        .import_secrets()
        .await
        .expect("We should be able to import our secrets from the secret store");

    if let Some(Ok(room_keys)) = room_key_stream.next().now_or_never().flatten() {
        let (_, room_key_set) = room_keys.first_key_value().unwrap();
        assert!(room_key_set.contains("64H7XKokIx0ASkYDHZKlT5zd/Zccz/cQspPNdvnNULA"));
    } else {
        panic!("Failed to get an update about room keys being imported from the backup")
    }

    let event =
        room.event(event_id, None).await.expect("We should be able to fetch our encrypted event");

    assert_matches!(event.encryption_info(), Some(..), "The event should now be decrypted");
    let event: RoomMessageEvent =
        event.raw().deserialize_as_unchecked().expect("We should be able to deserialize the event");
    let event = event.as_original().unwrap();
    assert_eq!(event.content.body(), "tt");

    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);

    store
        .import_secrets()
        .await
        .expect("We should be able to import our secrets from the secret store");
    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Enabled,
        "Importing the secrets again should leave the backups in the enabled state."
    );

    Ok(())
}

#[async_test]
async fn test_enable_from_secret_storage_no_existing_backup() -> TestResult {
    let session = matrix_session_example2();
    let (builder, server) = test_client_builder_with_server().await;
    let encryption_settings = EncryptionSettings {
        backup_download_strategy: BackupDownloadStrategy::OneShot,
        ..Default::default()
    };
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .with_encryption_settings(encryption_settings)
        .build()
        .await?;

    client.restore_session(session).await?;

    let store = init_secret_store(&client, &server).await;
    store.import_secrets().await.expect_err(
        "We should return an error if we couldn't fetch the backup version from the server",
    );
    assert_eq!(client.encryption().backups().state(), BackupState::Unknown);

    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "No current backup version"
        })))
        .expect(1)
        .mount(&server)
        .await;

    store.import_secrets().await?;
    assert_eq!(client.encryption().backups().state(), BackupState::Unknown);

    Ok(())
}

#[async_test]
async fn test_enable_from_secret_storage_mismatched_key() -> TestResult {
    let session = matrix_session_example2();
    let (builder, server) = test_client_builder_with_server().await;
    let encryption_settings = EncryptionSettings {
        backup_download_strategy: BackupDownloadStrategy::OneShot,
        ..Default::default()
    };
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .with_encryption_settings(encryption_settings)
        .build()
        .await?;

    client.restore_session(session).await?;

    let store = init_secret_store(&client, &server).await;

    // Given the public key of the backup does not match the private backup
    // decryption key
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": {
                "public_key": "SISFU86lzyzyS0RpkVZRDot/TScaShnbILRYfw1uVSk",
                "signatures": {}
            },
            "count": 1,
            "etag": "1",
            "version": "6"

        })))
        .expect(1)
        .mount(&server)
        .await;

    // When we attempt to load the secrets from secret storage
    let import_error = store.import_secrets().await.unwrap_err();

    // Then we receive an error about the mismatched keys
    assert_matches!(import_error, SecretStorageError::InconsistentBackupDecryptionKey);

    // And the backup state changes to Unknown
    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Unknown,
        "The backup should go into the disabled state if we the current backup isn't using the \
         backup recovery key we received from secret storage"
    );

    Ok(())
}

#[async_test]
async fn test_enable_from_secret_storage_missing_key() -> TestResult {
    let session = matrix_session_example2();
    let (builder, server) = test_client_builder_with_server().await;
    let encryption_settings = EncryptionSettings {
        backup_download_strategy: BackupDownloadStrategy::OneShot,
        ..Default::default()
    };
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .with_encryption_settings(encryption_settings)
        .build()
        .await?;

    client.restore_session(session).await?;

    // Given we return nothing when asked for the backup decryption key
    Mock::given(method("GET"))
        .and(path(format!(
            "_matrix/client/r0/user/{}/account_data/m.megolm_backup.v1",
            client.user_id().unwrap()
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let store = init_secret_store(&client, &server).await;

    mock_query_key_backup(&server).await;

    // When we attempt to load the secrets from secret storage
    let import_error = store.import_secrets().await.unwrap_err();

    // Then we receive an error about the missing key
    assert_matches!(import_error, SecretStorageError::MissingOrInvalidBackupDecryptionKey);

    // And the backup state changes to Unknown
    assert_eq!(
        client.encryption().backups().state(),
        BackupState::Unknown,
        "The backup should go into the disabled state if we the current backup isn't using the \
         backup recovery key we received from secret storage"
    );

    Ok(())
}

#[async_test]
async fn test_enable_from_secret_storage_manual_download() -> TestResult {
    let session = matrix_session_example2();
    let (builder, server) = test_client_builder_with_server().await;
    let client = builder.request_config(RequestConfig::new().disable_retry()).build().await?;

    client.restore_session(session).await?;

    let store = init_secret_store(&client, &server).await;

    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "No current backup version"
        })))
        .expect(1)
        .mount(&server)
        .await;

    store.import_secrets().await?;
    assert_eq!(client.encryption().backups().state(), BackupState::Unknown);

    Ok(())
}

#[async_test]
async fn test_enable_from_secret_storage_and_manual_download() -> TestResult {
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");

    let session = matrix_session_example2();
    let (builder, server) = test_client_builder_with_server().await;
    let encryption_settings = EncryptionSettings {
        backup_download_strategy: BackupDownloadStrategy::Manual,
        ..Default::default()
    };
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .with_encryption_settings(encryption_settings)
        .build()
        .await?;

    client.restore_session(session).await?;

    init_client_secret_storage_and_backup(&client, &server).await;

    Mock::given(method("GET"))
        .and(path("/_matrix/client/r0/room_keys/keys/!DovneieKSTkdHKpIXy:morpheus.localhost"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sessions": {
                "64H7XKokIx0ASkYDHZKlT5zd/Zccz/cQspPNdvnNULA": {
                    "first_message_index": 0,
                    "forwarded_count": 0,
                    "is_verified": true,
                    "session_data": {
                        "ciphertext": "UaxxJxPZN5jqhSoFw59s83KlK0k77KJRxowPUC3P2/bS+TIBXw2y\
                                       qMHCpv01s+8mE95XU6RZO2/elktHiW1/mzx/2vqb4pFuARtj3rxF\
                                       zCBO7cpVhmrSU6uKW9KH2HirZMZzyXLqr3v6xoOTe5roIF5scPR0\
                                       cWxPcS/4+BZz4xGhGCVuTPFjWDszY1/iz4JAVosAF7XZLGh7aVhF\
                                       +ciDDoaaqwkD2nnMUlGEl2uchWuZv7v2q9Pmmd+qzRCdLx5c+GK3\
                                       OyT8qCSxubOvuSruwTliBl++drlMnh4vRO8UKPTuMNvEN89YKiSC\
                                       MVzXVDCS6tnjligxUENYkyUqYCKdASLDFs1cCXJDED16oQGonkU8\
                                       Lf7ccGg6XboJCmJfobrmDc3s/9IymtKaxquA2Vw2pW8Otoy4x9PK\
                                       17xHLo2nT2nf3Amp6xaCYx+tblGkLIqw8H3YZZVPVuKAVpPdAhgC\
                                       +aJA9n8qow3BLcCJSdGRMSV9MquidGgbEA/DCd6Eq3jokshcXR4v\
                                       Ma5nT4CokeZ6OdAtMWgZSaGltyNNoc+b6hk6AqcYaoMslG58DC32\
                                       EVSiFFwtSpKx7I6+J+hlV813Vx6IK0DoqTcYyVm4kFMvKnIoyAKJ\
                                       yoCSik4NQpL7DcokDhs56UJ1LcDgQTnGLqhH2Q",
                        "ephemeral": "+KmnQw7ECkCD+s2Hc0hhntT8n9zTLJvFHgX7g3XKBjs",
                        "mac": "xdzih3IkRv4"
                    }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let room_key_stream = client.encryption().backups().room_keys_for_room_stream(room_id);
    let mut room_key_stream = pin!(room_key_stream);

    client
        .encryption()
        .backups()
        .download_room_keys_for_room(room_id)
        .await
        .expect("We should be able to download room keys for a certain room");

    if let Some(Ok(room_keys)) = room_key_stream.next().now_or_never().flatten() {
        let (_, room_key_set) = room_keys.first_key_value().unwrap();
        assert!(room_key_set.contains("64H7XKokIx0ASkYDHZKlT5zd/Zccz/cQspPNdvnNULA"));
    } else {
        panic!("Failed to get an update about room keys being imported from the backup")
    }

    Mock::given(method("GET"))
        .and(path("/_matrix/client/r0/room_keys/keys/!DovneieKSTkdHKpIXy:morpheus.localhost/D5SdVi%2Fnyxdkl97K6EZrpb5N6GcF3YzmvE9EegkVDns"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "first_message_index": 0,
            "forwarded_count": 0,
            "is_verified": true,
            "session_data": {
                "ciphertext": "JSPY1qaa8QwuurezB8l2QsK+wcwXJ6Rm3gA5AHQYrJCK1wnbIexJMx6vKFklpobTFiV6\
                               9fh7VtcpYlZoiWTjiqwPU8ceUsmI7+Q1ZXjwS6Z6PbKszvWbUdaTKY7gcJKQWz93NAmV\
                               PkAh/xjRqkKeJBlKZWzWctZ2k6QkwH5c9gHbPgQBe1usQefln7RHsEjM0+6nSV6+6qBm\
                               20uK+xfpElMBZ8d3IZvbapoT11UktzUikSQ0E6DXMj+cAfX9CftXbA5BsStXvThNldad\
                               49ZByrntoJ0yMLMk6G0uom4NaPTt75u8tX+AEHrgxFV8C7hICUPFsOFPU2ykb5qvK0JU\
                               JdJ0qkZ2GJybhCZiQdLOC5Ciwm12k4eYBKktJAGYlPhh9oWTlITGoaDpHorDFwZpSZqY\
                               rXaHyuCpAtd8Gc8L5HuZXDt9uN29ZTCGr3R8zpMqUG4DbpV1aV2QBrLfIZGt9OURU502\
                               OSonHf+USrfR3ap+Yunde8gYnkyMuydRZ/0dvWqBKST0CtRQrQ+uWbPP1ATcjdhs3XnI\
                               +N5FRIOrcrJtxbqDk1Lz+sRbFBnMZzuYTJZpPazu94AZx/t1CZyk9NZ5qbnE3wNxp2mj\
                               YvMjwbEEQ98zvwdF7PzeDoMa/9M+tXzEOuM/A+LjMpczxKFAqQ",
                "ephemeral": "Kv+mvdiIk4gvrocQWM5kdr5FzyFLgwJ4o6WL/r1EC0s",
                "mac": "5MTP4/BAzXc"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let room_key_stream = client.encryption().backups().room_keys_for_room_stream(room_id);
    let mut room_key_stream = pin!(room_key_stream);

    client
        .encryption()
        .backups()
        .download_room_key(room_id, "D5SdVi/nyxdkl97K6EZrpb5N6GcF3YzmvE9EegkVDns")
        .await
        .expect("We should be able to download a single room key");

    if let Some(Ok(room_keys)) = room_key_stream.next().now_or_never().flatten() {
        let (_, room_key_set) = room_keys.first_key_value().unwrap();
        assert!(room_key_set.contains("D5SdVi/nyxdkl97K6EZrpb5N6GcF3YzmvE9EegkVDns"));
    } else {
        panic!("Failed to get an update about room keys being imported from the backup")
    }

    server.verify().await;
    Ok(())
}

#[async_test]
async fn test_enable_from_secret_storage_and_download_after_utd() -> TestResult {
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let event_id = event_id!("$JbFHtZpEJiH8uaajZjPLz0QUZc1xtBR9rPGBOjF6WFM");

    let session = matrix_session_example2();
    let (builder, server) = test_client_builder_with_server().await;
    let encryption_settings = EncryptionSettings {
        backup_download_strategy: BackupDownloadStrategy::AfterDecryptionFailure,
        ..Default::default()
    };
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .with_encryption_settings(encryption_settings)
        .build()
        .await?;

    client.restore_session(session).await?;

    let sync = SyncResponseBuilder::new()
        .add_joined_room(JoinedRoomBuilder::new(room_id))
        .build_json_sync_response();
    mock_sync(&server, sync, None).await;

    client.sync_once(Default::default()).await.expect("We should be able to sync with the server");

    init_client_secret_storage_and_backup(&client, &server).await;

    let event_content = json!({
        "algorithm": "m.megolm.v1.aes-sha2",
        "ciphertext": "AwgAEpABhetEzzZzyYrxtEVUtlJnZtJcURBlQUQJ9irVeklCTs06LwgTMQj61PMUS4Vy\
                       YOX+PD67+hhU40/8olOww+Ud0m2afjMjC3wFX+4fFfSkoWPVHEmRVucfcdSF1RSB4EmK\
                       PIP4eo1X6x8kCIMewBvxl2sI9j4VNvDvAN7M3zkLJfFLOFHbBviI4FN7hSFHFeM739Zg\
                       iwxEs3hIkUXEiAfrobzaMEM/zY7SDrTdyffZndgJo7CZOVhoV6vuaOhmAy4X2t4UnbuV\
                       JGJjKfV57NAhp8W+9oT7ugwO",
        "device_id": "KIUVQQSDTM",
        "sender_key": "LvryVyoCjdONdBCi2vvoSbI34yTOx7YrCFACUEKoXnc",
        "session_id": "64H7XKokIx0ASkYDHZKlT5zd/Zccz/cQspPNdvnNULA"
    });

    mock_get_event(room_id, event_id, event_content, &server).await;

    Mock::given(method("GET"))
        .and(path("/_matrix/client/r0/room_keys/keys/!DovneieKSTkdHKpIXy:morpheus.localhost/64H7XKokIx0ASkYDHZKlT5zd%2FZccz%2FcQspPNdvnNULA"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "first_message_index": 0,
            "forwarded_count": 0,
            "is_verified": true,
            "session_data": {
                "ciphertext": "UaxxJxPZN5jqhSoFw59s83KlK0k77KJRxowPUC3P2/bS+TIBXw2y\
                               qMHCpv01s+8mE95XU6RZO2/elktHiW1/mzx/2vqb4pFuARtj3rxF\
                               zCBO7cpVhmrSU6uKW9KH2HirZMZzyXLqr3v6xoOTe5roIF5scPR0\
                               cWxPcS/4+BZz4xGhGCVuTPFjWDszY1/iz4JAVosAF7XZLGh7aVhF\
                               +ciDDoaaqwkD2nnMUlGEl2uchWuZv7v2q9Pmmd+qzRCdLx5c+GK3\
                               OyT8qCSxubOvuSruwTliBl++drlMnh4vRO8UKPTuMNvEN89YKiSC\
                               MVzXVDCS6tnjligxUENYkyUqYCKdASLDFs1cCXJDED16oQGonkU8\
                               Lf7ccGg6XboJCmJfobrmDc3s/9IymtKaxquA2Vw2pW8Otoy4x9PK\
                               17xHLo2nT2nf3Amp6xaCYx+tblGkLIqw8H3YZZVPVuKAVpPdAhgC\
                               +aJA9n8qow3BLcCJSdGRMSV9MquidGgbEA/DCd6Eq3jokshcXR4v\
                               Ma5nT4CokeZ6OdAtMWgZSaGltyNNoc+b6hk6AqcYaoMslG58DC32\
                               EVSiFFwtSpKx7I6+J+hlV813Vx6IK0DoqTcYyVm4kFMvKnIoyAKJ\
                               yoCSik4NQpL7DcokDhs56UJ1LcDgQTnGLqhH2Q",
                "ephemeral": "+KmnQw7ECkCD+s2Hc0hhntT8n9zTLJvFHgX7g3XKBjs",
                "mac": "xdzih3IkRv4"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let room_key_stream = client.encryption().backups().room_keys_for_room_stream(room_id);
    let mut room_key_stream = pin!(room_key_stream);

    let room = client.get_room(room_id).expect("We should have access to the room after the sync");
    let event =
        room.event(event_id, None).await.expect("We should be able to fetch our encrypted event");

    assert_matches!(
        event.encryption_info(),
        None,
        "We should not be able to decrypt the event right away"
    );

    // Wait for the key to be downloaded from backup.
    {
        let room_keys = timeout(room_key_stream.next(), Duration::from_secs(5))
            .await
            .expect("did not get a room key stream update within 5 seconds")
            .expect("room_key_stream.next() returned None")
            .expect("room_key_stream.next() returned an error");

        let (_, room_key_set) = room_keys.first_key_value().unwrap();
        assert!(room_key_set.contains("64H7XKokIx0ASkYDHZKlT5zd/Zccz/cQspPNdvnNULA"));
    }

    let event =
        room.event(event_id, None).await.expect("We should be able to fetch our encrypted event");

    assert_matches!(event.encryption_info(), Some(..), "The event should now be decrypted");
    let event: RoomMessageEvent =
        event.raw().deserialize_as_unchecked().expect("We should be able to deserialize the event");
    let event = event.as_original().unwrap();
    assert_eq!(event.content.body(), "tt");

    server.verify().await;
    Ok(())
}

/// Even if we have a key to the session, we should still attempt a backup
/// download if the UTD message has a lower megolm ratchet index than we have.
#[async_test]
async fn test_enable_from_secret_storage_and_download_after_utd_from_old_message_index()
-> TestResult {
    download_backup_for_earlier_message_index(false).await
}

/// Changed for Dirac: all first lookups share the same admission limit.
#[async_test]
async fn test_automatic_backup_lookups_queue_while_one_request_is_held() -> TestResult {
    let (_client, server, room) = automatic_backup_client().await?;

    let first = fixture_backup_event(room.room_id(), 1, false).await?;
    let next = fixture_backup_event(room.room_id(), 2, false).await?;

    Mock::given(method("GET"))
        .and(path_regex(format!("^{SCOPED_BACKUP_ENDPOINT}")))
        .respond_with(
            ResponseTemplate::new(404)
                .set_body_json(json!({ "errcode": "M_NOT_FOUND", "error": "No key" }))
                .set_delay(Duration::from_secs(1)),
        )
        .up_to_n_times(2)
        .mount(&server)
        .await;

    room.decrypt_event(&first, None).await?;
    timeout(
        async {
            while scoped_backup_requests(&server).await == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
        Duration::from_secs(3),
    )
    .await?;
    room.decrypt_event(&next, None).await?;

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        scoped_backup_requests(&server).await,
        1,
        "the second lookup waits for the held first one"
    );

    timeout(
        async {
            while scoped_backup_requests(&server).await < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
        Duration::from_secs(3),
    )
    .await?;
    Ok(())
}

/// Changed for Dirac: a server cooldown covers other sessions and a
/// recent row survives a temporary failure without another decryption.
#[async_test]
async fn test_automatic_backup_lookups_share_rate_limit_and_retry_transient_error() -> TestResult {
    let (client, server, room) = automatic_backup_client().await?;
    let first = fixture_backup_event(room.room_id(), 1, true).await?;
    let next = fixture_backup_event(room.room_id(), 2, false).await?;
    let first_session = backup_event_session(&first);
    let first_path = format!(
        "{SCOPED_BACKUP_ENDPOINT}{}/{}",
        room.room_id(),
        first_session.replace("/", "%2F"),
    );

    Mock::given(method("GET"))
        .and(path(&first_path))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "4")
                .set_body_json(json!({ "errcode": "M_LIMIT_EXCEEDED", "error": "Slow down" })),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(&first_path))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!("^{SCOPED_BACKUP_ENDPOINT}")))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "errcode": "M_FORBIDDEN", "error": "No backup access",
        })))
        .expect(2)
        .mount(&server)
        .await;

    room.decrypt_event(&first, None).await?;
    timeout(
        async {
            while client
                .encryption()
                .backups()
                .room_key_lookup_state(room.room_id(), &first_session)
                != Some(matrix_sdk::encryption::backups::BackupLookupState::Failed)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
        Duration::from_secs(3),
    )
    .await?;

    room.decrypt_event(&next, None).await?;
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(scoped_backup_requests(&server).await, 1, "other sessions respect the cooldown");

    timeout(
        async {
            while scoped_backup_requests(&server).await < 4 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        },
        Duration::from_secs(9),
    )
    .await?;
    server.verify().await;
    Ok(())
}

/// Changed for Dirac: an older row whose lookup the homeserver did not answer
/// is looked up again by itself, without another decryption, until there is
/// an answer; that one is not asked for again.
#[async_test]
async fn test_automatic_backup_lookups_ask_again_for_history_without_an_answer() -> TestResult {
    let (client, server, room) = automatic_backup_client().await?;
    let event = fixture_backup_event(room.room_id(), 1, false).await?;
    let session = backup_event_session(&event);
    Mock::given(method("GET"))
        .and(path_regex(format!("^{SCOPED_BACKUP_ENDPOINT}")))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .expect(2)
        .mount(&server)
        .await;
    mount_scoped_backup_misses(&server).await;

    room.decrypt_event(&event, None).await?;
    timeout(
        async {
            while client.encryption().backups().room_key_lookup_state(room.room_id(), &session)
                != Some(matrix_sdk::encryption::backups::BackupLookupState::NotFound)
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        },
        Duration::from_secs(12),
    )
    .await
    .expect("the homeserver's answer");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(scoped_backup_requests(&server).await, 3);
    Ok(())
}

/// Changed for Dirac: sleeping retries must leave room for every admitted
/// recent session, including one in excess of the old sixteen-slot limit.
#[async_test]
async fn test_automatic_backup_lookups_retry_the_seventeenth_recent_session() -> TestResult {
    let (client, server, room) = automatic_backup_client().await?;
    mount_scoped_backup_misses(&server).await;
    let mut previous = Vec::new();
    for index in 0..16 {
        let event = fixture_backup_event(room.room_id(), index, true).await?;
        previous.push(backup_event_session(&event));
        room.decrypt_event(&event, None).await?;
    }
    timeout(
        async {
            while previous.iter().any(|session| {
                client
                    .encryption()
                    .backups()
                    .room_key_lookup_state(room.room_id(), session)
                    .is_none()
            }) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        },
        Duration::from_secs(8),
    )
    .await?;

    let event = fixture_backup_event(room.room_id(), 16, true).await?;
    let session = backup_event_session(&event).replace("/", "%2F");
    room.decrypt_event(&event, None).await?;
    timeout(
        async {
            loop {
                let count = server
                    .received_requests()
                    .await
                    .unwrap()
                    .iter()
                    .filter(|request| request.url.path().ends_with(&session))
                    .count();
                if count >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        },
        Duration::from_secs(8),
    )
    .await
    .expect("the seventeenth recent session gets a retry");
    Ok(())
}

/// Changed for Dirac: a recent failure for a session can use the backup even
/// when an earlier lookup for historical content is in backoff.
#[async_test]
async fn test_automatic_backup_lookups_recent_event_bypasses_history_backoff() -> TestResult {
    let (client, server, room) = automatic_backup_client().await?;
    mount_scoped_backup_misses(&server).await;
    let old = fixture_backup_event(room.room_id(), 1, false).await?;
    let session = backup_event_session(&old);
    room.decrypt_event(&old, None).await?;
    timeout(
        async {
            while client.encryption().backups().room_key_lookup_state(room.room_id(), &session)
                != Some(matrix_sdk::encryption::backups::BackupLookupState::NotFound)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
        Duration::from_secs(3),
    )
    .await?;

    let mut recent = serde_json::to_value(old)?;
    recent["event_id"] = json!("$backup-new-fixture");
    recent["origin_server_ts"] = json!(ruma::MilliSecondsSinceUnixEpoch::now());
    let recent: ruma::serde::Raw<ruma::events::room::encrypted::OriginalSyncRoomEncryptedEvent> =
        serde_json::from_value(recent)?;
    room.decrypt_event(&recent, None).await?;

    timeout(
        async {
            while scoped_backup_requests(&server).await < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        },
        Duration::from_secs(3),
    )
    .await
    .expect("recent demand bypasses an old-history miss");
    Ok(())
}

/// Changed for Dirac: an entry the backup's key cannot read does not
/// become readable by asking again: one lookup, then the usual backoff.
#[async_test]
async fn test_automatic_backup_lookups_do_not_retry_an_unusable_entry() -> TestResult {
    let (client, server, room) = automatic_backup_client().await?;
    // Encrypted for some other backup's key.
    let (outbound, response) =
        fixture_backed_up_session(room.room_id(), &BackupDecryptionKey::new()).await?;
    Mock::given(method("GET"))
        .and(path_regex(format!("^{SCOPED_BACKUP_ENDPOINT}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .mount(&server)
        .await;
    let event = backup_fixture_event(&outbound, 1, true).await?;
    let session = outbound.session_id().to_owned();

    room.decrypt_event(&event, None).await?;
    timeout(
        async {
            while client.encryption().backups().room_key_lookup_state(room.room_id(), &session)
                != Some(matrix_sdk::encryption::backups::BackupLookupState::Failed)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
        Duration::from_secs(3),
    )
    .await
    .expect("the unusable entry is reported as a failed lookup");

    // A retry of recent demand would come two seconds after the first.
    tokio::time::sleep(Duration::from_millis(3000)).await;
    assert_eq!(scoped_backup_requests(&server).await, 1, "the unusable entry is asked for once");
    assert_eq!(
        client.encryption().room_key_first_known_index(room.room_id(), &session).await?,
        None
    );
    Ok(())
}

/// Changed for Dirac: a miss in a backup that was since replaced does not
/// hold back the lookup in the backup that replaced it.
#[async_test]
async fn test_automatic_backup_lookups_forget_misses_of_a_replaced_backup() -> TestResult {
    let (client, server, room) = automatic_backup_client().await?;
    let new_key = BackupDecryptionKey::new();
    let (outbound, response) = fixture_backed_up_session(room.room_id(), &new_key).await?;
    Mock::given(method("GET"))
        .and(path_regex(format!("^{SCOPED_BACKUP_ENDPOINT}")))
        .and(query_param("version", "6"))
        .respond_with(
            ResponseTemplate::new(404)
                .set_body_json(json!({ "errcode": "M_NOT_FOUND", "error": "No key" })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!("^{SCOPED_BACKUP_ENDPOINT}")))
        .and(query_param("version", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .expect(1)
        .mount(&server)
        .await;
    // An old message: one lookup, then backoff for its session.
    let event = backup_fixture_event(&outbound, 1, false).await?;
    let session = outbound.session_id().to_owned();

    room.decrypt_event(&event, None).await?;
    timeout(
        async {
            while client.encryption().backups().room_key_lookup_state(room.room_id(), &session)
                != Some(matrix_sdk::encryption::backups::BackupLookupState::NotFound)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
        Duration::from_secs(3),
    )
    .await
    .expect("the first backup has no key");

    // The backup was replaced elsewhere, and this device now holds the key
    // of the new one.
    client
        .olm_machine_for_testing()
        .await
        .as_ref()
        .unwrap()
        .backup_machine()
        .save_decryption_key(Some(new_key), Some("7".to_owned()))
        .await?;

    room.decrypt_event(&event, None).await?;
    timeout(
        async {
            while client
                .encryption()
                .room_key_first_known_index(room.room_id(), &session)
                .await
                .unwrap()
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        },
        Duration::from_secs(3),
    )
    .await
    .expect("the new backup is asked despite the miss in the old one");
    server.verify().await;
    Ok(())
}

/// Changed for Dirac: a store that fails to read the backup keys before a
/// lookup leaves the demand queued; the lookup follows once it reads again.
#[async_test]
async fn test_automatic_backup_lookups_keep_demand_through_a_store_failure() -> TestResult {
    let memory = Arc::new(matrix_sdk_base::crypto::store::MemoryStore::new());
    let (store, failing_reads) = super::failing_store::FailingStore::new(memory);
    let (client, server, room) = automatic_backup_client_over(Some(store)).await?;
    let backup_key = BackupDecryptionKey::from_base64(BACKUP_DECRYPTION_KEY_BASE64)?;
    let (outbound, response) = fixture_backed_up_session(room.room_id(), &backup_key).await?;
    Mock::given(method("GET"))
        .and(path_regex(format!("^{SCOPED_BACKUP_ENDPOINT}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .expect(1)
        .mount(&server)
        .await;
    // An old message: its demand gets a single lookup.
    let event = backup_fixture_event(&outbound, 1, false).await?;
    let session = outbound.session_id().to_owned();

    failing_reads.store(2, std::sync::atomic::Ordering::SeqCst);
    room.decrypt_event(&event, None).await?;
    timeout(
        async {
            while client
                .encryption()
                .room_key_first_known_index(room.room_id(), &session)
                .await
                .unwrap()
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        },
        Duration::from_secs(10),
    )
    .await
    .expect("the key is looked up once the store reads again");
    assert_eq!(failing_reads.load(std::sync::atomic::Ordering::SeqCst), 0);
    server.verify().await;
    Ok(())
}

/// Changed for Dirac: a new session and its backup entry for `backup_key`.
async fn fixture_backed_up_session(
    room_id: &RoomId,
    backup_key: &BackupDecryptionKey,
) -> Result<(OutboundGroupSession, ruma::api::client::backup::KeyBackupData)> {
    let sender = IdentityKeys {
        ed25519: Ed25519SecretKey::new().public_key(),
        curve25519: Curve25519PublicKey::from(&Curve25519SecretKey::new()),
    };
    let outbound = OutboundGroupSession::new(
        owned_device_id!("SENDER"),
        Arc::new(sender),
        room_id,
        matrix_sdk_base::crypto::EncryptionSettings::default(),
    )?;
    let inbound = inbound_session_from_outbound_session(sender.ed25519, room_id, &outbound).await?;
    let response = backup_key.megolm_v1_public_key().encrypt(inbound).await?;
    Ok((outbound, response))
}

async fn mount_scoped_backup_misses(server: &wiremock::MockServer) {
    Mock::given(method("GET"))
        .and(path_regex(format!("^{SCOPED_BACKUP_ENDPOINT}")))
        .respond_with(
            ResponseTemplate::new(404)
                .set_body_json(json!({ "errcode": "M_NOT_FOUND", "error": "No key" })),
        )
        .mount(server)
        .await;
}

/// Changed for Dirac: disabling the backup while a scoped GET is still
/// waiting must prevent that response from importing a room key.
#[async_test]
async fn test_automatic_backup_lookups_cancel_a_held_request_when_disabled() -> TestResult {
    let (client, server, room) = automatic_backup_client().await?;
    let (event, session) = hold_scoped_backup_response(&server, room.room_id()).await?;
    Mock::given(method("DELETE"))
        .and(path_regex("/room_keys/version/6$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    room.decrypt_event(&event, None).await?;
    wait_for_held_backup_request(&server).await;
    client.encryption().backups().disable().await?;

    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        client.encryption().room_key_first_known_index(room.room_id(), &session).await?,
        None,
        "the response must not import after the backup is disabled",
    );
    server.verify().await;
    Ok(())
}

/// Changed for Dirac: session teardown drains a held automatic lookup and
/// refuses further requests on the old client.
#[async_test]
async fn test_automatic_backup_lookups_stop_before_erasing_account_stores() -> TestResult {
    let (client, server, room) = automatic_backup_client().await?;
    let (event, session) = hold_scoped_backup_response(&server, room.room_id()).await?;
    room.decrypt_event(&event, None).await?;
    wait_for_held_backup_request(&server).await;

    let backups = client.encryption().backups();
    let drained = backups.stop_automatic_downloads();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        client.encryption().room_key_first_known_index(room.room_id(), &session).await?,
        None,
        "cancellation starts before the drain is awaited",
    );
    timeout(drained, Duration::from_millis(500)).await.expect("the cancelled request drains");
    room.decrypt_event(&event, None).await?;
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert_eq!(scoped_backup_requests(&server).await, 1);
    server.verify().await;
    Ok(())
}

async fn wait_for_held_backup_request(server: &wiremock::MockServer) {
    timeout(
        async {
            while scoped_backup_requests(server).await == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
        Duration::from_secs(3),
    )
    .await
    .expect("the first backup request reached the server");
}

async fn hold_scoped_backup_response(
    server: &wiremock::MockServer,
    room_id: &RoomId,
) -> Result<(ruma::serde::Raw<ruma::events::room::encrypted::OriginalSyncRoomEncryptedEvent>, String)>
{
    let sender = IdentityKeys {
        ed25519: Ed25519SecretKey::new().public_key(),
        curve25519: Curve25519PublicKey::from(&Curve25519SecretKey::new()),
    };
    let outbound = OutboundGroupSession::new(
        owned_device_id!("SENDER"),
        Arc::new(sender),
        room_id,
        matrix_sdk_base::crypto::EncryptionSettings::default(),
    )?;
    let inbound = inbound_session_from_outbound_session(sender.ed25519, room_id, &outbound).await?;
    let response = BackupDecryptionKey::from_base64(BACKUP_DECRYPTION_KEY_BASE64)?
        .megolm_v1_public_key()
        .encrypt(inbound)
        .await?;
    Mock::given(method("GET"))
        .and(path_regex(format!("^{SCOPED_BACKUP_ENDPOINT}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(response).set_delay(Duration::from_secs(1)),
        )
        .expect(1)
        .mount(server)
        .await;
    Ok((backup_fixture_event(&outbound, 1, true).await?, outbound.session_id().to_owned()))
}

const SCOPED_BACKUP_ENDPOINT: &str = "/_matrix/client/r0/room_keys/keys/";

async fn scoped_backup_requests(server: &wiremock::MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path().starts_with(SCOPED_BACKUP_ENDPOINT))
        .count()
}

fn backup_event_session(
    event: &ruma::serde::Raw<ruma::events::room::encrypted::OriginalSyncRoomEncryptedEvent>,
) -> String {
    event.get_field::<Value>("content").unwrap().unwrap()["session_id"].as_str().unwrap().to_owned()
}

async fn automatic_backup_client() -> Result<(Client, wiremock::MockServer, matrix_sdk::Room)> {
    automatic_backup_client_over(None).await
}

/// Changed for Dirac: [`automatic_backup_client`], over `crypto_store` if
/// one is given.
async fn automatic_backup_client_over(
    crypto_store: Option<super::failing_store::FailingStore>,
) -> Result<(Client, wiremock::MockServer, matrix_sdk::Room)> {
    let room_id = room_id!("!backup-fixture:localhost");
    let (mut builder, server) = test_client_builder_with_server().await;
    if let Some(crypto_store) = crypto_store {
        builder = builder.store_config(
            matrix_sdk::config::StoreConfig::new(
                matrix_sdk_common::cross_process_lock::CrossProcessLockConfig::SingleProcess,
            )
            .crypto_store(crypto_store),
        );
    }
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .with_encryption_settings(EncryptionSettings {
            backup_download_strategy: BackupDownloadStrategy::AfterDecryptionFailure,
            ..Default::default()
        })
        .build()
        .await?;
    client.restore_session(matrix_session_example2()).await?;
    let sync = SyncResponseBuilder::new()
        .add_joined_room(JoinedRoomBuilder::new(room_id))
        .build_json_sync_response();
    mock_sync(&server, sync, None).await;
    client.sync_once(Default::default()).await?;
    init_client_secret_storage_and_backup(&client, &server).await;
    let room = client.get_room(room_id).unwrap();
    Ok((client, server, room))
}

async fn fixture_backup_event(
    room_id: &RoomId,
    index: u32,
    recent: bool,
) -> Result<ruma::serde::Raw<ruma::events::room::encrypted::OriginalSyncRoomEncryptedEvent>> {
    let session = OutboundGroupSession::new(
        owned_device_id!("SENDER"),
        Arc::new(IdentityKeys {
            ed25519: Ed25519SecretKey::new().public_key(),
            curve25519: Curve25519PublicKey::from(&Curve25519SecretKey::new()),
        }),
        room_id,
        matrix_sdk_base::crypto::EncryptionSettings::default(),
    )?;
    backup_fixture_event(&session, index, recent).await
}

async fn backup_fixture_event(
    session: &OutboundGroupSession,
    index: u32,
    recent: bool,
) -> Result<ruma::serde::Raw<ruma::events::room::encrypted::OriginalSyncRoomEncryptedEvent>> {
    let content = session
        .encrypt(
            "m.room.message",
            &serde_json::from_value(json!({"body":"fixture","msgtype":"m.text"}))?,
        )
        .await
        .content;
    Ok(serde_json::from_value(json!({
        "type": "m.room.encrypted",
        "event_id": format!("$backup-fixture-{index}"),
        "sender": "@sender:localhost",
        "origin_server_ts": if recent { u64::from(ruma::MilliSecondsSinceUnixEpoch::now().0) } else { 1 },
        "content": content,
    }))?)
}

/// Changed for Dirac: the other device can upload the earlier room key after
/// the first lookup has already missed. A single decryption failure must be
/// enough to recover it while the client keeps running.
#[async_test]
async fn test_retry_download_after_another_device_backs_up_earlier_message_index() -> TestResult {
    download_backup_for_earlier_message_index(true).await
}

async fn download_backup_for_earlier_message_index(first_lookup_misses: bool) -> TestResult {
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let event_id = event_id!("$JbFHtZpEJiH8uaajZjPLz0QUZc1xtBR9rPGBOjF6WFM");

    let session = matrix_session_example2();
    let (builder, server) = test_client_builder_with_server().await;
    let encryption_settings = EncryptionSettings {
        backup_download_strategy: BackupDownloadStrategy::AfterDecryptionFailure,
        ..Default::default()
    };
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .with_encryption_settings(encryption_settings)
        .build()
        .await?;

    client.restore_session(session).await?;

    let sync = SyncResponseBuilder::new()
        .add_joined_room(JoinedRoomBuilder::new(room_id))
        .build_json_sync_response();
    mock_sync(&server, sync, None).await;

    client.sync_once(Default::default()).await.expect("We should be able to sync with the server");

    init_client_secret_storage_and_backup(&client, &server).await;

    // Create an outbound group session which we will use to encrypt a test
    // event.
    let sender_identity_keys = IdentityKeys {
        ed25519: Ed25519SecretKey::new().public_key(),
        curve25519: Curve25519PublicKey::from(&Curve25519SecretKey::new()),
    };
    let outbound_group_session = OutboundGroupSession::new(
        owned_device_id!("KIUVQQSDTM"),
        Arc::new(sender_identity_keys),
        room_id,
        matrix_sdk_base::crypto::EncryptionSettings::default(),
    )?;

    // Export the `OutboundGroupSession` to an `InboundGroupSession`, and export
    // it to the backup. We do this now, at ratchet index 0.
    let inbound_group_session = inbound_session_from_outbound_session(
        sender_identity_keys.ed25519,
        room_id,
        &outbound_group_session,
    )
    .await?;
    if first_lookup_misses {
        Mock::given(method("GET"))
            .and(path(format!(
                "/_matrix/client/r0/room_keys/keys/{}/{}",
                room_id,
                inbound_group_session.session_id().replace("/", "%2F"),
            )))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_json(json!({ "errcode": "M_NOT_FOUND", "error": "No key yet" })),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
    }
    mock_download_session_from_key_backup(room_id, inbound_group_session, &server).await;

    // Encrypt an event and prepare for the client to download it.
    let event_body = json!({"body":"tt","msgtype":"m.text"});
    let encrypted_event_content = serde_json::to_value(
        outbound_group_session
            .encrypt("m.room.message", &serde_json::from_value(event_body)?)
            .await
            .content,
    )?;
    mock_get_event(room_id, event_id, encrypted_event_content, &server).await;

    // Now, import the megolm session into the client's store, at ratchet index
    // 1.
    {
        let inbound_group_session = inbound_session_from_outbound_session(
            sender_identity_keys.ed25519,
            room_id,
            &outbound_group_session,
        )
        .await?;
        // sanity-check that we got the session at index 1.
        assert_eq!(inbound_group_session.first_known_index(), 1);

        let machine_guard = client.olm_machine_for_testing().await;
        let olm_machine = machine_guard.as_ref().unwrap();
        olm_machine
            .store()
            .import_room_keys(vec![inbound_group_session.export().await], None, |_, _| ())
            .await
            .expect("should be able to import room key");
    }

    // Listen out for key downloads
    let room_key_stream = client.encryption().backups().room_keys_for_room_stream(room_id);
    let mut room_key_stream = pin!(room_key_stream);

    // Finally, make a request for the event. That should kick off an attempt to
    // fetch from backup.
    let room = client.get_room(room_id).expect("We should have access to the room after the sync");
    let event =
        room.event(event_id, None).await.expect("We should be able to fetch our encrypted event");

    assert_matches!(
        event.encryption_info(),
        None,
        "We should not be able to decrypt the event right away"
    );

    // Wait for the key to be downloaded from backup.
    {
        let room_keys = timeout(room_key_stream.next(), Duration::from_secs(5))
            .await
            .expect("did not get a room key stream update within 5 seconds")
            .expect("room_key_stream.next() returned None")
            .expect("room_key_stream.next() returned an error");

        let (_, room_key_set) = room_keys.first_key_value().unwrap();
        assert!(room_key_set.contains(outbound_group_session.session_id()));
    }

    let event =
        room.event(event_id, None).await.expect("We should be able to fetch our encrypted event");

    assert_matches!(event.encryption_info(), Some(..), "The event should now be decrypted");
    let event: RoomMessageEvent =
        event.raw().deserialize_as_unchecked().expect("We should be able to deserialize the event");
    let event = event.as_original().unwrap();
    assert_eq!(event.content.body(), "tt");

    server.verify().await;

    Ok(())
}

/// Set up secret storage, and allow the client to import the backup decryption
/// key from 4S.
async fn init_client_secret_storage_and_backup(client: &Client, server: &wiremock::MockServer) {
    let store = init_secret_store(client, server).await;
    mock_query_key_backup(server).await;
    store.import_secrets().await.unwrap();
}

/// Mock the data for secret storage, and use it to set up a `SecretStore`.
async fn init_secret_store(client: &Client, server: &wiremock::MockServer) -> SecretStore {
    const SECRET_STORE_KEY: &str = "mypassphrase";
    const KEY_ID: &str = "yJWwBm2Ts8jHygTBslKpABFyykavhhfA";

    mock_secret_store_with_backup_key(client.user_id().unwrap(), KEY_ID, server).await;
    client
        .encryption()
        .secret_storage()
        .open_secret_store(SECRET_STORE_KEY)
        .await
        .expect("We should be able to open our secret store")
}

/// Given an `OutboundGroupSession`, create an `InboundGroupSession` from it.
async fn inbound_session_from_outbound_session(
    sender_signing_key: Ed25519PublicKey,
    room_id: &RoomId,
    outbound_group_session: &OutboundGroupSession,
) -> Result<InboundGroupSession, SessionCreationError> {
    InboundGroupSession::new(
        outbound_group_session.sender_key(),
        sender_signing_key,
        room_id,
        &outbound_group_session.session_key().await,
        SenderData::unknown(),
        None,
        EventEncryptionAlgorithm::MegolmV1AesSha2,
        None,
        false,
    )
}

/// Add a mock for a `GET /_matrix/client/r0/rooms/{}/event/{}` for the given
/// room/event ID.
async fn mock_get_event(
    room_id: &RoomId,
    event_id: &EventId,
    event_content_json: Value,
    server: &wiremock::MockServer,
) {
    let event_json = json!({
        "content": event_content_json,
        "event_id": event_id,
        "origin_server_ts": ruma::MilliSecondsSinceUnixEpoch::now(),
        "sender": "@example2:morpheus.localhost",
        "type": "m.room.encrypted",
        "unsigned": {
            "age": 14393491
        }
    });
    Mock::given(method("GET"))
        .and(path(format!("_matrix/client/r0/rooms/{room_id}/event/{event_id}")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(event_json))
        .expect(2)
        .mount(server)
        .await;
}

/// Add a mock for a `GET /_matrix/client/r0/room_keys/version` request; return
/// some suitable backup data.
async fn mock_query_key_backup(server: &wiremock::MockServer) {
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": {
                "public_key": "hdx5rSn94rBuvJI5cwnhKAVmFyZgfJjk7vwEBD6mIHc",
                "signatures": {}
            },
            "count": 1,
            "etag": "1",
            "version": "6"
        })))
        .mount(server)
        .await;
}

/// Encrypt the given session with the backup key, and add a mock for a
/// `GET /_matrix/client/r0/room_keys/keys/{}/{}` request which will return it.
async fn mock_download_session_from_key_backup(
    room_id: &RoomId,
    inbound_group_session: InboundGroupSession,
    server: &wiremock::MockServer,
) {
    let session_id = inbound_group_session.session_id().to_owned();
    let session_backup_data = BackupDecryptionKey::from_base64(BACKUP_DECRYPTION_KEY_BASE64)
        .unwrap()
        .megolm_v1_public_key()
        .encrypt(inbound_group_session)
        .await
        .unwrap();

    Mock::given(method("GET"))
        .and(path(format!(
            "/_matrix/client/r0/room_keys/keys/{}/{}",
            room_id,
            // urlencode escapes things like `+`, which we do not want to escape.
            session_id.replace("/", "%2F"),
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(session_backup_data))
        .expect(1)
        .mount(server)
        .await;
}

/// Changed for Dirac: a client that took the backup key from secret storage
/// for the backup [`mock_query_key_backup`] serves, without fetching any room
/// key yet.
async fn client_holding_the_backup_key() -> (Client, wiremock::MockServer) {
    client_holding_the_backup_key_in(None).await
}

/// Changed for Dirac: [`client_holding_the_backup_key`], with its stores in
/// SQLite in `dir` when given.
async fn client_holding_the_backup_key_in(
    dir: Option<&std::path::Path>,
) -> (Client, wiremock::MockServer) {
    const KEY_ID: &str = "yJWwBm2Ts8jHygTBslKpABFyykavhhfA";
    let user_id = user_id!("@example2:morpheus.localhost");
    let (builder, server) = test_client_builder_with_server().await;
    let builder = match dir {
        Some(dir) => builder.sqlite_store(dir, None),
        None => builder,
    };
    let client =
        builder.request_config(RequestConfig::new().disable_retry()).build().await.unwrap();
    client.restore_session(matrix_session_example2()).await.unwrap();

    mock_secret_store_with_backup_key(user_id, KEY_ID, &server).await;
    mock_query_key_backup(&server).await;
    let store = client.encryption().secret_storage().open_secret_store("mypassphrase").await;
    store.unwrap().import_secrets().await.unwrap();
    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    (client, server)
}

/// Changed for Dirac: the backup's room keys, one of a room the client was
/// never in and one that can't be read.
async fn mock_backup_room_keys(server: &wiremock::MockServer) {
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rooms": {
                "!DovneieKSTkdHKpIXy:morpheus.localhost": {
                    "sessions": {
                        "64H7XKokIx0ASkYDHZKlT5zd/Zccz/cQspPNdvnNULA": {
                            "first_message_index": 0,
                            "forwarded_count": 0,
                            "is_verified": true,
                            "session_data": {
                                "ciphertext": "UaxxJxPZN5jqhSoFw59s83KlK0k77KJRxowPUC3P2/bS+TIBXw2y\
                                               qMHCpv01s+8mE95XU6RZO2/elktHiW1/mzx/2vqb4pFuARtj3rxF\
                                               zCBO7cpVhmrSU6uKW9KH2HirZMZzyXLqr3v6xoOTe5roIF5scPR0\
                                               cWxPcS/4+BZz4xGhGCVuTPFjWDszY1/iz4JAVosAF7XZLGh7aVhF\
                                               +ciDDoaaqwkD2nnMUlGEl2uchWuZv7v2q9Pmmd+qzRCdLx5c+GK3\
                                               OyT8qCSxubOvuSruwTliBl++drlMnh4vRO8UKPTuMNvEN89YKiSC\
                                               MVzXVDCS6tnjligxUENYkyUqYCKdASLDFs1cCXJDED16oQGonkU8\
                                               Lf7ccGg6XboJCmJfobrmDc3s/9IymtKaxquA2Vw2pW8Otoy4x9PK\
                                               17xHLo2nT2nf3Amp6xaCYx+tblGkLIqw8H3YZZVPVuKAVpPdAhgC\
                                               +aJA9n8qow3BLcCJSdGRMSV9MquidGgbEA/DCd6Eq3jokshcXR4v\
                                               Ma5nT4CokeZ6OdAtMWgZSaGltyNNoc+b6hk6AqcYaoMslG58DC32\
                                               EVSiFFwtSpKx7I6+J+hlV813Vx6IK0DoqTcYyVm4kFMvKnIoyAKJ\
                                               yoCSik4NQpL7DcokDhs56UJ1LcDgQTnGLqhH2Q",
                                "ephemeral": "+KmnQw7ECkCD+s2Hc0hhntT8n9zTLJvFHgX7g3XKBjs",
                                "mac": "xdzih3IkRv4"
                            }
                        }
                    }
                },
                "!unreadable:morpheus.localhost": {
                    "sessions": {
                        "unreadable": {
                            "first_message_index": 0,
                            "forwarded_count": 0,
                            "is_verified": false,
                            "session_data": {
                                "ciphertext": "AAAAAAAAAAAAAAAAAAAAAA",
                                "ephemeral": "+KmnQw7ECkCD+s2Hc0hhntT8n9zTLJvFHgX7g3XKBjs",
                                "mac": "AAAAAAAAAAA"
                            }
                        }
                    }
                }
            }
        })))
        .mount(server)
        .await;
}

/// Changed for Dirac: the backup [`mock_query_key_backup`] serves, as
/// `GET room_keys/version/6` gives it, with `auth_data` as given.
async fn mock_version_6(server: &wiremock::MockServer, auth_data: Value) {
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/version/6$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": auth_data,
            "count": 1,
            "etag": "1",
            "version": "6"
        })))
        .mount(server)
        .await;
}

/// Changed for Dirac: the `auth_data` of [`mock_query_key_backup`].
fn auth_data_6() -> Value {
    json!({ "public_key": "hdx5rSn94rBuvJI5cwnhKAVmFyZgfJjk7vwEBD6mIHc", "signatures": {} })
}

/// Changed for Dirac: `count` room keys of one room, encrypted for the backup
/// the client holds the key of, by session ID.
async fn backup_sessions(
    client: &Client,
    room_id: &RoomId,
    count: usize,
) -> serde_json::Map<String, Value> {
    let key = client.encryption().backups().decryption_key().await.unwrap().unwrap();
    let backup_key = key.megolm_v1_public_key();
    let signing_key = Ed25519SecretKey::new().public_key();
    let sender_keys = IdentityKeys {
        ed25519: signing_key,
        curve25519: Curve25519PublicKey::from(&Curve25519SecretKey::new()),
    };
    let mut sessions = serde_json::Map::new();
    for _ in 0..count {
        let outbound = OutboundGroupSession::new(
            owned_device_id!("KIUVQQSDTM"),
            Arc::new(sender_keys),
            room_id,
            matrix_sdk_base::crypto::EncryptionSettings::default(),
        )
        .unwrap();
        let inbound =
            inbound_session_from_outbound_session(signing_key, room_id, &outbound).await.unwrap();
        let data = backup_key.encrypt(inbound).await.unwrap();
        sessions.insert(outbound.session_id().to_owned(), serde_json::to_value(data).unwrap());
    }
    sessions
}

/// Changed for Dirac: serves `sessions` as every room key of the backup.
async fn mock_backup_keys(
    server: &wiremock::MockServer,
    room_id: &RoomId,
    sessions: &serde_json::Map<String, Value>,
) {
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rooms": { room_id.as_str(): { "sessions": sessions } }
        })))
        .mount(server)
        .await;
}

/// Changed for Dirac: a restore fetches every room key of the backup, also
/// of rooms the client isn't in, and says what it took in, what it held
/// already and what it could not read, with progress by room key.
#[async_test]
async fn test_restore_takes_every_key_of_the_backup() {
    let (client, server) = client_holding_the_backup_key().await;
    mock_backup_room_keys(&server).await;
    mock_version_6(&server, auth_data_6()).await;
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let session_id = "64H7XKokIx0ASkYDHZKlT5zd/Zccz/cQspPNdvnNULA";

    let seen = std::sync::Mutex::new(Vec::new());
    let restore = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |done, total| {
            seen.lock().unwrap().push((done, total))
        })
        .await
        .unwrap();
    assert_eq!(
        restore,
        BackupRestore { version: "6".to_owned(), total: 2, imported: 1, skipped: 0, failed: 1 }
    );
    let seen = seen.into_inner().unwrap();
    assert_eq!(seen.first().map(|(done, _)| *done), Some(0));
    assert_eq!(seen.last(), Some(&(2, 2)));

    let olm = client.olm_machine_for_testing().await;
    let store = olm.as_ref().unwrap().store();
    let session = store.get_inbound_group_session(room_id, session_id).await.unwrap();
    assert!(session.is_some(), "the room key should be in the store");
    drop(olm);

    let again = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |_, _| {})
        .await
        .unwrap();
    assert_eq!(
        again,
        BackupRestore { version: "6".to_owned(), total: 2, imported: 0, skipped: 1, failed: 1 }
    );
}

/// Changed for Dirac: a large backup is restored in batches, each stored and
/// announced on its own, and the other tasks of the thread run between them.
/// An entry whose session ID is not that of its key is counted as failed,
/// and the rest goes on.
#[async_test]
async fn test_restore_goes_by_batches() {
    let (client, server) = client_holding_the_backup_key().await;
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let mut sessions = backup_sessions(&client, room_id, 450).await;
    let (_, some_entry) =
        sessions.iter().next().map(|(id, data)| (id.clone(), data.clone())).unwrap();
    sessions.insert("not+its+session+id".to_owned(), some_entry);
    mock_backup_keys(&server, room_id, &sessions).await;
    mock_version_6(&server, auth_data_6()).await;

    // Counts the turns another task of the thread gets.
    let turns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ticker = {
        let turns = turns.clone();
        spawn(async move {
            loop {
                turns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::task::yield_now().await;
            }
        })
    };
    let mut batches = pin!(client.encryption().backups().room_keys_for_room_stream(room_id));
    let seen = std::sync::Mutex::new(Vec::new());
    let restore = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |done, total| {
            seen.lock().unwrap().push((
                done,
                total,
                turns.load(std::sync::atomic::Ordering::SeqCst),
            ))
        })
        .await
        .unwrap();
    ticker.abort();
    assert_eq!(
        restore,
        BackupRestore { version: "6".to_owned(), total: 451, imported: 450, skipped: 0, failed: 1 }
    );

    // Three batches, each announced with its own keys.
    let mut announced = 0;
    for _ in 0..3 {
        let batch = batches.next().now_or_never().flatten().unwrap().unwrap();
        announced += batch.values().map(|sessions| sessions.len()).sum::<usize>();
    }
    assert_eq!(announced, 450);
    assert!(batches.next().now_or_never().is_none(), "more than three batches");

    // The ticker ran between the batches.
    let seen = seen.into_inner().unwrap();
    let turns_at = |done: usize| seen.iter().find(|(d, _, _)| *d == done).unwrap().2;
    assert_eq!(seen.last().map(|(done, total, _)| (*done, *total)), Some((451, 451)));
    assert!(turns_at(200) < turns_at(201), "the ticker never ran after the first batch");
    assert!(turns_at(400) < turns_at(401), "the ticker never ran after the second batch");
}

/// Changed for Dirac: a backup the key this device holds doesn't open, such
/// as one another client made since, is not fetched.
#[async_test]
async fn test_restore_refuses_a_backup_the_key_does_not_open() {
    let (client, server) = client_holding_the_backup_key().await;
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/version$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": {
                "public_key": "3f3HZ0yI1k1nNzpMmxGSmQ3ZRoaIvbkyXgsIQ8ADK2o",
                "signatures": {}
            },
            "count": 1,
            "etag": "1",
            "version": "7"
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "rooms": {} })))
        .expect(0)
        .mount(&server)
        .await;

    let refused =
        client.encryption().backups().restore_current(RestorePolicy::MatchingKey, |_, _| {}).await;
    assert_matches!(refused, Err(RestoreError::WrongKey));
    let current = client.encryption().backups().current_backup().await.unwrap().unwrap();
    assert_eq!(current.version, "7");
    assert_eq!(current.key_matches, Some(false));
}

/// Changed for Dirac: a restore that only takes a trusted backup refuses one
/// the key opens but nobody trusted signed, and fetches nothing from it.
#[async_test]
async fn test_trusted_restore_refuses_an_unsigned_backup() {
    let (client, server) = client_holding_the_backup_key().await;
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "rooms": {} })))
        .expect(0)
        .mount(&server)
        .await;

    let refused =
        client.encryption().backups().restore_current(RestorePolicy::Trusted, |_, _| {}).await;
    assert_matches!(refused, Err(RestoreError::Untrusted));
}

/// Changed for Dirac: the version restored must still be there as it was
/// checked once its keys arrived: other signatures with the same key, or
/// another key, stop the restore before anything is stored, and so does a
/// version deleted meanwhile.
#[async_test]
async fn test_restore_stops_when_the_checked_version_changed() {
    for changed in [
        Some(json!({
            "public_key": "hdx5rSn94rBuvJI5cwnhKAVmFyZgfJjk7vwEBD6mIHc",
            "signatures": { "@example2:morpheus.localhost": { "ed25519:OTHER": "c2lnbmF0dXJl" } }
        })),
        Some(
            json!({ "public_key": "3f3HZ0yI1k1nNzpMmxGSmQ3ZRoaIvbkyXgsIQ8ADK2o", "signatures": {} }),
        ),
        None,
    ] {
        let (client, server) = client_holding_the_backup_key().await;
        let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
        let sessions = backup_sessions(&client, room_id, 3).await;
        mock_backup_keys(&server, room_id, &sessions).await;
        match &changed {
            Some(auth_data) => mock_version_6(&server, auth_data.clone()).await,
            None => {
                Mock::given(method("GET"))
                    .and(path_regex(r"room_keys/version/6$"))
                    .respond_with(ResponseTemplate::new(404).set_body_json(
                        json!({ "errcode": "M_NOT_FOUND", "error": "Unknown backup version" }),
                    ))
                    .mount(&server)
                    .await
            }
        }

        let stopped = client
            .encryption()
            .backups()
            .restore_current(RestorePolicy::MatchingKey, |_, _| {})
            .await;
        assert_matches!(stopped, Err(RestoreError::Changed), "{changed:?}");
        let olm = client.olm_machine_for_testing().await;
        let store = olm.as_ref().unwrap().store();
        for session_id in sessions.keys() {
            let session = store.get_inbound_group_session(room_id, session_id).await.unwrap();
            assert!(session.is_none(), "nothing is stored from a changed backup");
        }
    }
}

/// Changed for Dirac: answers the backup's version 6 as [`mock_version_6`]
/// does, except the checks numbered in `refused` (from 1), which get a 503.
struct RefusedChecks {
    refused: Vec<usize>,
    seen: Arc<std::sync::atomic::AtomicUsize>,
}

impl wiremock::Respond for RefusedChecks {
    fn respond(&self, _: &wiremock::Request) -> ResponseTemplate {
        let check = self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if self.refused.contains(&check) {
            ResponseTemplate::new(503)
                .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "down for the test" }))
        } else {
            ResponseTemplate::new(200).set_body_json(json!({
                "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                "auth_data": auth_data_6(),
                "count": 1,
                "etag": "1",
                "version": "6"
            }))
        }
    }
}

/// Changed for Dirac: serves version 6 refusing the checks in `refused`, and
/// counts the checks.
async fn mock_version_6_refusing(
    server: &wiremock::MockServer,
    refused: Vec<usize>,
) -> Arc<std::sync::atomic::AtomicUsize> {
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/version/6$"))
        .respond_with(RefusedChecks { refused, seen: seen.clone() })
        .mount(server)
        .await;
    seen
}

/// Changed for Dirac: a check of the version that the homeserver fails to
/// answer once, after the download, in the middle or at the end, is asked
/// again: the restore goes on and takes every key, where it used to end and
/// start again from the beginning.
#[async_test]
async fn test_restore_asks_again_when_a_check_fails_once() {
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    // Enough keys for a check in the middle: one after the download, one
    // after 25 batches of 200, one at the end.
    let mut sessions = None;
    for refused in [1, 2, 3] {
        let (client, server) = client_holding_the_backup_key().await;
        let sessions = match &sessions {
            Some(sessions) => sessions,
            None => sessions.insert(backup_sessions(&client, room_id, 5_050).await),
        };
        mock_backup_keys(&server, room_id, sessions).await;
        let checks = mock_version_6_refusing(&server, vec![refused]).await;

        let restore = client
            .encryption()
            .backups()
            .restore_current(RestorePolicy::MatchingKey, |_, _| {})
            .await
            .unwrap_or_else(|error| panic!("check {refused} refused once: {error:?}"));
        assert_eq!(restore.imported, 5_050, "check {refused} refused once");
        assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 4, "check {refused}");
    }
}

/// Changed for Dirac: a homeserver that cannot answer the last check, after
/// every key was stored, leaves the restore over; one that cannot answer the
/// check before anything is stored ends it, as before.
#[async_test]
async fn test_restore_is_over_when_only_its_last_check_goes_unanswered() {
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");

    let (client, server) = client_holding_the_backup_key().await;
    let sessions = backup_sessions(&client, room_id, 3).await;
    mock_backup_keys(&server, room_id, &sessions).await;
    // The first check passes, every later one fails.
    mock_version_6_refusing(&server, (2..20).collect()).await;
    let restore = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |_, _| {})
        .await
        .expect("every key stored");
    assert_eq!(restore.imported, 3);

    let (client, server) = client_holding_the_backup_key().await;
    mock_backup_keys(&server, room_id, &sessions).await;
    mock_version_6_refusing(&server, (1..20).collect()).await;
    let stopped =
        client.encryption().backups().restore_current(RestorePolicy::MatchingKey, |_, _| {}).await;
    assert_matches!(stopped, Err(RestoreError::Sdk(_)));
    let olm = client.olm_machine_for_testing().await;
    let store = olm.as_ref().unwrap().store();
    for session_id in sessions.keys() {
        let session = store.get_inbound_group_session(room_id, session_id).await.unwrap();
        assert!(session.is_none(), "nothing is stored before the first check passes");
    }
}

/// Changed for Dirac: three rooms of a backup the client holds the key of,
/// 5,050 room keys in all, as the homeserver lists them.
async fn three_backed_up_rooms(client: &Client) -> Vec<(&'static RoomId, BackedUpSessions)> {
    let first = room_id!("!a-first:morpheus.localhost");
    let second = room_id!("!b-second:morpheus.localhost");
    let third = room_id!("!c-third:morpheus.localhost");
    vec![
        (first, backup_sessions(client, first, 2_000).await),
        (second, backup_sessions(client, second, 2_000).await),
        (third, backup_sessions(client, third, 1_050).await),
    ]
}

type BackedUpSessions = serde_json::Map<String, Value>;

/// Changed for Dirac: the answer that lists `rooms` as a backup's room keys,
/// in the order given.
fn backup_answer(rooms: &[(&RoomId, BackedUpSessions)]) -> ResponseTemplate {
    // Written by hand: a room may be listed twice.
    let rooms: Vec<String> = rooms
        .iter()
        .map(|(room_id, sessions)| {
            format!("{}:{}", json!(room_id), json!({ "sessions": sessions }))
        })
        .collect();
    ResponseTemplate::new(200)
        .set_body_raw(format!("{{\"rooms\":{{{}}}}}", rooms.join(",")), "application/json")
}

/// Changed for Dirac: serves `rooms` to one restore, which stops at its
/// check after 25 batches, 5,000 room keys: the backup changed.
async fn restore_that_stops_after_5000(
    client: &Client,
    server: &wiremock::MockServer,
    rooms: &[(&RoomId, BackedUpSessions)],
) {
    let version_6 = |auth_data: Value| {
        ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": auth_data,
            "count": 1,
            "etag": "1",
            "version": "6"
        }))
    };
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(rooms))
        .up_to_n_times(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/version/6$"))
        .respond_with(version_6(auth_data_6()))
        .up_to_n_times(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/version/6$"))
        .respond_with(version_6(
            json!({ "public_key": "hdx5rSn94rBuvJI5cwnhKAVmFyZgfJjk7vwEBD6mIHc", "signatures": { "@other:localhost": {} } }),
        ))
        .up_to_n_times(1)
        .mount(server)
        .await;
    let stopped =
        client.encryption().backups().restore_current(RestorePolicy::MatchingKey, |_, _| {}).await;
    assert_matches!(stopped, Err(RestoreError::Changed));
}

/// Changed for Dirac: gives the room key `at` of `sessions` the data of
/// another one: an entry nobody can turn into its session, which fails a
/// restore that reads it and changes nothing for one that passes it over.
fn make_unreadable(sessions: &mut BackedUpSessions, at: usize) {
    let other = sessions.values().nth(at + 1).unwrap().clone();
    *sessions.values_mut().nth(at).unwrap() = other;
}

/// Changed for Dirac: what an interrupted restore recorded of its progress,
/// rewritten by `change`.
async fn change_restore_progress(client: &Client, change: impl FnOnce(&mut Value)) {
    const RESTORE_PROGRESS: &str = "dirac.restore_progress";
    let olm_machine = client.olm_machine_for_testing().await;
    let store = olm_machine.as_ref().unwrap().store();
    let record = store.get_custom_value(RESTORE_PROGRESS).await.unwrap().unwrap();
    let mut record: Value = serde_json::from_slice(&record).unwrap();
    change(&mut record);
    store.set_custom_value(RESTORE_PROGRESS, serde_json::to_vec(&record).unwrap()).await.unwrap();
}

/// Changed for Dirac: a restore that stopped before its end goes on where it
/// was: the room keys it stored are not read again, those of the rooms it
/// went through and those of the room it was in, the next run of the same
/// backup counts them as on this device, and a restore that ends leaves
/// nothing for the next one to pass over.
#[async_test]
async fn test_a_restore_that_stopped_goes_on_where_it_was() {
    let (client, server) = client_holding_the_backup_key().await;
    let rooms = three_backed_up_rooms(&client).await;

    // The first run stores the first two rooms and 1,000 room keys of the
    // third.
    restore_that_stops_after_5000(&client, &server, &rooms).await;

    // The next run is served two entries nobody can read where the first
    // one stored: in a room it went through and in the room it was in.
    // Passed over unread, they fail nothing.
    let mut changed = rooms.clone();
    make_unreadable(&mut changed[0].1, 7);
    make_unreadable(&mut changed[2].1, 7);
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(&changed))
        .mount(&server)
        .await;
    mock_version_6(&server, auth_data_6()).await;
    let seen = std::sync::Mutex::new(Vec::new());
    let resumed = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |done, total| {
            seen.lock().unwrap().push((done, total))
        })
        .await
        .unwrap();
    assert_eq!(
        resumed,
        BackupRestore {
            version: "6".to_owned(),
            total: 5_050,
            imported: 50,
            skipped: 5_000,
            failed: 0
        }
    );
    // Its progress starts where the first run stopped, not at the beginning.
    let seen = seen.into_inner().unwrap();
    let first = seen.iter().map(|(done, _)| *done).find(|done| *done > 0).unwrap();
    assert!(first >= 5_000, "the progress went on at {first}");

    // Over, nothing is passed over any more: both unreadable entries are
    // read.
    let again = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |_, _| {})
        .await
        .unwrap();
    assert_eq!(
        again,
        BackupRestore {
            version: "6".to_owned(),
            total: 5_050,
            imported: 0,
            skipped: 5_048,
            failed: 2
        }
    );
}

/// Changed for Dirac: a restore that stopped long ago does not go on where
/// it was: the backup is read from its start, so that what was added to the
/// rooms it went through since is taken in. Nor does one of another backup
/// or made with another key.
#[async_test]
async fn test_a_restore_that_stopped_long_ago_starts_again() {
    let hours = |hours: u64| hours * 60 * 60 * 1000;
    let changes: [(&str, Box<dyn Fn(&mut Value)>); 4] = [
        (
            "a day old",
            Box::new(move |record| {
                record["started"] = (record["started"].as_u64().unwrap() - hours(25)).into();
            }),
        ),
        (
            "from a clock ahead of this one",
            Box::new(move |record| {
                record["started"] = (record["started"].as_u64().unwrap() + hours(1)).into();
            }),
        ),
        ("of another version", Box::new(|record| record["version"] = "5".into())),
        ("of another key", Box::new(|record| record["public_key"] = "other".into())),
    ];
    for (what, change) in changes {
        let (client, server) = client_holding_the_backup_key().await;
        let rooms = three_backed_up_rooms(&client).await;
        restore_that_stops_after_5000(&client, &server, &rooms).await;
        change_restore_progress(&client, change).await;

        // An entry where the first run stored that nobody can read: this
        // time it is read.
        let mut changed = rooms.clone();
        make_unreadable(&mut changed[0].1, 7);
        Mock::given(method("GET"))
            .and(path_regex(r"room_keys/keys$"))
            .respond_with(backup_answer(&changed))
            .mount(&server)
            .await;
        mock_version_6(&server, auth_data_6()).await;
        let restored = client
            .encryption()
            .backups()
            .restore_current(RestorePolicy::MatchingKey, |_, _| {})
            .await
            .unwrap();
        assert_eq!(
            restored,
            BackupRestore {
                version: "6".to_owned(),
                total: 5_050,
                imported: 50,
                skipped: 4_999,
                failed: 1
            },
            "after a record {what}"
        );
    }
}

/// Changed for Dirac: an answer that lists a room a second time has the
/// second listing read, whatever an earlier run stored of the room: only
/// what that run went through is passed over.
#[async_test]
async fn test_a_room_listed_twice_is_read_the_second_time() {
    let (client, server) = client_holding_the_backup_key().await;
    let rooms = three_backed_up_rooms(&client).await;
    restore_that_stops_after_5000(&client, &server, &rooms).await;

    // The next answer lists the first room again at its end, with room keys
    // the first run never saw.
    let more = backup_sessions(&client, rooms[0].0, 30).await;
    let mut listed_twice = rooms.clone();
    listed_twice.push((rooms[0].0, more));
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(&listed_twice))
        .mount(&server)
        .await;
    mock_version_6(&server, auth_data_6()).await;
    let resumed = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |_, _| {})
        .await
        .unwrap();
    assert_eq!(
        resumed,
        BackupRestore {
            version: "6".to_owned(),
            total: 5_080,
            imported: 80,
            skipped: 5_000,
            failed: 0
        }
    );
}

/// Changed for Dirac: a room a restore stored to the end before it stopped
/// is read again when it goes on if the homeserver lists another number of
/// its room keys now: one added since is taken in by the restore.
#[async_test]
async fn test_a_restore_that_goes_on_reads_a_stored_room_that_changed() {
    let (client, server) = client_holding_the_backup_key().await;
    let rooms = three_backed_up_rooms(&client).await;
    restore_that_stops_after_5000(&client, &server, &rooms).await;

    let mut grown = rooms.clone();
    let added = backup_sessions(&client, grown[0].0, 20).await;
    grown[0].1.extend(added.clone());
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(&grown))
        .mount(&server)
        .await;
    mock_version_6(&server, auth_data_6()).await;
    let resumed = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |_, _| {})
        .await
        .unwrap();
    assert_eq!(
        resumed,
        BackupRestore {
            version: "6".to_owned(),
            total: 5_070,
            imported: 70,
            skipped: 5_000,
            failed: 0
        }
    );
    let olm = client.olm_machine_for_testing().await;
    let store = olm.as_ref().unwrap().store();
    for session_id in added.keys() {
        assert!(store.get_inbound_group_session(rooms[0].0, session_id).await.unwrap().is_some());
    }
}

/// Changed for Dirac: a room key of `room_id` encrypted for the backup the
/// client holds the key of, as a copy from message 2 on and a better one from
/// message 0 on: its session ID and both entries.
async fn backup_copies(client: &Client, room_id: &RoomId) -> (String, Value, Value) {
    let key = client.encryption().backups().decryption_key().await.unwrap().unwrap();
    let backup_key = key.megolm_v1_public_key();
    let signing_key = Ed25519SecretKey::new().public_key();
    let sender_keys = IdentityKeys {
        ed25519: signing_key,
        curve25519: Curve25519PublicKey::from(&Curve25519SecretKey::new()),
    };
    let outbound = OutboundGroupSession::new(
        owned_device_id!("KIUVQQSDTM"),
        Arc::new(sender_keys),
        room_id,
        matrix_sdk_base::crypto::EncryptionSettings::default(),
    )
    .unwrap();
    let early =
        inbound_session_from_outbound_session(signing_key, room_id, &outbound).await.unwrap();
    let late = InboundGroupSession::from_export(&early.export_at_index(2).await).unwrap();
    let late = serde_json::to_value(backup_key.encrypt(late).await.unwrap()).unwrap();
    let early = serde_json::to_value(backup_key.encrypt(early).await.unwrap()).unwrap();
    (outbound.session_id().to_owned(), late, early)
}

/// Changed for Dirac: a better copy of a room key, uploaded to the backup
/// after a restore stopped, is taken in when it goes on: in a room it stored
/// to the end, whose number of keys did not change, and in the room it was
/// in, among the keys it had stored there.
#[async_test]
async fn test_a_restore_that_goes_on_takes_a_better_copy_uploaded_since() {
    let (client, server) = client_holding_the_backup_key().await;
    let mut rooms = three_backed_up_rooms(&client).await;
    let (in_first, late_first, early_first) = backup_copies(&client, rooms[0].0).await;
    rooms[0].1.insert(in_first.clone(), late_first);
    // One the first run stores before it stops in the third room: among the
    // first 999 of its keys as listed.
    let (in_third, late_third, early_third) = loop {
        let (id, late, early) = backup_copies(&client, rooms[2].0).await;
        if rooms[2].1.keys().filter(|other| **other < id).count() < 900 {
            break (id, late, early);
        }
    };
    rooms[2].1.insert(in_third.clone(), late_third);
    restore_that_stops_after_5000(&client, &server, &rooms).await;
    let index_of = |room: &'static RoomId, session_id: String| {
        let client = client.clone();
        async move {
            let olm = client.olm_machine_for_testing().await;
            let store = olm.as_ref().unwrap().store();
            store
                .get_inbound_group_session(room, &session_id)
                .await
                .unwrap()
                .expect("the room key is stored")
                .first_known_index()
        }
    };
    assert_eq!(index_of(rooms[0].0, in_first.clone()).await, 2);
    assert_eq!(index_of(rooms[2].0, in_third.clone()).await, 2);

    // Better copies are uploaded meanwhile, the number of keys unchanged.
    let mut better = rooms.clone();
    better[0].1.insert(in_first.clone(), early_first);
    better[2].1.insert(in_third.clone(), early_third);
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(&better))
        .mount(&server)
        .await;
    mock_version_6(&server, auth_data_6()).await;
    client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |_, _| {})
        .await
        .unwrap();
    assert_eq!(index_of(rooms[0].0, in_first).await, 0, "the better copy in a stored room");
    assert_eq!(index_of(rooms[2].0, in_third).await, 0, "the better copy in the room it was in");
}

/// Changed for Dirac: a room one of whose room keys failed is not recorded as
/// stored: a restore that goes on reads it again, and counts the failure
/// again, instead of passing it over as if it were whole.
#[async_test]
async fn test_a_room_with_a_failed_key_is_read_again() {
    let (client, server) = client_holding_the_backup_key().await;
    let mut rooms = three_backed_up_rooms(&client).await;
    make_unreadable(&mut rooms[0].1, 7);
    restore_that_stops_after_5000(&client, &server, &rooms).await;

    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(&rooms))
        .mount(&server)
        .await;
    mock_version_6(&server, auth_data_6()).await;
    let resumed = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |_, _| {})
        .await
        .unwrap();
    assert_eq!(
        resumed,
        BackupRestore {
            version: "6".to_owned(),
            total: 5_050,
            imported: 50,
            skipped: 4_999,
            failed: 1
        }
    );
}

/// Changed for Dirac: room keys added to the room a restore was in when it
/// stopped are read when it goes on, among those it stored, in whatever
/// order the homeserver lists the rooms then.
#[async_test]
async fn test_a_restore_that_goes_on_reads_what_is_new_in_its_room() {
    let (client, server) = client_holding_the_backup_key().await;
    let rooms = three_backed_up_rooms(&client).await;
    restore_that_stops_after_5000(&client, &server, &rooms).await;

    // The room the first run was in comes first now, with 40 more room keys
    // among those it had, and a fourth room after it.
    let fourth = room_id!("!d-fourth:morpheus.localhost");
    let mut third = rooms[2].clone();
    third.1.extend(backup_sessions(&client, third.0, 40).await);
    let reordered = vec![
        third,
        (fourth, backup_sessions(&client, fourth, 25).await),
        rooms[0].clone(),
        rooms[1].clone(),
    ];
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(&reordered))
        .mount(&server)
        .await;
    mock_version_6(&server, auth_data_6()).await;
    let resumed = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |_, _| {})
        .await
        .unwrap();
    assert_eq!(
        resumed,
        BackupRestore {
            version: "6".to_owned(),
            total: 5_115,
            imported: 115,
            skipped: 5_000,
            failed: 0
        }
    );
}

/// Changed for Dirac: the rechecks of a trusted restore look at this device's
/// trust in the signer again: a backup whose only signer loses it while the
/// keys are stored stops the restore.
#[async_test]
async fn test_trusted_restore_stops_when_the_signer_loses_trust() {
    use matrix_sdk::test_utils::mocks::MatrixMockServer;
    use matrix_sdk_base::crypto::LocalTrust;

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    let other = server
        .set_up_new_device_for_encryption(
            &alice,
            owned_device_id!("ALICEOTHER").as_ref(),
            vec![&bob],
        )
        .await;
    server.mock_sync().ok_and_run(&alice, |_| {}).await;
    let alice_id = alice.user_id().unwrap().to_owned();
    let device = alice
        .encryption()
        .get_device(&alice_id, owned_device_id!("ALICEOTHER").as_ref())
        .await
        .unwrap()
        .expect("Alice knows her other device");
    device.set_local_trust(LocalTrust::Verified).await.unwrap();

    // A backup only the other device signed, whose key Alice holds.
    let decryption_key = BackupDecryptionKey::new();
    let mut info = decryption_key.to_backup_info();
    {
        let olm = other.olm_machine_for_testing().await;
        olm.as_ref().unwrap().backup_machine().sign_backup(&mut info).await.unwrap();
    }
    {
        let olm = alice.olm_machine_for_testing().await;
        let backup_machine = olm.as_ref().unwrap().backup_machine();
        backup_machine
            .save_decryption_key(Some(decryption_key), Some("6".to_owned()))
            .await
            .unwrap();
    }
    let mut version = serde_json::to_value(&info).unwrap();
    version["count"] = json!(450);
    version["etag"] = json!("1");
    version["version"] = json!("6");
    for path in [r"room_keys/version$", r"room_keys/version/6$"] {
        Mock::given(method("GET"))
            .and(path_regex(path))
            .respond_with(ResponseTemplate::new(200).set_body_json(version.clone()))
            .mount(server.server())
            .await;
    }
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let sessions = backup_sessions(&alice, room_id, 450).await;
    mock_backup_keys(server.server(), room_id, &sessions).await;

    // Once the first batch is stored, Alice stops trusting the signer.
    let mut stored = Box::pin(alice.encryption().backups().room_keys_for_room_stream(room_id));
    let revoking = spawn(async move {
        stored.next().await;
        device.set_local_trust(LocalTrust::Unset).await.unwrap();
    });
    let stopped =
        alice.encryption().backups().restore_current(RestorePolicy::Trusted, |_, _| {}).await;
    revoking.await.unwrap();
    assert_matches!(stopped, Err(RestoreError::Untrusted));
}

/// Changed for Dirac: a trusted restore whose signer loses this device's
/// trust while the last room keys are stored, and whose last check the
/// homeserver does not answer, is not over: whether the backup is still
/// trusted is looked at here, without the homeserver.
#[async_test]
async fn test_trusted_restore_stops_when_the_signer_loses_trust_and_the_last_check_goes_unanswered()
{
    use matrix_sdk::test_utils::mocks::MatrixMockServer;
    use matrix_sdk_base::crypto::LocalTrust;

    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    let other = server
        .set_up_new_device_for_encryption(
            &alice,
            owned_device_id!("ALICEOTHER").as_ref(),
            vec![&bob],
        )
        .await;
    server.mock_sync().ok_and_run(&alice, |_| {}).await;
    let alice_id = alice.user_id().unwrap().to_owned();
    let device = alice
        .encryption()
        .get_device(&alice_id, owned_device_id!("ALICEOTHER").as_ref())
        .await
        .unwrap()
        .expect("Alice knows her other device");
    device.set_local_trust(LocalTrust::Verified).await.unwrap();

    // A backup only the other device signed, whose key Alice holds.
    let decryption_key = BackupDecryptionKey::new();
    let mut info = decryption_key.to_backup_info();
    {
        let olm = other.olm_machine_for_testing().await;
        olm.as_ref().unwrap().backup_machine().sign_backup(&mut info).await.unwrap();
    }
    {
        let olm = alice.olm_machine_for_testing().await;
        let backup_machine = olm.as_ref().unwrap().backup_machine();
        backup_machine
            .save_decryption_key(Some(decryption_key), Some("6".to_owned()))
            .await
            .unwrap();
    }
    let mut version = serde_json::to_value(&info).unwrap();
    version["count"] = json!(150);
    version["etag"] = json!("1");
    version["version"] = json!("6");
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/version$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(version.clone()))
        .mount(server.server())
        .await;
    // The check after the download is answered, no later one.
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/version/6$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(version.clone()))
        .up_to_n_times(1)
        .mount(server.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/version/6$"))
        .respond_with(
            ResponseTemplate::new(503)
                .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "down for the test" })),
        )
        .mount(server.server())
        .await;
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let sessions = backup_sessions(&alice, room_id, 150).await;
    mock_backup_keys(server.server(), room_id, &sessions).await;

    // Once the only batch is stored, Alice stops trusting the signer.
    let mut stored = Box::pin(alice.encryption().backups().room_keys_for_room_stream(room_id));
    let revoking = spawn(async move {
        stored.next().await;
        device.set_local_trust(LocalTrust::Unset).await.unwrap();
    });
    let stopped =
        alice.encryption().backups().restore_current(RestorePolicy::Trusted, |_, _| {}).await;
    revoking.await.unwrap();
    assert_matches!(stopped, Err(RestoreError::Untrusted));
}

/// Changed for Dirac: serves version 6 of [`mock_query_key_backup`] as
/// holding `count` room keys, to the restore's first look and to its checks,
/// ahead of the mocks mounted before.
async fn mock_version_6_holding(server: &wiremock::MockServer, at_first: u64, at_checks: u64) {
    for (path, count) in [(r"room_keys/version$", at_first), (r"room_keys/version/6$", at_checks)] {
        Mock::given(method("GET"))
            .and(path_regex(path))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                "auth_data": auth_data_6(),
                "count": count,
                "etag": "1",
                "version": "6"
            })))
            .with_priority(1)
            .mount(server)
            .await;
    }
}

/// Changed for Dirac: an answer that is well formed but holds fewer room
/// keys than the homeserver says the backup holds is not the whole backup:
/// what it held is stored, and the restore fails, so that it is done again
/// and not recorded as over. Room keys added or counted anew while it ran
/// do not fail it.
#[async_test]
async fn test_restore_of_an_answer_with_fewer_keys_than_the_backup_holds_is_not_over() {
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let restore = |client: Client| async move {
        client.encryption().backups().restore_current(RestorePolicy::MatchingKey, |_, _| {}).await
    };

    // Three of five room keys, then none at all.
    let (client, server) = client_holding_the_backup_key().await;
    let sessions = backup_sessions(&client, room_id, 5).await;
    let three: BackedUpSessions =
        sessions.iter().take(3).map(|(id, data)| (id.clone(), data.clone())).collect();
    mock_version_6_holding(&server, 5, 5).await;
    {
        let _short = Mock::given(method("GET"))
            .and(path_regex(r"room_keys/keys$"))
            .respond_with(backup_answer(&[(room_id, three.clone())]))
            .mount_as_scoped(&server)
            .await;
        assert_matches!(
            restore(client.clone()).await,
            Err(RestoreError::Incomplete { read: 3, listed: 5 })
        );
    }
    {
        let olm = client.olm_machine_for_testing().await;
        let store = olm.as_ref().unwrap().store();
        for session_id in three.keys() {
            let session = store.get_inbound_group_session(room_id, session_id).await.unwrap();
            assert!(session.is_some(), "what the answer held is stored");
        }
    }
    {
        let _empty = Mock::given(method("GET"))
            .and(path_regex(r"room_keys/keys$"))
            .respond_with(backup_answer(&[]))
            .mount_as_scoped(&server)
            .await;
        assert_matches!(
            restore(client.clone()).await,
            Err(RestoreError::Incomplete { read: 0, listed: 5 })
        );
    }
    // The whole backup ends the restore: the three stored before are passed
    // over or found on the device.
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(&[(room_id, sessions.clone())]))
        .mount(&server)
        .await;
    let restored = restore(client).await.unwrap();
    assert_eq!((restored.total, restored.imported, restored.skipped), (5, 2, 3));

    // A count that grew while the room keys were fetched, or fell, says
    // nothing is missing from the answer.
    for (at_first, at_checks) in [(3, 5), (5, 3)] {
        let (client, server) = client_holding_the_backup_key().await;
        mock_version_6_holding(&server, at_first, at_checks).await;
        Mock::given(method("GET"))
            .and(path_regex(r"room_keys/keys$"))
            .respond_with(backup_answer(&[(room_id, three.clone())]))
            .mount(&server)
            .await;
        let restored = restore(client).await.unwrap();
        assert_eq!(restored.total, 3, "with {at_first} and then {at_checks} listed");
    }
}

/// Changed for Dirac: a backup that another device was still filling while it
/// was restored is read again, so that the restore is over only once every
/// room key it holds then is here; the progress does not start over.
#[async_test]
async fn test_restore_of_a_backup_that_grew_meanwhile_takes_what_is_new() {
    let first = room_id!("!a-first:morpheus.localhost");
    let second = room_id!("!b-second:morpheus.localhost");
    let (client, server) = client_holding_the_backup_key().await;
    let whole = [
        (first, backup_sessions(&client, first, 3).await),
        (second, backup_sessions(&client, second, 2).await),
    ];
    {
        let version_6 = |count: u64| {
            ResponseTemplate::new(200).set_body_json(json!({
                "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                "auth_data": auth_data_6(),
                "count": count,
                "etag": "1",
                "version": "6"
            }))
        };
        Mock::given(method("GET"))
            .and(path_regex(r"room_keys/version$"))
            .respond_with(version_6(3))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"room_keys/version(/6)?$"))
            .respond_with(version_6(5))
            .with_priority(2)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(&whole[..1]))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(&whole))
        .expect(1)
        .mount(&server)
        .await;

    let seen = std::sync::Mutex::new(Vec::new());
    let restored = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |done, _| seen.lock().unwrap().push(done))
        .await
        .unwrap();
    assert_eq!(
        restored,
        BackupRestore { version: "6".to_owned(), total: 5, imported: 5, skipped: 0, failed: 0 }
    );
    let seen = seen.into_inner().unwrap();
    assert!(seen.is_sorted(), "the progress only goes on: {seen:?}");
    assert_eq!(seen.last(), Some(&5));
    server.verify().await;
}

/// Changed for Dirac: the homeserver may take longer than the limit of other
/// requests to send the whole backup, which grows with the account.
#[async_test]
async fn test_restore_waits_for_a_homeserver_slow_to_send_the_backup() {
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let (client, server) = client_holding_the_backup_key().await;
    let sessions = backup_sessions(&client, room_id, 2).await;
    mock_version_6_holding(&server, 2, 2).await;
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(backup_answer(&[(room_id, sessions)]).set_delay(Duration::from_secs(32)))
        .expect(1)
        .mount(&server)
        .await;
    let restored =
        client.encryption().backups().restore_current(RestorePolicy::MatchingKey, |_, _| {}).await;
    assert_eq!(restored.unwrap().total, 2);
    server.verify().await;
}

/// Changed for Dirac: a version that changes while its keys are stored stops
/// the restore at the next check; what was stored stays.
#[async_test]
async fn test_restore_reports_a_change_while_storing() {
    let (client, server) = client_holding_the_backup_key().await;
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let sessions = backup_sessions(&client, room_id, 3).await;
    mock_backup_keys(&server, room_id, &sessions).await;
    // As checked once the keys arrived, then deleted before the end.
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/version/6$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": auth_data_6(),
            "count": 1,
            "etag": "1",
            "version": "6"
        })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/version/6$"))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(
                json!({ "errcode": "M_NOT_FOUND", "error": "Unknown backup version" }),
            ),
        )
        .with_priority(2)
        .mount(&server)
        .await;

    let stopped =
        client.encryption().backups().restore_current(RestorePolicy::MatchingKey, |_, _| {}).await;
    assert_matches!(stopped, Err(RestoreError::Changed));
    let olm = client.olm_machine_for_testing().await;
    let store = olm.as_ref().unwrap().store();
    for session_id in sessions.keys() {
        let session = store.get_inbound_group_session(room_id, session_id).await.unwrap();
        assert!(session.is_some(), "what was stored before the change stays");
    }
}

/// Changed for Dirac: an answer cut short fails the restore, and the keys of
/// the entries read before the cut are stored, for a later restore to skip.
#[async_test]
async fn test_restore_of_a_cut_answer_keeps_what_it_read() {
    let (client, server) = client_holding_the_backup_key().await;
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let sessions = backup_sessions(&client, room_id, 2).await;
    let body = serde_json::to_string(&json!({
        "rooms": { room_id.as_str(): { "sessions": sessions } }
    }))
    .unwrap();
    let cut = &body[..body.len() - 40];
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(cut.to_owned(), "application/json"))
        .mount(&server)
        .await;
    mock_version_6(&server, auth_data_6()).await;

    let failed =
        client.encryption().backups().restore_current(RestorePolicy::MatchingKey, |_, _| {}).await;
    assert_matches!(failed, Err(RestoreError::Malformed(_)));
    let olm = client.olm_machine_for_testing().await;
    let store = olm.as_ref().unwrap().store();
    let first = sessions.keys().next().unwrap();
    assert!(store.get_inbound_group_session(room_id, first).await.unwrap().is_some());
}

/// Changed for Dirac: keys stored after the backup in use was replaced are
/// not counted as backed up, so that they are uploaded to the new one; keys
/// stored before are reset with the rest when it is replaced.
#[async_test]
async fn test_keys_restored_across_a_backup_rotation_are_uploaded_again() {
    // SQLite, like the apps: it keeps one backed-up flag per key, whatever the
    // version.
    let dir = tempdir().unwrap();
    let (client, server) = client_holding_the_backup_key_in(Some(dir.path())).await;
    let room_id = room_id!("!DovneieKSTkdHKpIXy:morpheus.localhost");
    let sessions = backup_sessions(&client, room_id, 450).await;
    mock_backup_keys(&server, room_id, &sessions).await;
    mock_version_6(&server, auth_data_6()).await;

    // Once the first batch is stored, another backup replaces the one in
    // use, as when another device set one up.
    let mut stored = Box::pin(client.encryption().backups().room_keys_for_room_stream(room_id));
    let rotating = client.clone();
    let rotation = spawn(async move {
        stored.next().await;
        let olm = rotating.olm_machine_for_testing().await;
        let backup_machine = olm.as_ref().unwrap().backup_machine();
        backup_machine.disable_backup().await.unwrap();
        let other = BackupDecryptionKey::new().megolm_v1_public_key();
        other.set_version("7".to_owned());
        backup_machine.enable_backup_v1(other).await.unwrap();
    });
    client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |_, _| {})
        .await
        .unwrap();
    rotation.await.unwrap();

    let olm = client.olm_machine_for_testing().await;
    let counts = olm.as_ref().unwrap().backup_machine().room_key_counts().await.unwrap();
    assert_eq!(counts.total, 450);
    assert_eq!(counts.backed_up, 0, "every restored key waits to go to the new backup");
}

/// Changed for Dirac: not a test. Measures how long a restore of a large
/// backup keeps the other tasks of its thread waiting, at most, on one
/// thread as in the browser's worker, with the stores in SQLite. Run it
/// alone with `--ignored --nocapture`; the number of room keys is
/// `DIRAC_MEASURE_SESSIONS` (100000 if unset), over 100 rooms.
#[async_test]
#[ignore]
async fn test_measure_the_longest_wait_during_a_large_restore() {
    use std::time::Instant;

    let count: usize = std::env::var("DIRAC_MEASURE_SESSIONS")
        .ok()
        .and_then(|count| count.parse().ok())
        .unwrap_or(100_000);
    let dir = tempdir().unwrap();
    let (client, server) = client_holding_the_backup_key_in(Some(dir.path())).await;
    let made = Instant::now();
    let mut rooms = serde_json::Map::new();
    for room in 0..100 {
        let room_id =
            ruma::OwnedRoomId::try_from(format!("!measure{room}:morpheus.localhost")).unwrap();
        let sessions = backup_sessions(&client, &room_id, count / 100).await;
        rooms.insert(room_id.to_string(), json!({ "sessions": sessions }));
    }
    let body = serde_json::to_vec(&json!({ "rooms": rooms })).unwrap();
    eprintln!("MEASURE made {count} keys, {} bytes, in {:?}", body.len(), made.elapsed());
    drop(rooms);
    Mock::given(method("GET"))
        .and(path_regex(r"room_keys/keys$"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
        .mount(&server)
        .await;
    mock_version_6(&server, auth_data_6()).await;

    // The longest time between two turns of another task of the thread, and
    // when it ended.
    let started = Instant::now();
    let longest = Arc::new(std::sync::Mutex::new((Duration::ZERO, Duration::ZERO)));
    let ticker = {
        let longest = longest.clone();
        spawn(async move {
            let mut last = Instant::now();
            loop {
                tokio::task::yield_now().await;
                let now = Instant::now();
                let mut longest = longest.lock().unwrap();
                if now - last > longest.0 {
                    *longest = (now - last, now - started);
                }
                last = now;
            }
        })
    };
    let first_batch = std::sync::Mutex::new(None);
    let restore = client
        .encryption()
        .backups()
        .restore_current(RestorePolicy::MatchingKey, |_, _| {
            first_batch.lock().unwrap().get_or_insert_with(|| started.elapsed());
        })
        .await
        .unwrap();
    let took = started.elapsed();
    ticker.abort();
    let (longest, ended) = *longest.lock().unwrap();
    eprintln!(
        "MEASURE restored {restore:?} in {took:?}; longest wait of another task: {longest:?}, \
         ended {ended:?} after the start; the keys were there after {:?}",
        first_batch.into_inner().unwrap()
    );
}
