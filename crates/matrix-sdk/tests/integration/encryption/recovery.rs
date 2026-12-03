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

use std::{
    future::IntoFuture,
    sync::{Arc, Mutex},
};

use futures_util::StreamExt;
use matrix_sdk::{
    Client,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    encryption::{
        BackupDownloadStrategy, CrossSigningResetAuthType,
        backups::BackupState,
        recovery::{DisablePlan, EnableProgress, RecoveryError, RecoveryState},
    },
    test_utils::{
        client::mock_session_tokens, no_retry_test_client_with_server,
        test_client_builder_with_server,
    },
};
use matrix_sdk_base::SessionMeta;
use matrix_sdk_test::async_test;
use assert_matches::assert_matches;
use ruma::{UserId, events::secret::request::SecretName, owned_device_id, user_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use strass::assert_let;
use tokio::spawn;
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{body_json_schema, header, method, path, path_regex},
};

use crate::{encryption::mock_secret_store_with_backup_key, logged_in_client_with_server};

async fn test_client(user_id: &UserId) -> (Client, wiremock::MockServer) {
    let session = MatrixSession {
        meta: SessionMeta { user_id: user_id.into(), device_id: owned_device_id!("DEVICEID") },
        tokens: mock_session_tokens(),
    };

    let (builder, server) = test_client_builder_with_server().await;
    let client = builder
        .request_config(RequestConfig::new().disable_retry())
        .with_encryption_settings(matrix_sdk::encryption::EncryptionSettings {
            auto_enable_cross_signing: true,
            backup_download_strategy: BackupDownloadStrategy::Manual,
            auto_enable_backups: true,
        })
        .build()
        .await
        .unwrap();

    let _guard = Mock::given(method("GET"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(2)
        .named("m.secret_storage.default_key account data GET")
        .mount_as_scoped(&server)
        .await;

    let _guard = Mock::given(method("POST"))
        .and(path("_matrix/client/r0/keys/upload"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "one_time_key_counts": {
                "signed_curve25519": 50
            }
        })))
        .expect(1)
        .named("/keys/upload POST")
        .mount_as_scoped(&server)
        .await;

    let _guard = Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/keys/device_signing/upload"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .named("/keys/device_signing/upload POST")
        .mount_as_scoped(&server)
        .await;

    let _guard = Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/keys/signatures/upload"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "failures": {},
        })))
        .expect(1)
        .named("/keys/signatures/upload POST")
        .mount_as_scoped(&server)
        .await;

    client.restore_session(session).await.unwrap();
    client.encryption().wait_for_e2ee_initialization_tasks().await;
    client
        .encryption()
        .bootstrap_cross_signing(None)
        .await
        .expect("We should be able to bootstrap our cross-signing");
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Disabled);

    (client, server)
}

async fn mock_put_new_default_secret_storage_key(user_id: &UserId, server: &wiremock::MockServer) {
    let default_key_content = Arc::new(Mutex::new(None));

    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .and({
            let default_key_content = default_key_content.clone();
            move |request: &wiremock::Request| {
                let content: Value = request.body_json().expect("The body should be a JSON body");
                *default_key_content.lock().unwrap() = Some(content);

                true
            }
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1..)
        .named("m.secret_storage.default_key deletion")
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(move |_: &wiremock::Request| {
            let content = default_key_content.lock().unwrap().take().unwrap();
            ResponseTemplate::new(200).set_body_json(content)
        })
        .named("m.secret_storage.default_key account data GET")
        .mount(server)
        .await;
}

#[async_test]
async fn test_recovery_status_server_unavailable() {
    let (client, _) = logged_in_client_with_server().await;
    client.encryption().wait_for_e2ee_initialization_tasks().await;
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Unknown);
}

#[async_test]
async fn test_recovery_status_secret_storage_set_up() {
    const KEY_ID: &str = "yJWwBm2Ts8jHygTBslKpABFyykavhhfA";
    let user_id = user_id!("@example:morpheus.localhost");

    let session = MatrixSession {
        meta: SessionMeta { user_id: user_id.into(), device_id: owned_device_id!("DEVICEID") },
        tokens: mock_session_tokens(),
    };

    let (client, server) = no_retry_test_client_with_server().await;

    mock_secret_store_with_backup_key(user_id, KEY_ID, &server).await;

    client.restore_session(session).await.unwrap();
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    assert_eq!(client.encryption().recovery().state(), RecoveryState::Incomplete);

    server.verify().await;
}

#[async_test]
async fn test_recovery_status_secret_storage_not_set_up() {
    let user_id = user_id!("@example:morpheus.localhost");

    let session = MatrixSession {
        meta: SessionMeta { user_id: user_id.into(), device_id: owned_device_id!("DEVICEID") },
        tokens: mock_session_tokens(),
    };

    let (client, server) = no_retry_test_client_with_server().await;

    Mock::given(method("GET"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(1..)
        .mount(&server)
        .await;

    client.restore_session(session).await.unwrap();
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    assert_eq!(client.encryption().recovery().state(), RecoveryState::Disabled);

    server.verify().await;
}

async fn enable(
    user_id: &UserId,
    client: &Client,
    server: &wiremock::MockServer,
    wait_for_backups_to_upload: bool,
) {
    let recovery = client.encryption().recovery();

    let key_backup_content = Arc::new(Mutex::new(None));

    let _quard = Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.key_backup")))
        .and(header("authorization", "Bearer 1234"))
        .and({
            let key_backup_content = key_backup_content.clone();
            move |request: &wiremock::Request| {
                let content: Value = request.body_json().expect("The body should be a JSON body");

                *key_backup_content.lock().unwrap() = Some(content);

                true
            }
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount_as_scoped(server)
        .await;

    let backup_disabled_content = Arc::new(Mutex::new(None));

    let _quard = Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.org.matrix.custom.backup_disabled"
        )))
        .and(header("authorization", "Bearer 1234"))
        .and({
            let backup_disabled_content = backup_disabled_content.clone();
            move |request: &wiremock::Request| {
                let content: Value = request.body_json().expect("The body should be a JSON body");

                *backup_disabled_content.lock().unwrap() = Some(content);

                true
            }
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount_as_scoped(server)
        .await;

    let _guard = Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(1)
        .mount_as_scoped(server)
        .await;

    let _guard = Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "version": "1"})))
        .expect(1)
        .mount_as_scoped(server)
        .await;

    let _guard = Mock::given(method("PUT"))
        .and(path_regex(format!(
            r"_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.key.[A-Za-z0-9]"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount_as_scoped(server)
        .await;

    let _guard = Mock::given(method("GET"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(1)
        .mount_as_scoped(server)
        .await;

    let _guard = Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount_as_scoped(server)
        .await;

    let default_key_content = Arc::new(Mutex::new(None));

    let _guard = Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .and({
            let default_key_content = default_key_content.clone();
            move |request: &wiremock::Request| {
                let content: Value = request.body_json().expect("The body should be a JSON body");

                *default_key_content.lock().unwrap() = Some(content);

                true
            }
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount_as_scoped(server)
        .await;

    let _guard = Mock::given(method("GET"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(move |_: &wiremock::Request| {
            if let Some(content) = default_key_content.lock().unwrap().as_ref() {
                ResponseTemplate::new(200).set_body_json(content)
            } else {
                ResponseTemplate::new(404)
            }
        })
        .expect(2)
        .mount_as_scoped(server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.cross_signing.master")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(1..)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.cross_signing.self_signing",
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(1..)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.cross_signing.user_signing",
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(1..)
        .mount(server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.cross_signing.master")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1..)
        .mount(server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.cross_signing.self_signing",
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1..)
        .mount(server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.cross_signing.user_signing",
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1..)
        .mount(server)
        .await;

    let enable = if wait_for_backups_to_upload {
        recovery.enable().wait_for_backups_to_upload()
    } else {
        recovery.enable()
    };

    let mut progress_stream = enable.subscribe_to_progress();

    let task = spawn(async move {
        let mut counter = 0;

        while let Some(state) = progress_stream.next().await {
            let Ok(state) = state else { panic!("Error while waiting for the upload state") };

            match state {
                EnableProgress::Starting => {
                    assert_eq!(counter, 0, "The first state should be the starting state");
                    counter += 1;
                }

                EnableProgress::CreatingBackup => {
                    assert_eq!(counter, 1, "The second state should be the creating backup state");
                    counter += 1;
                }
                EnableProgress::CreatingRecoveryKey => {
                    assert_eq!(
                        counter, 2,
                        "The third state should be the creating recovery key state"
                    );
                    counter += 1;
                }
                EnableProgress::Done { .. } => {
                    assert_eq!(counter, 3, "The fifth state should be the done state");
                    counter += 1;
                }
                _ => panic!("No other states should be received"),
            }
        }

        assert_eq!(counter, 4, "We should have gone through 4 states, counter: {counter}");
    });

    enable.await.expect("We should be able to enable recovery");
    task.await.unwrap();

    server.verify().await
}

#[async_test]
async fn test_recovery_setup() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;

    enable(user_id, &client, &server, true).await;

    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Enabled);

    server.verify().await
}

#[async_test]
async fn test_recovery_setup_without_wait() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;

    enable(user_id, &client, &server, false).await;

    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Enabled);

    server.verify().await
}

#[async_test]
async fn test_backups_enabling() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;

    let recovery = client.encryption().recovery();

    assert_eq!(client.encryption().backups().state(), BackupState::Unknown);
    assert_eq!(recovery.state(), RecoveryState::Disabled);

    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.key_backup")))
        .and(header("authorization", "Bearer 1234"))
        .and(|request: &wiremock::Request| {
            #[derive(Deserialize)]
            struct Enabled {
                enabled: bool,
            }

            let content: Enabled = request.body_json().expect("The body should be a JSON body");

            assert!(content.enabled, "The backup support should be marked as enabled.");

            true
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.org.matrix.custom.backup_disabled"
        )))
        .and(header("authorization", "Bearer 1234"))
        .and(|request: &wiremock::Request| {
            #[derive(Deserialize)]
            struct Disabled {
                disabled: bool,
            }

            let content: Disabled = request.body_json().expect("The body should be a JSON body");

            assert!(!content.disabled, "The backup support should be marked as enabled.");

            true
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "version": "1"})))
        .expect(1)
        .mount(&server)
        .await;

    recovery.enable_backup().await.expect("We should be able to only enable backups");

    assert_eq!(recovery.state(), RecoveryState::Disabled);
    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);

    server.verify().await
}

/// Enabling recovery while the backup that is turned on after login is being
/// created must not create a second backup version: the recovery key would
/// then open one backup while the homeserver's latest is the other.
#[async_test]
async fn test_recovery_enabled_while_backups_are_being_enabled_creates_one_backup() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    let recovery = client.encryption().recovery();

    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "No current backup version"
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(format!(
            r"_matrix/client/r0/user/{user_id}/account_data/(m\.key_backup|m\.org\.matrix\.custom\.backup_disabled|m\.secret_storage\.key\..+|m\.megolm_backup\.v1|m\.cross_signing\..+)"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            r"_matrix/client/r0/user/{user_id}/account_data/(m\.megolm_backup\.v1|m\.cross_signing\..+)"
        )))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .mount(&server)
        .await;

    let default_key_content = Arc::new(Mutex::new(None));
    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and({
            let default_key_content = default_key_content.clone();
            move |request: &wiremock::Request| {
                *default_key_content.lock().unwrap() = Some(request.body_json::<Value>().unwrap());
                true
            }
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .respond_with(move |_: &wiremock::Request| match &*default_key_content.lock().unwrap() {
            Some(content) => ResponseTemplate::new(200).set_body_json(content),
            None => ResponseTemplate::new(404).set_body_json(json!({
                "errcode": "M_NOT_FOUND",
                "error": "Account data not found"
            })),
        })
        .mount(&server)
        .await;

    // The homeserver takes its time to create the backup, so that both
    // callers have looked for one before the first is created.
    Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/room_keys/version"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "version": "1" }))
                .set_delay(std::time::Duration::from_millis(300)),
        )
        .expect(1)
        .named("room_keys/version POST")
        .mount(&server)
        .await;

    let (enabled, backup) = tokio::join!(recovery.enable().into_future(), recovery.enable_backup());

    enabled.expect("We should be able to enable recovery");
    // Whichever caller came second found the backup the first one created.
    assert!(
        matches!(
            backup,
            Ok(()) | Err(RecoveryError::BackupExistsOnServer)
        ),
        "{backup:?}"
    );
    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert_eq!(recovery.state(), RecoveryState::Enabled);

    server.verify().await
}

#[async_test]
async fn test_backups_enabling_already_enabled() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;

    let recovery = client.encryption().recovery();

    assert_eq!(recovery.state(), RecoveryState::Disabled);
    assert_eq!(client.encryption().backups().state(), BackupState::Unknown);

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
        .expect(1)
        .mount(&server)
        .await;

    recovery
        .enable_backup()
        .await
        .expect_err("We should throw an error if a backup already exists on the server");

    assert_eq!(client.encryption().backups().state(), BackupState::Unknown);
}

#[async_test]
async fn test_recovery_disabling() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;

    enable(user_id, &client, &server, true).await;

    let recovery = client.encryption().recovery();
    assert_eq!(recovery.state(), RecoveryState::Enabled);
    // Changed for Dirac: the server's current backup is the one this device
    // uses.
    mock_current_backup(&client, &server, "1").await;

    Mock::given(method("DELETE"))
        .and(path("_matrix/client/r0/room_keys/version/1"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    let default_key_content = Arc::new(Mutex::new(None));

    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .and({
            let default_key_content = default_key_content.clone();
            move |request: &wiremock::Request| {
                let content: Value = request.body_json().expect("The body should be a JSON body");

                assert_eq!(
                    content,
                    json!({}),
                    "We should have put the default key to an empty JSON content"
                );
                *default_key_content.lock().unwrap() = Some(content);

                true
            }
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .named("m.secret_storage.default_key deletion")
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.key_backup")))
        .and(header("authorization", "Bearer 1234"))
        .and(|request: &wiremock::Request| {
            #[derive(Deserialize)]
            struct Enabled {
                enabled: bool,
            }

            let content: Enabled = request.body_json().expect("The body should be a JSON body");

            assert!(!content.enabled, "The backup support should be marked as disabled.");

            true
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.org.matrix.custom.backup_disabled"
        )))
        .and(header("authorization", "Bearer 1234"))
        .and(|request: &wiremock::Request| {
            #[derive(Deserialize)]
            struct Disabled {
                disabled: bool,
            }

            let content: Disabled = request.body_json().expect("The body should be a JSON body");

            assert!(content.disabled, "The backup support should be marked as disabled.");

            true
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(move |_: &wiremock::Request| {
            if let Some(content) = default_key_content.lock().unwrap().as_ref() {
                ResponseTemplate::new(200).set_body_json(content)
            } else {
                // Changed for Dirac: the key the turn off records, and
                // turns off.
                ResponseTemplate::new(200).set_body_json(json!({ "key": "KEYID" }))
            }
        })
        // Changed for Dirac: read again before every write of the turn off.
        .expect(1..)
        .named("m.secret_storage.default_key account data GET")
        .mount(&server)
        .await;

    // Changed for Dirac: the turn off empties the description of the key it
    // turns off, and the secrets that key alone holds.
    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.key.KEYID"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            r"_matrix/client/r0/user/{user_id}/account_data/{}$",
            r"m\.(cross_signing\..+|megolm_backup\.v1)"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "encrypted": { "KEYID": { "iv": "a", "ciphertext": "b", "mac": "c" } }
        })))
        .with_priority(1)
        .expect(4)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1..)
        .mount(&server)
        .await;

    recovery.disable().await.expect("We should be able to disable recovery again.");
    assert_eq!(client.encryption().backups().state(), BackupState::Unknown);
    assert_eq!(recovery.state(), RecoveryState::Disabled);

    server.verify().await
}

// Changed for Dirac: turning recovery off works on an account whose key
// backup is off, where this device has never had a backup.
#[async_test]
async fn test_recovery_disabling_without_a_backup() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    assert!(!client.encryption().backups().are_enabled().await);

    let written = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    Mock::given(method("PUT"))
        .and(path_regex(format!(r"_matrix/client/r0/user/{user_id}/account_data/.*")))
        .and(header("authorization", "Bearer 1234"))
        .and({
            let written = written.clone();
            move |request: &wiremock::Request| {
                let event_type = request.url.path().rsplit('/').next().unwrap().to_owned();
                let content: Value = request.body_json().expect("The body should be a JSON body");
                written.lock().unwrap().push((event_type, content));
                true
            }
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(r"_matrix/client/r0/user/{user_id}/account_data/.*")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .named("no backup to delete")
        .mount(&server)
        .await;
    mock_no_backup(&server).await;

    client
        .encryption()
        .recovery()
        .disable()
        .await
        .expect("Recovery without a backup should be turned off as well");

    let written = written.lock().unwrap().clone();
    let content_of = |event_type: &str| {
        written.iter().rev().find(|(t, _)| t == event_type).map(|(_, content)| content.clone())
    };
    assert_eq!(content_of("m.secret_storage.default_key"), Some(json!({})));
    assert_eq!(content_of("m.key_backup"), Some(json!({ "enabled": false })));
    assert_eq!(
        content_of("m.org.matrix.custom.backup_disabled"),
        Some(json!({ "disabled": true }))
    );
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Disabled);

    server.verify().await
}

#[async_test]
async fn test_reset_recovery_key() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;

    enable(user_id, &client, &server, true).await;

    let recovery = client.encryption().recovery();
    assert_eq!(recovery.state(), RecoveryState::Enabled);

    Mock::given(method("PUT"))
        .and(path_regex(format!(
            r"_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.key.[A-Za-z0-9]"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    mock_put_new_default_secret_storage_key(user_id, &server).await;

    recovery.reset_key().await.expect("We should be able to reset our recovery key");

    server.verify().await
}

// `ruma::events::secret_storage::key::SecretStorageKeEventContent`, but
// `passphrase` is required, to ensure that the key uploaded has a passphrase
// defined
#[derive(Deserialize, Serialize)]
struct SecretStorageKeyWithPassphrase {
    name: Option<String>,
    algorithm: String,
    passphrase: ruma::events::secret_storage::key::PassPhrase,
}

#[async_test]
async fn test_reset_recovery_key_with_passphrase() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;

    enable(user_id, &client, &server, true).await;

    let recovery = client.encryption().recovery();
    assert_eq!(recovery.state(), RecoveryState::Enabled);

    Mock::given(method("PUT"))
        .and(path_regex(format!(
            r"_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.key.[A-Za-z0-9]"
        )))
        .and(body_json_schema::<SecretStorageKeyWithPassphrase>)
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    mock_put_new_default_secret_storage_key(user_id, &server).await;

    recovery
        .reset_key()
        .with_passphrase("passphrase")
        .await
        .expect("We should be able to reset our recovery key");

    server.verify().await;
}

#[async_test]
async fn test_reset_recovery_key_with_key() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;

    enable(user_id, &client, &server, true).await;

    let recovery = client.encryption().recovery();
    assert_eq!(recovery.state(), RecoveryState::Enabled);

    Mock::given(method("PUT"))
        .and(path_regex(format!(
            r"_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.key.[A-Za-z0-9]"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "Account data not found"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    mock_put_new_default_secret_storage_key(user_id, &server).await;

    let key = matrix_sdk_base::crypto::secret_storage::SecretStorageKey::new();
    let key_from_reset = recovery
        .reset_key()
        .with_key(&key)
        .await
        .expect("We should be able to reset our recovery key");

    assert_eq!(key.to_base58(), key_from_reset);

    server.verify().await;
}

#[async_test]
async fn test_recover_and_reset() {
    let user_id = user_id!("@example:morpheus.localhost");
    const SECRET_STORE_KEY: &str = "mypassphrase";
    const KEY_ID: &str = "yJWwBm2Ts8jHygTBslKpABFyykavhhfA";

    let session = MatrixSession {
        meta: SessionMeta { user_id: user_id.into(), device_id: owned_device_id!("DEVICEID") },
        tokens: mock_session_tokens(),
    };

    let (client, server) = no_retry_test_client_with_server().await;

    mock_secret_store_with_backup_key(user_id, KEY_ID, &server).await;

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
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path_regex(format!(
            r"_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.key.[A-Za-z0-9]"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    mock_put_new_default_secret_storage_key(user_id, &server).await;

    client.restore_session(session).await.unwrap();
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    let recovery = client.encryption().recovery();

    assert_eq!(recovery.state(), RecoveryState::Incomplete);

    recovery
        .recover_and_reset(SECRET_STORE_KEY)
        .await
        .expect("We should be able to recover our secrets and reset the secret storage key");

    server.verify().await
}

#[async_test]
async fn test_recover_and_reset_with_passphrase() {
    let user_id = user_id!("@example:morpheus.localhost");
    const SECRET_STORE_KEY: &str = "mypassphrase";
    const KEY_ID: &str = "yJWwBm2Ts8jHygTBslKpABFyykavhhfA";

    let session = MatrixSession {
        meta: SessionMeta { user_id: user_id.into(), device_id: owned_device_id!("DEVICEID") },
        tokens: mock_session_tokens(),
    };

    let (client, server) = no_retry_test_client_with_server().await;

    mock_secret_store_with_backup_key(user_id, KEY_ID, &server).await;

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
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path_regex(format!(
            r"_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.key.[A-Za-z0-9]"
        )))
        .and(header("authorization", "Bearer 1234"))
        .and(body_json_schema::<SecretStorageKeyWithPassphrase>)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    mock_put_new_default_secret_storage_key(user_id, &server).await;

    client.restore_session(session).await.unwrap();
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    let recovery = client.encryption().recovery();

    assert_eq!(recovery.state(), RecoveryState::Incomplete);

    recovery
        .recover_and_reset(SECRET_STORE_KEY)
        .with_passphrase("passphrase")
        .await
        .expect("We should be able to recover our secrets and reset the secret storage key");

    server.verify().await
}

#[async_test]
async fn test_recover_and_reset_with_key() {
    let user_id = user_id!("@example:morpheus.localhost");
    const SECRET_STORE_KEY: &str = "mypassphrase";
    const KEY_ID: &str = "yJWwBm2Ts8jHygTBslKpABFyykavhhfA";

    let session = MatrixSession {
        meta: SessionMeta { user_id: user_id.into(), device_id: owned_device_id!("DEVICEID") },
        tokens: mock_session_tokens(),
    };

    let (client, server) = no_retry_test_client_with_server().await;

    mock_secret_store_with_backup_key(user_id, KEY_ID, &server).await;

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
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path_regex(format!(
            r"_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.key.[A-Za-z0-9]"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.megolm_backup.v1")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    mock_put_new_default_secret_storage_key(user_id, &server).await;

    client.restore_session(session).await.unwrap();
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    let recovery = client.encryption().recovery();

    assert_eq!(recovery.state(), RecoveryState::Incomplete);

    let key = matrix_sdk_base::crypto::secret_storage::SecretStorageKey::new();
    let key_from_reset = recovery
        .recover_and_reset(SECRET_STORE_KEY)
        .with_key(&key)
        .await
        .expect("We should be able to recover our secrets and reset the secret storage key");

    assert_eq!(key.to_base58(), key_from_reset);

    server.verify().await
}

#[async_test]
async fn test_reset_identity() {
    let user_id = user_id!("@example:morpheus.localhost");
    let backup_count = 4;
    let (client, server) = test_client(user_id).await;

    enable(user_id, &client, &server, true).await;

    // At this point both backups and recovery should be enabled
    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Enabled);

    let backups_remaining = Arc::new(Mutex::new(backup_count));

    // Disabling backups
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with({
            let backups_remaining = backups_remaining.clone();
            move |_: &wiremock::Request| {
                if *backups_remaining.lock().unwrap() == 0 {
                    ResponseTemplate::new(404).set_body_json(json!({
                        "errcode": "M_NOT_FOUND",
                        "error": "No current backup version"
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                        "auth_data": {
                            "public_key": "hdx5rSn94rBuvJI5cwnhKAVmFyZgfJjk7vwEBD6mIHc",
                            "signatures": {}
                        },
                        "count": 1,
                        "etag": "1",
                        "version": "1"
                    }))
                }
            }
        })
        .expect(backup_count + 3)
        .named("room_keys/version GET")
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("_matrix/client/r0/room_keys/version/1"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with({
            let did_delete_backup = backups_remaining.clone();
            move |_: &wiremock::Request| {
                *did_delete_backup.lock().unwrap() -= 1;
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        })
        .expect(backup_count)
        .mount(&server)
        .await;

    // Disabling recovery
    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .named("m.secret_storage.default_key PUT")
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .named("m.secret_storage.default_key account data GET")
        .mount(&server)
        .await;

    // Resetting cross-signing keys
    let reset_handle = {
        let _guard = Mock::given(method("POST"))
            .and(path("/_matrix/client/unstable/keys/device_signing/upload"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "flows": [
                    {
                        "stages": [
                            "m.login.password"
                        ]
                    }
                ],
                "params": {},
                "session": "oFIJVvtEOCKmRUTYKTYIIPHL"
            })))
            .expect(1)
            .named("Initial cross-signing upload attempt")
            .mount_as_scoped(&server)
            .await;

        client
            .encryption()
            .recovery()
            .reset_identity()
            .await
            .unwrap()
            .expect("We should have received a reset handle")
    };

    Mock::given(method("POST"))
        .and(path("/_matrix/client/unstable/keys/device_signing/upload"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .named("Retrying to upload the cross-signing keys")
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/_matrix/client/unstable/keys/signatures/upload"))
        .respond_with(move |_: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({}))
        })
        .named("Final signatures upload")
        .expect(1)
        .mount(&server)
        .await;

    // Re-enable backups
    Mock::given(method("PUT"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.key_backup")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .named("m.key_backup PUT")
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.org.matrix.custom.backup_disabled"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .named("m.org.matrix.custom.backup_disabled PUT")
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("_matrix/client/r0/user/{user_id}/account_data/m.key_backup")))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"type": "m.key_backup",
        "content": {
          "enabled": true
        }})))
        .expect(1)
        .named("m.key_backup GET")
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/room_keys/version"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "version": "1" })))
        .expect(1)
        .named("room_keys/version POST")
        .mount(&server)
        .await;

    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());

    reset_handle
        .reset(
            uiaa_info.as_password_auth_data(user_id.to_owned().into(), "1234".to_owned()).unwrap(),
        )
        .await
        .expect("Failed retrieving identity reset handle");

    assert!(
        client.encryption().cross_signing_status().await.unwrap().is_complete(),
        "After the reset we have the cross-signing available.",
    );

    // After reset backups should get renabled but recovery needs setting up
    // again
    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Disabled);

    server.verify().await;
}

#[async_test]
async fn test_reset_identity_cancelled() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;

    enable(user_id, &client, &server, true).await;

    // At this point both backups and recovery should be enabled
    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Enabled);

    // Neither the backup nor secret storage may be touched if the
    // cross-signing reset doesn't get past the authentication step.
    Mock::given(method("DELETE"))
        .and(path("_matrix/client/r0/room_keys/version/1"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(0)
        .named("room_keys/version DELETE")
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!(
            "_matrix/client/r0/user/{user_id}/account_data/m.secret_storage.default_key"
        )))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(0)
        .named("m.secret_storage.default_key PUT")
        .mount(&server)
        .await;

    let _guard = Mock::given(method("POST"))
        .and(path("/_matrix/client/unstable/keys/device_signing/upload"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "flows": [
                {
                    "stages": [
                        "m.login.password"
                    ]
                }
            ],
            "params": {},
            "session": "oFIJVvtEOCKmRUTYKTYIIPHL"
        })))
        .expect(1)
        .named("Initial cross-signing upload attempt")
        .mount_as_scoped(&server)
        .await;

    let reset_handle = client
        .encryption()
        .recovery()
        .reset_identity()
        .await
        .unwrap()
        .expect("We should have received a reset handle");

    reset_handle.cancel().await;

    // Backups and recovery were left untouched by the cancelled reset.
    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Enabled);

    // Calling reset() after the cancellation must not delete them either,
    // since no new identity gets uploaded by the cancelled handle.
    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());
    reset_handle
        .reset(
            uiaa_info.as_password_auth_data(user_id.to_owned().into(), "1234".to_owned()).unwrap(),
        )
        .await
        .expect("Resetting after a cancellation should not return an error");

    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Enabled);

    server.verify().await;
}

/// Changed for Dirac: the account data of a test account, kept by the mock
/// homeserver, so that a test reads back what it wrote.
#[derive(Clone, Default)]
struct AccountData {
    events: Arc<Mutex<std::collections::HashMap<String, Value>>>,
    /// How many more writes of an event type are stored but answered with a
    /// server error, as if the answer was lost on the way back.
    lost_answers: Arc<Mutex<std::collections::HashMap<String, usize>>>,
    /// What another client writes once an event type is written.
    after_writes: Arc<Mutex<std::collections::HashMap<String, Writes>>>,
}

/// Changed for Dirac: account data events, by type, as another client writes
/// them.
type Writes = Vec<(String, Value)>;

impl AccountData {
    async fn mount(&self, user_id: &UserId, server: &wiremock::MockServer) {
        let prefix = format!("/_matrix/client/r0/user/{user_id}/account_data/");
        let events = self.events.clone();
        let get_prefix = prefix.clone();
        Mock::given(method("GET"))
            .and(path_regex(format!("^{prefix}.+$")))
            .respond_with(move |request: &wiremock::Request| {
                let event_type = request.url.path().trim_start_matches(&get_prefix).to_owned();
                match events.lock().unwrap().get(&event_type) {
                    Some(content) => ResponseTemplate::new(200).set_body_json(content),
                    None => ResponseTemplate::new(404).set_body_json(json!({
                        "errcode": "M_NOT_FOUND",
                        "error": "Account data not found"
                    })),
                }
            })
            .with_priority(1)
            .mount(server)
            .await;

        let events = self.events.clone();
        let lost_answers = self.lost_answers.clone();
        let after_writes = self.after_writes.clone();
        Mock::given(method("PUT"))
            .and(path_regex(format!("^{prefix}.+$")))
            .respond_with(move |request: &wiremock::Request| {
                let event_type = request.url.path().trim_start_matches(&prefix).to_owned();
                let content: Value = request.body_json().unwrap();
                let mut events = events.lock().unwrap();
                events.insert(event_type.clone(), content);
                if let Some(writes) = after_writes.lock().unwrap().remove(&event_type) {
                    events.extend(writes);
                }
                drop(events);
                let mut lost_answers = lost_answers.lock().unwrap();
                match lost_answers.get_mut(&event_type) {
                    Some(left) if *left > 0 => {
                        *left -= 1;
                        ResponseTemplate::new(500).set_body_json(json!({
                            "errcode": "M_UNKNOWN",
                            "error": "The answer was lost"
                        }))
                    }
                    _ => ResponseTemplate::new(200).set_body_json(json!({})),
                }
            })
            .with_priority(1)
            .mount(server)
            .await;
    }

    fn get(&self, event_type: &str) -> Option<Value> {
        self.events.lock().unwrap().get(event_type).cloned()
    }

    fn default_key(&self) -> String {
        self.get("m.secret_storage.default_key").unwrap()["key"].as_str().unwrap().to_owned()
    }

    /// The IDs of the keys the master key is stored under.
    fn master_key_copies(&self) -> Vec<String> {
        let mut copies: Vec<String> = self.get("m.cross_signing.master").unwrap()["encrypted"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        copies.sort();
        copies
    }

    fn lose_the_answer_to(&self, event_type: &str) {
        self.lost_answers.lock().unwrap().insert(event_type.to_owned(), 1);
    }

    /// Recovery under the key with the given ID: its description, the default
    /// key, and the cross-signing secrets stored under it.
    fn seed_recovery(&self, key_id: &str) {
        let copy = json!({ "encrypted": { key_id: { "iv": "a", "ciphertext": "b", "mac": "c" } } });
        let mut events = self.events.lock().unwrap();
        events.insert(
            format!("m.secret_storage.key.{key_id}"),
            json!({ "algorithm": "m.secret_storage.v1.aes-hmac-sha2" }),
        );
        events.insert("m.secret_storage.default_key".to_owned(), json!({ "key": key_id }));
        for secret in ["master", "self_signing", "user_signing"] {
            events.insert(format!("m.cross_signing.{secret}"), copy.clone());
        }
    }

    /// Once the given event type is written, another client writes the
    /// given events, as if both clients wrote at the same moment.
    fn on_write(&self, event_type: &str, writes: Vec<(&str, Value)>) {
        let writes = writes.into_iter().map(|(t, content)| (t.to_owned(), content)).collect();
        self.after_writes.lock().unwrap().insert(event_type.to_owned(), writes);
    }
}

/// Changed for Dirac: an account with recovery set up under a first key,
/// whose ID and recovery key it returns.
async fn recovery_with_a_first_key() -> (Client, wiremock::MockServer, AccountData, String, String)
{
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    let account_data = AccountData::default();
    account_data.mount(user_id, &server).await;
    mock_no_backup(&server).await;

    let store = client.encryption().secret_storage().create_secret_store().await.unwrap();
    let old_id = account_data.default_key();
    (client, server, account_data, old_id, store.secret_storage_key())
}

/// Changed for Dirac: the key in use keeps working while a new one is shown,
/// and stops once the new one is kept.
#[async_test]
async fn test_staged_recovery_key_replaces_the_old_one_only_once_kept() {
    let (client, _server, account_data, old_id, old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();
    let secret_storage = client.encryption().secret_storage();

    let staged = recovery.stage_key(None).await.unwrap();
    assert_eq!(account_data.default_key(), old_id);
    let mut both = vec![old_id.clone(), staged.key_id.clone()];
    both.sort();
    assert_eq!(account_data.master_key_copies(), both);
    let old_store = secret_storage.open_secret_store(&old_key).await.unwrap();
    assert!(old_store.get_secret(SecretName::CrossSigningMasterKey).await.unwrap().is_some());
    assert!(secret_storage.open_secret_store(&staged.recovery_key).await.is_err());

    recovery.confirm_key(&staged.key_id).await.unwrap();

    assert_eq!(account_data.default_key(), staged.key_id);
    assert_eq!(account_data.master_key_copies(), vec![staged.key_id.clone()]);
    assert_eq!(account_data.get(&format!("m.secret_storage.key.{old_id}")), Some(json!({})));
    let new_store = secret_storage.open_secret_store(&staged.recovery_key).await.unwrap();
    assert!(new_store.get_secret(SecretName::CrossSigningMasterKey).await.unwrap().is_some());
    assert!(secret_storage.open_secret_store(&old_key).await.is_err());
    // A confirm whose answer was lost, asked again, finds the key in place.
    recovery.confirm_key(&staged.key_id).await.unwrap();
    assert_eq!(account_data.default_key(), staged.key_id);
    assert_matches!(recovery.abandon_key(&staged.key_id).await, Err(RecoveryError::NoKeyChange));
}

/// Changed for Dirac: a new key the user did not keep is dropped, and the
/// old one goes on working.
#[async_test]
async fn test_staged_recovery_key_that_is_dropped_leaves_the_old_one() {
    let (client, _server, account_data, old_id, old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();

    let staged = recovery.stage_key(Some(" a passphrase with spaces ")).await.unwrap();
    recovery.abandon_key(&staged.key_id).await.unwrap();

    assert_eq!(account_data.default_key(), old_id);
    assert_eq!(account_data.master_key_copies(), vec![old_id]);
    assert_eq!(
        account_data.get(&format!("m.secret_storage.key.{}", staged.key_id)),
        Some(json!({}))
    );
    client.encryption().secret_storage().open_secret_store(&old_key).await.unwrap();
}

/// Changed for Dirac: a change that an exit interrupted before the new key
/// became the default one is dropped when the client starts again.
#[async_test]
async fn test_interrupted_key_change_before_the_switch_is_dropped() {
    let (client, _server, account_data, old_id, old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();

    let _staged = recovery.stage_key(None).await.unwrap();
    // The app exits; at the next start:
    recovery.resume_key_change().await.unwrap();

    assert_eq!(account_data.default_key(), old_id);
    assert_eq!(account_data.master_key_copies(), vec![old_id]);
    client.encryption().secret_storage().open_secret_store(&old_key).await.unwrap();
}

/// Changed for Dirac: the server took the new default key but the answer was
/// lost, and the app exited between the two writes; the change is finished
/// when the client starts again, never rolled back under the user's new key.
#[async_test]
async fn test_key_change_whose_switch_was_answered_late_is_finished() {
    let (client, _server, account_data, old_id, _old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();
    let secret_storage = client.encryption().secret_storage();

    let staged = recovery.stage_key(None).await.unwrap();
    account_data.lose_the_answer_to("m.secret_storage.default_key");
    recovery.confirm_key(&staged.key_id).await.unwrap_err();
    assert_eq!(account_data.default_key(), staged.key_id);
    let mut both = vec![old_id.clone(), staged.key_id.clone()];
    both.sort();
    assert_eq!(account_data.master_key_copies(), both, "the old copies are still there");

    // The app exits; at the next start:
    recovery.resume_key_change().await.unwrap();

    assert_eq!(account_data.master_key_copies(), vec![staged.key_id.clone()]);
    assert_eq!(account_data.get(&format!("m.secret_storage.key.{old_id}")), Some(json!({})));
    secret_storage.open_secret_store(&staged.recovery_key).await.unwrap();
}

/// Changed for Dirac: a new key that doesn't read every secret of the old
/// one is never made the default: the change is dropped, and the old key
/// goes on recovering everything.
#[async_test]
async fn test_key_change_refused_when_the_new_key_misses_a_secret() {
    let (client, _server, account_data, old_id, old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();

    let staged = recovery.stage_key(None).await.unwrap();
    // The new key's copy of the master key went missing.
    account_data
        .events
        .lock()
        .unwrap()
        .get_mut("m.cross_signing.master")
        .unwrap()["encrypted"]
        .as_object_mut()
        .unwrap()
        .remove(&staged.key_id);

    assert_matches!(
        recovery.confirm_key(&staged.key_id).await,
        Err(RecoveryError::StagedKeyIncomplete)
    );

    assert_eq!(account_data.default_key(), old_id);
    assert_eq!(account_data.master_key_copies(), vec![old_id.clone()]);
    let old_store = client.encryption().secret_storage().open_secret_store(&old_key).await.unwrap();
    assert!(old_store.get_secret(SecretName::CrossSigningMasterKey).await.unwrap().is_some());
    assert_matches!(recovery.confirm_key(&staged.key_id).await, Err(RecoveryError::NoKeyChange));
}

/// Changed for Dirac: a new key made for one key backup is not made the
/// default once another client replaced that backup.
#[async_test]
async fn test_key_change_refused_when_the_backup_changed_meanwhile() {
    let (client, server, account_data, old_id, old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();

    let staged = recovery.stage_key(None).await.unwrap();
    // Another client creates a backup.
    let other = matrix_sdk_base::crypto::store::types::BackupDecryptionKey::new();
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": { "public_key": other.megolm_v1_public_key().to_base64() },
            "count": 0,
            "etag": "0",
            "version": "2",
        })))
        .with_priority(1)
        .mount(&server)
        .await;

    assert_matches!(
        recovery.confirm_key(&staged.key_id).await,
        Err(RecoveryError::BackupChangedElsewhere)
    );

    assert_eq!(account_data.default_key(), old_id);
    assert_eq!(account_data.master_key_copies(), vec![old_id.clone()]);
    client.encryption().secret_storage().open_secret_store(&old_key).await.unwrap();
}

/// Changed for Dirac: the backup a new key is made for is the one the server
/// named in the answer it was compared with, not in a later one: another
/// client may create a backup between the two.
#[async_test]
async fn test_key_change_is_made_for_the_backup_it_was_compared_with() {
    let (client, server, account_data, old_id, _old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();

    // No backup in the answer the staging compares with (a device without a
    // backup key does not ask before that), another client's in every later
    // one.
    let other = matrix_sdk_base::crypto::store::types::BackupDecryptionKey::new();
    let answers = Arc::new(Mutex::new(0));
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with(move |_: &wiremock::Request| {
            let mut answers = answers.lock().unwrap();
            *answers += 1;
            if *answers == 1 {
                return ResponseTemplate::new(404)
                    .set_body_json(json!({ "errcode": "M_NOT_FOUND", "error": "No backup" }));
            }
            ResponseTemplate::new(200).set_body_json(json!({
                "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                "auth_data": { "public_key": other.megolm_v1_public_key().to_base64() },
                "count": 0,
                "etag": "0",
                "version": "2",
            }))
        })
        .with_priority(1)
        .mount(&server)
        .await;

    let staged = recovery.stage_key(None).await.unwrap();
    assert_matches!(
        recovery.confirm_key(&staged.key_id).await,
        Err(RecoveryError::BackupChangedElsewhere)
    );
    assert_eq!(account_data.default_key(), old_id);
}

/// Changed for Dirac: another client changed the recovery key while this one
/// showed its new key. Keeping it does not replace the other client's key.
#[async_test]
async fn test_key_change_refused_when_another_client_changed_the_key() {
    let (client, _server, account_data, old_id, _old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();

    let staged = recovery.stage_key(None).await.unwrap();
    account_data
        .events
        .lock()
        .unwrap()
        .insert("m.secret_storage.default_key".to_owned(), json!({ "key": "OTHERKEY" }));

    assert_matches!(
        recovery.confirm_key(&staged.key_id).await,
        Err(RecoveryError::KeyChangeSuperseded)
    );
    assert_eq!(account_data.default_key(), "OTHERKEY");
    let copies = account_data.master_key_copies();
    assert!(copies.contains(&old_id), "{copies:?}");
    assert_matches!(recovery.confirm_key(&staged.key_id).await, Err(RecoveryError::NoKeyChange));
}

/// Changed for Dirac: the server's current backup, as the given version of the
/// one this device created.
async fn mock_current_backup(client: &Client, server: &wiremock::MockServer, version: &str) {
    let olm = client.olm_machine_for_testing().await;
    let keys = olm.as_ref().unwrap().backup_machine().get_backup_keys().await.unwrap();
    let public_key = keys.decryption_key.unwrap().megolm_v1_public_key().to_base64();
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": { "public_key": public_key },
            "count": 0,
            "etag": "0",
            "version": version,
        })))
        .with_priority(1)
        .mount(server)
        .await;
}

/// Changed for Dirac: a device that missed another client's new backup does
/// not turn recovery off over it, and stops showing the old one.
#[async_test]
async fn test_recovery_disabling_refused_when_the_backup_was_replaced() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let recovery = client.encryption().recovery();

    let own_public_key = {
        let olm = client.olm_machine_for_testing().await;
        let keys = olm.as_ref().unwrap().backup_machine().get_backup_keys().await.unwrap();
        keys.decryption_key.unwrap().megolm_v1_public_key().to_base64()
    };
    let backup_on = |public_key: String, version: &str| {
        json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": { "public_key": public_key },
            "count": 0,
            "etag": "0",
            "version": version,
        })
    };

    // Another client replaced the backup with one under another key.
    let other = matrix_sdk_base::crypto::store::types::BackupDecryptionKey::new();
    let current = Arc::new(Mutex::new(backup_on(other.megolm_v1_public_key().to_base64(), "2")));
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with({
            let current = current.clone();
            move |_: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(current.lock().unwrap().clone())
            }
        })
        .with_priority(1)
        .mount(&server)
        .await;
    let guard = Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount_as_scoped(&server)
        .await;
    let guard2 = Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount_as_scoped(&server)
        .await;

    // Changed for Dirac: no plan promises to delete a backup that turning
    // recovery off would not delete.
    assert_matches!(recovery.disable_plan().await, Err(RecoveryError::BackupChangedElsewhere));
    assert_matches!(recovery.disable().await, Err(RecoveryError::BackupChangedElsewhere));
    assert_eq!(client.encryption().backups().state(), BackupState::Unknown);
    assert!(!client.encryption().backups().are_enabled().await);
    assert_matches!(recovery.stage_key(None).await, Err(RecoveryError::BackupChangedElsewhere));
    drop((guard, guard2));

    // The other client deleted its backup, and ours is the current one again:
    // the device takes it up again.
    *current.lock().unwrap() = backup_on(own_public_key, "1");
    assert_eq!(
        client.encryption().backups().follow_server().await.unwrap(),
        matrix_sdk::encryption::backups::HeldBackup::Current
    );
    assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
}

/// Changed for Dirac: the user was told which backup turning recovery off
/// deletes, or that there is none, and the homeserver has another one by the
/// time it is turned off. Nothing is turned off.
#[async_test]
async fn test_recovery_is_not_turned_off_when_the_backup_changed_since_the_warning() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let recovery = client.encryption().recovery();

    let own_public_key = {
        let olm = client.olm_machine_for_testing().await;
        let keys = olm.as_ref().unwrap().backup_machine().get_backup_keys().await.unwrap();
        keys.decryption_key.unwrap().megolm_v1_public_key().to_base64()
    };
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": { "public_key": own_public_key },
            "count": 0,
            "etag": "0",
            "version": "1",
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    let _no_delete = Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount_as_scoped(&server)
        .await;
    let _no_write = Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount_as_scoped(&server)
        .await;

    for told in [fresh(Some("2")), fresh(None), finishing(Some("1"))] {
        assert_matches!(
            recovery.disable_as_planned(&told).await,
            Err(RecoveryError::BackupNotExpected)
        );
    }
    assert_ne!(recovery.state(), RecoveryState::Disabled);
}

/// Changed for Dirac: the plan of a turn off from the start.
fn fresh(backup: Option<&str>) -> DisablePlan {
    DisablePlan { backup: backup.map(ToOwned::to_owned), finishing: false }
}

/// Changed for Dirac: the plan of the finishing of a turn off that stopped.
fn finishing(backup: Option<&str>) -> DisablePlan {
    DisablePlan { backup: backup.map(ToOwned::to_owned), finishing: true }
}

/// Changed for Dirac: another client replaces the backup while recovery is
/// being turned off, between the homeserver's answer the device compared its
/// key with and the next one. The user was told the new backup is deleted,
/// whose key the device never held: nothing is turned off, as the version
/// and the key compared come from one answer.
#[async_test]
async fn test_recovery_is_not_turned_off_over_a_backup_whose_key_was_not_compared() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let recovery = client.encryption().recovery();

    let own_public_key = {
        let olm = client.olm_machine_for_testing().await;
        let keys = olm.as_ref().unwrap().backup_machine().get_backup_keys().await.unwrap();
        keys.decryption_key.unwrap().megolm_v1_public_key().to_base64()
    };
    let other = matrix_sdk_base::crypto::store::types::BackupDecryptionKey::new();
    let backup_on = |public_key: String, version: &str| {
        json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": { "public_key": public_key },
            "count": 0,
            "etag": "0",
            "version": version,
        })
    };
    // Ours for the device's first two reads, the other client's after.
    let reads = Arc::new(Mutex::new(0));
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with({
            let reads = reads.clone();
            let ours = backup_on(own_public_key, "1");
            let theirs = backup_on(other.megolm_v1_public_key().to_base64(), "2");
            move |_: &wiremock::Request| {
                let mut reads = reads.lock().unwrap();
                *reads += 1;
                let current = if *reads <= 2 { ours.clone() } else { theirs.clone() };
                ResponseTemplate::new(200).set_body_json(current)
            }
        })
        .with_priority(1)
        .mount(&server)
        .await;
    let _no_delete = Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount_as_scoped(&server)
        .await;
    let _no_write = Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount_as_scoped(&server)
        .await;

    assert_matches!(
        recovery.disable_as_planned(&fresh(Some("2"))).await,
        Err(RecoveryError::BackupNotExpected)
    );
    assert!(!recovery.disabling().await.unwrap());
    assert_ne!(recovery.state(), RecoveryState::Disabled);
}

/// Changed for Dirac: a turn off that stopped half way is finished later.
#[async_test]
async fn test_recovery_disabling_that_stopped_half_way_is_finished() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let recovery = client.encryption().recovery();
    mock_current_backup(&client, &server, "1").await;
    Mock::given(method("DELETE"))
        .and(path("_matrix/client/r0/room_keys/version/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let account_data = AccountData::default();
    account_data.mount(user_id, &server).await;
    account_data.seed_recovery("KEYID");
    account_data.lose_the_answer_to("m.org.matrix.custom.backup_disabled");

    recovery.disable().await.unwrap_err();
    assert!(recovery.disabling().await.unwrap());
    assert_eq!(account_data.get("m.key_backup"), Some(json!({ "enabled": false })));
    assert_eq!(account_data.master_key_copies(), vec!["KEYID".to_owned()], "not deleted yet");

    recovery.resume_disable().await.unwrap();

    assert!(!recovery.disabling().await.unwrap());
    assert_eq!(account_data.get("m.cross_signing.master"), Some(json!({ "encrypted": {} })));
    assert_eq!(recovery.state(), RecoveryState::Disabled);
    assert!(!recovery.resume_disable().await.unwrap(), "nothing is left to finish");
}

/// Changed for Dirac: a turn off stopped before it deleted the backup, and the
/// dialog the user confirms now said the backup stays, or that another one
/// is deleted. The turn off is not finished: it would delete the backup. It
/// is finished once the user confirms a dialog that says so.
#[async_test]
async fn test_recovery_disabling_is_finished_only_as_the_user_was_told() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let recovery = client.encryption().recovery();
    mock_current_backup(&client, &server, "1").await;
    let account_data = AccountData::default();
    account_data.mount(user_id, &server).await;
    account_data.seed_recovery("KEYID");
    {
        let _refused = Mock::given(method("DELETE"))
            .and(path("_matrix/client/r0/room_keys/version/1"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        recovery.disable().await.unwrap_err();
    }
    assert!(recovery.disabling().await.unwrap());

    {
        let _no_delete = Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount_as_scoped(&server)
            .await;
        for told in [finishing(None), finishing(Some("2")), fresh(Some("1")), fresh(None)] {
            assert_matches!(
                recovery.disable_as_planned(&told).await,
                Err(RecoveryError::BackupNotExpected)
            );
        }
    }
    assert!(recovery.disabling().await.unwrap(), "the turn off is kept for later");
    assert_eq!(recovery.disable_plan().await.unwrap(), finishing(Some("1")));

    Mock::given(method("DELETE"))
        .and(path("_matrix/client/r0/room_keys/version/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    recovery.disable_as_planned(&finishing(Some("1"))).await.unwrap();
    assert!(!recovery.disabling().await.unwrap());
    assert_eq!(recovery.state(), RecoveryState::Disabled);
}

/// Changed for Dirac: the homeserver's current key backup, as a test serves
/// it.
#[derive(Clone, Copy, Debug)]
enum Served {
    /// It has none.
    Nothing,
    /// The given version of the backup whose key the device stores.
    Ours(&'static str),
    /// The given version of a backup another client made, whose key the
    /// device never held.
    Theirs(&'static str),
}

/// Changed for Dirac: serves the homeserver's current backup, one answer of
/// the returned queue per read, the last one for every read after it.
async fn serve_backups(
    client: &Client,
    server: &wiremock::MockServer,
) -> Arc<Mutex<std::collections::VecDeque<Served>>> {
    let ours = {
        let olm = client.olm_machine_for_testing().await;
        let keys = olm.as_ref().unwrap().backup_machine().get_backup_keys().await.unwrap();
        keys.decryption_key.unwrap().megolm_v1_public_key().to_base64()
    };
    let theirs = matrix_sdk_base::crypto::store::types::BackupDecryptionKey::new()
        .megolm_v1_public_key()
        .to_base64();
    let answers = Arc::new(Mutex::new(std::collections::VecDeque::from([Served::Nothing])));
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with({
            let answers = answers.clone();
            move |_: &wiremock::Request| {
                let mut answers = answers.lock().unwrap();
                let served = if answers.len() > 1 { answers.pop_front() } else { None };
                let (key, version) = match served.unwrap_or(answers[0]) {
                    Served::Nothing => {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "errcode": "M_NOT_FOUND",
                            "error": "No backup found"
                        }));
                    }
                    Served::Ours(version) => (&ours, version),
                    Served::Theirs(version) => (&theirs, version),
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                    "auth_data": { "public_key": key },
                    "count": 0,
                    "etag": "0",
                    "version": version,
                }))
            }
        })
        .with_priority(1)
        .mount(server)
        .await;
    answers
}

/// Changed for Dirac: a test account whose turn off of recovery stopped
/// before it deleted version 1 of its backup, with the queue the
/// homeserver's current backup is served from.
async fn a_turn_off_that_stopped() -> (
    Client,
    wiremock::MockServer,
    AccountData,
    Arc<Mutex<std::collections::VecDeque<Served>>>,
) {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let served = serve_backups(&client, &server).await;
    *served.lock().unwrap() = [Served::Ours("1")].into();
    let account_data = AccountData::default();
    account_data.mount(user_id, &server).await;
    account_data.seed_recovery("KEYID");
    {
        let _refused = Mock::given(method("DELETE"))
            .and(path("_matrix/client/r0/room_keys/version/1"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        client.encryption().recovery().disable().await.unwrap_err();
    }
    assert!(client.encryption().recovery().disabling().await.unwrap());
    (client, server, account_data, served)
}

/// Changed for Dirac: no delete is sent for the backup a turn off that
/// stopped recorded, once the homeserver has none: the plan says that none is
/// deleted, and the turn off is finished as it says.
#[async_test]
async fn test_a_turn_off_whose_backup_is_gone_deletes_nothing() {
    let (client, server, account_data, served) = a_turn_off_that_stopped().await;
    let recovery = client.encryption().recovery();
    *served.lock().unwrap() = [Served::Nothing].into();
    let _no_delete = Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount_as_scoped(&server)
        .await;

    assert_eq!(recovery.disable_plan().await.unwrap(), finishing(None));
    recovery.disable_as_planned(&finishing(None)).await.unwrap();

    assert!(!recovery.disabling().await.unwrap());
    assert_eq!(recovery.state(), RecoveryState::Disabled);
    assert_eq!(account_data.get("m.key_backup"), Some(json!({ "enabled": false })));
    assert_eq!(account_data.get("m.cross_signing.master"), Some(json!({ "encrypted": {} })));
}

/// Changed for Dirac: what a turn off that stopped would do, as the plan
/// says, for each backup the homeserver may have by then.
#[async_test]
async fn test_the_plan_of_a_turn_off_that_stopped_names_the_backup_read() {
    let (client, _server, _account_data, served) = a_turn_off_that_stopped().await;
    let recovery = client.encryption().recovery();

    for (now, plan) in [
        (Served::Ours("1"), finishing(Some("1"))),
        (Served::Nothing, finishing(None)),
    ] {
        *served.lock().unwrap() = [now].into();
        assert_eq!(recovery.disable_plan().await.unwrap(), plan, "with {now:?}");
    }
    // Another client set a backup up since: the turn off that stopped is
    // overtaken, and this device has no key of the new backup, which a new
    // turn off would not delete: there is no plan.
    *served.lock().unwrap() = [Served::Theirs("2")].into();
    assert_matches!(recovery.disable_plan().await, Err(RecoveryError::BackupChangedElsewhere));
    assert!(recovery.disabling().await.unwrap(), "reading the plan changes nothing");
}

/// Changed for Dirac: the backup a turn off that stopped recorded comes back
/// right after the read the turn off is decided from, which found the one
/// the user was told of. Nothing is deleted: the backup a turn off deletes
/// is the one of that read, never one read later.
#[async_test]
async fn test_a_turn_off_deletes_no_backup_read_after_the_one_it_decided_from() {
    let (client, server, _account_data, served) = a_turn_off_that_stopped().await;
    let recovery = client.encryption().recovery();
    let _no_delete = Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount_as_scoped(&server)
        .await;

    // The user was told of another client's backup. Two reads before the
    // decision: the one that brings the device in line with the homeserver,
    // and the one the turn off is decided from.
    *served.lock().unwrap() = [Served::Theirs("2"), Served::Theirs("2"), Served::Ours("1")].into();
    assert_matches!(
        recovery.disable_as_planned(&fresh(Some("2"))).await,
        Err(RecoveryError::BackupChangedElsewhere)
    );
    assert!(!recovery.disabling().await.unwrap(), "the turn off that stopped is overtaken");
    assert_ne!(recovery.state(), RecoveryState::Disabled);
}

/// Changed for Dirac: the user was told that finishing a turn off that
/// stopped deletes no backup, as the homeserver had none, and the backup the
/// turn off recorded comes back right after the read it is decided from.
/// Nothing is deleted, and the turn off stops before its first write.
#[async_test]
async fn test_a_turn_off_told_to_delete_nothing_deletes_nothing() {
    let (client, server, account_data, served) = a_turn_off_that_stopped().await;
    let recovery = client.encryption().recovery();
    let _no_delete = Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount_as_scoped(&server)
        .await;
    let key_backup = account_data.get("m.key_backup");

    *served.lock().unwrap() = [Served::Nothing, Served::Nothing, Served::Ours("1")].into();
    assert_matches!(
        recovery.disable_as_planned(&finishing(None)).await,
        Err(RecoveryError::BackupChangedElsewhere)
    );
    assert_eq!(account_data.get("m.key_backup"), key_backup, "nothing was written");
    assert_eq!(account_data.default_key(), "KEYID");

    // At start, without a plan, the same.
    let (client, server, account_data, served) = a_turn_off_that_stopped().await;
    let recovery = client.encryption().recovery();
    let _no_delete = Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount_as_scoped(&server)
        .await;
    *served.lock().unwrap() = [Served::Nothing, Served::Ours("1")].into();
    assert!(!recovery.resume_disable().await.unwrap());
    assert_eq!(account_data.default_key(), "KEYID");
}

/// Changed for Dirac: another client sets recovery up again after a turn off
/// stopped half way. Resuming the turn off leaves the new recovery as it is.
#[async_test]
async fn test_recovery_disabling_that_stopped_leaves_a_newer_recovery() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let recovery = client.encryption().recovery();
    mock_current_backup(&client, &server, "1").await;
    Mock::given(method("DELETE"))
        .and(path("_matrix/client/r0/room_keys/version/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let account_data = AccountData::default();
    account_data.mount(user_id, &server).await;
    account_data.lose_the_answer_to("m.org.matrix.custom.backup_disabled");

    recovery.disable().await.unwrap_err();
    assert!(recovery.disabling().await.unwrap());

    // Another client sets recovery up with a new key and a new backup.
    let newer = json!({ "encrypted": { "NEWKEY": { "iv": "a", "ciphertext": "b", "mac": "c" } } });
    {
        let mut events = account_data.events.lock().unwrap();
        events.insert("m.secret_storage.default_key".to_owned(), json!({ "key": "NEWKEY" }));
        events.insert("m.cross_signing.master".to_owned(), newer.clone());
    }
    let other = matrix_sdk_base::crypto::store::types::BackupDecryptionKey::new();
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
            "auth_data": { "public_key": other.megolm_v1_public_key().to_base64() },
            "count": 0,
            "etag": "0",
            "version": "2",
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    let guard = Mock::given(method("DELETE"))
        .and(path("_matrix/client/r0/room_keys/version/2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(0)
        .mount_as_scoped(&server)
        .await;

    assert!(!recovery.resume_disable().await.unwrap(), "the newer recovery stays");

    assert!(!recovery.disabling().await.unwrap());
    assert_eq!(account_data.default_key(), "NEWKEY");
    assert_eq!(account_data.get("m.cross_signing.master"), Some(newer));
    drop(guard);
}

/// Changed for Dirac: another client sets recovery up with a new key while a
/// turn off that stopped half way is being finished. The turn off stops at
/// the next write, and leaves the new recovery as it is.
#[async_test]
async fn test_recovery_disabling_being_finished_stops_for_a_newer_recovery() {
    let (client, _server, account_data, old_id, _old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();
    account_data.lose_the_answer_to(&format!("m.secret_storage.key.{old_id}"));

    recovery.disable().await.unwrap_err();
    assert!(recovery.disabling().await.unwrap());

    // Right after the turn off empties its key, another client's new
    // recovery lands.
    let newer = json!({ "encrypted": { "NEWKEY": { "iv": "a", "ciphertext": "b", "mac": "c" } } });
    account_data.on_write(
        &format!("m.secret_storage.key.{old_id}"),
        vec![
            ("m.secret_storage.default_key", json!({ "key": "NEWKEY" })),
            ("m.cross_signing.master", newer.clone()),
        ],
    );
    assert!(!recovery.resume_disable().await.unwrap(), "the newer recovery stays");

    assert!(!recovery.disabling().await.unwrap());
    assert_eq!(account_data.default_key(), "NEWKEY");
    assert_eq!(account_data.get("m.cross_signing.master"), Some(newer));
    assert_eq!(account_data.get("m.key_backup"), None, "the backup is not marked as off");
}

/// Changed for Dirac: a turn off finished later empties the secrets the key
/// it turned off holds alone, and none that another client stored under
/// another key meanwhile.
#[async_test]
async fn test_recovery_disabling_being_finished_keeps_secrets_of_another_key() {
    let (client, _server, account_data, old_id, _old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();
    account_data.lose_the_answer_to("m.secret_storage.default_key");

    recovery.disable().await.unwrap_err();
    assert!(recovery.disabling().await.unwrap());

    // Another client, setting recovery up, stored a secret under its key
    // before making the key the default one.
    let newer = json!({ "encrypted": { "NEWKEY": { "iv": "a", "ciphertext": "b", "mac": "c" } } });
    account_data
        .events
        .lock()
        .unwrap()
        .insert("m.cross_signing.master".to_owned(), newer.clone());

    assert!(recovery.resume_disable().await.unwrap());

    assert_eq!(account_data.get("m.cross_signing.master"), Some(newer));
    assert_eq!(
        account_data.get("m.cross_signing.self_signing"),
        Some(json!({ "encrypted": {} })),
        "the turned off key's own copy goes"
    );
    assert_eq!(account_data.get(&format!("m.secret_storage.key.{old_id}")), Some(json!({})));
}

/// Changed for Dirac: the server has no key backup.
async fn mock_no_backup(server: &wiremock::MockServer) {
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND",
            "error": "No backup found"
        })))
        .mount(server)
        .await;
}

/// Changed for Dirac: another client turned recovery off by emptying the
/// default key event; this device follows at the next sync, not only after a
/// restart.
#[async_test]
async fn test_default_key_emptied_elsewhere_turns_recovery_off() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let recovery = client.encryption().recovery();
    assert_eq!(recovery.state(), RecoveryState::Enabled);

    let account_data = AccountData::default();
    account_data.mount(user_id, &server).await;
    account_data
        .events
        .lock()
        .unwrap()
        .insert("m.secret_storage.default_key".to_owned(), json!({}));
    crate::mock_sync(
        &server,
        json!({
            "next_batch": "s1",
            "account_data": {
                "events": [{ "type": "m.secret_storage.default_key", "content": {} }]
            }
        }),
        None,
    )
    .await;

    client.sync_once(Default::default()).await.unwrap();

    assert_eq!(recovery.state(), RecoveryState::Disabled);
}
