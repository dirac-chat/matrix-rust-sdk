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

use assert_matches::assert_matches;
use futures_util::StreamExt;
use matrix_sdk::{
    Client,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    encryption::{
        BackupDownloadStrategy, CrossSigningResetAuthType,
        backups::{BackupDeletion, BackupState, BackupToDelete},
        recovery::{EnableProgress, RecoveryError, RecoveryState},
    },
    test_utils::{
        client::mock_session_tokens, no_retry_test_client_with_server, test_client_builder,
        test_client_builder_with_server,
    },
};
use matrix_sdk_base::SessionMeta;
use matrix_sdk_test::async_test;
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
    let (builder, server) = test_client_builder_with_server().await;
    let client = started_client(user_id, builder, &server).await;
    (client, server)
}

/// Changed for Dirac: the session of the test clients of `user_id`.
fn test_session(user_id: &UserId) -> MatrixSession {
    MatrixSession {
        meta: SessionMeta { user_id: user_id.into(), device_id: owned_device_id!("DEVICEID") },
        tokens: mock_session_tokens(),
    }
}

/// Changed for Dirac: the builder of a test client configured as every test
/// client of this file is.
fn configured(builder: matrix_sdk::ClientBuilder) -> matrix_sdk::ClientBuilder {
    builder.request_config(RequestConfig::new().disable_retry()).with_encryption_settings(
        matrix_sdk::encryption::EncryptionSettings {
            auto_enable_cross_signing: true,
            backup_download_strategy: BackupDownloadStrategy::Manual,
            auto_enable_backups: true,
        },
    )
}

/// Changed for Dirac: a test client from `builder`, logged in on `server`
/// for the first time, with a cross-signing identity.
async fn started_client(
    user_id: &UserId,
    builder: matrix_sdk::ClientBuilder,
    server: &wiremock::MockServer,
) -> Client {
    let session = test_session(user_id);
    let client = configured(builder).build().await.unwrap();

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
        .mount_as_scoped(server)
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
        .mount_as_scoped(server)
        .await;

    let _guard = Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/keys/device_signing/upload"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .named("/keys/device_signing/upload POST")
        .mount_as_scoped(server)
        .await;

    let _guard = Mock::given(method("POST"))
        .and(path("_matrix/client/unstable/keys/signatures/upload"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "failures": {},
        })))
        .expect(1)
        .named("/keys/signatures/upload POST")
        .mount_as_scoped(server)
        .await;

    client.restore_session(session).await.unwrap();
    client.encryption().wait_for_e2ee_initialization_tasks().await;
    client
        .encryption()
        .bootstrap_cross_signing(None)
        .await
        .expect("We should be able to bootstrap our cross-signing");
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Disabled);

    client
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
    assert!(matches!(backup, Ok(()) | Err(RecoveryError::BackupExistsOnServer)), "{backup:?}");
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
                ResponseTemplate::new(404)
            }
        })
        .expect(3)
        .named("m.secret_storage.default_key account data GET")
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
}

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
        Mock::given(method("PUT"))
            .and(path_regex(format!("^{prefix}.+$")))
            .respond_with(move |request: &wiremock::Request| {
                let event_type = request.url.path().trim_start_matches(&prefix).to_owned();
                let content: Value = request.body_json().unwrap();
                events.lock().unwrap().insert(event_type.clone(), content);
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
    account_data.events.lock().unwrap().get_mut("m.cross_signing.master").unwrap()["encrypted"]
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

/// Changed for Dirac: the homeserver answers every delete of a backup version
/// with the given status.
async fn mock_delete_backup(server: &wiremock::MockServer, status: u16) {
    let body = if status == 404 {
        json!({ "errcode": "M_NOT_FOUND", "error": "Unknown backup version" })
    } else {
        json!({})
    };
    Mock::given(method("DELETE"))
        .and(path_regex(r"^/_matrix/client/r0/room_keys/version/.+$"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

/// Changed for Dirac: how many requests `server` received so far.
async fn received(server: &wiremock::MockServer) -> usize {
    server.received_requests().await.unwrap().len()
}

/// Changed for Dirac: the paths of the requests with the given method that
/// `server` received after the first `from`.
async fn sent_since(server: &wiremock::MockServer, from: usize, method: &str) -> Vec<String> {
    server.received_requests().await.unwrap()[from..]
        .iter()
        .filter(|request| request.method.as_str() == method)
        .map(|request| request.url.path().to_owned())
        .collect()
}

/// Changed for Dirac: the writes of account data among `paths`.
fn account_data_in(paths: Vec<String>) -> Vec<String> {
    paths.into_iter().filter(|path| path.contains("/account_data/")).collect()
}

/// Changed for Dirac: the backup the user confirmed is deleted by its
/// version, and no account data is written: the recovery key and its copies
/// of the secrets stay.
#[async_test]
async fn test_backup_deleted_as_confirmed() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let backups = client.encryption().backups();
    let served = serve_backups(&client, &server).await;
    // Read for the plan, read again by the delete, and gone after it.
    *served.lock().unwrap() = [Served::Ours("1"), Served::Ours("1"), Served::Nothing].into();
    mock_delete_backup(&server, 200).await;

    let plan = backups.deletion_plan().await.unwrap().expect("the account has a backup");
    assert_eq!(plan.version, "1");
    assert!(plan.public_key.is_some());
    let from = received(&server).await;
    assert_eq!(backups.delete_as_planned(&plan).await.unwrap(), BackupDeletion::Deleted);

    assert_eq!(
        sent_since(&server, from, "DELETE").await,
        ["/_matrix/client/r0/room_keys/version/1"]
    );
    assert_eq!(account_data_in(sent_since(&server, from, "PUT").await), Vec::<String>::new());
    assert!(!backups.are_enabled().await, "the device stops using the deleted backup");
    // Recovery holds every secret there is: the device misses no backup key.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(client.encryption().recovery().state(), RecoveryState::Enabled);
}

/// Changed for Dirac: a device that still holds the key of a backup that is
/// gone, as one it deleted, changes the recovery key: the change is made for
/// no backup.
#[async_test]
async fn test_key_change_after_the_backup_was_deleted() {
    let (client, _server, account_data, _old_id, old_key) = recovery_with_a_first_key().await;
    let olm = client.olm_machine_for_testing().await;
    let deleted = matrix_sdk_base::crypto::store::types::BackupDecryptionKey::new();
    olm.as_ref()
        .unwrap()
        .backup_machine()
        .save_decryption_key(Some(deleted), Some("1".to_owned()))
        .await
        .unwrap();
    drop(olm);
    let recovery = client.encryption().recovery();

    let staged = recovery.stage_key(None).await.unwrap();
    recovery.confirm_key(&staged.key_id).await.unwrap();

    assert_eq!(account_data.default_key(), staged.key_id);
    assert!(client.encryption().secret_storage().open_secret_store(&old_key).await.is_err());
}

/// Changed for Dirac: a backup that is gone already when the delete arrives
/// counts as deleted.
#[async_test]
async fn test_backup_deletion_answered_not_found_is_done() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let backups = client.encryption().backups();
    let served = serve_backups(&client, &server).await;
    *served.lock().unwrap() = [Served::Ours("1")].into();
    mock_delete_backup(&server, 404).await;

    let plan = backups.deletion_plan().await.unwrap().unwrap();
    assert_eq!(backups.delete_as_planned(&plan).await.unwrap(), BackupDeletion::Deleted);
    assert!(!backups.are_enabled().await);
}

/// Changed for Dirac: an account without a backup has nothing to delete.
#[async_test]
async fn test_no_backup_has_no_deletion_plan() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    mock_no_backup(&server).await;

    assert_eq!(client.encryption().backups().deletion_plan().await.unwrap(), None);
}

/// Changed for Dirac: a backup whose version or key changed after the user
/// confirmed it, or that another client deleted meanwhile, is not deleted,
/// and the one there is now is returned to confirm again.
#[async_test]
async fn test_backup_deletion_refused_when_the_backup_changed_after_the_confirmation() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let backups = client.encryption().backups();
    let served = serve_backups(&client, &server).await;
    mock_delete_backup(&server, 200).await;

    for (now, version) in
        [(Served::Ours("2"), Some("2")), (Served::Theirs("1"), Some("1")), (Served::Nothing, None)]
    {
        *served.lock().unwrap() = [Served::Ours("1")].into();
        let plan = backups.deletion_plan().await.unwrap().unwrap();
        *served.lock().unwrap() = [now].into();
        let from = received(&server).await;

        assert_let!(Ok(BackupDeletion::Changed(changed)) = backups.delete_as_planned(&plan).await);
        assert_eq!(changed.as_ref().map(|now| now.version.as_str()), version, "with {now:?}");
        if let Served::Theirs(_) = now {
            assert_ne!(changed.unwrap().public_key, plan.public_key);
        }
        assert_eq!(sent_since(&server, from, "DELETE").await, Vec::<String>::new(), "{now:?}");
        assert_eq!(account_data_in(sent_since(&server, from, "PUT").await), Vec::<String>::new());
    }
}

/// Changed for Dirac: a backup whose public key cannot be read is not
/// deleted: what the user confirmed cannot be compared with what is there.
#[async_test]
async fn test_backup_with_an_unreadable_key_is_not_deleted() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let backups = client.encryption().backups();
    let served = serve_backups(&client, &server).await;
    *served.lock().unwrap() = [Served::Ours("1")].into();
    mock_delete_backup(&server, 200).await;

    let plan = BackupToDelete { version: "1".to_owned(), public_key: None };
    let from = received(&server).await;
    assert_eq!(backups.delete_as_planned(&plan).await.unwrap(), BackupDeletion::KeyUnreadable);
    assert_eq!(sent_since(&server, from, "DELETE").await, Vec::<String>::new());
    assert!(backups.are_enabled().await);
}

/// Changed for Dirac: a device a backup was deleted from makes no new one on
/// its own when it starts again, although the account's backup setting is
/// still on.
#[async_test]
async fn test_no_backup_made_on_its_own_after_one_was_deleted() {
    let user_id = user_id!("@example:morpheus.localhost");
    let dir = tempfile::tempdir().unwrap();
    let (builder, server) = test_client_builder_with_server().await;
    let client = started_client(user_id, builder.sqlite_store(dir.path(), None), &server).await;
    enable(user_id, &client, &server, true).await;
    let backups = client.encryption().backups();
    let served = serve_backups(&client, &server).await;
    *served.lock().unwrap() = [Served::Ours("1")].into();
    mock_delete_backup(&server, 200).await;
    let plan = backups.deletion_plan().await.unwrap().unwrap();
    assert_eq!(backups.delete_as_planned(&plan).await.unwrap(), BackupDeletion::Deleted);
    drop(backups);
    drop(client);

    *served.lock().unwrap() = [Served::Nothing].into();
    let account_data = AccountData::default();
    account_data
        .events
        .lock()
        .unwrap()
        .insert("m.key_backup".to_owned(), json!({ "enabled": true }));
    account_data.mount(user_id, &server).await;
    Mock::given(method("POST"))
        .and(path_regex(r"^/_matrix/client/.+/room_keys/version$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "version": "2" })))
        .expect(0)
        .named("no new backup")
        .mount(&server)
        .await;

    let client = configured(test_client_builder(Some(server.uri())).sqlite_store(dir.path(), None))
        .build()
        .await
        .unwrap();
    client.restore_session(test_session(user_id)).await.unwrap();
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    assert!(!client.encryption().backups().are_enabled().await);
    server.verify().await;
}

/// Changed for Dirac: while the homeserver still serves the version whose
/// deletion went out from this device, the delete did not land: the pause on
/// making a backup stays, and no backup is made once the delete landed. A
/// backup of another version, which another device made, ends the pause.
#[async_test]
async fn test_pause_stays_while_the_deleted_version_is_served() {
    let user_id = user_id!("@example:morpheus.localhost");
    let dir = tempfile::tempdir().unwrap();
    let (builder, server) = test_client_builder_with_server().await;
    let client = started_client(user_id, builder.sqlite_store(dir.path(), None), &server).await;
    enable(user_id, &client, &server, true).await;
    let backups = client.encryption().backups();
    let served = serve_backups(&client, &server).await;
    *served.lock().unwrap() = [Served::Ours("1")].into();
    mock_delete_backup(&server, 500).await;
    let plan = backups.deletion_plan().await.unwrap().unwrap();
    backups.delete_as_planned(&plan).await.unwrap_err();
    drop(backups);
    drop(client);

    let account_data = AccountData::default();
    account_data
        .events
        .lock()
        .unwrap()
        .insert("m.key_backup".to_owned(), json!({ "enabled": true }));
    account_data.mount(user_id, &server).await;
    Mock::given(method("POST"))
        .and(path_regex(r"^/_matrix/client/.+/room_keys/version$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "version": "2" })))
        .expect(0)
        .named("no new backup")
        .mount(&server)
        .await;

    for now in [Served::Ours("1"), Served::Nothing, Served::Theirs("2")] {
        *served.lock().unwrap() = [now].into();
        let client =
            configured(test_client_builder(Some(server.uri())).sqlite_store(dir.path(), None))
                .build()
                .await
                .unwrap();
        client.restore_session(test_session(user_id)).await.unwrap();
        client.encryption().wait_for_e2ee_initialization_tasks().await;
        let paused = client.encryption().backups().deleted_here().await.unwrap();
        assert_eq!(paused, !matches!(now, Served::Theirs(_)), "with {now:?}");
    }
    server.verify().await;
}

/// Changed for Dirac: a second deletion confirmed while the check of the
/// first deletion's pause waits for the homeserver keeps its own pause. The
/// check saw the version another device made, which ends the first pause,
/// but the pause in place now is the second deletion's: it stays, and the
/// device makes no backup on its own.
#[async_test]
async fn test_pause_of_a_deletion_confirmed_during_the_check_stays() {
    second_deletion_during_a_check("2").await;
}

/// Changed for Dirac: as above, when the second deletion is of the same
/// version as the first, as when another device deleted the backup that
/// replaced it and the server serves the older one again: each deletion's
/// pause is its own, and the second stays.
#[async_test]
async fn test_pause_of_a_second_deletion_of_the_same_version_stays() {
    second_deletion_during_a_check("1").await;
}

/// Changed for Dirac: the first deletion, of version 1, then a check of its
/// pause whose answer (version 2) comes late, and meanwhile the deletion of
/// version `second`.
async fn second_deletion_during_a_check(second: &'static str) {
    use std::{collections::VecDeque, time::Duration};

    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    let key = matrix_sdk_base::crypto::store::types::BackupDecryptionKey::new()
        .megolm_v1_public_key()
        .to_base64();
    // The version served, and how long the answer takes, read by read; the
    // last one for every read after it.
    let answers: Arc<Mutex<VecDeque<(Option<&'static str>, u64)>>> = Arc::new(Mutex::new(
        [
            // The first deletion: its plan, and its read before the delete.
            (Some("1"), 0),
            (Some("1"), 0),
            // The check of its pause, answered late: another device made
            // version 2 meanwhile.
            (Some("2"), 1500),
            // The second deletion, while the check waits.
            (Some(second), 0),
            (Some(second), 0),
            (None, 0),
        ]
        .into(),
    ));
    Mock::given(method("GET"))
        .and(path("_matrix/client/r0/room_keys/version"))
        .respond_with({
            let answers = answers.clone();
            move |_: &wiremock::Request| {
                let mut answers = answers.lock().unwrap();
                let answer = if answers.len() > 1 { answers.pop_front() } else { None };
                let (version, delay) = answer.unwrap_or(answers[0]);
                let template = match version {
                    None => ResponseTemplate::new(404).set_body_json(json!({
                        "errcode": "M_NOT_FOUND",
                        "error": "No backup found"
                    })),
                    Some(version) => ResponseTemplate::new(200).set_body_json(json!({
                        "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                        "auth_data": { "public_key": key },
                        "count": 0,
                        "etag": "0",
                        "version": version,
                    })),
                };
                template.set_delay(Duration::from_millis(delay))
            }
        })
        .with_priority(1)
        .mount(&server)
        .await;
    mock_delete_backup(&server, 200).await;
    let backups = client.encryption().backups();
    let first = backups.deletion_plan().await.unwrap().expect("the first backup");
    assert_eq!(backups.delete_as_planned(&first).await.unwrap(), BackupDeletion::Deleted);

    let deletion = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let plan = backups.deletion_plan().await.unwrap().expect("the second backup");
        assert_eq!(plan.version, second);
        assert_eq!(backups.delete_as_planned(&plan).await.unwrap(), BackupDeletion::Deleted);
    };
    let (paused, ()) = tokio::join!(backups.deleted_here(), deletion);
    assert!(paused.unwrap(), "the second deletion pauses making a backup");
    assert!(backups.deleted_here().await.unwrap(), "its pause stays");
}

/// Changed for Dirac: from the moment the user confirms the deletion of the
/// backup in use, it gets no more room keys from this device, also when the
/// delete itself fails and the homeserver still serves it: the device stops
/// using it before the delete goes out, and does not take it up again from
/// its key.
#[async_test]
async fn test_a_backup_being_deleted_gets_no_more_keys() {
    let user_id = user_id!("@example:morpheus.localhost");
    let (client, server) = test_client(user_id).await;
    enable(user_id, &client, &server, true).await;
    let backups = client.encryption().backups();
    assert!(backups.are_enabled().await);
    let served = serve_backups(&client, &server).await;
    *served.lock().unwrap() = [Served::Ours("1")].into();
    mock_delete_backup(&server, 500).await;
    let plan = backups.deletion_plan().await.unwrap().unwrap();

    backups.delete_as_planned(&plan).await.unwrap_err();
    assert!(!backups.are_enabled().await, "the version being deleted is no longer used");
    // Following the server, which still serves it, with its key at hand.
    backups.follow_server().await.unwrap();
    assert!(!backups.are_enabled().await, "not taken up again");
}

/// Changed for Dirac: a recovery key made for one identity, while another
/// one is in use, is not published: the account's default key stays, and the
/// secrets of the identity in use are not stored under a key the caller
/// would not show.
#[async_test]
async fn test_a_recovery_for_another_identity_publishes_nothing() {
    let (client, _server, account_data, old_id, _old_key) = recovery_with_a_first_key().await;
    let recovery = client.encryption().recovery();

    recovery.reset_key().for_identity("not the identity in use").await.unwrap_err();
    assert_eq!(account_data.default_key(), old_id);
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
