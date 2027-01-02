// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2024 The Matrix.org Foundation C.I.C.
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

use std::{sync::Arc, time::Duration};

use matrix_sdk::{
    encryption::{
        CrossSigningResetAuthType,
        identity_archive::{AttemptState, Ended, RetiredBy, Status},
    },
    test_utils::mocks::{
        MatrixMockServer,
        encryption::{MockSwitch, UnheardAnswer},
    },
};
use matrix_sdk_test::async_test;
use ruma::api::{
    client::uiaa,
    error::{ErrorKind, StandardErrorBody},
};
use serde_json::{Value, json};
use similar_asserts::assert_eq;
use strass::assert_let;
use wiremock::{Request, ResponseTemplate};

#[async_test]
async fn test_reset_legacy_auth() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let user_id = client.user_id().expect("We should be able to access the user ID by now");

    assert!(
        !client.encryption().cross_signing_status().await.unwrap().is_complete(),
        "Initially we shouldn't have any cross-signin keys",
    );

    server.mock_upload_keys().ok().mock_once().mount().await;

    let reset_handle = {
        let _guard = server
            .mock_upload_cross_signing_keys()
            .error_uiaa_password()
            .expect(1)
            .mount_as_scoped()
            .await;

        client
            .encryption()
            .reset_cross_signing()
            .await
            .unwrap()
            .expect("We should have received a reset handle")
    };

    server.mock_upload_cross_signing_keys().ok().expect(1).mount().await;
    server.mock_upload_cross_signing_signatures().ok().expect(1).mount().await;

    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());

    reset_handle
        .auth(
            uiaa_info.as_password_auth_data(user_id.to_owned().into(), "1234".to_owned()).unwrap(),
        )
        .await
        .expect("We should be able to reset the cross-signing keys using the reset handle");

    assert!(
        client.encryption().cross_signing_status().await.unwrap().is_complete(),
        "After the reset we have the cross-signing available.",
    );
}

/// Changed for Dirac: the identity a reset made names the self-signing key
/// the reset uploaded.
#[async_test]
async fn test_identity_names_its_self_signing_key() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let user_id = client.user_id().expect("We should be able to access the user ID by now");

    server.mock_upload_keys().ok().mock_once().mount().await;
    let reset_handle = {
        let _guard = server
            .mock_upload_cross_signing_keys()
            .error_uiaa_password()
            .expect(1)
            .mount_as_scoped()
            .await;
        client.encryption().reset_cross_signing().await.unwrap().expect("a reset handle")
    };
    server.mock_upload_cross_signing_keys().ok().expect(1).mount().await;
    server.mock_upload_cross_signing_signatures().ok().expect(1).mount().await;
    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());
    reset_handle
        .auth(
            uiaa_info.as_password_auth_data(user_id.to_owned().into(), "1234".to_owned()).unwrap(),
        )
        .await
        .expect("the reset");

    let uploaded = server
        .server()
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path().ends_with("/keys/device_signing/upload"))
        .filter_map(|request| request.body_json::<Value>().ok())
        .filter_map(|body| {
            body["self_signing_key"]["keys"]
                .as_object()
                .and_then(|keys| keys.values().next())
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .last()
        .expect("the reset uploaded a self-signing key");
    let identity = client
        .encryption()
        .get_user_identity(user_id)
        .await
        .unwrap()
        .expect("the identity the reset made");
    assert_eq!(
        identity.self_signing_key().get_first_key().map(|key| key.to_base64()),
        Some(uploaded)
    );
    assert_ne!(identity.self_signing_key().get_first_key(), identity.master_key().get_first_key());
}

#[async_test]
async fn test_reset_legacy_auth_without_session() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let user_id = client.user_id().expect("We should be able to access the user ID by now");

    server.mock_upload_keys().ok().mock_once().mount().await;

    // The session is optional in the specification, and some homeservers
    // leave it out.
    let reset_handle = {
        let _guard = server
            .mock_upload_cross_signing_keys()
            .respond_with_code_and_json(
                401,
                json!({
                    "flows": [{ "stages": ["m.login.password"] }],
                    "params": {},
                }),
            )
            .expect(1)
            .mount_as_scoped()
            .await;

        client
            .encryption()
            .reset_cross_signing()
            .await
            .expect("A reset without a session should still give a handle")
            .expect("We should have received a reset handle")
    };

    // The password goes back without a session: the member is left out,
    // not sent as `null`, and nothing else is in the answer.
    let expected_auth = json!({
        "type": "m.login.password",
        "identifier": { "type": "m.id.user", "user": user_id },
        "password": "1234",
    });
    server
        .mock_upload_cross_signing_keys()
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().expect("The upload should be JSON");
            let auth = &body["auth"];
            if *auth == expected_auth {
                ResponseTemplate::new(200).set_body_json(json!({}))
            } else {
                ResponseTemplate::new(400).set_body_json(json!({
                    "errcode": "M_UNRECOGNIZED",
                    "error": format!("Unexpected auth: {auth}"),
                }))
            }
        })
        .expect(1)
        .mount()
        .await;
    server.mock_upload_cross_signing_signatures().ok().expect(1).mount().await;

    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());
    assert_eq!(uiaa_info.session(), None);
    assert_eq!(uiaa_info.auth_info().flows[0].stages, vec![uiaa::AuthType::Password]);

    reset_handle
        .auth(
            uiaa_info.as_password_auth_data(user_id.to_owned().into(), "1234".to_owned()).unwrap(),
        )
        .await
        .expect("We should be able to reset the cross-signing keys without a session");

    assert!(
        client.encryption().cross_signing_status().await.unwrap().is_complete(),
        "After the reset we have the cross-signing available.",
    );
}

#[async_test]
async fn test_reset_legacy_auth_without_session_needs_a_password_flow() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    server.mock_upload_keys().ok().mount().await;

    // Without a session, a second stage could not be tied to the first.
    server
        .mock_upload_cross_signing_keys()
        .respond_with_code_and_json(
            401,
            json!({
                "flows": [{ "stages": ["m.login.recaptcha", "m.login.password"] }],
                "params": {},
            }),
        )
        .expect(1)
        .mount()
        .await;

    client
        .encryption()
        .reset_cross_signing()
        .await
        .expect_err("A challenge without a session and without a lone password stage is refused");
}

#[async_test]
async fn test_reset_with_unreadable_oauth_challenge_fails() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().logged_in_with_oauth().build().await;

    server.mock_upload_keys().ok().mount().await;

    // The OAuth 2.0 stage, without the URL where the reset is approved.
    server
        .mock_upload_cross_signing_keys()
        .respond_with_code_and_json(
            401,
            json!({
                "session": "oauth_session",
                "flows": [{ "stages": ["m.oauth"] }],
                "params": { "m.oauth": {} },
            }),
        )
        .expect(1)
        .mount()
        .await;

    client
        .encryption()
        .reset_cross_signing()
        .await
        .expect_err("An OAuth 2.0 challenge that cannot be read is an error");
}

#[async_test]
async fn test_reset_legacy_auth_limited_answers_at_once() {
    let server = MatrixMockServer::new().await;
    // With the retries a client has by default, unlike the other tests'.
    let client = server
        .client_builder()
        .on_builder(|builder| builder.request_config(matrix_sdk::config::RequestConfig::new()))
        .build()
        .await;
    let user_id = client.user_id().expect("We should be able to access the user ID by now");

    server.mock_upload_keys().ok().mount().await;

    let reset_handle = {
        let _guard = server
            .mock_upload_cross_signing_keys()
            .error_uiaa_password()
            .expect(1)
            .mount_as_scoped()
            .await;
        client
            .encryption()
            .reset_cross_signing()
            .await
            .unwrap()
            .expect("We should have received a reset handle")
    };

    // The user's answer meets a limit of a minute: it comes back at once,
    // for the user to see, instead of being waited out.
    server
        .mock_upload_cross_signing_keys()
        .respond_with_code_and_json(
            429,
            json!({
                "errcode": "M_LIMIT_EXCEEDED",
                "error": "Too many requests",
                "retry_after_ms": 60_000,
            }),
        )
        .expect(1)
        .mount()
        .await;

    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());
    let auth =
        uiaa_info.as_password_auth_data(user_id.to_owned().into(), "1234".to_owned()).unwrap();
    let answered = tokio::time::timeout(Duration::from_secs(40), reset_handle.auth(auth))
        .await
        .expect("The limit was waited out");
    answered.expect_err("The limit is an error");
}

#[async_test]
async fn test_reset_legacy_auth_first_upload_limited_answers_at_once() {
    let server = MatrixMockServer::new().await;
    // With the retries a client has by default, unlike the other tests'.
    let client = server
        .client_builder()
        .on_builder(|builder| builder.request_config(matrix_sdk::config::RequestConfig::new()))
        .build()
        .await;

    server.mock_upload_keys().ok().mount().await;
    // The very first upload, before any question, meets a limit of a minute:
    // the reset fails at once, for the user to see.
    server
        .mock_upload_cross_signing_keys()
        .respond_with_code_and_json(
            429,
            json!({
                "errcode": "M_LIMIT_EXCEEDED",
                "error": "Too many requests",
                "retry_after_ms": 60_000,
            }),
        )
        .expect(1)
        .mount()
        .await;

    let started =
        tokio::time::timeout(Duration::from_secs(40), client.encryption().reset_cross_signing())
            .await
            .expect("The limit was waited out");
    started.expect_err("The limit is an error");
}

#[async_test]
async fn test_reset_legacy_auth_next_stage_goes_back_to_the_caller() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let user_id = client.user_id().expect("We should be able to access the user ID by now");

    server.mock_upload_keys().ok().mount().await;

    let flows = json!([{ "stages": ["m.login.password", "m.login.terms"] }]);
    let reset_handle = {
        let _guard = server
            .mock_upload_cross_signing_keys()
            .respond_with_code_and_json(
                401,
                json!({ "session": "s", "flows": flows, "params": {} }),
            )
            .expect(1)
            .mount_as_scoped()
            .await;
        client
            .encryption()
            .reset_cross_signing()
            .await
            .unwrap()
            .expect("We should have received a reset handle")
    };

    // The password is taken, and the homeserver asks for the next stage,
    // with no complaint: that question goes back to the caller once, not
    // the same answer to the homeserver again and again.
    server
        .mock_upload_cross_signing_keys()
        .respond_with_code_and_json(
            401,
            json!({
                "session": "s",
                "flows": flows,
                "completed": ["m.login.password"],
                "params": {},
            }),
        )
        .expect(1)
        .mount()
        .await;

    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());
    let auth =
        uiaa_info.as_password_auth_data(user_id.to_owned().into(), "1234".to_owned()).unwrap();
    let answered = tokio::time::timeout(Duration::from_secs(40), reset_handle.auth(auth))
        .await
        .expect("The next question went back to the homeserver instead of the caller");
    let error = answered.expect_err("The next stage is the caller's to answer");
    let info = error.as_uiaa_response().expect("The homeserver's question");
    assert_eq!(info.completed, vec![uiaa::AuthType::Password]);
}

#[async_test]
async fn test_reset_legacy_auth_offers_no_password_answer_without_the_stage() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let user_id = client.user_id().expect("We should be able to access the user ID by now");

    server.mock_upload_keys().ok().mount().await;
    server
        .mock_upload_cross_signing_keys()
        .respond_with_code_and_json(
            401,
            json!({
                "session": "s",
                "flows": [{ "stages": ["m.login.recaptcha"] }],
                "params": {},
            }),
        )
        .mount()
        .await;

    let reset_handle = client
        .encryption()
        .reset_cross_signing()
        .await
        .unwrap()
        .expect("We should have received a reset handle");
    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());
    assert!(
        uiaa_info.as_password_auth_data(user_id.to_owned().into(), "1234".to_owned()).is_none(),
        "No password answer for a homeserver that does not ask for one",
    );
}

#[async_test]
async fn test_reset_legacy_auth_invalid_password() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let user_id = client.user_id().expect("We should be able to access the user ID by now");

    assert!(
        !client.encryption().cross_signing_status().await.unwrap().is_complete(),
        "Initially we shouldn't have any cross-signin keys",
    );

    server.mock_upload_keys().ok().expect(0).mount().await;

    let reset_handle = {
        let _guard = server
            .mock_upload_cross_signing_keys()
            .error_uiaa_password()
            .expect(1)
            .mount_as_scoped()
            .await;

        client
            .encryption()
            .reset_cross_signing()
            .await
            .unwrap()
            .expect("We should have received a reset handle")
    };

    server.mock_upload_cross_signing_keys().uiaa_invalid_password().expect(1).mount().await;

    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());

    reset_handle
        .auth(
            uiaa_info
                .as_password_auth_data(user_id.to_owned().into(), "wrong-password".to_owned())
                .unwrap(),
        )
        .await
        .expect_err("Resetting with the wrong password should return the error");
}

#[async_test]
async fn test_reset_unstable_oauth() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().logged_in_with_oauth().build().await;

    assert!(
        !client.encryption().cross_signing_status().await.unwrap().is_complete(),
        "Initially we shouldn't have any cross-signing keys",
    );

    server.mock_upload_keys().ok().expect(1).named("Initial device keys upload").mount().await;

    // Return the UIAA response 5 times.
    server
        .mock_upload_cross_signing_keys()
        .uiaa_unstable_oauth()
        .up_to_n_times(5)
        .expect(5)
        .named("Trying to upload the cross-signing keys with UIAA response")
        .mount()
        .await;

    // And finally succeed. This works because the first mocked endpoint that
    // matches the path is used until it is invalidated by `up_to_n_times`.
    server
        .mock_upload_cross_signing_keys()
        .ok()
        .expect(1)
        .named("Succeeding to upload the cross-signing keys")
        .mount()
        .await;

    server
        .mock_upload_cross_signing_signatures()
        .ok()
        .expect(1)
        .named("Final signatures upload")
        .mount()
        .await;

    // First requests gives us a reset handle.
    let reset_handle = client
        .encryption()
        .reset_cross_signing()
        .await
        .unwrap()
        .expect("We should have received a reset handle");

    assert_let!(CrossSigningResetAuthType::OAuth(oauth_info) = reset_handle.auth_type());
    assert_eq!(
        oauth_info.approval_url.as_str(),
        format!("{}/account/?action=org.matrix.cross_signing_reset", server.uri())
    );

    // Then it retries until it succeeds.
    reset_handle.auth(oauth_info.as_auth_data()).await.expect("We should be able to reset the cross-signing keys after some attempts, waiting for the auth issue to allow us to upload");

    assert!(
        client.encryption().cross_signing_status().await.unwrap().is_complete(),
        "After the reset we have the cross-signing available.",
    );
}

#[async_test]
async fn test_reset_stable_oauth() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().logged_in_with_oauth().build().await;

    assert!(
        !client.encryption().cross_signing_status().await.unwrap().is_complete(),
        "Initially we shouldn't have any cross-signing keys",
    );

    let session = "oauth_session";
    let mut expected_oauth = uiaa::OAuth::new();
    expected_oauth.session = Some(session.to_owned());
    let expected_auth_data = uiaa::AuthData::OAuth(expected_oauth);

    server.mock_upload_keys().ok().expect(1).named("Initial device keys upload").mount().await;

    // First, return the UIAA response without expecting the UIAA auth data in
    // the request.
    server
        .mock_upload_cross_signing_keys()
        .uiaa_stable_oauth(session, None)
        .mock_once()
        .named("Trying to upload the cross-signing keys with UIAA response without auth data")
        .mount()
        .await;

    // Then return the UIAA response 5 times while expecting the UIAA auth data
    // in the request.
    let extra_error =
        StandardErrorBody::new(ErrorKind::Forbidden, "Stage not completed".to_owned());
    server
        .mock_upload_cross_signing_keys()
        .expect_uiaa_auth_data(&expected_auth_data)
        .uiaa_stable_oauth(session, Some(&extra_error))
        .up_to_n_times(5)
        .expect(5)
        .named("Trying to upload the cross-signing keys with UIAA response and auth data")
        .mount()
        .await;

    // And finally succeed. This works because the first mocked endpoint that
    // matches the path is used until it is invalidated by `up_to_n_times`.
    server
        .mock_upload_cross_signing_keys()
        .expect_uiaa_auth_data(&expected_auth_data)
        .ok()
        .expect(1)
        .named("Succeeding to upload the cross-signing keys")
        .mount()
        .await;

    server
        .mock_upload_cross_signing_signatures()
        .ok()
        .expect(1)
        .named("Final signatures upload")
        .mount()
        .await;

    // First requests gives us a reset handle.
    let reset_handle = client
        .encryption()
        .reset_cross_signing()
        .await
        .unwrap()
        .expect("We should have received a reset handle");

    assert_let!(CrossSigningResetAuthType::OAuth(oauth_info) = reset_handle.auth_type());
    assert_eq!(
        oauth_info.approval_url.as_str(),
        format!("{}/account/?action=org.matrix.cross_signing_reset", server.uri())
    );

    // Then it retries until it succeeds.
    reset_handle.auth(oauth_info.as_auth_data()).await.expect("We should be able to reset the cross-signing keys after some attempts, waiting for the auth issue to allow us to upload");

    assert!(
        client.encryption().cross_signing_status().await.unwrap().is_complete(),
        "After the reset we have the cross-signing available.",
    );
}

#[async_test]
async fn test_reset_cancel_during_auth_does_not_commit() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let user_id = client.user_id().unwrap();

    // Assert that nothing may be committed or uploaded after cancellation.
    server.mock_upload_cross_signing_signatures().ok().expect(0).mount().await;
    server.mock_upload_keys().ok().expect(0).mount().await;

    // Mock a UIAA response for the cross-signing keys upload, which will get us
    // a reset handle.
    let reset_handle = {
        let _guard =
            server.mock_upload_cross_signing_keys().error_uiaa_password().mount_as_scoped().await;
        client
            .encryption()
            .reset_cross_signing()
            .await
            .unwrap()
            .expect("We should have received a reset handle")
    };

    // The answer takes a while to come back: the reset is cancelled
    // meanwhile. (A question the homeserver asks again goes back to the
    // caller at once, so the cancellation has to meet a request in flight.)
    server
        .mock_upload_cross_signing_keys()
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({
                    "session": "s",
                    "flows": [{ "stages": ["m.login.password"] }],
                    "params": {},
                }))
                .set_delay(Duration::from_secs(5)),
        )
        .mount()
        .await;

    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());
    let auth_data =
        uiaa_info.as_password_auth_data(user_id.to_owned().into(), "1234".to_owned()).unwrap();

    // Spawn a task that will try to authenticate and reset the cross-signing
    // keys.
    let before = requests_to(&server, "/keys/device_signing/upload").await;
    let reset_handle = Arc::new(reset_handle);
    let auth_task = tokio::spawn({
        let handle = reset_handle.clone();
        async move { handle.auth(auth_data).await }
    });

    // Cancel the reset handle once the request is out.
    request_after(&server, "/keys/device_signing/upload", before).await;
    reset_handle.cancel().await;

    auth_task.await.unwrap().expect("A cancelled reset should return Ok without committing");

    // Assert that the store was not updated with the new cross-signing keys.
    assert!(
        !client.encryption().cross_signing_status().await.unwrap().is_complete(),
        "A cancelled reset must not commit the new identity to the store",
    );
}

// Changed for Dirac: the tests below force the interleavings of an identity
// reset with an app that stops, an answer that is lost and a homeserver that
// serves outdated keys, against the identity archive of the `OlmMachine`
// (see `matrix_sdk_base::crypto::identity_archive`).

/// A client of `@alice:example.org` on a store kept in `dir`, so that it can
/// be started again.
async fn alice_on_disk(server: &MatrixMockServer, dir: &std::path::Path) -> matrix_sdk::Client {
    let client = server
        .client_builder_for_crypto_end_to_end(
            ruma::user_id!("@alice:example.org"),
            ruma::device_id!("ALICEDEVICE"),
        )
        .on_builder(|builder| builder.sqlite_store(dir, None))
        .build()
        .await;
    client.encryption().wait_for_e2ee_initialization_tasks().await;
    client
}

/// The master key of the client's own identity as the client knows it.
async fn own_master_key(client: &matrix_sdk::Client) -> String {
    client
        .encryption()
        .get_user_identity(client.user_id().unwrap())
        .await
        .unwrap()
        .expect("the client should know its own identity")
        .master_key()
        .get_first_key()
        .unwrap()
        .to_base64()
}

/// Whether the client holds the private keys of its own identity, as the
/// homeserver serves it, and its device is signed by them.
async fn holds_its_identity(client: &matrix_sdk::Client) -> bool {
    let encryption = client.encryption();
    let user_id = client.user_id().unwrap();
    encryption.request_user_identity(user_id).await.unwrap();

    encryption.cross_signing_status().await.is_some_and(|status| status.is_complete())
        && encryption
            .get_user_identity(user_id)
            .await
            .unwrap()
            .is_some_and(|identity| identity.is_verified())
        && encryption
            .get_own_device()
            .await
            .unwrap()
            .is_some_and(|device| device.is_cross_signed_by_owner())
}

/// The client asks the homeserver for its own keys once.
async fn ask(client: &matrix_sdk::Client) {
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
}

/// The archive's status of the identity with the given master key, if it is
/// archived.
async fn status(client: &matrix_sdk::Client, master_key: &str) -> Option<Status> {
    let olm = client.olm_machine_for_testing().await;
    let archived = olm.as_ref().unwrap().archived_identities().await.unwrap();
    archived.into_iter().find(|(key, _)| key == master_key).map(|(_, status)| status)
}

/// Where the latest reset attempt of the client stands.
async fn attempt(client: &matrix_sdk::Client) -> Option<AttemptState> {
    client.encryption().identity_archive_state().await.unwrap().attempt
}

/// Moves the clock of the client's identity archive forward.
async fn days_pass(client: &matrix_sdk::Client, days: u64) {
    let olm = client.olm_machine_for_testing().await;
    olm.as_ref().unwrap().advance_archive_clock(Duration::from_secs(days * 24 * 60 * 60));
}

/// The master key of the private identity the client has in use.
async fn in_use(client: &matrix_sdk::Client) -> Option<String> {
    let olm = client.olm_machine_for_testing().await;
    olm.as_ref().unwrap().installed_master_key().await
}

/// Another device of `@alice:example.org` resets the identity. Returns the
/// master key of the identity it made.
async fn reset_on_another_device(server: &MatrixMockServer) -> String {
    let other = server
        .client_builder_for_crypto_end_to_end(
            ruma::user_id!("@alice:example.org"),
            ruma::device_id!("OTHERDEVICE"),
        )
        .build()
        .await;
    server.mock_sync().ok_and_run(&other, |_| {}).await;
    assert!(other.encryption().reset_cross_signing().await.unwrap().is_none());
    own_master_key(&other).await
}

/// A client with an identity of its own, which the homeserver has.
async fn alice_with_identity(
    server: &MatrixMockServer,
    dir: &std::path::Path,
) -> (matrix_sdk::Client, String) {
    let client = alice_on_disk(server, dir).await;
    server.mock_sync().ok_and_run(&client, |_| {}).await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    assert!(holds_its_identity(&client).await);
    let master_key = own_master_key(&client).await;
    (client, master_key)
}

/// Starts a reset of `client` and stops it once the homeserver received its
/// request to `path`, which a mock leaves without an answer. Waits for the
/// request rather than for a time, as a busy machine can take seconds to send
/// it.
async fn stop_reset_once_sent(server: &MatrixMockServer, client: &matrix_sdk::Client, path: &str) {
    let before = requests_to(server, path).await;
    let encryption = client.encryption();
    tokio::select! {
        reset = encryption.reset_cross_signing() => {
            panic!("the reset should still wait for its answer: {:?}", reset.map(|_| ()))
        }
        () = request_after(server, path, before) => {}
    }
}

/// The number of requests to `path` the homeserver received.
async fn requests_to(server: &MatrixMockServer, path: &str) -> usize {
    let requests = server.server().received_requests().await.unwrap();
    requests.iter().filter(|request| request.url.path().ends_with(path)).count()
}

/// Waits until the homeserver received more than `before` requests to `path`.
async fn request_after(server: &MatrixMockServer, path: &str, before: usize) {
    while requests_to(server, path).await <= before {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The app stops while the homeserver takes the keys of a reset, before the
/// answer arrives. Returns the old master key.
async fn stop_while_a_reset_goes_out(server: &MatrixMockServer, dir: &std::path::Path) -> String {
    let (client, old_key) = alice_with_identity(server, dir).await;
    let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
    stop_reset_once_sent(server, &client, "/keys/device_signing/upload").await;
    old_key
}

/// The keys of `@alice:example.org` as the homeserver serves them.
async fn served_keys(server: &MatrixMockServer) -> Value {
    let body = json!({ "device_keys": { "@alice:example.org": [] } });
    let served = reqwest::Client::new()
        .post(format!("{}/_matrix/client/v3/keys/query", server.server().uri()))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    serde_json::from_str(&served).unwrap()
}

/// The first key of a cross-signing key in served keys.
fn first_key(served: &Value, kind: &str) -> String {
    served[kind]["@alice:example.org"]["keys"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

/// The homeserver answers key queries with `served`, until the switch is
/// dropped.
async fn serve_keys(server: &MatrixMockServer, served: Value) -> MockSwitch {
    let switch = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/query"))
        .and(switch.matcher())
        .respond_with(ResponseTemplate::new(200).set_body_json(served))
        .with_priority(1)
        .mount(server.server())
        .await;
    switch
}

/// An answer to a key query that serves no identity of ours.
fn no_identity() -> Value {
    json!({
        "device_keys": {},
        "failures": {},
        "master_keys": {},
        "self_signing_keys": {},
        "user_signing_keys": {},
    })
}

/// A reset handle of `client` that waits for the password, and the switch of
/// the mock that asks for it.
async fn reset_waiting_for_the_password(
    server: &MatrixMockServer,
    client: &matrix_sdk::Client,
) -> (matrix_sdk::encryption::CrossSigningResetHandle, MockSwitch) {
    let approval = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
        .and(approval.matcher())
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "flows": [{ "stages": ["m.login.password"] }],
            "params": {},
            "session": "dummy",
        })))
        .with_priority(1)
        .mount(server.server())
        .await;
    let handle = client.encryption().reset_cross_signing().await.unwrap().expect("a reset handle");
    (handle, approval)
}

/// The password `auth` answers with.
fn password(
    handle: &matrix_sdk::encryption::CrossSigningResetHandle,
    client: &matrix_sdk::Client,
) -> uiaa::AuthData {
    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = handle.auth_type());
    uiaa_info
        .as_password_auth_data(client.user_id().unwrap().to_owned().into(), "1234".to_owned())
        .expect("the homeserver asks for the password")
}

/// The uploads of cross-signing keys the homeserver received.
async fn key_uploads(server: &MatrixMockServer) -> Vec<Value> {
    let requests = server.server().received_requests().await.unwrap();
    requests
        .iter()
        .filter(|request| request.url.path().ends_with("/keys/device_signing/upload"))
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect()
}

/// The number of uploads of cross-signing keys with the given master key the
/// homeserver received.
async fn uploads_of(server: &MatrixMockServer, master_key: &str) -> usize {
    key_uploads(server)
        .await
        .iter()
        .filter(|upload| uploaded_master_key(upload) == master_key)
        .count()
}

/// The master key an upload of cross-signing keys carried.
fn uploaded_master_key(upload: &Value) -> String {
    upload["master_key"]["keys"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

/// The app stops after the homeserver accepted the keys of a reset, before
/// the answer arrives. Without the new identity archived, the device would
/// keep the old private keys while the homeserver has the new identity: no
/// device could sign anything anymore. Started again, it asks for its keys,
/// and the answer that serves exactly the open attempt's keys puts them in
/// use. Nothing is uploaded again.
#[async_test]
async fn test_reset_whose_answer_never_came_is_in_use_after_a_restart() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;

    // Settled as the app starts, before anything asks for the keys.
    let client = alice_on_disk(&server, dir.path()).await;
    assert!(client.encryption().cross_signing_status().await.unwrap().is_complete());
    let new_key = own_master_key(&client).await;
    assert_ne!(new_key, old_key);
    assert_eq!(in_use(&client).await, Some(new_key.clone()));
    assert!(holds_its_identity(&client).await);
    assert_eq!(attempt(&client).await, Some(AttemptState::Activated));
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));
    assert_eq!(
        status(&client, &old_key).await,
        Some(Status::Retired { by: RetiredBy::OwnReset }),
        "the replaced identity stays archived"
    );
    assert_eq!(uploads_of(&server, &new_key).await, 1, "nothing is uploaded again");
}

/// The homeserver accepted the keys of a reset and the answer is a server
/// error, as a gateway that gave up waiting sends. The upload isn't sent
/// again: the reset asks the homeserver, and finishes.
#[async_test]
async fn test_reset_answered_with_a_server_error_is_done() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    {
        let _error = server.mock_accepted_cross_signing_upload(UnheardAnswer::ServerError).await;
        let handle = client.encryption().reset_cross_signing().await.unwrap();
        assert!(handle.is_none(), "the reset should be done");
    }

    assert!(holds_its_identity(&client).await);
    let new_key = own_master_key(&client).await;
    assert_ne!(new_key, old_key);
    assert_eq!(uploads_of(&server, &new_key).await, 1, "the upload is sent once");
}

/// The homeserver refuses the keys of a reset: the device keeps its identity,
/// also after a restart. The refused keys stay archived, and the attempt is
/// over.
#[async_test]
async fn test_refused_reset_keeps_the_identity() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    {
        let refusal = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .and(refusal.matcher())
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({ "errcode": "M_FORBIDDEN", "error": "No." })),
            )
            .with_priority(1)
            .mount(server.server())
            .await;
        client.encryption().reset_cross_signing().await.unwrap_err();
    }
    let refused = uploaded_master_key(key_uploads(&server).await.last().unwrap());
    assert_eq!(status(&client, &refused).await, Some(Status::Pending));
    assert_eq!(attempt(&client).await, Some(AttemptState::Ended { why: Ended::Refused }));
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, old_key);

    drop(client);
    let client = alice_on_disk(&server, dir.path()).await;
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, old_key);
}

/// The app stops while it uploads the keys of a reset, which never reach the
/// homeserver. Started again, the device keeps its identity, and a new reset
/// works.
#[async_test]
async fn test_reset_that_never_arrived_is_not_used_after_a_restart() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    {
        let lost = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .and(lost.matcher())
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(600)))
            .with_priority(1)
            .mount(server.server())
            .await;
        stop_reset_once_sent(&server, &client, "/keys/device_signing/upload").await;
    }
    drop(client);

    let client = alice_on_disk(&server, dir.path()).await;
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, old_key);
    assert_eq!(status(&client, &old_key).await, Some(Status::Active));

    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
}

/// The app stops while the homeserver takes the keys of a reset, and after
/// the restart the homeserver serves no identity for a while. The user starts
/// a new reset, which waits for the password, and cancels it. The newer reset
/// ended the first one's attempt: when the homeserver serves the first one's
/// keys at last, as after a delayed upload, they stay archived and are not
/// put in use. Only a verification does that.
#[async_test]
async fn test_delayed_upload_of_a_superseded_reset_needs_verification() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;
    let first = first_key(&served_keys(&server).await, "master_keys");

    let silent = serve_keys(&server, no_identity()).await;
    let client = alice_on_disk(&server, dir.path()).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, Some(old_key.clone()), "an empty answer changes nothing");
    assert_eq!(attempt(&client).await, Some(AttemptState::Dispatched));

    let (second, password) = reset_waiting_for_the_password(&server, &client).await;
    second.cancel().await;
    drop(password);
    assert_eq!(attempt(&client).await, Some(AttemptState::Ended { why: Ended::Cancelled }));
    assert_eq!(status(&client, &first).await, Some(Status::Pending));

    drop(silent);
    ask(&client).await;
    assert_eq!(own_master_key(&client).await, first);
    assert_eq!(in_use(&client).await, None);
    assert!(!client.encryption().cross_signing_status().await.unwrap().has_master);
    assert_eq!(status(&client, &first).await, Some(Status::Pending), "its keys stay archived");
    assert_eq!(
        status(&client, &old_key).await,
        Some(Status::Retired { by: RetiredBy::OtherIdentity })
    );
}

/// As above, and the user gives the password: the new reset is in use. The
/// first one's keys and the replaced identity stay archived until the user
/// keeps the new recovery key.
#[async_test]
async fn test_reset_after_an_unfinished_one_keeps_its_keys_until_the_new_key_is_kept() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;
    let first = first_key(&served_keys(&server).await, "master_keys");

    let silent = serve_keys(&server, no_identity()).await;
    let client = alice_on_disk(&server, dir.path()).await;
    ask(&client).await;

    let (second, password) = reset_waiting_for_the_password(&server, &client).await;
    drop(password);
    drop(silent);
    assert!(second.auth(self::password(&second, &client)).await.unwrap());
    assert!(holds_its_identity(&client).await);
    let new_key = own_master_key(&client).await;
    assert_ne!(new_key, first);
    assert_eq!(attempt(&client).await, Some(AttemptState::Activated));
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));
    assert_eq!(status(&client, &first).await, Some(Status::Pending), "answers erase nothing");
    assert_eq!(status(&client, &old_key).await, Some(Status::Retired { by: RetiredBy::OwnReset }));

    // A reset whose identity is not the one in use erases nothing.
    client.encryption().retire_replaced_identities(&first).await.unwrap();
    assert_eq!(status(&client, &old_key).await, Some(Status::Retired { by: RetiredBy::OwnReset }));

    // The user keeps the new recovery key: the replaced identities go.
    client.encryption().retire_replaced_identities(&new_key).await.unwrap();
    assert_eq!(status(&client, &first).await, None);
    assert_eq!(status(&client, &old_key).await, None);
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));
}

/// Earlier versions kept the identities of resets under keys of their own in
/// the store, as a list or as one identity. After the update they are in the
/// archive, retired: whether they were ever in use is unknown, so only a
/// verification puts them in use. The earlier values are gone.
#[async_test]
async fn test_identities_earlier_versions_saved_are_archived() {
    const ARCHIVE: &str = "dirac.identity_archive";
    const EARLIER: [&str; 5] = [
        "dirac.kept_cross_signing_identities",
        "dirac.pending_cross_signing_resets",
        "dirac.pending_cross_signing_reset",
        "dirac.pending_cross_signing_reset_sent",
        "dirac.replaced_master_keys",
    ];
    for form in 0..3 {
        let server = MatrixMockServer::new().await;
        server.mock_crypto_endpoints_preset().await;
        let dir = tempfile::tempdir().unwrap();
        let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;
        let first = first_key(&served_keys(&server).await, "master_keys");

        let silent = serve_keys(&server, no_identity()).await;
        let client = alice_on_disk(&server, dir.path()).await;
        {
            let olm = client.olm_machine_for_testing().await;
            let store = olm.as_ref().unwrap().store();
            let archive = store.get_custom_value(ARCHIVE).await.unwrap().expect("the archive");
            let archive: Value = serde_json::from_slice(&archive).unwrap();
            let identity = archive["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["status"]["kind"] == "pending")
                .expect("the reset whose answer never came")["identity"]
                .clone();
            store.remove_custom_value(ARCHIVE).await.unwrap();
            let (key, value) = match form {
                0 => (EARLIER[0], json!([{ "identity": identity, "kept": 0, "completed": null }])),
                1 => (EARLIER[1], json!([{ "master_key": first, "identity": identity }])),
                _ => (EARLIER[2], identity),
            };
            store.set_custom_value(key, serde_json::to_vec(&value).unwrap()).await.unwrap();
            let sent = first.as_bytes().to_vec();
            store.set_custom_value(EARLIER[3], sent).await.unwrap();
        }
        drop(client);

        let client = alice_on_disk(&server, dir.path()).await;
        assert_eq!(in_use(&client).await, Some(old_key));
        assert_eq!(
            status(&client, &first).await,
            Some(Status::Retired { by: RetiredBy::OtherIdentity }),
            "form {form}"
        );
        drop(silent);
        ask(&client).await;
        assert_eq!(own_master_key(&client).await, first);
        assert_eq!(in_use(&client).await, None, "only a verification puts them in use");
        assert!(status(&client, &first).await.is_some(), "form {form}");
        let olm = client.olm_machine_for_testing().await;
        let store = olm.as_ref().unwrap().store();
        for earlier in EARLIER {
            assert!(store.get_custom_value(earlier).await.unwrap().is_none(), "{earlier}");
        }
    }
}

/// A homeserver keeps serving the identity a reset replaced for a while,
/// also after the app is started again. The new identity's keys are set
/// aside while it does, never lost, and the old ones are not put back in
/// use; the next answer that serves the new identity puts its keys back.
#[async_test]
async fn test_outdated_answers_never_lose_the_new_keys() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    let outdated = server.mock_query_keys_as_now().await;
    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    let new_key = uploaded_master_key(key_uploads(&server).await.last().unwrap());
    assert_ne!(new_key, old_key);
    ask(&client).await;
    assert_eq!(in_use(&client).await, None, "the replaced identity is not put back in use");
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));
    assert_eq!(status(&client, &old_key).await, Some(Status::Retired { by: RetiredBy::OwnReset }));

    drop(client);
    let client = alice_on_disk(&server, dir.path()).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, None);
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));

    drop(outdated);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, new_key);
    assert_eq!(in_use(&client).await, Some(new_key.clone()));
    assert_eq!(uploads_of(&server, &new_key).await, 1, "nothing is uploaded again");
}

/// Two resets whose answers never came, both taken by the homeserver one
/// after the other. Served, the first one's keys are put in use. An outdated
/// answer that serves them keeps them in use while the second one's attempt
/// is open, and the second one's keys are put in use once served.
#[async_test]
async fn test_either_of_two_lost_uploads_is_used_when_served() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    stop_while_a_reset_goes_out(&server, dir.path()).await;
    let first_answer = served_keys(&server).await;
    let first = first_key(&first_answer, "master_keys");

    let client = alice_on_disk(&server, dir.path()).await;
    assert_eq!(in_use(&client).await, Some(first.clone()));
    {
        let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
        stop_reset_once_sent(&server, &client, "/keys/device_signing/upload").await;
    }
    let second = first_key(&served_keys(&server).await, "master_keys");
    assert_ne!(second, first);
    drop(client);

    let earlier = serve_keys(&server, first_answer).await;
    let client = alice_on_disk(&server, dir.path()).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, Some(first.clone()));
    assert_eq!(status(&client, &second).await, Some(Status::Pending));
    assert_eq!(attempt(&client).await, Some(AttemptState::Dispatched));

    drop(earlier);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, second);
    assert_eq!(attempt(&client).await, Some(AttemptState::Activated));
    assert_eq!(status(&client, &first).await, Some(Status::Retired { by: RetiredBy::OwnReset }));
}

/// Answers that serve the replaced identity, the new one, and the replaced
/// one again, across restarts, after a reset whose answer never came. The
/// identity in use is always one this device has in use for what is served,
/// two answers that serve the new keys put them in use once, they are never
/// lost, and nothing is uploaded again.
#[async_test]
async fn test_replayed_answers_across_restarts_upload_nothing() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let old_answer = served_keys(&server).await;
    {
        let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
        stop_reset_once_sent(&server, &client, "/keys/device_signing/upload").await;
    }
    drop(client);
    let new_key = first_key(&served_keys(&server).await, "master_keys");
    let uploads = key_uploads(&server).await.len();

    // Outdated answers, before and after a restart: the old keys stay in
    // use, and the attempt stays open.
    let outdated = serve_keys(&server, old_answer.clone()).await;
    for _ in 0..2 {
        let client = alice_on_disk(&server, dir.path()).await;
        ask(&client).await;
        assert_eq!(in_use(&client).await, Some(old_key.clone()));
        assert_eq!(attempt(&client).await, Some(AttemptState::Dispatched));
    }
    drop(outdated);

    // Two answers that serve the new keys: the first puts them in use.
    let client = alice_on_disk(&server, dir.path()).await;
    ask(&client).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, Some(new_key.clone()));
    assert_eq!(attempt(&client).await, Some(AttemptState::Activated));
    assert!(holds_its_identity(&client).await);

    // A replayed outdated answer sets them aside, also across a restart.
    let outdated = serve_keys(&server, old_answer).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, None);
    drop(client);
    let client = alice_on_disk(&server, dir.path()).await;
    assert_eq!(in_use(&client).await, None);
    drop(client);
    drop(outdated);

    // The next answer that serves them, at the start, puts them back.
    let client = alice_on_disk(&server, dir.path()).await;
    assert_eq!(in_use(&client).await, Some(new_key.clone()));
    assert!(holds_its_identity(&client).await);
    assert_eq!(status(&client, &old_key).await, Some(Status::Retired { by: RetiredBy::OwnReset }));
    assert_eq!(key_uploads(&server).await.len(), uploads, "nothing is uploaded again");
}

/// After a reset whose answer never came, the homeserver serves an identity
/// another device made: the attempt ends. The new keys, served later, are
/// not put in use; only a verification does that.
#[async_test]
async fn test_an_unrelated_answer_ends_the_attempt() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;
    let our_answer = served_keys(&server).await;
    let our_key = first_key(&our_answer, "master_keys");
    let their_key = reset_on_another_device(&server).await;
    assert_ne!(their_key, our_key);

    // The answer at the start serves their identity.
    let client = alice_on_disk(&server, dir.path()).await;
    assert_eq!(own_master_key(&client).await, their_key);
    assert_eq!(in_use(&client).await, None);
    assert_eq!(attempt(&client).await, Some(AttemptState::Ended { why: Ended::Conflict }));
    assert_eq!(
        status(&client, &old_key).await,
        Some(Status::Retired { by: RetiredBy::OtherIdentity })
    );

    let _late = serve_keys(&server, our_answer).await;
    ask(&client).await;
    assert_eq!(own_master_key(&client).await, our_key);
    assert_eq!(in_use(&client).await, None);
    assert_eq!(status(&client, &our_key).await, Some(Status::Pending));
}

/// Another device of the account resets the identity after this one did.
/// This device has no private keys for it, the ordinary "needs verification"
/// state. Its own identity is retired with its keys archived: an outdated
/// answer that serves it again does not put them back in use, only a
/// verification does.
#[async_test]
async fn test_identity_reset_on_another_device_needs_verification() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    let our_key = own_master_key(&client).await;
    assert_ne!(our_key, old_key);
    let our_answer = served_keys(&server).await;

    let their_key = reset_on_another_device(&server).await;
    assert_ne!(their_key, our_key);

    ask(&client).await;
    assert_eq!(own_master_key(&client).await, their_key);
    assert!(!client.encryption().cross_signing_status().await.unwrap().has_master);
    assert_eq!(in_use(&client).await, None);
    let retired = Some(Status::Retired { by: RetiredBy::OtherIdentity });
    assert_eq!(status(&client, &our_key).await, retired);

    let _outdated = serve_keys(&server, our_answer).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, None);
    assert_eq!(status(&client, &our_key).await, retired);
}

/// The upload of a reset's keys fails with a server error before it reaches
/// the homeserver. It isn't sent again: the reset asks the homeserver, which
/// still has the old identity, the reset fails, and the device keeps its
/// identity.
#[async_test]
async fn test_reset_that_failed_before_arriving_is_an_error() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    let before = key_uploads(&server).await.len();
    {
        let unreachable = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .and(unreachable.matcher())
            .respond_with(ResponseTemplate::new(502))
            .with_priority(1)
            .mount(server.server())
            .await;
        client.encryption().reset_cross_signing().await.unwrap_err();
    }
    assert_eq!(key_uploads(&server).await.len(), before + 1, "the upload is sent once");
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, old_key);

    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
}

/// Answers that serve a completed reset erase nothing: the identity it
/// replaced stays archived, retired, until the user keeps the new recovery
/// key. An outdated answer that serves the replaced identity sets the new
/// keys aside and does not put the old ones back in use.
#[async_test]
async fn test_answers_erase_no_archived_identity() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let old_answer = served_keys(&server).await;
    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    let new_key = own_master_key(&client).await;

    for _ in 0..3 {
        ask(&client).await;
    }
    assert_eq!(status(&client, &old_key).await, Some(Status::Retired { by: RetiredBy::OwnReset }));
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));

    {
        let _outdated = serve_keys(&server, old_answer).await;
        ask(&client).await;
        assert_eq!(own_master_key(&client).await, old_key);
        assert_eq!(in_use(&client).await, None);
    }
    ask(&client).await;
    assert_eq!(in_use(&client).await, Some(new_key.clone()));

    client.encryption().retire_replaced_identities(&new_key).await.unwrap();
    assert_eq!(status(&client, &old_key).await, None);
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));
}

/// An answer whose identity of ours the device skips as invalid, here one
/// without its self-signing key, changes nothing.
#[async_test]
async fn test_an_invalid_answer_changes_nothing() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    let new_key = own_master_key(&client).await;

    let mut invalid = served_keys(&server).await;
    invalid["self_signing_keys"] = json!({});
    {
        let _invalid = serve_keys(&server, invalid).await;
        ask(&client).await;
    }
    assert_eq!(in_use(&client).await, Some(new_key.clone()));
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));
    assert_eq!(status(&client, &old_key).await, Some(Status::Retired { by: RetiredBy::OwnReset }));
}

/// The app stops while the homeserver takes a reset's keys, and asks for
/// them only 91 days later, when the attempt expired: the answer that serves
/// exactly its keys still puts them in use, as this device holds every key of
/// the identity the homeserver serves, which it made. Nothing is uploaded.
#[async_test]
async fn test_an_answer_serving_an_expired_attempt_s_keys_puts_them_in_use() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;
    let new_key = first_key(&served_keys(&server).await, "master_keys");

    let silent = serve_keys(&server, no_identity()).await;
    let client = alice_on_disk(&server, dir.path()).await;
    assert_eq!(attempt(&client).await, Some(AttemptState::Dispatched));
    days_pass(&client, 91).await;
    assert_eq!(attempt(&client).await, Some(AttemptState::Ended { why: Ended::Expired }));

    drop(silent);
    let uploads = key_uploads(&server).await.len();
    ask(&client).await;
    assert_eq!(own_master_key(&client).await, new_key);
    assert_eq!(in_use(&client).await, Some(new_key.clone()));
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));
    assert_eq!(status(&client, &old_key).await, Some(Status::Retired { by: RetiredBy::OwnReset }));
    assert_eq!(attempt(&client).await, Some(AttemptState::Activated));
    assert!(holds_its_identity(&client).await);
    assert_eq!(key_uploads(&server).await.len(), uploads, "nothing is uploaded");
}

/// The homeserver serves the identity a reset replaced for more than 90 days:
/// the new identity's keys, set aside meanwhile, stay archived, and the next
/// answer that serves them doesn't put them back in use by itself.
#[async_test]
async fn test_age_ends_only_the_automatic_use_of_a_set_aside_identity() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, _) = alice_with_identity(&server, dir.path()).await;

    let outdated = server.mock_query_keys_as_now().await;
    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    let new_key = uploaded_master_key(key_uploads(&server).await.last().unwrap());
    ask(&client).await;
    assert_eq!(in_use(&client).await, None);

    days_pass(&client, 91).await;
    drop(outdated);
    ask(&client).await;
    assert_eq!(own_master_key(&client).await, new_key);
    assert_eq!(in_use(&client).await, None);
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));
}

/// Nothing is uploaded again by itself: an account without an identity,
/// whose reset the homeserver refused, sets up a new identity, not the
/// archived one. The refused keys stay archived.
#[async_test]
async fn test_setup_makes_a_new_identity_beside_the_archived_ones() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let client = alice_on_disk(&server, dir.path()).await;
    server.mock_sync().ok_and_run(&client, |_| {}).await;

    {
        let refusal = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .and(refusal.matcher())
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({ "errcode": "M_FORBIDDEN", "error": "No." })),
            )
            .with_priority(1)
            .mount(server.server())
            .await;
        client.encryption().reset_cross_signing().await.unwrap_err();
    }
    let refused = uploaded_master_key(key_uploads(&server).await.last().unwrap());
    assert_eq!(status(&client, &refused).await, Some(Status::Pending));

    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    let uploads = key_uploads(&server).await;
    assert_eq!(uploads.len(), 2, "the setup uploads once");
    assert_ne!(uploaded_master_key(&uploads[1]), refused);
    assert!(holds_its_identity(&client).await);
    assert_eq!(status(&client, &refused).await, Some(Status::Pending));
}

/// The user approves a reset, the homeserver takes its keys and a gateway
/// answers with an error, and the homeserver serves the new keys only later.
/// The app cancels the reset that seemed to fail, which ends its attempt.
/// Once the homeserver serves the new identity, exactly the keys this device
/// holds, they are put in use: the reset happened after all.
#[async_test]
async fn test_cancelled_reset_whose_upload_arrived_is_put_in_use() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let user_id = client.user_id().unwrap().to_owned();

    let handle = {
        let approval = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .and(approval.matcher())
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "flows": [{ "stages": ["m.login.password"] }],
                "params": {},
                "session": "dummy",
            })))
            .with_priority(1)
            .mount(server.server())
            .await;
        client.encryption().reset_cross_signing().await.unwrap().expect("a reset handle")
    };

    {
        let _slow = server.mock_query_keys_as_now().await;
        let _error = server.mock_accepted_cross_signing_upload(UnheardAnswer::ServerError).await;
        assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = handle.auth_type());
        handle
            .auth(
                uiaa_info.as_password_auth_data(user_id.clone().into(), "1234".to_owned()).unwrap(),
            )
            .await
            .unwrap_err();
        handle.cancel().await;
        assert_eq!(own_master_key(&client).await, old_key);
    }

    let new_key = first_key(&served_keys(&server).await, "master_keys");
    assert_ne!(new_key, old_key);
    ask(&client).await;
    assert_eq!(own_master_key(&client).await, new_key);
    assert_eq!(in_use(&client).await, Some(new_key.clone()));
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));
    assert_eq!(attempt(&client).await, Some(AttemptState::Activated));
    assert!(holds_its_identity(&client).await);
}

/// The user gives the password, the homeserver takes the keys and the answer
/// is lost; asking the homeserver finds the new identity there. `auth` says
/// that the reset is done: it is.
#[async_test]
async fn test_approved_reset_whose_answer_was_lost_is_done() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let (handle, approval) = reset_waiting_for_the_password(&server, &client).await;
    drop(approval);

    let _error = server.mock_accepted_cross_signing_upload(UnheardAnswer::ServerError).await;
    assert!(handle.auth(password(&handle, &client)).await.unwrap(), "the reset should be done");

    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
    assert_eq!(attempt(&client).await, Some(AttemptState::Activated));
}

/// The app cancels a reset while the upload of its keys is under way, and
/// the homeserver takes them. The cancellation waits for that upload's
/// answer: an upload that went out is never taken back, and the homeserver
/// took the keys, which this device holds; served, they are in use. No upload
/// goes out after the cancellation.
#[async_test]
async fn test_reset_cancelled_while_its_keys_go_out_is_in_use_once_served() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let (handle, approval) = reset_waiting_for_the_password(&server, &client).await;
    drop(approval);

    let late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
    let handle = Arc::new(handle);
    let before = key_uploads(&server).await.len();
    let auth = tokio::spawn({
        let handle = handle.clone();
        let auth = password(&handle, &client);
        async move { handle.auth(auth).await }
    });
    while key_uploads(&server).await.len() == before {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    handle.cancel().await;
    auth.abort();
    drop(late);
    drop(handle);

    let uploads = key_uploads(&server).await.len();
    let new_key = first_key(&served_keys(&server).await, "master_keys");
    assert_ne!(new_key, old_key);
    ask(&client).await;
    assert_eq!(in_use(&client).await, Some(new_key.clone()));
    assert_eq!(status(&client, &new_key).await, Some(Status::Active));
    assert_eq!(key_uploads(&server).await.len(), uploads, "nothing went out after the cancel");
}

/// The app stops while a reset waits for the password: the homeserver took
/// nothing. Started again, the device keeps its identity in use; the new one
/// is archived, as its keys went out with the first try, and never used.
#[async_test]
async fn test_reset_waiting_for_the_password_is_not_used_after_a_restart() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let (handle, approval) = reset_waiting_for_the_password(&server, &client).await;
    let waiting = uploaded_master_key(key_uploads(&server).await.last().unwrap());
    drop(approval);
    drop(handle);
    drop(client);

    let client = alice_on_disk(&server, dir.path()).await;
    assert_eq!(status(&client, &waiting).await, Some(Status::Pending));
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, old_key);
}

/// The homeserver takes the keys of a reset, and the app stops before the
/// signatures of the new identity went out. Started again, the device sends
/// them: without them, it isn't verified by its own identity.
#[async_test]
async fn test_signatures_of_a_reset_go_out_after_a_restart() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    {
        let lost = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/signatures/upload"))
            .and(lost.matcher())
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(600)))
            .with_priority(1)
            .mount(server.server())
            .await;
        stop_reset_once_sent(&server, &client, "/keys/signatures/upload").await;
    }
    drop(client);

    let client = alice_on_disk(&server, dir.path()).await;
    assert_ne!(own_master_key(&client).await, old_key);
    assert!(holds_its_identity(&client).await);
}

/// The homeserver takes the keys of a reset and turns the signatures of the
/// new identity away for now, under its rate limit. They stay owed, and go
/// out after a restart.
#[async_test]
async fn test_rate_limited_signatures_of_a_reset_go_out_after_a_restart() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    {
        let limited = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/signatures/upload"))
            .and(limited.matcher())
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "errcode": "M_LIMIT_EXCEEDED",
                "error": "Too many requests",
                "retry_after_ms": 2000,
            })))
            .with_priority(1)
            .mount(server.server())
            .await;
        client.encryption().reset_cross_signing().await.expect_err("the signatures wait");
    }
    drop(client);

    let client = alice_on_disk(&server, dir.path()).await;
    assert_ne!(own_master_key(&client).await, old_key);
    assert!(holds_its_identity(&client).await);
}

/// A reset started while another one uploads its keys waits for that upload.
/// The homeserver took the first reset's keys, and the second one replaces
/// that identity.
#[async_test]
async fn test_reset_waits_for_an_upload_under_way() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let (first, approval) = reset_waiting_for_the_password(&server, &client).await;
    drop(approval);

    let late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
    let first = Arc::new(first);
    let before = key_uploads(&server).await.len();
    let auth = tokio::spawn({
        let first = first.clone();
        let auth = password(&first, &client);
        async move { first.auth(auth).await }
    });
    while key_uploads(&server).await.len() == before {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let first_key = uploaded_master_key(key_uploads(&server).await.last().unwrap());

    let second = tokio::spawn({
        let client = client.clone();
        async move { client.encryption().reset_cross_signing().await.unwrap().is_none() }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!second.is_finished(), "the second reset should wait for the upload");
    assert_eq!(key_uploads(&server).await.len(), before + 1, "only the first upload is out");

    drop(late);
    auth.abort();
    assert!(second.await.unwrap(), "the second reset should be done");
    let second_key = own_master_key(&client).await;
    assert_ne!(second_key, old_key);
    assert_ne!(second_key, first_key);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, second_key);
}

/// A reset that waits for the password is superseded by a newer one: given
/// the password later, it uploads nothing, and the newer one goes on.
#[async_test]
async fn test_newer_reset_supersedes_one_waiting_for_the_password() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let (first, approval) = reset_waiting_for_the_password(&server, &client).await;
    let second = client.encryption().reset_cross_signing().await.unwrap().expect("a reset handle");
    drop(approval);

    let before = key_uploads(&server).await.len();
    assert!(!first.auth(password(&first, &client)).await.unwrap(), "the first was superseded");
    assert_eq!(key_uploads(&server).await.len(), before, "nothing should have gone out");
    assert_eq!(own_master_key(&client).await, old_key);

    assert!(second.auth(password(&second, &client)).await.unwrap());
    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
}

#[async_test]
async fn test_every_caller_waits_for_the_initialization_tasks() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let client = server
        .client_builder_for_crypto_end_to_end(
            ruma::user_id!("@alice:example.org"),
            ruma::device_id!("ALICEDEVICE"),
        )
        .on_builder(|builder| {
            builder.with_encryption_settings(matrix_sdk::encryption::EncryptionSettings {
                auto_enable_cross_signing: true,
                ..Default::default()
            })
        })
        .build()
        .await;
    let encryption = client.encryption();

    let identity_set_up = || async {
        encryption.cross_signing_status().await.is_some_and(|status| status.is_complete())
    };
    let first = async {
        encryption.wait_for_e2ee_initialization_tasks().await;
        identity_set_up().await
    };
    let second = async {
        encryption.wait_for_e2ee_initialization_tasks().await;
        identity_set_up().await
    };
    let (first, second) = futures_util::future::join(first, second).await;
    assert!(first, "the first caller should wait for the identity");
    assert!(second, "the second caller should wait for the identity too");

    // An app that sets the identity up after waiting keeps the one there.
    let master_key = own_master_key(&client).await;
    encryption.bootstrap_cross_signing_if_needed(None).await.unwrap();
    assert_eq!(own_master_key(&client).await, master_key);
}

/// The user cancels while a reset's upload waits for its answer: the
/// cancellation waits for that answer, which says the homeserver took the
/// keys, so the reset is done, with this device signed by the new keys; the
/// cancellation then has no attempt left to close. Nothing goes out after
/// it.
#[async_test]
async fn test_a_cancellation_waits_for_the_upload_under_way() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let (handle, approval) = reset_waiting_for_the_password(&server, &client).await;
    drop(approval);

    let late = server.mock_accepted_cross_signing_upload_after(Duration::from_secs(5)).await;
    let before = key_uploads(&server).await.len();
    let auth = tokio::spawn({
        let auth = password(&handle, &client);
        async move { handle.auth(auth).await }
    });
    while key_uploads(&server).await.len() == before {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(late);
    let our_key = first_key(&served_keys(&server).await, "master_keys");
    assert_ne!(our_key, old_key);

    client.encryption().cancel_identity_attempt().await.unwrap();
    assert!(auth.await.unwrap().unwrap(), "the answer that came completes the reset");
    assert_eq!(attempt(&client).await, Some(AttemptState::Activated));
    assert_eq!(in_use(&client).await, Some(our_key));
    assert!(holds_its_identity(&client).await);
    assert_eq!(key_uploads(&server).await.len(), before + 1, "nothing went out after it");
}

/// An answer to a key query sent while the reset's upload awaited its answer
/// may serve what the homeserver had before the upload: although it serves
/// an identity another device made, it does not end the attempt. Once the
/// upload is answered, the next answer decides: here the other device's
/// identity, which retires the new keys and clears them.
#[async_test]
async fn test_answer_during_the_upload_decides_nothing() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let (handle, approval) = reset_waiting_for_the_password(&server, &client).await;
    drop(approval);

    // The other device's identity and the answer that serves it are made
    // beforehand: while our upload is out, there is only the one query.
    let their_key = reset_on_another_device(&server).await;
    let their_answer = served_keys(&server).await;

    let late = server.mock_accepted_cross_signing_upload_after(Duration::from_secs(10)).await;
    let before = key_uploads(&server).await.len();
    let auth = tokio::spawn({
        let auth = password(&handle, &client);
        async move { handle.auth(auth).await }
    });
    while key_uploads(&server).await.len() == before {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(late);
    let our_key = first_key(&served_keys(&server).await, "master_keys");
    assert_ne!(our_key, old_key);

    let state = client.encryption().identity_archive_state().await.unwrap();
    assert_eq!(state.attempt_master.as_deref(), Some(our_key.as_str()));

    let _theirs = serve_keys(&server, their_answer).await;
    ask(&client).await;
    assert_eq!(attempt(&client).await, Some(AttemptState::Dispatched), "the answer is stale");
    assert_eq!(in_use(&client).await, Some(old_key));

    auth.await.unwrap().unwrap();
    ask(&client).await;
    assert_eq!(own_master_key(&client).await, their_key);
    assert_eq!(in_use(&client).await, None);
    assert_eq!(
        status(&client, &our_key).await,
        Some(Status::Retired { by: RetiredBy::OtherIdentity })
    );
}

/// A reset waits for the password while an answer serves an identity another
/// device made, which ends its attempt. The password given then uploads the
/// new keys no more: they are not recorded as a new attempt either.
#[async_test]
async fn test_password_after_a_conflict_uploads_nothing() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, _) = alice_with_identity(&server, dir.path()).await;
    let (handle, approval) = reset_waiting_for_the_password(&server, &client).await;
    let our_key = uploaded_master_key(key_uploads(&server).await.last().unwrap());
    drop(approval);

    reset_on_another_device(&server).await;
    ask(&client).await;
    assert_eq!(attempt(&client).await, Some(AttemptState::Ended { why: Ended::Conflict }));

    assert!(!handle.auth(password(&handle, &client)).await.unwrap());
    assert_eq!(uploads_of(&server, &our_key).await, 1, "the keys went out with the first try only");
    assert_eq!(attempt(&client).await, Some(AttemptState::Ended { why: Ended::Conflict }));
    assert_eq!(in_use(&client).await, None);
}

/// The first identity of an account is set up, and the homeserver refuses
/// its upload. Nothing is put in use, as the keys are installed only once
/// the homeserver took them, and the refusal closes the attempt.
#[async_test]
async fn test_refused_setup_puts_nothing_in_use() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let client = alice_on_disk(&server, dir.path()).await;
    server.mock_sync().ok_and_run(&client, |_| {}).await;

    let refusal = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
        .and(refusal.matcher())
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "errcode": "M_FORBIDDEN",
            "error": "not now",
        })))
        .with_priority(1)
        .mount(server.server())
        .await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap_err();

    assert_eq!(in_use(&client).await, None);
    assert_eq!(attempt(&client).await, Some(AttemptState::Ended { why: Ended::Refused }));
    drop(refusal);

    // A setup that follows makes new keys and puts them in use once taken.
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    assert!(holds_its_identity(&client).await);
    assert_eq!(attempt(&client).await, Some(AttemptState::Activated));
}

/// The first identity's upload is asked for the password; the setup given
/// the password uploads the same keys again, as the same attempt, and puts
/// them in use once the homeserver took them, not before.
#[async_test]
async fn test_setup_asked_for_the_password_uploads_the_same_keys() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let client = alice_on_disk(&server, dir.path()).await;
    server.mock_sync().ok_and_run(&client, |_| {}).await;

    let approval = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
        .and(approval.matcher())
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "flows": [{ "stages": ["m.login.password"] }],
            "params": {},
            "session": "dummy",
        })))
        .with_priority(1)
        .mount(server.server())
        .await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap_err();
    assert_eq!(in_use(&client).await, None, "nothing is in use before the homeserver took it");
    let asked = uploaded_master_key(key_uploads(&server).await.last().unwrap());
    let generation = client.encryption().identity_archive_state().await.unwrap().generation;
    drop(approval);

    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    assert_eq!(in_use(&client).await, Some(asked.clone()));
    assert_eq!(uploads_of(&server, &asked).await, 2);
    assert_eq!(client.encryption().identity_archive_state().await.unwrap().generation, generation);
    assert!(holds_its_identity(&client).await);
}

/// The first identity's upload goes out and its answer is lost: a gateway
/// answers in place of the homeserver. Started again, the device asks for
/// its keys, and the homeserver serves none; the setup that runs on its own
/// at the start does not upload the keys again: only an answer to the
/// homeserver's question, or the user's own setup, sends them. Once the
/// homeserver serves them, they are put in use without another upload.
#[async_test]
async fn test_unanswered_setup_is_not_uploaded_again_on_its_own() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let client = alice_on_disk(&server, dir.path()).await;
    server.mock_sync().ok_and_run(&client, |_| {}).await;

    {
        let unreachable = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .and(unreachable.matcher())
            .respond_with(ResponseTemplate::new(502))
            .with_priority(1)
            .mount(server.server())
            .await;
        client.encryption().bootstrap_cross_signing(None).await.unwrap_err();
    }
    assert_eq!(attempt(&client).await, Some(AttemptState::Dispatched));
    let sent = uploaded_master_key(key_uploads(&server).await.last().unwrap());
    assert_eq!(key_uploads(&server).await.len(), 1);
    drop(client);

    // Started again: the homeserver serves no identity of ours.
    let client = alice_on_disk(&server, dir.path()).await;
    client.encryption().bootstrap_cross_signing_if_needed(None).await.unwrap();
    assert_eq!(key_uploads(&server).await.len(), 1, "nothing goes out on its own");
    assert_eq!(attempt(&client).await, Some(AttemptState::Dispatched));
    assert_eq!(in_use(&client).await, None);

    // The user's own setup sends the same keys, as the same attempt.
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    assert_eq!(uploads_of(&server, &sent).await, 2);
    assert_eq!(in_use(&client).await, Some(sent));
    assert!(holds_its_identity(&client).await);
}

/// The answer to the homeserver's question to a first setup's upload sends
/// that attempt's keys, and only while it is still that open attempt: after
/// the attempt was closed, or for the number of another one, nothing goes
/// out, and no new keys are made.
#[async_test]
async fn test_an_answer_continues_only_the_attempt_it_was_asked_for() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let client = alice_on_disk(&server, dir.path()).await;
    server.mock_sync().ok_and_run(&client, |_| {}).await;

    let approval = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
        .and(approval.matcher())
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "flows": [{ "stages": ["m.login.password"] }],
            "params": {},
            "session": "dummy",
        })))
        .with_priority(1)
        .mount(server.server())
        .await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap_err();
    drop(approval);
    let asked = client.encryption().identity_archive_state().await.unwrap().generation;
    let uploads = key_uploads(&server).await.len();
    let answer = || {
        uiaa::AuthData::Password(uiaa::Password::new(
            uiaa::UserIdentifier::Matrix(uiaa::MatrixUserIdentifier::new("alice".to_owned())),
            "1234".to_owned(),
        ))
    };

    // The number of another attempt: nothing.
    assert!(
        !client.encryption().continue_cross_signing_setup(asked + 1, answer()).await.unwrap()
    );
    // The attempt closed meanwhile: nothing, and no new keys either.
    client.encryption().cancel_identity_attempt().await.unwrap();
    assert!(!client.encryption().continue_cross_signing_setup(asked, answer()).await.unwrap());
    assert_eq!(key_uploads(&server).await.len(), uploads);
    assert_eq!(client.encryption().identity_archive_state().await.unwrap().generation, asked);
    assert_eq!(in_use(&client).await, None);
}

/// A first setup whose upload went out and was never answered, older than
/// the archive's age limit: the setup a start or a login runs on its own
/// uploads nothing, neither those keys nor new ones. Only the user's own
/// setup does.
#[async_test]
async fn test_an_old_unanswered_setup_is_not_replaced_on_its_own() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let client = alice_on_disk(&server, dir.path()).await;
    server.mock_sync().ok_and_run(&client, |_| {}).await;
    {
        let unreachable = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .and(unreachable.matcher())
            .respond_with(ResponseTemplate::new(502))
            .with_priority(1)
            .mount(server.server())
            .await;
        client.encryption().bootstrap_cross_signing(None).await.unwrap_err();
    }
    days_pass(&client, 91).await;
    assert_eq!(attempt(&client).await, Some(AttemptState::Ended { why: Ended::Expired }));

    client.encryption().bootstrap_cross_signing_if_needed(None).await.unwrap();
    let password = uiaa::AuthData::Password(uiaa::Password::new(
        uiaa::UserIdentifier::Matrix(uiaa::MatrixUserIdentifier::new("alice".to_owned())),
        "1234".to_owned(),
    ));
    client.encryption().bootstrap_cross_signing_if_needed(Some(password)).await.unwrap();
    assert_eq!(key_uploads(&server).await.len(), 1, "nothing went out on its own");
    assert_eq!(in_use(&client).await, None);
}

/// This device resets the identity, and an outdated answer serving the old
/// one sets the new one aside. Another device resets the identity next: its
/// answer retires the set-aside identity too, which was in use here until
/// then, so that an answer serving it again later does not put it back in
/// use. Only a verification does.
#[async_test]
async fn test_another_reset_retires_a_set_aside_identity() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let old_answer = served_keys(&server).await;
    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    let our_key = own_master_key(&client).await;
    assert_ne!(our_key, old_key);
    let our_answer = served_keys(&server).await;

    {
        let _outdated = serve_keys(&server, old_answer).await;
        ask(&client).await;
        assert_eq!(in_use(&client).await, None, "an outdated answer sets ours aside");
        assert_eq!(status(&client, &our_key).await, Some(Status::Active));
    }

    let their_key = reset_on_another_device(&server).await;
    ask(&client).await;
    assert_eq!(own_master_key(&client).await, their_key);
    let retired = Some(Status::Retired { by: RetiredBy::OtherIdentity });
    assert_eq!(status(&client, &our_key).await, retired);

    let _ours_again = serve_keys(&server, our_answer).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, None);
    assert_eq!(status(&client, &our_key).await, retired);
}

/// Two answers that serve this device without its lost signature come
/// together: the signature is sent once. The second answer finds it owed
/// while the first upload waits for the homeserver, and the upload it would
/// make was paid by then.
#[async_test]
async fn test_a_lost_signature_is_sent_once_for_answers_that_come_together() {
    const SIGNATURES: &str = "/keys/signatures/upload";
    let user_id = ruma::user_id!("@alice:example.org");
    let device_id = ruma::device_id!("ALICEDEVICE");
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, _) = alice_with_identity(&server, dir.path()).await;
    let before = requests_to(&server, SIGNATURES).await;
    let slow = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/signatures/upload"))
        .and(slow.matcher())
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "failures": {} }))
                .set_delay(Duration::from_millis(500)),
        )
        .with_priority(1)
        .mount(server.server())
        .await;

    server.lose_device_signatures(user_id, device_id);
    tokio::join!(ask(&client), ask(&client));
    assert_eq!(requests_to(&server, SIGNATURES).await, before + 1);
}

/// The homeserver loses the signature of this device that it served before:
/// the device, which holds the keys of its identity, sends it again by
/// itself, and the account's other devices see it as verified again. A
/// homeserver that takes the signature and does not serve it is not sent it
/// again and again. A device that was never signed, or does not hold the
/// keys, sends nothing.
#[async_test]
async fn test_a_signature_the_homeserver_lost_is_sent_again() {
    const SIGNATURES: &str = "/keys/signatures/upload";
    let user_id = ruma::user_id!("@alice:example.org");
    let device_id = ruma::device_id!("ALICEDEVICE");
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, master_key) = alice_with_identity(&server, dir.path()).await;
    let other = server
        .client_builder_for_crypto_end_to_end(user_id, ruma::device_id!("OTHERDEVICE"))
        .build()
        .await;
    server.mock_sync().ok_and_run(&other, |_| {}).await;
    let signed_for_the_other = async || {
        ask(&other).await;
        let device = other.encryption().get_device(user_id, device_id).await.unwrap().unwrap();
        device.is_cross_signed_by_owner()
    };
    let served_signatures = async || {
        let served = served_keys(&server).await;
        served["device_keys"][user_id.as_str()][device_id.as_str()]["signatures"][user_id.as_str()]
            .as_object()
            .unwrap()
            .len()
    };
    let before = requests_to(&server, SIGNATURES).await;
    assert!(signed_for_the_other().await);
    assert_eq!(served_signatures().await, 2);

    // Lost, and back once the device hears of it.
    server.lose_device_signatures(user_id, device_id);
    assert_eq!(served_signatures().await, 1);
    ask(&client).await;
    assert_eq!(served_signatures().await, 2, "the signature should be sent again");
    assert_eq!(requests_to(&server, SIGNATURES).await, before + 1);
    assert!(signed_for_the_other().await);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, master_key);

    // Lost again at once: not until an hour passed, also after a restart.
    server.lose_device_signatures(user_id, device_id);
    ask(&client).await;
    drop(client);
    let client = alice_on_disk(&server, dir.path()).await;
    ask(&client).await;
    assert_eq!(requests_to(&server, SIGNATURES).await, before + 1);
    let olm = client.olm_machine_for_testing().await;
    olm.as_ref().unwrap().advance_archive_clock(Duration::from_secs(61 * 60));
    drop(olm);
    ask(&client).await;
    assert_eq!(requests_to(&server, SIGNATURES).await, before + 2);
    assert_eq!(served_signatures().await, 2);

    // The other device holds no keys and was never signed.
    assert!(
        !other.encryption().get_own_device().await.unwrap().unwrap().is_cross_signed_by_owner()
    );
    assert_eq!(requests_to(&server, SIGNATURES).await, before + 2);
}

/// Changed for Dirac: `auth_once` asks whether the user approved, and leaves
/// the reset open if not.
#[async_test]
async fn test_reset_oauth_asked_once() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().logged_in_with_oauth().build().await;
    server.mock_upload_keys().ok().mount().await;
    server.mock_upload_cross_signing_signatures().ok().mount().await;
    // The first upload, and one answer before the approval.
    server
        .mock_upload_cross_signing_keys()
        .uiaa_stable_oauth("oauth_session", None)
        .up_to_n_times(2)
        .expect(2)
        .mount()
        .await;
    server.mock_upload_cross_signing_keys().ok().expect(1).mount().await;

    let handle = client.encryption().reset_cross_signing().await.unwrap().unwrap();
    assert_let!(CrossSigningResetAuthType::OAuth(oauth_info) = handle.auth_type());

    let error = handle.auth_once(oauth_info.as_auth_data()).await.unwrap_err();
    assert!(error.as_uiaa_response().is_some(), "{error}");
    assert!(!client.encryption().cross_signing_status().await.unwrap().is_complete());

    assert!(handle.auth_once(oauth_info.as_auth_data()).await.unwrap());
    assert!(client.encryption().cross_signing_status().await.unwrap().is_complete());
}
