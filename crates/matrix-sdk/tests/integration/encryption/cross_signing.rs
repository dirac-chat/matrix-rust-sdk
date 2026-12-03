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
    encryption::CrossSigningResetAuthType,
    test_utils::mocks::{MatrixMockServer, encryption::{MockSwitch, UnheardAnswer}},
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
    let answered = tokio::time::timeout(Duration::from_secs(10), reset_handle.auth(auth))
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
        tokio::time::timeout(Duration::from_secs(10), client.encryption().reset_cross_signing())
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
    let answered = tokio::time::timeout(Duration::from_secs(5), reset_handle.auth(auth))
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
                .set_delay(Duration::from_secs(2)),
        )
        .mount()
        .await;

    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = reset_handle.auth_type());
    let auth_data =
        uiaa_info.as_password_auth_data(user_id.to_owned().into(), "1234".to_owned()).unwrap();

    // Spawn a task that will try to authenticate and reset the cross-signing
    // keys.
    let reset_handle = Arc::new(reset_handle);
    let auth_task = tokio::spawn({
        let handle = reset_handle.clone();
        async move { handle.auth(auth_data).await }
    });

    // Wait a bit and then cancel the reset handle.
    tokio::time::sleep(Duration::from_millis(500)).await;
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
// serves outdated keys.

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

/// The app stops after the homeserver accepted the keys of a reset, before
/// the answer arrives. Without the new identity in the store, the device
/// would keep the old private keys while the homeserver has the new identity:
/// no device could sign anything anymore. Started again, it commits the
/// reset.
#[async_test]
async fn test_reset_whose_answer_never_came_is_committed_after_a_restart() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    {
        let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
        let reset = tokio::time::timeout(
            Duration::from_secs(2),
            client.encryption().reset_cross_signing(),
        )
        .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
    }
    drop(client);

    // Settled as the app starts, before anything asks for the keys.
    let client = alice_on_disk(&server, dir.path()).await;
    assert!(client.encryption().cross_signing_status().await.unwrap().is_complete());
    assert_ne!(own_master_key(&client).await, old_key);
    assert!(holds_its_identity(&client).await);
}

/// The homeserver accepted the keys of a reset and the answer is a server
/// error, as a gateway that gave up waiting sends. The reset asks the
/// homeserver, and finishes.
#[async_test]
async fn test_reset_answered_with_a_server_error_is_committed() {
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
    assert_ne!(own_master_key(&client).await, old_key);
}

/// The homeserver refuses the keys of a reset: the device keeps its identity,
/// also after a restart.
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
            .respond_with(ResponseTemplate::new(403).set_body_json(
                serde_json::json!({ "errcode": "M_FORBIDDEN", "error": "No." }),
            ))
            .with_priority(1)
            .mount(server.server())
            .await;
        client.encryption().reset_cross_signing().await.unwrap_err();
    }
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
async fn test_reset_that_never_arrived_is_not_committed_after_a_restart() {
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
        let reset = tokio::time::timeout(
            Duration::from_secs(2),
            client.encryption().reset_cross_signing(),
        )
        .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
    }
    drop(client);

    let client = alice_on_disk(&server, dir.path()).await;
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, old_key);

    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
}

/// Changed for Dirac: the app stops while the homeserver takes the keys of a
/// reset, and starts again offline. The pending reset holds the only private
/// keys of the identity the homeserver has: a second reset fails rather than
/// save its own identity over them, and once the homeserver answers again,
/// the first one is committed.
#[async_test]
async fn test_second_reset_fails_while_an_earlier_one_is_unsettled() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    {
        let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
        let reset = tokio::time::timeout(
            Duration::from_secs(2),
            client.encryption().reset_cross_signing(),
        )
        .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
    }
    drop(client);

    // Offline: no key query is answered. A second reset would wait for the
    // password, and the user gives up on it.
    let offline = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/query"))
        .and(offline.matcher())
        .respond_with(ResponseTemplate::new(400).set_body_json(
            serde_json::json!({ "errcode": "M_UNKNOWN", "error": "offline" }),
        ))
        .with_priority(1)
        .mount(server.server())
        .await;
    let password = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
        .and(password.matcher())
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "flows": [{ "stages": ["m.login.password"] }],
            "params": {},
            "session": "second",
        })))
        .with_priority(1)
        .mount(server.server())
        .await;
    let client = alice_on_disk(&server, dir.path()).await;
    let second = client.encryption().reset_cross_signing().await;
    assert!(second.is_err(), "the second reset should fail: {second:?}");
    drop(password);
    drop(offline);

    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
}

/// Changed for Dirac: the app stops while the homeserver takes the keys of a
/// reset, and after the restart the homeserver serves no identity for a
/// while. The user starts a new reset, which waits for the password, and
/// cancels it. The first reset is still pending: the homeserver took its
/// keys, and once it serves them, the device commits it and holds the
/// identity the homeserver has. The new reset used to replace the first one
/// before its keys went out, and the device lost the only private keys of the
/// identity.
#[async_test]
async fn test_reset_cancelled_at_the_password_keeps_an_unsettled_one() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    stop_while_a_reset_goes_out(&server, dir.path()).await;
    let first = first_key(&served_keys(&server).await, "master_keys");

    let silent = serve_keys(
        &server,
        serde_json::json!({
            "device_keys": {},
            "failures": {},
            "master_keys": {},
            "self_signing_keys": {},
            "user_signing_keys": {},
        }),
    )
    .await;
    let client = alice_on_disk(&server, dir.path()).await;
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    assert_eq!(pending_master_key(&client).await.map(|key| json!(key)), Some(first.clone()));

    let (second, password) = reset_waiting_for_the_password(&server, &client).await;
    assert_ne!(pending_master_key(&client).await.map(|key| json!(key)), Some(first.clone()));
    second.cancel().await;
    drop(password);
    assert_eq!(pending_master_key(&client).await.map(|key| json!(key)), Some(first.clone()));

    drop(silent);
    assert!(holds_its_identity(&client).await);
    assert_eq!(json!(own_master_key(&client).await), first);
    assert!(!has_pending_reset(&client).await);
}

/// Changed for Dirac: as above, and the user gives the password: the new
/// reset is committed, and replaces the first one, which is forgotten.
#[async_test]
async fn test_reset_the_user_starts_replaces_an_unsettled_one_once_committed() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    stop_while_a_reset_goes_out(&server, dir.path()).await;
    let first = first_key(&served_keys(&server).await, "master_keys");

    let silent = serve_keys(
        &server,
        serde_json::json!({
            "device_keys": {},
            "failures": {},
            "master_keys": {},
            "self_signing_keys": {},
            "user_signing_keys": {},
        }),
    )
    .await;
    let client = alice_on_disk(&server, dir.path()).await;
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();

    let (second, password) = reset_waiting_for_the_password(&server, &client).await;
    drop(password);
    drop(silent);
    assert!(second.auth(self::password(&second, &client)).await.unwrap());
    assert!(!has_pending_reset(&client).await, "the first reset should be forgotten");
    assert!(holds_its_identity(&client).await);
    assert_ne!(json!(own_master_key(&client).await), first);
}

/// Changed for Dirac: an earlier version saved the one pending reset it had,
/// and noted that its keys may have reached the homeserver, under keys of its
/// own in the store. After the update, the reset is still pending, and
/// committed once the homeserver serves its keys.
#[async_test]
async fn test_reset_an_earlier_version_saved_is_committed() {
    const RESETS: &str = "dirac.pending_cross_signing_resets";
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    stop_while_a_reset_goes_out(&server, dir.path()).await;
    let first = first_key(&served_keys(&server).await, "master_keys");

    let silent = serve_keys(
        &server,
        serde_json::json!({
            "device_keys": {},
            "failures": {},
            "master_keys": {},
            "self_signing_keys": {},
            "user_signing_keys": {},
        }),
    )
    .await;
    let client = alice_on_disk(&server, dir.path()).await;
    {
        let olm = client.olm_machine_for_testing().await;
        let store = olm.as_ref().unwrap().store();
        let resets = store.get_custom_value(RESETS).await.unwrap().expect("the reset is pending");
        let resets: Value = serde_json::from_slice(&resets).unwrap();
        assert_eq!(resets.as_array().unwrap().len(), 1);
        let reset = &resets[0];
        assert_eq!(reset["master_key"], first);
        assert_eq!(reset["sent"], json!(true));
        let identity = serde_json::to_vec(&reset["identity"]).unwrap();
        store.set_custom_value("dirac.pending_cross_signing_reset", identity).await.unwrap();
        let sent = reset["master_key"].as_str().unwrap().as_bytes().to_vec();
        store.set_custom_value("dirac.pending_cross_signing_reset_sent", sent).await.unwrap();
        store.remove_custom_value(RESETS).await.unwrap();
    }
    drop(client);

    let client = alice_on_disk(&server, dir.path()).await;
    assert_eq!(pending_master_key(&client).await.map(|key| json!(key)), Some(first.clone()));
    drop(silent);
    assert!(holds_its_identity(&client).await);
    assert_eq!(json!(own_master_key(&client).await), first);
    let olm = client.olm_machine_for_testing().await;
    let store = olm.as_ref().unwrap().store();
    assert!(store.get_custom_value("dirac.pending_cross_signing_reset").await.unwrap().is_none());
    assert!(store.get_custom_value(RESETS).await.unwrap().is_none());
}

/// Changed for Dirac: the app stops while the homeserver takes the keys of a
/// reset, and after the restart the homeserver serves the new master key with
/// a self-signing key the reset did not make. The answer settles nothing: the
/// reset stays pending and the device keeps its identity, until the homeserver
/// serves the keys of the reset as they were made.
#[async_test]
async fn test_reset_is_committed_only_on_the_keys_it_made() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    {
        let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
        let reset =
            tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
                .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
    }
    drop(client);

    // The keys the homeserver holds now, with another self-signing key.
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
    let mut served: Value = serde_json::from_str(&served).unwrap();
    let new_key = served["master_keys"]["@alice:example.org"]["keys"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    assert_ne!(new_key, json!(old_key));
    let self_signing =
        served["self_signing_keys"]["@alice:example.org"]["keys"].as_object_mut().unwrap();
    for key in self_signing.values_mut() {
        *key = new_key.clone();
    }
    let tampered = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/query"))
        .and(tampered.matcher())
        .respond_with(ResponseTemplate::new(200).set_body_json(served))
        .with_priority(1)
        .mount(server.server())
        .await;

    let client = alice_on_disk(&server, dir.path()).await;
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    let olm = client.olm_machine_for_testing().await;
    let pending = olm.as_ref().unwrap().pending_cross_signing_reset().await.unwrap();
    assert!(pending.is_some(), "the reset should still be pending");
    drop(olm);
    assert_eq!(own_master_key(&client).await, old_key);
    drop(tampered);

    assert!(holds_its_identity(&client).await);
    assert_eq!(json!(own_master_key(&client).await), new_key);
}

/// Changed for Dirac: the app stops while the homeserver takes the keys of a
/// reset, before the answer arrives. Returns the old master key.
async fn stop_while_a_reset_goes_out(server: &MatrixMockServer, dir: &std::path::Path) -> String {
    let (client, old_key) = alice_with_identity(server, dir).await;
    let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
    let reset =
        tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
            .await;
    assert!(reset.is_err(), "the reset should still wait for its answer");
    old_key
}

/// Changed for Dirac: the keys of `@alice:example.org` as the homeserver
/// serves them.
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

/// Changed for Dirac: the first key of a cross-signing key in served keys.
fn first_key(served: &Value, kind: &str) -> Value {
    served[kind]["@alice:example.org"]["keys"].as_object().unwrap().values().next().unwrap().clone()
}

/// Changed for Dirac: the homeserver answers key queries with `served`, until
/// the switch is dropped.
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

/// Changed for Dirac: the master key of the client's pending reset, if any.
async fn pending_master_key(client: &matrix_sdk::Client) -> Option<String> {
    let olm = client.olm_machine_for_testing().await;
    let pending = olm.as_ref().unwrap().pending_cross_signing_reset().await.unwrap()?;
    pending.master_key().map(|key| key.to_base64())
}

/// Changed for Dirac: whether the client still holds a pending reset.
async fn has_pending_reset(client: &matrix_sdk::Client) -> bool {
    let olm = client.olm_machine_for_testing().await;
    olm.as_ref().unwrap().pending_cross_signing_reset().await.unwrap().is_some()
}

/// Changed for Dirac: the app stops while the homeserver takes the keys of a
/// reset, and after the restart the homeserver answers every key query with
/// the new master key and a self-signing key the reset did not make. Such
/// answers serve no identity but the pending one's, as it was not made: the
/// reset stays pending, as it holds the only private keys of the identity the
/// homeserver may have, and is committed once the homeserver serves its keys.
#[async_test]
async fn test_answers_with_the_new_master_key_among_other_keys_keep_a_reset() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;

    let mut served = served_keys(&server).await;
    let new_key = first_key(&served, "master_keys");
    assert_ne!(new_key, json!(old_key));
    let self_signing =
        served["self_signing_keys"]["@alice:example.org"]["keys"].as_object_mut().unwrap();
    for key in self_signing.values_mut() {
        *key = new_key.clone();
    }
    let mixed = serve_keys(&server, served).await;

    let client = alice_on_disk(&server, dir.path()).await;
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    assert!(has_pending_reset(&client).await, "the reset should still be pending");
    assert_eq!(own_master_key(&client).await, old_key);
    drop(mixed);

    assert!(holds_its_identity(&client).await);
    assert_eq!(json!(own_master_key(&client).await), new_key);
}

/// Changed for Dirac: the app stops while the homeserver takes the keys of a
/// reset, and after the restart the homeserver serves a third master key,
/// which signed neither subkey. Such an identity is not taken, and does not
/// show that another device reset the identity: the reset stays pending, and
/// is committed once the homeserver serves its keys.
#[async_test]
async fn test_third_identity_that_does_not_hold_keeps_a_reset() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;

    let mut served = served_keys(&server).await;
    let new_key = first_key(&served, "master_keys");
    let third = first_key(&served, "self_signing_keys");
    let third_id = format!("ed25519:{}", third.as_str().unwrap());
    served["master_keys"]["@alice:example.org"]["keys"] = json!({ third_id: third });
    let malformed = serve_keys(&server, served).await;

    let client = alice_on_disk(&server, dir.path()).await;
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    assert!(has_pending_reset(&client).await, "the reset should still be pending");
    assert_eq!(own_master_key(&client).await, old_key);
    drop(malformed);

    assert!(holds_its_identity(&client).await);
    assert_eq!(json!(own_master_key(&client).await), new_key);
}

/// Changed for Dirac: the app stops while the homeserver takes the keys of a
/// reset, and after the restart the homeserver serves exactly the keys the
/// reset made, but without the master key's signature of the self-signing
/// key. An identity that does not hold is not committed: the reset stays
/// pending, and is committed once the homeserver serves the keys as made.
#[async_test]
async fn test_reset_is_not_committed_on_keys_whose_signatures_do_not_hold() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;

    let mut served = served_keys(&server).await;
    let new_key = first_key(&served, "master_keys");
    served["self_signing_keys"]["@alice:example.org"]["signatures"] = json!({});
    let unsigned = serve_keys(&server, served).await;

    let client = alice_on_disk(&server, dir.path()).await;
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    assert!(has_pending_reset(&client).await, "the reset should still be pending");
    assert_eq!(own_master_key(&client).await, old_key);
    drop(unsigned);

    assert!(holds_its_identity(&client).await);
    assert_eq!(json!(own_master_key(&client).await), new_key);
}

/// Changed for Dirac: an account without an identity resets it, and the app
/// stops while the homeserver takes the keys. Started again, with the
/// identity set up automatically, the homeserver's answers leave our identity
/// out for a while. No new first identity is set up meanwhile: it would
/// replace the pending one, which holds the only private keys of the identity
/// the homeserver has. The pending one's keys are uploaded again instead, and
/// the reset is committed.
#[async_test]
async fn test_first_identity_waits_for_an_unsettled_reset() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    {
        let client = alice_on_disk(&server, dir.path()).await;
        server.mock_sync().ok_and_run(&client, |_| {}).await;
        let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
        let reset =
            tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
                .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
    }
    let new_key = first_key(&served_keys(&server).await, "master_keys");

    let silent = serve_keys(
        &server,
        json!({
            "device_keys": {},
            "failures": {},
            "master_keys": {},
            "self_signing_keys": {},
            "user_signing_keys": {},
        }),
    )
    .await;
    let client = server
        .client_builder_for_crypto_end_to_end(
            ruma::user_id!("@alice:example.org"),
            ruma::device_id!("ALICEDEVICE"),
        )
        .on_builder(|builder| {
            builder.sqlite_store(dir.path(), None).with_encryption_settings(
                matrix_sdk::encryption::EncryptionSettings {
                    auto_enable_cross_signing: true,
                    ..Default::default()
                },
            )
        })
        .build()
        .await;
    client.encryption().wait_for_e2ee_initialization_tasks().await;
    assert!(!has_pending_reset(&client).await, "the reset should be committed");
    drop(silent);

    assert!(holds_its_identity(&client).await);
    assert_eq!(json!(own_master_key(&client).await), new_key);
}

/// Changed for Dirac: an account without an identity resets it, and the app
/// stops before the keys reach the homeserver, after it noted that they may
/// have. Started again, with the identity set up automatically, the device
/// uploads the pending reset's keys again, as the homeserver has no identity
/// of ours, and commits it: without it, the device would wait for good for
/// an identity the homeserver never received.
#[async_test]
async fn test_first_identity_uploads_a_reset_that_never_arrived_again() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let pending = {
        let client = alice_on_disk(&server, dir.path()).await;
        server.mock_sync().ok_and_run(&client, |_| {}).await;
        let lost = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .and(lost.matcher())
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(600)))
            .with_priority(1)
            .mount(server.server())
            .await;
        let reset =
            tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
                .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
        pending_master_key(&client).await.expect("the reset should be pending")
    };

    let client = server
        .client_builder_for_crypto_end_to_end(
            ruma::user_id!("@alice:example.org"),
            ruma::device_id!("ALICEDEVICE"),
        )
        .on_builder(|builder| {
            builder.sqlite_store(dir.path(), None).with_encryption_settings(
                matrix_sdk::encryption::EncryptionSettings {
                    auto_enable_cross_signing: true,
                    ..Default::default()
                },
            )
        })
        .build()
        .await;
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    assert!(holds_its_identity(&client).await, "the pending reset should be uploaded again");
    assert_eq!(own_master_key(&client).await, pending);
    assert!(!has_pending_reset(&client).await);
}

/// Changed for Dirac: an account without an identity resets it, and the app
/// stops before the answer to the upload of the keys comes. Started again,
/// the homeserver has no identity of ours, and refuses the keys when they are
/// uploaded again. The first upload may have reached the homeserver all the
/// same: the reset stays pending, and the next setup uploads its keys again
/// instead of setting up another identity, which would replace them.
#[async_test]
async fn test_refused_upload_of_a_pending_reset_again_keeps_it() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let pending = {
        let client = alice_on_disk(&server, dir.path()).await;
        server.mock_sync().ok_and_run(&client, |_| {}).await;
        let lost = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .and(lost.matcher())
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(600)))
            .with_priority(1)
            .mount(server.server())
            .await;
        let reset =
            tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
                .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
        pending_master_key(&client).await.expect("the reset should be pending")
    };

    let client = alice_on_disk(&server, dir.path()).await;
    let refused = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
        .and(refused.matcher())
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "errcode": "M_INVALID_PARAM",
            "error": "Refused",
        })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server.server())
        .await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap_err();
    assert_eq!(pending_master_key(&client).await, Some(pending.clone()));

    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, pending);
    assert!(!has_pending_reset(&client).await);
}

/// Changed for Dirac: an account without an identity resets it, and the app
/// stops before the keys reach the homeserver. Started again, the homeserver
/// answers that it has no identity of ours, and another device sets one up
/// right after. The pending reset's keys are not uploaded again: the
/// homeserver is asked right before, and serves the other device's identity,
/// which the upload would have replaced.
#[async_test]
async fn test_pending_reset_is_not_uploaded_again_over_a_new_identity() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let pending = {
        let client = alice_on_disk(&server, dir.path()).await;
        server.mock_sync().ok_and_run(&client, |_| {}).await;
        let lost = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .and(lost.matcher())
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(600)))
            .with_priority(1)
            .mount(server.server())
            .await;
        let reset =
            tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
                .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
        pending_master_key(&client).await.expect("the reset should be pending")
    };
    let none = json!({
        "device_keys": {},
        "failures": {},
        "master_keys": {},
        "self_signing_keys": {},
        "user_signing_keys": {},
    });

    let client = alice_on_disk(&server, dir.path()).await;
    let their_key = reset_on_another_device(&server).await;
    let _none = serve_keys_once(&server, none, Duration::ZERO).await;
    let before = key_uploads(&server).await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap_err();

    assert_eq!(key_uploads(&server).await, before, "nothing should have gone out");
    assert_eq!(own_master_key(&client).await, their_key);
    assert_eq!(pending_master_key(&client).await, Some(pending));
}

/// A homeserver keeps serving the identity a reset replaced for a while,
/// also after the app is started again. The device keeps the new private
/// keys: without the replaced identity kept in the store, the first query
/// after a restart would take the old identity as a new one and remove them.
#[async_test]
async fn test_replaced_identity_is_ignored_after_a_restart() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    let outdated = server.mock_query_keys_as_now().await;
    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    let new_key = own_master_key(&client).await;
    assert_ne!(new_key, old_key);
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    assert!(client.encryption().cross_signing_status().await.unwrap().is_complete());
    assert_eq!(own_master_key(&client).await, new_key);

    drop(client);
    let client = alice_on_disk(&server, dir.path()).await;
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    assert!(client.encryption().cross_signing_status().await.unwrap().is_complete());
    assert_eq!(own_master_key(&client).await, new_key);

    drop(outdated);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, new_key);
}

/// Another device of the account resets the identity after this one did.
/// The identity it made is neither ours nor a replaced one: this device takes
/// it, and no longer holds private keys of its own.
#[async_test]
async fn test_identity_reset_on_another_device_is_taken() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    let our_key = own_master_key(&client).await;
    assert_ne!(our_key, old_key);

    let their_key = reset_on_another_device(&server).await;
    assert_ne!(their_key, our_key);

    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    assert_eq!(own_master_key(&client).await, their_key);
    assert!(!client.encryption().cross_signing_status().await.unwrap().has_master);
}

/// The upload of a reset's keys fails with a server error before it reaches
/// the homeserver. The reset asks the homeserver, which still has the old
/// identity: the reset fails, and the device keeps its identity.
#[async_test]
async fn test_reset_that_failed_before_arriving_is_an_error() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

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
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, old_key);

    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
}

/// Another device resets the identity, and this one asks for its own keys
/// before it resets the identity too: the answer comes after the reset, with
/// the other device's identity, which the reset replaced. The device keeps
/// its own identity and asks again; without that, it would take the other
/// device's identity and remove the private keys of the one the homeserver
/// has.
#[async_test]
async fn test_identity_in_an_answer_that_overlapped_a_reset_is_asked_again() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let their_key = reset_on_another_device(&server).await;
    assert_ne!(their_key, old_key);

    let slow = server.mock_query_keys_once_as_now(Duration::from_secs(2)).await;

    let queries = || async {
        let requests = server.received_requests().await.unwrap();
        requests.iter().filter(|request| request.url.path().ends_with("/keys/query")).count()
    };
    let before = queries().await;
    let asking = tokio::spawn({
        let client = client.clone();
        async move {
            client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
        }
    });
    while queries().await == before {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    let our_key = own_master_key(&client).await;
    assert_ne!(our_key, their_key);
    asking.await.unwrap();
    drop(slow);

    assert!(client.encryption().cross_signing_status().await.unwrap().is_complete());
    assert_eq!(own_master_key(&client).await, our_key);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, our_key);
}

/// The app stops while it uploads the keys of a reset, which never reach the
/// homeserver, and another device resets the identity meanwhile. Started
/// again, the device takes the other device's identity, and keeps the
/// pending reset: an answer from the homeserver does not show which identity
/// is newer, and only a commit or a reset the user starts replaces it.
#[async_test]
async fn test_pending_reset_is_kept_when_another_device_reset() {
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
        let reset = tokio::time::timeout(
            Duration::from_secs(2),
            client.encryption().reset_cross_signing(),
        )
        .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
    }
    drop(client);
    let their_key = reset_on_another_device(&server).await;
    assert_ne!(their_key, old_key);

    let client = alice_on_disk(&server, dir.path()).await;
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    assert_eq!(own_master_key(&client).await, their_key);
    assert!(!client.encryption().cross_signing_status().await.unwrap().has_master);
    client.encryption().request_user_identity(client.user_id().unwrap()).await.unwrap();
    assert!(
        has_pending_reset(&client).await,
        "the pending reset should be kept: nothing shows it is older than the other identity"
    );
}

/// Changed for Dirac: the homeserver answers the next key query with
/// `served`, after the given delay, as long as the switch lives.
async fn serve_keys_once(server: &MatrixMockServer, served: Value, delay: Duration) -> MockSwitch {
    let switch = MockSwitch::new();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path_regex(r"^/_matrix/client/.*/keys/query"))
        .and(switch.matcher())
        .respond_with(ResponseTemplate::new(200).set_body_json(served).set_delay(delay))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server.server())
        .await;
    switch
}

/// Changed for Dirac: the homeserver takes the keys of a reset whose answer
/// never comes, and another device resets the identity after it, which this
/// device takes. A late answer that still has the reset's identity comes
/// next. Nothing in it shows which identity is newer: the device asks again,
/// and the homeserver serves the other device's identity. The reset is not
/// committed, and the other device's identity is neither noted as replaced
/// nor left out of later answers.
#[async_test]
async fn test_late_answer_with_a_pending_reset_after_another_identity_is_asked_again() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    stop_while_a_reset_goes_out(&server, dir.path()).await;
    let late = served_keys(&server).await;
    let reset_key = first_key(&late, "master_keys");
    let their_key = reset_on_another_device(&server).await;
    assert_ne!(json!(their_key), reset_key);

    let client = alice_on_disk(&server, dir.path()).await;
    let user_id = client.user_id().unwrap().to_owned();
    client.encryption().request_user_identity(&user_id).await.unwrap();
    assert_eq!(own_master_key(&client).await, their_key);
    assert_eq!(pending_master_key(&client).await.map(|key| json!(key)), Some(reset_key.clone()));

    let _late = serve_keys_once(&server, late, Duration::ZERO).await;
    client.encryption().request_user_identity(&user_id).await.unwrap();
    assert_eq!(own_master_key(&client).await, their_key);
    assert_eq!(pending_master_key(&client).await.map(|key| json!(key)), Some(reset_key));

    client.encryption().request_user_identity(&user_id).await.unwrap();
    assert_eq!(own_master_key(&client).await, their_key);
}

/// Changed for Dirac: as above, and the homeserver serves the reset's
/// identity again when asked again: the reset is committed. The identity the
/// device had is not noted as replaced, and the device takes it once the
/// homeserver serves it again.
#[async_test]
async fn test_pending_reset_served_again_when_asked_again_is_committed() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    stop_while_a_reset_goes_out(&server, dir.path()).await;
    let late = served_keys(&server).await;
    let reset_key = first_key(&late, "master_keys");
    let their_key = reset_on_another_device(&server).await;

    let client = alice_on_disk(&server, dir.path()).await;
    let user_id = client.user_id().unwrap().to_owned();
    client.encryption().request_user_identity(&user_id).await.unwrap();
    assert_eq!(own_master_key(&client).await, their_key);

    // The late answer, the one to asking again, and the one to the query
    // after the commit.
    let _late = serve_keys_once(&server, late.clone(), Duration::ZERO).await;
    let _again = serve_keys_once(&server, late.clone(), Duration::ZERO).await;
    let _after = serve_keys_once(&server, late, Duration::ZERO).await;
    client.encryption().request_user_identity(&user_id).await.unwrap();
    assert_eq!(json!(own_master_key(&client).await), reset_key);
    assert!(!has_pending_reset(&client).await, "the reset should be committed");

    client.encryption().request_user_identity(&user_id).await.unwrap();
    assert_eq!(own_master_key(&client).await, their_key);
}

/// Changed for Dirac: a query goes out while the homeserver serves the old
/// identity, and its answer comes after another query committed a reset
/// whose answer never came. The old identity is not noted as replaced: the
/// device asks again instead of taking it, which would remove the private
/// keys of the identity the homeserver has.
#[async_test]
async fn test_answer_from_before_a_pending_reset_was_committed_is_asked_again() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let old = served_keys(&server).await;
    let user_id = client.user_id().unwrap().to_owned();
    {
        let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
        let reset =
            tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
                .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
    }
    let reset_key = pending_master_key(&client).await.expect("the reset should be pending");

    let queries = || async {
        let requests = server.received_requests().await.unwrap();
        requests.iter().filter(|request| request.url.path().ends_with("/keys/query")).count()
    };
    let slow = serve_keys_once(&server, old, Duration::from_secs(2)).await;
    let before = queries().await;
    let asking = tokio::spawn({
        let client = client.clone();
        let user_id = user_id.clone();
        async move {
            client.encryption().request_user_identity(&user_id).await.unwrap();
        }
    });
    while queries().await == before {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    client.encryption().request_user_identity(&user_id).await.unwrap();
    assert_eq!(own_master_key(&client).await, reset_key);
    assert!(!has_pending_reset(&client).await, "the reset should be committed");
    asking.await.unwrap();
    drop(slow);

    assert_ne!(own_master_key(&client).await, old_key);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, reset_key);
}

/// Another device resets the identity while this one waits for the user to
/// approve its own reset, and this one learns of it. The homeserver keeps
/// serving the other device's identity for a while after this reset. The
/// device keeps its new identity: its reset replaced the other device's too.
#[async_test]
async fn test_identity_replaced_while_the_user_approved_is_ignored() {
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

    let their_key = reset_on_another_device(&server).await;
    client.encryption().request_user_identity(&user_id).await.unwrap();
    assert_eq!(own_master_key(&client).await, their_key);
    let outdated = server.mock_query_keys_as_now().await;

    assert_let!(CrossSigningResetAuthType::Uiaa(uiaa_info) = handle.auth_type());
    assert!(
        handle
            .auth(
                uiaa_info.as_password_auth_data(user_id.clone().into(), "1234".to_owned()).unwrap()
            )
            .await
            .unwrap()
    );
    let our_key = own_master_key(&client).await;
    assert_ne!(our_key, their_key);
    assert_ne!(our_key, old_key);
    assert!(client.encryption().cross_signing_status().await.unwrap().is_complete());

    drop(outdated);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, our_key);
}

/// The user approves a reset, the homeserver takes its keys and a gateway
/// answers with an error, and the homeserver serves the new keys only later.
/// The app cancels the reset that seemed to fail. The device keeps the new
/// identity aside, and commits it once the homeserver serves it; without it,
/// no device would hold the private keys of the account's identity.
#[async_test]
async fn test_cancelled_reset_whose_upload_may_have_arrived_is_kept() {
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
                uiaa_info.as_password_auth_data(user_id.clone().into(), "1234".to_owned()).unwrap()
            )
            .await
            .unwrap_err();
        handle.cancel().await;
        assert_eq!(own_master_key(&client).await, old_key);
    }

    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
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

/// How many uploads of cross-signing keys the homeserver received.
async fn key_uploads(server: &MatrixMockServer) -> usize {
    let requests = server.server().received_requests().await.unwrap();
    requests
        .iter()
        .filter(|request| request.url.path().ends_with("/keys/device_signing/upload"))
        .count()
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
}

/// The app cancels a reset while the upload of its keys is under way, and
/// the homeserver takes them. The device keeps the new identity aside, and
/// commits it once the homeserver serves it.
#[async_test]
async fn test_reset_cancelled_while_its_keys_go_out_is_kept() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let (handle, approval) = reset_waiting_for_the_password(&server, &client).await;
    drop(approval);

    let late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
    let handle = Arc::new(handle);
    let before = key_uploads(&server).await;
    let auth = tokio::spawn({
        let handle = handle.clone();
        let auth = password(&handle, &client);
        async move { handle.auth(auth).await }
    });
    while key_uploads(&server).await == before {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    handle.cancel().await;
    auth.abort();
    drop(late);
    drop(handle);

    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
}

/// The app stops while a reset waits for the password: the homeserver took
/// nothing. Started again, the device forgets the new identity and keeps its
/// own.
#[async_test]
async fn test_reset_waiting_for_the_password_is_forgotten_after_a_restart() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let (handle, approval) = reset_waiting_for_the_password(&server, &client).await;
    drop(approval);
    drop(handle);
    drop(client);

    let client = alice_on_disk(&server, dir.path()).await;
    let olm = client.olm_machine_for_testing().await;
    let pending = olm.as_ref().unwrap().pending_cross_signing_reset().await.unwrap();
    assert!(pending.is_none(), "the reset the homeserver never took should be forgotten");
    drop(olm);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, old_key);
}

/// The app stops between the two writes of a commit: the new identity is
/// stored, and still saved as pending. Committed again at the next start, it
/// is not recorded as an identity a reset replaced.
#[async_test]
async fn test_reset_committed_again_after_a_restart_is_not_replaced() {
    const PENDING: &str = "dirac.pending_cross_signing_resets";
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;

    let pending = {
        let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
        let reset = tokio::time::timeout(
            Duration::from_secs(2),
            client.encryption().reset_cross_signing(),
        )
        .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
        let olm = client.olm_machine_for_testing().await;
        olm.as_ref().unwrap().store().get_custom_value(PENDING).await.unwrap().unwrap()
    };
    drop(client);

    let client = alice_on_disk(&server, dir.path()).await;
    let new_key = own_master_key(&client).await;
    assert_ne!(new_key, old_key);
    {
        let olm = client.olm_machine_for_testing().await;
        olm.as_ref().unwrap().store().set_custom_value(PENDING, pending).await.unwrap();
    }
    drop(client);

    let client = alice_on_disk(&server, dir.path()).await;
    assert_eq!(own_master_key(&client).await, new_key);
    let olm = client.olm_machine_for_testing().await;
    let store = olm.as_ref().unwrap().store();
    assert!(store.get_custom_value(PENDING).await.unwrap().is_none());
    let replaced = store.get_custom_value("dirac.replaced_master_keys").await.unwrap();
    let replaced: Vec<String> =
        replaced.map(|value| serde_json::from_slice(&value).unwrap()).unwrap_or_default();
    assert!(!replaced.contains(&new_key), "the identity in place should not count as replaced");
    drop(olm);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, new_key);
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
        let reset = tokio::time::timeout(
            Duration::from_secs(2),
            client.encryption().reset_cross_signing(),
        )
        .await;
        assert!(reset.is_err(), "the reset should still wait for the signatures' answer");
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

/// A reset started while another one uploads its keys waits for that upload:
/// the store keeps the new identity of one reset. The homeserver took the
/// first reset's keys, and the second one replaces that identity.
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
    let before = key_uploads(&server).await;
    let auth = tokio::spawn({
        let first = first.clone();
        let auth = password(&first, &client);
        async move { first.auth(auth).await }
    });
    while key_uploads(&server).await == before {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let first_key = {
        let olm = client.olm_machine_for_testing().await;
        let pending = olm.as_ref().unwrap().pending_cross_signing_reset().await.unwrap();
        pending.unwrap().master_key().unwrap().to_base64()
    };

    let second = tokio::spawn({
        let client = client.clone();
        async move { client.encryption().reset_cross_signing().await.unwrap().is_none() }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!second.is_finished(), "the second reset should wait for the upload");
    assert_eq!(key_uploads(&server).await, before + 1, "only the first upload should be out");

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

    let before = key_uploads(&server).await;
    assert!(!first.auth(password(&first, &client)).await.unwrap(), "the first was superseded");
    assert_eq!(key_uploads(&server).await, before, "nothing should have gone out");
    assert_eq!(own_master_key(&client).await, old_key);

    assert!(second.auth(password(&second, &client)).await.unwrap());
    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
}

/// Changed for Dirac: two callers wait for the initialization tasks at
/// once, and the second one too returns only once the identity those tasks
/// set up is there. It used to return at once, and an app that set the
/// identity up after waiting made a second one alongside.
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
