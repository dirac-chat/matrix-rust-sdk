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
// serves outdated keys, against the keyring of the `OlmMachine` (see
// `matrix_sdk_base::crypto::identities::kept`).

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

/// Whether the identity with the given master key is kept, and whether an
/// upload of it was answered with success.
async fn kept(client: &matrix_sdk::Client, master_key: &str) -> Option<bool> {
    let olm = client.olm_machine_for_testing().await;
    olm.as_ref().unwrap().kept_identity(master_key).await.unwrap()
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

/// The app stops while the homeserver takes the keys of a reset, before the
/// answer arrives. Returns the old master key.
async fn stop_while_a_reset_goes_out(server: &MatrixMockServer, dir: &std::path::Path) -> String {
    let (client, old_key) = alice_with_identity(server, dir).await;
    let _late = server.mock_accepted_cross_signing_upload(UnheardAnswer::Late).await;
    let reset =
        tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
            .await;
    assert!(reset.is_err(), "the reset should still wait for its answer");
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
/// the answer arrives. Without the new identity kept, the device would keep
/// the old private keys while the homeserver has the new identity: no device
/// could sign anything anymore. Started again, it asks for its keys, and the
/// answer puts the kept keys in use.
#[async_test]
async fn test_reset_whose_answer_never_came_is_in_use_after_a_restart() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;

    // Settled as the app starts, before anything asks for the keys.
    let client = alice_on_disk(&server, dir.path()).await;
    assert!(client.encryption().cross_signing_status().await.unwrap().is_complete());
    assert_ne!(own_master_key(&client).await, old_key);
    assert_eq!(in_use(&client).await, Some(own_master_key(&client).await));
    assert!(holds_its_identity(&client).await);
    assert_eq!(kept(&client, &old_key).await, Some(true), "the replaced identity stays kept");
}

/// The homeserver accepted the keys of a reset and the answer is a server
/// error, as a gateway that gave up waiting sends. The reset asks the
/// homeserver, and finishes.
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
    assert_ne!(own_master_key(&client).await, old_key);
}

/// The homeserver refuses the keys of a reset: the device keeps its identity,
/// also after a restart. The refused keys stay kept: an earlier attempt with
/// the same keys may still have reached the homeserver.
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
    assert_eq!(kept(&client, &refused).await, Some(false));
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
        let reset =
            tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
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

/// The app stops while the homeserver takes the keys of a reset, and after
/// the restart the homeserver serves no identity for a while. The user starts
/// a new reset, which waits for the password, and cancels it. The keys of the
/// first reset are kept: once the homeserver serves them, they are in use.
/// A new reset used to replace the first one before its keys went out, and
/// the device lost the only private keys of the identity.
#[async_test]
async fn test_reset_cancelled_at_the_password_leaves_an_earlier_one_kept() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;
    let first = first_key(&served_keys(&server).await, "master_keys");

    let silent = serve_keys(&server, no_identity()).await;
    let client = alice_on_disk(&server, dir.path()).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, Some(old_key.clone()), "an empty answer changes nothing");
    assert_eq!(kept(&client, &first).await, Some(false));

    let (second, password) = reset_waiting_for_the_password(&server, &client).await;
    second.cancel().await;
    drop(password);
    assert_eq!(kept(&client, &first).await, Some(false));

    drop(silent);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, first);
}

/// As above, and the user gives the password: the new reset is in use, and
/// the first one's keys stay kept until two answers serve the new identity.
#[async_test]
async fn test_reset_the_user_starts_after_an_unsettled_one_is_in_use() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    stop_while_a_reset_goes_out(&server, dir.path()).await;
    let first = first_key(&served_keys(&server).await, "master_keys");

    let silent = serve_keys(&server, no_identity()).await;
    let client = alice_on_disk(&server, dir.path()).await;
    ask(&client).await;

    let (second, password) = reset_waiting_for_the_password(&server, &client).await;
    drop(password);
    drop(silent);
    assert!(second.auth(self::password(&second, &client)).await.unwrap());
    assert_eq!(kept(&client, &first).await, Some(false), "one answer settles nothing");

    // A second answer that serves the completed reset settles the kept set.
    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, first);
    assert_eq!(kept(&client, &first).await, None);
}

/// Earlier versions saved the identities of resets whose upload was
/// unsettled under keys of their own in the store, as a list or as one
/// identity. After the update, they are kept, and the first answer that
/// serves one puts its keys in use.
#[async_test]
async fn test_identities_earlier_versions_saved_are_kept() {
    const KEPT: &str = "dirac.kept_cross_signing_identities";
    for list in [true, false] {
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
            let kept = store.get_custom_value(KEPT).await.unwrap().expect("the reset is kept");
            let kept: Value = serde_json::from_slice(&kept).unwrap();
            let entry = kept
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["completed"].is_null())
                .expect("the reset whose answer never came");
            if list {
                let earlier = json!([{
                    "master_key": first,
                    "identity": entry["identity"],
                    "sent": true,
                }]);
                store
                    .set_custom_value(
                        "dirac.pending_cross_signing_resets",
                        serde_json::to_vec(&earlier).unwrap(),
                    )
                    .await
                    .unwrap();
            } else {
                let identity = serde_json::to_vec(&entry["identity"]).unwrap();
                store
                    .set_custom_value("dirac.pending_cross_signing_reset", identity)
                    .await
                    .unwrap();
                let sent = first.as_bytes().to_vec();
                store
                    .set_custom_value("dirac.pending_cross_signing_reset_sent", sent)
                    .await
                    .unwrap();
            }
            store.remove_custom_value(KEPT).await.unwrap();
        }
        drop(client);

        let client = alice_on_disk(&server, dir.path()).await;
        assert_eq!(in_use(&client).await, Some(old_key));
        assert_eq!(kept(&client, &first).await, Some(false));
        drop(silent);
        assert!(holds_its_identity(&client).await);
        assert_eq!(own_master_key(&client).await, first);
        let olm = client.olm_machine_for_testing().await;
        let store = olm.as_ref().unwrap().store();
        for earlier in [
            "dirac.pending_cross_signing_resets",
            "dirac.pending_cross_signing_reset",
            "dirac.pending_cross_signing_reset_sent",
        ] {
            assert!(store.get_custom_value(earlier).await.unwrap().is_none(), "{earlier}");
        }
    }
}

/// A homeserver keeps serving the identity a reset replaced for a while,
/// also after the app is started again. Each answer decides alone: the old
/// identity's kept keys are in use while it is served, and the new
/// identity's as soon as it is. Nothing is lost on the way; without the kept
/// set, the first outdated answer would have removed the new private keys.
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
    assert_eq!(in_use(&client).await, Some(old_key.clone()));
    assert!(client.encryption().cross_signing_status().await.unwrap().is_complete());
    assert_eq!(kept(&client, &new_key).await, Some(true));

    drop(client);
    let client = alice_on_disk(&server, dir.path()).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, Some(old_key.clone()));
    assert_eq!(kept(&client, &new_key).await, Some(true));

    drop(outdated);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, new_key);
    assert_eq!(kept(&client, &old_key).await, Some(true));
}

/// Two resets whose answers never came, both taken by the homeserver one
/// after the other. Whichever identity an answer serves, its keys are in use.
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
        let reset =
            tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
                .await;
        assert!(reset.is_err(), "the reset should still wait for its answer");
    }
    let second = first_key(&served_keys(&server).await, "master_keys");
    assert_ne!(second, first);
    drop(client);

    let earlier = serve_keys(&server, first_answer).await;
    let client = alice_on_disk(&server, dir.path()).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, Some(first.clone()));
    assert_eq!(kept(&client, &second).await, Some(false));

    drop(earlier);
    assert!(holds_its_identity(&client).await);
    assert_eq!(own_master_key(&client).await, second);
    assert_eq!(kept(&client, &first).await, Some(false));
}

/// Another device of the account resets the identity after this one did.
/// This device has no private keys for it, the ordinary "needs verification"
/// state, and keeps its own: an outdated answer that serves its identity
/// again puts them back in use.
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
    assert_eq!(kept(&client, &our_key).await, Some(true));

    let _outdated = serve_keys(&server, our_answer).await;
    ask(&client).await;
    assert_eq!(in_use(&client).await, Some(our_key.clone()));
    assert!(client.encryption().cross_signing_status().await.unwrap().is_complete());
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

/// A reset this device completed is served by one answer, and still by the
/// answer to a query sent after that one was read: the identities kept
/// before the reset go. One answer alone drops nothing. An identity dropped
/// so that a homeserver serves again is one this device has no keys for.
#[async_test]
async fn test_two_answers_serving_a_completed_reset_settle_the_kept_set() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let old_answer = served_keys(&server).await;

    // The reset's own query after the commit is the first answer.
    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());
    let new_key = own_master_key(&client).await;
    assert_eq!(kept(&client, &old_key).await, Some(true), "one answer settles nothing");

    ask(&client).await;
    assert_eq!(kept(&client, &old_key).await, None, "the second answer settles");
    assert_eq!(kept(&client, &new_key).await, Some(true));

    let _outdated = serve_keys(&server, old_answer).await;
    ask(&client).await;
    assert_eq!(own_master_key(&client).await, old_key);
    assert_eq!(in_use(&client).await, None);
    assert_eq!(kept(&client, &new_key).await, Some(true));
}

/// An answer that serves something else between two that serve a completed
/// reset starts the count again: nothing is settled on the second of three.
#[async_test]
async fn test_an_answer_in_between_starts_the_count_again() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, old_key) = alice_with_identity(&server, dir.path()).await;
    let old_answer = served_keys(&server).await;
    assert!(client.encryption().reset_cross_signing().await.unwrap().is_none());

    {
        let _outdated = serve_keys(&server, old_answer).await;
        ask(&client).await;
    }
    ask(&client).await;
    assert_eq!(kept(&client, &old_key).await, Some(true));
    ask(&client).await;
    assert_eq!(kept(&client, &old_key).await, None);
}

/// An answer whose identity of ours the device skips as invalid, here one
/// without its self-signing key, serves nothing: it neither counts toward
/// settling the kept set nor settles it, and starts the count again.
#[async_test]
async fn test_an_invalid_answer_settles_nothing() {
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
    assert_eq!(in_use(&client).await, Some(new_key));
    assert_eq!(kept(&client, &old_key).await, Some(true), "an invalid answer settles nothing");
    ask(&client).await;
    assert_eq!(kept(&client, &old_key).await, Some(true), "the count started again");
    ask(&client).await;
    assert_eq!(kept(&client, &old_key).await, None);
}

/// Kept identities go after 90 days.
#[async_test]
async fn test_kept_identities_go_by_age() {
    const KEPT: &str = "dirac.kept_cross_signing_identities";
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let dir = tempfile::tempdir().unwrap();
    let old_key = stop_while_a_reset_goes_out(&server, dir.path()).await;
    let client = alice_on_disk(&server, dir.path()).await;
    let new_key = own_master_key(&client).await;
    assert_eq!(kept(&client, &old_key).await, Some(true));

    let olm = client.olm_machine_for_testing().await;
    let store = olm.as_ref().unwrap().store();
    let value = store.get_custom_value(KEPT).await.unwrap().unwrap();
    let mut entries: Value = serde_json::from_slice(&value).unwrap();
    let day: u64 = 24 * 60 * 60 * 1000;
    let now = ruma::MilliSecondsSinceUnixEpoch::now().get();
    let now: u64 = now.into();
    for entry in entries.as_array_mut().unwrap() {
        entry["kept"] = json!(now - 91 * day);
    }
    entries.as_array_mut().unwrap()[0]["kept"] = json!(now - 89 * day);
    store.set_custom_value(KEPT, serde_json::to_vec(&entries).unwrap()).await.unwrap();
    drop(olm);

    let kept_still = [kept(&client, &old_key).await, kept(&client, &new_key).await];
    assert_eq!(kept_still.iter().filter(|kept| kept.is_some()).count(), 1);
}

/// Nothing is uploaded again by itself: an account without an identity,
/// whose reset the homeserver refused, sets up a new identity, not the kept
/// one. The kept keys stay kept until two answers serve the new identity.
#[async_test]
async fn test_setup_makes_a_new_identity_beside_the_kept_ones() {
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
    assert_eq!(kept(&client, &refused).await, Some(false));

    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    let uploads = key_uploads(&server).await;
    assert_eq!(uploads.len(), 2, "the setup uploads once");
    assert_ne!(uploaded_master_key(&uploads[1]), refused);
    assert_eq!(kept(&client, &refused).await, Some(false), "one answer settles nothing");

    // A second answer that serves the completed setup settles the kept set.
    assert!(holds_its_identity(&client).await);
    assert_eq!(kept(&client, &refused).await, None);
}

/// The user approves a reset, the homeserver takes its keys and a gateway
/// answers with an error, and the homeserver serves the new keys only later.
/// The app cancels the reset that seemed to fail. The device keeps the new
/// identity, and uses it once the homeserver serves it; without it, no device
/// would hold the private keys of the account's identity.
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
                uiaa_info.as_password_auth_data(user_id.clone().into(), "1234".to_owned()).unwrap(),
            )
            .await
            .unwrap_err();
        handle.cancel().await;
        assert_eq!(own_master_key(&client).await, old_key);
    }

    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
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
/// the homeserver takes them. The device keeps the new identity, and uses it
/// once the homeserver serves it.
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

    assert!(holds_its_identity(&client).await);
    assert_ne!(own_master_key(&client).await, old_key);
}

/// The app stops while a reset waits for the password: the homeserver took
/// nothing. Started again, the device keeps its identity in use; the new one
/// is kept, as its keys were about to go out, and never used.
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
    assert_eq!(kept(&client, &waiting).await, Some(false));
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
        let reset =
            tokio::time::timeout(Duration::from_secs(2), client.encryption().reset_cross_signing())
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
