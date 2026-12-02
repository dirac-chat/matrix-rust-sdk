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

use matrix_sdk::{encryption::CrossSigningResetAuthType, test_utils::mocks::MatrixMockServer};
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
