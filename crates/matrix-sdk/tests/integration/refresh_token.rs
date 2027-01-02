// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use assert_matches::assert_matches;
use futures_util::future::join_all;
use matrix_sdk::{
    Client, HttpError, RefreshTokenError, SessionChange,
    authentication::{matrix::MatrixSession, oauth::OAuthError},
    config::RequestConfig,
    executor::spawn,
    store::RoomLoadSettings,
    test_utils::{
        client::{
            mock_prev_session_tokens_with_refresh, mock_session_meta,
            mock_session_tokens_with_refresh, oauth::mock_session,
        },
        mocks::{LoginResponseTemplate200, MatrixMockServer},
    },
};
use matrix_sdk_test::{TestAuthToken, async_test};
use ruma::{
    api::{
        MatrixVersion,
        client::account::register,
        error::{ErrorKind, UnknownTokenErrorData},
    },
    assign,
};
use serde_json::json;
use strass::{assert_let, assert_variant_eq};
use tokio::{
    sync::{broadcast::error::TryRecvError, mpsc},
    time::sleep,
};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{header, method, path},
};

fn session() -> MatrixSession {
    MatrixSession { meta: mock_session_meta(), tokens: mock_session_tokens_with_refresh() }
}

#[async_test]
async fn test_login_username_refresh_token() {
    let server = MatrixMockServer::new().await;
    server
        .mock_login()
        .body_matches_partial_json(json!({"refresh_token": true}))
        .ok_with(
            LoginResponseTemplate200::with_default_fields()
                .expires_in(Duration::from_millis(432000000))
                .refresh_token(TestAuthToken::RefreshDefault),
        )
        .expect(1)
        .mount()
        .await;

    let client = server.client_builder().unlogged().build().await;

    let res = client
        .matrix_auth()
        .login_username("example", "wordpass")
        .request_refresh_token()
        .send()
        .await
        .unwrap();

    assert!(client.is_active(), "Client should be active");
    res.refresh_token.unwrap();
}

#[async_test]
#[cfg(feature = "sso-login")]
async fn test_login_sso_refresh_token() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().unlogged().build().await;

    server
        .mock_login()
        .body_matches_partial_json(json!({"refresh_token": true}))
        .ok_with(
            LoginResponseTemplate200::with_default_fields()
                .expires_in(Duration::from_millis(432000000))
                .refresh_token(TestAuthToken::RefreshDefault),
        )
        .expect(1)
        .mount()
        .await;

    let idp = ruma::api::client::session::get_login_types::v3::IdentityProvider::new(
        "some-id".to_owned(),
        "idp-name".to_owned(),
    );
    let res = client
        .matrix_auth()
        .login_sso(|sso_url| async move {
            let sso_url = url::Url::parse(&sso_url).unwrap();

            let (_, redirect) =
                sso_url.query_pairs().find(|(key, _)| key == "redirectUrl").unwrap();

            let mut redirect_url = url::Url::parse(&redirect).unwrap();
            redirect_url.set_query(Some("loginToken=tinytoken"));

            reqwest::get(redirect_url.to_string()).await.unwrap();

            Ok(())
        })
        .identity_provider_id(&idp.id)
        .request_refresh_token()
        .await
        .unwrap();

    assert!(client.is_active(), "Client should be active");
    res.refresh_token.unwrap();
}

#[async_test]
async fn test_register_refresh_token() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().unlogged().build().await;

    server
        .mock_register()
        .body_matches_partial_json(json!({
            "refresh_token": true,
        }))
        .ok_with_refresh_token()
        .expect(1)
        .mount()
        .await;

    let req = assign!(register::v3::Request::new(), {
        username: Some("user".to_owned()),
        password: Some("password".to_owned()),
        auth: None,
        refresh_token: true,
    });

    let res = client.matrix_auth().register(req).await.unwrap();

    res.refresh_token.unwrap();
}

#[async_test]
async fn test_no_refresh_token() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    // Refresh token doesn't change.
    server.mock_refresh(Option::<&str>::None).ok().expect(0).mount().await;

    let res = client.refresh_access_token().await;
    assert_matches!(res, Err(RefreshTokenError::RefreshTokenRequired));
}

#[async_test]
async fn test_refresh_token() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().unlogged().build().await;
    let auth = client.matrix_auth();

    let num_save_session_callback_calls = Arc::new(Mutex::new(0));
    client
        .set_session_callbacks(Box::new(|_| panic!("reload session never called")), {
            let num_save_session_callback_calls = num_save_session_callback_calls.clone();
            Box::new(move |_client| {
                *num_save_session_callback_calls.lock().unwrap() += 1;
                Ok(())
            })
        })
        .unwrap();

    let mut session_changes = client.subscribe_to_session_changes();

    let session = session();
    auth.restore_session(session, RoomLoadSettings::default()).await.unwrap();

    assert_eq!(*num_save_session_callback_calls.lock().unwrap(), 0);
    assert_eq!(session_changes.try_recv(), Err(TryRecvError::Empty));

    let tokens = client.session_tokens().unwrap();
    assert_eq!(tokens.access_token, TestAuthToken::AccessDefault);
    assert_variant_eq!(tokens.refresh_token, Some(TestAuthToken::RefreshDefault));

    // Refresh token doesn't change.
    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .ok_with_access_token(TestAuthToken::AccessAlt1)
        .mock_once()
        .mount()
        .await;

    auth.refresh_access_token().await.unwrap();
    let tokens = client.session_tokens().unwrap();
    assert_eq!(tokens.access_token, TestAuthToken::AccessAlt1);
    assert_variant_eq!(tokens.refresh_token, Some(TestAuthToken::RefreshDefault));
    assert_eq!(*num_save_session_callback_calls.lock().unwrap(), 1);
    assert_eq!(session_changes.try_recv(), Ok(SessionChange::TokensRefreshed));

    // Refresh token changes.
    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .ok_with_both_tokens(TestAuthToken::AccessAlt2, TestAuthToken::RefreshAlt1)
        .expect(1)
        .mount()
        .await;

    auth.refresh_access_token().await.unwrap();
    let tokens = client.session_tokens().unwrap();
    assert_eq!(tokens.access_token, TestAuthToken::AccessAlt2);
    assert_variant_eq!(tokens.refresh_token, Some(TestAuthToken::RefreshAlt1));
    assert_eq!(*num_save_session_callback_calls.lock().unwrap(), 2);
    assert_eq!(session_changes.try_recv(), Ok(SessionChange::TokensRefreshed));

    assert_eq!(session_changes.try_recv(), Err(TryRecvError::Empty));
}

/// A renewal waits for a slow answer past the client's usual timeout: the
/// homeserver may already have spent the refresh token on it.
#[async_test]
async fn test_refresh_token_waits_for_a_slow_answer() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| {
            builder.request_config(
                RequestConfig::new().disable_retry().timeout(Duration::from_millis(300)),
            )
        })
        .build()
        .await;
    let auth = client.matrix_auth();
    auth.restore_session(session(), RoomLoadSettings::default()).await.unwrap();

    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .with_delay(Duration::from_millis(1500))
        .ok_with_both_tokens(TestAuthToken::AccessAlt1, TestAuthToken::RefreshAlt1)
        .mock_once()
        .mount()
        .await;

    auth.refresh_access_token().await.unwrap();
    let tokens = client.session_tokens().unwrap();
    assert_eq!(tokens.access_token, TestAuthToken::AccessAlt1);
    assert_variant_eq!(tokens.refresh_token, Some(TestAuthToken::RefreshAlt1));
}

#[async_test]
async fn test_refresh_token_not_handled() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().unlogged().build().await;
    let auth = client.matrix_auth();

    let session = session();
    auth.restore_session(session, RoomLoadSettings::default()).await.unwrap();

    server
        .mock_refresh(Option::<&str>::None)
        .ok_with_access_token(TestAuthToken::AccessAlt1)
        .expect(0)
        .mount()
        .await;

    server.mock_who_am_i().error_unknown_token(true).expect(1..).mount().await;

    let res = client.whoami().await.unwrap_err();
    assert_matches!(res.client_api_error_kind(), Some(ErrorKind::UnknownToken { .. }));
}

#[async_test]
async fn test_refresh_token_handled_success() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    let auth = client.matrix_auth();

    let session = session();
    auth.restore_session(session, RoomLoadSettings::default()).await.unwrap();

    let mut session_changes = client.subscribe_to_session_changes();

    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .ok_with_access_token(TestAuthToken::AccessAlt1)
        .expect(1)
        .named("`POST /refresh`")
        .mount()
        .await;

    server
        .mock_who_am_i()
        .error_unknown_token(true)
        .expect(1)
        .named("`GET /whoami` wrong token")
        .mount()
        .await;

    server
        .mock_who_am_i()
        .expect_access_token(TestAuthToken::AccessAlt1)
        .ok()
        .expect(1)
        .named("`GET /whoami` good token")
        .mount()
        .await;

    client.whoami().await.unwrap();

    assert_eq!(session_changes.try_recv(), Ok(SessionChange::TokensRefreshed));
    assert_eq!(session_changes.try_recv(), Err(TryRecvError::Empty));
}

/// Changed for Dirac: a request sent with `RequestConfig::no_replay()` is
/// not sent again after the token refresh its `M_UNKNOWN_TOKEN` answer
/// started: the refresh happens, and the request's error comes back.
#[async_test]
async fn test_refresh_token_handled_without_replay() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    client.matrix_auth().restore_session(session(), RoomLoadSettings::default()).await.unwrap();
    let mut session_changes = client.subscribe_to_session_changes();

    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .ok_with_access_token(TestAuthToken::AccessAlt1)
        .expect(1)
        .named("`POST /refresh`")
        .mount()
        .await;
    server
        .mock_who_am_i()
        .expect_access_token(TestAuthToken::AccessAlt1)
        .ok()
        .expect(0)
        .named("`GET /whoami` sent again")
        .mount()
        .await;
    server
        .mock_who_am_i()
        .error_unknown_token(true)
        .expect(1)
        .named("`GET /whoami` wrong token")
        .mount()
        .await;

    let request = ruma::api::client::account::whoami::v3::Request::new();
    let config = Some(RequestConfig::new().no_replay());
    let res = client.send(request).with_request_config(config).await;
    assert_matches!(res.unwrap_err().client_api_error_kind(), Some(ErrorKind::UnknownToken { .. }));
    assert_eq!(session_changes.try_recv(), Ok(SessionChange::TokensRefreshed));
}

#[async_test]
async fn test_refresh_token_handled_failure() {
    for (access_soft_logout, refresh_soft_logout) in [(false, true), (true, false)] {
        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .unlogged()
            .on_builder(|builder| builder.handle_refresh_tokens())
            .build()
            .await;
        let auth = client.matrix_auth();

        let session = session();
        auth.restore_session(session, RoomLoadSettings::default()).await.unwrap();

        let mut session_changes = client.subscribe_to_session_changes();

        server
            .mock_refresh(Some(TestAuthToken::RefreshDefault))
            .error_unknown_token(refresh_soft_logout)
            .expect(1)
            .named("`POST /refresh`")
            .mount()
            .await;

        server
            .mock_who_am_i()
            .error_unknown_token(access_soft_logout)
            .expect(1)
            .named("`GET /whoami` wrong token")
            .mount()
            .await;

        server
            .mock_who_am_i()
            .expect_access_token(TestAuthToken::AccessAlt1)
            .ok()
            .expect(0)
            .named("`GET /whoami` good token")
            .mount()
            .await;

        let res = client.whoami().await;
        assert_let!(Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(http_err))) = res);
        assert_let!(Some(ErrorKind::UnknownToken(data)) = http_err.client_api_error_kind());
        assert_eq!(data.soft_logout, refresh_soft_logout);

        assert_let!(Ok(SessionChange::UnknownToken(data)) = session_changes.try_recv());
        assert_eq!(data.soft_logout, refresh_soft_logout);
        assert_eq!(session_changes.try_recv(), Err(TryRecvError::Empty));
    }
}

/// Changed for Dirac: once the homeserver refused a refresh for good, the
/// requests that follow and are refused too share that answer: none of them
/// exchanges the refresh token again, and the session's end is told once.
/// Only a deliberate retry asks the homeserver again. Each request used to
/// exchange it anew, several times a second while requests kept failing.
#[async_test]
async fn test_refresh_token_refused_for_good_is_not_asked_again() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    client.set_refresh_gate(matrix_sdk::authentication::RefreshGate::default()).unwrap();
    let auth = client.matrix_auth();
    auth.restore_session(session(), RoomLoadSettings::default()).await.unwrap();
    let mut session_changes = client.subscribe_to_session_changes();

    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .error_unknown_token(false)
        .expect(2)
        .named("`POST /refresh`")
        .mount()
        .await;
    server.mock_who_am_i().error_unknown_token(false).named("`GET /whoami` refused").mount().await;

    for _ in 0..8 {
        let res = client.whoami().await;
        assert_let!(Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(http_err))) = res);
        assert_let!(Some(ErrorKind::UnknownToken(_)) = http_err.client_api_error_kind());
    }
    assert_let!(Ok(SessionChange::UnknownToken(_)) = session_changes.try_recv());
    assert_eq!(session_changes.try_recv(), Err(TryRecvError::Empty));

    // The one deliberate retry asks the homeserver again.
    auth.retry_rejected_refresh().await.unwrap_err();
}

/// Changed for Dirac: the gate tells a host that a renewal is under way,
/// from its request until its answer is stored, and no longer after it. A
/// host that cannot hold its process open asks not to be ended meanwhile.
#[async_test]
async fn test_refresh_gate_tells_a_renewal_under_way_until_it_is_stored() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    let gate = matrix_sdk::authentication::RefreshGate::default();
    client.set_refresh_gate(gate.clone()).unwrap();
    let mut renewals = gate.renewals();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (watched, stored) = (gate.renewals(), seen.clone());
    client
        .set_refreshed_tokens_store(Box::new(move |_| {
            stored.lock().unwrap().push(*watched.borrow());
            Box::pin(async { Ok(()) })
        }))
        .unwrap();
    let auth = client.matrix_auth();
    auth.restore_session(session(), RoomLoadSettings::default()).await.unwrap();
    assert!(!*renewals.borrow_and_update());

    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .ok_with_both_tokens(TestAuthToken::AccessAlt1, TestAuthToken::RefreshAlt1)
        .expect(1)
        .named("`POST /refresh`")
        .mount()
        .await;
    auth.refresh_access_token().await.unwrap();

    assert_eq!(*seen.lock().unwrap(), [true], "under way while its answer is stored");
    assert!(renewals.has_changed().unwrap());
    assert!(!*renewals.borrow_and_update(), "no longer once it is stored");
}

#[async_test]
async fn test_refresh_token_transient_failure_is_not_a_logout() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    let auth = client.matrix_auth();

    let session = session();
    auth.restore_session(session, RoomLoadSettings::default()).await.unwrap();

    let mut session_changes = client.subscribe_to_session_changes();

    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .error500()
        .expect(1)
        .named("`POST /refresh` bad gateway")
        .mount()
        .await;

    server.mock_who_am_i().error_unknown_token(true).expect(1).named("`GET /whoami`").mount().await;

    let res = client.whoami().await;
    assert_let!(Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(_))) = res);

    // The refresh never reached a verdict, so the session is not over.
    assert_eq!(session_changes.try_recv(), Err(TryRecvError::Empty));
}

/// A client with a session that can be refreshed, and its session changes.
async fn refreshing_client(
    server: &MatrixMockServer,
) -> (matrix_sdk::Client, tokio::sync::broadcast::Receiver<SessionChange>) {
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    client.matrix_auth().restore_session(session(), RoomLoadSettings::default()).await.unwrap();
    let changes = client.subscribe_to_session_changes();
    (client, changes)
}

/// Tuwunel's answer to a refresh token it doesn't know.
async fn mock_refresh_forbidden(server: &MatrixMockServer) {
    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .respond_with_code_and_json(
            403,
            json!({ "errcode": "M_FORBIDDEN", "error": "Refresh token is unrecognized." }),
        )
        .expect(1)
        .named("`POST /refresh` forbidden")
        .mount()
        .await;
}

#[async_test]
async fn test_refresh_token_forbidden_ends_the_session_once_the_access_token_is_unknown() {
    let server = MatrixMockServer::new().await;
    let (client, mut changes) = refreshing_client(&server).await;
    mock_refresh_forbidden(&server).await;
    // The request itself, then the check after the refused refresh.
    server.mock_who_am_i().error_unknown_token(false).expect(2).mount().await;

    // The request fails with the homeserver's answer about the access token.
    let res = client.whoami().await;
    assert_let!(Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(error))) = res);
    assert_let!(Some(ErrorKind::UnknownToken(data)) = error.client_api_error_kind());
    assert!(!data.soft_logout);

    assert_let!(Ok(SessionChange::UnknownToken(data)) = changes.try_recv());
    assert!(!data.soft_logout);
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
}

/// `GET /devices` answered with a 401 and `M_UNKNOWN_TOKEN` for the access
/// token the session starts with, and fine for any other.
async fn mock_devices_with_unknown_token(server: &MatrixMockServer, soft_logout: bool) {
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/devices"))
        .and(header("authorization", "Bearer 1234"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "errcode": "M_UNKNOWN_TOKEN",
            "error": "Unknown access token.",
            "soft_logout": soft_logout,
        })))
        .with_priority(1)
        .mount(server.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/devices"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "devices": [] })))
        .mount(server.server())
        .await;
}

#[async_test]
async fn test_refresh_token_forbidden_is_confirmed_once_for_the_requests_sharing_the_refresh() {
    let server = MatrixMockServer::new().await;
    let (client, mut changes) = refreshing_client(&server).await;
    mock_devices_with_unknown_token(&server, false).await;
    // Slow, so that every request waits on the one refresh.
    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(
                    json!({ "errcode": "M_FORBIDDEN", "error": "Refresh token is unrecognized." }),
                )
                .set_delay(Duration::from_millis(300)),
        )
        .expect(1)
        .mount()
        .await;
    server.mock_who_am_i().error_unknown_token(false).expect(1).mount().await;

    let results = join_all((0..3).map(|_| client.devices())).await;

    for result in results {
        assert_let!(Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(error))) = result);
        assert_let!(Some(ErrorKind::UnknownToken(_)) = error.client_api_error_kind());
    }
    assert_let!(Ok(SessionChange::UnknownToken(data)) = changes.try_recv());
    assert!(!data.soft_logout);
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
}

#[async_test]
async fn test_refresh_token_forbidden_check_cannot_outlast_a_refresh_that_succeeds() {
    let server = MatrixMockServer::new().await;
    let (client, mut changes) = refreshing_client(&server).await;
    mock_devices_with_unknown_token(&server, true).await;

    // The first refresh is refused for a passing reason, the next one goes
    // through, and the homeserver forgets the old access token then.
    let refreshes = Arc::new(AtomicUsize::new(0));
    let refreshed = Arc::new(AtomicBool::new(false));
    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .respond_with({
            let refreshed = refreshed.clone();
            move |_: &wiremock::Request| {
                if refreshes.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(403).set_body_json(
                        json!({ "errcode": "M_FORBIDDEN", "error": "Try again later." }),
                    )
                } else {
                    refreshed.store(true, Ordering::SeqCst);
                    ResponseTemplate::new(200).set_body_json(json!({
                        "access_token": "refreshed",
                        "refresh_token": "refreshed-refresh",
                    }))
                }
            }
        })
        .mount()
        .await;
    // Asked about the old access token: merely expired, until another
    // refresh has gone through. It takes a while to answer, so that another
    // request comes in meanwhile.
    server
        .mock_who_am_i()
        .respond_with(move |_: &wiremock::Request| {
            ResponseTemplate::new(401)
                .set_body_json(json!({
                    "errcode": "M_UNKNOWN_TOKEN",
                    "error": "Unknown access token.",
                    "soft_logout": !refreshed.load(Ordering::SeqCst),
                }))
                .set_delay(Duration::from_millis(300))
        })
        .mount()
        .await;

    let first = spawn({
        let client = client.clone();
        async move { client.devices().await }
    });
    sleep(Duration::from_millis(100)).await;
    let second = client.devices().await;
    let first = first.await.unwrap();

    // Both waited on the refused refresh, and the session was kept.
    assert_let!(Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(_))) = first);
    assert_let!(Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(_))) = second);
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));

    // The next request refreshes the tokens and goes through.
    client.devices().await.unwrap();
    assert_eq!(changes.try_recv(), Ok(SessionChange::TokensRefreshed));
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
}

#[async_test]
async fn test_refresh_token_forbidden_check_is_asked_once() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| {
            builder.handle_refresh_tokens().request_config(RequestConfig::new().retry_limit(3))
        })
        .build()
        .await;
    client.matrix_auth().restore_session(session(), RoomLoadSettings::default()).await.unwrap();
    let mut changes = client.subscribe_to_session_changes();
    mock_devices_with_unknown_token(&server, false).await;
    mock_refresh_forbidden(&server).await;
    // A homeserver too busy to answer: no retries, and the session is kept.
    server
        .mock_who_am_i()
        .respond_with(
            ResponseTemplate::new(503)
                .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "Unavailable." })),
        )
        .expect(1)
        .mount()
        .await;

    assert_let!(
        Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(_))) = client.devices().await
    );
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(client.session_tokens(), Some(session().tokens));
}

#[async_test]
async fn test_refresh_token_forbidden_keeps_the_session_of_an_expired_access_token() {
    let server = MatrixMockServer::new().await;
    let (client, mut changes) = refreshing_client(&server).await;
    mock_refresh_forbidden(&server).await;
    server.mock_who_am_i().error_unknown_token(true).expect(2).mount().await;

    assert_let!(
        Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(_))) = client.whoami().await
    );
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(client.session_tokens(), Some(session().tokens));
}

/// Changed for Dirac: Synapse's answers about a session that reached its end.
/// They end it once they are the same again after a while, and only if nothing
/// else was answered in between.
#[async_test]
async fn test_refresh_token_forbidden_for_a_while_ends_the_session_of_an_expired_access_token() {
    #[derive(Clone, Copy, PartialEq)]
    enum Between {
        Same,
        /// The access token is taken.
        Known,
        /// A proxy's page in place of the refusal.
        Page,
        /// The homeserver has no time once, and refuses the same renewal as
        /// it is sent again.
        Busy,
    }
    const PATIENCE: Duration = Duration::from_secs(2);
    for between in [Between::Same, Between::Known, Between::Page, Between::Busy] {
        let server = MatrixMockServer::new().await;
        // It sends a refresh again, as the client does outside of tests.
        let client = server
            .client_builder()
            .unlogged()
            .on_builder(|builder| {
                builder.handle_refresh_tokens().request_config(RequestConfig::new().retry_limit(3))
            })
            .build()
            .await;
        client.matrix_auth().restore_session(session(), RoomLoadSettings::default()).await.unwrap();
        let mut changes = client.subscribe_to_session_changes();
        client.set_refused_refresh_patience(PATIENCE);
        mock_devices_with_unknown_token(&server, true).await;
        let now = Arc::new(std::sync::Mutex::new(Between::Same));
        let busy = Arc::new(AtomicUsize::new(0));
        server
            .mock_refresh(Some(TestAuthToken::RefreshDefault))
            .respond_with({
                let (now, busy) = (now.clone(), busy.clone());
                move |_: &wiremock::Request| match *now.lock().unwrap() {
                    Between::Page => ResponseTemplate::new(403).set_body_string("<html></html>"),
                    Between::Busy if busy.fetch_add(1, Ordering::SeqCst) == 0 => {
                        ResponseTemplate::new(503)
                            .set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "Busy." }))
                    }
                    _ => ResponseTemplate::new(403).set_body_json(json!({
                        "errcode": "M_FORBIDDEN",
                        "error": "The supplied refresh token has expired",
                    })),
                }
            })
            .mount()
            .await;
        server
            .mock_who_am_i()
            .respond_with({
                let now = now.clone();
                move |_: &wiremock::Request| match *now.lock().unwrap() {
                    Between::Known => ResponseTemplate::new(200)
                        .set_body_json(json!({ "user_id": "@joe:example.org" })),
                    _ => ResponseTemplate::new(401).set_body_json(json!({
                        "errcode": "M_UNKNOWN_TOKEN",
                        "error": "Access token has expired",
                        "soft_logout": true,
                    })),
                }
            })
            .mount()
            .await;

        // At once again is too soon.
        for _ in 0..2 {
            client.devices().await.unwrap_err();
            assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
        }
        *now.lock().unwrap() = between;
        client.devices().await.unwrap_err();
        let refused_at = ruma::time::Instant::now();
        *now.lock().unwrap() = Between::Same;
        if between == Between::Busy {
            // The refusal after it counts as the first.
            assert!(busy.load(Ordering::SeqCst) > 1);
            sleep(PATIENCE / 2).await;
            client.devices().await.unwrap_err();
            assert!(refused_at.elapsed() < PATIENCE, "the test was too slow");
            assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
            sleep(PATIENCE).await;
            client.devices().await.unwrap_err();
            assert_let!(Ok(SessionChange::UnknownToken(_)) = changes.try_recv());
            continue;
        }
        sleep(PATIENCE).await;
        client.devices().await.unwrap_err();
        if between == Between::Same {
            assert_let!(Ok(SessionChange::UnknownToken(data)) = changes.try_recv());
            assert!(data.soft_logout);
            let refused = client.published_refresh_rejection().unwrap();
            assert_eq!(refused.answer.unwrap().status, Some(403));
        } else {
            // It counts from here on.
            assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
            sleep(PATIENCE).await;
            client.devices().await.unwrap_err();
            assert_let!(Ok(SessionChange::UnknownToken(_)) = changes.try_recv());
        }
        assert_eq!(client.session_tokens(), Some(session().tokens));
    }
}

/// Changed for Dirac: a logout asks once more for a refresh that was refused
/// for good, as the homeserver may have been wrong.
#[async_test]
async fn test_logout_after_a_refused_refresh_refreshes_once_more() {
    let server = MatrixMockServer::new().await;
    let (client, mut changes) = refreshing_client(&server).await;
    mock_devices_with_unknown_token(&server, false).await;
    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .respond_with_code_and_json(
            401,
            json!({ "errcode": "M_UNKNOWN_TOKEN", "error": "no", "soft_logout": false }),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .expect(1)
        .mount()
        .await;
    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .respond_with_code_and_json(
            200,
            json!({ "access_token": "refreshed", "refresh_token": "refreshed-refresh" }),
        )
        .expect(1)
        .mount()
        .await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout"))
        .and(header("authorization", "Bearer refreshed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(server.server())
        .await;

    client.devices().await.unwrap_err();
    assert_let!(Ok(SessionChange::UnknownToken(_)) = changes.try_recv());
    client.logout().await.unwrap();
}

#[async_test]
async fn test_refresh_token_forbidden_keeps_the_session_of_a_known_access_token() {
    let server = MatrixMockServer::new().await;
    let (client, mut changes) = refreshing_client(&server).await;
    mock_refresh_forbidden(&server).await;
    server.mock_who_am_i().error_unknown_token(false).mock_once().with_priority(1).mount().await;
    server.mock_who_am_i().ok().expect(1).mount().await;

    assert_let!(
        Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(_))) = client.whoami().await
    );
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(client.session_tokens(), Some(session().tokens));
}

#[async_test]
async fn test_refresh_token_refused_otherwise_keeps_the_session() {
    let server = MatrixMockServer::new().await;
    let (client, mut changes) = refreshing_client(&server).await;
    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .respond_with_code_and_json(
            403,
            json!({ "errcode": "M_USER_SUSPENDED", "error": "This account is suspended." }),
        )
        .expect(1)
        .mount()
        .await;
    // Only the request itself: an answer other than `M_FORBIDDEN` is not
    // checked any further.
    server.mock_who_am_i().error_unknown_token(false).expect(1).mount().await;

    assert_let!(
        Err(HttpError::RefreshToken(RefreshTokenError::MatrixAuth(_))) = client.whoami().await
    );
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(client.session_tokens(), Some(session().tokens));
}

#[async_test]
async fn test_refresh_token_rate_limit_preserves_session_and_recovers() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    client.matrix_auth().restore_session(session(), RoomLoadSettings::default()).await.unwrap();
    let mut changes = client.subscribe_to_session_changes();

    server.mock_who_am_i().error_unknown_token(true).expect(2).mount().await;
    let limited = server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .error_rate_limited()
        .expect(1)
        .mount_as_scoped()
        .await;

    assert_matches!(client.whoami().await, Err(HttpError::RefreshToken(_)));
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(client.session_tokens(), Some(session().tokens));
    drop(limited);

    server.mock_refresh(Some(TestAuthToken::RefreshDefault)).ok().expect(1).mount().await;
    server
        .mock_who_am_i()
        .expect_access_token(TestAuthToken::AccessAlt1)
        .ok()
        .expect(1)
        .mount()
        .await;

    client.whoami().await.unwrap();
    assert_eq!(changes.try_recv(), Ok(SessionChange::TokensRefreshed));
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
}

#[async_test]
async fn test_refresh_token_handled_multi_success() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    let auth = client.matrix_auth();

    let session = session();
    auth.restore_session(session, RoomLoadSettings::default()).await.unwrap();

    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .with_delay(Duration::from_secs(1))
        .ok()
        .expect(1)
        .named("`POST /refresh`")
        .mount()
        .await;

    server
        .mock_who_am_i()
        .error_unknown_token(true)
        .expect(3)
        .named("`GET /whoami` wrong token")
        .mount()
        .await;

    server
        .mock_who_am_i()
        .expect_access_token(TestAuthToken::AccessAlt1)
        .ok()
        .expect(3)
        .named("`GET /whoami` good token")
        .mount()
        .await;

    let (sender, mut receiver) = mpsc::channel::<()>(3);
    let client_clone = client.clone();
    let sender_clone = sender.clone();
    spawn(async move {
        client_clone.whoami().await.unwrap();
        sender_clone.try_send(()).unwrap();
    });
    let client_clone = client.clone();
    let sender_clone = sender.clone();
    spawn(async move {
        client_clone.whoami().await.unwrap();
        sender_clone.try_send(()).unwrap();
    });
    spawn(async move {
        client.whoami().await.unwrap();
        sender.try_send(()).unwrap();
    });

    let mut i = 0;
    while i < 3 {
        if receiver.recv().await.is_some() {
            i += 1;
        }
    }
}

/// Changed for Dirac: a request whose `M_UNKNOWN_TOKEN` answer comes after
/// another request's refresh went through carried the token that refresh
/// replaced: it is sent again with the new token, and the session is not
/// refreshed once more. An authentication service that revokes an access
/// token as soon as its refresh token is used (MAS does) would otherwise
/// refuse the new token that the other requests carry now, and each of
/// them would refresh in turn.
#[async_test]
async fn test_refresh_token_answer_after_a_refresh_is_retried_with_the_new_token() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    client.matrix_auth().restore_session(session(), RoomLoadSettings::default()).await.unwrap();

    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .ok_with_access_token(TestAuthToken::AccessAlt1)
        .expect(1)
        .named("`POST /refresh`")
        .mount()
        .await;
    // The slow answer to the old token comes after the refresh.
    server
        .mock_who_am_i()
        .expect_default_access_token()
        .with_delay(Duration::from_secs(1))
        .error_unknown_token(false)
        .expect(1)
        .named("`GET /whoami` old token, answered late")
        .mount()
        .await;
    server
        .mock_who_am_i()
        .expect_access_token(TestAuthToken::AccessAlt1)
        .ok()
        .expect(1)
        .named("`GET /whoami` new token")
        .mount()
        .await;
    server
        .mock_devices()
        .expect_default_access_token()
        .error_unknown_token(false)
        .expect(1)
        .named("`GET /devices` old token")
        .mount()
        .await;
    server
        .mock_devices()
        .expect_access_token(TestAuthToken::AccessAlt1)
        .ok()
        .expect(1)
        .named("`GET /devices` new token")
        .mount()
        .await;

    let slow = spawn({
        let client = client.clone();
        async move { client.whoami().await }
    });
    // Sent after the slow request, answered before it: its refresh goes
    // through while the slow request waits for its answer.
    sleep(Duration::from_millis(100)).await;
    client.devices().await.unwrap();
    assert_eq!(client.access_token().as_deref(), Some(TestAuthToken::AccessAlt1.as_str()));

    slow.await.unwrap().unwrap();
    assert_eq!(client.access_token().as_deref(), Some(TestAuthToken::AccessAlt1.as_str()));
}

/// Changed for Dirac: a request whose token was refused looks whether
/// another refresh replaced it, then refreshes. A refresh that ends between
/// the two, on another thread, replaced the token already: the request is
/// sent again with the new one, and the new refresh token is not spent a
/// second time, which an authentication service that revokes the access
/// token issued with it (MAS does) would answer by refusing the token every
/// other request carries now. The test holds the request between its look
/// and its refresh while the other refresh goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_refresh_token_ending_between_the_look_and_the_refresh_is_not_repeated() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    client.matrix_auth().restore_session(session(), RoomLoadSettings::default()).await.unwrap();

    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .ok_with_access_token(TestAuthToken::AccessAlt1)
        .expect(1)
        .named("`POST /refresh` of the first pair")
        .mount()
        .await;
    server
        .mock_refresh(Some(TestAuthToken::RefreshAlt1))
        .ok_with_both_tokens(TestAuthToken::AccessAlt2, TestAuthToken::RefreshAlt2)
        .expect(0)
        .named("`POST /refresh` of the pair just issued")
        .mount()
        .await;
    server
        .mock_who_am_i()
        .expect_default_access_token()
        .error_unknown_token(false)
        .expect(1)
        .named("`GET /whoami` old token")
        .mount()
        .await;
    server
        .mock_who_am_i()
        .expect_access_token(TestAuthToken::AccessAlt1)
        .ok()
        .expect(1)
        .named("`GET /whoami` new token")
        .mount()
        .await;

    // The request stops between its look at the token and its refresh.
    let (looked, mut looked_rx) = mpsc::unbounded_channel::<()>();
    let go = Arc::new(tokio::sync::Notify::new());
    let held = go.clone();
    client.set_unknown_token_hook(move || {
        let looked = looked.clone();
        let held = held.clone();
        Box::pin(async move {
            let _ = looked.send(());
            held.notified().await;
        })
    });

    let request = tokio::spawn({
        let client = client.clone();
        async move { client.whoami().await }
    });
    looked_rx.recv().await.expect("the request looked at its refused token");
    // Another refresh ends meanwhile, on another thread.
    tokio::spawn({
        let client = client.clone();
        async move { client.refresh_access_token().await }
    })
    .await
    .unwrap()
    .expect("the other refresh goes through");
    assert_eq!(client.access_token().as_deref(), Some(TestAuthToken::AccessAlt1.as_str()));
    go.notify_one();

    request.await.unwrap().expect("the request is sent again with the new token");
    assert_eq!(client.access_token().as_deref(), Some(TestAuthToken::AccessAlt1.as_str()));
}

#[async_test]
async fn test_refresh_token_handled_multi_failure() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    let auth = client.matrix_auth();

    let session = session();
    auth.restore_session(session, RoomLoadSettings::default()).await.unwrap();

    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .with_delay(Duration::from_secs(1))
        .error_unknown_token(true)
        .expect(1)
        .named("`POST /refresh`")
        .mount()
        .await;

    server
        .mock_who_am_i()
        .error_unknown_token(true)
        .expect(3)
        .named("`GET /whoami` wrong token")
        .mount()
        .await;

    server
        .mock_who_am_i()
        .expect_access_token(TestAuthToken::AccessAlt1)
        .ok()
        .expect(0)
        .named("`GET /whoami` good token")
        .mount()
        .await;

    let (sender, mut receiver) = mpsc::channel::<()>(3);
    let client_clone = client.clone();
    let sender_clone = sender.clone();
    spawn(async move {
        client_clone.whoami().await.unwrap_err();
        sender_clone.try_send(()).unwrap();
    });
    let client_clone = client.clone();
    let sender_clone = sender.clone();
    spawn(async move {
        client_clone.whoami().await.unwrap_err();
        sender_clone.try_send(()).unwrap();
    });
    spawn(async move {
        client.whoami().await.unwrap_err();
        sender.try_send(()).unwrap();
    });

    let mut i = 0;
    while i < 3 {
        if receiver.recv().await.is_some() {
            i += 1;
        }
    }
}

#[async_test]
async fn test_refresh_token_handled_other_error() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    let auth = client.matrix_auth();

    let session = session();
    auth.restore_session(session, RoomLoadSettings::default()).await.unwrap();

    server.mock_refresh(Option::<&str>::None).ok().expect(0).named("`POST /refresh`").mount().await;

    server.mock_who_am_i().error_unrecognized().expect(1).named("`GET /whoami`").mount().await;

    client.whoami().await.unwrap_err();
}

#[async_test]
async fn test_oauth_refresh_token_handled_success() {
    let server = MatrixMockServer::new().await;
    // Return an error first so the token is refreshed.
    server
        .mock_who_am_i()
        .expect_access_token(TestAuthToken::AccessPrev)
        .error_unknown_token(true)
        .expect(1)
        .named("whoami_unknown_token")
        .mount()
        .await;
    server.mock_who_am_i().ok().expect(1).named("whoami_ok").mount().await;

    let oauth_server = server.oauth();
    oauth_server.mock_server_metadata().ok().expect(1..).named("server_metadata").mount().await;
    oauth_server.mock_token().ok().expect(1).named("token").mount().await;

    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    let oauth = client.oauth();

    oauth
        .restore_session(
            mock_session(mock_prev_session_tokens_with_refresh()),
            RoomLoadSettings::default(),
        )
        .await
        .unwrap();

    let mut session_changes = client.subscribe_to_session_changes();

    client.whoami().await.unwrap();

    // We get notified once that the tokens were refreshed.
    assert_eq!(
        session_changes.try_recv(),
        Ok(SessionChange::TokensRefreshed),
        "The session changes should be notified of the tokens refresh"
    );
    assert_eq!(
        session_changes.try_recv(),
        Err(TryRecvError::Empty),
        "There should be no more session changes"
    );
}

#[async_test]
async fn test_oauth_refresh_token_handled_failure() {
    let server = MatrixMockServer::new().await;
    // Return an error first so the token is refreshed.
    server
        .mock_who_am_i()
        .expect_access_token(TestAuthToken::AccessPrev)
        .error_unknown_token(true)
        .expect(1)
        .named("whoami_unknown_token")
        .mount()
        .await;

    let oauth_server = server.oauth();
    oauth_server.mock_server_metadata().ok().expect(1..).named("server_metadata").mount().await;
    // Return an error to fail the token refresh.
    oauth_server.mock_token().invalid_grant().expect(1).named("token").mount().await;

    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    let oauth = client.oauth();

    oauth
        .restore_session(
            mock_session(mock_prev_session_tokens_with_refresh()),
            RoomLoadSettings::default(),
        )
        .await
        .unwrap();

    let mut session_changes = client.subscribe_to_session_changes();

    // The request fails with a refresh token error.
    let res = client.whoami().await;
    assert_let!(
        Err(HttpError::RefreshToken(RefreshTokenError::OAuth(oauth_err))) = res,
        "The request should fail with a refresh token error from the OAuth 2.0 API"
    );
    assert_matches!(
        *oauth_err,
        OAuthError::RefreshToken(_),
        "The OAuth 2.0 error should be a refresh token error"
    );

    // We get notified once that the token is invalid.
    assert_matches!(
        session_changes.try_recv(),
        Ok(SessionChange::UnknownToken(UnknownTokenErrorData { soft_logout: false, .. })),
        "The session changes should be notified that the token is invalid"
    );
    assert_eq!(
        session_changes.try_recv(),
        Err(TryRecvError::Empty),
        "There should be no more session changes"
    );
}

#[async_test]
async fn test_oauth_handle_refresh_tokens() {
    let server = MatrixMockServer::new().await;
    let oauth_server = server.oauth();

    oauth_server.mock_server_metadata().ok().expect(1..).named("server_metadata").mount().await;

    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;

    let oauth = client.oauth();
    oauth
        .restore_session(
            mock_session(mock_prev_session_tokens_with_refresh()),
            RoomLoadSettings::default(),
        )
        .await
        .unwrap();

    let num_save_session_callback_calls = Arc::new(Mutex::new(0));
    client
        .set_session_callbacks(Box::new(|_| panic!("reload session never called")), {
            let num_save_session_callback_calls = num_save_session_callback_calls.clone();
            Box::new(move |_client| {
                *num_save_session_callback_calls.lock().unwrap() += 1;
                Ok(())
            })
        })
        .unwrap();

    let mut session_changes = client.subscribe_to_session_changes();
    assert_eq!(session_changes.try_recv(), Err(TryRecvError::Empty));

    assert_eq!(client.session_tokens(), Some(mock_prev_session_tokens_with_refresh()));

    // Refresh token successfully.
    oauth_server.mock_token().ok().mock_once().named("refresh_token").mount().await;

    oauth.refresh_access_token().await.unwrap();

    // The tokens were updated.
    assert_eq!(
        client.session_tokens(),
        Some(mock_session_tokens_with_refresh()),
        "The session tokens should have been updated with the new values"
    );

    // The save session callback was called once.
    assert_eq!(
        *num_save_session_callback_calls.lock().unwrap(),
        1,
        "The save session callback should have been called once"
    );

    // We get notified once that the tokens were refreshed.
    assert_eq!(
        session_changes.try_recv(),
        Ok(SessionChange::TokensRefreshed),
        "The session changes should be notified of the tokens refresh"
    );
    assert_eq!(
        session_changes.try_recv(),
        Err(TryRecvError::Empty),
        "There should be no more session changes"
    );
}

#[async_test]
async fn test_oauth_handle_refresh_tokens_without_versions() {
    let server = MatrixMockServer::new().await;
    let oauth_server = server.oauth();

    // If we provide an access token, we encounter a failure, likely because the
    // token has expired.
    server
        .mock_versions()
        .expect_access_token(TestAuthToken::AccessPrev)
        .error_unknown_token(true)
        .expect(1..)
        .named("versions with expired token")
        .mount()
        .await;

    // If we do not provide an access token, all is fine as the endpoint does
    // not require one.
    server
        .mock_versions()
        .expect_missing_access_token()
        .ok()
        .expect(1..)
        .named("unauthenticated versions")
        .mount()
        .await;

    oauth_server.mock_server_metadata().ok().expect(1..).named("server_metadata").mount().await;

    let client = server
        .client_builder()
        .unlogged()
        .no_server_versions()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;

    let oauth = client.oauth();
    oauth
        .restore_session(
            mock_session(mock_prev_session_tokens_with_refresh()),
            RoomLoadSettings::default(),
        )
        .await
        .unwrap();

    // Ensure that we don't have any supported versions.
    client.reset_supported_versions().await.unwrap();

    assert_eq!(client.session_tokens(), Some(mock_prev_session_tokens_with_refresh()));

    // Refresh token successfully.
    oauth_server.mock_token().ok().mock_once().named("refresh_token").mount().await;
    oauth.refresh_access_token().await.unwrap();

    // The tokens were updated.
    assert_eq!(
        client.session_tokens(),
        Some(mock_session_tokens_with_refresh()),
        "The session tokens should have been updated with the new values"
    );
}

#[async_test]
async fn test_supported_versions_handle_refresh_token() {
    let server = MatrixMockServer::new().await;

    // Request with the expired access token returns an unknown token error.
    server
        .mock_versions()
        .expect_access_token(TestAuthToken::AccessPrev)
        .error_unknown_token(true)
        .named("versions with expired access token")
        .expect(1)
        .mount()
        .await;

    // Request with the new access token succeeds.
    server
        .mock_versions()
        .expect_default_access_token()
        .ok()
        .named("versions with new access token")
        .expect(1)
        .mount()
        .await;

    // Request without an access token succeeds.
    server
        .mock_versions()
        .expect_missing_access_token()
        .ok()
        .named("unauthenticated versions")
        .expect(1)
        .mount()
        .await;

    let oauth_server = server.oauth();
    oauth_server.mock_server_metadata().ok().expect(1..).named("server_metadata").mount().await;
    oauth_server.mock_token().ok().mock_once().named("refresh_token").mount().await;

    let client = server
        .client_builder()
        .unlogged()
        .no_server_versions()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;

    // Restore the expired access token.
    let oauth = client.oauth();
    oauth
        .restore_session(
            mock_session(mock_prev_session_tokens_with_refresh()),
            RoomLoadSettings::default(),
        )
        .await
        .unwrap();

    // This call should:
    //
    // 1. Call the GET /versions endpoint with the expired access token.
    // 2. Try to refresh the token:
    //   1. Call the GET /versions endpoint without an access token to get the
    //      server metadata.
    //   2. Call the refresh token endpoint.
    // 3. Call the GET /versions endpoint again with the new access token.
    assert!(client.server_versions().await.unwrap().contains(&MatrixVersion::V1_0));

    // The result was cached.
    assert_matches!(client.supported_versions_cached().await, Ok(Some(_)));
    // The access token was refreshed.
    assert_variant_eq!(client.access_token(), Some(TestAuthToken::AccessDefault));

    // This call hits the cache.
    assert!(client.server_versions().await.unwrap().contains(&MatrixVersion::V1_0));
}

#[async_test]
async fn test_refresh_token_not_handled_supported_versions_not_cached() {
    let server = MatrixMockServer::new().await;

    // Request with the expired access token returns an unknown token error.
    server
        .mock_versions()
        .expect_default_access_token()
        .error_unknown_token(true)
        .named("versions with expired access token")
        .expect(1)
        .mount()
        .await;

    // Request without an access token succeeds.
    server
        .mock_versions()
        .expect_missing_access_token()
        .ok()
        .named("unauthenticated versions")
        .expect(1..)
        .mount()
        .await;

    let client = server.client_builder().no_server_versions().build().await;

    // We need to use an endpoint that doesn't require authentication, so it
    // doesn't try to refresh the token.
    let oauth_server = server.oauth();
    oauth_server.mock_server_metadata().ok().expect(1).named("server_metadata").mount().await;

    // The call succeeds after calling the authenticated and unauthenticated
    // versions endpoints.
    client.oauth().server_metadata().await.unwrap();

    // The supported versions were not cached.
    assert_matches!(client.supported_versions_cached().await, Ok(None));
}

/// Changed for Dirac: a client with an OAuth 2.0 session, its token refused,
/// and a refresh gate.
async fn refreshing_oauth_client(
    server: &MatrixMockServer,
) -> (Client, matrix_sdk::authentication::RefreshGate) {
    server.oauth().mock_server_metadata().ok().named("server_metadata").mount().await;
    server
        .mock_who_am_i()
        .expect_access_token(TestAuthToken::AccessPrev)
        .error_unknown_token(true)
        .mount()
        .await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| builder.handle_refresh_tokens())
        .build()
        .await;
    let gate = matrix_sdk::authentication::RefreshGate::default();
    client.set_refresh_gate(gate.clone()).unwrap();
    client
        .oauth()
        .restore_session(
            mock_session(mock_prev_session_tokens_with_refresh()),
            RoomLoadSettings::default(),
        )
        .await
        .unwrap();
    (client, gate)
}

/// Changed for Dirac: the refreshed pair of an OAuth 2.0 session is stored
/// while the old one is still in use, under way in the gate's eyes.
#[async_test]
async fn test_oauth_refreshed_tokens_are_stored_before_they_are_used() {
    let server = MatrixMockServer::new().await;
    let (client, gate) = refreshing_oauth_client(&server).await;
    server.mock_who_am_i().ok().expect(1).named("whoami_ok").mount().await;
    server.oauth().mock_token().ok().expect(1).named("token").mount().await;

    let stored = Arc::new(Mutex::new(Vec::new()));
    let (seen, renewals, current) = (stored.clone(), gate.renewals(), client.clone());
    client
        .set_refreshed_tokens_store(Box::new(move |tokens| {
            seen.lock().unwrap().push((tokens, current.session_tokens(), *renewals.borrow()));
            Box::pin(async { Ok(()) })
        }))
        .unwrap();

    client.whoami().await.unwrap();

    assert_eq!(
        *stored.lock().unwrap(),
        [(mock_session_tokens_with_refresh(), Some(mock_prev_session_tokens_with_refresh()), true)]
    );
    assert_eq!(client.session_tokens(), Some(mock_session_tokens_with_refresh()));
    assert!(!*gate.renewals().borrow());
}

/// Changed for Dirac: a pair that cannot be stored is not used, and the
/// session goes on with the one it has.
#[async_test]
async fn test_oauth_refreshed_tokens_that_cannot_be_stored_are_not_used() {
    let server = MatrixMockServer::new().await;
    let (client, _gate) = refreshing_oauth_client(&server).await;
    server.oauth().mock_token().ok().expect(2).named("token").mount().await;
    client
        .set_refreshed_tokens_store(Box::new(|_| Box::pin(async { Err("disk full".into()) })))
        .unwrap();
    let mut session_changes = client.subscribe_to_session_changes();

    client.oauth().refresh_access_token().await.unwrap_err();
    assert_eq!(client.session_tokens(), Some(mock_prev_session_tokens_with_refresh()));
    assert_eq!(session_changes.try_recv(), Err(TryRecvError::Empty));

    // The next refresh asks again, with the same refresh token.
    client.oauth().refresh_access_token().await.unwrap_err();
}

/// Changed for Dirac: an OAuth 2.0 server that refuses for a while ends no
/// session, not even with a body that says so, and is asked again.
#[async_test]
async fn test_oauth_refresh_refused_for_a_while_is_sent_again() {
    let server = MatrixMockServer::new().await;
    server.oauth().mock_server_metadata().ok().named("server_metadata").mount().await;
    let client = server
        .client_builder()
        .unlogged()
        .on_builder(|builder| {
            builder
                .handle_refresh_tokens()
                .request_config(matrix_sdk::config::RequestConfig::new().retry_limit(3))
        })
        .build()
        .await;
    client.set_refresh_gate(Default::default()).unwrap();
    let oauth = client.oauth();
    oauth
        .restore_session(
            mock_session(mock_prev_session_tokens_with_refresh()),
            RoomLoadSettings::default(),
        )
        .await
        .unwrap();
    let mut session_changes = client.subscribe_to_session_changes();

    let refusal = |status| {
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(json!({ "error": "invalid_grant" })),
            )
            .up_to_n_times(1)
            .expect(1)
    };
    refusal(502).mount(server.server()).await;
    refusal(429).mount(server.server()).await;
    server.oauth().mock_token().ok().expect(1).named("token").mount().await;

    oauth.refresh_access_token().await.unwrap();
    assert_eq!(client.session_tokens(), Some(mock_session_tokens_with_refresh()));
    assert_eq!(session_changes.try_recv(), Ok(SessionChange::TokensRefreshed));
}

/// Changed for Dirac: once the OAuth 2.0 server refused a refresh token for
/// good, the requests that follow share that answer, and only a deliberate
/// retry asks again.
#[async_test]
async fn test_oauth_refresh_token_refused_for_good_is_not_asked_again() {
    let server = MatrixMockServer::new().await;
    let (client, _gate) = refreshing_oauth_client(&server).await;
    server.oauth().mock_token().invalid_grant().expect(2).named("token").mount().await;
    let mut session_changes = client.subscribe_to_session_changes();

    for _ in 0..8 {
        let res = client.whoami().await;
        assert_let!(Err(HttpError::RefreshToken(RefreshTokenError::OAuth(_))) = res);
    }
    assert_let!(Ok(SessionChange::UnknownToken(_)) = session_changes.try_recv());
    assert_eq!(session_changes.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(
        client.published_refresh_rejection().unwrap().answer.unwrap().errcode,
        Some(matrix_sdk::RefreshErrcode::InvalidGrant)
    );

    client.retry_rejected_refresh().await.unwrap_err();
}

/// Changed for Dirac: a refusal found outside the client's requests refreshes
/// nothing once another refresh has replaced the refused token.
#[async_test]
async fn test_oauth_refresh_of_a_replaced_token_sends_nothing() {
    let server = MatrixMockServer::new().await;
    let (client, _gate) = refreshing_oauth_client(&server).await;
    server.oauth().mock_token().ok().expect(1).named("token").mount().await;
    let refused = client.access_token().unwrap();

    client.refresh_access_token_replacing(&refused).await.unwrap();
    client.refresh_access_token_replacing(&refused).await.unwrap();
    assert_eq!(client.session_tokens(), Some(mock_session_tokens_with_refresh()));
}

/// Changed for Dirac: after the gate closed no renewal is sent, and the
/// session is not over for it.
#[async_test]
async fn test_oauth_refresh_sends_nothing_once_the_gate_is_closed() {
    let server = MatrixMockServer::new().await;
    let (client, gate) = refreshing_oauth_client(&server).await;
    server.oauth().mock_token().ok().expect(0).named("token").mount().await;
    let mut session_changes = client.subscribe_to_session_changes();

    gate.close().await;
    client.whoami().await.unwrap_err();
    assert_eq!(session_changes.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(client.session_tokens(), Some(mock_prev_session_tokens_with_refresh()));
}

/// Changed for Dirac: a message in plaintext whose access token had to be
/// renewed goes once that is done, under the same transaction ID, and after
/// asking again whether the room is still not encrypted.
#[async_test]
async fn test_a_plaintext_message_is_decided_again_after_the_token_refresh() {
    let server = MatrixMockServer::new().await;
    let (client, _) = refreshing_client(&server).await;
    let room = server.sync_joined_room(&client, ruma::room_id!("!a:b.c")).await;
    server.mock_room_state_encryption().expect_any_access_token().plain().mount().await;
    server
        .mock_refresh(Some(TestAuthToken::RefreshDefault))
        .ok_with_access_token(TestAuthToken::AccessAlt1)
        .expect(1)
        .mount()
        .await;
    server.mock_room_send().error_unknown_token(true).mock_once().mount().await;
    server
        .mock_room_send()
        .expect_access_token(TestAuthToken::AccessAlt1)
        .ok(ruma::event_id!("$sent"))
        .mock_once()
        .mount()
        .await;

    let content = serde_json::json!({ "msgtype": "m.text", "body": "hello" });
    let sent = room.send_raw("m.room.message", content).await.unwrap();
    assert_eq!(sent.response.event_id, "$sent");

    let requests = server.server().received_requests().await.unwrap();
    let paths = |part: &str| -> Vec<_> {
        let paths = requests.iter().map(|request| request.url.path().to_owned());
        paths.filter(|path| path.contains(part)).collect()
    };
    let sends = paths("/send/");
    assert_eq!(sends.len(), 2);
    assert_eq!(sends[0], sends[1]);
    assert_eq!(paths("/state/m.room.encryption").len(), 2);
}
