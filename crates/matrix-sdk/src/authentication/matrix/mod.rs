// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2020 Damir Jelić
// Copyright 2020 The Matrix.org Foundation C.I.C.
// Copyright 2022 Famedly GmbH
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

//! Types to interact with the native Matrix authentication API.

#[cfg(feature = "sso-login")]
use std::future::Future;
use std::{borrow::Cow, fmt, time::Duration};

use http::StatusCode;
use matrix_sdk_base::{SessionMeta, store::RoomLoadSettings};
use ruma::{
    api::{
        OutgoingRequestExt,
        auth_scheme::SendAccessToken,
        client::{
            account::{register, whoami},
            session::{
                get_login_types, login, logout, refresh_token, sso_login, sso_login_with_provider,
            },
            uiaa::{MatrixUserIdentifier, UserIdentifier},
        },
        error::ErrorKind,
    },
    serde::JsonObject,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::OwnedMutexGuard;
use tracing::{debug, error, info, instrument};

use crate::{
    Client, Error, RefreshTokenError, Result,
    authentication::AuthData,
    client::SessionChange,
    config::RequestConfig,
    error::{HttpError, HttpResult},
    executor::spawn,
    utils::UrlOrQuery,
};

mod login_builder;

pub use self::login_builder::LoginBuilder;
#[cfg(feature = "sso-login")]
pub use self::login_builder::SsoLoginBuilder;
use super::SessionTokens;

/// Changed for Dirac: which access token a refresh is to replace.
#[derive(Clone, Copy)]
enum Replacing<'a> {
    /// This one, refused outside the client's requests.
    Token(&'a str),
    /// The current one, as long as a request found it refused.
    Expired,
}

/// Changed for Dirac: how long a renewal of the access token waits for its
/// answer at least, past the client's usual timeout: a gateway in front of a
/// slow homeserver gives up within it, and its answer comes back.
const REFRESH_ANSWER_PATIENCE: Duration = Duration::from_secs(120);

/// A high-level API to interact with the native Matrix authentication API.
///
/// To access this API, use [`Client::matrix_auth()`].
#[derive(Debug, Clone)]
pub struct MatrixAuth {
    client: Client,
}

/// Errors that can occur when using the SSO API.
#[derive(Debug, Error)]
pub enum SsoError {
    /// The supplied callback URL used to complete SSO is invalid.
    #[error("callback URL invalid")]
    CallbackUrlInvalid,
}

impl MatrixAuth {
    pub(crate) fn new(client: Client) -> Self {
        Self { client }
    }

    /// Gets the homeserver’s supported login types.
    ///
    /// This should be the first step when trying to log in so you can call the
    /// appropriate method for the next step.
    pub async fn get_login_types(&self) -> HttpResult<get_login_types::v3::Response> {
        let request = get_login_types::v3::Request::new();
        self.client.send(request).await
    }

    /// Get the URL to use to log in via Single Sign-On.
    ///
    /// Returns a URL that should be opened in a web browser to let the user log
    /// in.
    ///
    /// After a successful login, the loginToken received at the redirect URL
    /// should be used to log in with [`login_token`].
    ///
    /// # Arguments
    ///
    /// - `redirect_url` - The URL that will receive a `loginToken` after a
    ///   successful SSO login.
    ///
    /// - `idp_id` - The optional ID of the identity provider to log in with.
    ///
    /// [`login_token`]: #method.login_token
    pub async fn get_sso_login_url(
        &self,
        redirect_url: &str,
        idp_id: Option<&str>,
    ) -> Result<String> {
        let homeserver = self.client.homeserver();
        let supported_versions = self.client.supported_versions().await?;

        let request = if let Some(id) = idp_id {
            sso_login_with_provider::v3::Request::new(id.to_owned(), redirect_url.to_owned())
                .try_into_http_request::<Vec<u8>>(
                    homeserver.as_str(),
                    SendAccessToken::None,
                    Cow::Owned(supported_versions),
                )
        } else {
            sso_login::v3::Request::new(redirect_url.to_owned()).try_into_http_request::<Vec<u8>>(
                homeserver.as_str(),
                SendAccessToken::None,
                Cow::Owned(supported_versions),
            )
        };

        match request {
            Ok(req) => Ok(req.uri().to_string()),
            Err(err) => Err(Error::from(HttpError::IntoHttp(err))),
        }
    }

    /// Log into the server with a username and password.
    ///
    /// This can be used for the first login as well as for subsequent logins,
    /// note that if the device ID isn't provided a new device will be created.
    ///
    /// If this isn't the first login, a device ID should be provided through
    /// [`LoginBuilder::device_id`] to restore the correct stores.
    ///
    /// Alternatively the [`restore_session`] method can be used to restore a
    /// logged-in client without the password.
    ///
    /// # Arguments
    ///
    /// - `user` - The user ID or user ID localpart of the user that should be
    ///   logged into the homeserver.
    ///
    /// - `password` - The password of the user.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use url::Url;
    /// # let homeserver = Url::parse("http://example.com").unwrap();
    /// # futures_executor::block_on(async {
    /// use matrix_sdk::Client;
    ///
    /// let client = Client::new(homeserver).await?;
    /// let user = "example";
    ///
    /// let response = client
    ///     .matrix_auth()
    ///     .login_username(user, "wordpass")
    ///     .initial_device_display_name("My bot")
    ///     .await?;
    ///
    /// println!(
    ///     "Logged in as {user}, got device_id {} and access_token {}",
    ///     response.device_id, response.access_token,
    /// );
    /// # anyhow::Ok(()) });
    /// ```
    ///
    /// [`restore_session`]: #method.restore_session
    pub fn login_username(&self, id: impl AsRef<str>, password: &str) -> LoginBuilder {
        self.login_identifier(
            UserIdentifier::Matrix(MatrixUserIdentifier::new(id.as_ref().to_owned())),
            password,
        )
    }

    /// Log into the server with a user identifier and password.
    ///
    /// This is a more general form of [`login_username`][Self::login_username]
    /// that also accepts third-party identifiers instead of just the user ID or
    /// its localpart.
    pub fn login_identifier(&self, id: UserIdentifier, password: &str) -> LoginBuilder {
        LoginBuilder::new_password(self.clone(), id, password.to_owned())
    }

    /// Log into the server with a custom login type.
    ///
    /// # Arguments
    ///
    /// - `login_type` - Identifier of the custom login type, e.g.
    ///   `org.matrix.login.jwt`
    ///
    /// - `data` - The additional data which should be attached to the login
    ///   request.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use url::Url;
    /// # let homeserver = Url::parse("http://example.com").unwrap();
    /// # async {
    /// use matrix_sdk::Client;
    ///
    /// let client = Client::new(homeserver).await?;
    /// let user = "example";
    ///
    /// let response = client
    ///     .matrix_auth()
    ///     .login_custom(
    ///         "org.matrix.login.jwt",
    ///         [("token".to_owned(), "jwt_token_content".into())]
    ///             .into_iter()
    ///             .collect(),
    ///     )?
    ///     .initial_device_display_name("My bot")
    ///     .await?;
    ///
    /// println!(
    ///     "Logged in as {user}, got device_id {} and access_token {}",
    ///     response.device_id, response.access_token,
    /// );
    /// # anyhow::Ok(()) };
    /// ```
    pub fn login_custom(
        &self,
        login_type: &str,
        data: JsonObject,
    ) -> serde_json::Result<LoginBuilder> {
        LoginBuilder::new_custom(self.clone(), login_type, data)
    }

    /// Log into the server with a token.
    ///
    /// This token is usually received in the SSO flow after following the URL
    /// provided by [`get_sso_login_url`], note that this is not the access
    /// token of a session.
    ///
    /// This should only be used for the first login.
    ///
    /// The [`restore_session`] method should be used to restore a logged-in
    /// client after the first login.
    ///
    /// A device ID should be provided through [`LoginBuilder::device_id`] to
    /// restore the correct stores, if the device ID isn't provided a new device
    /// will be created.
    ///
    /// # Arguments
    ///
    /// - `token` - A login token.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::Client;
    /// # use url::Url;
    /// # let homeserver = Url::parse("https://example.com").unwrap();
    /// # let redirect_url = "http://localhost:1234";
    /// # let login_token = "token";
    /// # async {
    /// let client = Client::new(homeserver).await.unwrap();
    /// let auth = client.matrix_auth();
    /// let sso_url = auth.get_sso_login_url(redirect_url, None);
    ///
    /// // Let the user authenticate at the SSO URL.
    /// // Receive the loginToken param at the redirect_url.
    ///
    /// let response = auth
    ///     .login_token(login_token)
    ///     .initial_device_display_name("My app")
    ///     .await
    ///     .unwrap();
    ///
    /// println!(
    ///     "Logged in as {}, got device_id {} and access_token {}",
    ///     response.user_id, response.device_id, response.access_token,
    /// );
    /// # };
    /// ```
    ///
    /// [`get_sso_login_url`]: #method.get_sso_login_url
    /// [`restore_session`]: #method.restore_session
    pub fn login_token(&self, token: &str) -> LoginBuilder {
        LoginBuilder::new_token(self.clone(), token.to_owned())
    }

    /// A higher level wrapper around the methods to complete an SSO login after
    /// the user has logged in through a webview. This method should be used in
    /// tandem with [`MatrixAuth::get_sso_login_url`].
    ///
    /// # Arguments
    ///
    /// - `url_or_query` - The full callback URL carrying the login token, or
    ///   only its query string.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::Client;
    /// # use matrix_sdk::utils::UrlOrQuery;
    /// # use url::Url;
    /// # let homeserver = Url::parse("https://example.com").unwrap();
    /// # let redirect_url = "http://localhost:1234";
    /// # let url_or_query = UrlOrQuery::Query("loginToken=token".to_owned());
    /// # async {
    /// let client = Client::new(homeserver).await.unwrap();
    /// let auth = client.matrix_auth();
    /// let sso_url = auth.get_sso_login_url(redirect_url, None);
    ///
    /// // Let the user authenticate at the SSO URL.
    /// // Receive the callback url or query string.
    ///
    /// let response = auth
    ///     .login_with_sso_callback(url_or_query)
    ///     .unwrap()
    ///     .initial_device_display_name("My app")
    ///     .await
    ///     .unwrap();
    ///
    /// println!(
    ///     "Logged in as {}, got device_id {} and access_token {}",
    ///     response.user_id, response.device_id, response.access_token,
    /// );
    /// # };
    /// ```
    pub fn login_with_sso_callback(
        &self,
        url_or_query: UrlOrQuery,
    ) -> Result<LoginBuilder, SsoError> {
        #[derive(Deserialize)]
        struct QueryParameters {
            #[serde(rename = "loginToken")]
            login_token: Option<String>,
        }

        let query_string = url_or_query.query().unwrap_or_default();
        let query: QueryParameters =
            serde_html_form::from_str(query_string).map_err(|_| SsoError::CallbackUrlInvalid)?;
        let token = query.login_token.ok_or(SsoError::CallbackUrlInvalid)?;

        Ok(self.login_token(token.as_str()))
    }

    /// Log into the server via Single Sign-On.
    ///
    /// This takes care of the whole SSO flow:
    ///
    /// - Spawn a local http server
    /// - Provide a callback to open the SSO login URL in a web browser
    /// - Wait for the local http server to get the loginToken
    /// - Call [`login_token`]
    ///
    /// If cancellation is needed the method should be wrapped in a cancellable
    /// task. **Note** that users with root access to the system have the
    /// ability to snoop in on the data/token that is passed to the local HTTP
    /// server that will be spawned.
    ///
    /// If you need more control over the SSO login process, you should use
    /// [`get_sso_login_url`] and [`login_token`] directly.
    ///
    /// This should only be used for the first login.
    ///
    /// The [`restore_session`] method should be used to restore a logged-in
    /// client after the first login.
    ///
    /// # Arguments
    ///
    /// - `use_sso_login_url` - A callback that will receive the SSO Login URL.
    ///   It should usually be used to open the SSO URL in a browser and must
    ///   return `Ok(())` if the URL was successfully opened. If it returns
    ///   `Err`, the error will be forwarded.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::Client;
    /// # use url::Url;
    /// # let homeserver = Url::parse("https://example.com").unwrap();
    /// # async {
    /// let client = Client::new(homeserver).await.unwrap();
    ///
    /// let response = client
    ///     .matrix_auth()
    ///     .login_sso(|sso_url| async move {
    ///         // Open sso_url
    ///         Ok(())
    ///     })
    ///     .initial_device_display_name("My app")
    ///     .await
    ///     .unwrap();
    ///
    /// println!(
    ///     "Logged in as {}, got device_id {} and access_token {}",
    ///     response.user_id, response.device_id, response.access_token
    /// );
    /// # };
    /// ```
    ///
    /// [`get_sso_login_url`]: #method.get_sso_login_url
    /// [`login_token`]: #method.login_token
    /// [`restore_session`]: #method.restore_session
    #[cfg(feature = "sso-login")]
    pub fn login_sso<F, Fut>(&self, use_sso_login_url: F) -> SsoLoginBuilder<F>
    where
        F: FnOnce(String) -> Fut + Send,
        Fut: Future<Output = Result<()>> + Send,
    {
        SsoLoginBuilder::new(self.clone(), use_sso_login_url)
    }

    /// Is the client logged in using the native Matrix authentication API.
    pub fn logged_in(&self) -> bool {
        self.client
            .auth_ctx()
            .auth_data
            .get()
            .is_some_and(|auth_data| matches!(auth_data, AuthData::Matrix))
    }

    /// Refresh the access token.
    ///
    /// When support for [refreshing access tokens] is activated on both the
    /// homeserver and the client, access tokens have an expiration date and
    /// need to be refreshed periodically. To activate support for refresh
    /// tokens in the [`Client`], it needs to be done at login with the
    /// [`LoginBuilder::request_refresh_token()`] method, or during account
    /// registration.
    ///
    /// This method doesn't need to be called if
    /// [`ClientBuilder::handle_refresh_tokens()`] is called during construction
    /// of the `Client`. Otherwise, it should be called once when a refresh
    /// token is available and an [`UnknownToken`] error is received. If this
    /// call fails with another [`UnknownToken`] error, it means that the
    /// session needs to be logged in again.
    ///
    /// It can also be called at any time when a refresh token is available, it
    /// will invalidate the previous access token.
    ///
    /// The new tokens in the response will be used by the `Client` and should
    /// be persisted to be able to [restore the session]. The response will
    /// always contain an access token that replaces the previous one. It can
    /// also contain a refresh token, in which case it will also replace the
    /// previous one.
    ///
    /// This method is protected behind a lock, so calling this method several
    /// times at once will only call the endpoint once and all subsequent calls
    /// will wait for the result of the first call. The first call will return
    /// `Ok(Some(response))` or the [`HttpError`] returned by the endpoint,
    /// while the others will return `Ok(None)` if the token was refreshed by
    /// the first call or a [`RefreshTokenError`] error, if it failed.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::{Client, Error};
    /// use url::Url;
    /// # async {
    /// # fn get_credentials() -> (&'static str, &'static str) { ("", "") };
    /// # fn persist_session(_: Option<matrix_sdk::AuthSession>) {};
    ///
    /// let homeserver = Url::parse("http://example.com")?;
    /// let client = Client::new(homeserver).await?;
    ///
    /// let (user, password) = get_credentials();
    /// let response = client
    ///     .matrix_auth()
    ///     .login_username(user, password)
    ///     .initial_device_display_name("My App")
    ///     .request_refresh_token()
    ///     .send()
    ///     .await?;
    ///
    /// persist_session(client.session());
    ///
    /// // Handle when an `M_UNKNOWN_TOKEN` error is encountered.
    /// async fn on_unknown_token_err(client: &Client) -> Result<(), Error> {
    ///     let auth = client.matrix_auth();
    ///
    ///     if client
    ///         .session_tokens()
    ///         .and_then(|tokens| tokens.refresh_token)
    ///         .is_some()
    ///         && auth.refresh_access_token().await.is_ok()
    ///     {
    ///         persist_session(client.session());
    ///         return Ok(());
    ///     }
    ///
    ///     let (user, password) = get_credentials();
    ///     auth.login_username(user, password)
    ///         .request_refresh_token()
    ///         .send()
    ///         .await?;
    ///
    ///     persist_session(client.session());
    ///
    ///     Ok(())
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    ///
    /// [refreshing access tokens]: https://spec.matrix.org/v1.3/client-server-api/#refreshing-access-tokens
    /// [`UnknownToken`]: ruma::api::error::ErrorKind::UnknownToken
    /// [restore the session]: Client::restore_session
    /// [`ClientBuilder::handle_refresh_tokens()`]: crate::ClientBuilder::handle_refresh_tokens
    pub async fn refresh_access_token(&self) -> Result<(), RefreshTokenError> {
        self.refresh_access_token_guarded(false, None).await
    }

    /// Changed for Dirac: refreshes the access token `refused`, which was
    /// refused outside this client's requests. Nothing is sent when another
    /// refresh has replaced it by the time this one holds the refresh lock:
    /// the look at the token and the refresh are one critical section.
    /// Refreshing the pair just issued would spend its refresh token a second
    /// time, and an authentication service that revokes an access token as
    /// soon as its refresh token is used (MAS does) would refuse the token
    /// the other requests carry now.
    pub async fn refresh_access_token_replacing(
        &self,
        refused: &str,
    ) -> Result<(), RefreshTokenError> {
        self.refresh_access_token_guarded(false, Some(Replacing::Token(refused))).await
    }

    /// Changed for Dirac: refreshes the access token a request found refused
    /// (marked expired), unless another refresh has replaced it by the time
    /// this one holds the refresh lock (see
    /// [`MatrixAuth::refresh_access_token_replacing`]).
    pub(crate) async fn refresh_expired_access_token(&self) -> Result<(), RefreshTokenError> {
        self.refresh_access_token_guarded(false, Some(Replacing::Expired)).await
    }

    /// Makes one deliberate retry after a refused refresh. Ordinary requests
    /// share a definitive rejection instead of each exchanging the old token.
    pub async fn retry_rejected_refresh(&self) -> Result<(), RefreshTokenError> {
        self.refresh_access_token_guarded(true, None).await
    }

    async fn refresh_access_token_guarded(
        &self,
        retry: bool,
        replacing: Option<Replacing<'_>>,
    ) -> Result<(), RefreshTokenError> {
        let auth = self.client.auth_ctx();
        let Ok(mut guard) = auth.refresh_token_lock.clone().try_lock_owned() else {
            // Somebody else is also doing a token refresh; wait for its answer.
            return auth.refresh_token_lock.lock().await.clone();
        };
        // Changed for Dirac: looked at under the lock, a refresh that ended
        // since the caller's look at the token replaced it already.
        let replaced = match replacing {
            Some(Replacing::Token(refused)) => {
                self.client.access_token().as_deref() != Some(refused)
            }
            Some(Replacing::Expired) => auth.has_valid_access_token(),
            None => false,
        };
        if replaced {
            return Ok(());
        }
        let Some(gate) = auth.refresh_gate.get() else {
            return self.refresh_access_token_locked(guard).await;
        };
        if !retry
            && let Err(error @ RefreshTokenError::MatrixAuth(_)) = &*guard
            && error.session_rejection().is_some()
        {
            return Err(error.clone());
        }
        let open = gate.0.clone().read_owned().await;
        if *open {
            let error = HttpError::Transport("token renewal is closed".to_owned());
            let error = RefreshTokenError::MatrixAuth(error.into());
            *guard = Err(error.clone());
            return Err(error);
        }
        let auth = self.clone();
        let renewing = gate.renewing();
        spawn(async move {
            let _open = open;
            let _renewing = renewing;
            auth.refresh_access_token_locked(guard).await
        })
        .await
        .map_err(|error| {
            RefreshTokenError::MatrixAuth(
                HttpError::Transport(format!("token renewal stopped: {error}")).into(),
            )
        })?
    }

    /// Changed for Dirac: sends a renewal, and again after a failure for a
    /// while (a 429, a 5xx) as the client's other requests are, but here
    /// rather than in the HTTP client, which cannot tell a closing gate
    /// (`RefreshGate::close`): once it closes nothing more is sent, and the
    /// host ending the process waits for the answer to one send at most.
    /// In the browser a request is sent once, and so is this one.
    async fn send_refresh(
        &self,
        request: refresh_token::v3::Request,
        config: RequestConfig,
    ) -> HttpResult<refresh_token::v3::Response> {
        #[cfg(target_family = "wasm")]
        return self.client.send_inner(request, Some(config), Default::default(), None).await;

        #[cfg(not(target_family = "wasm"))]
        {
            use backon::BackoffBuilder as _;
            use futures_util::future::{Either, select};

            use crate::{authentication::RefreshGate, error::RetryKind};

            // Patience with refusals is the HTTP client's own to keep.
            if config.refusal_patience.is_some() {
                return self
                    .client
                    .send_inner(request, Some(config), Default::default(), None)
                    .await;
            }
            let once = config.disable_retry();
            // The HTTP client's own policy (`http_client::native`): as many
            // sends as the retry limit allows, a network failure sent again
            // only under one, and a wait the homeserver asks for kept.
            let mut waits = backon::ExponentialBuilder::new()
                .with_min_delay(Duration::from_millis(500))
                .with_max_delay(config.max_retry_time.unwrap_or(Duration::from_secs(60)))
                .with_total_delay(Some(Duration::from_secs(15 * 60)))
                .without_max_times();
            if let Some(limit) = config.retry_limit {
                waits = waits.with_max_times(limit.saturating_sub(1));
            }
            let mut waits = waits.build();
            let mut closing = self.client.auth_ctx().refresh_gate.get().map(RefreshGate::closing);
            loop {
                if closing.as_ref().is_some_and(|closing| *closing.borrow()) {
                    return Err(HttpError::Transport("token renewal is closed".to_owned()));
                }
                let res = self
                    .client
                    .send_inner(request.clone(), Some(once), Default::default(), None)
                    .await;
                let wait = match &res {
                    Err(error) => match error.retry_kind() {
                        RetryKind::Transient { retry_after } => {
                            waits.next().map(|wait| retry_after.unwrap_or(wait))
                        }
                        RetryKind::NetworkFailure if config.retry_limit.is_some() => waits.next(),
                        RetryKind::NetworkFailure | RetryKind::Permanent => None,
                    },
                    Ok(_) => None,
                };
                let (Some(wait), Err(error)) = (wait, &res) else { return res };
                tracing::warn!("Token refresh: {error}, sent again in {wait:?}");
                let sleep = std::pin::pin!(matrix_sdk_common::sleep::sleep(wait));
                match closing.as_mut() {
                    Some(closing) => {
                        let closed = std::pin::pin!(closing.wait_for(|closed| *closed));
                        // What `wait_for` gives is not kept past this.
                        let woken = match select(sleep, closed).await {
                            Either::Left(_) => None,
                            Either::Right((closed, sleep)) => Some((closed.is_ok(), sleep)),
                        };
                        match woken {
                            Some((true, _)) => return res,
                            Some((false, sleep)) => sleep.await,
                            None => {}
                        }
                    }
                    None => sleep.await,
                }
            }
        }
    }

    async fn refresh_access_token_locked(
        &self,
        mut guard: OwnedMutexGuard<Result<(), RefreshTokenError>>,
    ) -> Result<(), RefreshTokenError> {
        macro_rules! fail {
            ($lock:expr, $err:expr) => {
                let error = $err;
                *$lock = Err(error.clone());
                return Err(error);
            };
        }

        let Some(mut session_tokens) = self.client.session_tokens() else {
            fail!(guard, RefreshTokenError::RefreshTokenRequired);
        };
        let Some(refresh_token) = session_tokens.refresh_token.clone() else {
            fail!(guard, RefreshTokenError::RefreshTokenRequired);
        };

        let request = refresh_token::v3::Request::new(refresh_token);
        // Changed for Dirac: a renewal waits long for its answer. A homeserver
        // can carry it out, spending the refresh token, and answer slowly; a
        // renewal given up on then leaves a refresh token that some never take
        // again (Matrix Authentication Service's compatibility layer).
        let mut config = self.client.request_config();
        config.timeout = config.timeout.map(|timeout| timeout.max(REFRESH_ANSWER_PATIENCE));
        let res = self.send_refresh(request, config).await;

        match res {
            Ok(res) => {
                session_tokens.access_token = res.access_token;
                if let Some(refresh_token) = res.refresh_token {
                    session_tokens.refresh_token = Some(refresh_token);
                }

                // Changed for Dirac: the new pair is stored before anything
                // uses it, the requests that wait on this refresh included.
                // If the pair cannot be stored, do not use it. Some
                // homeservers take the previous pair until the new access
                // token is used. Others spend the refresh token immediately.
                if let Some(store) = self.client.inner.auth_ctx.store_refreshed_tokens.get()
                    && let Err(err) = store(session_tokens.clone()).await
                {
                    error!("Token refresh: the refreshed tokens could not be stored: {err}");
                    fail!(
                        guard,
                        RefreshTokenError::MatrixAuth(
                            HttpError::Transport(format!(
                                "the refreshed tokens could not be stored: {err}"
                            ))
                            .into()
                        )
                    );
                }

                *guard = Ok(());

                self.client.auth_ctx().set_session_tokens(session_tokens);

                if let Some(save_session_callback) =
                    self.client.inner.auth_ctx.save_session_callback.get()
                    && let Err(err) = save_session_callback(self.client.clone())
                {
                    error!("when saving session after refresh: {err}");
                }

                _ = self
                    .client
                    .inner
                    .auth_ctx
                    .session_change_sender
                    .send(SessionChange::TokensRefreshed);

                Ok(())
            }
            Err(error) => {
                let answer = crate::client::RefreshAnswer::from(&error);
                let mut error = RefreshTokenError::MatrixAuth(error.into());
                // Still under the lock: the requests waiting on this refresh
                // share the one answer, and no other refresh can change the
                // access token meanwhile.
                if error.is_forbidden()
                    && let Some(rejection) = confirm_unknown_access_token(&self.client).await
                {
                    error!(
                        "Token refresh: the refresh token was refused \
                         and the access token is unknown: {error}"
                    );
                    error = RefreshTokenError::MatrixAuth(rejection.into());
                }
                if error.session_rejection().is_some() {
                    *self.client.auth_ctx().observed_refresh_rejection.lock().unwrap() =
                        Some((error.clone(), answer));
                }
                fail!(guard, error);
            }
        }
    }

    /// Register a user to the server.
    ///
    /// If registration was successful and a session token was returned by the
    /// server, the client session is set (the client is logged in).
    ///
    /// # Arguments
    ///
    /// - `registration` - The easiest way to create this request is using the
    ///   [`register::v3::Request`] itself.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::{
    ///     Client,
    ///     ruma::api::client::{
    ///         account::register::v3::Request as RegistrationRequest, uiaa,
    ///     },
    /// };
    /// # use url::Url;
    /// # let homeserver = Url::parse("http://example.com").unwrap();
    /// # async {
    ///
    /// let mut request = RegistrationRequest::new();
    /// request.username = Some("user".to_owned());
    /// request.password = Some("password".to_owned());
    /// request.auth = Some(uiaa::AuthData::FallbackAcknowledgement(
    ///     uiaa::FallbackAcknowledgement::new("foobar".to_owned()),
    /// ));
    ///
    /// let client = Client::new(homeserver).await.unwrap();
    /// client.matrix_auth().register(request).await;
    /// # };
    /// ```
    #[instrument(skip_all)]
    pub async fn register(&self, request: register::v3::Request) -> Result<register::v3::Response> {
        let homeserver = self.client.homeserver();
        info!("Registering to {homeserver}");

        #[cfg(feature = "e2e-encryption")]
        let login_info = match (&request.username, &request.password) {
            (Some(u), Some(p)) => Some(login::v3::LoginInfo::Password(login::v3::Password::new(
                UserIdentifier::Matrix(MatrixUserIdentifier::new(u.into())),
                p.clone(),
            ))),
            _ => None,
        };

        let response = self.client.send(request).await?;
        if let Some(session) = MatrixSession::from_register_response(&response) {
            let _ = self
                .set_session(
                    session,
                    RoomLoadSettings::default(),
                    #[cfg(feature = "e2e-encryption")]
                    login_info,
                )
                .await;
        }
        Ok(response)
    }
    /// Log out the current user.
    pub async fn logout(&self) -> HttpResult<logout::v3::Response> {
        let request = logout::v3::Request::new();
        self.client.send(request).await
    }

    /// Get the whole native Matrix authentication session info of this client.
    ///
    /// Will be `None` if the client has not been logged in with the native
    /// Matrix Authentication API.
    ///
    /// Can be used with [`MatrixAuth::restore_session`] to restore a previously
    /// logged-in session.
    pub fn session(&self) -> Option<MatrixSession> {
        let meta = self.client.session_meta()?;
        let tokens = self.client.session_tokens()?;
        Some(MatrixSession { meta: meta.to_owned(), tokens })
    }

    /// Restore a previously logged in session.
    ///
    /// This can be used to restore the client to a logged in state, loading all
    /// the stored state and encryption keys.
    ///
    /// Alternatively, if the whole session isn't stored the [`login`] method
    /// can be used with a device ID.
    ///
    /// # Persisting the store
    ///
    /// Restoring only reattaches the client to its stored state; it does not
    /// recreate that state. The same persistent store used during the original
    /// login (for example via [`ClientBuilder::sqlite_store()`]) must be
    /// configured on the [`ClientBuilder`] when the session is restored,
    /// otherwise the encryption keys and room state will not be available. When
    /// the `e2e-encryption` feature is enabled, restoring on top of an
    /// in-memory store will leave the client unable to send or receive
    /// encrypted messages. See the [`persist_session`] example for a full
    /// walk-through.
    ///
    /// # Arguments
    ///
    /// - `session` - A session that the user already has from a previous login
    ///   call.
    ///
    /// - `room_load_settings` — Specify how many rooms must be restored; use
    ///   `::default()` if you don't know which value to pick.
    ///
    /// # Panics
    ///
    /// Panics if a session was already restored or logged in.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use matrix_sdk::{
    ///     Client, SessionMeta, SessionTokens,
    ///     authentication::matrix::MatrixSession,
    ///     ruma::{owned_device_id, owned_user_id},
    /// };
    /// # use url::Url;
    /// # async {
    ///
    /// let homeserver = Url::parse("http://example.com")?;
    /// let client = Client::new(homeserver).await?;
    ///
    /// let session = MatrixSession {
    ///     meta: SessionMeta {
    ///         user_id: owned_user_id!("@example:localhost"),
    ///         device_id: owned_device_id!("MYDEVICEID"),
    ///     },
    ///     tokens: SessionTokens {
    ///         access_token: "My-Token".to_owned(),
    ///         refresh_token: None,
    ///     },
    /// };
    ///
    /// client.restore_session(session).await?;
    /// # anyhow::Ok(()) };
    /// ```
    ///
    /// The `MatrixSession` object can also be created from the response the
    /// [`LoginBuilder::send()`] method returns:
    ///
    /// ```no_run
    /// use matrix_sdk::{Client, store::RoomLoadSettings};
    /// use url::Url;
    /// # async {
    ///
    /// let homeserver = Url::parse("http://example.com")?;
    /// let client = Client::new(homeserver).await?;
    /// let auth = client.matrix_auth();
    ///
    /// let response = auth.login_username("example", "my-password").send().await?;
    ///
    /// // Persist the `MatrixSession` so it can later be used to restore the login.
    ///
    /// auth.restore_session((&response).into(), RoomLoadSettings::default())
    ///     .await?;
    /// # anyhow::Ok(()) };
    /// ```
    ///
    /// [`login`]: #method.login
    /// [`LoginBuilder::send()`]: crate::authentication::matrix::LoginBuilder::send
    /// [`ClientBuilder`]: crate::ClientBuilder
    /// [`ClientBuilder::sqlite_store()`]: crate::ClientBuilder::sqlite_store
    /// [`persist_session`]: https://github.com/matrix-org/matrix-rust-sdk/tree/main/examples/persist_session
    #[instrument(skip_all)]
    pub async fn restore_session(
        &self,
        session: MatrixSession,
        room_load_settings: RoomLoadSettings,
    ) -> Result<()> {
        debug!("Restoring Matrix auth session");
        self.set_session(
            session,
            room_load_settings,
            #[cfg(feature = "e2e-encryption")]
            None,
        )
        .await?;
        debug!("Done restoring Matrix auth session");
        Ok(())
    }

    /// Receive a login response and update the homeserver and the base client
    /// if needed.
    ///
    /// # Arguments
    ///
    /// - `response` - A successful login response.
    pub(crate) async fn receive_login_response(
        &self,
        response: &login::v3::Response,
        #[cfg(feature = "e2e-encryption")] login_info: Option<login::v3::LoginInfo>,
    ) -> Result<()> {
        self.client.maybe_update_login_well_known(response.well_known.as_ref());

        self.set_session(
            response.into(),
            RoomLoadSettings::default(),
            #[cfg(feature = "e2e-encryption")]
            login_info,
        )
        .await?;

        Ok(())
    }

    /// Set the Matrix authentication session.
    ///
    /// # Arguments
    ///
    /// - `session` — The session being opened.
    /// - `room_load_settings` — Specify how much rooms must be restored; use
    ///   `::default()` if you don't know which value to pick.
    ///
    /// # Panic
    ///
    /// Panics if authentication data was already set.
    async fn set_session(
        &self,
        session: MatrixSession,
        room_load_settings: RoomLoadSettings,
        #[cfg(feature = "e2e-encryption")] login_info: Option<login::v3::LoginInfo>,
    ) -> Result<()> {
        // This API doesn't have any data but by setting this variant we protect
        // the user from using both authentication APIs at once.
        self.client
            .auth_ctx()
            .auth_data
            .set(AuthData::Matrix)
            .expect("Client authentication data was already set");
        self.client.auth_ctx().set_session_tokens(session.tokens);
        self.client
            .activate(
                session.meta,
                room_load_settings,
                #[cfg(feature = "e2e-encryption")]
                None,
            )
            .await?;

        #[cfg(feature = "e2e-encryption")]
        {
            use ruma::api::client::uiaa::{AuthData, Password};

            let auth_data = match login_info {
                Some(login::v3::LoginInfo::Password(login::v3::Password {
                    identifier: Some(identifier),
                    password,
                    ..
                })) => Some(AuthData::Password(Password::new(identifier, password))),
                // Other methods can't be immediately translated to an auth.
                _ => None,
            };

            self.client.encryption().spawn_initialization_task(auth_data).await;
        }

        Ok(())
    }
}

/// A user session using the native Matrix authentication API.
///
/// # Examples
///
/// ```
/// use matrix_sdk::{
///     SessionMeta, SessionTokens, authentication::matrix::MatrixSession,
/// };
/// use ruma::{owned_device_id, owned_user_id};
///
/// let session = MatrixSession {
///     meta: SessionMeta {
///         user_id: owned_user_id!("@example:localhost"),
///         device_id: owned_device_id!("MYDEVICEID"),
///     },
///     tokens: SessionTokens {
///         access_token: "My-Token".to_owned(),
///         refresh_token: None,
///     },
/// };
///
/// assert_eq!(session.meta.device_id, "MYDEVICEID");
/// ```
#[derive(Clone, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct MatrixSession {
    /// The Matrix user session info.
    #[serde(flatten)]
    pub meta: SessionMeta,

    /// The tokens used for authentication.
    #[serde(flatten)]
    pub tokens: SessionTokens,
}

#[cfg(not(tarpaulin_include))]
impl fmt::Debug for MatrixSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatrixSession").field("meta", &self.meta).finish_non_exhaustive()
    }
}

impl From<&login::v3::Response> for MatrixSession {
    fn from(response: &login::v3::Response) -> Self {
        let login::v3::Response { user_id, access_token, device_id, refresh_token, .. } = response;
        Self {
            meta: SessionMeta { user_id: user_id.clone(), device_id: device_id.clone() },
            tokens: SessionTokens {
                access_token: access_token.clone(),
                refresh_token: refresh_token.clone(),
            },
        }
    }
}

impl MatrixSession {
    #[allow(clippy::question_mark)] // clippy falsely complains about the let-unpacking
    fn from_register_response(response: &register::v3::Response) -> Option<Self> {
        let register::v3::Response { user_id, access_token, device_id, refresh_token, .. } =
            response;
        Some(Self {
            meta: SessionMeta { user_id: user_id.clone(), device_id: device_id.clone()? },
            tokens: SessionTokens {
                access_token: access_token.clone()?,
                refresh_token: refresh_token.clone(),
            },
        })
    }
}

/// How long the homeserver gets to answer whether it knows the access token.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Asks the homeserver whether it still knows the access token, after it
/// refused the refresh token with a 403 and `M_FORBIDDEN`.
///
/// Tuwunel refuses a refresh token it doesn't know that way, instead of with
/// the 401 and `M_UNKNOWN_TOKEN` the spec asks for. So may a proxy, an access
/// rule or a maintenance gate in front of a homeserver that still knows the
/// session. The session is over only if the homeserver answers that it
/// doesn't know the access token, and not because it expired, while the
/// session still has that token: then that answer is returned. Any other
/// answer, or none in time, keeps the session. The question is asked once,
/// without the retries other requests get.
async fn confirm_unknown_access_token(client: &Client) -> Option<HttpError> {
    let asked_about = client.access_token()?;
    let config = RequestConfig::new().disable_retry().timeout(PROBE_TIMEOUT);
    // Not through `Client::send()`, which would try to refresh again.
    let error = client
        .send_inner(whoami::v3::Request::new(), Some(config), Default::default(), None)
        .await
        .err()?;
    if client.access_token().as_deref() != Some(asked_about.as_str()) {
        debug!("Token refresh: the access token changed while asking about it");
        return None;
    }
    if error.as_client_api_error()?.status_code != StatusCode::UNAUTHORIZED {
        return None;
    }
    match error.client_api_error_kind()? {
        ErrorKind::UnknownToken(data) if !data.soft_logout => Some(error),
        _ => None,
    }
}
