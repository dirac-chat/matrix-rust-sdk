// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2024, 2026 The Matrix.org Foundation C.I.C.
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
    future::{Future, IntoFuture, poll_fn},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::Poll,
    time::Duration,
};

use eyeball::SharedObservable;
use futures_core::Stream;
use futures_util::future::{Either, select};
use matrix_sdk_base::{
    SessionMeta, boxed_into_future,
    crypto::types::{
        SecretsBundle,
        qr_login::{QrCodeData, QrCodeIntent},
    },
    store::RoomLoadSettings,
};
use oauth2::{DeviceCodeErrorResponseType, StandardDeviceAuthorizationResponse};
use ruma::{
    DeviceId, OwnedDeviceId,
    api::client::discovery::get_authorization_server_metadata::v1::AuthorizationServerMetadata,
};
use tokio_util::sync::CancellationToken;
use tracing::{trace, warn};
use url::Url;
#[cfg(doc)]
use vodozemac::ecies::CheckCode;

use super::{
    DeviceAuthorizationOAuthError, QRCodeLoginError, SecureChannelError,
    messages::{LoginFailureReason, QrAuthMessage},
    secure_channel::{EstablishedSecureChannel, SecureChannel, unless_cancelled},
};
use crate::{
    Client,
    authentication::oauth::{
        ClientRegistrationData, OAuth, OAuthError, OAuthSession, UserSession,
        qrcode::{
            CheckCodeSender, GeneratedQrProgress, LoginProtocolType, QrProgress,
            messages::LoginProtocolsMessage, secure_channel::ChannelVariant,
            use_msc_4388_for_generated_qr_code,
        },
    },
};

async fn send_unexpected_message_error(
    channel: &mut EstablishedSecureChannel,
) -> Result<(), SecureChannelError> {
    channel
        .send_json(QrAuthMessage::LoginFailure {
            reason: LoginFailureReason::UnexpectedMessageReceived,
            homeserver: None,
        })
        .await
}

/// Receive the `m.login.protocols` message from the existing device and verify
/// that it supports the device authorization grant.
///
/// Returns the base URL of the homeserver we're going to log in to.
async fn receive_login_protocols(
    channel: &mut EstablishedSecureChannel,
) -> Result<Url, QRCodeLoginError> {
    // -- MSC4108 OAuth 2.0 login step 1
    let message = channel.receive_json().await?;

    // The message needs to use the layout of our channel variant.
    let login_protocols = match channel.channel_variant() {
        ChannelVariant::Msc4108 => match message {
            QrAuthMessage::LoginProtocols(LoginProtocolsMessage::Msc4108 {
                protocols,
                homeserver,
            }) => Ok((protocols, homeserver)),
            message => Err(message),
        },
        #[cfg(feature = "unstable-msc4388")]
        ChannelVariant::Msc4388 => match message {
            QrAuthMessage::LoginProtocols(LoginProtocolsMessage::Msc4388 {
                protocols,
                base_url,
            }) => Ok((protocols, base_url)),
            message => Err(message),
        },
    };

    let (protocols, homeserver) = match login_protocols {
        Ok(login_protocols) => login_protocols,
        Err(message) => {
            send_unexpected_message_error(channel).await?;

            return Err(QRCodeLoginError::UnexpectedMessage {
                expected: "m.login.protocols",
                received: Box::new(message),
            });
        }
    };

    // Verify that the device authorization grant is supported.
    //
    // -- MSC4108 OAuth 2.0 login step 2
    if !protocols.contains(&LoginProtocolType::DeviceAuthorizationGrant) {
        channel
            .send_json(QrAuthMessage::LoginFailure {
                reason: LoginFailureReason::UnsupportedProtocol,
                homeserver: None,
            })
            .await?;

        return Err(QRCodeLoginError::LoginFailure {
            reason: LoginFailureReason::UnsupportedProtocol,
            homeserver: None,
        });
    }

    Ok(homeserver)
}

/// Changed for Dirac: refuses the homeserver to log in to, see
/// [`LoginWithQrCode::into_session()`].
type ServerError = Box<dyn std::error::Error + Send + Sync>;

async fn finish_login<Q>(
    client: &Client,
    mut channel: EstablishedSecureChannel,
    registration_data: Option<&ClientRegistrationData>,
    state: SharedObservable<LoginProgress<Q>>,
) -> Result<(), QRCodeLoginError> {
    // We want to use the Curve25519 public key for the device ID, so let's
    // generate a new vodozemac `Account` now.
    let account = vodozemac::olm::Account::new();
    let device_id = OwnedDeviceId::from(account.identity_keys().curve25519.to_base64());

    let meta = obtain_session(client, &mut channel, registration_data, &device_id, &state).await?;
    client
        .activate(meta, RoomLoadSettings::default(), Some(account))
        .await
        .map_err(QRCodeLoginError::SessionTokens)?;

    client.oauth().enable_cross_process_lock().await?;

    state.set(LoginProgress::SyncingSecrets);
    let bundle = receive_secrets(&mut channel).await?;

    // Import the secrets bundle, this will allow us to sign the device keys
    // with the master key when we upload them.
    client.encryption().import_secrets_bundle_impl(&bundle).await?;

    // Upload the device keys, this will ensure that other devices see us as a
    // fully verified device ass soon as this method returns.
    client
        .encryption()
        .ensure_device_keys_upload()
        .await
        .map_err(QRCodeLoginError::DeviceKeyUpload)?;

    // Run and wait for the E2EE initialization tasks, this will ensure that we
    // ourselves see us as verified and the recovery/backup states will be
    // known. If we did receive all the secrets in the secrets bundle, then
    // backups will be enabled after this step as well.
    client.encryption().spawn_initialization_task(None).await;
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    trace!("successfully logged in and enabled E2EE.");

    // Tell our listener that we're done.
    state.set(LoginProgress::Done);

    // And indeed, we are done with the login.
    Ok(())
}

/// Changed for Dirac: tells the other device why nothing more comes from this
/// one, unless it knows or said so itself.
async fn leave(channel: &mut EstablishedSecureChannel, error: &QRCodeLoginError) {
    match error {
        QRCodeLoginError::Cancelled => channel.tell_cancelled().await,
        QRCodeLoginError::LoginFailure { .. } | QRCodeLoginError::UnexpectedMessage { .. } => {}
        QRCodeLoginError::OAuth(error)
            if matches!(
                error.as_request_token_error(),
                Some(
                    DeviceCodeErrorResponseType::AccessDenied
                        | DeviceCodeErrorResponseType::ExpiredToken
                )
            ) => {}
        _ => channel.session().close().await,
    }
}

/// Changed for Dirac: ends the session whose tokens `client` got, if it got
/// any: nobody will use it.
async fn revoke(client: &Client) {
    if client.session_tokens().is_some()
        && let Err(error) = client.oauth().logout().await
    {
        warn!("The session of a login that failed could not be ended: {error}");
    }
}

/// Changed for Dirac: the part of the login up to the session, which another
/// client may take up. `client` has its tokens and the ID of the OAuth 2.0
/// client after this, but no session.
///
/// A login that fails here leaves no session on the homeserver, and the other
/// device hears of it.
async fn obtain_session<Q>(
    client: &Client,
    channel: &mut EstablishedSecureChannel,
    registration_data: Option<&ClientRegistrationData>,
    device_id: &DeviceId,
    state: &SharedObservable<LoginProgress<Q>>,
) -> Result<SessionMeta, QRCodeLoginError> {
    let obtained = obtain_session_inner(client, channel, registration_data, device_id, state).await;
    if let Err(error) = &obtained {
        leave(channel, error).await;
        revoke(client).await;
    }
    obtained
}

async fn obtain_session_inner<Q>(
    client: &Client,
    channel: &mut EstablishedSecureChannel,
    registration_data: Option<&ClientRegistrationData>,
    device_id: &DeviceId,
    state: &SharedObservable<LoginProgress<Q>>,
) -> Result<SessionMeta, QRCodeLoginError> {
    let oauth = client.oauth();
    let cancel = channel.cancel().clone();

    // Register the client with the OAuth 2.0 authorization server.
    trace!("Registering the client with the OAuth 2.0 authorization server.");
    let server_metadata = unless_cancelled(&cancel, async {
        Ok::<_, QRCodeLoginError>(register_client(&oauth, registration_data).await?)
    })
    .await?;

    // Let's tell the OAuth 2.0 authorization server that we want to log in
    // using the device authorization grant described in
    // [RFC8628](https://datatracker.ietf.org/doc/html/rfc8628).
    trace!("Requesting device authorization.");
    let auth_grant_response = unless_cancelled(&cancel, async {
        Ok::<_, QRCodeLoginError>(
            request_device_authorization(&oauth, &server_metadata, device_id).await?,
        )
    })
    .await?;

    // Now we need to inform the other device of the login protocols we picked
    // and the URL they should use to log us in.
    trace!("Letting the existing device know about the device authorization grant.");
    let message = QrAuthMessage::authorization_grant_login_protocol(
        (&auth_grant_response).into(),
        device_id,
        channel.channel_variant(),
    );
    channel.send_json(&message).await?;

    // Let's see if the other device agreed to our proposed protocols.
    match channel.receive_json().await? {
        QrAuthMessage::LoginProtocolAccepted => (),
        QrAuthMessage::LoginFailure { reason, homeserver } => {
            return Err(QRCodeLoginError::LoginFailure { reason, homeserver });
        }
        message => {
            send_unexpected_message_error(channel).await?;

            return Err(QRCodeLoginError::UnexpectedMessage {
                expected: "m.login.protocol_accepted",
                received: Box::new(message),
            });
        }
    }

    // The OAuth 2.0 authorization server may or may not show this user code to
    // double check that we're talking to the right server. Let us display this,
    // so the other device can double check this as well.
    let user_code = auth_grant_response.user_code();
    state.set(LoginProgress::WaitingForToken { user_code: user_code.secret().to_owned() });

    // Let's now wait for the access token to be provided to use by the OAuth
    // 2.0 authorization server.
    trace!("Waiting for the OAuth 2.0 authorization server to give us the access token.");
    // Changed for Dirac: while listening to the other device, which says when
    // its user cancelled there. Nobody would approve this login any more.
    let waited = {
        let out = AtomicBool::new(false);
        let tokens =
            std::pin::pin!(wait_for_tokens(&oauth, &server_metadata, &auth_grant_response, &out));
        let message = std::pin::pin!(channel.receive_json());
        match select(tokens, message).await {
            Either::Left((waited, _)) => Ok(waited),
            Either::Right((message, mut tokens)) => {
                // A question that is out is answered first: it may bring the
                // tokens of a session, which only who has them can end.
                poll_fn(|context| match tokens.as_mut().poll(context) {
                    Poll::Pending if out.load(Ordering::SeqCst) => Poll::Pending,
                    _ => Poll::Ready(()),
                })
                .await;
                Err(message)
            }
        }
    };
    let waited = match waited {
        Ok(waited) => waited,
        Err(message) => match message? {
            QrAuthMessage::LoginFailure { reason, homeserver } => {
                return Err(QRCodeLoginError::LoginFailure { reason, homeserver });
            }
            message => {
                send_unexpected_message_error(channel).await?;

                return Err(QRCodeLoginError::UnexpectedMessage {
                    expected: "nothing until the login is approved",
                    received: Box::new(message),
                });
            }
        },
    };
    if let Err(e) = waited {
        // If we received an error, and it's one of the ones we should report to
        // the other side, do so now.
        if let Some(e) = e.as_request_token_error() {
            match e {
                DeviceCodeErrorResponseType::AccessDenied => {
                    channel.send_json(QrAuthMessage::LoginDeclined).await?;
                }
                DeviceCodeErrorResponseType::ExpiredToken => {
                    channel
                        .send_json(QrAuthMessage::LoginFailure {
                            reason: LoginFailureReason::AuthorizationExpired,
                            homeserver: None,
                        })
                        .await?;
                }
                _ => (),
            }
        }

        return Err(e.into());
    }

    // We only received an access token from the OAuth 2.0 authorization server,
    // we have no clue who we are, so we need to figure out our user ID now.
    // TODO: This snippet is almost the same as the
    // OAuth::finish_login_method(), why is that method even a public method and
    // not called as part of the set session tokens method.
    trace!("Discovering our own user id.");
    let whoami_response = unless_cancelled(&cancel, async {
        client.whoami().await.map_err(QRCodeLoginError::UserIdDiscovery)
    })
    .await?;

    Ok(SessionMeta { user_id: whoami_response.user_id, device_id: device_id.to_owned() })
}

/// Tell the other device that we have a session, and wait for the secrets it
/// then sends.
async fn receive_secrets(
    channel: &mut EstablishedSecureChannel,
) -> Result<SecretsBundle, QRCodeLoginError> {
    let received = receive_secrets_inner(channel).await;
    if let Err(error) = &received {
        leave(channel, error).await;
    }
    received
}

async fn receive_secrets_inner(
    channel: &mut EstablishedSecureChannel,
) -> Result<SecretsBundle, QRCodeLoginError> {
    // Tell the existing device that we're logged in.
    trace!("Telling the existing device that we successfully logged in.");
    let message = QrAuthMessage::LoginSuccess;
    channel.send_json(&message).await?;

    // Let's wait for the secrets bundle to be sent to us, otherwise we won't be
    // a fully E2EE enabled device.
    trace!("Waiting for the secrets bundle.");
    match channel.receive_json().await? {
        QrAuthMessage::LoginSecrets(bundle) => Ok(bundle),
        QrAuthMessage::LoginFailure { reason, homeserver } => {
            Err(QRCodeLoginError::LoginFailure { reason, homeserver })
        }
        message => {
            send_unexpected_message_error(channel).await?;

            Err(QRCodeLoginError::UnexpectedMessage {
                expected: "m.login.secrets",
                received: Box::new(message),
            })
        }
    }
}

/// Changed for Dirac: a session obtained with a QR code that no client has
/// taken up yet. The other device waits for word of it, see
/// [`PendingSecrets`].
#[derive(Debug)]
pub struct QrCodeSession {
    /// The session. Its pair of tokens is unused but for the request that told
    /// whose it is: store it before anything else uses it.
    pub session: OAuthSession,
    /// The homeserver of the session.
    pub homeserver: Url,
    /// What the other device has yet to send.
    pub secrets: PendingSecrets,
}

/// Changed for Dirac: the other device, waiting to hear whether this one is
/// logged in, and then to send the end-to-end encryption secrets of the
/// account.
pub struct PendingSecrets {
    channel: EstablishedSecureChannel,
}

impl std::fmt::Debug for PendingSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingSecrets").finish_non_exhaustive()
    }
}

impl PendingSecrets {
    /// Tells the other device that this one is logged in, and waits for the
    /// secrets. Hand them to
    /// [`Encryption::import_secrets_bundle()`](crate::encryption::Encryption::import_secrets_bundle).
    pub async fn receive(mut self) -> Result<SecretsBundle, QRCodeLoginError> {
        receive_secrets(&mut self.channel).await
    }

    /// Tells the other device that this one will not be logged in. The session
    /// itself is the caller's to end.
    pub async fn abandon(mut self) {
        self.channel.tell_cancelled().await;
    }
}

/// Changed for Dirac: the login up to the session, for a client of the
/// caller's.
async fn into_session<Q, C, F>(
    client: Client,
    mut channel: EstablishedSecureChannel,
    registration_data: Option<&ClientRegistrationData>,
    state: &SharedObservable<LoginProgress<Q>>,
    check: C,
) -> Result<QrCodeSession, QRCodeLoginError>
where
    C: FnOnce(Client) -> F,
    F: Future<Output = Result<(), ServerError>>,
{
    let cancel = channel.cancel().clone();
    let checked = unless_cancelled(&cancel, async {
        check(client.clone()).await.map_err(QRCodeLoginError::ServerRefused)
    });
    if let Err(error) = checked.await {
        leave(&mut channel, &error).await;
        return Err(error);
    }
    let device_id = DeviceId::new();
    let meta = obtain_session(&client, &mut channel, registration_data, &device_id, state).await?;
    state.set(LoginProgress::SyncingSecrets);
    let (Some(client_id), Some(tokens)) =
        (client.oauth().client_id().cloned(), client.session_tokens())
    else {
        unreachable!("a login that got its tokens has them, and a client ID");
    };
    Ok(QrCodeSession {
        session: OAuthSession { client_id, user: UserSession { meta, tokens } },
        homeserver: client.homeserver(),
        secrets: PendingSecrets { channel },
    })
}

/// Register the client with the OAuth 2.0 authorization server.
///
/// Returns the authorization server metadata.
async fn register_client(
    oauth: &OAuth,
    registration_data: Option<&ClientRegistrationData>,
) -> Result<AuthorizationServerMetadata, DeviceAuthorizationOAuthError> {
    let server_metadata = oauth.server_metadata().await.map_err(OAuthError::from)?;
    oauth.use_registration_data(&server_metadata, registration_data).await?;

    Ok(server_metadata)
}

async fn request_device_authorization(
    oauth: &OAuth,
    server_metadata: &AuthorizationServerMetadata,
    device_id: &DeviceId,
) -> Result<StandardDeviceAuthorizationResponse, DeviceAuthorizationOAuthError> {
    let (scopes, _) = OAuth::login_scopes(Some(device_id.to_owned()), None);
    let response = oauth.request_device_authorization(server_metadata, scopes).await?;
    Ok(response)
}

async fn wait_for_tokens(
    oauth: &OAuth,
    server_metadata: &AuthorizationServerMetadata,
    auth_response: &StandardDeviceAuthorizationResponse,
    out: &AtomicBool,
) -> Result<(), DeviceAuthorizationOAuthError> {
    oauth.exchange_device_code(server_metadata, auth_response, out).await?;
    Ok(())
}

/// Change the login homeserver if it is different from the server hosting the
/// rendezvous session.
async fn switch_homeserver(
    client: &Client,
    cancel: &CancellationToken,
    homeserver: Url,
) -> Result<(), QRCodeLoginError> {
    if client.homeserver() == homeserver {
        return Ok(());
    }
    unless_cancelled(cancel, async {
        client
            .switch_homeserver_and_re_resolve_well_known(homeserver)
            .await
            .map_err(QRCodeLoginError::ServerReset)
    })
    .await
}

/// Type telling us about the progress of the QR code login.
#[derive(Clone, Debug, Default)]
pub enum LoginProgress<Q> {
    /// We're just starting up, this is the default and initial state.
    #[default]
    Starting,
    /// We have established the secure channel, but need to exchange the
    /// [`CheckCode`] so the channel can be verified to indeed be secure.
    EstablishingSecureChannel(Q),
    /// We're waiting for the OAuth 2.0 authorization server to give us the
    /// access token. This will only happen if the other device allows the OAuth
    /// 2.0 authorization server to do so.
    WaitingForToken {
        /// The user code the OAuth 2.0 authorization server has given us, the
        /// OAuth 2.0 authorization server might ask the other device to enter
        /// this code.
        user_code: String,
    },
    /// We are syncing secrets.
    SyncingSecrets,
    /// The login process has completed.
    Done,
}

/// Named future for logging in by scanning a QR code with the
/// [`OAuth::login_with_qr_code()`] method.
#[derive(Debug)]
pub struct LoginWithQrCode {
    client: Client,
    registration_data: Option<ClientRegistrationData>,
    qr_code_data: QrCodeData,
    state: SharedObservable<LoginProgress<QrProgress>>,
    cancel: CancellationToken,
}

impl LoginWithQrCode {
    /// Subscribe to the progress of QR code login.
    ///
    /// It's usually necessary to subscribe to this to let the existing device
    /// know about the [`CheckCode`] which is used to verify that the two
    /// devices are communicating in a secure manner.
    pub fn subscribe_to_progress(&self) -> impl Stream<Item = LoginProgress<QrProgress>> + use<> {
        self.state.subscribe()
    }

    /// Changed for Dirac: ends the login once `cancel` is cancelled, with
    /// [`QRCodeLoginError::Cancelled`], and tells the other device. Dropping
    /// the future tells it nothing.
    pub fn cancelled_by(&mut self, cancel: CancellationToken) -> &mut Self {
        self.cancel = cancel;
        self
    }

    /// Changed for Dirac: logs in up to the session, which this returns instead
    /// of giving it to the client. The client is of no use after this.
    ///
    /// `check` gets the client once it is known which homeserver the login is
    /// at, and refuses that with an error before anything is done there.
    ///
    /// A login that fails leaves no session on the homeserver.
    pub async fn into_session<C, F>(self, check: C) -> Result<QrCodeSession, QRCodeLoginError>
    where
        C: FnOnce(Client) -> F,
        F: Future<Output = Result<(), ServerError>>,
    {
        let channel = self.reach_homeserver().await?;
        into_session(self.client, channel, self.registration_data.as_ref(), &self.state, check)
            .await
    }
}

impl IntoFuture for LoginWithQrCode {
    type Output = Result<(), QRCodeLoginError>;
    boxed_into_future!();

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            let channel = self.reach_homeserver().await?;

            // Now attempt to finish the login.
            //
            // -- MSC4108 OAuth 2.0 login all steps
            finish_login(&self.client, channel, self.registration_data.as_ref(), self.state).await
        })
    }
}

impl LoginWithQrCode {
    pub(crate) fn new(
        client: &Client,
        qr_code_data: &QrCodeData,
        registration_data: Option<&ClientRegistrationData>,
    ) -> LoginWithQrCode {
        LoginWithQrCode {
            client: client.clone(),
            registration_data: registration_data.cloned(),
            qr_code_data: qr_code_data.clone(),
            state: Default::default(),
            cancel: CancellationToken::new(),
        }
    }

    /// Establish the secure channel, and make the client one of the homeserver
    /// to log in to.
    async fn reach_homeserver(&self) -> Result<EstablishedSecureChannel, QRCodeLoginError> {
        // Before we get here, the other device has created a new rendezvous
        // session and presented a QR code which this device has scanned.
        //
        // -- MSC4108 Secure channel setup steps 1-3

        // First things first, establish the secure channel. Since we're the
        // one that scanned the QR code, we're certain that the
        // secure channel is secure, under the assumption that
        // we didn't scan the wrong QR code.
        //
        // -- MSC4108 Secure channel setup steps 3-5
        trace!("Trying to establish the secure channel");

        #[cfg_attr(not(feature = "unstable-msc4388"), allow(unused_mut))]
        let mut channel = self.establish_secure_channel().await?;

        trace!("Established the secure channel.");

        // The other side isn't yet sure that it's talking to the right
        // device, show a check code so they can confirm.
        //
        // -- MSC4108 Secure channel setup step 6
        let check_code = channel.check_code().to_owned();
        self.state.set(LoginProgress::EstablishingSecureChannel(QrProgress { check_code }));

        // The user now enters the checkcode on the other device which
        // verifies it and will only facilitate the login if the code
        // matches.
        //
        // -- MSC4108 Secure channel setup step 7

        match channel.channel_variant() {
            // With MSC4108, the existing device doesn't send the
            // m.login.protocols message, the QR code already told us which
            // homeserver to use.
            ChannelVariant::Msc4108 => {}
            // With MSC4388, the existing device always sends the
            // m.login.protocols message first. The base URL from the QR
            // code only identifies the rendezvous server, the base URL in
            // this message is the authoritative homeserver for the login.
            #[cfg(feature = "unstable-msc4388")]
            ChannelVariant::Msc4388 => {
                let reached = self.learn_homeserver(&mut channel).await;
                if let Err(error) = reached {
                    leave(&mut channel, &error).await;
                    return Err(error);
                }
            }
        }

        Ok(channel)
    }

    #[cfg(feature = "unstable-msc4388")]
    async fn learn_homeserver(
        &self,
        channel: &mut EstablishedSecureChannel,
    ) -> Result<(), QRCodeLoginError> {
        let base_url = receive_login_protocols(channel).await?;
        switch_homeserver(&self.client, &self.cancel, base_url).await
    }

    async fn establish_secure_channel(
        &self,
    ) -> Result<EstablishedSecureChannel, SecureChannelError> {
        let http_client = self.client.inner.http_client.raw();

        let channel = EstablishedSecureChannel::from_qr_code_unless(
            http_client,
            &self.qr_code_data,
            QrCodeIntent::Login,
            &self.cancel,
        )
        .await?;

        Ok(channel)
    }
}

/// Named future for logging in by generating a QR code with the
/// [`OAuth::login_with_qr_code()`] method.
#[derive(Debug)]
pub struct LoginWithGeneratedQrCode {
    client: Client,
    registration_data: Option<ClientRegistrationData>,
    state: SharedObservable<LoginProgress<GeneratedQrProgress>>,
    msc_4388: Option<bool>,
    cancel: CancellationToken,
    code_lifetime: Arc<OnceLock<Duration>>,
}

impl LoginWithGeneratedQrCode {
    /// Subscribe to the progress of QR code login.
    ///
    /// It's necessary to subscribe to this to show the QR code to the existing
    /// device so it can send the check code back to this device.
    pub fn subscribe_to_progress(
        &self,
    ) -> impl Stream<Item = LoginProgress<GeneratedQrProgress>> + use<> {
        self.state.subscribe()
    }

    /// Changed for Dirac: generate a code that supports [MSC4388], or not, as
    /// the caller found out before: a login asks the homeserver itself
    /// otherwise, again for each code shown.
    ///
    /// [MSC4388]: https://github.com/matrix-org/matrix-spec-proposals/pull/4388
    #[cfg(feature = "unstable-msc4388")]
    pub fn with_msc4388(&mut self, supported: bool) -> &mut Self {
        self.msc_4388 = Some(supported);
        self
    }

    /// Changed for Dirac: how long the code of this login lasts, once
    /// [`GeneratedQrProgress::QrReady`] gave it, if the homeserver said so: the
    /// login must be finished by then.
    pub fn code_lifetime(&self) -> Arc<OnceLock<Duration>> {
        self.code_lifetime.clone()
    }

    /// Changed for Dirac: ends the login once `cancel` is cancelled, with
    /// [`QRCodeLoginError::Cancelled`], and tells the other device. Dropping
    /// the future tells it nothing.
    pub fn cancelled_by(&mut self, cancel: CancellationToken) -> &mut Self {
        self.cancel = cancel;
        self
    }

    /// Changed for Dirac: logs in up to the session, which this returns instead
    /// of giving it to the client. The client is of no use after this.
    ///
    /// `check` gets the client once it is known which homeserver the login is
    /// at, and refuses that with an error before anything is done there.
    ///
    /// A login that fails leaves no session on the homeserver.
    pub async fn into_session<C, F>(self, check: C) -> Result<QrCodeSession, QRCodeLoginError>
    where
        C: FnOnce(Client) -> F,
        F: Future<Output = Result<(), ServerError>>,
    {
        let channel = self.reach_homeserver().await?;
        into_session(self.client, channel, self.registration_data.as_ref(), &self.state, check)
            .await
    }
}

impl IntoFuture for LoginWithGeneratedQrCode {
    type Output = Result<(), QRCodeLoginError>;
    boxed_into_future!();

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            let channel = self.reach_homeserver().await?;

            // Proceed with logging in.
            //
            // -- MSC4108 OAuth 2.0 login remaining steps
            finish_login(&self.client, channel, self.registration_data.as_ref(), self.state).await
        })
    }
}

impl LoginWithGeneratedQrCode {
    pub(crate) fn new(client: &Client, registration_data: Option<&ClientRegistrationData>) -> Self {
        Self {
            client: client.clone(),
            registration_data: registration_data.cloned(),
            state: Default::default(),
            msc_4388: None,
            cancel: CancellationToken::new(),
            code_lifetime: Default::default(),
        }
    }

    /// Establish the secure channel, and make the client one of the homeserver
    /// to log in to.
    async fn reach_homeserver(&self) -> Result<EstablishedSecureChannel, QRCodeLoginError> {
        // Establish and verify the secure channel.
        //
        // -- MSC4108 Secure channel setup all steps
        trace!("Trying to establish the secure channel");

        let mut channel = self.establish_secure_channel().await?;

        trace!("Established the secure channel.");

        // Wait for the other device to send us the m.login.protocols
        // message so that we can discover the homeserver to use for logging
        // in.
        //
        // -- MSC4108 OAuth 2.0 login steps 1 & 2
        let reached = match receive_login_protocols(&mut channel).await {
            Ok(homeserver) => switch_homeserver(&self.client, &self.cancel, homeserver).await,
            Err(error) => Err(error),
        };
        if let Err(error) = reached {
            leave(&mut channel, &error).await;
            return Err(error);
        }

        Ok(channel)
    }

    async fn establish_secure_channel(
        &self,
    ) -> Result<EstablishedSecureChannel, SecureChannelError> {
        // Create a new ephemeral key pair and a rendezvous session to request a
        // login with.
        //
        // -- MSC4108 Secure channel setup steps 1 & 2
        let msc_4388 = match self.msc_4388 {
            Some(msc_4388) => msc_4388,
            None => use_msc_4388_for_generated_qr_code(&self.client).await?,
        };
        let secure_channel =
            unless_cancelled(&self.cancel, SecureChannel::login(&self.client, msc_4388))
                .await?
                .cancelled_by(&self.cancel);

        // Extract the QR code data and emit a progress update so that the
        // caller can present the QR code for scanning by the other device.
        //
        // -- MSC4108 Secure channel setup step 3
        let qr_code_data = secure_channel.qr_code_data().clone();
        trace!("Generated QR code.");
        if let Some(lifetime) = secure_channel.lifetime() {
            let _ = self.code_lifetime.set(lifetime);
        }
        self.state.set(LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrReady(
            qr_code_data,
        )));

        // Wait for the secure channel to connect. The other device now needs to
        // scan the QR code and send us the LoginInitiateMessage which we
        // respond to with the LoginOkMessage.
        //
        // -- MSC4108 step 4 & 5
        let channel = secure_channel.connect().await?;

        // The other device now verifies our message, computes the checkcode and
        // displays it. We emit a progress update to let the caller prompt the
        // user to enter the checkcode and feed it back to us.
        //
        // -- MSC4108 Secure channel setup step 6
        trace!("Waiting for checkcode.");
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.state.set(LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrScanned(
            CheckCodeSender::new(tx),
        )));

        // Retrieve the entered checkcode and verify it to confirm that the
        // channel is actually secure.
        //
        // -- MSC4108 Secure channel setup step 7
        //
        // Changed for Dirac: the rendezvous session ends with a wrong code, so
        // that the other device does not wait for what never comes.
        let session = channel.session();
        let confirmed = unless_cancelled(
            &self.cancel,
            channel.confirm_once_told(async {
                let check_code =
                    rx.await.map_err(|_| SecureChannelError::CannotReceiveCheckCode)?;
                trace!("Received check code.");
                Ok(check_code)
            }),
        )
        .await;
        if confirmed.is_err() {
            session.close().await;
        }
        confirmed
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod test {
    use std::{assert_matches, time::Duration};

    use futures_util::StreamExt;
    use matrix_sdk_base::{
        CancellableIntoFutureExt,
        crypto::types::{
            SecretsBundle,
            qr_login::{Msc4108IntentData, QrCodeIntentData},
        },
    };
    use matrix_sdk_common::executor::spawn;
    use matrix_sdk_test::async_test;
    use serde_json::json;
    use strass::assert_let;
    use url::Url;

    use super::*;
    use crate::{
        authentication::oauth::qrcode::{
            messages::{LoginProtocolType, LoginProtocolsMessage},
            secure_channel::{ChannelVariant, SecureChannel, test::MockedRendezvousServer},
        },
        config::RequestConfig,
        test_utils::{
            client::oauth::mock_client_metadata,
            mocks::{MatrixMockServer, encryption::MockSwitch},
        },
    };

    enum AliceBehaviour {
        HappyPath,
        DeclinedProtocol,
        UnexpectedMessage,
        UnexpectedMessageInsteadOfSecrets,
        RefuseSecrets,
        LetSessionExpire,
        /// Offer no login protocols in the `m.login.protocols` message.
        NoProtocols,
    }

    #[derive(Clone, Copy)]
    enum BobBehaviour {
        HappyPath,
        CancelWhileWaitingForToken,
    }

    /// The possible token responses.
    enum TokenResponse {
        Ok,
        AccessDenied,
        ExpiredToken,
    }

    fn secrets_bundle() -> SecretsBundle {
        let json = json!({
            "cross_signing": {
                "master_key": "rTtSv67XGS6k/rg6/yTG/m573cyFTPFRqluFhQY+hSw",
                "self_signing_key": "4jbPt7jh5D2iyM4U+3IDa+WthgJB87IQN1ATdkau+xk",
                "user_signing_key": "YkFKtkjcsTxF6UAzIIG/l6Nog/G2RigCRfWj3cjNWeM",
            },
        });

        serde_json::from_value(json).expect("We should be able to deserialize a secrets bundle")
    }

    /// Receive the message Bob sends in place of `m.login.success` when he
    /// fails to get a token, and check it.
    ///
    /// Returns `true` if Bob logged in successfully.
    async fn receive_login_outcome(
        channel: &mut EstablishedSecureChannel,
        token_response: TokenResponse,
    ) -> bool {
        let message: QrAuthMessage = channel
            .receive_json()
            .await
            .expect("Alice should be able to receive the login outcome from Bob");

        match token_response {
            TokenResponse::Ok => {
                assert_let!(QrAuthMessage::LoginSuccess = message);
                true
            }
            TokenResponse::AccessDenied => {
                assert_let!(QrAuthMessage::LoginDeclined = message);
                false
            }
            TokenResponse::ExpiredToken => {
                assert_matches!(
                    message,
                    QrAuthMessage::LoginFailure {
                        reason: LoginFailureReason::AuthorizationExpired,
                        homeserver: None
                    }
                );
                false
            }
        }
    }

    /// Check that Bob tells Alice that he received a message he didn't expect.
    async fn receive_unexpected_message_error(channel: &mut EstablishedSecureChannel) {
        let message: QrAuthMessage = channel
            .receive_json()
            .await
            .expect("Alice should receive the `m.login.failure` message from Bob");
        assert_matches!(
            message,
            QrAuthMessage::LoginFailure {
                reason: LoginFailureReason::UnexpectedMessageReceived,
                homeserver: None
            }
        );
    }

    /// This is most of the code that is required to be the other side, the
    /// existing device, of the QR login dance.
    async fn grant_login(
        alice: SecureChannel,
        homeserver: Url,
        check_code_receiver: tokio::sync::oneshot::Receiver<u8>,
        behaviour: AliceBehaviour,
        token_response: TokenResponse,
        msc_4388: bool,
    ) {
        let alice = alice.connect().await.expect("Alice should be able to connect the channel");

        let check_code =
            check_code_receiver.await.expect("We should receive the check code from bob");

        let mut alice =
            alice.confirm(check_code).expect("Alice should be able to confirm the secure channel");

        if msc_4388 {
            // With MSC4388, Alice sends the initial login protocols message
            // first to inform Bob about the available login protocols and the
            // homeserver to use.
            let protocols = match behaviour {
                AliceBehaviour::NoProtocols => vec![],
                _ => vec![LoginProtocolType::DeviceAuthorizationGrant],
            };
            let message = QrAuthMessage::LoginProtocols(LoginProtocolsMessage::Msc4388 {
                protocols,
                base_url: homeserver,
            });
            alice.send_json(message).await.unwrap();
        }

        if matches!(behaviour, AliceBehaviour::NoProtocols) {
            // Bob can't use any of the protocols, so he should tell us and
            // stop.
            let message: QrAuthMessage = alice
                .receive_json()
                .await
                .expect("Alice should receive the `m.login.failure` message from Bob");
            assert_let!(QrAuthMessage::LoginFailure { reason, .. } = message);
            assert_eq!(reason, LoginFailureReason::UnsupportedProtocol);

            return;
        }

        let message = alice
            .receive_json()
            .await
            .expect("Alice should be able to receive the initial message from Bob");

        assert_let!(QrAuthMessage::LoginProtocol { protocol, .. } = message);
        assert_eq!(protocol.protocol(), LoginProtocolType::DeviceAuthorizationGrant);

        let message = match behaviour {
            AliceBehaviour::DeclinedProtocol => QrAuthMessage::LoginFailure {
                reason: LoginFailureReason::UnsupportedProtocol,
                homeserver: None,
            },
            AliceBehaviour::UnexpectedMessage => QrAuthMessage::LoginDeclined,
            _ => QrAuthMessage::LoginProtocolAccepted,
        };

        alice.send_json(message).await.unwrap();

        match behaviour {
            // We declined, so Bob stops without replying.
            AliceBehaviour::DeclinedProtocol => return,
            AliceBehaviour::UnexpectedMessage => {
                receive_unexpected_message_error(&mut alice).await;
                return;
            }
            _ => (),
        }

        if !receive_login_outcome(&mut alice, token_response).await {
            return;
        }

        let message = match behaviour {
            AliceBehaviour::UnexpectedMessageInsteadOfSecrets => QrAuthMessage::LoginDeclined,
            AliceBehaviour::RefuseSecrets => QrAuthMessage::LoginFailure {
                reason: LoginFailureReason::DeviceNotFound,
                homeserver: None,
            },
            _ => QrAuthMessage::LoginSecrets(secrets_bundle()),
        };

        alice.send_json(message).await.unwrap();

        if matches!(behaviour, AliceBehaviour::UnexpectedMessageInsteadOfSecrets) {
            receive_unexpected_message_error(&mut alice).await;
        }
    }

    async fn test_qr_login(msc_4388: bool) {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, msc_4388).await;
        let (sender, receiver) = tokio::sync::oneshot::channel();

        let oauth_server = server.oauth();
        oauth_server.mock_server_metadata().ok().expect(1).named("server_metadata").mount().await;
        oauth_server.mock_registration().ok().expect(1).named("registration").mount().await;
        oauth_server
            .mock_device_authorization()
            .ok()
            .expect(1)
            .named("device_authorization")
            .mount()
            .await;
        oauth_server.mock_token().ok().expect(1).named("token").mount().await;

        server.mock_versions().ok().expect(1..).named("versions").mount().await;
        server.mock_who_am_i().ok().expect(1).named("whoami").mount().await;
        server.mock_upload_keys().ok().expect(1).named("upload_keys").mount().await;
        server.mock_query_keys().ok().expect(1).named("query_keys").mount().await;

        let client = rendezvous_server.unlogged_client().await;
        let alice = SecureChannel::reciprocate(&client, msc_4388)
            .await
            .expect("Alice should be able to create a secure channel.");

        assert_eq!(alice.qr_code_data().intent(), QrCodeIntent::Reciprocate);

        let server_name = if msc_4388 {
            assert_let!(
                QrCodeIntentData::Msc4388 { base_url, .. } = &alice.qr_code_data().intent_data()
            );

            base_url.to_string()
        } else {
            assert_let!(
                QrCodeIntentData::Msc4108 {
                    data: Msc4108IntentData::Reciprocate { server_name },
                    ..
                } = &alice.qr_code_data().intent_data()
            );

            server_name.to_owned()
        };

        let bob = Client::builder()
            .server_name_or_homeserver_url(server_name)
            .request_config(RequestConfig::new().disable_retry())
            .build()
            .await
            .expect("We should be able to build the Client object from the URL in the QR code");

        let qr_code = alice.qr_code_data().clone();

        let oauth = bob.oauth();
        let registration_data = mock_client_metadata().into();
        let login_bob = oauth.login_with_qr_code(Some(&registration_data)).scan(&qr_code);
        let mut updates = login_bob.subscribe_to_progress();

        let updates_task = spawn(async move {
            let mut sender = Some(sender);

            while let Some(update) = updates.next().await {
                match update {
                    LoginProgress::EstablishingSecureChannel(QrProgress { check_code }) => {
                        sender
                            .take()
                            .expect("The establishing secure channel update should be received only once")
                            .send(check_code)
                            .expect("Bob should be able to send the check code to Alice");
                    }
                    LoginProgress::Done => break,
                    _ => (),
                }
            }
        });
        let alice_homeserver = rendezvous_server.homeserver_url.clone();
        let alice_task = spawn(async move {
            grant_login(
                alice,
                alice_homeserver,
                receiver,
                AliceBehaviour::HappyPath,
                TokenResponse::Ok,
                msc_4388,
            )
            .await
        });

        // Wait for all tasks to finish.
        login_bob.await.expect("Bob should be able to login");
        alice_task.await.expect("Alice should have completed it's task successfully");
        updates_task.await.unwrap();

        assert!(bob.encryption().cross_signing_status().await.unwrap().is_complete());
        let own_identity =
            bob.encryption().get_user_identity(bob.user_id().unwrap()).await.unwrap().unwrap();

        assert!(own_identity.is_verified());
    }

    #[async_test]
    async fn test_qr_login_msc_4108() {
        test_qr_login(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_qr_login_msc_4388() {
        test_qr_login(true).await;
    }

    /// With MSC4388, the base URL in the QR code only identifies the
    /// rendezvous server. The homeserver to log in to is the one Alice sends in
    /// the `m.login.protocols` message, so Bob needs to switch to it.
    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_qr_login_with_homeserver_swap_msc_4388() {
        let initial_server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&initial_server, "abcdEFG12345", Duration::MAX, true).await;
        let (sender, receiver) = tokio::sync::oneshot::channel();

        let login_server = MatrixMockServer::new().await;
        let oauth_server = login_server.oauth();
        oauth_server.mock_server_metadata().ok().expect(1).named("server_metadata").mount().await;
        oauth_server.mock_registration().ok().expect(1).named("registration").mount().await;
        oauth_server
            .mock_device_authorization()
            .ok()
            .expect(1)
            .named("device_authorization")
            .mount()
            .await;
        oauth_server.mock_token().ok().expect(1).named("token").mount().await;

        initial_server.mock_versions().ok().named("versions initial server").mount().await;
        initial_server
            .mock_well_known()
            .ok()
            .expect(1)
            .named("well_known-initial-server")
            .mount()
            .await;

        login_server.mock_well_known().ok().expect(1).named("well_known").mount().await;
        login_server.mock_versions().ok().expect(1..).named("versions").mount().await;
        login_server.mock_who_am_i().ok().expect(1).named("whoami").mount().await;
        login_server.mock_upload_keys().ok().expect(1).named("upload_keys").mount().await;
        login_server.mock_query_keys().ok().expect(1).named("query_keys").mount().await;

        // Alice creates the rendezvous session on the initial server.
        let client = rendezvous_server.unlogged_client().await;
        let alice = SecureChannel::reciprocate(&client, true)
            .await
            .expect("Alice should be able to create a secure channel.");

        assert_let!(
            QrCodeIntentData::Msc4388 { base_url, .. } = &alice.qr_code_data().intent_data()
        );
        let initial_server_url: Url = initial_server.server().uri().parse().unwrap();
        assert_eq!(base_url.as_url(), &initial_server_url);

        // Bob builds his client from the URL in the QR code, i.e. the initial
        // server.
        let bob = Client::builder()
            .server_name_or_homeserver_url(base_url.as_str())
            .request_config(RequestConfig::new().disable_retry())
            .build()
            .await
            .expect("We should be able to build the Client object from the URL in the QR code");
        assert_eq!(bob.homeserver(), initial_server_url);

        let login_server_url: Url = login_server.server().uri().parse().unwrap();
        assert_ne!(initial_server_url, login_server_url);

        let qr_code = alice.qr_code_data().clone();

        let oauth = bob.oauth();
        let registration_data = mock_client_metadata().into();
        let login_bob = oauth.login_with_qr_code(Some(&registration_data)).scan(&qr_code);
        let mut updates = login_bob.subscribe_to_progress();

        let updates_task = spawn(async move {
            let mut sender = Some(sender);

            while let Some(update) = updates.next().await {
                match update {
                    LoginProgress::EstablishingSecureChannel(QrProgress { check_code }) => {
                        sender
                            .take()
                            .expect("The establishing secure channel update should be received only once")
                            .send(check_code)
                            .expect("Bob should be able to send the check code to Alice");
                    }
                    LoginProgress::Done => break,
                    _ => (),
                }
            }
        });

        // Alice tells Bob to log in to the login server, not the server
        // hosting the rendezvous session.
        let alice_homeserver = login_server_url.clone();
        let alice_task = spawn(async move {
            grant_login(
                alice,
                alice_homeserver,
                receiver,
                AliceBehaviour::HappyPath,
                TokenResponse::Ok,
                true,
            )
            .await
        });

        // Wait for all tasks to finish.
        login_bob.await.expect("Bob should be able to login");
        alice_task.await.expect("Alice should have completed it's task successfully");
        updates_task.await.unwrap();

        assert!(bob.encryption().cross_signing_status().await.unwrap().is_complete());
        let own_identity =
            bob.encryption().get_user_identity(bob.user_id().unwrap()).await.unwrap().unwrap();

        assert!(own_identity.is_verified());

        // After login, Bob should have switched to the login server.
        assert_eq!(bob.homeserver(), login_server_url);
    }

    async fn grant_login_with_generated_qr(
        alice: &Client,
        qr_receiver: tokio::sync::oneshot::Receiver<QrCodeData>,
        cctx_receiver: tokio::sync::oneshot::Receiver<CheckCodeSender>,
        behaviour: AliceBehaviour,
        token_response: TokenResponse,
    ) {
        let qr_code_data = qr_receiver.await.expect("Alice should receive the QR code");

        let mut channel = EstablishedSecureChannel::from_qr_code(
            alice.inner.http_client.raw(),
            &qr_code_data,
            QrCodeIntent::Reciprocate,
        )
        .await
        .expect("Alice should be able to establish the secure channel");

        trace!("Established the secure channel.");

        // The other side isn't yet sure that it's talking to the right device,
        // show a check code so they can confirm.
        let check_code = channel.check_code();

        let check_code_sender =
            cctx_receiver.await.expect("Alice should receive the CheckCodeSender");

        check_code_sender
            .send(check_code)
            .await
            .expect("Alice should be able to send the check code to Bob");

        // Alice sends m.login.protocols message
        let protocols = match behaviour {
            AliceBehaviour::NoProtocols => vec![],
            _ => vec![LoginProtocolType::DeviceAuthorizationGrant],
        };
        let message = match channel.channel_variant() {
            ChannelVariant::Msc4108 => {
                QrAuthMessage::LoginProtocols(LoginProtocolsMessage::Msc4108 {
                    protocols,
                    homeserver: alice.homeserver(),
                })
            }
            #[cfg(feature = "unstable-msc4388")]
            ChannelVariant::Msc4388 => {
                QrAuthMessage::LoginProtocols(LoginProtocolsMessage::Msc4388 {
                    protocols,
                    base_url: alice.homeserver(),
                })
            }
        };

        channel
            .send_json(message)
            .await
            .expect("Alice should be able to send the `m.login.protocols` message to Bob");

        if matches!(behaviour, AliceBehaviour::NoProtocols) {
            // Bob can't use any of the protocols, so he should tell us and
            // stop.
            let message: QrAuthMessage = channel
                .receive_json()
                .await
                .expect("Alice should receive the `m.login.failure` message from Bob");
            assert_let!(QrAuthMessage::LoginFailure { reason, .. } = message);
            assert_eq!(reason, LoginFailureReason::UnsupportedProtocol);

            return;
        }

        // Alice receives m.login.protocol message
        let message: QrAuthMessage = channel
            .receive_json()
            .await
            .expect("Alice should be able to receive the `m.login.protocol` message from Bob");
        assert_let!(QrAuthMessage::LoginProtocol { protocol, .. } = message);
        assert_eq!(protocol.protocol(), LoginProtocolType::DeviceAuthorizationGrant);

        // Alice sends m.login.protocol_accepted message
        let message = match behaviour {
            AliceBehaviour::DeclinedProtocol => QrAuthMessage::LoginFailure {
                reason: LoginFailureReason::UnsupportedProtocol,
                homeserver: None,
            },
            AliceBehaviour::UnexpectedMessage => QrAuthMessage::LoginDeclined,
            _ => QrAuthMessage::LoginProtocolAccepted,
        };
        channel
            .send_json(message)
            .await
            .expect("Alice should be able to send the `m.login.protocol_accepted` message to Bob");

        match behaviour {
            // We declined, so Bob stops without replying.
            AliceBehaviour::DeclinedProtocol => return,
            AliceBehaviour::UnexpectedMessage => {
                receive_unexpected_message_error(&mut channel).await;
                return;
            }
            _ => (),
        }

        if !receive_login_outcome(&mut channel, token_response).await {
            return;
        }

        // Alice sends m.login.secrets message
        let message = match behaviour {
            AliceBehaviour::UnexpectedMessageInsteadOfSecrets => QrAuthMessage::LoginDeclined,
            AliceBehaviour::RefuseSecrets => QrAuthMessage::LoginFailure {
                reason: LoginFailureReason::DeviceNotFound,
                homeserver: None,
            },
            _ => QrAuthMessage::LoginSecrets(secrets_bundle()),
        };
        channel
            .send_json(message)
            .await
            .expect("Alice should be able to send the `m.login.secrets` message to Bob");

        if matches!(behaviour, AliceBehaviour::UnexpectedMessageInsteadOfSecrets) {
            receive_unexpected_message_error(&mut channel).await;
        }
    }

    async fn test_generated_qr_login(msc_4388: bool) {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, msc_4388).await;
        let (qr_sender, qr_receiver) = tokio::sync::oneshot::channel();
        let (cctx_sender, cctx_receiver) = tokio::sync::oneshot::channel();

        let oauth_server = server.oauth();
        oauth_server.mock_server_metadata().ok().expect(1).named("server_metadata").mount().await;
        oauth_server.mock_registration().ok().expect(1).named("registration").mount().await;
        oauth_server
            .mock_device_authorization()
            .ok()
            .expect(1)
            .named("device_authorization")
            .mount()
            .await;
        oauth_server.mock_token().ok().expect(1).named("token").mount().await;

        server.mock_versions().ok().expect(1..).named("versions").mount().await;
        server.mock_who_am_i().ok().expect(1).named("whoami").mount().await;
        server.mock_upload_keys().ok().expect(1).named("upload_keys").mount().await;
        server.mock_query_keys().ok().expect(1).named("query_keys").mount().await;

        let homeserver_url = rendezvous_server.homeserver_url.clone();

        // Create Alice, the existing client, as a logged-in client. They will
        // scan the QR code generated by Bob.
        let alice = server.client_builder().logged_in_with_oauth().build().await;
        assert!(alice.session_meta().is_some(), "Alice should be logged in");

        // Create Bob, the new client. They will generate the QR code.
        let bob = Client::builder()
            .server_name_or_homeserver_url(&homeserver_url)
            .request_config(RequestConfig::new().disable_retry())
            .build()
            .await
            .expect("Should be able to create a client for Bob");

        let secure_channel = SecureChannel::login(&bob, msc_4388)
            .await
            .expect("Bob should be able to create a secure channel");

        assert_eq!(secure_channel.qr_code_data().intent(), QrCodeIntent::Login);

        if msc_4388 {
            assert_matches!(
                secure_channel.qr_code_data().intent_data(),
                QrCodeIntentData::Msc4388 { .. }
            );
        } else {
            assert_matches!(
                secure_channel.qr_code_data().intent_data(),
                QrCodeIntentData::Msc4108 { data: Msc4108IntentData::Login, .. }
            );
        }

        let registration_data = mock_client_metadata().into();
        let bob_oauth = bob.oauth();
        let bob_login = bob_oauth.login_with_qr_code(Some(&registration_data)).generate();

        let mut bob_updates = bob_login.subscribe_to_progress();

        let updates_task = spawn(async move {
            let mut qr_sender = Some(qr_sender);
            let mut cctx_sender = Some(cctx_sender);

            while let Some(update) = bob_updates.next().await {
                match update {
                    LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrReady(qr)) => {
                        qr_sender
                            .take()
                            .expect("The establishing secure channel update with a qr code should be received only once")
                            .send(qr)
                            .expect("Bob should be able to send the qr code code to Alice");
                    }
                    LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrScanned(
                        cctx,
                    )) => {
                        cctx_sender
                            .take()
                            .expect("The establishing secure channel update with a CheckCodeSender should be received only once")
                            .send(cctx)
                            .expect("Bob should be able to send the qr code code to Alice");
                    }
                    LoginProgress::Done => break,
                    _ => (),
                }
            }
        });

        let alice_task = spawn(async move {
            grant_login_with_generated_qr(
                &alice,
                qr_receiver,
                cctx_receiver,
                AliceBehaviour::HappyPath,
                TokenResponse::Ok,
            )
            .await
        });

        // Wait for all tasks to finish.
        bob_login.await.expect("Bob should be able to login");
        alice_task.await.expect("Alice should have completed it's task successfully");
        updates_task.await.unwrap();

        assert!(bob.encryption().cross_signing_status().await.unwrap().is_complete());
        let own_identity =
            bob.encryption().get_user_identity(bob.user_id().unwrap()).await.unwrap().unwrap();

        assert!(own_identity.is_verified());
    }

    #[async_test]
    async fn test_generated_qr_login_msc_4108() {
        test_generated_qr_login(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_generated_qr_login_msc_4388() {
        test_generated_qr_login(true).await;
    }

    async fn test_generated_qr_login_with_homeserver_swap(msc_4388: bool) {
        let initial_server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&initial_server, "abcdEFG12345", Duration::MAX, msc_4388)
                .await;
        let (qr_sender, qr_receiver) = tokio::sync::oneshot::channel();
        let (cctx_sender, cctx_receiver) = tokio::sync::oneshot::channel();

        let login_server = MatrixMockServer::new().await;
        let oauth_server = login_server.oauth();
        oauth_server.mock_server_metadata().ok().expect(1).named("server_metadata").mount().await;
        oauth_server.mock_registration().ok().expect(1).named("registration").mount().await;
        oauth_server
            .mock_device_authorization()
            .ok()
            .expect(1)
            .named("device_authorization")
            .mount()
            .await;
        oauth_server.mock_token().ok().expect(1).named("token").mount().await;

        initial_server.mock_versions().ok().named("versions initial server").mount().await;
        initial_server
            .mock_well_known()
            .ok()
            .expect(1)
            .named("well_known-initial-server")
            .mount()
            .await;

        login_server.mock_well_known().ok().expect(1).named("well_known").mount().await;
        login_server.mock_versions().ok().expect(1..).named("versions").mount().await;
        login_server.mock_who_am_i().ok().expect(1).named("whoami").mount().await;
        login_server.mock_upload_keys().ok().expect(1).named("upload_keys").mount().await;
        login_server.mock_query_keys().ok().expect(1).named("query_keys").mount().await;

        let rendezvous_homeserver_url = rendezvous_server.homeserver_url.clone();

        // Create Alice, the existing client, as a logged-in client. They will
        // scan the QR code generated by Bob.
        let alice = login_server.client_builder().logged_in_with_oauth().build().await;
        assert!(alice.session_meta().is_some(), "Alice should be logged in");

        // Create Bob, the new client. They will generate the QR code.
        let bob = Client::builder()
            .server_name_or_homeserver_url(&rendezvous_homeserver_url)
            .request_config(RequestConfig::new().disable_retry())
            .build()
            .await
            .expect("Should be able to create a client for Bob");

        let secure_channel = SecureChannel::login(&bob, msc_4388)
            .await
            .expect("Bob should be able to create a secure channel");

        assert_eq!(secure_channel.qr_code_data().intent(), QrCodeIntent::Login);

        if msc_4388 {
            assert_matches!(
                secure_channel.qr_code_data().intent_data(),
                QrCodeIntentData::Msc4388 { .. }
            );
        } else {
            assert_matches!(
                secure_channel.qr_code_data().intent_data(),
                QrCodeIntentData::Msc4108 { data: Msc4108IntentData::Login, .. }
            );
        }

        // Alice and Bob should have different homeservers configured at the
        // start.
        let initial_server_url = initial_server.server().uri().parse().unwrap();
        assert_eq!(bob.homeserver(), initial_server_url);
        let login_server_url = login_server.server().uri().parse().unwrap();
        assert_eq!(alice.homeserver(), login_server_url);
        assert_ne!(rendezvous_homeserver_url, login_server_url);

        let registration_data = mock_client_metadata().into();
        let bob_oauth = bob.oauth();
        let bob_login = bob_oauth.login_with_qr_code(Some(&registration_data)).generate();

        let mut bob_updates = bob_login.subscribe_to_progress();

        let updates_task = spawn(async move {
            let mut qr_sender = Some(qr_sender);
            let mut cctx_sender = Some(cctx_sender);

            while let Some(update) = bob_updates.next().await {
                match update {
                    LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrReady(qr)) => {
                        qr_sender
                            .take()
                            .expect("The establishing secure channel update with a qr code should be received only once")
                            .send(qr)
                            .expect("Bob should be able to send the qr code code to Alice");
                    }
                    LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrScanned(
                        cctx,
                    )) => {
                        cctx_sender
                            .take()
                            .expect("The establishing secure channel update with a CheckCodeSender should be received only once")
                            .send(cctx)
                            .expect("Bob should be able to send the qr code code to Alice");
                    }
                    LoginProgress::Done => break,
                    _ => (),
                }
            }
        });

        let alice_task = spawn(async move {
            grant_login_with_generated_qr(
                &alice,
                qr_receiver,
                cctx_receiver,
                AliceBehaviour::HappyPath,
                TokenResponse::Ok,
            )
            .await
        });

        // Wait for all tasks to finish.
        bob_login.await.expect("Bob should be able to login");
        alice_task.await.expect("Alice should have completed it's task successfully");
        updates_task.await.unwrap();

        assert!(bob.encryption().cross_signing_status().await.unwrap().is_complete());
        let own_identity =
            bob.encryption().get_user_identity(bob.user_id().unwrap()).await.unwrap().unwrap();

        assert!(own_identity.is_verified());

        // After login, Bob should have switched to the new homeserver.
        assert_eq!(bob.homeserver(), login_server_url);
    }

    #[async_test]
    async fn test_generated_qr_login_with_homeserver_swap_msc_4108() {
        test_generated_qr_login_with_homeserver_swap(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_generated_qr_login_with_homeserver_swap_msc_4388() {
        test_generated_qr_login_with_homeserver_swap(true).await;
    }

    async fn test_failure(
        token_response: TokenResponse,
        alice_behaviour: AliceBehaviour,
        bob_behavior: BobBehaviour,
        msc_4388: bool,
    ) -> Option<Result<(), QRCodeLoginError>> {
        let server = MatrixMockServer::new().await;
        let expiration = match alice_behaviour {
            AliceBehaviour::LetSessionExpire => Duration::from_secs(2),
            _ => Duration::MAX,
        };
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", expiration, msc_4388).await;
        let (sender, receiver) = tokio::sync::oneshot::channel();

        let oauth_server = server.oauth();
        let expected_calls = match alice_behaviour {
            AliceBehaviour::LetSessionExpire | AliceBehaviour::NoProtocols => 0,
            _ => 1,
        };
        oauth_server
            .mock_server_metadata()
            .ok()
            .expect(expected_calls)
            .named("server_metadata")
            .mount()
            .await;
        oauth_server
            .mock_registration()
            .ok()
            .expect(expected_calls)
            .named("registration")
            .mount()
            .await;
        oauth_server
            .mock_device_authorization()
            .ok()
            .expect(expected_calls)
            .named("device_authorization")
            .mount()
            .await;

        let token_mock = oauth_server.mock_token();
        let token_mock = match token_response {
            TokenResponse::Ok => token_mock.ok(),
            TokenResponse::AccessDenied => token_mock.access_denied(),
            TokenResponse::ExpiredToken => token_mock.expired_token(),
        };
        token_mock.named("token").mount().await;

        server.mock_versions().ok().named("versions").mount().await;
        server.mock_who_am_i().ok().named("whoami").mount().await;

        let client = rendezvous_server.unlogged_client().await;
        let alice = SecureChannel::reciprocate(&client, msc_4388)
            .await
            .expect("Alice should be able to create a secure channel.");

        assert_eq!(alice.qr_code_data().intent(), QrCodeIntent::Reciprocate);

        let server_name = if msc_4388 {
            assert_let!(
                QrCodeIntentData::Msc4388 { base_url, .. } = &alice.qr_code_data().intent_data()
            );

            base_url.to_string()
        } else {
            assert_let!(
                QrCodeIntentData::Msc4108 {
                    data: Msc4108IntentData::Reciprocate { server_name },
                    ..
                } = &alice.qr_code_data().intent_data()
            );

            server_name.to_owned()
        };

        assert_eq!(alice.qr_code_data().intent(), QrCodeIntent::Reciprocate);

        let bob = Client::builder()
            .server_name_or_homeserver_url(server_name)
            .request_config(RequestConfig::new().disable_retry())
            .build()
            .await
            .expect("We should be able to build the Client object from the URL in the QR code");

        let qr_code = alice.qr_code_data().clone();

        let oauth = bob.oauth();
        let registration_data = mock_client_metadata().into();
        let login_bob = oauth.login_with_qr_code(Some(&registration_data)).scan(&qr_code);
        let mut updates = login_bob.subscribe_to_progress();

        let login_bob = login_bob.cancellable();
        let cancel = login_bob.cancellation_token();

        let _updates_task = spawn(async move {
            let mut sender = Some(sender);

            while let Some(update) = updates.next().await {
                match update {
                    LoginProgress::EstablishingSecureChannel(QrProgress { check_code }) => {
                        sender
                            .take()
                            .expect("The establishing secure channel update should be received only once")
                            .send(check_code)
                            .expect("Bob should be able to send the check code to Alice");
                    }
                    LoginProgress::WaitingForToken { .. } => {
                        if let BobBehaviour::CancelWhileWaitingForToken = bob_behavior {
                            cancel.cancel();
                        }
                    }
                    LoginProgress::Done => break,
                    _ => (),
                }
            }
        });

        let alice_homeserver = rendezvous_server.homeserver_url.clone();
        let alice_task =
            (!matches!(alice_behaviour, AliceBehaviour::LetSessionExpire)).then(|| {
                spawn(async move {
                    grant_login(
                        alice,
                        alice_homeserver,
                        receiver,
                        alice_behaviour,
                        token_response,
                        msc_4388,
                    )
                    .await
                })
            });

        let result = login_bob.await;

        if let Some(alice_task) = alice_task {
            if matches!(bob_behavior, BobBehaviour::CancelWhileWaitingForToken) {
                alice_task.abort();
            } else {
                alice_task.await.expect("Alice should have completed her task successfully");
            }
        }

        result
    }

    async fn test_generated_failure(
        token_response: TokenResponse,
        alice_behaviour: AliceBehaviour,
        bob_behavior: BobBehaviour,
        msc_4388: bool,
    ) -> Option<Result<(), QRCodeLoginError>> {
        let server = MatrixMockServer::new().await;
        let expiration = match alice_behaviour {
            AliceBehaviour::LetSessionExpire => Duration::from_secs(2),
            _ => Duration::MAX,
        };
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", expiration, msc_4388).await;

        let (qr_sender, qr_receiver) = tokio::sync::oneshot::channel();
        let (cctx_sender, cctx_receiver) = tokio::sync::oneshot::channel();

        let oauth_server = server.oauth();
        let expected_calls = match alice_behaviour {
            AliceBehaviour::LetSessionExpire | AliceBehaviour::NoProtocols => 0,
            _ => 1,
        };
        oauth_server
            .mock_server_metadata()
            .ok()
            .expect(expected_calls)
            .named("server_metadata")
            .mount()
            .await;
        oauth_server
            .mock_registration()
            .ok()
            .expect(expected_calls)
            .named("registration")
            .mount()
            .await;
        oauth_server
            .mock_device_authorization()
            .ok()
            .expect(expected_calls)
            .named("device_authorization")
            .mount()
            .await;

        let token_mock = oauth_server.mock_token();
        let token_mock = match token_response {
            TokenResponse::Ok => token_mock.ok(),
            TokenResponse::AccessDenied => token_mock.access_denied(),
            TokenResponse::ExpiredToken => token_mock.expired_token(),
        };
        token_mock.named("token").mount().await;

        server.mock_versions().ok().named("versions").mount().await;
        server.mock_who_am_i().ok().named("whoami").mount().await;

        let homeserver_url = rendezvous_server.homeserver_url.clone();

        // Create Alice, the existing client, as a logged-in client. They will
        // scan the QR code generated by Bob.
        let alice = server.client_builder().logged_in_with_oauth().build().await;
        assert!(alice.session_meta().is_some(), "Alice should be logged in");

        // Create Bob, the new client. They will generate the QR code.
        let bob = Client::builder()
            .server_name_or_homeserver_url(&homeserver_url)
            .request_config(RequestConfig::new().disable_retry())
            .build()
            .await
            .expect("Should be able to create a client for Bob");

        let secure_channel = SecureChannel::login(&bob, msc_4388)
            .await
            .expect("Bob should be able to create a secure channel");

        assert_eq!(secure_channel.qr_code_data().intent(), QrCodeIntent::Login);

        if msc_4388 {
            assert_matches!(
                secure_channel.qr_code_data().intent_data(),
                QrCodeIntentData::Msc4388 { .. }
            );
        } else {
            assert_matches!(
                secure_channel.qr_code_data().intent_data(),
                QrCodeIntentData::Msc4108 { data: Msc4108IntentData::Login, .. }
            );
        }

        let registration_data = mock_client_metadata().into();
        let bob_oauth = bob.oauth();
        let bob_login = bob_oauth.login_with_qr_code(Some(&registration_data)).generate();

        let mut bob_updates = bob_login.subscribe_to_progress();

        let bob_login = bob_login.cancellable();
        let cancel = bob_login.cancellation_token();

        let _updates_task = spawn(async move {
            let mut qr_sender = Some(qr_sender);
            let mut cctx_sender = Some(cctx_sender);

            while let Some(update) = bob_updates.next().await {
                match update {
                    LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrReady(qr)) => {
                        qr_sender
                            .take()
                            .expect("The establishing secure channel update with a qr code should be received only once")
                            .send(qr)
                            .expect("Bob should be able to send the qr code code to Alice");
                    }
                    LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrScanned(
                        cctx,
                    )) => {
                        cctx_sender
                            .take()
                            .expect("The establishing secure channel update with a CheckCodeSender should be received only once")
                            .send(cctx)
                            .expect("Bob should be able to send the qr code code to Alice");
                    }
                    LoginProgress::WaitingForToken { .. } => {
                        if let BobBehaviour::CancelWhileWaitingForToken = bob_behavior {
                            cancel.cancel();
                        }
                    }
                    LoginProgress::Done => break,
                    _ => (),
                }
            }
        });

        let alice_task =
            (!matches!(alice_behaviour, AliceBehaviour::LetSessionExpire)).then(|| {
                spawn(async move {
                    grant_login_with_generated_qr(
                        &alice,
                        qr_receiver,
                        cctx_receiver,
                        alice_behaviour,
                        token_response,
                    )
                    .await
                })
            });

        let result = bob_login.await;

        if let Some(alice_task) = alice_task {
            if matches!(bob_behavior, BobBehaviour::CancelWhileWaitingForToken) {
                alice_task.abort();
            } else {
                alice_task.await.expect("Alice should have completed her task successfully");
            }
        }

        result
    }

    async fn test_qr_login_refused_access_token(msc_4388: bool) {
        let result = test_failure(
            TokenResponse::AccessDenied,
            AliceBehaviour::HappyPath,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::OAuth(e))) = result);
        assert_eq!(
            e.as_request_token_error(),
            Some(&DeviceCodeErrorResponseType::AccessDenied),
            "The server should have told us that access has been denied."
        );
    }

    #[async_test]
    async fn test_qr_login_refused_access_token_msc_4108() {
        test_qr_login_refused_access_token(false).await
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_qr_login_refused_access_token_msc_4388() {
        test_qr_login_refused_access_token(true).await
    }

    async fn test_generated_qr_login_refused_access_token(msc_4388: bool) {
        let result = test_generated_failure(
            TokenResponse::AccessDenied,
            AliceBehaviour::HappyPath,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::OAuth(e))) = result);
        assert_eq!(
            e.as_request_token_error(),
            Some(&DeviceCodeErrorResponseType::AccessDenied),
            "The server should have told us that access has been denied."
        );
    }

    #[async_test]
    async fn test_generated_qr_login_refused_access_token_msc_4108() {
        test_generated_qr_login_refused_access_token(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_generated_qr_login_refused_access_token_msc_4388() {
        test_generated_qr_login_refused_access_token(true).await;
    }

    async fn test_qr_login_expired_token(msc_4388: bool) {
        let result = test_failure(
            TokenResponse::ExpiredToken,
            AliceBehaviour::HappyPath,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::OAuth(e))) = result);
        assert_eq!(
            e.as_request_token_error(),
            Some(&DeviceCodeErrorResponseType::ExpiredToken),
            "The server should have told us that access has been denied."
        );
    }

    #[async_test]
    async fn test_qr_login_expired_token_msc_4108() {
        test_qr_login_expired_token(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_qr_login_expired_token_msc_4388() {
        test_qr_login_expired_token(true).await;
    }

    async fn test_generated_qr_login_expired_token(msc_4388: bool) {
        let result = test_generated_failure(
            TokenResponse::ExpiredToken,
            AliceBehaviour::HappyPath,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::OAuth(e))) = result);
        assert_eq!(
            e.as_request_token_error(),
            Some(&DeviceCodeErrorResponseType::ExpiredToken),
            "The server should have told us that access has been denied."
        );
    }

    #[async_test]
    async fn test_generated_qr_login_expired_token_msc_4108() {
        test_generated_qr_login_expired_token(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_generated_qr_login_expired_token_msc_4388() {
        test_generated_qr_login_expired_token(true).await;
    }

    async fn test_qr_login_declined_protocol(msc_4388: bool) {
        let result = test_failure(
            TokenResponse::Ok,
            AliceBehaviour::DeclinedProtocol,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::LoginFailure { reason, .. })) = result);
        assert_eq!(
            reason,
            LoginFailureReason::UnsupportedProtocol,
            "Alice should have told us that the protocol is unsupported."
        );
    }

    #[async_test]
    async fn test_qr_login_declined_protocol_msc_4108() {
        test_qr_login_declined_protocol(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_qr_login_declined_protocol_msc_4388() {
        test_qr_login_declined_protocol(true).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_qr_login_no_protocols_msc_4388() {
        let result = test_failure(
            TokenResponse::Ok,
            AliceBehaviour::NoProtocols,
            BobBehaviour::HappyPath,
            true,
        )
        .await;

        assert_matches!(
            result,
            Some(Err(QRCodeLoginError::LoginFailure {
                reason: LoginFailureReason::UnsupportedProtocol,
                homeserver: None
            }))
        );
    }

    async fn test_generated_qr_login_no_protocols(msc_4388: bool) {
        let result = test_generated_failure(
            TokenResponse::Ok,
            AliceBehaviour::NoProtocols,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_matches!(
            result,
            Some(Err(QRCodeLoginError::LoginFailure {
                reason: LoginFailureReason::UnsupportedProtocol,
                homeserver: None
            }))
        );
    }

    #[async_test]
    async fn test_generated_qr_login_no_protocols_msc_4108() {
        test_generated_qr_login_no_protocols(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_generated_qr_login_no_protocols_msc_4388() {
        test_generated_qr_login_no_protocols(true).await;
    }

    async fn test_generated_qr_login_declined_protocol(msc_4388: bool) {
        let result = test_generated_failure(
            TokenResponse::Ok,
            AliceBehaviour::DeclinedProtocol,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::LoginFailure { reason, .. })) = result);
        assert_eq!(
            reason,
            LoginFailureReason::UnsupportedProtocol,
            "Alice should have told us that the protocol is unsupported."
        );
    }

    #[async_test]
    async fn test_generated_qr_login_declined_protocol_msc_4108() {
        test_generated_qr_login_declined_protocol(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_generated_qr_login_declined_protocol_msc_4388() {
        test_generated_qr_login_declined_protocol(true).await;
    }

    async fn test_qr_login_unexpected_message(msc_4388: bool) {
        let result = test_failure(
            TokenResponse::Ok,
            AliceBehaviour::UnexpectedMessage,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::UnexpectedMessage { expected, .. })) = result);
        assert_eq!(expected, "m.login.protocol_accepted");
    }

    #[async_test]
    async fn test_qr_login_unexpected_message_msc_4108() {
        test_qr_login_unexpected_message(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_qr_login_unexpected_message_msc_4388() {
        test_qr_login_unexpected_message(true).await;
    }

    async fn test_generated_qr_login_unexpected_message(msc_4388: bool) {
        let result = test_generated_failure(
            TokenResponse::Ok,
            AliceBehaviour::UnexpectedMessage,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::UnexpectedMessage { expected, .. })) = result);
        assert_eq!(expected, "m.login.protocol_accepted");
    }

    #[async_test]
    async fn test_generated_qr_login_unexpected_message_msc_4108() {
        test_generated_qr_login_unexpected_message(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_generated_qr_login_unexpected_message_msc_4388() {
        test_generated_qr_login_unexpected_message(true).await;
    }

    async fn test_qr_login_unexpected_message_instead_of_secrets(msc_4388: bool) {
        let result = test_failure(
            TokenResponse::Ok,
            AliceBehaviour::UnexpectedMessageInsteadOfSecrets,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::UnexpectedMessage { expected, .. })) = result);
        assert_eq!(expected, "m.login.secrets");
    }

    #[async_test]
    async fn test_qr_login_unexpected_message_instead_of_secrets_msc_4108() {
        test_qr_login_unexpected_message_instead_of_secrets(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_qr_login_unexpected_message_instead_of_secrets_msc_4388() {
        test_qr_login_unexpected_message_instead_of_secrets(true).await;
    }

    async fn test_generated_qr_login_unexpected_message_instead_of_secrets(msc_4388: bool) {
        let result = test_generated_failure(
            TokenResponse::Ok,
            AliceBehaviour::UnexpectedMessageInsteadOfSecrets,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::UnexpectedMessage { expected, .. })) = result);
        assert_eq!(expected, "m.login.secrets");
    }

    #[async_test]
    async fn test_generated_qr_login_unexpected_message_instead_of_secrets_msc_4108() {
        test_generated_qr_login_unexpected_message_instead_of_secrets(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_generated_qr_login_unexpected_message_instead_of_secrets_msc_4388() {
        test_generated_qr_login_unexpected_message_instead_of_secrets(true).await;
    }

    async fn test_qr_login_refuse_secrets(msc_4388: bool) {
        let result = test_failure(
            TokenResponse::Ok,
            AliceBehaviour::RefuseSecrets,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::LoginFailure { reason, .. })) = result);
        assert_eq!(reason, LoginFailureReason::DeviceNotFound);
    }

    #[async_test]
    async fn test_qr_login_refuse_secrets_msc_4108() {
        test_qr_login_refuse_secrets(false).await
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_qr_login_refuse_secrets_msc_4388() {
        test_qr_login_refuse_secrets(true).await
    }

    async fn test_generated_qr_login_refuse_secrets(msc_4388: bool) {
        let result = test_generated_failure(
            TokenResponse::Ok,
            AliceBehaviour::RefuseSecrets,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_let!(Some(Err(QRCodeLoginError::LoginFailure { reason, .. })) = result);
        assert_eq!(reason, LoginFailureReason::DeviceNotFound);
    }

    #[async_test]
    async fn test_generated_qr_login_refuse_secrets_msc_4108() {
        test_generated_qr_login_refuse_secrets(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_generated_qr_login_refuse_secrets_msc_4388() {
        test_generated_qr_login_refuse_secrets(true).await;
    }

    async fn test_qr_login_session_expired(msc_4388: bool) {
        let result = test_failure(
            TokenResponse::Ok,
            AliceBehaviour::LetSessionExpire,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_matches!(result, Some(Err(QRCodeLoginError::NotFound)));
    }

    #[async_test]
    async fn test_qr_login_session_expired_msc_4108() {
        test_qr_login_session_expired(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_qr_login_session_expired_msc_4388() {
        test_qr_login_session_expired(true).await;
    }

    async fn test_generated_qr_login_session_expired(msc_4388: bool) {
        let result = test_generated_failure(
            TokenResponse::Ok,
            AliceBehaviour::LetSessionExpire,
            BobBehaviour::HappyPath,
            msc_4388,
        )
        .await;

        assert_matches!(result, Some(Err(QRCodeLoginError::NotFound)));
    }

    #[async_test]
    async fn test_generated_qr_login_session_expired_msc_4108() {
        test_generated_qr_login_session_expired(false).await;
    }

    #[async_test]
    #[cfg(feature = "unstable-msc4388")]
    async fn test_generated_qr_login_session_expired_msc_4388() {
        test_generated_qr_login_session_expired(true).await;
    }

    #[async_test]
    async fn test_qr_login_cancelled() {
        let result = test_failure(
            TokenResponse::Ok,
            AliceBehaviour::UnexpectedMessageInsteadOfSecrets,
            BobBehaviour::CancelWhileWaitingForToken,
            false,
        )
        .await;

        assert_matches!(result, None);
    }

    #[async_test]
    async fn test_generated_qr_login_cancelled() {
        let result = test_generated_failure(
            TokenResponse::Ok,
            AliceBehaviour::UnexpectedMessageInsteadOfSecrets,
            BobBehaviour::CancelWhileWaitingForToken,
            false,
        )
        .await;

        assert_matches!(result, None);
    }

    #[async_test]
    async fn test_device_authorization_endpoint_missing() {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, false).await;
        let (sender, receiver) = tokio::sync::oneshot::channel();

        let oauth_server = server.oauth();
        oauth_server
            .mock_server_metadata()
            .ok_without_device_authorization()
            .expect(1)
            .named("server_metadata")
            .mount()
            .await;
        oauth_server.mock_registration().ok().expect(1).named("registration").mount().await;

        server.mock_versions().ok().named("versions").mount().await;
        server.mock_who_am_i().ok().named("whoami").mount().await;

        let client = rendezvous_server.unlogged_client().await;
        let alice = SecureChannel::reciprocate(&client, false)
            .await
            .expect("Alice should be able to create a secure channel.");

        assert_let!(
            QrCodeIntentData::Msc4108 {
                data: Msc4108IntentData::Reciprocate { server_name },
                ..
            } = &alice.qr_code_data().intent_data()
        );

        let bob = Client::builder()
            .server_name_or_homeserver_url(server_name)
            .request_config(RequestConfig::new().disable_retry())
            .build()
            .await
            .expect("We should be able to build the Client object from the URL in the QR code");

        let qr_code = alice.qr_code_data().clone();

        let oauth = bob.oauth();
        let registration_data = mock_client_metadata().into();
        let login_bob = oauth.login_with_qr_code(Some(&registration_data)).scan(&qr_code);
        let mut updates = login_bob.subscribe_to_progress();

        let _updates_task = spawn(async move {
            let mut sender = Some(sender);

            while let Some(update) = updates.next().await {
                match update {
                    LoginProgress::EstablishingSecureChannel(QrProgress { check_code }) => {
                        sender
                                .take()
                                .expect("The establishing secure channel update should be received only once")
                                .send(check_code)
                                .expect("Bob should be able to send the check code to Alice");
                    }
                    LoginProgress::Done => break,
                    _ => (),
                }
            }
        });
        let alice_homeserver = rendezvous_server.homeserver_url.clone();
        let _alice_task = spawn(async move {
            grant_login(
                alice,
                alice_homeserver,
                receiver,
                AliceBehaviour::HappyPath,
                TokenResponse::Ok,
                false,
            )
            .await
        });
        let error = login_bob.await.unwrap_err();

        assert_matches!(
            error,
            QRCodeLoginError::OAuth(DeviceAuthorizationOAuthError::NoDeviceAuthorizationEndpoint)
        );
    }

    /// Changed for Dirac: a server to log in to with a QR code, and the two
    /// ends of the channel: this device's, about to become a session, and the
    /// other device's.
    async fn other_device(
        server: &MatrixMockServer,
        rendezvous_server: &MockedRendezvousServer,
        cancel: &CancellationToken,
        check: Result<(), &'static str>,
    ) -> (
        matrix_sdk_common::executor::JoinHandle<Result<QrCodeSession, QRCodeLoginError>>,
        EstablishedSecureChannel,
        Client,
    ) {
        let oauth_server = server.oauth();
        oauth_server.mock_server_metadata().ok().mount().await;
        oauth_server.mock_registration().ok().expect(u64::from(check.is_ok())).mount().await;
        oauth_server.mock_device_authorization().ok().mount().await;
        server.mock_versions().ok().mount().await;
        server.mock_who_am_i().ok().mount().await;
        server.mock_upload_keys().ok().expect(0).named("upload_keys").mount().await;

        let alice_client = rendezvous_server.unlogged_client().await;
        let alice = SecureChannel::reciprocate(&alice_client, false).await.unwrap();
        let qr_code = alice.qr_code_data().clone();

        let bob = Client::builder()
            .homeserver_url(server.uri())
            .request_config(RequestConfig::new().disable_retry())
            .build()
            .await
            .unwrap();
        let registration_data = mock_client_metadata().into();
        let mut login = bob.oauth().login_with_qr_code(Some(&registration_data)).scan(&qr_code);
        login.cancelled_by(cancel.clone());
        let login = spawn(login.into_session(move |_| async move { check.map_err(Into::into) }));
        let alice = alice.connect().await.unwrap();
        let code = alice.secure_channel_check_code();
        (login, alice.confirm(code).unwrap(), bob)
    }

    async fn proceed_to_approval(alice: &mut EstablishedSecureChannel) {
        assert_let!(
            QrAuthMessage::LoginProtocol { device_id, .. } = alice.receive_json().await.unwrap()
        );
        assert_eq!(device_id.len(), DeviceId::new().as_str().len(), "a device ID like any other");
        alice.send_json(QrAuthMessage::LoginProtocolAccepted).await.unwrap();
    }

    /// Changed for Dirac: the session comes before the other device is told of
    /// it, and the client takes nothing up.
    #[async_test]
    async fn test_qr_session_comes_before_the_secrets() {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, false).await;
        server.oauth().mock_token().ok().expect(1).mount().await;
        let (login, mut alice, bob) =
            other_device(&server, &rendezvous_server, &Default::default(), Ok(())).await;
        proceed_to_approval(&mut alice).await;

        let QrCodeSession { session, homeserver, secrets } = login.await.unwrap().unwrap();
        assert_eq!(homeserver, bob.homeserver());
        assert_eq!(session.client_id.as_str(), "test_client_id");
        assert!(session.user.tokens.refresh_token.is_some());
        assert!(bob.session_meta().is_none(), "the login's client has no session");

        let secrets = spawn(secrets.receive());
        assert_let!(QrAuthMessage::LoginSuccess = alice.receive_json().await.unwrap());
        alice.send_json(QrAuthMessage::LoginSecrets(secrets_bundle())).await.unwrap();
        let received = secrets.await.unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(received).unwrap(),
            serde_json::to_value(secrets_bundle()).unwrap()
        );
    }

    /// Changed for Dirac: a homeserver the caller refuses sees no request of
    /// the login.
    #[async_test]
    async fn test_qr_session_at_a_refused_homeserver() {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, false).await;
        let closed = mock_close(&server).await;
        let (login, _alice, _bob) =
            other_device(&server, &rendezvous_server, &Default::default(), Err("not this one"))
                .await;
        assert_matches!(login.await.unwrap(), Err(QRCodeLoginError::ServerRefused(_)));
        drop(closed);
    }

    /// Changed for Dirac: the other device hears that this one's user
    /// cancelled, while this one waits for the approval.
    #[async_test]
    async fn test_qr_session_cancelled_here() {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, false).await;
        server.oauth().mock_token().authorization_pending().mount().await;
        let cancel = CancellationToken::new();
        let (login, mut alice, _bob) =
            other_device(&server, &rendezvous_server, &cancel, Ok(())).await;
        proceed_to_approval(&mut alice).await;

        cancel.cancel();
        assert_matches!(login.await.unwrap(), Err(QRCodeLoginError::Cancelled));
        assert_let!(
            QrAuthMessage::LoginFailure { reason, .. } = alice.receive_json().await.unwrap()
        );
        assert_eq!(reason, LoginFailureReason::UserCancelled);
    }

    /// Changed for Dirac: cancelled while the server's answer with the tokens
    /// is on its way, the session it made is ended.
    #[async_test]
    async fn test_qr_session_cancelled_as_the_tokens_come() {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, false).await;
        server
            .oauth()
            .mock_token()
            .with_delay(Duration::from_millis(500))
            .ok()
            .expect(1)
            .mount()
            .await;
        server.oauth().mock_revocation().ok().expect(2).named("revocation").mount().await;
        let cancel = CancellationToken::new();
        let (login, mut alice, bob) =
            other_device(&server, &rendezvous_server, &cancel, Ok(())).await;
        proceed_to_approval(&mut alice).await;
        let asked = async || {
            let requests = server.server().received_requests().await.unwrap();
            requests.iter().any(|request| request.url.path() == "/oauth2/token")
        };
        while !asked().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        cancel.cancel();
        assert_matches!(login.await.unwrap(), Err(QRCodeLoginError::Cancelled));
        assert!(bob.session_meta().is_none());
    }

    /// Changed for Dirac: this device hears that the other one's user
    /// cancelled, while this one waits for the approval.
    #[async_test]
    async fn test_qr_session_cancelled_there() {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, false).await;
        server.oauth().mock_token().authorization_pending().mount().await;
        let (login, mut alice, _bob) =
            other_device(&server, &rendezvous_server, &Default::default(), Ok(())).await;
        proceed_to_approval(&mut alice).await;
        // The rendezvous session holds one message: the next one must not take
        // the place of one that was not read.
        while !server
            .server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.url.path() == "/oauth2/token")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        alice.tell_cancelled().await;
        assert_matches!(
            login.await.unwrap(),
            Err(QRCodeLoginError::LoginFailure { reason: LoginFailureReason::UserCancelled, .. })
        );
    }

    /// Changed for Dirac: a login that fails once it has tokens ends their
    /// session.
    #[async_test]
    async fn test_qr_session_that_fails_is_ended_on_the_server() {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, false).await;
        server.oauth().mock_token().ok().expect(1).mount().await;
        server.oauth().mock_revocation().ok().expect(2).named("revocation").mount().await;
        let closed = mock_close(&server).await;
        server.mock_who_am_i().error500().with_priority(1).mount().await;
        let (login, mut alice, _bob) =
            other_device(&server, &rendezvous_server, &Default::default(), Ok(())).await;
        proceed_to_approval(&mut alice).await;
        assert_matches!(login.await.unwrap(), Err(QRCodeLoginError::UserIdDiscovery(_)));
        drop(closed);
    }

    /// Changed for Dirac: expects the rendezvous session to be ended.
    async fn mock_close(server: &MatrixMockServer) -> wiremock::MockGuard {
        server
            .server()
            .register_as_scoped(
                wiremock::Mock::given(wiremock::matchers::method("DELETE"))
                    .and(wiremock::matchers::path("/abcdEFG12345"))
                    .respond_with(wiremock::ResponseTemplate::new(204))
                    .expect(1)
                    .named("the session is ended"),
            )
            .await
    }

    /// Changed for Dirac: a wrong check code ends the rendezvous session, and
    /// so does a code that is given up before anyone scanned it.
    #[async_test]
    async fn test_generated_qr_code_ends_its_rendezvous_session() {
        for scanned in [false, true] {
            let server = MatrixMockServer::new().await;
            let rendezvous_server =
                MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, false).await;
            let closed = mock_close(&server).await;
            let bob = rendezvous_server.unlogged_client().await;
            let cancel = CancellationToken::new();
            let mut login = bob.oauth().login_with_qr_code(None).generate();
            login.cancelled_by(cancel.clone());
            let mut progress = login.subscribe_to_progress();
            let login = spawn(login.into_session(|_| async { Ok(()) }));
            let qr_code = loop {
                if let LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrReady(
                    code,
                )) = progress.next().await.unwrap()
                {
                    break code;
                }
            };
            if !scanned {
                cancel.cancel();
                assert_matches!(login.await.unwrap(), Err(QRCodeLoginError::Cancelled));
                drop(closed);
                continue;
            }
            let alice = EstablishedSecureChannel::from_qr_code(
                reqwest::Client::new(),
                &qr_code,
                QrCodeIntent::Reciprocate,
            )
            .await
            .unwrap();
            let sender = loop {
                if let LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrScanned(
                    sender,
                )) = progress.next().await.unwrap()
                {
                    break sender;
                }
            };
            sender.send((alice.check_code() + 1) % 100).await.unwrap();
            assert_matches!(
                login.await.unwrap(),
                Err(QRCodeLoginError::SecureChannel(SecureChannelError::InvalidCheckCode))
            );
            drop(closed);
        }
    }

    /// Changed for Dirac: the device that scanned the code gives up before
    /// its first message came: this one learns it while it still asks for the
    /// check code.
    #[async_test]
    async fn test_generated_qr_code_whose_session_ends_asks_for_no_check_code() {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, false).await;
        let bob = rendezvous_server.unlogged_client().await;
        let login = bob.oauth().login_with_qr_code(None).generate();
        let mut progress = login.subscribe_to_progress();
        let login = spawn(login.into_session(|_| async { Ok(()) }));
        let qr_code = loop {
            if let LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrReady(code)) =
                progress.next().await.unwrap()
            {
                break code;
            }
        };
        let _alice = EstablishedSecureChannel::from_qr_code(
            reqwest::Client::new(),
            &qr_code,
            QrCodeIntent::Reciprocate,
        )
        .await
        .unwrap();
        let _asks = loop {
            if let LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrScanned(
                sender,
            )) = progress.next().await.unwrap()
            {
                break sender;
            }
        };
        // Nothing is found there any more.
        drop(rendezvous_server);

        let ended = tokio::time::timeout(Duration::from_secs(10), login).await.unwrap().unwrap();
        assert_matches!(
            ended,
            Err(QRCodeLoginError::NotFound
                | QRCodeLoginError::SecureChannel(SecureChannelError::RendezvousChannel(_)))
        );
    }

    /// Changed for Dirac: the homeserver is out of reach while the user reads
    /// the check code off the other device: the sign-in goes on once it was
    /// entered.
    #[async_test]
    async fn test_a_homeserver_out_of_reach_leaves_time_for_the_check_code() {
        let server = MatrixMockServer::new().await;
        let rendezvous_server =
            MockedRendezvousServer::new(&server, "abcdEFG12345", Duration::MAX, false).await;
        let bob = rendezvous_server.unlogged_client().await;
        let channel = SecureChannel::login(&bob, false).await.unwrap();
        let qr_code = channel.qr_code_data().clone();
        let connecting = spawn(channel.connect());
        let mut alice = EstablishedSecureChannel::from_qr_code(
            reqwest::Client::new(),
            &qr_code,
            QrCodeIntent::Reciprocate,
        )
        .await
        .unwrap();
        let bobs = connecting.await.unwrap().unwrap();

        let out_of_reach = MockSwitch::new();
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/abcdEFG12345"))
            .and(out_of_reach.matcher())
            .respond_with(wiremock::ResponseTemplate::new(502))
            .with_priority(1)
            .mount(server.server())
            .await;
        let (tell, told) = tokio::sync::oneshot::channel();
        let confirming = spawn(bobs.confirm_once_told(async { Ok(told.await.unwrap()) }));
        // Longer than a session may be out of reach.
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(out_of_reach);
        tell.send(alice.check_code()).unwrap();
        let mut bobs = confirming.await.unwrap().unwrap();

        let message = QrAuthMessage::LoginProtocols(LoginProtocolsMessage::Msc4108 {
            protocols: vec![],
            homeserver: bob.homeserver(),
        });
        alice.send_json(message).await.unwrap();
        assert_matches!(bobs.receive_json().await.unwrap(), QrAuthMessage::LoginProtocols(_));
    }
}
