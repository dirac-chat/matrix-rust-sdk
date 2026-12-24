// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2026 The Matrix.org Foundation C.I.C.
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

use std::{borrow::Cow, time::Duration};

use http::StatusCode;
use matrix_sdk_base::crypto::types::qr_login::{LimitedString, LimitedUrl, RendezvousId};
use ruma::{
    TransactionId,
    api::{
        EndpointError as _, SupportedVersions,
        client::rendezvous::{
            create_rendezvous_session, delete_rendezvous_session, get_rendezvous_session,
            update_rendezvous_session,
        },
        error::{FromHttpResponseError, IntoHttpError},
    },
};
use tracing::{debug, instrument, trace};
use url::Url;

use super::{Lull, Pace, Refusals, refused_for_now};
use crate::{
    Client, HttpError, RumaApiError,
    authentication::oauth::qrcode::{MessageDecodeError, SecureChannelError},
    http_client::HttpClient,
};

/// The result of the [`RendezvousChannel::create_inbound()`] method.
pub(super) struct InboundChannelCreationResult {
    /// The connected [`RendezvousChannel`].
    pub channel: Channel,
    /// The initial message we received when we connected to the
    /// [`RendezvousChannel`].
    ///
    /// This is currently unused, but left in for completeness sake.
    #[allow(dead_code)]
    pub initial_message: String,
}

/// Type representing the rendezvous ID of a rendezvous session.
///
/// The sequence token will be put into the additional authenticated data and
/// need to be at most [`u8::MAX`] bytes long for it to fit into it.
type SequenceToken = LimitedString;

struct RendezvousMessage {
    pub status_code: StatusCode,
    pub data: String,
}

pub(crate) struct Channel {
    pub(super) client: HttpClient,
    pub(super) base_url: LimitedUrl,
    /// The ID of the rendezvous session we're using to exchange messages
    /// through the channel.
    pub(super) rendezvous_id: RendezvousId,
    pub(super) sequence_token: SequenceToken,
    /// Changed for Dirac: how long the session lasts, if this device created
    /// it.
    pub(super) lifetime: Option<Duration>,
    pace: Pace,
}

fn response_to_error(status: StatusCode, data: String) -> HttpError {
    match http::Response::builder()
        .status(status)
        .body(data.as_bytes())
        .map_err(IntoHttpError::from)
    {
        Ok(response) => {
            let error = FromHttpResponseError::<RumaApiError>::Server(RumaApiError::MatrixError(
                ruma::api::error::Error::from_http_response(response),
            ));

            error.into()
        }
        Err(e) => HttpError::IntoHttp(e),
    }
}

impl Channel {
    /// Create a new outbound [`RendezvousChannel`].
    ///
    /// By outbound we mean that we're going to tell the Matrix server to create
    /// a new rendezvous session. We're going to send an initial empty message
    /// through the channel.
    ///
    /// The rendezvous session is created on the homeserver of the given
    /// [`Client`]. If the [`Client`] is logged in, its access token is used to
    /// create the session, since the homeserver might only allow authenticated
    /// users to do so.
    pub(super) async fn create_outbound(client: &Client) -> Result<Self, SecureChannelError> {
        let base_url =
            LimitedUrl::new(client.homeserver()).map_err(MessageDecodeError::TooLongBaseUrl)?;
        let request = create_rendezvous_session::msc4388::Request::new("".to_owned());

        // Changed for Dirac: see `Refusals`.
        let refusals = Refusals::new();
        let response = loop {
            match client.send(request.clone()).await {
                Err(error) if refusals.waited_out(&error).await => {}
                response => break response?,
            }
        };
        let lifetime = Some(response.expires_in);

        let rendezvous_id =
            RendezvousId::new(response.id).map_err(MessageDecodeError::TooLongRendezvousId)?;
        let sequence_token = SequenceToken::new(response.sequence_token)
            .map_err(MessageDecodeError::TooLongSequenceToken)?;

        // The other requests on the rendezvous session don't use an access
        // token, so we use the HTTP client directly for them.
        let client = client.inner.http_client.clone();

        Ok(Self {
            client,
            base_url,
            rendezvous_id,
            sequence_token,
            lifetime,
            pace: Pace::default(),
        })
    }

    /// Create a new inbound [`RendezvousChannel`].
    ///
    /// By inbound we mean that we're going to attempt to read an initial
    /// message from the rendezvous session on the given [`rendezvous_url`].
    pub(super) async fn create_inbound(
        client: HttpClient,
        base_url: &LimitedUrl,
        rendezvous_id: &RendezvousId,
    ) -> Result<InboundChannelCreationResult, SecureChannelError> {
        // Receive the initial message, which should be empty. But we need the
        // sequence token to fully establish the rendezvous channel.
        //
        // Changed for Dirac: see `Refusals`.
        let refusals = Refusals::new();
        let response = loop {
            match Self::receive_message_impl(&client, base_url.as_url(), rendezvous_id).await {
                Err(error) if refusals.waited_out(&error).await => {}
                response => break response?,
            }
        };
        let sequence_token = SequenceToken::new(response.sequence_token)
            .map_err(MessageDecodeError::TooLongSequenceToken)?;

        let initial_message =
            RendezvousMessage { status_code: StatusCode::OK, data: response.data };

        let channel = Self {
            client,
            base_url: base_url.to_owned(),
            rendezvous_id: rendezvous_id.to_owned(),
            sequence_token,
            lifetime: None,
            pace: Pace::default(),
        };

        Ok(InboundChannelCreationResult { channel, initial_message: initial_message.data })
    }

    /// Get the ID of the rendezvous session we're using to exchange messages
    /// through the channel.
    pub(super) fn rendezvous_id(&self) -> &RendezvousId {
        &self.rendezvous_id
    }

    /// Send the given `message` through the [`RendezvousChannel`] to the other
    /// device.
    #[instrument(skip_all)]
    pub(super) async fn send(&mut self, message: String) -> Result<(), SecureChannelError> {
        let request = update_rendezvous_session::msc4388::Request::new(
            self.rendezvous_id.to_string(),
            TransactionId::new(),
            self.sequence_token.to_string(),
            message,
        );

        // Changed for Dirac: see `Refusals` and `Lull`. Its answer may have
        // been lost alone: the homeserver takes a transaction ID once.
        let refusals = Refusals::new();
        let mut lull = Lull::default();
        let response = loop {
            let sent = self
                .client
                .send(
                    request.clone(),
                    None,
                    self.base_url.to_string(),
                    None,
                    Cow::Owned(SupportedVersions {
                        versions: Default::default(),
                        features: Default::default(),
                    }),
                    Default::default(),
                    None,
                )
                .await;
            match sent {
                Err(error) if refusals.waited_out(&error).await => {}
                Err(error) if !refused_for_now(&error) && lull.goes_on(&error) => {
                    debug!("The rendezvous session did not answer, sending again: {error}");
                    self.pace.wait().await;
                }
                sent => break sent?,
            }
        };

        debug!("Response for the rendezvous sending request {response:?}");

        let new_sequence_token = SequenceToken::new(response.sequence_token)
            .map_err(MessageDecodeError::TooLongSequenceToken)?;

        // We successfully send out a message, get the sequence_token and update
        // our internal copy of the sequence_token.
        self.sequence_token = new_sequence_token;

        Ok(())
    }

    /// Changed for Dirac: end the rendezvous session with the given ID.
    pub(super) async fn close(
        client: &HttpClient,
        base_url: &LimitedUrl,
        rendezvous_id: &RendezvousId,
    ) -> Result<(), HttpError> {
        let request =
            delete_rendezvous_session::msc4388::Request::new(rendezvous_id.as_str().to_owned());
        let refusals = Refusals::new();
        loop {
            let closed = client
                .send(
                    request.clone(),
                    Some(client.request_config.disable_retry()),
                    base_url.to_string(),
                    None,
                    Cow::Owned(SupportedVersions {
                        versions: Default::default(),
                        features: Default::default(),
                    }),
                    Default::default(),
                    None,
                )
                .await;
            match closed {
                Err(error) if refusals.waited_out(&error).await => {}
                closed => return closed.map(|_| ()),
            }
        }
    }

    /// Attempt to receive a message from the [`RendezvousChannel`] from the
    /// other device.
    ///
    /// The content should be of the `text/plain` content type but the parsing
    /// and verification of this fact is left up to the caller.
    ///
    /// This method will wait in a loop for the channel to give us a new
    /// message.
    pub(super) async fn receive(&mut self) -> Result<String, SecureChannelError> {
        // Changed for Dirac: see `Lull`.
        let mut lull = Lull::default();
        loop {
            let message = match self.receive_single_message().await {
                Ok(message) => message,
                Err(SecureChannelError::RendezvousChannel(error)) if lull.goes_on(&error) => {
                    debug!("The rendezvous session did not answer, asking again: {error}");
                    self.pace.note(&error);
                    self.pace.wait().await;
                    continue;
                }
                Err(error) => return Err(error),
            };
            lull = Lull::default();

            trace!(
                status_code = %message.status_code,
                "Received data from the rendezvous channel"
            );
            // if sequence token is the same as our current one, it means no new
            // message and map into not modified HTTP status

            if message.status_code == StatusCode::OK {
                return Ok(message.data);
            } else if message.status_code == StatusCode::NOT_MODIFIED {
                self.pace.wait().await;
                continue;
            } else {
                let error = response_to_error(message.status_code, message.data);

                return Err(error.into());
            }
        }
    }

    async fn receive_message_impl(
        client: &HttpClient,
        base_url: &Url,
        rendezvous_id: &RendezvousId,
    ) -> Result<get_rendezvous_session::msc4388::Response, HttpError> {
        let request =
            get_rendezvous_session::msc4388::Request::new(rendezvous_id.as_str().to_owned());
        client
            .send(
                request,
                // Changed for Dirac: `receive()` asks again itself, at its
                // own pace.
                Some(client.request_config.disable_retry()),
                base_url.to_string(),
                None,
                Cow::Owned(SupportedVersions {
                    versions: Default::default(),
                    features: Default::default(),
                }),
                Default::default(),
                None,
            )
            .await
    }

    async fn receive_single_message(&mut self) -> Result<RendezvousMessage, SecureChannelError> {
        let response =
            Self::receive_message_impl(&self.client, self.base_url.as_url(), &self.rendezvous_id)
                .await?;

        let new_sequence_token = SequenceToken::new(response.sequence_token)
            .map_err(MessageDecodeError::TooLongSequenceToken)?;

        // since the rendezvous API has changed it doesn't make sense to use the
        // http status code at this layer
        if self.sequence_token == new_sequence_token {
            return Ok(RendezvousMessage {
                status_code: StatusCode::NOT_MODIFIED,
                data: response.data,
            });
        }

        // We received a new sequence_token, put it into the copy of our
        // sequence_token.
        self.sequence_token = new_sequence_token;

        let message = RendezvousMessage { status_code: StatusCode::OK, data: response.data };

        Ok(message)
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod test {
    use matrix_sdk_test::async_test;
    use serde_json::json;
    use similar_asserts::assert_eq;
    use wiremock::{
        Mock, MockServer, Request, ResponseTemplate,
        matchers::{header, method, path, path_regex},
    };

    use super::*;
    use crate::{config::RequestConfig, test_utils::client::MockClientBuilder};

    const BASE_PATH: &str = "/_matrix/client/unstable/io.element.msc4388/rendezvous";

    async fn mock_rendezvous_create(
        server: &MockServer,
        rendezvous_id: &RendezvousId,
    ) -> Result<String, HttpError> {
        server
            .register(Mock::given(method("POST")).and(path(BASE_PATH)).respond_with(
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": rendezvous_id.as_str(),
                    "sequence_token": "1",
                    "expires_in_ms": 10_000,
                })),
            ))
            .await;

        Ok(format!("{BASE_PATH}/{rendezvous_id}"))
    }

    #[async_test]
    async fn test_creation() {
        let server = MockServer::start().await;
        let base_url = LimitedUrl::new(
            Url::parse(&server.uri()).expect("We should be able to parse the example homeserver"),
        )
        .unwrap();
        let rendezvous_id = RendezvousId::new("abcdEFG12345".to_owned()).unwrap();

        let rendezvous_path = mock_rendezvous_create(&server, &rendezvous_id)
            .await
            .expect("We should be able to create a rendezvous");

        let client = MockClientBuilder::new(Some(&server.uri())).unlogged().build().await;

        let mut alice = Channel::create_outbound(&client)
            .await
            .expect("We should be able to create an outbound rendezvous channel");

        assert_eq!(
            alice.rendezvous_id(),
            &rendezvous_id,
            "Alice should have configured the rendezvous ID correctly."
        );

        assert_eq!(
            alice.sequence_token.as_str(),
            "1",
            "Alice should have remembered the sequence_token the server gave us."
        );

        {
            let _scope = server
                .register_as_scoped(
                    Mock::given(method("GET")).and(path(rendezvous_path.clone())).respond_with(
                        ResponseTemplate::new(200).set_body_json(json!({
                            "data": "",
                            "sequence_token": "1",
                            "expires_in_ms": 10_000,
                        })),
                    ),
                )
                .await;

            let response = alice
                .receive_single_message()
                .await
                .expect("Alice should be able to wait for data on the rendezvous channel.");
            assert_eq!(response.status_code, StatusCode::NOT_MODIFIED);
        }

        let mut bob = {
            let _scope = server
                .register_as_scoped(
                    Mock::given(method("GET")).and(path(rendezvous_path.clone())).respond_with(
                        ResponseTemplate::new(200).set_body_json(json!({
                            "data": "",
                            "sequence_token": "2",
                            "expires_in_ms": 10_000,
                        })),
                    ),
                )
                .await;

            let client = HttpClient::new(reqwest::Client::new(), RequestConfig::short_retry());
            let InboundChannelCreationResult { channel: bob, initial_message: _ } =
                Channel::create_inbound(client, &base_url, &rendezvous_id).await.expect(
                    "We should be able to create a rendezvous channel from a received message",
                );

            assert_eq!(alice.rendezvous_id(), bob.rendezvous_id());

            bob
        };

        assert_eq!(
            bob.sequence_token.as_str(),
            "2",
            "Bob should have remembered the sequence_token the server gave us."
        );

        {
            let _scope = server
                .register_as_scoped(
                    Mock::given(method("GET")).and(path(rendezvous_path.clone())).respond_with(
                        ResponseTemplate::new(200).set_body_json(json!({
                            "data": "",
                            "sequence_token": "2",
                            "expires_in_ms": 10_000,
                        })),
                    ),
                )
                .await;

            let response = alice
                .receive_single_message()
                .await
                .expect("We should be able to wait for data on the rendezvous channel.");
            assert_eq!(response.status_code, StatusCode::OK);
        }

        {
            let _scope = server
                .register_as_scoped(
                    Mock::given(method("PUT"))
                        .and(path_regex(format!("^{rendezvous_path}/[^/]+$")))
                        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                            "sequence_token": "3",
                            "expires_in_ms": 10_000,
                        })))
                        .expect(1),
                )
                .await;

            bob.send("Hello world".to_owned())
                .await
                .expect("We should be able to send data to the rendezvous server.");
        }

        {
            let _scope = server
                .register_as_scoped(
                    Mock::given(method("GET")).and(path(rendezvous_path.clone())).respond_with(
                        ResponseTemplate::new(200).set_body_json(json!({
                            "data": "Hello world",
                            "sequence_token": "3",
                            "expires_in_ms": 10_000,
                        })),
                    ),
                )
                .await;

            let response = alice
                .receive_single_message()
                .await
                .expect("We should be able to wait and get data on the rendezvous channel.");

            assert_eq!(response.status_code, StatusCode::OK);
            assert_eq!(response.data, "Hello world");
        }
    }

    /// A logged in client uses its access token to create the rendezvous
    /// session, since the homeserver might only allow authenticated users to
    /// do so.
    #[async_test]
    async fn test_creation_with_access_token() {
        let server = MockServer::start().await;
        let rendezvous_id = RendezvousId::new("abcdEFG12345".to_owned()).unwrap();

        Mock::given(method("POST"))
            .and(path(BASE_PATH))
            .and(header("authorization", "Bearer 1234"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": rendezvous_id.as_str(),
                "sequence_token": "1",
                "expires_in_ms": 10_000,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = MockClientBuilder::new(Some(&server.uri())).build().await;

        let alice = Channel::create_outbound(&client)
            .await
            .expect("We should be able to create an outbound rendezvous channel");

        assert_eq!(alice.rendezvous_id(), &rendezvous_id);
    }

    /// A client that isn't logged in creates the rendezvous session without an
    /// access token.
    #[async_test]
    async fn test_creation_without_access_token() {
        let server = MockServer::start().await;
        let rendezvous_id = RendezvousId::new("abcdEFG12345".to_owned()).unwrap();

        Mock::given(method("POST"))
            .and(path(BASE_PATH))
            .and(|request: &Request| !request.headers.contains_key("authorization"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": rendezvous_id.as_str(),
                "sequence_token": "1",
                "expires_in_ms": 10_000,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = MockClientBuilder::new(Some(&server.uri())).unlogged().build().await;

        let alice = Channel::create_outbound(&client)
            .await
            .expect("We should be able to create an outbound rendezvous channel");

        assert_eq!(alice.rendezvous_id(), &rendezvous_id);
    }

    #[async_test]
    async fn test_retry_mechanism() {
        let server = MockServer::start().await;
        let rendezvous_id = RendezvousId::new("abcdEFG12345".to_owned()).unwrap();
        let rendezvous_path = mock_rendezvous_create(&server, &rendezvous_id)
            .await
            .expect("We should be able to create a rendezvous");

        let client = MockClientBuilder::new(Some(&server.uri())).unlogged().build().await;

        let mut alice = Channel::create_outbound(&client)
            .await
            .expect("We should be able to create an outbound rendezvous channel");

        server
            .register(
                Mock::given(method("GET"))
                    .and(path(rendezvous_path.clone()))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                        "sequence_token": alice.sequence_token.as_str(),
                        "data": "old data",
                        "expires_in_ms": 10_000,
                    })))
                    .up_to_n_times(1)
                    .expect(1),
            )
            .await;

        server
            .register(
                Mock::given(method("GET"))
                    .and(path(rendezvous_path.clone()))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                        "sequence_token": "3",
                        "data": "Hello world",
                        "expires_in_ms": 10_000,
                    })))
                    .expect(1),
            )
            .await;

        let response = alice
            .receive()
            .await
            .expect("We should be able to wait and get data on the rendezvous channel.");

        assert_eq!(response, "Hello world");
    }

    #[async_test]
    async fn test_receive_error() {
        let server = MockServer::start().await;
        let rendezvous_id = RendezvousId::new("abcdEFG12345".to_owned()).unwrap();
        let rendezvous_path = mock_rendezvous_create(&server, &rendezvous_id)
            .await
            .expect("We should be able to create a rendezvous");

        let client = MockClientBuilder::new(Some(&server.uri())).unlogged().build().await;

        let mut alice = Channel::create_outbound(&client)
            .await
            .expect("We should be able to create an outbound rendezvous channel");

        {
            let _scope = server
                .register_as_scoped(
                    Mock::given(method("GET"))
                        .and(path(rendezvous_path.clone()))
                        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                          "errcode": "M_NOT_FOUND",
                          "error": "No resource was found for this request.",
                        })))
                        .expect(1),
                )
                .await;

            alice.receive().await.expect_err("We should return an error if we receive a 404");
        }

        {
            let _scope = server
                .register_as_scoped(
                    Mock::given(method("GET"))
                        .and(path(rendezvous_path.clone()))
                        .respond_with(ResponseTemplate::new(504).set_body_json(json!({
                          "errcode": "M_NOT_FOUND",
                          "error": "No resource was found for this request.",
                        })))
                        // Changed for Dirac: asked again for a while.
                        .expect(2..),
                )
                .await;

            alice
                .receive()
                .await
                .expect_err("We should return an error if we receive a gateway timeout");
        }
    }

    /// A homeserver that limits how often it is asked loses no message, and is
    /// asked less often from then on.
    #[async_test]
    async fn test_requests_refused_for_their_number_are_sent_again() {
        let server = MockServer::start().await;
        let rendezvous_id = RendezvousId::new("abcdEFG12345".to_owned()).unwrap();
        let rendezvous_path = mock_rendezvous_create(&server, &rendezvous_id)
            .await
            .expect("We should be able to create a rendezvous");
        let client = MockClientBuilder::new(Some(&server.uri())).unlogged().build().await;
        let mut alice = Channel::create_outbound(&client)
            .await
            .expect("We should be able to create an outbound rendezvous channel");
        assert_eq!(alice.lifetime, Some(Duration::from_secs(10)));

        let limited = || {
            ResponseTemplate::new(429).set_body_json(json!({
                "errcode": "M_LIMIT_EXCEEDED",
                "error": "Rate limit exceeded.",
            }))
        };
        // A look is held for two seconds after a refusal that names no time
        // (`http_client::gate`), longer than a lull may take in tests.
        let limited_briefly = ResponseTemplate::new(429).set_body_json(json!({
            "errcode": "M_LIMIT_EXCEEDED",
            "error": "Rate limit exceeded.",
            "retry_after_ms": 10,
        }));
        for (verb, refusal) in [("GET", limited_briefly), ("PUT", limited()), ("DELETE", limited())]
        {
            Mock::given(method(verb))
                .respond_with(refusal)
                .up_to_n_times(2)
                .expect(2)
                .mount(&server)
                .await;
        }
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "sequence_token": "2",
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(rendezvous_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "sequence_token": "3",
                "data": "Hello world",
                "expires_in_ms": 10_000,
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;

        alice.send("Hello".to_owned()).await.unwrap();
        assert_eq!(alice.receive().await.unwrap(), "Hello world");
        assert_eq!(alice.pace.0, Pace::SELDOM);
        Channel::close(&alice.client, &alice.base_url, &alice.rendezvous_id).await.unwrap();
    }

    /// Changed for Dirac: a message whose answer was lost is sent again,
    /// under the same transaction ID.
    #[async_test]
    async fn test_a_message_whose_answer_was_lost_is_sent_again() {
        let server = MockServer::start().await;
        let rendezvous_id = RendezvousId::new("abcdEFG12345".to_owned()).unwrap();
        mock_rendezvous_create(&server, &rendezvous_id).await.unwrap();
        let client = MockClientBuilder::new(Some(&server.uri())).unlogged().build().await;
        let mut alice = Channel::create_outbound(&client).await.unwrap();

        // The connection dropped.
        Mock::given(method("PUT"))
            .respond_with_err(|_: &Request| std::io::Error::other("cut"))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "sequence_token": "2",
            })))
            .expect(1)
            .mount(&server)
            .await;

        alice.send("Hello".to_owned()).await.unwrap();

        let sent: Vec<_> = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|request| request.method.as_str() == "PUT")
            .map(|request| request.url.path().to_owned())
            .collect();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0], sent[1], "the same transaction ID");
    }
}
