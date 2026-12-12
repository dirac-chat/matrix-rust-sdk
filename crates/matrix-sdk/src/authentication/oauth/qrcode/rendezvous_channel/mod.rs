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

use std::time::Duration;

use http::StatusCode;
#[cfg(feature = "unstable-msc4388")]
use matrix_sdk_base::crypto::types::qr_login::{LimitedUrl, RendezvousId};
use matrix_sdk_base::sleep::sleep;
use ruma::time::Instant;
use tracing::{debug, instrument};
use url::Url;

use crate::{
    Client, HttpError,
    authentication::oauth::qrcode::{MessageDecodeError, SecureChannelError},
    error::RetryKind,
    http_client::HttpClient,
};

mod msc_4108;
#[cfg(feature = "unstable-msc4388")]
mod msc_4388;

/// The result of the [`RendezvousChannel::create_inbound()`] method.
pub(super) struct InboundChannelCreationResult {
    /// The connected [`RendezvousChannel`].
    pub channel: RendezvousChannel,
    /// The initial message we received when we connected to the
    /// [`RendezvousChannel`].
    ///
    /// This is currently unused, but left in for completeness sake.
    #[allow(dead_code)]
    pub initial_message: Vec<u8>,
}

/// Changed for Dirac: how long the rendezvous session may stay out of reach
/// before the channel is given up.
///
/// The device that approves the new one opens a browser for it: a phone may
/// stop the app's connections meanwhile, and they come back with the app.
#[cfg(not(test))]
const LULL_LIMIT: Duration = Duration::from_secs(60);
#[cfg(test)]
const LULL_LIMIT: Duration = Duration::from_millis(200);

/// Changed for Dirac: since when the rendezvous session is out of reach.
#[derive(Default)]
struct Lull(Option<Instant>);

impl Lull {
    /// Whether to ask again after `error`.
    fn goes_on(&mut self, error: &HttpError) -> bool {
        !matches!(error.retry_kind(), RetryKind::Permanent)
            && self.0.get_or_insert_with(Instant::now).elapsed() < LULL_LIMIT
    }
}

/// How long to wait between two looks for a message.
#[cfg(test)]
const POLL_TIMEOUT: Duration = Duration::from_millis(10);
#[cfg(not(test))]
const POLL_TIMEOUT: Duration = Duration::from_secs(1);

/// Changed for Dirac: how long to wait between two looks for a message.
///
/// A homeserver may limit how often one address asks it without an access
/// token, across all such requests: Continuwuity does, to one request in two
/// seconds, and a look every second would leave none for anything else. So a
/// channel looks seldom once the homeserver refused a look for that: at once,
/// since the other device may be the one that cannot get a message through.
struct Pace(Duration);

impl Default for Pace {
    fn default() -> Self {
        Self(POLL_TIMEOUT)
    }
}

impl Pace {
    /// Two devices behind one address that look as seldom stay within the
    /// limit above.
    const SELDOM: Duration = POLL_TIMEOUT.saturating_mul(5);

    fn note(&mut self, error: &HttpError) {
        if refused_for_now(error) {
            self.0 = Self::SELDOM;
        }
    }

    async fn wait(&self) {
        sleep(self.0).await;
    }
}

/// Changed for Dirac: whether the homeserver refused a request only because
/// there were too many.
fn refused_for_now(error: &HttpError) -> bool {
    error
        .as_client_api_error()
        .is_some_and(|error| error.status_code == StatusCode::TOO_MANY_REQUESTS)
}

/// Changed for Dirac: sends a request again that the homeserver refused only
/// because there were too many: the other device waits for what it says.
struct Refusals(Instant);

impl Refusals {
    /// How long a request is sent again.
    const PATIENCE: Duration = Duration::from_secs(20);
    /// How long to wait if the homeserver does not say: no multiple of
    /// `POLL_TIMEOUT`, so that it does not always come just after another
    /// device's look.
    const WAIT: Duration = POLL_TIMEOUT.saturating_mul(13).checked_div(10).unwrap();

    fn new() -> Self {
        Self(Instant::now())
    }

    /// Whether to send the request again that ended in `error`, after the
    /// time it takes.
    async fn waited_out(&self, error: &HttpError) -> bool {
        if !refused_for_now(error) {
            return false;
        }
        let wait = match error.retry_kind() {
            RetryKind::Transient { retry_after: Some(wait) } => wait,
            _ => Self::WAIT,
        };
        if self.0.elapsed().saturating_add(wait) > Self::PATIENCE {
            return false;
        }
        sleep(wait).await;
        true
    }
}

/// Changed for Dirac: a rendezvous session, to end it by.
pub(super) enum RendezvousSession {
    Msc4108 {
        client: HttpClient,
        rendezvous_url: Url,
    },
    #[cfg(feature = "unstable-msc4388")]
    Msc4388 {
        client: HttpClient,
        base_url: LimitedUrl,
        rendezvous_id: RendezvousId,
    },
}

impl RendezvousSession {
    /// Ends the session, so that the other device learns at its next look that
    /// nothing more comes. It runs out by itself if this fails.
    pub(super) async fn close(&self) {
        let closed = match self {
            Self::Msc4108 { client, rendezvous_url } => {
                msc_4108::Channel::close(client, rendezvous_url).await
            }
            #[cfg(feature = "unstable-msc4388")]
            Self::Msc4388 { client, base_url, rendezvous_id } => {
                msc_4388::Channel::close(client, base_url, rendezvous_id).await
            }
        };
        if let Err(error) = closed {
            debug!("The rendezvous session could not be ended: {error}");
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RendezvousInfo<'a> {
    Msc4108 {
        rendezvous_url: &'a Url,
    },
    #[cfg(feature = "unstable-msc4388")]
    Msc4388 {
        rendezvous_id: &'a RendezvousId,
        base_url: &'a LimitedUrl,
    },
}

pub(super) enum RendezvousChannel {
    Msc4108(msc_4108::Channel),
    #[cfg(feature = "unstable-msc4388")]
    Msc4388(msc_4388::Channel),
}

impl RendezvousChannel {
    /// Create a new outbound [`RendezvousChannel`].
    ///
    /// By outbound we mean that we're going to tell the Matrix server to create
    /// a new rendezvous session. We're going to send an initial empty message
    /// through the channel.
    ///
    /// The rendezvous session is created on the homeserver of the given
    /// [`Client`].
    pub(super) async fn create_outbound(
        client: &Client,
        #[allow(unused_variables)] msc_4388: bool,
    ) -> Result<Self, SecureChannelError> {
        #[cfg(feature = "unstable-msc4388")]
        if msc_4388 {
            return Ok(Self::Msc4388(msc_4388::Channel::create_outbound(client).await?));
        }

        // Changed for Dirac: see `Refusals`.
        let refusals = Refusals::new();
        loop {
            let http_client = client.inner.http_client.clone();
            match msc_4108::Channel::create_outbound(http_client, &client.homeserver()).await {
                Err(error) if refusals.waited_out(&error).await => {}
                channel => return Ok(Self::Msc4108(channel?)),
            }
        }
    }

    /// Create a new inbound [`RendezvousChannel`].
    ///
    /// By inbound we mean that we're going to attempt to read an initial
    /// message from the rendezvous session on the given [`rendezvous_url`].
    pub(super) async fn create_inbound(
        client: HttpClient,
        rendezvous_url: &Url,
    ) -> Result<InboundChannelCreationResult, HttpError> {
        let msc_4108::InboundChannelCreationResult { channel, initial_message } =
            msc_4108::Channel::create_inbound(client, rendezvous_url).await?;

        Ok(InboundChannelCreationResult { channel: Self::Msc4108(channel), initial_message })
    }

    /// Create a new inbound [`RendezvousChannel`].
    ///
    /// By inbound we mean that we're going to attempt to read an initial
    /// message from the rendezvous session on the given [`rendezvous_url`].
    #[cfg(feature = "unstable-msc4388")]
    pub(super) async fn create_inbound_msc4388(
        client: HttpClient,
        base_url: &LimitedUrl,
        rendezvous_id: &RendezvousId,
    ) -> Result<InboundChannelCreationResult, SecureChannelError> {
        let msc_4388::InboundChannelCreationResult { channel, initial_message } =
            msc_4388::Channel::create_inbound(client, base_url, rendezvous_id).await?;

        Ok(InboundChannelCreationResult {
            channel: Self::Msc4388(channel),
            initial_message: initial_message.into(),
        })
    }

    /// Get MSC-specific information about the rendezvous session we're using to
    /// exchange messages through the channel.
    pub(super) fn rendezvous_info(&self) -> RendezvousInfo<'_> {
        match self {
            RendezvousChannel::Msc4108(channel) => {
                RendezvousInfo::Msc4108 { rendezvous_url: channel.rendezvous_url() }
            }
            #[cfg(feature = "unstable-msc4388")]
            RendezvousChannel::Msc4388(channel) => RendezvousInfo::Msc4388 {
                rendezvous_id: channel.rendezvous_id(),
                base_url: &channel.base_url,
            },
        }
    }

    /// Changed for Dirac: the session of this channel, to end it by.
    pub(super) fn session(&self) -> RendezvousSession {
        match self {
            RendezvousChannel::Msc4108(channel) => RendezvousSession::Msc4108 {
                client: channel.client.clone(),
                rendezvous_url: channel.rendezvous_url().clone(),
            },
            #[cfg(feature = "unstable-msc4388")]
            RendezvousChannel::Msc4388(channel) => RendezvousSession::Msc4388 {
                client: channel.client.clone(),
                base_url: channel.base_url.clone(),
                rendezvous_id: channel.rendezvous_id().clone(),
            },
        }
    }

    /// Changed for Dirac: how long the rendezvous session this device created
    /// lasts, if the homeserver said so in a way this client reads.
    pub(super) fn lifetime(&self) -> Option<Duration> {
        match self {
            RendezvousChannel::Msc4108(_) => None,
            #[cfg(feature = "unstable-msc4388")]
            RendezvousChannel::Msc4388(channel) => channel.lifetime,
        }
    }

    /// Send the given `message` through the [`RendezvousChannel`] to the other
    /// device.
    ///
    /// The message must be of the `text/plain` content type.
    #[instrument(skip_all)]
    pub(super) async fn send(&mut self, message: String) -> Result<(), SecureChannelError> {
        match self {
            RendezvousChannel::Msc4108(channel) => Ok(channel.send(message.into_bytes()).await?),
            #[cfg(feature = "unstable-msc4388")]
            RendezvousChannel::Msc4388(channel) => Ok(channel.send(message).await?),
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
        match self {
            RendezvousChannel::Msc4108(channel) => {
                let message = channel.receive().await?;
                Ok(String::from_utf8(message)
                    .map_err(|e| MessageDecodeError::from(e.utf8_error()))?)
            }
            #[cfg(feature = "unstable-msc4388")]
            RendezvousChannel::Msc4388(channel) => Ok(channel.receive().await?),
        }
    }

    /// Get additional authenticated data which should be used by the crypto
    /// channel to bind individual messages to this specific rendezvous
    /// channel run.
    ///
    /// This is only used in MSC4388, as such only the HPKE crypto channel will
    /// use this.
    pub(super) fn additional_authenticated_data(&self) -> Option<Vec<u8>> {
        match self {
            RendezvousChannel::Msc4108(_) => None,
            #[cfg(feature = "unstable-msc4388")]
            RendezvousChannel::Msc4388(channel) => {
                let msc_4388::Channel { base_url, rendezvous_id, sequence_token, .. } = channel;

                let base_url_len: u8 = base_url.len();
                let rendezvous_id_len: u8 = rendezvous_id.len();
                let sequence_token_len: u8 = sequence_token.len();

                Some(
                    [
                        &base_url_len.to_be_bytes(),
                        base_url.as_bytes(),
                        &rendezvous_id_len.to_be_bytes(),
                        rendezvous_id.as_bytes(),
                        &sequence_token_len.to_be_bytes(),
                        sequence_token.as_bytes(),
                    ]
                    .concat(),
                )
            }
        }
    }
}
