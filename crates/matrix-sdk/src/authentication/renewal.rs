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

//! Changed for Dirac: what the renewals of an access token have in common,
//! whether the homeserver or an OAuth 2.0 server carries them out.

use std::time::Duration;

use crate::config::RequestConfig;
#[cfg(not(target_family = "wasm"))]
use crate::{Client, authentication::RefreshGate, error::RetryKind};

/// How long a renewal of the access token waits for its answer at least, past
/// the client's usual timeout: a gateway in front of a slow homeserver gives up
/// within it, and its answer comes back.
const REFRESH_ANSWER_PATIENCE: Duration = Duration::from_secs(120);

/// Which access token a refresh is to replace.
#[derive(Clone, Copy)]
pub(super) enum Replacing<'a> {
    /// This one, refused outside the client's requests.
    Token(&'a str),
    /// The current one, as long as a request found it refused.
    Expired,
}

/// `config` with a timeout that waits long for the answer. A server can carry
/// a renewal out, spending the refresh token, and answer slowly; a renewal
/// given up on then leaves a refresh token that some never take again (Matrix
/// Authentication Service's compatibility layer).
pub(super) fn patient(mut config: RequestConfig) -> RequestConfig {
    config.timeout = config.timeout.map(|timeout| timeout.max(REFRESH_ANSWER_PATIENCE));
    config
}

/// Sends a renewal, and again after a failure for a while (a 429, a 5xx) as the
/// client's other requests are, but here rather than in the HTTP client, which
/// cannot tell a closing gate (`RefreshGate::close`): once it closes nothing
/// more is sent, and the host ending the process waits for the answer to one
/// send at most.
///
/// `kind` tells what a failure of `send` is, `closed` is the failure when the
/// gate closed before anything was sent.
#[cfg(not(target_family = "wasm"))]
pub(super) async fn send_until_closed<T, E, F>(
    client: &Client,
    config: &RequestConfig,
    send: impl Fn() -> F,
    kind: impl Fn(&E) -> RetryKind,
    closed: impl Fn() -> E,
) -> Result<T, E>
where
    E: std::fmt::Display,
    F: Future<Output = Result<T, E>>,
{
    use backon::BackoffBuilder as _;

    // The HTTP client's own policy (`http_client::native`): as many sends as
    // the retry limit allows, a network failure sent again only under one, and
    // a wait the server asks for kept.
    let mut waits = backon::ExponentialBuilder::new()
        .with_min_delay(Duration::from_millis(500))
        .with_max_delay(config.max_retry_time.unwrap_or(Duration::from_secs(60)))
        .with_total_delay(Some(Duration::from_secs(15 * 60)))
        .without_max_times();
    if let Some(limit) = config.retry_limit {
        waits = waits.with_max_times(limit.saturating_sub(1));
    }
    let mut waits = waits.build();
    loop {
        if is_closing(client) {
            return Err(closed());
        }
        let error = match send().await {
            Ok(answer) => return Ok(answer),
            Err(error) => error,
        };
        let wait = match kind(&error) {
            RetryKind::Transient { retry_after } => {
                waits.next().map(|wait| retry_after.unwrap_or(wait))
            }
            RetryKind::NetworkFailure if config.retry_limit.is_some() => waits.next(),
            RetryKind::NetworkFailure | RetryKind::Permanent => None,
        };
        let Some(wait) = wait else { return Err(error) };
        tracing::warn!("Token refresh: {error}, sent again in {wait:?}");
        if unless_closing(client, matrix_sdk_common::sleep::sleep(wait)).await.is_none() {
            return Err(error);
        }
    }
}

/// Whether the client's gate is closed or being closed.
#[cfg(not(target_family = "wasm"))]
fn is_closing(client: &Client) -> bool {
    client.auth_ctx().refresh_gate.get().is_some_and(|gate| *gate.closing().borrow())
}

/// What `future` gives, or nothing when the gate closes before it does. For
/// what a renewal does while no answer of the server's can be lost by it.
#[cfg(not(target_family = "wasm"))]
pub(super) async fn unless_closing<T>(
    client: &Client,
    future: impl Future<Output = T>,
) -> Option<T> {
    use futures_util::future::{Either, select};

    let Some(mut closing) = client.auth_ctx().refresh_gate.get().map(RefreshGate::closing) else {
        return Some(future.await);
    };
    let future = std::pin::pin!(future);
    let closed = std::pin::pin!(closing.wait_for(|closed| *closed));
    // What `wait_for` gives is not kept past this.
    let rest = match select(future, closed).await {
        Either::Left((done, _)) => return Some(done),
        Either::Right((closed, rest)) => {
            if closed.is_ok() {
                return None;
            }
            rest
        }
    };
    // The gate is gone: nobody can close it any more.
    Some(rest.await)
}
