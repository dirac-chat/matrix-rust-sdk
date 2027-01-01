// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2021 The Matrix.org Foundation C.I.C.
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
    fmt::{self, Debug},
    num::NonZeroUsize,
    time::Duration,
};

use matrix_sdk_common::debug::DebugStructExt;
use ruma::time::Instant;

use crate::http_client::DEFAULT_REQUEST_TIMEOUT;

/// Configuration for requests the `Client` makes.
///
/// This sets how often and for how long a request should be repeated. As well
/// as how long a successful request is allowed to take.
///
/// By default requests are retried indefinitely and use no timeout.
///
/// # Examples
///
/// ```
/// use matrix_sdk::config::RequestConfig;
/// use std::time::Duration;
///
/// // This sets makes requests fail after a single send request and sets the timeout to 30s
/// let request_config = RequestConfig::new()
///     .disable_retry()
///     .timeout(Duration::from_secs(30));
/// ```
#[derive(Copy, Clone)]
pub struct RequestConfig {
    pub(crate) timeout: Option<Duration>,
    pub(crate) read_timeout: Option<Duration>,
    pub(crate) retry_limit: Option<usize>,
    pub(crate) max_retry_time: Option<Duration>,
    pub(crate) max_concurrent_requests: Option<NonZeroUsize>,
    pub(crate) force_auth: bool,
    pub(crate) skip_auth: bool,
    /// Changed for Dirac: see [`RequestConfig::no_replay()`].
    pub(crate) no_replay: bool,
    /// Changed for Dirac: see [`RequestConfig::uncached()`].
    pub(crate) uncached: bool,
    /// Changed for Dirac: see [`RequestConfig::patient_with_refusals()`].
    pub(crate) refusal_patience: Option<Duration>,
    /// Changed for Dirac: see [`RequestConfig::costly()`].
    pub(crate) costly: bool,
    /// Changed for Dirac: see [`RequestConfig::renewed_by_caller()`].
    pub(crate) renewed_by_caller: bool,
    /// Changed for Dirac: see [`RequestConfig::again_when_silent()`].
    pub(crate) again_when_silent: bool,
    /// Changed for Dirac: see [`RequestConfig::waits_until()`].
    pub(crate) waits_until: Option<Instant>,
    /// Changed for Dirac: see [`RequestConfig::ended_when_still()`].
    pub(crate) ended_when_still: bool,
    /// Changed for Dirac: see [`RequestConfig::although_over()`].
    pub(crate) although_over: bool,
}

#[cfg(not(tarpaulin_include))]
impl Debug for RequestConfig {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            timeout,
            read_timeout,
            retry_limit,
            max_retry_time: retry_timeout,
            force_auth,
            max_concurrent_requests,
            skip_auth: skip_optional_auth,
            no_replay,
            uncached,
            refusal_patience,
            costly,
            renewed_by_caller,
            again_when_silent,
            waits_until,
            ended_when_still,
            although_over,
        } = self;

        let waits = waits_until.map(|until| until.saturating_duration_since(Instant::now()));
        let mut res = fmt.debug_struct("RequestConfig");
        res.field("timeout", timeout)
            .maybe_field("read_timeout", read_timeout)
            .maybe_field("retry_limit", retry_limit)
            .maybe_field("max_retry_time", retry_timeout)
            .maybe_field("max_concurrent_requests", max_concurrent_requests)
            .maybe_field("refusal_patience", refusal_patience)
            .maybe_field("waits", &waits);

        if *force_auth {
            res.field("force_auth", &true);
        }

        if *skip_optional_auth {
            res.field("skip_optional_auth", &true);
        }

        if *no_replay {
            res.field("no_replay", &true);
        }

        if *uncached {
            res.field("uncached", &true);
        }

        if *costly {
            res.field("costly", &true);
        }

        if *renewed_by_caller {
            res.field("renewed_by_caller", &true);
        }

        if *again_when_silent {
            res.field("again_when_silent", &true);
        }

        if *ended_when_still {
            res.field("ended_when_still", &true);
        }

        if *although_over {
            res.field("although_over", &true);
        }

        res.finish()
    }
}

impl Default for RequestConfig {
    fn default() -> Self {
        Self {
            timeout: Some(DEFAULT_REQUEST_TIMEOUT),
            read_timeout: None,
            retry_limit: Default::default(),
            max_retry_time: Default::default(),
            max_concurrent_requests: Default::default(),
            force_auth: false,
            skip_auth: false,
            no_replay: false,
            uncached: false,
            refusal_patience: None,
            costly: false,
            renewed_by_caller: false,
            again_when_silent: false,
            waits_until: None,
            ended_when_still: false,
            although_over: false,
        }
    }
}

impl RequestConfig {
    /// Create a new default `RequestConfig`.
    #[must_use]
    pub fn new() -> Self {
        Default::default()
    }

    /// Create a new `RequestConfig` with default values, except the retry limit
    /// which is set to 3.
    #[must_use]
    pub fn short_retry() -> Self {
        Self::default().retry_limit(3)
    }

    /// Changed for Dirac: send the request once: no retry after a transient
    /// error, and none after a token refresh that its `M_UNKNOWN_TOKEN`
    /// answer started, nor over new connections when they are renewed while
    /// it is under way ([`HttpClient::renew_connections`]): it waits for its
    /// answer on the one it went out on. The refresh still happens; the
    /// request's error comes back. For a request whose repeat could undo
    /// what another device did meanwhile, such as an upload of cross-signing
    /// keys.
    ///
    /// [`HttpClient::renew_connections`]: crate::HttpClient::renew_connections
    #[must_use]
    pub fn no_replay(mut self) -> Self {
        self.retry_limit = Some(0);
        self.no_replay = true;
        self
    }

    /// Changed for Dirac: never answer the request from a cache: in a
    /// browser its `fetch` goes with the cache mode `no-store`. (Natively
    /// nothing caches requests.) For a question whose answer decides what
    /// may leave the device, such as whether a room is encrypted.
    #[must_use]
    pub fn uncached(mut self) -> Self {
        self.uncached = true;
        self
    }

    /// Changed for Dirac: while the homeserver, or a proxy in front of it,
    /// refuses the request for a while (a rate limit, whatever its error
    /// code, or 503: unavailable for now), send it again until `patience`
    /// has passed since it was first sent, waiting as the back-off says or
    /// as long as the refusal asks, whatever [`RequestConfig::retry_limit`]
    /// allows. Any other failure (no answer at all, a gateway that cannot
    /// reach the homeserver, an internal error) is sent again only as the
    /// retry limit allows. Honored in a browser too, where requests are otherwise sent
    /// once: there only the refusals are sent again, and any other failure
    /// stands. For a request whose failure ends something the user sees, such
    /// as a sync: a homeserver that answers, even with a refusal, is
    /// reachable.
    #[must_use]
    pub fn patient_with_refusals(mut self, patience: Duration) -> Self {
        self.refusal_patience = Some(patience);
        self
    }

    /// Changed for Dirac: the request costs the homeserver much work (a page
    /// of history, all members of a room), which it goes on with when nobody
    /// waits for the answer anymore. So it is sent again only when none of it
    /// can still be under way: after a refusal for a while (429, 503), when no
    /// connection could be made, as [`RequestConfig::retry_limit`] allows, or
    /// when the device's network changed and its answer cannot come anymore.
    /// Never after a timeout, a lost connection or any other error, nor when
    /// the connections are renewed after a mere silence.
    #[must_use]
    pub fn costly(mut self) -> Self {
        self.costly = true;
        self
    }

    /// Changed for Dirac: when the connections are renewed
    /// ([`HttpClient::renew_if_silent`]), the caller sends the request again
    /// itself, as it wants it then.
    ///
    /// [`HttpClient::renew_if_silent`]: crate::HttpClient::renew_if_silent
    #[must_use]
    pub(crate) fn renewed_by_caller(mut self) -> Self {
        self.renewed_by_caller = true;
        self
    }

    /// Changed for Dirac: send a request that may arrive more than once again
    /// when it was silent for long, see
    /// [`Client::send_until_answered`][crate::Client::send_until_answered].
    #[must_use]
    pub(crate) fn again_when_silent(mut self) -> Self {
        self.again_when_silent = true;
        self
    }

    /// Changed for Dirac: a wait before the request is sent, or sent again,
    /// that would last longer than until then is not waited out: the request
    /// fails with it ([`HttpError::HeldBack`]). For one whose sender holds
    /// what others wait for.
    ///
    /// [`HttpError::HeldBack`]: crate::HttpError::HeldBack
    #[must_use]
    pub(crate) fn waits_until(mut self, until: Instant) -> Self {
        self.waits_until = Some(until);
        self
    }

    /// Changed for Dirac: for an upload of media: it ends when nothing of it
    /// moves for a while, however long it takes in all, and goes over the
    /// client for uploads, if there is one
    /// ([`ClientBuilder::http_client_for_uploads`]). The [`Self::timeout()`]
    /// is only for a body handed over whole, of which nothing is seen: one
    /// whose progress nobody watches.
    ///
    /// [`ClientBuilder::http_client_for_uploads`]: crate::ClientBuilder::http_client_for_uploads
    #[must_use]
    pub(crate) fn ended_when_still(mut self) -> Self {
        self.ended_when_still = true;
        self
    }

    /// Changed for Dirac: send the request also while the session is over
    /// ([`HttpClient::set_session_over`]): for one that asks whether it is,
    /// or that the user asked for.
    ///
    /// [`HttpClient::set_session_over`]: crate::HttpClient::set_session_over
    #[must_use]
    pub fn although_over(mut self) -> Self {
        self.although_over = true;
        self
    }

    /// Changed for Dirac: whether `wait` lasts longer than
    /// [`Self::waits_until()`].
    pub(crate) fn gives_back(&self, wait: Duration) -> bool {
        self.waits_until.is_some_and(|until| Instant::now() + wait > until)
    }

    /// This is a convince method to disable the retries of a request. Setting
    /// the `retry_limit` to `0` has the same effect.
    #[must_use]
    pub fn disable_retry(mut self) -> Self {
        self.retry_limit = Some(0);
        self
    }

    /// The number of times a request should be retried. The default is no
    /// limit.
    #[must_use]
    pub fn retry_limit(mut self, retry_limit: usize) -> Self {
        self.retry_limit = Some(retry_limit);
        self
    }

    /// The total limit of request that are pending or run concurrently. Any
    /// additional request beyond that number will be waiting until another
    /// concurrent requests finished. Requests are queued fairly.
    #[must_use]
    pub fn max_concurrent_requests(mut self, limit: Option<NonZeroUsize>) -> Self {
        self.max_concurrent_requests = limit;
        self
    }

    /// Set the timeout duration for all HTTP requests.
    #[must_use]
    pub fn timeout(mut self, timeout: impl Into<Option<Duration>>) -> Self {
        self.timeout = timeout.into();
        self
    }

    /// Set the read timeout duration for all HTTP requests.
    ///
    /// The timeout applies to each read operation, and resets after a
    /// successful read. This is more appropriate for detecting stalled
    /// connections when the size isn’t known beforehand.
    ///
    /// **IMPORTANT**: note this value can only be applied when the HTTP client
    /// is instantiated, it won't have any effect on a per-request basis.
    #[must_use]
    pub fn read_timeout(mut self, timeout: impl Into<Option<Duration>>) -> Self {
        self.read_timeout = timeout.into();
        self
    }

    /// Set a time limit for how long a request should be retried. The default
    /// is that there isn't a limit, meaning requests are retried forever.
    ///
    /// This is a time-based variant of the [`RequestConfig::retry_limit`]
    /// method.
    #[must_use]
    pub fn max_retry_time(mut self, retry_timeout: Duration) -> Self {
        self.max_retry_time = Some(retry_timeout);
        self
    }

    /// Force sending authorization even if the endpoint does not require it.
    /// Default is only sending authorization if it is required.
    #[must_use]
    pub fn force_auth(mut self) -> Self {
        self.force_auth = true;
        self
    }

    /// Skip sending authorization headers even if the endpoint requires it.
    ///
    /// Default is to send authorization headers if the endpoint accepts or
    /// requires it.
    ///
    /// This is useful for endpoints that may optionally accept authorization
    /// but don't require it.
    ///
    /// Note: [`RequestConfig::force_auth`] takes precedence. If force auth is
    /// set, this value will be ignored.
    #[must_use]
    pub fn skip_auth(mut self) -> Self {
        self.skip_auth = true;
        self
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::RequestConfig;

    #[test]
    fn smoketest() {
        let cfg = RequestConfig::new()
            .force_auth()
            .max_retry_time(Duration::from_secs(32))
            .retry_limit(4)
            .timeout(Duration::from_secs(600))
            .read_timeout(Duration::from_secs(10));

        assert!(cfg.force_auth);
        assert_eq!(cfg.retry_limit, Some(4));
        assert_eq!(cfg.max_retry_time, Some(Duration::from_secs(32)));
        assert_eq!(cfg.timeout, Some(Duration::from_secs(600)));
        assert_eq!(cfg.read_timeout, Some(Duration::from_secs(10)));
    }

    #[test]
    fn testing_retry_settings() {
        let mut cfg = RequestConfig::new();
        assert_eq!(cfg.retry_limit, None);
        cfg = cfg.retry_limit(10);
        assert_eq!(cfg.retry_limit, Some(10));
        cfg = cfg.disable_retry();
        assert_eq!(cfg.retry_limit, Some(0));

        let cfg = RequestConfig::short_retry();
        assert_eq!(cfg.retry_limit, Some(3));
    }
}
