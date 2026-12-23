// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2023 The Matrix.org Foundation C.I.C.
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
    fmt::Debug,
    mem,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use backon::{ExponentialBuilder, Retryable};
use bytes::Bytes;
use bytesize::ByteSize;
use http::header::CONTENT_LENGTH;
#[cfg(not(target_family = "wasm"))]
use reqwest::Certificate;
use reqwest::tls;
use tracing::{debug, info, warn};

use super::{
    DEFAULT_REQUEST_TIMEOUT, HttpClient, PROGRESS_GRANULARITY_BYTES, RequestObserver,
    response_to_http_response,
};
use crate::{
    HttpResult,
    config::RequestConfig,
    error::{HttpError, RetryKind},
};

/// Changed for Dirac: what a request sent with patience with refusals
/// (`RequestConfig::patient_with_refusals`) keeps across its sends.
#[derive(Clone, Copy)]
struct Patience<'a> {
    patience: Duration,
    first_sent: ruma::time::Instant,
    /// The most sends after failures other than refusals for a while, the
    /// first send included.
    retry_limit: usize,
    /// How many such failures there were.
    other_failures: &'a std::sync::atomic::AtomicUsize,
}

impl HttpClient {
    pub(super) async fn send_request(
        &self,
        request: http::Request<Bytes>,
        config: RequestConfig,
        observer: RequestObserver,
        guard: Option<super::DispatchGuard>,
        sends: &super::Sends,
        check_error: fn(http::Response<Bytes>) -> HttpResult<http::Response<Bytes>>,
    ) -> HttpResult<http::Response<Bytes>> {
        // some functions split out so they only get compiled once, not
        // monomorphized per request type
        fn make_backoff(config: &RequestConfig) -> ExponentialBuilder {
            // These values were picked because we used to use the `backoff`
            // crate, those were defined here:
            // https://docs.rs/backoff/0.4.0/backoff/default/index.html
            let mut backoff = ExponentialBuilder::new()
                .with_min_delay(Duration::from_millis(500))
                .with_max_delay(Duration::from_secs(60))
                .with_total_delay(Some(Duration::from_secs(15 * 60)))
                .without_max_times();

            // Let's now apply any override the user or the SDK might have set.
            if let Some(max_delay) = config.max_retry_time {
                backoff = backoff.with_max_delay(max_delay)
            }

            if config.refusal_patience.is_some() {
                // Changed for Dirac: under patience with refusals the waits
                // stay short, and the retry limit counts only the failures
                // other than refusals for a while (`adjust_backoff`).
                backoff = backoff.with_max_delay(
                    config
                        .max_retry_time
                        .unwrap_or(super::PATIENT_WAIT_MAX)
                        .min(super::PATIENT_WAIT_MAX),
                );
            } else if let Some(max_times) = config.retry_limit {
                // Backon behaves a bit differently to our own handcrafted max
                // retry logic. We were counting from one while `backon` counts
                // from zero.
                backoff = backoff.with_max_times(max_times.saturating_sub(1))
            }

            backoff
        }
        async fn send_request_inner(
            http_client: &reqwest::Client,
            request: &http::Request<Bytes>,
            timeout: Option<Duration>,
            retry_count: &AtomicU64,
            observer: RequestObserver,
            guard: Option<super::DispatchGuard>,
        ) -> HttpResult<http::Response<Bytes>> {
            let num_attempt = retry_count.fetch_add(1, Ordering::SeqCst);
            debug!(num_attempt, "Sending request");
            let before = ruma::time::Instant::now();

            let response = execute_request(http_client, request, timeout, observer, guard).await?;

            let request_duration = ruma::time::Instant::now().saturating_duration_since(before);

            let status_code = response.status();
            let response_size = ByteSize(response.body().len().try_into().unwrap_or(u64::MAX));
            tracing::Span::current()
                .record("status", status_code.as_u16())
                .record("response_size", response_size.display().si_short().to_string())
                .record("request_duration", tracing::field::debug(request_duration));

            // Record interesting headers. If you add more headers, ensure
            // they're not confidential.
            for (header_name, header_value) in response.headers() {
                let header_name = header_name.as_str().to_lowercase();

                // Header added in case of OAuth 2.0 authentication failure, so
                // we can correlate failures with a Sentry event emitted by the
                // OAuth 2.0 authentication server.
                if header_name == "x-sentry-event-id" {
                    tracing::Span::current()
                        .record("sentry_event_id", header_value.to_str().unwrap_or("<???>"));
                }
            }

            Ok(response)
        }
        fn adjust_backoff(
            err: &HttpError,
            backon_suggested_timeout: Option<Duration>,
            has_retry_limit: bool,
            patience: Option<Patience<'_>>,
        ) -> Option<Duration> {
            // Changed for Dirac: see `RequestConfig::patient_with_refusals`.
            if let Some(patience) = patience {
                return match err.retry_kind() {
                    RetryKind::Transient { retry_after } if super::refused_for_a_while(err) => {
                        super::within_patience(
                            patience.patience,
                            patience.first_sent,
                            retry_after,
                            backon_suggested_timeout,
                        )
                    }
                    RetryKind::Transient { retry_after } => {
                        // The first send is not a retry.
                        let retries = patience.other_failures.fetch_add(1, Ordering::SeqCst) + 1;
                        (retries < patience.retry_limit)
                            .then(|| match retry_after {
                                Some(_) => super::within_patience(
                                    patience.patience,
                                    patience.first_sent,
                                    retry_after,
                                    None,
                                ),
                                None => backon_suggested_timeout,
                            })
                            .flatten()
                    }
                    RetryKind::NetworkFailure => {
                        let retries = patience.other_failures.fetch_add(1, Ordering::SeqCst) + 1;
                        (retries < patience.retry_limit)
                            .then_some(backon_suggested_timeout)
                            .flatten()
                    }
                    RetryKind::Permanent => None,
                };
            }
            match err.retry_kind() {
                RetryKind::Transient { retry_after } => {
                    // This bit is somewhat tricky but it's necessary so we
                    // respect the `max_times` limit from `backon`.
                    //
                    // The exponential backoff in `backon` is implemented as an
                    // iterator that returns `None` when we hit the `max_times`
                    // limit; if it returned `None`, that means we ran out of
                    // attempts. So it's necessary to only override the
                    // `backon_suggested_timeout` if it's `Some`.
                    if backon_suggested_timeout.is_some() {
                        retry_after.or(backon_suggested_timeout)
                    } else {
                        None
                    }
                }
                RetryKind::Permanent => None,
                RetryKind::NetworkFailure => {
                    // If we ran into a network failure, only retry if there's
                    // some retry limit associated to this request's
                    // configuration; otherwise, we would end up running an
                    // infinite loop of network requests in offline mode.
                    if has_retry_limit { backon_suggested_timeout } else { None }
                }
            }
        }

        let retry_count = AtomicU64::new(1);

        let send_request = || {
            sends.waiting.send_replace(false);
            let observer = observer.clone();
            let guard = guard.clone();
            async {
                // Changed for Dirac: the client in use now, for each send; and
                // sent again over the one that replaces it, where it can be:
                // not one to be sent once (`RequestConfig::no_replay`).
                let (observer, guard) = (observer, guard);
                let guarded = guard.is_some();
                let again = !config.renewed_by_caller
                    && (guarded || !config.no_replay)
                    && super::sent_again_when_renewed(request.method(), request.uri().path());
                let gate = super::gate::gate_for(request.uri());
                let mut renewals = self.connections.renewals.subscribe();
                let mut sent;
                let response = loop {
                    // Changed for Dirac: nothing goes to a homeserver that
                    // limits the rate until its pause is over (`gate`).
                    if let Some(gate) = &gate {
                        sends.waiting.send_replace(true);
                        let (method, path) = (request.method().as_str(), request.uri().path());
                        let waited =
                            gate.pass(&self.limits, method, path, config.waits_until).await;
                        sends.waiting.send_replace(false);
                        let waited = waited.map_err(HttpError::held_back)?;
                        // What the guard admitted was decided before the wait.
                        if waited && guarded {
                            return Err(HttpError::DispatchRefused);
                        }
                    }
                    sent = ruma::time::Instant::now();
                    let super::Renewals { all, moved } = *renewals.borrow_and_update();
                    let client = self.client_for(&request);
                    let sending = send_request_inner(
                        &client,
                        &request,
                        config.timeout,
                        &retry_count,
                        observer.clone(),
                        guard.clone(),
                    );
                    tokio::select! {
                        response = sending => {
                            break response.inspect_err(|error| self.note_not_sent(error))?;
                        }
                        Ok(_) = renewals.wait_for(|now| {
                            // The homeserver may still be at work on a costly
                            // one, whose answer comes over the connection it
                            // has unless that is gone.
                            now.moved != moved || !config.costly && now.all != all
                        }), if again => {
                            // Prepared anew first, see `DispatchGuard`.
                            if guarded {
                                return Err(HttpError::DispatchRefused);
                            }
                            debug!("The connections were renewed, sending the request again");
                        }
                    }
                };
                self.note_answered(gate.as_deref(), request.uri().path(), sent, &response);
                check_error(response)
            }
        };

        let guarded = guard.is_some();
        let has_retry_limit = config.retry_limit.is_some();
        let first_sent = ruma::time::Instant::now();
        let other_failures = std::sync::atomic::AtomicUsize::new(0);
        let patience = config.refusal_patience.map(|patience| Patience {
            patience,
            first_sent,
            retry_limit: config.retry_limit.unwrap_or(0),
            other_failures: &other_failures,
        });

        // Changed for Dirac: see `RequestConfig::waits_until`.
        let given_back = std::sync::OnceLock::new();
        let answered = send_request
            .retry(make_backoff(&config))
            .adjust(|err, backon_suggested_timeout| {
                // Changed for Dirac: see `HttpClient::refusals`.
                if patience.is_some() && super::refused_for_a_while(err) {
                    self.note_patient_send(true);
                }
                // Changed for Dirac: see `HttpClient::end_requests`, and
                // `DispatchGuard`.
                if self.requests_end() && !sends.is_refresh || guarded {
                    return None;
                }
                // Changed for Dirac: see `RequestConfig::costly`.
                if config.costly && !super::refused_for_a_while(err) && !err.is_not_connected() {
                    return None;
                }
                let wait =
                    adjust_backoff(err, backon_suggested_timeout, has_retry_limit, patience)?;
                // Changed for Dirac: a patient request also waits for the
                // homeserver's gate before it is sent again; that wait counts
                // against its patience.
                match &patience {
                    Some(patience) if super::refused_for_a_while(err) => {
                        self.patient_wait(&request, patience.patience, patience.first_sent, wait)
                    }
                    _ => Some(wait),
                }
                .filter(|wait| !config.gives_back(*wait) || given_back.set(*wait).is_err())
            })
            .notify(|error, duration| {
                sends.waiting.send_replace(true);
                warn!("Error {error:?} received, will retry in {duration:?}");
            })
            .await;
        if patience.is_some() && answered.is_ok() {
            self.note_patient_send(false);
        }
        answered.map_err(|error| match given_back.into_inner() {
            Some(wait) => error.given_back(wait),
            None => error,
        })
    }
}

#[cfg(not(target_family = "wasm"))]
impl HttpClient {
    /// Create a new client, using `settings` to configure the underlying
    /// [`reqwest::Client`] and `request_config` as the default config of
    /// each request, including its timeouts.
    pub fn with_settings(
        mut settings: HttpSettings,
        request_config: RequestConfig,
    ) -> Result<Self, HttpError> {
        settings.apply_timeouts(&request_config);
        Ok(Self::new(settings.make_client()?, request_config))
    }
}

/// Interval between two HTTP/2 PING frames sent on a connection, used to
/// detect connections which became dead, for instance after a network change.
#[cfg(not(target_family = "wasm"))]
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Time to wait for the acknowledgement of an HTTP/2 PING frame before closing
/// the connection.
#[cfg(not(target_family = "wasm"))]
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(not(target_family = "wasm"))]
/// Settings used to build the underlying [`reqwest::Client`].
#[derive(Clone, Debug)]
pub struct HttpSettings {
    /// Accept invalid TLS certificates. Dangerous, only use for testing.
    pub disable_ssl_verification: bool,
    /// URL of a proxy to route all requests through.
    pub proxy: Option<String>,
    /// User agent to send, defaults to `matrix-rust-sdk`.
    pub user_agent: Option<String>,
    /// Total timeout for a request. Overridden by the [`RequestConfig`] the
    /// client is built with.
    pub(crate) timeout: Option<Duration>,
    /// Timeout for each read operation. Overridden by the [`RequestConfig`]
    /// the client is built with.
    pub(crate) read_timeout: Option<Duration>,
    /// Extra root certificates to trust.
    pub additional_root_certificates: Vec<Certificate>,
    /// Only trust `additional_root_certificates`, not the built-in ones.
    pub disable_built_in_root_certificates: bool,
}

#[cfg(not(target_family = "wasm"))]
impl Default for HttpSettings {
    fn default() -> Self {
        Self {
            disable_ssl_verification: false,
            proxy: None,
            user_agent: None,
            timeout: Some(DEFAULT_REQUEST_TIMEOUT),
            read_timeout: None,
            additional_root_certificates: Default::default(),
            disable_built_in_root_certificates: false,
        }
    }
}

#[cfg(not(target_family = "wasm"))]
impl HttpSettings {
    /// Use the timeouts of `request_config`, since `reqwest` only supports
    /// setting a read timeout on the whole client, not per request.
    pub(crate) fn apply_timeouts(&mut self, request_config: &RequestConfig) {
        self.timeout = request_config.timeout;
        self.read_timeout = request_config.read_timeout;
    }

    /// Build a client with the specified configuration.
    pub(crate) fn make_client(&self) -> Result<reqwest::Client, HttpError> {
        let user_agent = self.user_agent.clone().unwrap_or_else(|| "matrix-rust-sdk".to_owned());
        let mut http_client = reqwest::Client::builder()
            .user_agent(user_agent)
            // As recommended by BCP 195. See:
            // https://datatracker.ietf.org/doc/bcp195/
            .min_tls_version(tls::Version::TLS_1_2)
            // Send HTTP/2 PING frames so that a connection which became dead
            // (e.g. after a network change) is detected and removed from the
            // pool, instead of new requests being multiplexed on it until the
            // OS times out the socket. Idle connections are pinged too, so the
            // first request after a network change isn't stuck. This has no
            // effect on HTTP/1.1 connections. See:
            // https://github.com/matrix-org/matrix-rust-sdk/issues/7542
            .http2_keep_alive_interval(HTTP2_KEEP_ALIVE_INTERVAL)
            .http2_keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT)
            .http2_keep_alive_while_idle(true)
            // Changed for Dirac: a request goes again only when the SDK
            // decides so (`RequestConfig`), never by reqwest's own retry of
            // a refused HTTP/2 stream, which would send a body again after
            // its caller has decided it must not go.
            .retry(reqwest::retry::never());

        if let Some(timeout) = self.timeout {
            http_client = http_client.timeout(timeout);
        }

        if let Some(read_timeout) = self.read_timeout {
            http_client = http_client.read_timeout(read_timeout);
        }

        if self.disable_ssl_verification {
            warn!("SSL verification disabled in the HTTP client!");
            http_client = http_client.danger_accept_invalid_certs(true);
        }

        http_client = if self.disable_built_in_root_certificates {
            info!("Built-in root certificates disabled in the HTTP client.");
            http_client.tls_certs_only(self.additional_root_certificates.clone())
        } else {
            http_client.tls_certs_merge(self.additional_root_certificates.clone())
        };

        if let Some(p) = &self.proxy {
            info!(proxy_url = p, "Setting the proxy for the HTTP client");
            http_client = http_client.proxy(reqwest::Proxy::all(p.as_str())?);
        }

        Ok(http_client.build()?)
    }
}

pub(super) async fn execute_request(
    client: &reqwest::Client,
    request: &http::Request<Bytes>,
    timeout: Option<Duration>,
    observer: RequestObserver,
    guard: Option<super::DispatchGuard>,
) -> Result<http::Response<Bytes>, HttpError> {
    use std::convert::Infallible;

    use futures_util::stream;

    let request = request.clone();
    let request = {
        // Changed for Dirac: in chunks only while someone watches: a body handed
        // over whole can be sent again by the HTTP client itself, when the kept
        // connection it took turns out to be closed.
        let watched = observer.send.filter(|progress| progress.subscriber_count() > 0);
        let mut request = if let Some(send_progress) = watched {
            let content_length = request.body().len();
            send_progress.update(|p| p.total += content_length);

            // Make sure any concurrent futures in the same task get a chance to
            // also add to the progress total before the first chunks are pulled
            // out of the body stream.
            tokio::task::yield_now().await;

            let mut req = reqwest::Request::try_from(request.map(|body| {
                let chunks = stream::iter(BytesChunks::new(body, PROGRESS_GRANULARITY_BYTES).map(
                    move |chunk| -> Result<_, Infallible> {
                        send_progress.update(|p| p.current += chunk.len());
                        Ok(chunk)
                    },
                ));
                reqwest::Body::wrap_stream(chunks)
            }))?;

            // When streaming the request, reqwest / hyper doesn't know how
            // large the body is, so it doesn't set the content-length header
            // (required by some servers). Set it manually.
            req.headers_mut().insert(CONTENT_LENGTH, content_length.into());

            req
        } else {
            reqwest::Request::try_from(request)?
        };

        *request.timeout_mut() = timeout;
        request
    };

    // Changed for Dirac: the last check before the body is handed to the
    // transport, after every wait above (see `DispatchGuard`).
    let _admitted = match guard {
        Some(guard) => Some(guard().ok_or(HttpError::DispatchRefused)?),
        None => None,
    };
    let response = client.execute(request).await?;
    Ok(response_to_http_response(response, observer.recv).await?)
}

struct BytesChunks {
    bytes: Bytes,
    size: usize,
}

impl BytesChunks {
    fn new(bytes: Bytes, size: usize) -> Self {
        assert_ne!(size, 0);
        Self { bytes, size }
    }
}

impl Iterator for BytesChunks {
    type Item = Bytes;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.is_empty() {
            None
        } else if self.bytes.len() < self.size {
            Some(mem::take(&mut self.bytes))
        } else {
            Some(self.bytes.split_to(self.size))
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::BytesChunks;

    #[test]
    fn test_bytes_chunks() {
        let bytes = Bytes::new();
        assert!(BytesChunks::new(bytes, 1).collect::<Vec<_>>().is_empty());

        let bytes = Bytes::from_iter([1, 2]);
        assert_eq!(BytesChunks::new(bytes, 2).collect::<Vec<_>>(), [Bytes::from_iter([1, 2])]);

        let bytes = Bytes::from_iter([1, 2]);
        assert_eq!(BytesChunks::new(bytes, 3).collect::<Vec<_>>(), [Bytes::from_iter([1, 2])]);

        let bytes = Bytes::from_iter([1, 2, 3]);
        assert_eq!(
            BytesChunks::new(bytes, 1).collect::<Vec<_>>(),
            [Bytes::from_iter([1]), Bytes::from_iter([2]), Bytes::from_iter([3])]
        );

        let bytes = Bytes::from_iter([1, 2, 3]);
        assert_eq!(
            BytesChunks::new(bytes, 2).collect::<Vec<_>>(),
            [Bytes::from_iter([1, 2]), Bytes::from_iter([3])]
        );

        let bytes = Bytes::from_iter([1, 2, 3, 4]);
        assert_eq!(
            BytesChunks::new(bytes, 2).collect::<Vec<_>>(),
            [Bytes::from_iter([1, 2]), Bytes::from_iter([3, 4])]
        );
    }
}
