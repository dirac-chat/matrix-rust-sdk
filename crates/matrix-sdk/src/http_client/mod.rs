// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2020 The Matrix.org Foundation C.I.C.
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
    any::type_name,
    borrow::Cow,
    fmt::Debug,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use bytesize::ByteSize;
use eyeball::SharedObservable;
use http::Method;
use matrix_sdk_base::SendOutsideWasm;
use ruma::api::{
    IncomingResponse, OutgoingRequest, OutgoingRequestExt, SupportedVersions,
    auth_scheme::{self, AuthScheme, SendAccessToken},
    error::{DeserializationError, FromHttpResponseError, IntoHttpError},
    path_builder,
};
use tokio::sync::{Semaphore, SemaphorePermit};
use tracing::{Instrument, debug, error, field::debug, trace};

use crate::{HttpResult, config::RequestConfig, error::HttpError};

#[cfg(not(target_family = "wasm"))]
mod native;
#[cfg(target_family = "wasm")]
mod wasm;

#[cfg(not(target_family = "wasm"))]
pub use native::HttpSettings;

pub(crate) const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Changed for Dirac: decides, synchronously and right before a request's
/// body is handed to the transport, whether it may still go; `None` refuses
/// it with [`HttpError::DispatchRefused`], and the ticket it returns is held
/// until the request ended (see
/// [`crate::client::futures::SendRequest::with_dispatch_guard`]).
#[cfg(not(target_family = "wasm"))]
pub(crate) type DispatchGuard = Arc<dyn Fn() -> Option<DispatchTicket> + Send + Sync>;
/// Changed for Dirac: see the other definition; the web runs on one thread.
#[cfg(target_family = "wasm")]
pub(crate) type DispatchGuard = Arc<dyn Fn() -> Option<DispatchTicket>>;

/// Changed for Dirac: held while a request its [`DispatchGuard`] admitted is
/// being handed over; what the guard counted ends when it is dropped.
pub(crate) struct DispatchTicket(Option<TicketEnd>);

#[cfg(not(target_family = "wasm"))]
type TicketEnd = Box<dyn FnOnce() + Send>;
/// Changed for Dirac: the web runs on one thread, and the client is not
/// `Send` there.
#[cfg(target_family = "wasm")]
type TicketEnd = Box<dyn FnOnce()>;

impl DispatchTicket {
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn new(end: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(end)))
    }

    #[cfg(target_family = "wasm")]
    pub(crate) fn new(end: impl FnOnce() + 'static) -> Self {
        Self(Some(Box::new(end)))
    }
}

impl Drop for DispatchTicket {
    fn drop(&mut self) {
        if let Some(end) = self.0.take() {
            end();
        }
    }
}

#[derive(Clone, Debug)]
struct MaybeSemaphore(Arc<Option<Semaphore>>);

#[allow(dead_code)] // false-positive lint: we never use it but only hold it for the drop
struct MaybeSemaphorePermit<'a>(Option<SemaphorePermit<'a>>);

impl MaybeSemaphore {
    fn new(max: Option<NonZeroUsize>) -> Self {
        let inner = max.map(|i| Semaphore::new(i.into()));
        MaybeSemaphore(Arc::new(inner))
    }

    async fn acquire(&self) -> MaybeSemaphorePermit<'_> {
        match self.0.as_ref() {
            Some(inner) => {
                // This can only ever error if the semaphore was closed, which
                // we never do, so we can safely ignore any error case
                MaybeSemaphorePermit(inner.acquire().await.ok())
            }
            None => MaybeSemaphorePermit(None),
        }
    }
}

/// An HTTP client that sends requests with the retry and concurrency limits
/// of a [`RequestConfig`].
#[derive(Clone, Debug)]
pub struct HttpClient {
    pub(crate) inner: reqwest::Client,
    /// The client for requests that carry a body, when one was given.
    bodies: Option<reqwest::Client>,
    pub(crate) request_config: RequestConfig,
    concurrent_request_semaphore: MaybeSemaphore,
    next_request_id: Arc<AtomicU64>,
    /// Changed for Dirac: see [`Self::refusals`].
    refusals: SharedObservable<Option<Refusals>>,
}

/// Changed for Dirac: refusals of requests sent with patience with refusals
/// ([`RequestConfig::patient_with_refusals`], the sync's) since the last
/// such request the homeserver answered ([`HttpClient::refusals`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusals {
    /// When the first came.
    pub first: ruma::time::Instant,
    /// When the latest came.
    pub last: ruma::time::Instant,
}

impl Refusals {
    /// How long the homeserver is known to have refused: from the first
    /// refusal to the latest. A homeserver that takes requests again is
    /// known to only once it answers one, which may be some seconds after
    /// the latest refusal; that wait does not count.
    pub fn lasted(&self) -> Duration {
        self.last.saturating_duration_since(self.first)
    }
}

impl HttpClient {
    pub(crate) fn new(inner: reqwest::Client, request_config: RequestConfig) -> Self {
        HttpClient {
            inner,
            bodies: None,
            request_config,
            concurrent_request_semaphore: MaybeSemaphore::new(
                request_config.max_concurrent_requests,
            ),
            next_request_id: AtomicU64::new(0).into(),
            refusals: SharedObservable::new(None),
        }
    }

    /// Changed for Dirac: the refusals of requests sent with patience with
    /// refusals ([`RequestConfig::patient_with_refusals`], the sync's) since
    /// the last such request the homeserver answered; `None` once one is.
    /// A refusal that lasts is told by this rather than by the request,
    /// which goes on being sent.
    pub fn refusals(&self) -> eyeball::Subscriber<Option<Refusals>> {
        self.refusals.subscribe()
    }

    /// Changed for Dirac: notes what came of a send of a request sent with
    /// patience with refusals ([`Self::refusals`]): a refusal for a while, or
    /// an answer. Any other failure changes nothing.
    pub(crate) fn note_patient_send(&self, refused: bool) {
        if !refused {
            self.refusals.set_if_not_eq(None);
            return;
        }
        let now = ruma::time::Instant::now();
        let first = self.refusals.get().map_or(now, |refusals| refusals.first);
        self.refusals.set(Some(Refusals { first, last: now }));
    }

    /// The underlying [`reqwest::Client`].
    pub fn raw(&self) -> &reqwest::Client {
        &self.inner
    }

    /// The [`reqwest::Client`] for requests that carry a body: the one given
    /// for them ([`ClientBuilder::http_client_for_bodies`]), else
    /// [`Self::raw`].
    ///
    /// [`ClientBuilder::http_client_for_bodies`]: crate::ClientBuilder::http_client_for_bodies
    pub fn raw_for_bodies(&self) -> &reqwest::Client {
        self.bodies.as_ref().unwrap_or(&self.inner)
    }

    /// Sends the requests that carry a body over `bodies`, when given.
    pub(crate) fn with_client_for_bodies(mut self, bodies: Option<reqwest::Client>) -> Self {
        self.bodies = bodies;
        self
    }

    /// The client that sends `request`: the one for bodies when it carries
    /// one and that client was given, else the underlying one.
    #[cfg_attr(target_family = "wasm", allow(dead_code))]
    pub(crate) fn client_for(&self, request: &http::Request<Bytes>) -> &reqwest::Client {
        match &self.bodies {
            Some(bodies) if !request.body().is_empty() => bodies,
            _ => &self.inner,
        }
    }

    fn get_request_id(&self) -> String {
        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);
        format!("REQ-{request_id}")
    }

    fn serialize_request<R>(
        &self,
        request: R,
        config: RequestConfig,
        homeserver: String,
        access_token: Option<&str>,
        path_builder_input: <R::PathBuilder as path_builder::PathBuilder>::Input<'_>,
    ) -> Result<http::Request<Bytes>, IntoHttpError>
    where
        R: OutgoingRequest + Debug,
        R::Authentication: SupportedAuthScheme,
    {
        trace!(request_type = type_name::<R>(), "Serializing request");

        let send_access_token = match access_token {
            Some(access_token) => match (config.force_auth, config.skip_auth) {
                (true, true) | (true, false) => SendAccessToken::Always(access_token),
                (false, true) => SendAccessToken::None,
                (false, false) => SendAccessToken::IfRequired(access_token),
            },
            None => SendAccessToken::None,
        };
        let authentication_input = R::Authentication::authentication_input(send_access_token);

        let request = request
            .try_into_http_request::<BytesMut>(
                &homeserver,
                authentication_input,
                path_builder_input,
            )?
            .map(|body| body.freeze());

        Ok(request)
    }

    pub(crate) fn send<R>(
        &self,
        request: R,
        config: Option<RequestConfig>,
        homeserver: String,
        access_token: Option<&str>,
        path_builder_input: <R::PathBuilder as path_builder::PathBuilder>::Input<'_>,
        send_progress: SharedObservable<TransmissionProgress>,
        guard: Option<DispatchGuard>,
    ) -> impl Future<Output = Result<R::IncomingResponse, HttpError>>
    where
        R: OutgoingRequest + Debug,
        R::Authentication: SupportedAuthScheme,
        HttpError: From<FromHttpResponseError<R::EndpointError>>,
    {
        let config = config.unwrap_or(self.request_config);

        async move {
            let request = self
                .serialize_request(request, config, homeserver, access_token, path_builder_input)
                .map_err(HttpError::IntoHttp)?;
            self.send_http_request::<R::IncomingResponse>(request, config, send_progress, guard)
                .await
        }
        .instrument(make_span(self, &config))
    }

    /// Send an already built HTTP request and return the body of the
    /// response.
    ///
    /// The request goes through the same machinery as the Matrix API
    /// requests: it's retried according to the [`RequestConfig`], and
    /// concurrent requests are limited the same way.
    ///
    /// If `config` is `None`, the default config of this client is used.
    pub fn send_raw(
        &self,
        request: http::Request<Bytes>,
        config: Option<RequestConfig>,
    ) -> impl Future<Output = Result<Vec<u8>, HttpError>> {
        let config = config.unwrap_or(self.request_config);

        async move {
            let response = self
                .send_http_request::<RawResponse>(request, config, Default::default(), None)
                .await?;
            Ok(response.0)
        }
        .instrument(make_span(self, &config))
    }

    async fn send_http_request<R>(
        &self,
        request: http::Request<Bytes>,
        config: RequestConfig,
        send_progress: SharedObservable<TransmissionProgress>,
        guard: Option<DispatchGuard>,
    ) -> Result<R, HttpError>
    where
        R: IncomingResponse,
        HttpError: From<FromHttpResponseError<R::EndpointError>>,
    {
        // some functions split out so they only get compiled once, not
        // monomorphized per response type
        fn record_request_uri_and_size(request: &http::Request<Bytes>) {
            let method = request.method();

            let mut uri_parts = request.uri().clone().into_parts();

            // Erase the query parameters for the sake of secrecy (in case a
            // token is present).
            if let Some(path_and_query) = &mut uri_parts.path_and_query {
                *path_and_query =
                    path_and_query.path().try_into().expect("path is valid PathAndQuery");
            }

            let uri = http::Uri::from_parts(uri_parts).expect("created from valid URI");

            let span = tracing::Span::current();
            span.record("method", debug(method)).record("uri", uri.to_string());

            // POST, PUT, PATCH are the only methods that are reasonably used in
            // conjunction with request bodies
            if [Method::POST, Method::PUT, Method::PATCH].contains(method) {
                let request_size = request.body().len().try_into().unwrap_or(u64::MAX);
                span.record(
                    "request_size",
                    ByteSize(request_size).display().si_short().to_string(),
                );
            }
        }
        // these macros expand to a lot of code, also want to skip
        // monomorphization for them even though they might look super simple
        fn log_got_response() {
            debug!("Got response");
        }
        fn log_error(e: &HttpError) {
            error!("Error while sending request: {e:?}");
        }

        record_request_uri_and_size(&request);

        // will be automatically dropped at the end of this function
        let _handle = self.concurrent_request_semaphore.acquire().await;

        // There's a bunch of state in send_request, factor out a pinned
        // inner future to reduce the size of futures that await this
        // function.
        match Box::pin(self.send_request::<R>(request, config, send_progress, guard)).await {
            Ok(response) => {
                log_got_response();
                Ok(response)
            }
            Err(e) => {
                log_error(&e);
                Err(e)
            }
        }
    }
}

// Split out so it only gets compiled once, not monomorphized per request type.
fn make_span(client: &HttpClient, config: &RequestConfig) -> tracing::Span {
    tracing::info_span!(
        "send",
        uri = tracing::field::Empty,
        ?config,
        method = tracing::field::Empty,
        request_id = client.get_request_id(),
        request_size = tracing::field::Empty,
        request_duration = tracing::field::Empty,
        status = tracing::field::Empty,
        response_size = tracing::field::Empty,
        sentry_event_id = tracing::field::Empty
    )
}

/// The raw body of a response to a request sent with
/// [`HttpClient::send_raw()`].
struct RawResponse(Vec<u8>);

impl IncomingResponse for RawResponse {
    type EndpointError = ruma::api::error::Error;

    fn try_from_http_response_inner(
        response: http::Response<&[u8]>,
    ) -> Result<Self, DeserializationError> {
        Ok(Self(response.body().to_vec()))
    }
}

/// Progress of sending or receiving a payload.
#[derive(Clone, Copy, Debug, Default)]
pub struct TransmissionProgress {
    /// How many bytes were already transferred.
    pub current: usize,
    /// How many bytes there are in total.
    pub total: usize,
}

/// Parses the response headers as `XMLHttpRequest.getAllResponseHeaders()`
/// returns them: one `name: value` per line, lines separated by CRLF. Lines
/// that are not a valid header are skipped.
#[cfg(any(target_family = "wasm", test))]
fn parse_header_lines(lines: &str) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    for line in lines.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(name.trim().as_bytes()),
            http::HeaderValue::from_str(value.trim()),
        ) {
            headers.append(name, value);
        }
    }
    headers
}

async fn response_to_http_response(
    mut response: reqwest::Response,
) -> Result<http::Response<Bytes>, reqwest::Error> {
    let status = response.status();

    let mut http_builder = http::Response::builder().status(status);
    let headers = http_builder.headers_mut().expect("Can't get the response builder headers");

    for (k, v) in response.headers_mut().drain() {
        if let Some(key) = k {
            headers.insert(key, v);
        }
    }

    let body = response.bytes().await?;

    Ok(http_builder.body(body).expect("Can't construct a response using the given body"))
}

/// Marker trait to identify the authentication schemes that the
/// [`Client`](crate::Client) supports.
///
/// This trait can also be implemented for custom [`AuthScheme`]s if necessary.
pub trait SupportedAuthScheme: AuthScheme {
    /// Get the [`AuthScheme::Input`] from the access token.
    fn authentication_input(access_token: SendAccessToken<'_>) -> Self::Input<'_>;
}

impl SupportedAuthScheme for auth_scheme::NoAccessToken {
    fn authentication_input(access_token: SendAccessToken<'_>) -> Self::Input<'_> {
        access_token
    }
}

impl SupportedAuthScheme for auth_scheme::AccessToken {
    fn authentication_input(access_token: SendAccessToken<'_>) -> Self::Input<'_> {
        access_token
    }
}

impl SupportedAuthScheme for auth_scheme::AccessTokenOptional {
    fn authentication_input(access_token: SendAccessToken<'_>) -> Self::Input<'_> {
        access_token
    }
}

impl SupportedAuthScheme for auth_scheme::AppserviceToken {
    fn authentication_input(access_token: SendAccessToken<'_>) -> Self::Input<'_> {
        access_token
    }
}

impl SupportedAuthScheme for auth_scheme::AppserviceTokenOptional {
    fn authentication_input(access_token: SendAccessToken<'_>) -> Self::Input<'_> {
        access_token
    }
}

impl SupportedAuthScheme for auth_scheme::NoAuthentication {
    fn authentication_input(_access_token: SendAccessToken<'_>) -> Self::Input<'_> {}
}

/// Marker trait to identify the path builders that the
/// [`Client`](crate::Client) supports.
///
/// This trait can also be implemented for custom
/// [`PathBuilder`](path_builder::PathBuilder)s if necessary.
pub trait SupportedPathBuilder: path_builder::PathBuilder {
    /// Get the [`PathBuilder::Input`](path_builder::PathBuilder::Input) from
    /// the [`Client`](crate::Client).
    fn get_path_builder_input(
        client: &crate::Client,
        skip_auth: bool,
    ) -> impl Future<Output = HttpResult<Self::Input<'static>>> + SendOutsideWasm;
}

impl SupportedPathBuilder for path_builder::VersionHistory {
    async fn get_path_builder_input(
        client: &crate::Client,
        skip_auth: bool,
    ) -> HttpResult<Cow<'static, SupportedVersions>> {
        // We always enable "failsafe" mode for the GET /versions requests in
        // this function. It disables trying to refresh the access token for
        // those requests, to avoid possible deadlocks.

        if !client.auth_ctx().has_valid_access_token() {
            // Try to get the value in the cache.
            if let Ok(Some(versions)) = client.supported_versions_cached().await {
                return Ok(Cow::Owned(versions));
            }

            // The request will skip auth so we might not get all the supported
            // features, so just fetch the supported versions and don't cache
            // them.
            let response = client.fetch_server_versions_inner(true, None).await?;

            Ok(Cow::Owned(response.as_supported_versions()))
        } else if skip_auth {
            let cached_versions = client.supported_versions_cached().await;

            let versions = if let Ok(Some(versions)) = cached_versions {
                versions
            } else {
                // If we're skipping auth we might not get all the supported
                // features, so just fetch the versions and don't cache them.
                let request_config = RequestConfig::default().retry_limit(5).skip_auth();
                let response =
                    client.fetch_server_versions_inner(true, Some(request_config)).await?;

                response.as_supported_versions()
            };

            Ok(Cow::Owned(versions))
        } else {
            client.supported_versions_inner(true).await.map(Cow::Owned)
        }
    }
}

impl SupportedPathBuilder for path_builder::SinglePath {
    async fn get_path_builder_input(_client: &crate::Client, _skip_auth: bool) -> HttpResult<()> {
        Ok(())
    }
}

/// Changed for Dirac: the total deadline a request gets in the browser. Its
/// timer counts milliseconds in a `u32` (some 49 days); a longer one, such as
/// the `Duration::MAX` a media download asks for to have none, would stop the
/// worker where the timer is made, before the request goes. It means no total
/// deadline.
#[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
pub(crate) fn browser_deadline(timeout: Option<Duration>) -> Option<Duration> {
    timeout.filter(|limit| u32::try_from(limit.as_millis()).is_ok())
}

/// Changed for Dirac: the longest wait between two sends of a request
/// refused for a while ([`RequestConfig::patient_with_refusals`]) that gave
/// no wait of its own.
pub(crate) const PATIENT_WAIT_MAX: Duration = Duration::from_secs(5);

/// Changed for Dirac: whether `error` is an answer saying the homeserver
/// cannot take requests for a while ([`RequestConfig::patient_with_refusals`]):
/// a rate limit, whatever its error code, or the homeserver or a proxy in
/// front of it saying it is unavailable for now (503). A gateway that cannot
/// reach the homeserver (502, 504) is not: the homeserver may be down, which
/// the user is to learn soon. Nor is an internal error (500): it may be this
/// very request that the homeserver fails on, every time.
pub(crate) fn refused_for_a_while(error: &HttpError) -> bool {
    error
        .as_client_api_error()
        .is_some_and(|error| matches!(error.status_code.as_u16(), 429 | 503))
}

/// Changed for Dirac: the wait before a request refused for a while is sent
/// again under [`RequestConfig::patient_with_refusals`]: as long as the
/// refusal asked (`asked`), else the back-off's (`backoff`), else
/// [`PATIENT_WAIT_MAX`]; none when the request would be sent again only
/// after its `patience`, counted from `first_sent`, has passed.
pub(crate) fn within_patience(
    patience: Duration,
    first_sent: ruma::time::Instant,
    asked: Option<Duration>,
    backoff: Option<Duration>,
) -> Option<Duration> {
    let wait = asked.or(backoff).unwrap_or(PATIENT_WAIT_MAX);
    let waited = ruma::time::Instant::now().saturating_duration_since(first_sent);
    (waited.saturating_add(wait) <= patience).then_some(wait)
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    #[test]
    fn a_deadline_the_browser_timer_cannot_hold_is_none() {
        use super::browser_deadline;
        assert_eq!(browser_deadline(None), None);
        assert_eq!(browser_deadline(Some(Duration::MAX)), None);
        let longest = Duration::from_millis(u64::from(u32::MAX));
        assert_eq!(browser_deadline(Some(longest)), Some(longest));
        assert_eq!(browser_deadline(Some(longest + Duration::from_millis(1))), None);
        assert_eq!(browser_deadline(Some(Duration::from_secs(30))), Some(Duration::from_secs(30)));
    }

    use std::{
        num::NonZeroUsize,
        sync::{
            Arc,
            atomic::{AtomicU8, Ordering},
        },
        time::Duration,
    };

    use matrix_sdk_common::executor::spawn;
    use matrix_sdk_test::{async_test, test_json};
    use wiremock::{
        Mock, Request, ResponseTemplate,
        matchers::{method, path},
    };

    use crate::{
        http_client::RequestConfig,
        test_utils::{set_client_session, test_client_builder_with_server},
    };

    #[test]
    fn a_request_with_a_body_goes_over_the_client_for_bodies() {
        let plain = reqwest::Client::new();
        let bodies = reqwest::Client::new();
        let client = super::HttpClient::new(plain, RequestConfig::default())
            .with_client_for_bodies(Some(bodies));
        let with_body = http::Request::new(bytes::Bytes::from_static(b"{\"password\":\"x\"}"));
        let without = http::Request::new(bytes::Bytes::new());
        assert!(std::ptr::eq(client.client_for(&with_body), client.bodies.as_ref().unwrap()));
        assert!(std::ptr::eq(client.client_for(&without), &client.inner));
        assert!(std::ptr::eq(client.raw_for_bodies(), client.bodies.as_ref().unwrap()));
        // Without a client for bodies, everything goes over the one client.
        let one = super::HttpClient::new(reqwest::Client::new(), RequestConfig::default());
        assert!(std::ptr::eq(one.client_for(&with_body), &one.inner));
    }

    #[test]
    fn test_parse_header_lines() {
        let headers = super::parse_header_lines(
            "content-type: application/json\r\n\
             set-cookie: a=1\r\n\
             set-cookie: b=2\r\n\
             x-spaced:   padded value  \r\n\
             not a header\r\n\
             \r\n",
        );

        assert_eq!(headers.len(), 4);
        assert_eq!(headers["content-type"], "application/json");
        assert_eq!(headers.get_all("set-cookie").iter().collect::<Vec<_>>(), ["a=1", "b=2"]);
        assert_eq!(headers["x-spaced"], "padded value");
        assert!(super::parse_header_lines("").is_empty());
    }

    #[async_test]
    async fn test_ensure_concurrent_request_limit_is_observed() {
        let (client_builder, server) = test_client_builder_with_server().await;
        let client = client_builder
            .request_config(RequestConfig::default().max_concurrent_requests(NonZeroUsize::new(5)))
            .build()
            .await
            .unwrap();

        set_client_session(&client).await;

        let counter = Arc::new(AtomicU8::new(0));
        let inner_counter = counter.clone();

        Mock::given(method("GET"))
            .and(path("/_matrix/client/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&*test_json::VERSIONS))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("_matrix/client/r0/account/whoami"))
            .respond_with(move |_req: &Request| {
                inner_counter.fetch_add(1, Ordering::SeqCst);
                // we stall the requests
                ResponseTemplate::new(200).set_delay(Duration::from_secs(60))
            })
            .mount(&server)
            .await;

        let bg_task = spawn(async move {
            futures_util::future::join_all((0..10).map(|_| client.whoami())).await
        });

        // give it some time to issue the requests
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(
            counter.load(Ordering::SeqCst),
            5,
            "More requests passed than the limit we configured"
        );
        bg_task.abort();
    }

    #[async_test]
    async fn test_ensure_no_max_concurrent_request_does_not_limit() {
        let (client_builder, server) = test_client_builder_with_server().await;
        let client = client_builder
            .request_config(RequestConfig::default().max_concurrent_requests(None))
            .build()
            .await
            .unwrap();

        set_client_session(&client).await;

        let counter = Arc::new(AtomicU8::new(0));
        let inner_counter = counter.clone();

        Mock::given(method("GET"))
            .and(path("/_matrix/client/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&*test_json::VERSIONS))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("_matrix/client/r0/account/whoami"))
            .respond_with(move |_req: &Request| {
                inner_counter.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_delay(Duration::from_secs(60))
            })
            .mount(&server)
            .await;

        let bg_task = spawn(async move {
            futures_util::future::join_all((0..254).map(|_| client.whoami())).await
        });

        // give it some time to issue the requests
        tokio::time::sleep(Duration::from_secs(1)).await;

        assert_eq!(counter.load(Ordering::SeqCst), 254, "Not all requests passed through");
        bg_task.abort();
    }

    /// The answer of an overloaded proxy in front of the homeserver: a rate
    /// limit with `M_UNKNOWN`, and no wait asked.
    fn overloaded() -> ResponseTemplate {
        ResponseTemplate::new(429).set_body_json(serde_json::json!({
            "errcode": "M_UNKNOWN",
            "error": "Server is unavailable",
        }))
    }

    /// A client whose `whoami` the homeserver answers `refusal` the first
    /// `refusals` times, then answers; how many times it was asked; and the
    /// server, which answers while it is kept.
    async fn refused_whoami(
        config: RequestConfig,
        refusals: u8,
        refusal: fn() -> ResponseTemplate,
    ) -> (crate::Client, Arc<AtomicU8>, wiremock::MockServer) {
        let (client_builder, server) = test_client_builder_with_server().await;
        let client = client_builder.request_config(config).build().await.unwrap();
        set_client_session(&client).await;
        let asked = Arc::new(AtomicU8::new(0));
        let counted = asked.clone();
        Mock::given(method("GET"))
            .and(path("_matrix/client/r0/account/whoami"))
            .respond_with(move |_: &Request| {
                if counted.fetch_add(1, Ordering::SeqCst) < refusals {
                    refusal()
                } else {
                    ResponseTemplate::new(200).set_body_json(&*test_json::WHOAMI)
                }
            })
            .mount(&server)
            .await;
        (client, asked, server)
    }

    fn patient() -> RequestConfig {
        RequestConfig::default().retry_limit(3).patient_with_refusals(Duration::from_secs(30))
    }

    #[async_test]
    async fn test_a_patient_request_outlasts_refusals_beyond_its_retry_limit() {
        // Without patience, three sends and the refusal.
        let (client, asked, _server) =
            refused_whoami(RequestConfig::default().retry_limit(3), 3, overloaded).await;
        let refused = client.whoami().await.expect_err("refused three times");
        assert_eq!(refused.as_client_api_error().map(|e| e.status_code.as_u16()), Some(429));
        assert_eq!(asked.load(Ordering::SeqCst), 3);

        // With it, sent until answered.
        let (client, asked, _server) = refused_whoami(patient(), 3, overloaded).await;
        client.whoami().await.expect("answered on the fourth send");
        assert_eq!(asked.load(Ordering::SeqCst), 4);

        // Also when the proxy's answer is not Matrix's.
        let (client, asked, _server) = refused_whoami(patient(), 3, || {
            ResponseTemplate::new(503).set_body_string("<html>Service Unavailable</html>")
        })
        .await;
        client.whoami().await.expect("answered on the fourth send");
        assert_eq!(asked.load(Ordering::SeqCst), 4);
    }

    #[async_test]
    async fn test_a_patient_request_still_gives_up_on_other_errors_at_its_retry_limit() {
        let (client, asked, _server) = refused_whoami(patient(), u8::MAX, || {
            ResponseTemplate::new(500)
                .set_body_json(serde_json::json!({ "errcode": "M_UNKNOWN", "error": "Internal" }))
        })
        .await;
        let failed = client.whoami().await.expect_err("an internal error each time");
        assert_eq!(failed.as_client_api_error().map(|e| e.status_code.as_u16()), Some(500));
        assert_eq!(asked.load(Ordering::SeqCst), 3);

        // A gateway that cannot reach the homeserver: it may be down.
        let (client, asked, _server) = refused_whoami(patient(), u8::MAX, || {
            ResponseTemplate::new(502).set_body_string("<html>Bad Gateway</html>")
        })
        .await;
        let failed = client.whoami().await.expect_err("a bad gateway each time");
        assert_eq!(failed.as_client_api_error().map(|e| e.status_code.as_u16()), Some(502));
        assert_eq!(asked.load(Ordering::SeqCst), 3);
    }

    #[async_test]
    async fn test_a_patient_request_ends_with_the_refusal_once_its_patience_is_over() {
        let patience = Duration::from_secs(2);
        let (client, asked, _server) = refused_whoami(
            RequestConfig::default().retry_limit(3).patient_with_refusals(patience),
            u8::MAX,
            overloaded,
        )
        .await;
        let started = std::time::Instant::now();
        let refused = client.whoami().await.expect_err("refused throughout");
        assert_eq!(refused.as_client_api_error().map(|e| e.status_code.as_u16()), Some(429));
        // Sent again within its patience, never after it.
        assert!(started.elapsed() <= patience + Duration::from_secs(1), "{:?}", started.elapsed());
        assert!(asked.load(Ordering::SeqCst) >= 2);
    }

    #[async_test]
    async fn test_a_patient_request_says_since_when_it_is_refused_until_answered() {
        let (client, _asked, _server) = refused_whoami(patient(), 3, overloaded).await;
        let since = client.http_client().refusals();
        assert_eq!(since.get(), None);
        let asking = spawn({
            let client = client.clone();
            async move { client.whoami().await }
        });
        let mut first = None;
        while first.is_none() && !asking.is_finished() {
            first = since.get();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let first = first.expect("a refusal is told while the request is sent again");
        // Each refusal is told, counted from the first.
        while since.get().is_some_and(|refusals| refusals.last == first.last)
            && !asking.is_finished()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if let Some(later) = since.get() {
            assert_eq!(later.first, first.first);
            assert!(later.last > first.last);
        }
        asking.await.unwrap().expect("answered on the fourth send");
        assert_eq!(since.get(), None, "an answer ends the refusal");

        // A refusal that outlasts the request's patience is still told,
        // since its first send.
        let (client, _asked, _server) = refused_whoami(
            RequestConfig::default().retry_limit(3).patient_with_refusals(Duration::from_secs(1)),
            u8::MAX,
            overloaded,
        )
        .await;
        let since = client.http_client().refusals();
        let started = ruma::time::Instant::now();
        client.whoami().await.expect_err("refused throughout");
        let refusals = since.get().expect("the refusal goes on");
        assert!(
            refusals.first >= started && refusals.first <= started + Duration::from_millis(500)
        );
        assert!(refusals.lasted() > Duration::ZERO, "refused more than once");
    }

    #[test]
    fn test_the_wait_of_a_patient_request_keeps_within_its_patience() {
        use super::{PATIENT_WAIT_MAX, within_patience};
        let now = ruma::time::Instant::now();
        let patience = Duration::from_secs(30);
        let second = Duration::from_secs(1);
        // The refusal's own wait first, then the back-off's, then the longest.
        assert_eq!(
            within_patience(patience, now, Some(2 * second), Some(second)),
            Some(2 * second)
        );
        assert_eq!(within_patience(patience, now, None, Some(second)), Some(second));
        assert_eq!(within_patience(patience, now, None, None), Some(PATIENT_WAIT_MAX));
        // Never past the patience.
        assert_eq!(within_patience(patience, now, Some(31 * second), None), None);
        assert_eq!(within_patience(Duration::ZERO, now, None, Some(second)), None);
    }
}
