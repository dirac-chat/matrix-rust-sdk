// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2025 Kévin Commaille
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

//! HTTP client and helpers for making OAuth 2.0 requests.

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use matrix_sdk_base::BoxFuture;
use oauth2::{
    AsyncHttpClient, ErrorResponse, HttpClientError, HttpRequest, HttpResponse, RequestTokenError,
};
use oauth2_reqwest::ReqwestClient;
#[cfg(not(target_family = "wasm"))]
use ruma::api::error::RetryAfter;

use super::OAuth;
use crate::{authentication::renewal, error::RetryKind};

/// An HTTP client for making OAuth 2.0 requests.
#[derive(Debug, Clone)]
pub(super) struct OAuthHttpClient {
    pub(super) inner: ReqwestClient,
    /// The client for requests that carry a body (an authorization code, a
    /// refresh token, a client registration):
    /// [`crate::http_client::HttpClient::raw_for_bodies`].
    pub(super) bodies: ReqwestClient,
    /// Rewrite HTTPS requests to use HTTP instead.
    ///
    /// This is a workaround to bypass some checks that require an HTTPS URL,
    /// but we can only mock HTTP URLs.
    #[cfg(test)]
    pub(super) insecure_rewrite_https_to_http: bool,
}

impl OAuthHttpClient {
    /// The request as it is sent: with HTTP for HTTPS in tests that ask for it.
    fn rewritten(&self, request: HttpRequest) -> HttpRequest {
        #[cfg(test)]
        if self.insecure_rewrite_https_to_http
            && request.uri().scheme().is_some_and(|scheme| *scheme == http::uri::Scheme::HTTPS)
        {
            let mut request = request;

            let mut uri_parts = request.uri().clone().into_parts();
            uri_parts.scheme = Some(http::uri::Scheme::HTTP);
            *request.uri_mut() = http::uri::Uri::from_parts(uri_parts)
                .expect("reconstructing URI from parts should work");

            return request;
        }

        request
    }
}

impl<'c> AsyncHttpClient<'c> for OAuthHttpClient {
    type Error = HttpClientError<reqwest::Error>;

    type Future = BoxFuture<'c, Result<HttpResponse, Self::Error>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let request = self.rewritten(request);
            let client = if request.body().is_empty() { &self.inner } else { &self.bodies };
            let response = client.call(request).await?;

            Ok(response)
        })
    }
}

/// Changed for Dirac: an HTTP client that says whether a request of it is out,
/// for whoever stops waiting: an answer on its way may hold a session.
pub(super) struct WatchedHttpClient<'a> {
    pub(super) inner: &'a OAuthHttpClient,
    pub(super) out: &'a AtomicBool,
}

impl<'c> AsyncHttpClient<'c> for WatchedHttpClient<'_> {
    type Error = HttpClientError<reqwest::Error>;

    type Future = BoxFuture<'c, Result<HttpResponse, Self::Error>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            self.out.store(true, Ordering::SeqCst);
            let response = self.inner.call(request).await;
            self.out.store(false, Ordering::SeqCst);
            response
        })
    }
}

/// Changed for Dirac: the HTTP client a renewal of the access token goes over.
///
/// It waits long for the answer, and sends the renewal again after a failure
/// for a while, as a renewal with the homeserver does (see
/// [`crate::authentication::renewal`]). A refusal for a while (a 429, a 5xx)
/// is a failure of the request here, whatever the body says: only an answer
/// of the authorization server's own ends a session.
pub(super) struct RenewalHttpClient<'a> {
    oauth: &'a OAuth,
}

impl<'a> RenewalHttpClient<'a> {
    pub(super) fn new(oauth: &'a OAuth) -> Self {
        Self { oauth }
    }

    async fn send(
        &self,
        request: HttpRequest,
        timeout: Option<Duration>,
    ) -> Result<HttpResponse, SendError> {
        // The client in use now: a lost connection may have had it replaced
        // since the last send.
        let client = self.oauth.client.inner.http_client.raw_for_bodies();
        let response = execute(&client, request, timeout).await.map_err(SendError::Client)?;
        match RetryKind::from_status_code(response.status()) {
            Some(RetryKind::Transient { .. }) => Err(SendError::Refused(Box::new(response))),
            _ => Ok(response),
        }
    }
}

/// Why one send of a renewal got no answer to it.
#[derive(Debug, thiserror::Error)]
enum SendError {
    #[error("{0}")]
    Client(HttpClientError<reqwest::Error>),
    #[error("the server answered {}", .0.status())]
    Refused(Box<HttpResponse>),
}

impl SendError {
    #[cfg(not(target_family = "wasm"))]
    fn retry_kind(&self) -> RetryKind {
        match self {
            Self::Client(HttpClientError::Reqwest(_)) => RetryKind::NetworkFailure,
            Self::Client(_) => RetryKind::Permanent,
            Self::Refused(response) => RetryKind::from_retry_after(
                response
                    .headers()
                    .get(http::header::RETRY_AFTER)
                    .and_then(|value| RetryAfter::try_from(value).ok())
                    .as_ref(),
            ),
        }
    }
}

impl From<SendError> for HttpClientError<reqwest::Error> {
    fn from(error: SendError) -> Self {
        match error {
            SendError::Client(error) => error,
            SendError::Refused(_) => Self::Other(error.to_string()),
        }
    }
}

/// Sends the request over `client`, with a timeout of its own.
async fn execute(
    client: &reqwest::Client,
    request: HttpRequest,
    timeout: Option<Duration>,
) -> Result<HttpResponse, HttpClientError<reqwest::Error>> {
    let mut request = reqwest::Request::try_from(request).map_err(Box::new)?;
    *request.timeout_mut() = timeout;
    let response = client.execute(request).await.map_err(Box::new)?;

    let mut answer = http::Response::builder().status(response.status());
    for (name, value) in response.headers() {
        answer = answer.header(name, value);
    }
    Ok(answer.body(response.bytes().await.map_err(Box::new)?.to_vec())?)
}

impl<'c> AsyncHttpClient<'c> for RenewalHttpClient<'_> {
    type Error = HttpClientError<reqwest::Error>;

    type Future = BoxFuture<'c, Result<HttpResponse, Self::Error>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let request = self.oauth.http_client.rewritten(request);
            let config = renewal::patient(self.oauth.client.request_config());

            // In the browser a request is sent once, and so is this one.
            #[cfg(target_family = "wasm")]
            let answer = self.send(request, config.timeout).await;

            #[cfg(not(target_family = "wasm"))]
            let answer = renewal::send_until_closed(
                &self.oauth.client,
                &config,
                || self.send(request.clone(), config.timeout),
                SendError::retry_kind,
                || SendError::Client(HttpClientError::Other("token renewal is closed".to_owned())),
            )
            .await;

            Ok(answer?)
        })
    }
}

/// Check the status code of the given HTTP response to identify errors.
pub(super) fn check_http_response_status_code<T: ErrorResponse + 'static>(
    http_response: &HttpResponse,
) -> Result<(), RequestTokenError<HttpClientError<reqwest::Error>, T>> {
    if http_response.status().as_u16() < 400 {
        return Ok(());
    }

    let reason = http_response.body().as_slice();
    let error = if reason.is_empty() {
        RequestTokenError::Other("server returned an empty error response".to_owned())
    } else {
        match matrix_sdk_common::serde_helpers::from_json_slice(reason) {
            Ok(error) => RequestTokenError::ServerResponse(error),
            Err(error) => RequestTokenError::Other(error.to_string()),
        }
    };

    Err(error)
}

/// Check that the server returned a response with a JSON `Content-Type`.
pub(super) fn check_http_response_json_content_type<T: ErrorResponse + 'static>(
    http_response: &HttpResponse,
) -> Result<(), RequestTokenError<HttpClientError<reqwest::Error>, T>> {
    let Some(content_type) = http_response.headers().get(http::header::CONTENT_TYPE) else {
        return Ok(());
    };

    if content_type
        .to_str()
        // Check only the beginning of the content type, because there might be
        // extra parameters, like a charset.
        .is_ok_and(|ct| ct.to_lowercase().starts_with(mime::APPLICATION_JSON.essence_str()))
    {
        Ok(())
    } else {
        Err(RequestTokenError::Other(format!(
            "unexpected response Content-Type: {content_type:?}, should be `{}`",
            mime::APPLICATION_JSON
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use matrix_sdk_test::async_test;
    use oauth2::{AsyncHttpClient, RequestTokenError, basic::BasicErrorResponse};
    use oauth2_reqwest::ReqwestClient;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method},
    };

    use super::{
        OAuthHttpClient, check_http_response_json_content_type, check_http_response_status_code,
    };

    #[async_test]
    async fn test_a_request_with_a_body_goes_over_the_client_for_bodies() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(header("user-agent", "bodies"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(header("user-agent", "plain"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let agent = |name: &str| {
            ReqwestClient::from(reqwest::Client::builder().user_agent(name).build().unwrap())
        };
        let client = OAuthHttpClient {
            inner: agent("plain"),
            bodies: agent("bodies"),
            insecure_rewrite_https_to_http: false,
        };
        let request = |method: &str, body: &[u8]| {
            http::Request::builder()
                .method(method)
                .uri(format!("{}/token", server.uri()))
                .body(body.to_vec())
                .unwrap()
        };
        let token = client.call(request("POST", b"code=secret")).await.unwrap();
        assert_eq!(token.status(), 200);
        let metadata = client.call(request("GET", b"")).await.unwrap();
        assert_eq!(metadata.status(), 200);
    }

    #[test]
    fn test_check_http_response_status_code() {
        // OK
        let response = http::Response::builder().status(200).body(Vec::<u8>::new()).unwrap();
        assert_matches!(check_http_response_status_code::<BasicErrorResponse>(&response), Ok(()));

        // Error without body.
        let response = http::Response::builder().status(404).body(Vec::<u8>::new()).unwrap();
        assert_matches!(
            check_http_response_status_code::<BasicErrorResponse>(&response),
            Err(RequestTokenError::Other(_))
        );

        // Error with invalid body.
        let response =
            http::Response::builder().status(404).body(b"invalid error format".to_vec()).unwrap();
        assert_matches!(
            check_http_response_status_code::<BasicErrorResponse>(&response),
            Err(RequestTokenError::Other(_))
        );

        // Error with valid body.
        let response = http::Response::builder()
            .status(404)
            .body(br#"{"error": "invalid_request"}"#.to_vec())
            .unwrap();
        assert_matches!(
            check_http_response_status_code::<BasicErrorResponse>(&response),
            Err(RequestTokenError::ServerResponse(_))
        );
    }

    #[test]
    fn test_check_http_response_json_content_type() {
        // Valid content type.
        let response = http::Response::builder()
            .status(200)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(b"{}".to_vec())
            .unwrap();
        assert_matches!(
            check_http_response_json_content_type::<BasicErrorResponse>(&response),
            Ok(())
        );

        // Valid content type with charset.
        let response = http::Response::builder()
            .status(200)
            .header(http::header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(b"{}".to_vec())
            .unwrap();
        assert_matches!(
            check_http_response_json_content_type::<BasicErrorResponse>(&response),
            Ok(())
        );

        // Without content type.
        let response = http::Response::builder().status(200).body(b"{}".to_vec()).unwrap();
        assert_matches!(
            check_http_response_json_content_type::<BasicErrorResponse>(&response),
            Ok(())
        );

        // Wrong content type.
        let response = http::Response::builder()
            .status(200)
            .header(http::header::CONTENT_TYPE, "text/html")
            .body(b"<html><body><h1>HTML!</h1></body></html>".to_vec())
            .unwrap();
        assert_matches!(
            check_http_response_json_content_type::<BasicErrorResponse>(&response),
            Err(RequestTokenError::Other(_))
        );
    }
}
