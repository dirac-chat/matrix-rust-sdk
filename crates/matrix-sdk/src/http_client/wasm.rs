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

use std::time::Duration;

use bytes::Bytes;
use bytesize::ByteSize;
use eyeball::SharedObservable;
use ruma::api::{IncomingResponse, IncomingResponseExt as _, error::FromHttpResponseError};
use wasm_bindgen::{JsCast as _, JsValue, closure::Closure};
use wasm_bindgen_futures::JsFuture;
use web_sys::{ProgressEvent, XmlHttpRequest, XmlHttpRequestResponseType};

use super::{HttpClient, TransmissionProgress, parse_header_lines, response_to_http_response};
use crate::{config::RequestConfig, error::HttpError};

impl HttpClient {
    pub(super) async fn send_request<R>(
        &self,
        request: http::Request<Bytes>,
        config: RequestConfig,
        send_progress: SharedObservable<TransmissionProgress>,
    ) -> Result<R, HttpError>
    where
        R: IncomingResponse,
        HttpError: From<FromHttpResponseError<R::EndpointError>>,
    {
        tracing::debug!("Sending request");

        let before = ruma::time::Instant::now();

        // `fetch` can't report how much of a request body was sent, so a
        // request whose sending progress someone watches (a media upload)
        // goes through `XMLHttpRequest` instead.
        let response = if !request.body().is_empty() && send_progress.subscriber_count() > 0 {
            send_with_xhr(request, config.timeout, send_progress).await?
        } else {
            let request = if config.uncached {
                // Changed for Dirac: see `RequestConfig::uncached()`.
                let (parts, body) = request.into_parts();
                self.inner
                    .request(parts.method, parts.uri.to_string())
                    .headers(parts.headers)
                    .body(body)
                    .fetch_cache_no_store()
                    .build()?
            } else {
                reqwest::Request::try_from(request)?
            };
            response_to_http_response(self.inner.execute(request).await?).await?
        };

        let request_duration = ruma::time::Instant::now().saturating_duration_since(before);
        let status_code = response.status();
        let response_size = ByteSize(response.body().len().try_into().unwrap_or(u64::MAX));

        tracing::Span::current()
            .record("status", status_code.as_u16())
            .record("response_size", response_size.display().si_short().to_string())
            .record("request_duration", tracing::field::debug(request_duration));

        let (parts, body) = response.into_parts();
        let response: http::Response<&[u8]> = http::Response::from_parts(parts, &body);
        Ok(R::try_from_http_response(response)?)
    }
}

/// Aborts the request if its future is dropped before the request ended,
/// which is how a send is cancelled.
struct AbortOnDrop {
    xhr: XmlHttpRequest,
    ended: bool,
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Ok(upload) = self.xhr.upload() {
            upload.set_onprogress(None);
        }
        if !self.ended {
            let _ = self.xhr.abort();
        }
    }
}

fn js_error(error: JsValue) -> HttpError {
    HttpError::Transport(error.as_string().unwrap_or_else(|| format!("{error:?}")))
}

/// Sends the request with an `XMLHttpRequest`, reporting the progress of
/// sending its body to `send_progress`.
async fn send_with_xhr(
    request: http::Request<Bytes>,
    timeout: Option<Duration>,
    send_progress: SharedObservable<TransmissionProgress>,
) -> Result<http::Response<Bytes>, HttpError> {
    let xhr = XmlHttpRequest::new().map_err(js_error)?;
    let mut guard = AbortOnDrop { xhr: xhr.clone(), ended: false };

    xhr.open_with_async(request.method().as_str(), &request.uri().to_string(), true)
        .map_err(js_error)?;
    xhr.set_response_type(XmlHttpRequestResponseType::Arraybuffer);
    if let Some(timeout) = timeout {
        xhr.set_timeout(timeout.as_millis().try_into().unwrap_or(u32::MAX));
    }
    for (name, value) in request.headers() {
        // The browser drops the headers it sets itself, such as
        // `Content-Length`.
        if let Ok(value) = value.to_str() {
            xhr.set_request_header(name.as_str(), value).map_err(js_error)?;
        }
    }

    let on_progress = Closure::<dyn FnMut(ProgressEvent)>::new(move |event: ProgressEvent| {
        if event.length_computable() {
            send_progress.set(TransmissionProgress {
                current: event.loaded() as usize,
                total: event.total() as usize,
            });
        }
    });
    xhr.upload().map_err(js_error)?.set_onprogress(Some(on_progress.as_ref().unchecked_ref()));

    // The request ends in exactly one of these events; `load` means a
    // response came back, whatever its status.
    let ended = js_sys::Promise::new(&mut |resolve, reject| {
        xhr.set_onload(Some(&resolve));
        xhr.set_onerror(Some(&reject));
        xhr.set_ontimeout(Some(&reject));
        xhr.set_onabort(Some(&reject));
    });

    xhr.send_with_opt_u8_array(Some(request.body())).map_err(js_error)?;
    let outcome = JsFuture::from(ended).await;
    guard.ended = true;
    drop(guard);
    drop(on_progress);

    if let Err(event) = outcome {
        let kind = event.dyn_ref::<web_sys::Event>().map(|event| event.type_());
        return Err(HttpError::Transport(match kind.as_deref() {
            Some("timeout") => "the request timed out".to_owned(),
            Some("abort") => "the request was aborted".to_owned(),
            _ => "the request failed at the network level".to_owned(),
        }));
    }

    let mut response = http::Response::builder().status(xhr.status().map_err(js_error)?);
    if let Some(headers) = response.headers_mut() {
        *headers = parse_header_lines(&xhr.get_all_response_headers().map_err(js_error)?);
    }
    let body = match xhr.response().map_err(js_error)?.dyn_into::<js_sys::ArrayBuffer>() {
        Ok(buffer) => Bytes::from(js_sys::Uint8Array::new(&buffer).to_vec()),
        Err(_) => Bytes::new(),
    };
    response.body(body).map_err(|error| HttpError::Transport(error.to_string()))
}
