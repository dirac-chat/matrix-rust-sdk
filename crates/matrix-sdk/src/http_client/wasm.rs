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

use std::{sync::atomic::Ordering, time::Duration};

use bytes::Bytes;
use bytesize::ByteSize;
use eyeball::SharedObservable;
use wasm_bindgen::{JsCast as _, JsValue, closure::Closure};
use wasm_bindgen_futures::JsFuture;
use web_sys::{ProgressEvent, XmlHttpRequest, XmlHttpRequestResponseType};

use super::{
    HttpClient, RequestObserver, TransmissionProgress, movement::Movement, parse_header_lines,
    response_to_http_response,
};
use crate::{
    config::RequestConfig,
    error::{HttpError, REQUEST_LOST, REQUEST_TIMED_OUT, RetryKind},
};

impl HttpClient {
    /// Changed for Dirac: the request is sent once, unless the `config`
    /// asks for patience with refusals
    /// ([`RequestConfig::patient_with_refusals`]): then a refusal for a
    /// while is sent again as it says. Any other failure stands, as for a
    /// request sent once.
    pub(super) async fn send_request(
        &self,
        request: http::Request<Bytes>,
        config: RequestConfig,
        observer: RequestObserver,
        guard: Option<super::DispatchGuard>,
        sends: &super::Sends,
        check_error: fn(http::Response<Bytes>) -> Result<http::Response<Bytes>, HttpError>,
    ) -> Result<http::Response<Bytes>, HttpError> {
        sends.waiting.send_replace(false);
        let Some(patience) = super::browser_patience(&config, guard.is_some()) else {
            return self.send_once(request, config, observer, guard, sends, check_error).await;
        };
        let first_sent = ruma::time::Instant::now();
        let mut backoff = Duration::from_millis(500);
        loop {
            let error = match self
                .send_once(request.clone(), config, observer.clone(), None, sends, check_error)
                .await
            {
                Ok(response) => {
                    self.note_patient_send(false);
                    return Ok(response);
                }
                Err(error) => error,
            };
            let wait = match error.retry_kind() {
                RetryKind::Transient { retry_after } if super::refused_for_a_while(&error) => {
                    self.note_patient_send(true);
                    super::within_patience(patience, first_sent, retry_after, Some(backoff))
                        .and_then(|wait| self.patient_wait(&request, patience, first_sent, wait))
                }
                _ => None,
            };
            let Some(wait) = wait.filter(|_| sends.is_refresh || !self.requests_end()) else {
                return Err(error);
            };
            tracing::warn!("Error {error:?} received, will retry in {wait:?}");
            sends.waiting.send_replace(true);
            matrix_sdk_common::sleep::sleep(wait).await;
            sends.waiting.send_replace(false);
            backoff = (backoff * 2).min(super::PATIENT_WAIT_MAX);
        }
    }

    async fn send_once(
        &self,
        request: http::Request<Bytes>,
        config: RequestConfig,
        observer: RequestObserver,
        guard: Option<super::DispatchGuard>,
        sends: &super::Sends,
        check_error: fn(http::Response<Bytes>) -> Result<http::Response<Bytes>, HttpError>,
    ) -> Result<http::Response<Bytes>, HttpError> {
        tracing::debug!("Sending request");

        // Changed for Dirac: nothing goes to a homeserver that limits the
        // rate until its pause is over (`gate`).
        let gate = super::gate::gate_for(request.uri());
        // Kept until the request ended, see `gate::Turn`.
        let mut _turn = None;
        let uri = request.uri().clone();
        let path = uri.path().to_owned();
        if let Some(gate) = &gate {
            sends.waiting.send_replace(true);
            let method = request.method().as_str();
            let waited = gate.pass(&self.limits, method, &path, config.waits_until).await;
            sends.waiting.send_replace(false);
            let passed = waited.map_err(HttpError::held_back)?;
            // What the guard admitted was decided before the wait.
            if passed.waited && guard.is_some() {
                return Err(HttpError::DispatchRefused);
            }
            _turn = passed.turn;
        }

        let before = ruma::time::Instant::now();

        // Changed for Dirac: the last check before the body is handed to the
        // browser, after every wait that preceded it (see `DispatchGuard`).
        let _admitted = match guard {
            Some(guard) => Some(guard().ok_or(HttpError::DispatchRefused)?),
            None => None,
        };

        // Changed for Dirac: a deadline the browser's timer cannot hold, such
        // as the `Duration::MAX` media downloads give for "none", is none.
        let timeout = super::browser_deadline(config.timeout);
        let RequestObserver { send, recv } = observer;
        let send_progress = send.filter(|progress| progress.subscriber_count() > 0);
        // Changed for Dirac: see `RequestConfig::ended_when_still`. Only an
        // `XMLHttpRequest` tells what was sent of a body.
        let seen = send_progress.is_some() && !request.body().is_empty();
        let movement = (config.ended_when_still && seen).then(Movement::new);
        let timeout = timeout.filter(|_| movement.is_none());
        let send = async {
            if let Some(send_progress) =
                send_progress.clone().filter(|_| !request.body().is_empty())
            {
                // `fetch` can't report how much of a request body was sent,
                // so a request whose sending progress someone watches (a
                // media upload) goes through `XMLHttpRequest` instead. It
                // follows a redirect the homeserver answers with, within the
                // same request: the upload goes where the homeserver points.
                send_with_xhr(request, timeout, Some(send_progress), movement.clone()).await
            } else if config.no_replay {
                // Changed for Dirac: any other request sent once
                // (`RequestConfig::no_replay`) goes through a `fetch` that
                // refuses redirects, so that its body is never sent again.
                send_without_redirects(request, send_progress).await
            } else if !config.uncached
                && recv.as_ref().is_none_or(|progress| progress.subscriber_count() == 0)
                && fetch_outlives_abort()
            {
                send_with_xhr(request, timeout, None, None).await
            } else {
                let request = if config.uncached {
                    // Changed for Dirac: see `RequestConfig::uncached()`.
                    let (parts, body) = request.into_parts();
                    self.raw()
                        .request(parts.method, parts.uri.to_string())
                        .headers(parts.headers)
                        .body(body)
                        .fetch_cache_no_store()
                        .build()?
                } else {
                    reqwest::Request::try_from(request)?
                };
                Ok(response_to_http_response(self.raw().execute(request).await?, recv).await?)
            }
        };
        // Changed for Dirac: the browser's `fetch` has no timeout of its own;
        // the request's is applied here (dropping it aborts it).
        let timed_out = || HttpError::Transport(REQUEST_TIMED_OUT.to_owned());
        let response = match (timeout, &movement) {
            (Some(limit), _) => matrix_sdk_common::timeout::timeout(send, limit)
                .await
                .map_err(|_| timed_out())
                .flatten(),
            (None, Some(movement)) => tokio::select! {
                response = send => response,
                () = movement.stopped() => Err(timed_out()),
            },
            (None, None) => send.await,
        };
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                // A browser fails any answer the page may not read like a lost
                // connection: whether anything answers is asked first. Media
                // often comes from another server, and says nothing of it.
                // Not again for each request a homeserver refuses.
                if error.is_lost_connection() && !super::gate::is_media(&path) {
                    match gate.filter(|gate| gate.refuses_unreadably()) {
                        Some(gate) => gate.refused(None, &path),
                        None => self.ask_if_anything_answers(&uri),
                    }
                }
                return Err(error);
            }
        };

        let request_duration = ruma::time::Instant::now().saturating_duration_since(before);
        let status_code = response.status();
        let response_size = ByteSize(response.body().len().try_into().unwrap_or(u64::MAX));

        tracing::Span::current()
            .record("status", status_code.as_u16())
            .record("response_size", response_size.display().si_short().to_string())
            .record("request_duration", tracing::field::debug(request_duration));

        self.note_answered(gate.as_deref(), &path, before, &response, None);
        check_error(response)
    }

    /// Changed for Dirac: asks beside the request to `uri` that lost its
    /// connection whether anything answers there ([`answers_unreadably`]), and
    /// notes it. Once at a time for all that ask.
    fn ask_if_anything_answers(&self, uri: &http::Uri) {
        let Some(begun) = self.probe.begin() else { return };
        let (client, uri) = (self.clone(), uri.clone());
        let lost = ruma::time::Instant::now();
        matrix_sdk_common::executor::spawn(async move {
            let path = "/_matrix/client/versions";
            let mut asking = Some((begun, lost));
            while let Some((begun, lost)) = asking {
                let gate = super::gate::gate_for(&uri);
                let _turn = match &gate {
                    Some(gate) => gate.pass(&client.limits, "GET", path, None).await.ok(),
                    None => None,
                };
                // Not once a request was answered meanwhile.
                if client.probe.stands(begun) {
                    let answers = answers_unreadably(&uri).await;
                    if !client.probe.stands(begun) {
                        // Outdated.
                    } else if answers {
                        client.note_heard();
                        if let Some(gate) = &gate {
                            gate.unreadable(uri.path());
                        }
                    } else {
                        if let Some(gate) = &gate {
                            gate.gone();
                        }
                        if client.unreachable.get().is_none() {
                            client.unreachable.set(Some(lost));
                        }
                    }
                }
                asking = client.probe.end(begun);
            }
        });
    }
}

/// How long [`answers_unreadably`] waits.
const UNREADABLE_WAIT: Duration = Duration::from_secs(5);

/// Changed for Dirac: whether something answers where `uri` points. A browser
/// tells a page nothing about an answer without the headers that let the page
/// read it, and a proxy whose homeserver is down or busy leaves them out: the
/// request then fails like one that found no connection. Asked in a way whose
/// answer the page may not read, it succeeds if there is any.
async fn answers_unreadably(uri: &http::Uri) -> bool {
    let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
        return false;
    };
    let ask = async {
        let abort = web_sys::AbortController::new().ok()?;
        let init = web_sys::RequestInit::new();
        init.set_method("GET");
        init.set_mode(web_sys::RequestMode::NoCors);
        init.set_cache(web_sys::RequestCache::NoStore);
        init.set_signal(Some(&abort.signal()));
        // The homeserver may live under a path of its own.
        let base = uri.path().split("/_matrix/").next().unwrap_or_default();
        let url = format!("{scheme}://{authority}{base}/_matrix/client/versions");
        let request = web_sys::Request::new_with_str_and_init(&url, &init).ok()?;
        let global = js_sys::global();
        let fetch: js_sys::Function =
            js_sys::Reflect::get(&global, &JsValue::from_str("fetch")).ok()?.dyn_into().ok()?;
        let promise: js_sys::Promise = fetch.call1(&global, &request).ok()?.dyn_into().ok()?;
        let answered =
            matrix_sdk_common::timeout::timeout(JsFuture::from(promise), UNREADABLE_WAIT).await;
        abort.abort();
        answered.ok()?.ok()
    };
    ask.await.is_some()
}

/// Changed for Dirac: sends the request with the browser's `fetch`, refusing
/// any redirect (`redirect: "error"`) and never answering from a cache. Its
/// progress, if someone watches it, is reported when the body is handed over
/// and when the answer arrives.
async fn send_without_redirects(
    request: http::Request<Bytes>,
    send_progress: Option<SharedObservable<TransmissionProgress>>,
) -> Result<http::Response<Bytes>, HttpError> {
    let total = request.body().len();
    let init = web_sys::RequestInit::new();
    init.set_method(request.method().as_str());
    init.set_redirect(web_sys::RequestRedirect::Error);
    init.set_cache(web_sys::RequestCache::NoStore);
    let headers = web_sys::Headers::new().map_err(js_error)?;
    for (name, value) in request.headers() {
        if let Ok(value) = value.to_str() {
            headers.append(name.as_str(), value).map_err(js_error)?;
        }
    }
    init.set_headers(&headers);
    if !request.body().is_empty() {
        let body = js_sys::Uint8Array::from(request.body().as_ref());
        init.set_body(&body);
    }
    let abort = web_sys::AbortController::new().map_err(js_error)?;
    init.set_signal(Some(&abort.signal()));
    let js_request = web_sys::Request::new_with_str_and_init(&request.uri().to_string(), &init)
        .map_err(js_error)?;
    // A dropped send aborts the request, as a cancelled one should.
    struct AbortFetch(web_sys::AbortController, bool);
    impl Drop for AbortFetch {
        fn drop(&mut self) {
            if !self.1 {
                self.0.abort();
            }
        }
    }
    let mut aborting = AbortFetch(abort, false);
    let global = js_sys::global();
    let fetch: js_sys::Function = js_sys::Reflect::get(&global, &JsValue::from_str("fetch"))
        .map_err(js_error)?
        .dyn_into()
        .map_err(js_error)?;
    if let Some(send_progress) = &send_progress {
        send_progress.set(TransmissionProgress { current: 0, total });
    }
    let promise: js_sys::Promise =
        fetch.call1(&global, &js_request).map_err(js_error)?.dyn_into().map_err(js_error)?;
    let response: web_sys::Response = JsFuture::from(promise)
        .await
        .map_err(|_| {
            HttpError::Transport(
                "the request failed at the network level, or was redirected".to_owned(),
            )
        })?
        .dyn_into()
        .map_err(js_error)?;
    let buffer =
        JsFuture::from(response.array_buffer().map_err(js_error)?).await.map_err(js_error)?;
    aborting.1 = true;
    if let Some(send_progress) = &send_progress {
        send_progress.set(TransmissionProgress { current: total, total });
    }
    let mut builder = http::Response::builder().status(response.status());
    if let Some(map) = builder.headers_mut() {
        let entries = js_sys::try_iter(&response.headers()).map_err(js_error)?;
        for entry in entries.into_iter().flatten() {
            let entry = entry.map_err(js_error)?;
            let pair = js_sys::Array::from(&entry);
            if let (Some(name), Some(value)) = (pair.get(0).as_string(), pair.get(1).as_string())
                && let (Ok(name), Ok(value)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::header::HeaderValue::from_str(&value),
                )
            {
                map.append(name, value);
            }
        }
    }
    let body = Bytes::from(js_sys::Uint8Array::new(&buffer).to_vec());
    builder.body(body).map_err(|error| HttpError::Transport(error.to_string()))
}

/// Changed for Dirac: whether a `fetch` that is given up goes on. In Firefox
/// (seen in 162) one of a worker does, once it has passed a service worker
/// that listens for `fetch` and leaves it alone, as the web client's does: the
/// worker is told that it was aborted, and the connection stays open until the
/// homeserver answers. Over HTTP/1.1 a few long polls and reads given up then
/// hold all six connections there are, and nothing else is sent meanwhile. An
/// aborted `XMLHttpRequest` ends. Only Firefox's engine has `InternalError`.
fn fetch_outlives_abort() -> bool {
    js_sys::Reflect::has(&js_sys::global(), &JsValue::from_str("InternalError")).unwrap_or(false)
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
            upload.set_onload(None);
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
/// sending its body to `send_progress`, and to `movement`. Without the first
/// nothing listens to the sending: a browser asks the homeserver's permission
/// (a CORS preflight) for any request with such a listener.
async fn send_with_xhr(
    request: http::Request<Bytes>,
    timeout: Option<Duration>,
    send_progress: Option<SharedObservable<TransmissionProgress>>,
    movement: Option<Movement>,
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

    let watched = send_progress.is_some();
    let sent = movement.clone();
    let on_progress = Closure::<dyn FnMut(ProgressEvent)>::new(move |event: ProgressEvent| {
        if let Some(movement) = &movement {
            movement.taken(false);
        }
        if let Some(send_progress) = &send_progress
            && event.length_computable()
        {
            send_progress.set(TransmissionProgress {
                current: event.loaded() as usize,
                total: event.total() as usize,
            });
        }
    });
    let on_sent = Closure::<dyn FnMut()>::new(move || {
        if let Some(movement) = &sent {
            movement.taken(true);
        }
    });
    if watched {
        let upload = xhr.upload().map_err(js_error)?;
        upload.set_onprogress(Some(on_progress.as_ref().unchecked_ref()));
        upload.set_onload(Some(on_sent.as_ref().unchecked_ref()));
    }

    // The request ends in exactly one of these events; `load` means a
    // response came back, whatever its status.
    let ended = js_sys::Promise::new(&mut |resolve, reject| {
        xhr.set_onload(Some(&resolve));
        xhr.set_onerror(Some(&reject));
        xhr.set_ontimeout(Some(&reject));
        xhr.set_onabort(Some(&reject));
    });

    let body = (!request.body().is_empty()).then(|| request.body().as_ref());
    xhr.send_with_opt_u8_array(body).map_err(js_error)?;
    let outcome = JsFuture::from(ended).await;
    guard.ended = true;
    drop(guard);
    drop((on_progress, on_sent));

    if let Err(event) = outcome {
        let kind = event.dyn_ref::<web_sys::Event>().map(|event| event.type_());
        return Err(HttpError::Transport(match kind.as_deref() {
            Some("timeout") => REQUEST_TIMED_OUT.to_owned(),
            Some("abort") => "the request was aborted".to_owned(),
            _ => REQUEST_LOST.to_owned(),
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
