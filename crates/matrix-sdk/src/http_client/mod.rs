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

#[cfg(any(test, target_family = "wasm"))]
use std::sync::atomic::AtomicBool;
use std::{
    any::type_name,
    borrow::Cow,
    fmt::Debug,
    num::NonZeroUsize,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{BufMut, Bytes, BytesMut};
use bytesize::ByteSize;
use eyeball::SharedObservable;
use futures_util::{
    StreamExt,
    future::{Either, select},
};
use http::Method;
use matrix_sdk_base::SendOutsideWasm;
use ruma::api::{
    IncomingResponse, OutgoingRequest, OutgoingRequestExt, SupportedVersions,
    auth_scheme::{self, AuthScheme, SendAccessToken},
    error::{FromHttpResponseError, IntoHttpError},
    path_builder,
};
use tokio::sync::{Semaphore, SemaphorePermit, watch};
use tracing::{Instrument, debug, error, field::debug, trace, warn};

use crate::{HttpResult, config::RequestConfig, error::HttpError};

#[cfg(not(target_family = "wasm"))]
mod aside;
pub(crate) mod gate;
mod movement;
#[cfg(not(target_family = "wasm"))]
mod native;
#[cfg(target_family = "wasm")]
mod wasm;

#[cfg(not(target_family = "wasm"))]
pub use native::HttpSettings;

pub(crate) const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// The minimum granularity of transfer progress updates emitted via the
/// `RequestObserver`, in bytes.
///
/// Currently this is only used on sending.
#[cfg(not(target_family = "wasm"))]
pub(crate) const PROGRESS_GRANULARITY_BYTES: usize = 8192;

/// Changed for Dirac: decides, synchronously and right before a request's
/// body is handed to the transport, whether it may still go; `None` refuses
/// it with [`HttpError::DispatchRefused`], and the ticket it returns is held
/// until the request ended (see
/// [`crate::client::futures::SendRequest::with_dispatch_guard`]). The
/// transport hands such a request over once: one that had to wait for the
/// rate limit, that failed, or whose connection was renewed goes back to
/// whoever prepared it.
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
    /// For a request whose hand-over nothing waits for.
    pub(crate) fn uncounted() -> Self {
        Self(None)
    }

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

/// Changed for Dirac: how long what was found out before something is sent to
/// a room (that it is not encrypted, who gets the key) is gone by without
/// asking again. Between that and the hand-over nothing is waited for, as a
/// rule: more time passes when something was (a request needed first, a
/// device that slept), and what other devices did meanwhile is not known.
const DECISION_HOLDS: Duration = Duration::from_secs(5);

/// Changed for Dirac: how far the clock on the wall may get ahead of the
/// monotonic one while something is decided: more, and the device slept, or
/// its clock was set.
const CLOCKS_AGREE: Duration = Duration::from_secs(1);

/// Changed for Dirac: when it was decided how something is sent to a room.
/// The time it holds for ([`DECISION_HOLDS`]) counts from the answer it goes
/// by, so that a homeserver far away can be asked at all; but it is made
/// before the question is sent, and holds only if the device did not sleep
/// and the connections were not renewed since then: an answer may have been
/// on its way all the while.
#[derive(Clone, Debug)]
pub(crate) struct Decided {
    /// By the clock on the wall: the monotonic one stands still while the
    /// device sleeps, on most systems.
    asked: ruma::time::SystemTime,
    asked_monotonic: ruma::time::Instant,
    answered: ruma::time::SystemTime,
    renewals: tokio::sync::watch::Receiver<Renewals>,
    /// The renewals there were when it was asked.
    renewed: u64,
}

impl Decided {
    /// The answer it goes by came now.
    pub(crate) fn answered(mut self) -> Self {
        self.answered = ruma::time::SystemTime::now();
        self
    }

    /// Whether the question was sent less than `within` ago. Not once the
    /// clock was set back.
    pub(crate) fn asked_within(&self, within: Duration) -> bool {
        ruma::time::SystemTime::now().duration_since(self.asked).is_ok_and(|since| since < within)
    }

    /// Whether that may still be gone by. Not once the clock was set back.
    pub(crate) fn holds(&self) -> bool {
        let now = ruma::time::SystemTime::now();
        let awake = self.asked_monotonic.elapsed() + CLOCKS_AGREE;
        now.duration_since(self.answered).is_ok_and(|since| since < DECISION_HOLDS)
            && now.duration_since(self.asked).is_ok_and(|since| since < awake)
            && self.renewals.borrow().all == self.renewed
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
    /// Changed for Dirac: shared by every clone, as they can be replaced
    /// ([`Self::renew_if_silent`]).
    connections: Arc<Connections>,
    pub(crate) request_config: RequestConfig,
    concurrent_request_semaphore: MaybeSemaphore,
    next_request_id: Arc<AtomicU64>,
    /// Changed for Dirac: see [`Self::refusals`].
    refusals: SharedObservable<Option<Refusals>>,
    /// Changed for Dirac: see [`Self::unreachable_since`].
    unreachable: SharedObservable<Option<ruma::time::Instant>>,
    /// Changed for Dirac: until when requests under way may still be
    /// answered, once they are to end ([`Self::end_requests`]).
    ending: Arc<tokio::sync::watch::Sender<Option<ruma::time::Instant>>>,
    /// Changed for Dirac: see [`Self::set_session_over`].
    session_over: Arc<watch::Sender<bool>>,
    /// Changed for Dirac: the homeserver's limits on this account (`gate`).
    limits: Arc<gate::Limits>,
    /// Changed for Dirac: what goes over connections of its own (`aside`).
    #[cfg(not(target_family = "wasm"))]
    aside: Arc<aside::Aside>,
    /// Changed for Dirac: whether it is being asked if anything answers
    /// (`wasm::answers_unreadably`).
    #[cfg(any(test, target_family = "wasm"))]
    probe: Arc<Probe>,
}

/// Changed for Dirac: makes the clients anew, with no connection open yet: the
/// underlying one, and the one for requests that carry a body, if there is
/// one. `None` keeps those there are.
#[cfg(not(target_family = "wasm"))]
#[derive(Clone)]
pub(crate) struct MakeClients(pub(crate) Arc<dyn Fn() -> Option<Clients> + Send + Sync>);

#[cfg(not(target_family = "wasm"))]
impl Debug for MakeClients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MakeClients")
    }
}

/// Changed for Dirac: the clients requests go over.
#[derive(Clone, Debug)]
pub(crate) struct Clients {
    pub(crate) inner: reqwest::Client,
    /// The client for requests that carry a body, when one was given.
    pub(crate) bodies: Option<reqwest::Client>,
    /// The client for uploads of media, when one was given.
    pub(crate) uploads: Option<reqwest::Client>,
}

impl Clients {
    /// The one that sends `request` with `config`: the one for bodies when it
    /// carries one and that client was given, else the underlying one; for an
    /// upload its own, when given.
    #[cfg_attr(target_family = "wasm", allow(dead_code))]
    fn client_for(
        &self,
        request: &http::Request<Bytes>,
        config: &RequestConfig,
    ) -> reqwest::Client {
        if request.body().is_empty() {
            return self.inner.clone();
        }
        let uploads = self.uploads.as_ref().filter(|_| config.ended_when_still);
        uploads.or(self.bodies.as_ref()).unwrap_or(&self.inner).clone()
    }
}

/// Changed for Dirac: the clients in use, and when the homeserver was last
/// heard over them.
struct Connections {
    clients: std::sync::RwLock<Clients>,
    /// When a request was last answered, or the clients were made. By the
    /// clock on the wall: the monotonic one stands still while the device
    /// sleeps.
    #[cfg(not(target_family = "wasm"))]
    heard: std::sync::Mutex<std::time::SystemTime>,
    #[cfg(not(target_family = "wasm"))]
    make: Option<MakeClients>,
    /// Counts the times the clients were made anew: requests under way that
    /// can be sent again are ([`sent_again_when_renewed`]). Never in a
    /// browser.
    renewals: tokio::sync::watch::Sender<Renewals>,
    /// When the clients were last made anew, by the clock on the wall, and
    /// whether because the device moved ([`Renewals::moved`]).
    #[cfg(not(target_family = "wasm"))]
    renewed: std::sync::Mutex<Option<(std::time::SystemTime, bool)>>,
}

/// Changed for Dirac: how often the connections were renewed.
#[derive(Clone, Copy, Debug, Default)]
#[cfg_attr(target_family = "wasm", allow(dead_code))]
pub(crate) struct Renewals {
    all: u64,
    /// Because the device slept or its network changed: the connections there
    /// were are gone, and with them the answers that were to come.
    moved: u64,
}

/// Changed for Dirac: one question at a time whether anything answers, for
/// all requests that lost their connection meanwhile.
#[cfg(any(test, target_family = "wasm"))]
#[derive(Debug, Default)]
struct Probe {
    under_way: AtomicBool,
    /// Counts the answers to requests.
    answers: AtomicU64,
    /// The last connection lost while it was asked: the answers there were by
    /// then, and when.
    lost: std::sync::Mutex<Option<(u64, ruma::time::Instant)>>,
}

#[cfg(any(test, target_family = "wasm"))]
impl Probe {
    /// Begins to ask for a connection lost now, unless that is under way.
    /// Gives what [`Self::stands`] goes by.
    fn begin(&self) -> Option<u64> {
        let answers = self.answers.load(Ordering::SeqCst);
        if self.under_way.swap(true, Ordering::SeqCst) {
            *self.lost.lock().unwrap() = Some((answers, ruma::time::Instant::now()));
            return None;
        }
        Some(answers)
    }

    /// Whether no request was answered since `begun`: what asking found says
    /// nothing anymore otherwise.
    fn stands(&self, begun: u64) -> bool {
        self.answers.load(Ordering::SeqCst) == begun
    }

    /// To be called by who began it at `begun`, and only then. Gives what to
    /// go on with, if what was found was outdated by an answer, and another
    /// connection was lost after that with no answer since.
    fn end(&self, begun: u64) -> Option<(u64, ruma::time::Instant)> {
        let lost = self.lost.lock().unwrap().take();
        let again = lost.filter(|(answers, _)| !self.stands(begun) && self.stands(*answers));
        if again.is_none() {
            self.under_way.store(false, Ordering::SeqCst);
        }
        again
    }
}

/// Changed for Dirac: what [`HttpClient::end_requests`] goes by for a request.
pub(crate) struct Sends {
    /// Whether it waits to be sent, rather than for its answer. Set anew for
    /// each send.
    pub(crate) waiting: watch::Sender<bool>,
    /// Whether it refreshes the session's tokens.
    pub(crate) is_refresh: bool,
}

impl Sends {
    fn new(is_refresh: bool) -> Self {
        Self { waiting: watch::Sender::new(true), is_refresh }
    }

    /// Waits until one send has gone without an answer for [`SILENCE`]. The
    /// time a request waits to be sent, as while the homeserver refuses
    /// requests, is no silence.
    async fn silent(&self) {
        let mut waiting = self.waiting.subscribe();
        loop {
            let under_way = !*waiting.borrow_and_update();
            tokio::select! {
                () = matrix_sdk_common::sleep::sleep(SILENCE), if under_way => return,
                // Never fails: `self` has the sender.
                Ok(()) = waiting.changed() => {}
            }
        }
    }
}

/// Changed for Dirac: after how long without an answer a request goes once
/// more ([`RequestConfig::again_when_silent`]): most of a request's time. A
/// homeserver that is slow, rather than a connection that lost the request,
/// is not sent copies of it (3, 5 and 10 seconds before: on a homeserver that
/// took 3 to 40 seconds to answer, each receipt went out four times).
const SILENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 20 });

/// Changed for Dirac: how long requests are waited to be sent, or sent again,
/// in all while others wait for what their sender holds: the lock of a room's
/// check, the crypto store's lease. A wait that would last longer is given
/// back ([`HttpError::HeldBack`]), and waited out without them.
pub(crate) const LONGEST_LOCKED_WAIT: Duration = Duration::from_secs(10);

/// Changed for Dirac: connections are not left again before this has passed:
/// several requests that find the same connection dead leave it once
/// ([`HttpClient::renew_connections`]).
#[cfg(not(target_family = "wasm"))]
const RENEWAL_INTERVAL: Duration = Duration::from_secs(5);

/// Changed for Dirac: whether a request under way when the connections are
/// renewed is sent again over the new ones, as after a failed connection: one
/// that reads, or that the homeserver takes twice as once. Not media, which
/// would start over, nor anything else that may have been done already.
#[cfg(not(target_family = "wasm"))]
pub(crate) fn sent_again_when_renewed(method: &Method, path: &str) -> bool {
    match *method {
        Method::GET | Method::PUT => !path.contains("/media/"),
        Method::POST => {
            path.ends_with("/sync")
                || path.ends_with("/keys/query")
                || path.ends_with("/keys/upload")
        }
        _ => false,
    }
}

impl Debug for Connections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connections").field("clients", &self.clients).finish_non_exhaustive()
    }
}

impl Connections {
    fn new(clients: Clients) -> Self {
        Self {
            clients: std::sync::RwLock::new(clients),
            #[cfg(not(target_family = "wasm"))]
            heard: std::sync::Mutex::new(std::time::SystemTime::now()),
            #[cfg(not(target_family = "wasm"))]
            make: None,
            renewals: Default::default(),
            #[cfg(not(target_family = "wasm"))]
            renewed: Default::default(),
        }
    }

    /// For how long nothing was heard over them. A clock set back says nothing
    /// about how long it was.
    #[cfg(not(target_family = "wasm"))]
    fn silent_for(&self) -> Duration {
        self.heard.lock().unwrap().elapsed().unwrap_or_default()
    }

    /// Clients with no connection open yet, if there are means to make them.
    #[cfg(not(target_family = "wasm"))]
    fn made(&self) -> Option<Clients> {
        self.make.as_ref().and_then(|MakeClients(make)| make())
    }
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

/// Changed for Dirac: what a request that was not sent is told
/// ([`HttpClient::set_session_over`]).
const SESSION_OVER: &str = "not sent: the homeserver ended this session";

impl HttpClient {
    pub(crate) fn new(inner: reqwest::Client, request_config: RequestConfig) -> Self {
        HttpClient {
            connections: Arc::new(Connections::new(Clients { inner, bodies: None, uploads: None })),
            request_config,
            concurrent_request_semaphore: MaybeSemaphore::new(
                request_config.max_concurrent_requests,
            ),
            next_request_id: AtomicU64::new(0).into(),
            refusals: SharedObservable::new(None),
            unreachable: SharedObservable::new(None),
            ending: Default::default(),
            session_over: Default::default(),
            limits: Default::default(),
            #[cfg(not(target_family = "wasm"))]
            aside: Default::default(),
            #[cfg(any(test, target_family = "wasm"))]
            probe: Default::default(),
        }
    }

    /// Changed for Dirac: ends the requests under way, for a client about to
    /// be dropped whose stores another takes over: nothing is sent again from
    /// now on, a request that waits to be sent again ends at once, and one
    /// the homeserver has ends with its answer, or without it once
    /// `patience` has passed. One that ends without an answer fails as when
    /// the connection was lost ([`HttpError::Transport`]), so that what is
    /// queued stays queued. The refresh of the session's tokens is left
    /// alone: its answer is needed. Goes for every clone of the client, until
    /// [`Self::resume_requests`].
    pub fn end_requests(&self, patience: Duration) {
        self.ending.send_replace(Some(ruma::time::Instant::now() + patience));
    }

    /// Changed for Dirac: takes back [`Self::end_requests`].
    pub fn resume_requests(&self) {
        self.ending.send_replace(None);
    }

    /// Changed for Dirac: says whether the homeserver ended the client's
    /// session. While it did, no request goes out: each fails at once, as the
    /// homeserver refused the last one, and without another
    /// [`SessionChange::UnknownToken`]. But for those sent
    /// [`although_over`](RequestConfig::although_over), and renewals of the
    /// session's tokens. Goes for every clone of the client.
    ///
    /// [`SessionChange::UnknownToken`]: crate::SessionChange::UnknownToken
    pub fn set_session_over(&self, over: bool) {
        self.session_over.send_if_modified(|was| std::mem::replace(was, over) != over);
    }

    /// Changed for Dirac: whether the session is over
    /// ([`Self::set_session_over`]). A caller that sends requests of its own
    /// with the session's token is to send none then.
    pub fn is_session_over(&self) -> bool {
        *self.session_over.borrow()
    }

    /// Changed for Dirac: waits while the session is over
    /// ([`Self::set_session_over`]): for what is asked once, and would be
    /// refused for good. Says whether it is valid: not if the client goes
    /// first, which the wait does not hold.
    pub fn until_session_valid(&self) -> impl Future<Output = bool> + use<> {
        let mut over = self.session_over.subscribe();
        async move { over.wait_for(|over| !over).await.is_ok() }
    }

    /// Changed for Dirac: what a request is answered that does not go out as
    /// the session is over ([`Self::set_session_over`]).
    pub(crate) fn refused_as_over(&self, config: Option<&RequestConfig>) -> Option<HttpError> {
        let although_over = config.unwrap_or(&self.request_config).although_over;
        if although_over || !self.is_session_over() {
            return None;
        }
        let body = serde_json::json!({ "errcode": "M_UNKNOWN_TOKEN", "error": SESSION_OVER });
        let answer = http::Response::builder()
            .status(http::StatusCode::UNAUTHORIZED)
            .body(Bytes::from(body.to_string()))
            .expect("a valid response");
        check_endpoint_error::<ruma::api::error::Error>(answer).err()
    }

    /// Changed for Dirac: whether requests are to end
    /// ([`Self::end_requests`]).
    pub(crate) fn requests_end(&self) -> bool {
        self.ending.borrow().is_some()
    }

    /// Changed for Dirac: waits until a request is to end without an answer
    /// ([`Self::end_requests`]); `waiting` says whether it waits to be sent
    /// at the moment.
    async fn cut_off(&self, waiting: &watch::Sender<bool>) {
        let mut ending = self.ending.subscribe();
        loop {
            let until = *ending.borrow_and_update();
            let Some(until) = until else {
                // Never fails: `self` has the sender.
                let _ = ending.changed().await;
                continue;
            };
            if *waiting.borrow() {
                return;
            }
            let left = until.saturating_duration_since(ruma::time::Instant::now());
            tokio::select! {
                () = matrix_sdk_common::sleep::sleep(left) => return,
                Ok(()) = ending.changed() => {}
            }
        }
    }

    /// Changed for Dirac: whether a request with a [`DispatchGuard`], sent
    /// with `config`, first at `first_sent`, and failed `failures` times,
    /// last with `error`, is to be prepared and sent again: as often as the
    /// transport sends another one again, and after the same wait, which this
    /// waits out. A browser's requests are sent once.
    pub(crate) async fn wait_to_send_again(
        &self,
        error: &HttpError,
        config: &RequestConfig,
        failures: usize,
        first_sent: ruma::time::Instant,
    ) -> bool {
        match self.wait_before_again(error, config, failures, first_sent) {
            Some(wait) => {
                warn!("Error {error:?} received, will prepare it again in {wait:?}");
                self.pause(wait).await
            }
            None => false,
        }
    }

    /// Changed for Dirac: the wait of [`Self::wait_to_send_again`], if there
    /// is to be one.
    pub(crate) fn wait_before_again(
        &self,
        error: &HttpError,
        config: &RequestConfig,
        failures: usize,
        first_sent: ruma::time::Instant,
    ) -> Option<Duration> {
        const ALL_RETRIES: Duration = Duration::from_secs(15 * 60);

        // One held back was not sent at all.
        let sent = !matches!(error, HttpError::HeldBack(_));
        if self.requests_end()
            || sent
                && (cfg!(target_family = "wasm")
                    || config.retry_limit.is_some_and(|limit| failures >= limit))
        {
            return None;
        }
        let backoff = Duration::from_millis(500)
            .saturating_mul(1 << (failures - 1).min(16))
            .min(config.max_retry_time.unwrap_or(Duration::from_secs(60)));
        let wait = match error.retry_kind() {
            crate::error::RetryKind::Transient { retry_after } => retry_after.unwrap_or(backoff),
            crate::error::RetryKind::NetworkFailure if config.retry_limit.is_some() => backoff,
            _ => return None,
        };
        (first_sent.elapsed() + wait <= ALL_RETRIES).then_some(wait)
    }

    /// Changed for Dirac: waits for `wait`, or says at once that the requests
    /// end ([`Self::end_requests`]).
    pub(crate) async fn pause(&self, wait: Duration) -> bool {
        let waiting = watch::Sender::new(true);
        tokio::select! {
            () = matrix_sdk_common::sleep::sleep(wait) => true,
            () = self.cut_off(&waiting) => false,
        }
    }

    /// Changed for Dirac: [`Self::wait_to_send_again`] for what a request sent
    /// under a lock gave back ([`HttpError::HeldBack`]), now that its sender
    /// holds the lock no more. Any other failure stands: the transport sent
    /// that request again as often as it is to be. Never sooner than after so
    /// many failures without being asked to wait.
    pub(crate) async fn wait_out(
        &self,
        error: &crate::Error,
        config: &RequestConfig,
        failures: &mut usize,
        first_sent: ruma::time::Instant,
    ) -> bool {
        let held = match error {
            crate::Error::Http(error) if matches!(**error, HttpError::HeldBack(_)) => error,
            _ => return false,
        };
        *failures += 1;
        let backoff = Duration::from_millis(500) * (1 << (*failures - 1).min(7));
        match self.wait_before_again(held, config, *failures, first_sent) {
            Some(wait) => self.pause(wait.max(backoff)).await,
            None => false,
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

    /// Changed for Dirac: since when no request reaches the homeserver: the
    /// first connection since its last answer that could not be made, or was
    /// cut. Any answer at all, a refusal too, ends it: whatever gives one can
    /// be reached. A request that merely gets no answer in time says nothing
    /// either way.
    pub fn unreachable_since(&self) -> Option<ruma::time::Instant> {
        self.unreachable.get()
    }

    /// Changed for Dirac: notes that a request failed with `error` before
    /// any answer came ([`Self::unreachable_since`]).
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn note_not_sent(&self, error: &HttpError) {
        if error.is_lost_connection() && self.unreachable.get().is_none() {
            self.unreachable.set(Some(ruma::time::Instant::now()));
        }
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

    /// The underlying [`reqwest::Client`]. Changed for Dirac: the one in use
    /// now; ask again for later requests ([`Self::renew_if_silent`]).
    pub fn raw(&self) -> reqwest::Client {
        self.connections.clients.read().unwrap().inner.clone()
    }

    /// The [`reqwest::Client`] for requests that carry a body: the one given
    /// for them ([`ClientBuilder::http_client_for_bodies`]), else
    /// [`Self::raw`].
    ///
    /// [`ClientBuilder::http_client_for_bodies`]: crate::ClientBuilder::http_client_for_bodies
    pub fn raw_for_bodies(&self) -> reqwest::Client {
        let clients = self.connections.clients.read().unwrap();
        clients.bodies.as_ref().unwrap_or(&clients.inner).clone()
    }

    /// Sends the requests that carry a body over `bodies`, when given, and
    /// uploads of media over `uploads`.
    pub(crate) fn with_clients_for_bodies(
        mut self,
        bodies: Option<reqwest::Client>,
        uploads: Option<reqwest::Client>,
    ) -> Self {
        let inner = self.raw();
        self.connections = Arc::new(Connections::new(Clients { inner, bodies, uploads }));
        self
    }

    /// Changed for Dirac: gives [`Self::renew_if_silent`] the means to make
    /// the clients anew.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn renewed_by(mut self, make: Option<MakeClients>) -> Self {
        let clients = self.connections.clients.read().unwrap().clone();
        self.connections = Arc::new(Connections { make, ..Connections::new(clients) });
        self
    }

    /// Changed for Dirac: when nothing was heard from the homeserver for
    /// `silence`, makes the next requests open connections of their own
    /// instead of taking one left from before. Such a connection may have
    /// died unnoticed (the device slept, or changed networks), and what is
    /// sent on it waits until a ping on it goes unanswered for long enough.
    /// Requests under way are sent again over the new ones where that does no
    /// harm ([`sent_again_when_renewed`]): one that waited when the device went
    /// to sleep would hold up whatever waits for it. Others, media and what
    /// must not be done twice, keep the connection they have. Says whether it
    /// did; never without a means to make the clients anew
    /// ([`ClientBuilder::renew_http_clients_with`]).
    ///
    /// [`ClientBuilder::renew_http_clients_with`]: crate::ClientBuilder::renew_http_clients_with
    #[cfg(not(target_family = "wasm"))]
    pub fn renew_if_silent(&self, silence: Duration) -> bool {
        if self.connections.make.is_none() {
            return false;
        }
        // Held throughout: of two callers at once, one renews them.
        let mut heard = self.connections.heard.lock().unwrap();
        let now = std::time::SystemTime::now();
        // A clock set back says nothing about how long it was.
        if now.duration_since(*heard).is_ok_and(|since| since < silence) {
            return false;
        }
        self.renew(&mut heard, false)
    }

    /// Changed for Dirac: [`Self::renew_if_silent`] whatever was heard: a
    /// request got no answer, or, when `moved`, the device slept or changed
    /// networks. Once for all that notice it within [`RENEWAL_INTERVAL`], and
    /// once more if the device moved after a mere silence: the connections
    /// made for that are gone as well. Does nothing in a browser, whose
    /// connections are not the page's. Says whether it did.
    #[cfg_attr(target_family = "wasm", allow(unused_variables))]
    pub fn renew_connections(&self, moved: bool) -> bool {
        #[cfg(target_family = "wasm")]
        {
            false
        }
        #[cfg(not(target_family = "wasm"))]
        {
            let mut heard = self.connections.heard.lock().unwrap();
            let recent = self.connections.renewed.lock().unwrap().is_some_and(|(at, for_move)| {
                // A clock set back says nothing about how long it was.
                (for_move || !moved) && at.elapsed().is_ok_and(|since| since < RENEWAL_INTERVAL)
            });
            !recent && self.renew(&mut heard, moved)
        }
    }

    #[cfg(not(target_family = "wasm"))]
    fn renew(&self, heard: &mut std::time::SystemTime, moved: bool) -> bool {
        let Some(clients) = self.connections.made() else { return false };
        self.aside.renewed();
        debug!("Leaving the connections to the homeserver for new ones");
        *self.connections.clients.write().unwrap() = clients;
        let now = std::time::SystemTime::now();
        *heard = now;
        *self.connections.renewed.lock().unwrap() = Some((now, moved));
        self.connections.renewals.send_modify(|renewals| {
            renewals.all += 1;
            renewals.moved += u64::from(moved);
        });
        true
    }

    /// Changed for Dirac: a decision how something is sent, made from what is
    /// asked from now on ([`Decided::answered`]).
    pub(crate) fn deciding(&self) -> Decided {
        let now = ruma::time::SystemTime::now();
        let renewals = self.renewals();
        let renewed = renewals.borrow().all;
        Decided {
            asked: now,
            asked_monotonic: ruma::time::Instant::now(),
            answered: now,
            renewals,
            renewed,
        }
    }

    /// Changed for Dirac: changes each time the connections are renewed.
    pub(crate) fn renewals(&self) -> tokio::sync::watch::Receiver<Renewals> {
        self.connections.renewals.subscribe()
    }

    /// Changed for Dirac: a request was answered.
    fn note_heard(&self) {
        self.unreachable.set_if_not_eq(None);
        #[cfg(any(test, target_family = "wasm"))]
        self.probe.answers.fetch_add(1, Ordering::SeqCst);
        #[cfg(not(target_family = "wasm"))]
        {
            *self.connections.heard.lock().unwrap() = std::time::SystemTime::now();
        }
    }

    /// Changed for Dirac: the `wait` before a request sent with `patience`,
    /// first at `first_sent`, is sent again, unless the time it may then still
    /// wait at the homeserver's gate would end its patience. It waits there on
    /// its own, for the gate may open sooner.
    fn patient_wait(
        &self,
        request: &http::Request<Bytes>,
        patience: Duration,
        first_sent: ruma::time::Instant,
        wait: Duration,
    ) -> Option<Duration> {
        let gated = gate::gate_for(request.uri())
            .and_then(|gate| {
                gate.longest_wait(&self.limits, request.method().as_str(), request.uri().path())
            })
            .unwrap_or_default();
        within_patience(patience, first_sent, Some(wait.max(gated)), None).map(|_| wait)
    }

    /// Changed for Dirac: a request to `path` sent at `sent` was answered,
    /// over connections of its own if `aside` (their number): that says nothing
    /// of the others.
    fn note_answered(
        &self,
        gate: Option<&gate::Gate>,
        path: &str,
        sent: ruma::time::Instant,
        response: &http::Response<Bytes>,
        aside: Option<u64>,
    ) {
        if let Some(_number) = aside {
            self.unreachable.set_if_not_eq(None);
            #[cfg(not(target_family = "wasm"))]
            self.aside.others_heard(_number);
        } else {
            self.note_heard();
            #[cfg(not(target_family = "wasm"))]
            self.aside.heard(sent);
        }
        if let Some(gate) = gate {
            let retry_after =
                response.headers().get(http::header::RETRY_AFTER).map(|value| value.as_bytes());
            let status = response.status().as_u16();
            gate.note(&self.limits, path, sent, status, retry_after, response.body());
        }
    }

    /// The client that sends `request` with `config`: the one for bodies when
    /// it carries one and that client was given, else the underlying one; for
    /// an upload its own, when given.
    #[cfg_attr(target_family = "wasm", allow(dead_code))]
    pub(crate) fn client_for(
        &self,
        request: &http::Request<Bytes>,
        config: &RequestConfig,
    ) -> reqwest::Client {
        self.connections.clients.read().unwrap().client_for(request, config)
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
        observer: RequestObserver,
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
            self.send_http_request::<R::IncomingResponse>(request, config, observer, guard).await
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
            let result = self
                .send_http_request_raw(
                    request,
                    config,
                    Default::default(),
                    None,
                    check_endpoint_error::<ruma::api::error::Error>,
                )
                .await
                .map(|response| response.into_body().to_vec());
            log_response_outcome(result.as_ref().err());
            result
        }
        .instrument(make_span(self, &config))
    }

    async fn send_http_request<R>(
        &self,
        request: http::Request<Bytes>,
        config: RequestConfig,
        observer: RequestObserver,
        guard: Option<DispatchGuard>,
    ) -> Result<R, HttpError>
    where
        R: IncomingResponse,
        HttpError: From<FromHttpResponseError<R::EndpointError>>,
    {
        let result = match self
            .send_http_request_raw(
                request,
                config,
                observer,
                guard,
                check_endpoint_error::<R::EndpointError>,
            )
            .await
        {
            Ok(response) => {
                let (parts, body) = response.into_parts();
                let response: http::Response<&[u8]> = http::Response::from_parts(parts, &body);
                R::try_from_http_response_inner(response).map_err(|error| {
                    HttpError::from(FromHttpResponseError::<R::EndpointError>::from(error))
                })
            }
            Err(error) => Err(error),
        };
        log_response_outcome(result.as_ref().err());
        result
    }

    /// Changed for Dirac: non-generic transport core shared by every endpoint
    /// so semaphore acquisition, retries, cut-off, and response reading are
    /// compiled once instead of monomorphized per response type.
    async fn send_http_request_raw(
        &self,
        request: http::Request<Bytes>,
        config: RequestConfig,
        observer: RequestObserver,
        guard: Option<DispatchGuard>,
        check_error: fn(http::Response<Bytes>) -> Result<http::Response<Bytes>, HttpError>,
    ) -> Result<http::Response<Bytes>, HttpError> {
        record_request_uri_and_size(&request);

        // Changed for Dirac: see `Self::end_requests`.
        let is_refresh = request.uri().path().ends_with("/refresh");
        let sends = Sends::new(is_refresh);
        let sending = async {
            // will be automatically dropped at the end of this block
            let _handle = self.concurrent_request_semaphore.acquire().await;
            if config.again_when_silent {
                self.send_until_answered(request, config, &sends, check_error).await
            } else {
                self.send_request(request, config, observer, guard, &sends, check_error).await
            }
        };

        // There's a bunch of state in send_request, factor out a pinned
        // inner future to reduce the size of futures that await this
        // function.
        Box::pin(async {
            tokio::select! {
                biased;
                answered = sending => answered,
                () = self.cut_off(&sends.waiting), if !is_refresh => {
                    Err(HttpError::Transport("the client is being put away".to_owned()))
                }
            }
        })
        .await
    }

    /// Changed for Dirac: see [`RequestConfig::again_when_silent`].
    async fn send_until_answered(
        &self,
        request: http::Request<Bytes>,
        config: RequestConfig,
        sends: &Sends,
        check_error: fn(http::Response<Bytes>) -> Result<http::Response<Bytes>, HttpError>,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let send = |sends| {
            self.send_request(request.clone(), config, Default::default(), None, sends, check_error)
        };
        let repeat = Sends::new(false);
        let mut first = pin!(send(sends));
        tokio::select! {
            answered = &mut first => return answered,
            () = sends.silent() => {}
        }
        let second = pin!(send(&repeat));
        let (answered, other) = select(first, second).await.factor_first();
        match answered {
            // This one never reached the homeserver; the other still may.
            Err(error) if error.as_client_api_error().is_none() => other.await,
            answered => answered,
        }
    }
}

fn record_request_uri_and_size(request: &http::Request<Bytes>) {
    let method = request.method();

    let mut uri_parts = request.uri().clone().into_parts();

    // Erase the query parameters for the sake of secrecy (in case a
    // token is present).
    if let Some(path_and_query) = &mut uri_parts.path_and_query {
        *path_and_query = path_and_query.path().try_into().expect("path is valid PathAndQuery");
    }

    let uri = http::Uri::from_parts(uri_parts).expect("created from valid URI");

    let span = tracing::Span::current();
    span.record("method", debug(method)).record("uri", uri.to_string());

    // POST, PUT, PATCH are the only methods that are reasonably used in
    // conjunction with request bodies
    if [Method::POST, Method::PUT, Method::PATCH].contains(method) {
        let request_size = request.body().len().try_into().unwrap_or(u64::MAX);
        span.record("request_size", ByteSize(request_size).display().si_short().to_string());
    }
}

fn log_response_outcome(error: Option<&HttpError>) {
    match error {
        None => debug!("Got response"),
        Some(e) => {
            // Changed for Dirac: a user-interactive authentication challenge
            // is the homeserver's question, not an error, and its session ID
            // and stage parameters stay out of the log.
            if let Some(info) = e.as_uiaa_response() {
                debug!(
                    completed = ?info.completed,
                    refused = ?info.auth_error.as_ref().map(|error| &error.kind),
                    "The homeserver asks for authentication"
                );
                return;
            }
            error!("Error while sending request: {e:?}");
        }
    }
}

/// Changed for Dirac: checks whether an HTTP response carries an error status
/// (>= 400), converting it through `E::from_http_response`. Instantiated once
/// per endpoint error type rather than once per response type.
fn check_endpoint_error<E>(
    response: http::Response<Bytes>,
) -> Result<http::Response<Bytes>, HttpError>
where
    E: ruma::api::EndpointError,
    HttpError: From<FromHttpResponseError<E>>,
{
    if response.status().as_u16() < 400 {
        return Ok(response);
    }
    let (parts, body) = response.into_parts();
    let retry_after = parts.headers.get(http::header::RETRY_AFTER).map(|value| value.as_bytes());
    let longest = match parts.status.as_u16() {
        429 => Some(gate::LONGEST_LIMITED),
        502..=504 | 520..=524 => Some(gate::LONGEST_ASKED),
        _ => None,
    };
    let asked =
        longest.and_then(|longest| Some(gate::asked_wait(retry_after, &body)?.min(longest)));
    let response: http::Response<&[u8]> = http::Response::from_parts(parts, &body);
    let error = HttpError::from(FromHttpResponseError::Server(E::from_http_response(response)));
    Err(with_asked_wait(error, asked))
}

/// Changed for Dirac: `error`, a refusal for a while, with the wait it asked
/// for: a proxy's page, or an answer without an error code of its own, has no
/// place for one, and is told as the limit it is. The pause of everything
/// that goes to the homeserver may be over before that (`gate`).
fn with_asked_wait(mut error: HttpError, asked: Option<Duration>) -> HttpError {
    use ruma::api::error::{ErrorBody, ErrorKind, LimitExceededErrorData, RetryAfter};

    let Some(asked) = asked.filter(|asked| !asked.is_zero()) else { return error };
    if let HttpError::Api(api) = &mut error
        && let FromHttpResponseError::Server(crate::error::RumaApiError::MatrixError(answer)) =
            &mut **api
        && matches!(answer.error_kind(), None | Some(ErrorKind::Unknown))
    {
        let message = match &answer.body {
            ErrorBody::Standard(body) => body.message.clone(),
            _ => answer.status_code.canonical_reason().unwrap_or_default().to_owned(),
        };
        let mut limit = LimitExceededErrorData::new();
        limit.retry_after = Some(RetryAfter::Delay(asked));
        answer.body = ErrorBody::Standard(ruma::api::error::StandardErrorBody::new(
            ErrorKind::LimitExceeded(limit),
            message,
        ));
    }
    error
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

/// A way to observe an HTTP request's progress.
///
/// If a field is `Some`, periodic updates for its part of the request flow will
/// be emitted.
#[derive(Clone, Debug, Default)]
pub struct RequestObserver {
    /// An observer for the upload half of the request (sending the request body
    /// to the server).
    pub send: Option<SharedObservable<TransmissionProgress>>,
    /// An observer for the download half of the request (receiving the response
    /// body).
    pub recv: Option<SharedObservable<TransmissionProgress>>,
}

/// Progress of sending or receiving a payload.
#[derive(Clone, Copy, Debug, Default)]
pub struct TransmissionProgress {
    /// How many bytes were already transferred.
    pub current: usize,
    /// How many bytes there are in total.
    ///
    /// If the total size of the payload is not known or not yet known, this
    /// will be 0.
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
    recv_progress: Option<SharedObservable<TransmissionProgress>>,
) -> Result<http::Response<Bytes>, reqwest::Error> {
    let status = response.status();
    // Get the content length before the headers are drained below.
    //
    // We document that `0` means "unknown" for the total field of a
    // `TransmissionProgress`, so this is fine for now. In future, we might
    // want to expose the underlying `SizeHint` so e.g. compressed downloads
    // don't have an unknown progress bar.
    let content_length = response.content_length().unwrap_or(0);

    let mut http_builder = http::Response::builder().status(status);
    // Changed for Dirac: see `aside`.
    #[cfg(not(target_family = "wasm"))]
    {
        http_builder = http_builder.version(response.version());
    }
    let headers = http_builder.headers_mut().expect("Can't get the response builder headers");

    for (k, v) in response.headers_mut().drain() {
        if let Some(key) = k {
            headers.insert(key, v);
        }
    }

    let body = if let Some(observable) = recv_progress {
        observable.update(|o| o.total = content_length as usize);

        Either::Left(async move {
            // Changed for Dirac: the length is only what the server says, and
            // no reason to set aside more than a little at once.
            let mut out = BytesMut::with_capacity(content_length.min(1024 * 1024) as usize);
            let mut stream = response.bytes_stream();

            while let Some(chunk) = stream.next().await.transpose()? {
                // A chunk is probably big enough to send a progress update for
                // each one.
                observable.update(|o| o.current += chunk.len());
                out.put(chunk);
            }

            Ok(out.freeze())
        })
    } else {
        Either::Right(response.bytes())
    }
    .await?;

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
    error.as_client_api_error().is_some_and(|error| matches!(error.status_code.as_u16(), 429 | 503))
}

/// Changed for Dirac: whether `error` is an answer saying that the homeserver
/// takes no requests at the moment, and the wait it asked for: a refusal for
/// a while ([`refused_for_a_while`]), or a gateway that does not get through
/// to the homeserver. Also when it answered what the request needed first
/// (the renewal of the session's token, the supported versions). For the
/// syncs, which go on asking whatever the answer: something answers, so the
/// device is connected. An internal error (500) is none, as it may be this
/// very request that the homeserver fails on.
pub(crate) fn refusal(error: &HttpError) -> Option<(u16, Option<Duration>)> {
    match error {
        HttpError::Cached(error) => return refusal(error),
        HttpError::RefreshToken(crate::RefreshTokenError::MatrixAuth(error)) => {
            return refusal(error);
        }
        _ => {}
    }
    let status = error.as_client_api_error()?.status_code.as_u16();
    if !matches!(status, 429 | 502 | 503 | 504 | 520..=524) {
        return None;
    }
    let asked = match error.retry_kind() {
        crate::error::RetryKind::Transient { retry_after } => retry_after,
        _ => None,
    };
    Some((status, asked))
}

/// Changed for Dirac: for how long a browser's request goes on being refused
/// under [`RequestConfig::patient_with_refusals`], if it is sent again at
/// all: never one that is `guarded`, which is prepared anew for each send
/// ([`DispatchGuard`]).
#[cfg(any(test, target_family = "wasm"))]
fn browser_patience(config: &RequestConfig, guarded: bool) -> Option<Duration> {
    config.refusal_patience.filter(|_| !guarded)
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
        test_utils::{
            mocks::MatrixMockServer, set_client_session, test_client_builder_with_server,
        },
    };

    #[async_test]
    async fn test_while_the_session_is_over_only_what_may_goes_out() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let mut changes = client.subscribe_to_session_changes();
        let whoami = ruma::api::client::account::whoami::v3::Request::new;
        client.http_client().set_session_over(true);
        {
            let _guard = server.mock_who_am_i().ok().never().mount_as_scoped().await;
            let refused = client.send(whoami()).await.unwrap_err();
            assert_eq!(refused.as_client_api_error().unwrap().status_code, 401);
            assert!(changes.is_empty(), "told that the session ended");
        }
        let _guard = server.mock_who_am_i().ok().expect(2).mount_as_scoped().await;
        let asking = RequestConfig::new().although_over();
        client.send(whoami()).with_request_config(asking).await.unwrap();
        let mut waiting = tokio_test::task::spawn(client.http_client().until_session_valid());
        tokio_test::assert_pending!(waiting.poll());
        client.http_client().set_session_over(false);
        assert!(tokio_test::assert_ready!(waiting.poll()));
        client.send(whoami()).await.unwrap();
        assert!(changes.try_recv().is_err());
    }

    /// The setup of encryption waits for a session that is over, and does not
    /// keep the client meanwhile.
    #[cfg(feature = "e2e-encryption")]
    #[async_test]
    async fn test_a_client_whose_session_is_over_can_be_let_go() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().unlogged().build().await;
        client.http_client().set_session_over(true);
        set_client_session(&client).await;
        let set_up = client.encryption();
        let waits = spawn(async move { set_up.wait_for_e2ee_initialization_tasks().await });
        matrix_sdk_common::sleep::sleep(Duration::from_millis(200)).await;
        assert!(!waits.is_finished(), "it did not wait");
        waits.abort();
        let weak = client.downgrade();
        drop(client);
        for _ in 0..100 {
            if weak.strong_count() == 0 {
                return;
            }
            matrix_sdk_common::sleep::sleep(Duration::from_millis(20)).await;
        }
        panic!("{} still hold the client", weak.strong_count());
    }

    #[test]
    fn a_request_with_a_body_goes_over_the_client_for_bodies() {
        let client = super::HttpClient::new(named("plain"), RequestConfig::default())
            .with_clients_for_bodies(Some(named("bodies")), Some(named("uploads")));
        let with_body = http::Request::new(bytes::Bytes::from_static(b"{\"password\":\"x\"}"));
        let without = http::Request::new(bytes::Bytes::new());
        let config = RequestConfig::default();
        assert!(is(&client.client_for(&with_body, &config), "bodies"));
        assert!(is(&client.client_for(&without, &config), "plain"));
        assert!(is(&client.client_for(&with_body, &config.ended_when_still()), "uploads"));
        assert!(is(&client.raw_for_bodies(), "bodies"));
        // Without a client for bodies, everything goes over the one client.
        let one = super::HttpClient::new(named("one"), RequestConfig::default());
        assert!(is(&one.client_for(&with_body, &config), "one"));
        assert!(is(&one.client_for(&with_body, &config.ended_when_still()), "one"));
    }

    /// A client recognized by its user agent ([`is`]).
    fn named(name: &str) -> reqwest::Client {
        reqwest::Client::builder().user_agent(name).build().unwrap()
    }

    fn is(client: &reqwest::Client, name: &str) -> bool {
        format!("{client:?}").contains(&format!("{name:?}"))
    }

    #[test]
    fn clients_are_renewed_only_after_a_silence_and_for_every_clone() {
        let made = Arc::new(AtomicU8::new(0));
        let count = made.clone();
        let client = super::HttpClient::new(named("first"), RequestConfig::default())
            .with_clients_for_bodies(Some(named("first bodies")), None)
            .renewed_by(Some(super::MakeClients(Arc::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
                Some(super::Clients {
                    inner: named("second"),
                    bodies: Some(named("second bodies")),
                    uploads: None,
                })
            }))));
        let clone = client.clone();
        let silence = Duration::from_secs(5);
        let heard = |ago: i64| {
            let now = std::time::SystemTime::now();
            let by = Duration::from_secs(ago.unsigned_abs());
            *client.connections.heard.lock().unwrap() = if ago < 0 { now + by } else { now - by };
        };

        // Just made, or heard a moment ago: what there is stays.
        assert!(!client.renew_if_silent(silence));
        heard(3);
        assert!(!client.renew_if_silent(silence));
        assert!(is(&clone.raw(), "first") && is(&clone.raw_for_bodies(), "first bodies"));

        // Silent for long: both are made anew, once.
        heard(60);
        assert!(client.renew_if_silent(silence));
        assert!(!clone.renew_if_silent(silence));
        assert_eq!(made.load(Ordering::SeqCst), 1);
        assert!(is(&clone.raw(), "second") && is(&clone.raw_for_bodies(), "second bodies"));

        // A clock set back counts as a silence.
        heard(-60);
        assert!(client.renew_if_silent(silence));

        // Without the means to, nothing is renewed.
        let fixed = super::HttpClient::new(named("only"), RequestConfig::default());
        *fixed.connections.heard.lock().unwrap() = std::time::SystemTime::UNIX_EPOCH;
        assert!(!fixed.renew_if_silent(silence));
    }

    #[test]
    fn connections_found_dead_by_several_requests_are_left_once() {
        let made = Arc::new(AtomicU8::new(0));
        let count = made.clone();
        let client = super::HttpClient::new(named("first"), RequestConfig::default()).renewed_by(
            Some(super::MakeClients(Arc::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
                Some(super::Clients { inner: named("second"), bodies: None, uploads: None })
            }))),
        );
        // Whatever was heard a moment ago.
        let mut renewals = client.renewals();
        client.note_heard();
        client.renew_connections(false);
        assert!(is(&client.raw(), "second"));
        assert!(renewals.has_changed().unwrap());
        renewals.mark_unchanged();
        client.clone().renew_connections(false);
        assert_eq!(made.load(Ordering::SeqCst), 1);
        assert!(!renewals.has_changed().unwrap());

        let ago = std::time::SystemTime::now() - super::RENEWAL_INTERVAL;
        *client.connections.renewed.lock().unwrap() = Some((ago, false));
        client.renew_connections(false);
        assert_eq!(made.load(Ordering::SeqCst), 2);

        // The device moved right after: these are gone as well, and what is
        // costly to send twice is told.
        renewals.mark_unchanged();
        let moved = renewals.borrow().moved;
        client.renew_connections(true);
        assert_eq!(made.load(Ordering::SeqCst), 3);
        assert_eq!(renewals.borrow().moved, moved + 1);
        // Which is noticed once as well.
        client.renew_connections(true);
        client.renew_connections(false);
        assert_eq!(made.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn what_was_decided_holds_for_seconds() {
        use super::{DECISION_HOLDS, Decided};
        let client = renewable();
        let now = client.deciding();
        assert!(now.holds());
        assert!(!Decided { answered: now.answered - DECISION_HOLDS, ..now.clone() }.holds());
        // A clock set back says nothing about how long it was.
        let later = now.answered + Duration::from_secs(60);
        assert!(!Decided { answered: later, ..now.clone() }.holds());
        assert!(!Decided { asked: later, ..now.clone() }.holds());

        // A homeserver far away took its time.
        let long = Duration::from_secs(20);
        let far = Decided {
            asked: now.asked - long,
            asked_monotonic: now.asked_monotonic - long,
            ..now.clone()
        };
        assert!(far.clone().answered().holds());
        assert!(far.asked_within(2 * long) && !far.asked_within(long));
        // The device slept meanwhile: the answer may be from before that.
        let slept = Decided { asked: now.asked - long, ..now.clone() };
        assert!(!slept.answered().holds());
        // So may it be when the connections were renewed.
        client.renew_connections(false);
        assert!(!now.answered().holds());
        assert!(client.deciding().holds());
    }

    #[test]
    fn whether_anything_answers_is_asked_once_and_an_answer_meanwhile_settles_it() {
        let client = renewable();
        let begun = client.probe.begin().unwrap();
        // Others that lose their connection meanwhile do not ask, and leave
        // the one under way alone.
        assert_eq!(client.clone().probe.begin(), None);
        assert_eq!(client.probe.begin(), None);
        assert!(client.probe.stands(begun));
        client.note_heard();
        assert!(!client.probe.stands(begun));
        assert_eq!(client.probe.begin(), None);
        // It was lost after the answer: asked about again, by the one who
        // asked so far.
        let (begun, _) = client.probe.end(begun).unwrap();
        assert_eq!(client.probe.begin(), None);
        assert!(client.probe.stands(begun));
        // What was found then is so for all that was lost meanwhile.
        assert!(client.probe.end(begun).is_none());
        let begun = client.probe.begin().unwrap();
        assert!(client.probe.stands(begun));
        // Nor is one asked about again that was lost before an answer.
        assert_eq!(client.probe.begin(), None);
        client.note_heard();
        assert!(client.probe.end(begun).is_none());
        assert!(client.probe.begin().is_some());
    }

    #[test]
    fn a_browser_sends_what_a_guard_admits_once() {
        let config = RequestConfig::default().patient_with_refusals(Duration::from_secs(30));
        assert_eq!(super::browser_patience(&config, false), Some(Duration::from_secs(30)));
        assert_eq!(super::browser_patience(&config, true), None);
    }

    #[test]
    fn a_refusal_keeps_the_wait_it_asked_for_whatever_its_page() {
        use ruma::api::error::ErrorKind;

        let refusal = |status: u16, after: Option<&str>, body: &'static str| {
            let mut response = http::Response::builder().status(status);
            if let Some(after) = after {
                response = response.header("Retry-After", after);
            }
            let response = response.body(bytes::Bytes::from_static(body.as_bytes())).unwrap();
            super::check_endpoint_error::<ruma::api::error::Error>(response).unwrap_err()
        };
        let page = "<html>Service Unavailable</html>";
        let unknown = r#"{"errcode":"M_UNKNOWN","error":"Server is unavailable"}"#;
        let asked = |error: &crate::HttpError| super::refusal(error).unwrap();
        for status in [429, 502, 503, 504, 522] {
            for body in [page, unknown] {
                let error = refusal(status, Some("50"), body);
                assert_eq!(asked(&error), (status, Some(Duration::from_secs(50))), "{body}");
                assert!(error.may_pass());
            }
        }
        let told = refusal(503, Some("90"), unknown).as_client_api_error().unwrap().to_string();
        assert!(told.contains("Server is unavailable"), "{told}");
        let hour = refusal(503, Some("3600"), page);
        assert_eq!(asked(&hour).1, Some(Duration::from_secs(60)), "a proxy knows no better");
        let hour = refusal(429, Some("3600"), page);
        assert_eq!(asked(&hour).1, Some(Duration::from_secs(600)));
        for after in [None, Some("0")] {
            assert_eq!(asked(&refusal(503, after, page)), (503, None));
        }
        // An error code that says more is kept, and nothing else is a refusal.
        let own = r#"{"errcode":"M_UNRECOGNIZED","error":"no"}"#;
        let kept = refusal(429, Some("90"), own);
        assert_eq!(kept.client_api_error_kind(), Some(&ErrorKind::Unrecognized));
        assert!(super::refusal(&refusal(500, Some("50"), page)).is_none());
    }

    #[test]
    fn only_what_does_no_harm_twice_is_sent_again() {
        use http::Method;
        let again = super::sent_again_when_renewed;
        assert!(again(
            &Method::POST,
            "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync"
        ));
        assert!(again(&Method::POST, "/_matrix/client/v3/keys/query"));
        assert!(again(&Method::GET, "/_matrix/client/v3/rooms/!a:b/context/$c"));
        assert!(!again(&Method::POST, "/_matrix/client/v3/keys/claim"));
        assert!(!again(&Method::POST, "/_matrix/client/v3/createRoom"));
        assert!(!again(&Method::POST, "/_matrix/media/v3/upload"));
        assert!(!again(&Method::PUT, "/_matrix/media/v3/upload/b/c"));
        assert!(!again(&Method::GET, "/_matrix/client/v1/media/download/b/c"));
    }

    #[async_test]
    async fn test_a_request_under_way_is_sent_again_over_the_new_connections() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Never answers on its first connection, as one that died with a
        // request on it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (arrived, mut arrivals) = tokio::sync::mpsc::unbounded_channel();
        spawn(async move {
            let mut dead = None;
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).await;
                arrived.send(()).unwrap();
                if dead.is_none() {
                    dead = Some(stream);
                    continue;
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await;
            }
        });
        let client = super::HttpClient::new(named("first"), RequestConfig::default()).renewed_by(
            Some(super::MakeClients(Arc::new(|| {
                Some(super::Clients { inner: named("second"), bodies: None, uploads: None })
            }))),
        );
        let asking = {
            let client = client.clone();
            spawn(async move {
                let request = http::Request::get(format!("http://{address}/"))
                    .body(bytes::Bytes::new())
                    .unwrap();
                client.send_raw(request, Some(RequestConfig::default().disable_retry())).await
            })
        };
        arrivals.recv().await.unwrap();

        *client.connections.heard.lock().unwrap() -= Duration::from_secs(60);
        assert!(client.renew_if_silent(Duration::from_secs(5)));
        tokio::time::timeout(Duration::from_secs(5), asking).await.unwrap().unwrap().unwrap();
    }

    #[async_test]
    async fn test_a_request_sent_once_is_not_sent_again_over_the_new_connections() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Answers on its first connection only after a while, as a slow
        // homeserver; at once on any later one.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (arrived, mut arrivals) = tokio::sync::mpsc::unbounded_channel();
        spawn(async move {
            let mut first = true;
            while let Ok((mut stream, _)) = listener.accept().await {
                let slow = std::mem::take(&mut first);
                let arrived = arrived.clone();
                spawn(async move {
                    let mut request = [0; 4096];
                    let _ = stream.read(&mut request).await;
                    arrived.send(()).unwrap();
                    if slow {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    let _ =
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await;
                    let _ = stream.read(&mut request).await;
                });
            }
        });
        let client = super::HttpClient::new(named("first"), RequestConfig::default()).renewed_by(
            Some(super::MakeClients(Arc::new(|| {
                Some(super::Clients { inner: named("second"), bodies: None, uploads: None })
            }))),
        );
        let asking = {
            let client = client.clone();
            spawn(async move {
                let request = http::Request::get(format!("http://{address}/"))
                    .body(bytes::Bytes::new())
                    .unwrap();
                client.send_raw(request, Some(RequestConfig::default().no_replay())).await
            })
        };
        arrivals.recv().await.unwrap();

        *client.connections.heard.lock().unwrap() -= Duration::from_secs(60);
        assert!(client.renew_if_silent(Duration::from_secs(5)));
        // Answered on the connection it went out on, and sent only there.
        tokio::time::timeout(Duration::from_secs(5), asking).await.unwrap().unwrap().unwrap();
        assert!(arrivals.try_recv().is_err(), "sent again over the new connections");
    }

    /// A server that answers `/refused` with 503 and `retry_after`, and
    /// anything else at once but for the first request, which it answers
    /// after `slow`. Tells of each request it gets, by its path.
    async fn slow_at_first(
        slow: Duration,
        retry_after: &'static str,
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        crate::forget_homeserver(&base);
        let (arrived, arrivals) = tokio::sync::mpsc::unbounded_channel();
        spawn(async move {
            let mut first = true;
            while let Ok((mut stream, _)) = listener.accept().await {
                let slow = if std::mem::take(&mut first) { slow } else { Duration::ZERO };
                let arrived = arrived.clone();
                spawn(async move {
                    let mut request = [0; 4096];
                    let read = stream.read(&mut request).await.unwrap_or_default();
                    let request = String::from_utf8_lossy(&request[..read]).into_owned();
                    let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
                    let refused = path == "/refused";
                    let _ = arrived.send(path);
                    tokio::time::sleep(slow).await;
                    let answer = if refused {
                        format!(
                            "HTTP/1.1 503 Busy\r\nRetry-After: {retry_after}\r\n\
                             Connection: close\r\nContent-Length: 0\r\n\r\n"
                        )
                    } else {
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}"
                            .to_owned()
                    };
                    let _ = stream.write_all(answer.as_bytes()).await;
                });
            }
        });
        (base, arrivals)
    }

    fn renewable() -> super::HttpClient {
        super::HttpClient::new(named("first"), RequestConfig::default()).renewed_by(Some(
            super::MakeClients(Arc::new(|| {
                Some(super::Clients { inner: named("second"), bodies: None, uploads: None })
            })),
        ))
    }

    fn get(url: String) -> http::Request<bytes::Bytes> {
        http::Request::get(url).body(bytes::Bytes::new()).unwrap()
    }

    #[async_test]
    async fn test_a_costly_request_is_sent_again_only_once_the_network_changed() {
        let config = RequestConfig::default().disable_retry().costly();
        for moved in [false, true] {
            let slow = Duration::from_millis(1_500);
            let (base, mut arrivals) = slow_at_first(slow, "1").await;
            let client = renewable();
            let started = std::time::Instant::now();
            let asking = spawn({
                let client = client.clone();
                async move { client.send_raw(get(format!("{base}/messages")), Some(config)).await }
            });
            arrivals.recv().await.unwrap();
            client.renew_connections(moved);
            asking.await.unwrap().unwrap();
            assert_eq!(arrivals.try_recv().is_ok(), moved, "sent again: {moved}");
            assert_eq!(started.elapsed() < slow, moved);
        }
    }

    // As a browser's poll that holds one of the few slots: it takes it once
    // the homeserver takes requests.
    #[async_test]
    async fn test_a_request_that_waits_for_nothing_is_sent_once_it_is_admitted() {
        let (base, mut arrivals) = slow_at_first(Duration::ZERO, "2").await;
        let client = renewable();
        let once = RequestConfig::default().disable_retry();
        client.send_raw(get(format!("{base}/refused")), Some(once)).await.unwrap_err();
        arrivals.recv().await.unwrap();

        let started = std::time::Instant::now();
        let at_once = || Some(once.waits_until(ruma::time::Instant::now()));
        let held = client.send_raw(get(format!("{base}/sync")), at_once()).await;
        let held = held.unwrap_err();
        assert!(matches!(held, crate::HttpError::HeldBack(_)), "{held:?}");
        assert!(super::refused_for_a_while(&held) && held.may_pass(), "as if refused");
        assert!(held.asked_to_wait().is_some_and(|wait| wait <= Duration::from_secs(3)));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(arrivals.try_recv().is_err(), "nothing was sent");
        client.may_send("GET", &format!("{base}/sync").parse().unwrap()).await;
        assert!(started.elapsed() > Duration::from_secs(1));
        client.send_raw(get(format!("{base}/sync")), at_once()).await.unwrap();
    }

    #[async_test]
    async fn test_a_costly_request_whose_connection_was_lost_is_not_sent_again() {
        use tokio::io::AsyncReadExt;

        // Takes each request, and closes the connection without an answer.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let asked = Arc::new(AtomicU8::new(0));
        let counted = asked.clone();
        spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.read(&mut [0; 4096]).await;
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let client = super::HttpClient::new(named("costly"), RequestConfig::default());
        let config = RequestConfig::default().retry_limit(3);
        for (config, sends) in [(config.costly(), 1), (config, 3)] {
            asked.store(0, Ordering::SeqCst);
            let request = get(format!("http://{address}/messages"));
            client.send_raw(request, Some(config)).await.unwrap_err();
            assert_eq!(asked.load(Ordering::SeqCst), sends);
        }
        // A refusal is done with it.
        let config = RequestConfig::default().retry_limit(3).costly();
        let (client, asked, _server) = refused_whoami(config, 1, overloaded).await;
        client.whoami().await.expect("answered on the second send");
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[async_test]
    async fn test_a_request_sent_again_over_new_connections_waits_for_the_rate_limit() {
        let (base, mut arrivals) = slow_at_first(Duration::from_secs(60), "2").await;
        let client = renewable();
        let once = Some(RequestConfig::default().disable_retry());
        let asking = spawn({
            let (client, request) = (client.clone(), get(format!("{base}/context")));
            async move { client.send_raw(request, once).await }
        });
        assert_eq!(arrivals.recv().await.unwrap(), "/context");
        client.send_raw(get(format!("{base}/refused")), once).await.unwrap_err();
        assert_eq!(arrivals.recv().await.unwrap(), "/refused");
        let refused = std::time::Instant::now();

        client.renew_connections(false);
        assert_eq!(arrivals.recv().await.unwrap(), "/context");
        assert!(refused.elapsed() >= Duration::from_millis(1_900), "{:?}", refused.elapsed());
        asking.await.unwrap().unwrap();
    }

    #[async_test]
    async fn test_the_header_of_a_503_says_how_long_the_homeserver_is_left_alone() {
        let (base, _arrivals) = slow_at_first(Duration::ZERO, "40").await;
        let once = Some(RequestConfig::default().disable_retry());
        renewable().send_raw(get(format!("{base}/refused")), once).await.unwrap_err();
        let until = crate::homeserver_refused_until(&base.parse().unwrap()).unwrap();
        let left = until.saturating_duration_since(ruma::time::Instant::now());
        assert!(left > Duration::from_secs(39), "{left:?}");
    }

    #[async_test]
    async fn test_what_a_guard_admitted_before_a_rate_limit_is_decided_again() {
        let (base, mut arrivals) = slow_at_first(Duration::ZERO, "1").await;
        let client = renewable();
        let once = RequestConfig::default().no_replay();
        client.send_raw(get(format!("{base}/refused")), Some(once)).await.unwrap_err();
        assert_eq!(arrivals.recv().await.unwrap(), "/refused");
        let send = async || {
            let request = http::Request::put(format!("{base}/send/m.room.message/t"))
                .body(bytes::Bytes::from_static(b"{}"))
                .unwrap();
            let guard: super::DispatchGuard = Arc::new(|| Some(super::DispatchTicket::new(|| ())));
            client
                .send_http_request_raw(
                    request,
                    once,
                    Default::default(),
                    Some(guard),
                    super::check_endpoint_error::<ruma::api::error::Error>,
                )
                .await
        };
        // Another device may have turned encryption on during the wait.
        let held = send().await;
        assert!(matches!(held, Err(crate::HttpError::DispatchRefused)), "{held:?}");
        assert!(arrivals.try_recv().is_err(), "nothing was sent");
        // Decided anew, with the gate open, it goes.
        send().await.unwrap();
        assert_eq!(arrivals.recv().await.unwrap(), "/send/m.room.message/t");
    }

    #[async_test]
    async fn test_the_wait_for_the_rate_limit_is_no_silence() {
        let slow = || {
            ResponseTemplate::new(200)
                .set_body_json(&*test_json::WHOAMI)
                .set_delay(Duration::from_millis(700))
        };
        let (client, asked, _server) =
            refused_whoami(RequestConfig::default().disable_retry(), u8::MAX, slow).await;
        // Longer than an answer is waited for before the request goes again.
        let now = ruma::time::Instant::now();
        client.http_client().answered(&client.homeserver(), now, 503, Some(b"2"), b"");
        client
            .send_until_answered(ruma::api::client::account::whoami::v3::Request::new(), None)
            .await
            .unwrap();
        assert!(now.elapsed() >= Duration::from_secs(2));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[async_test]
    async fn test_a_patient_request_goes_as_soon_as_the_rate_limit_is_over() {
        let (client, asked, _server) = refused_whoami(patient(), 1, overloaded).await;
        let asking = spawn({
            let client = client.clone();
            async move { client.whoami().await }
        });
        requests_reach(&asked, 1).await;
        let refused = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(300)).await;
        // Another request is served: the pause of two seconds is over.
        let homeserver = client.homeserver();
        let served = ruma::time::Instant::now();
        client.http_client().answered(&homeserver, served, 200, None, b"{}");
        asking.await.unwrap().expect("answered on the second send");
        assert!(refused.elapsed() < Duration::from_millis(1_900), "{:?}", refused.elapsed());
    }

    #[async_test]
    async fn test_a_request_after_a_silence_does_not_wait_on_a_dead_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Answers the first request of its first connection and nothing on
        // it after that, as one that died unnoticed; every request of the
        // connections after it is answered.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        spawn(async move {
            let mut dead = None;
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).await;
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await;
                dead.get_or_insert(stream);
            }
        });
        let client = super::HttpClient::new(named("first"), RequestConfig::default()).renewed_by(
            Some(super::MakeClients(Arc::new(|| {
                Some(super::Clients { inner: named("second"), bodies: None, uploads: None })
            }))),
        );
        let ask = || {
            let request =
                http::Request::get(format!("http://{address}/")).body(bytes::Bytes::new()).unwrap();
            let config =
                RequestConfig::default().disable_retry().timeout(Duration::from_millis(500));
            client.send_raw(request, Some(config))
        };
        ask().await.unwrap();
        ask().await.unwrap_err();

        *client.connections.heard.lock().unwrap() -= Duration::from_secs(60);
        assert!(client.renew_if_silent(Duration::from_secs(5)));
        ask().await.unwrap();
        // The answer was heard.
        assert!(!client.renew_if_silent(Duration::from_secs(5)));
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

    /// Changed for Dirac: waits until `counter` is `count` or more, for up to
    /// 30 seconds.
    async fn requests_reach(counter: &AtomicU8, count: u8) {
        let _ = tokio::time::timeout(Duration::from_secs(30), async {
            while counter.load(Ordering::SeqCst) < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    #[async_test]
    async fn test_ensure_concurrent_request_limit_is_observed() {
        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| {
                builder.request_config(
                    RequestConfig::default().max_concurrent_requests(NonZeroUsize::new(5)),
                )
            })
            .build()
            .await;

        let counter = Arc::new(AtomicU8::new(0));
        let inner_counter = counter.clone();

        server
            .mock_who_am_i()
            .respond_with(move |_req: &Request| {
                inner_counter.fetch_add(1, Ordering::SeqCst);
                // we stall the requests
                ResponseTemplate::new(200).set_delay(Duration::from_secs(60))
            })
            .mount()
            .await;

        let bg_task = spawn(async move {
            futures_util::future::join_all((0..10).map(|_| client.whoami())).await
        });

        // Changed for Dirac: until the five are there (a set 300 ms was too
        // short under load), then a while longer for any more.
        requests_reach(&counter, 5).await;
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
        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| {
                builder.request_config(RequestConfig::default().max_concurrent_requests(None))
            })
            .build()
            .await;

        let counter = Arc::new(AtomicU8::new(0));
        let inner_counter = counter.clone();

        server
            .mock_who_am_i()
            .respond_with(move |_req: &Request| {
                inner_counter.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_delay(Duration::from_secs(60))
            })
            .mount()
            .await;

        let bg_task = spawn(async move {
            futures_util::future::join_all((0..254).map(|_| client.whoami())).await
        });

        // Changed for Dirac: until they are all there (a set second was too
        // short under load: 104 of 254 got there).
        requests_reach(&counter, 254).await;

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

    /// A proxy's page that names a time far off.
    fn away() -> ResponseTemplate {
        ResponseTemplate::new(502).insert_header("Retry-After", "50")
    }

    #[async_test]
    async fn test_a_patient_request_waits_for_no_proxy_beyond_its_patience() {
        let (client, asked, _server) = refused_whoami(patient(), u8::MAX, away).await;
        let started = std::time::Instant::now();
        client.whoami().await.expect_err("a proxy that does not get through");
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    // The waits of a request sent under a lock are limited together, not each.
    #[async_test]
    async fn test_many_short_waits_are_given_back_as_one_long_one_is() {
        fn briefly() -> ResponseTemplate {
            ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "errcode": "M_LIMIT_EXCEEDED", "error": "", "retry_after_ms": 700,
            }))
        }
        // Refused with a wait, and failing without one.
        let cases: [(fn() -> ResponseTemplate, _); 2] =
            [(briefly, 2..=3), (|| ResponseTemplate::new(500).set_body_string("no"), 2..=4)];
        for (refusal, sent) in cases {
            let until = ruma::time::Instant::now() + Duration::from_secs(2);
            let config = RequestConfig::default().waits_until(until);
            let (client, asked, _server) = refused_whoami(config, u8::MAX, refusal).await;
            let given_back = client.whoami().await.unwrap_err();
            assert!(ruma::time::Instant::now() < until, "it waited no longer");
            assert!(matches!(given_back, crate::HttpError::HeldBack(_)), "{given_back:?}");
            assert!(given_back.asked_to_wait().is_some());
            assert!(sent.contains(&asked.load(Ordering::SeqCst)), "{asked:?}");
        }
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
        // Longer than the homeserver's gate holds a request after the first
        // refusal (two seconds, a little more at random).
        let patience = Duration::from_secs(6);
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
        // since its first send. (Longer than the homeserver's gate holds a
        // request after the first refusal, so that it is sent again.)
        let (client, _asked, _server) = refused_whoami(
            RequestConfig::default().retry_limit(3).patient_with_refusals(Duration::from_secs(6)),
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

    /// Asks `path` of a server that answers it with `answer`, and says what
    /// came of it and how long it took; `ending` acts on the client once the
    /// server has had the request.
    async fn ended(
        at: &str,
        answer: ResponseTemplate,
        ending: impl FnOnce(&super::HttpClient),
    ) -> (Result<Vec<u8>, crate::HttpError>, Duration) {
        let server = wiremock::MockServer::start().await;
        Mock::given(path(at)).respond_with(answer).mount(&server).await;
        // No retry limit: sent again for minutes.
        let client = super::HttpClient::new(named("ended"), RequestConfig::default());
        let request = http::Request::put(format!("{}{at}", server.uri()))
            .body(bytes::Bytes::from_static(b"{}"))
            .unwrap();
        let asking = spawn({
            let client = client.clone();
            async move { client.send_raw(request, None).await }
        });
        while server.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let started = std::time::Instant::now();
        ending(&client);
        let answered = tokio::time::timeout(Duration::from_secs(10), asking)
            .await
            .expect("the request goes on")
            .unwrap();
        (answered, started.elapsed())
    }

    #[async_test]
    async fn test_ending_the_requests_ends_one_that_waits_to_be_sent_again() {
        let minute = Duration::from_secs(60);
        let refusals = [
            ResponseTemplate::new(503),
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "45")
                .set_body_json(serde_json::json!({ "errcode": "M_LIMIT_EXCEEDED", "error": "" })),
        ];
        for refusal in refusals {
            let (answered, took) = ended("/send/1", refusal, |client| {
                // Past the first refusal, in the wait that follows it.
                std::thread::sleep(Duration::from_millis(100));
                client.end_requests(minute);
            })
            .await;
            answered.expect_err("refused each time");
            assert!(took < Duration::from_secs(5), "{took:?}");
        }
    }

    #[async_test]
    async fn test_ending_the_requests_waits_for_an_answer_within_its_patience() {
        let slow = || ResponseTemplate::new(200).set_delay(Duration::from_secs(2));
        let (answered, _) =
            ended("/send/1", slow(), |client| client.end_requests(Duration::from_secs(8))).await;
        answered.expect("answered within the patience");

        let patience = Duration::from_millis(300);
        let (answered, took) =
            ended("/send/1", slow(), |client| client.end_requests(patience)).await;
        assert!(matches!(answered, Err(crate::HttpError::Transport(_))), "{answered:?}");
        assert!(took >= patience && took < Duration::from_secs(2), "{took:?}");

        // Not once that is taken back.
        let (answered, _) = ended("/send/1", slow(), |client| {
            client.end_requests(patience);
            client.resume_requests();
        })
        .await;
        answered.expect("the request goes on");
        // Nor the refresh of the session's tokens.
        let (answered, _) =
            ended("/v3/refresh", slow(), |client| client.end_requests(patience)).await;
        answered.expect("the refresh goes on");
    }

    /// How a homeserver takes an upload.
    #[derive(Clone, Copy)]
    struct Taking {
        /// How many bytes it takes, and between how many of them it pauses.
        most: usize,
        pause: Duration,
        /// How long it takes to answer once it has them all.
        answer_after: Duration,
    }

    /// What the system holds of a body on its way is far less than this.
    const LARGE: usize = 24 * 1024 * 1024;

    /// Uploads [`LARGE`] to a homeserver that takes it so, `watched` or not,
    /// with a `timeout` in all, and says what came of it and when.
    async fn upload(
        taking: Taking,
        watched: bool,
        timeout: Duration,
        meanwhile: impl Fn(&super::HttpClient) + Send + 'static,
    ) -> (Result<(), crate::HttpError>, Duration) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut part = vec![0; 1024 * 1024];
            let (mut taken, mut paused) = (0, 0);
            while taken < taking.most.min(LARGE) {
                taken += stream.read(&mut part).await.unwrap();
                if taken - paused >= part.len() {
                    paused = taken;
                    tokio::time::sleep(taking.pause).await;
                }
            }
            if taken < LARGE {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(taking.answer_after).await;
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await;
            let _ = stream.read(&mut part).await;
        });
        let client = super::HttpClient::new(named("first"), RequestConfig::default()).renewed_by(
            Some(super::MakeClients(Arc::new(|| {
                Some(super::Clients { inner: named("second"), bodies: None, uploads: None })
            }))),
        );
        let request = http::Request::post(format!("http://{address}/_matrix/media/v3/upload"))
            .body(bytes::Bytes::from(vec![7; LARGE]))
            .unwrap();
        let progress = eyeball::SharedObservable::new(super::TransmissionProgress::default());
        let _watcher = watched.then(|| progress.subscribe());
        let observer = super::RequestObserver { send: Some(progress.clone()), recv: None };
        let config = RequestConfig::default().disable_retry().timeout(timeout).ended_when_still();
        let of = client.clone();
        let meanwhile = spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            meanwhile(&of);
        });
        let started = std::time::Instant::now();
        let check = super::check_endpoint_error::<ruma::api::error::Error>;
        let answered =
            client.send_http_request_raw(request, config, observer, None, check).await.map(|_| ());
        let took = started.elapsed();
        meanwhile.await.unwrap();
        // What was shown of one that failed is taken back.
        let shown = if watched && answered.is_ok() { LARGE } else { 0 };
        assert_eq!((progress.get().current, progress.get().total), (shown, shown));
        (answered, took)
    }

    #[async_test]
    async fn test_an_upload_takes_as_long_as_it_moves() {
        use super::movement::{ANSWER_WAIT, STILL};

        // Longer than nothing may move, and than its timeout.
        let slow =
            Taking { most: LARGE, pause: Duration::from_millis(100), answer_after: Duration::ZERO };
        let short = Duration::from_millis(200);
        let (answered, took) = upload(slow, true, short, |_| {}).await;
        answered.expect("the upload goes on while it moves");
        assert!(took > STILL * 2, "{took:?}");

        // A homeserver may take longer to answer than nothing may move.
        let thinks = STILL + Duration::from_millis(700);
        let late = Taking { most: LARGE, pause: Duration::ZERO, answer_after: thinks };
        let (answered, took) = upload(late, true, short, |_| {}).await;
        answered.expect("the answer is waited for");
        assert!(took >= thinks, "{took:?}");

        // But not for ever.
        let never = Taking { answer_after: Duration::from_secs(60), ..late };
        let (answered, took) = upload(never, true, Duration::MAX, |_| {}).await;
        assert!(answered.unwrap_err().is_unanswered());
        assert!(took >= ANSWER_WAIT && took < ANSWER_WAIT * 2, "{took:?}");
    }

    #[async_test]
    async fn test_an_upload_ends_once_nothing_of_it_moves() {
        use super::movement::STILL;

        let stops = Taking { most: LARGE / 3, pause: Duration::ZERO, answer_after: Duration::ZERO };
        let (answered, took) = upload(stops, true, Duration::MAX, |_| {}).await;
        assert!(answered.unwrap_err().is_unanswered());
        assert!(took >= STILL && took < STILL * 2, "{took:?}");

        // Sooner when the device's network changed.
        let (answered, sooner) = upload(stops, true, Duration::MAX, |client| {
            assert!(client.renew_connections(true));
        })
        .await;
        assert!(answered.unwrap_err().is_unanswered());
        assert!(sooner < STILL, "{sooner:?}");

        // One of which nothing is seen has a time in all.
        let timeout = Duration::from_millis(300);
        let (answered, took) = upload(stops, false, timeout, |_| {}).await;
        assert!(answered.unwrap_err().is_unanswered());
        assert!(took >= timeout && took < STILL, "{took:?}");
    }

    #[async_test]
    async fn test_an_upload_goes_on_after_the_network_changed_if_it_can() {
        let slow =
            Taking { most: LARGE, pause: Duration::from_millis(60), answer_after: Duration::ZERO };
        let (answered, _) = upload(slow, true, Duration::MAX, |client| {
            assert!(client.renew_connections(true));
        })
        .await;
        answered.expect("its connection still works");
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
