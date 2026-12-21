// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//! Changed for Dirac: one rate limit gate per homeserver, shared by every
//! request of every client of this process that goes to it.
//!
//! A homeserver, or the proxy in front of it, that answers a request with 503,
//! or with a 429 that is not Matrix's own `M_LIMIT_EXCEEDED` (one proxy
//! answers `M_UNKNOWN`, "Server is unavailable", to every client while the
//! homeserver behind it is slow), limits the client, not the request: every
//! other request sent before the limit ends is refused too, and counts
//! against the client. So once one request is refused that way, nothing more
//! goes to that homeserver until the time it asked for has passed
//! (`retry_after_ms` or `Retry-After`), or, when it named none, a pause that
//! doubles with each refusal in a row from [`FIRST_PAUSE`] up to
//! [`LONGEST_PAUSE`]. A little random time is added, so that clients refused
//! together do not all come back in the same moment.
//!
//! What a message being sent and the encryption keys wait for
//! ([`is_prompt`]) is held no longer than [`LONGEST_PROMPT_PAUSE`] at a time
//! when the homeserver named none: the syncs' refusals must not keep a
//! message back long after the homeserver takes requests again.
//!
//! The syncs ([`is_sync`]) wait two, four, then eight seconds, and eight from
//! there on: they are what finds that the homeserver takes requests again.
//! Only after some two minutes of refusals do they ask as rarely as
//! everything else. Both syncs of an account go when the gate opens, and a
//! request answered after the last refusal opens it at once for everything
//! that waits, unless the homeserver named a time.
//!
//! `M_LIMIT_EXCEEDED` is the homeserver's own limit, which it keeps for each
//! kind of request (Synapse's messages, receipts, presence, ...): it pauses
//! only optional requests (reads that are not [`is_priority`]) of the same
//! kind, so that a limited read of someone's presence never holds a message
//! or the syncs, and a limited message never holds a room being opened. The
//! request refused waits as asked all the same, with its own retries.
//!
//! Requests wait at the gate rather than fail; each request's own retries
//! wait there too. When it opens, what keys and messages depend on (the
//! syncs, key queries, claims and uploads, to-device messages, the key
//! backup, token refreshes: [`is_priority`]) goes at once, and everything
//! else a few seconds later, spread out.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use ruma::time::Instant;

/// The pause after a refusal that named no time, doubled for each further
/// refusal in a row.
pub(crate) const FIRST_PAUSE: Duration = Duration::from_secs(2);

/// The longest pause after a refusal that named no time.
pub(crate) const LONGEST_PAUSE: Duration = Duration::from_secs(30);

/// The longest pause after a refusal that named no time for what
/// [`is_prompt`].
const LONGEST_PROMPT_PAUSE: Duration = Duration::from_secs(5);

/// The longest pause after a refusal that named no time for a sync
/// ([`is_sync`]), until [`SYNC_STREAK`] pauses in a row have passed.
pub(crate) const LONGEST_SYNC_PAUSE: Duration = Duration::from_secs(8);

/// How many pauses in a row, some two minutes, it takes for a sync to wait
/// as long as anything else.
const SYNC_STREAK: u32 = 7;

/// The longest pause a homeserver's own time can impose: a mistaken
/// `Retry-After` must not stop the account for good.
const LONGEST_ASKED: Duration = Duration::from_secs(10 * 60);

/// The most random time added to a pause, as a share of it.
const JITTER_SHARE: f64 = 0.2;

/// How long, at most, a request that is not a priority ([`is_priority`])
/// waits after the gate opens, at random; never longer than it waited there.
const BEHIND_PRIORITY: Duration = Duration::from_secs(3);

/// Whether a request to `path` goes first when the gate opens: what the
/// syncs, the encryption keys and the session depend on.
fn is_priority(path: &str) -> bool {
    path.ends_with("/sync")
        || path.contains("/keys/")
        || path.contains("/sendToDevice/")
        || path.contains("/room_keys/")
        || path.ends_with("/refresh")
        || path.contains("/login")
}

/// Whether a request to `path` is a sync, or the question whether the
/// homeserver can be reached that comes before one.
fn is_sync(path: &str) -> bool {
    path.ends_with("/sync") || path.ends_with("/client/versions")
}

/// Whether a request to `path` is one a message being sent, or the keys to
/// read or write one, wait for.
fn is_prompt(path: &str) -> bool {
    path.contains("/send/")
        || path.contains("/redact/")
        || path.contains("/state/m.room.encryption")
        || path.contains("/keys/")
        || path.contains("/sendToDevice/")
        || path.ends_with("/upload")
        || path.ends_with("/refresh")
}

/// Whether a request is one the homeserver's own limit on another never
/// holds: what keys and the syncs depend on ([`is_priority`]), and every
/// write (a message, a receipt, a read marker, account data).
fn is_essential(method: &str, path: &str) -> bool {
    is_priority(path) || !method.eq_ignore_ascii_case("GET")
}

/// The kind of request a read of `path` is, as a homeserver limits them: its
/// path without the IDs in it.
fn kind(path: &str) -> String {
    if path.contains("/media/") {
        return "media".to_owned();
    }
    path.split('/')
        .filter(|part| {
            !["@", "!", "$", "#", "%40", "%21", "%24", "%23"]
                .iter()
                .any(|sigil| part.starts_with(sigil))
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[derive(Debug, Default)]
struct State {
    /// Until when nothing is sent but what [`is_prompt`] or [`is_sync`].
    closed_until: Option<Instant>,
    /// Until when no sync is sent.
    sync_until: Option<Instant>,
    /// Until when not even that is sent.
    prompt_until: Option<Instant>,
    /// Until when the homeserver asked to be left alone.
    asked_until: Option<Instant>,
    /// When the last refusal came.
    refused_at: Option<Instant>,
    /// Until when no optional request of a [`kind`] is sent
    /// (`M_LIMIT_EXCEEDED`).
    limited: HashMap<String, Instant>,
    /// Pauses in a row, with no request answered otherwise in between.
    streak: u32,
}

/// The gate of one homeserver.
#[derive(Debug, Default)]
pub(crate) struct Gate {
    state: Mutex<State>,
    /// Told when the gate opens before its time.
    opened: tokio::sync::Notify,
}

static GATES: LazyLock<Mutex<HashMap<String, Arc<Gate>>>> = LazyLock::new(Default::default);

/// The gate of the homeserver `uri` goes to, by its host and port.
pub(crate) fn gate_for(uri: &http::Uri) -> Option<Arc<Gate>> {
    let authority = uri.authority()?.as_str().to_ascii_lowercase();
    Some(GATES.lock().unwrap().entry(authority).or_default().clone())
}

/// The gate of the homeserver of `url`, by its host and port.
fn gate_for_url(url: &url::Url) -> Option<Arc<Gate>> {
    let host = url.host_str()?.to_ascii_lowercase();
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    Some(GATES.lock().unwrap().entry(authority).or_default().clone())
}

/// Until when messages to the homeserver of `homeserver` (its base URL) wait
/// for a rate limit, if they do now.
pub fn refused_until(homeserver: &url::Url) -> Option<Instant> {
    gate_for_url(homeserver)?.closed_until("PUT", "/send/")
}

/// For a request sent to `url` outside the SDK's client with `method`: waits
/// until the homeserver's gate is open for it.
pub async fn wait_for_homeserver(method: &str, url: &url::Url) {
    if let Some(gate) = gate_for_url(url) {
        gate.pass(method, url.path()).await;
    }
}

/// For a request sent to `url` outside the SDK's client: the homeserver
/// answered with `status` and `body`, asking to wait `retry_after` if it
/// said.
pub fn homeserver_answered(
    url: &url::Url,
    status: u16,
    body: &[u8],
    retry_after: Option<Duration>,
) {
    let Some(gate) = gate_for_url(url) else { return };
    match status {
        429 if limit_exceeded(body) => gate.limited(url.path(), retry_after),
        429 | 503 => gate.refused(retry_after),
        _ => gate.answered(None),
    }
}

/// Forgets every pause of the homeserver of `url`: mock servers of different
/// tests of one process take turns at the same address.
#[cfg(any(test, feature = "testing"))]
pub fn forget_homeserver(url: &str) {
    if let Some(gate) = url::Url::parse(url).ok().as_ref().and_then(gate_for_url) {
        *gate.state.lock().unwrap() = State::default();
    }
}

/// Whether an answer's body is Matrix's `M_LIMIT_EXCEEDED`.
fn limit_exceeded(body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Body<'a> {
        #[serde(borrow)]
        errcode: Option<std::borrow::Cow<'a, str>>,
    }
    serde_json::from_slice::<Body<'_>>(body)
        .is_ok_and(|body| body.errcode.as_deref() == Some("M_LIMIT_EXCEEDED"))
}

/// Whether a request that waited goes as soon as the gate opens.
fn goes_first(path: &str) -> bool {
    is_priority(path) || is_prompt(path) || is_sync(path)
}

/// A random share of `wait`, at most [`JITTER_SHARE`] of it, from the same
/// source of randomness on every target.
fn jitter(wait: Duration) -> Duration {
    let random = ruma::TransactionId::new();
    let folded = random.as_str().bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    let share = (folded % 1_000) as f64 / 1_000.0 * JITTER_SHARE;
    wait.mul_f64(share)
}

/// Puts `until` off to `later`, never forward.
fn put_off(until: &mut Option<Instant>, later: Instant) {
    *until = (*until).max(Some(later));
}

impl Gate {
    /// Until when a request with `method` to `path` is not sent, if that is
    /// still to come.
    pub(crate) fn closed_until(&self, method: &str, path: &str) -> Option<Instant> {
        let state = self.state.lock().unwrap();
        let mut until = if is_prompt(path) {
            state.prompt_until
        } else if is_sync(path) {
            state.sync_until
        } else {
            state.closed_until
        };
        if !is_essential(method, path) && !state.limited.is_empty() {
            until = until.max(state.limited.get(&kind(path)).copied());
        }
        until.filter(|until| *until > Instant::now())
    }

    /// How long a request sent now may wait here at the most: the pause
    /// left, and for one that does not go first the random wait after it.
    pub(crate) fn longest_wait(&self, method: &str, path: &str) -> Option<Duration> {
        let left = self.closed_until(method, path)?.saturating_duration_since(Instant::now());
        Some(if goes_first(path) { left } else { left + left.min(BEHIND_PRIORITY) })
    }

    /// Waits until the gate is open for the request; one that had to wait
    /// and does not go first waits a little longer, at random.
    pub(crate) async fn pass(&self, method: &str, path: &str) {
        let mut waited = Duration::ZERO;
        loop {
            // Made before the look, so that an opening in between is heard.
            let opened = self.opened.notified();
            let Some(until) = self.closed_until(method, path) else { break };
            let from = Instant::now();
            let left = until.saturating_duration_since(from);
            tracing::debug!(?left, "waiting for the homeserver's rate limit");
            tokio::select! {
                () = matrix_sdk_common::sleep::sleep(left) => {}
                () = opened => {}
            }
            waited += Instant::now().saturating_duration_since(from);
        }
        if !waited.is_zero() && !goes_first(path) {
            let behind = waited.min(BEHIND_PRIORITY);
            matrix_sdk_common::sleep::sleep(jitter(behind).mul_f64(1.0 / JITTER_SHARE)).await;
        }
    }

    /// The homeserver refused a request for a while (503, or a 429 that is
    /// not its own limit), asking to wait `asked` if it said.
    pub(crate) fn refused(&self, asked: Option<Duration>) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        state.refused_at = Some(now);
        if let Some(asked) = asked {
            let wait = asked.min(LONGEST_ASKED);
            let until = now + wait + jitter(wait);
            put_off(&mut state.closed_until, until);
            put_off(&mut state.sync_until, until);
            put_off(&mut state.prompt_until, until);
            put_off(&mut state.asked_until, until);
            tracing::warn!(?wait, "the homeserver limits the rate: pausing requests to it");
            return;
        }
        // Requests refused together, or sent before the pause began, are one
        // refusal: they do not make it longer.
        let paused = state.closed_until.is_some_and(|until| until > now);
        if !paused {
            state.streak = state.streak.saturating_add(1);
        }
        let wait = FIRST_PAUSE
            .saturating_mul(1 << state.streak.saturating_sub(1).min(16))
            .min(LONGEST_PAUSE);
        if !paused {
            state.closed_until = Some(now + wait + jitter(wait));
            tracing::warn!(
                ?wait,
                streak = state.streak,
                "the homeserver limits the rate: pausing requests to it"
            );
        }
        if state.sync_until.is_none_or(|until| until <= now) {
            // Not capped, it is the same pause to the moment.
            let longest =
                if state.streak <= SYNC_STREAK { LONGEST_SYNC_PAUSE } else { LONGEST_PAUSE };
            let capped = wait.min(longest);
            let until = now + capped + jitter(capped);
            state.sync_until = Some(match state.closed_until {
                Some(closed) if capped == wait => closed,
                _ => until,
            });
        }
        let wait = wait.min(LONGEST_PROMPT_PAUSE);
        put_off(&mut state.prompt_until, now + wait + jitter(wait));
    }

    /// The homeserver's own limit (`M_LIMIT_EXCEEDED`) refused a request to
    /// `path`, asking to wait `asked` if it said.
    pub(crate) fn limited(&self, path: &str, asked: Option<Duration>) {
        let now = Instant::now();
        let wait = asked.unwrap_or(FIRST_PAUSE).min(LONGEST_ASKED);
        let until = now + wait + jitter(wait);
        let mut state = self.state.lock().unwrap();
        state.limited.retain(|_, until| *until > now);
        let limited = state.limited.entry(kind(path)).or_insert(until);
        *limited = (*limited).max(until);
    }

    /// The homeserver answered a request otherwise; `served` says when a
    /// request that it did what it was asked for was sent. One sent after
    /// the last refusal shows that it takes requests again: what waits here
    /// waits no longer than the homeserver asked.
    pub(crate) fn answered(&self, served: Option<Instant>) {
        let mut state = self.state.lock().unwrap();
        state.streak = 0;
        let Some(refused_at) = state.refused_at else { return };
        if served.is_none_or(|sent| sent <= refused_at) {
            return;
        }
        state.refused_at = None;
        let asked = state.asked_until;
        state.closed_until = asked;
        state.sync_until = asked;
        state.prompt_until = asked;
        drop(state);
        self.opened.notify_waiters();
    }

    /// Takes in what came of a send to `path` at `sent`: a refusal for the rate
    /// limit, an answer, or nothing from the homeserver at all.
    pub(crate) fn note<T>(&self, path: &str, sent: Instant, result: &Result<T, crate::HttpError>) {
        match result {
            Ok(_) => self.answered(Some(sent)),
            Err(error) => {
                let Some(api_error) = error.as_client_api_error() else { return };
                let status = api_error.status_code.as_u16();
                if matches!(status, 429 | 503) {
                    let asked = match error.retry_kind() {
                        crate::error::RetryKind::Transient { retry_after } => retry_after,
                        _ => None,
                    };
                    let limit = matches!(
                        error.client_api_error_kind(),
                        Some(ruma::api::error::ErrorKind::LimitExceeded(_))
                    );
                    if status == 429 && limit {
                        self.limited(path, asked);
                    } else {
                        self.refused(asked);
                    }
                } else {
                    self.answered(None);
                }
            }
        }
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;

    const SEND: &str = "/_matrix/client/v3/rooms/%21r/send/m.room.message/t";
    const SYNC: &str = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync";
    const PRESENCE: &str = "/_matrix/client/v3/presence/%40a%3Ab/status";

    #[test]
    fn a_refusal_closes_the_gate_for_the_time_asked_and_a_little_more() {
        let gate = Gate::default();
        assert!(gate.closed_until("POST", SYNC).is_none());
        let before = Instant::now();
        gate.refused(Some(Duration::from_secs(10)));
        for (method, path) in [("POST", SYNC), ("PUT", SEND), ("GET", PRESENCE)] {
            let wait = gate.closed_until(method, path).unwrap() - before;
            assert!(wait >= Duration::from_secs(10), "{wait:?}");
            assert!(wait <= Duration::from_secs(12) + Duration::from_millis(50), "{wait:?}");
        }
    }

    #[test]
    fn refusals_without_a_time_double_the_pause_until_an_answer() {
        const MESSAGES: &str = "/_matrix/client/v3/rooms/%21r/messages";
        let gate = Gate::default();
        for i in 0..8 {
            let before = Instant::now();
            // The last pause is over.
            gate.state.lock().unwrap().closed_until = None;
            gate.state.lock().unwrap().sync_until = None;
            gate.refused(None);
            // Refused together with it.
            gate.refused(None);
            let closed = gate.closed_until("GET", MESSAGES).unwrap();
            let wait = closed - before;
            let base = FIRST_PAUSE.saturating_mul(1 << i).min(LONGEST_PAUSE);
            assert!(wait >= base && wait <= base.mul_f64(1.21), "{i}: {wait:?}");
            // The syncs ask sooner, for the first two minutes or so.
            let sync = gate.closed_until("POST", SYNC).unwrap();
            if base <= LONGEST_SYNC_PAUSE || i >= SYNC_STREAK as usize {
                assert_eq!(sync, closed, "{i}");
            } else {
                assert!(sync - before >= LONGEST_SYNC_PAUSE, "{i}");
                assert!(sync - before <= LONGEST_SYNC_PAUSE.mul_f64(1.21), "{i}");
            }
            // A message waits a few seconds at the most.
            let wait = gate.closed_until("PUT", SEND).unwrap() - before;
            assert!(wait <= LONGEST_PROMPT_PAUSE.mul_f64(1.21), "{i}: {wait:?}");
        }
        gate.answered(Some(Instant::now()));
        assert!(gate.closed_until("GET", MESSAGES).is_none(), "open again at once");
        let before = Instant::now();
        gate.refused(None);
        assert!(gate.closed_until("POST", SYNC).unwrap() - before <= FIRST_PAUSE.mul_f64(1.21));
    }

    #[tokio::test]
    async fn an_answer_to_a_request_sent_after_the_refusal_opens_the_gate_for_all() {
        let gate = Arc::new(Gate::default());
        let before = Instant::now();
        gate.refused(None);
        // A long poll answered only now, and one the homeserver failed on.
        gate.answered(Some(before));
        gate.answered(None);
        assert!(gate.closed_until("POST", SYNC).is_some());
        let waiting = tokio::spawn({
            let gate = gate.clone();
            async move { gate.pass("POST", SYNC).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        gate.answered(Some(Instant::now()));
        tokio::time::timeout(Duration::from_millis(500), waiting).await.unwrap().unwrap();
        assert!(before.elapsed() < FIRST_PAUSE);
        // A time the homeserver named is kept to.
        gate.refused(Some(Duration::from_secs(30)));
        gate.answered(Some(Instant::now()));
        assert!(gate.closed_until("POST", SYNC).unwrap() - before >= Duration::from_secs(30));
    }

    #[test]
    fn a_shorter_refusal_never_shortens_a_longer_one() {
        let gate = Gate::default();
        gate.refused(Some(Duration::from_secs(30)));
        let long = gate.closed_until("PUT", SEND).unwrap();
        gate.refused(Some(Duration::from_secs(1)));
        gate.refused(None);
        assert_eq!(gate.closed_until("PUT", SEND).unwrap(), long);
        assert_eq!(gate.closed_until("POST", SYNC).unwrap(), long);
    }

    #[tokio::test]
    async fn a_short_pause_holds_nothing_long() {
        let gate = Gate::default();
        let before = Instant::now();
        gate.refused(Some(Duration::from_millis(200)));
        assert!(gate.longest_wait("GET", PRESENCE).unwrap() <= Duration::from_millis(480));
        gate.pass("GET", PRESENCE).await;
        assert!(before.elapsed() >= Duration::from_millis(200));
        assert!(before.elapsed() < Duration::from_millis(1_500), "{:?}", before.elapsed());
    }

    #[test]
    fn the_homeservers_own_limit_holds_only_optional_requests_of_its_kind() {
        let gate = Gate::default();
        let messages = "/_matrix/client/v3/rooms/%21r/messages";
        gate.limited(SEND, Some(Duration::from_secs(60)));
        assert!(gate.closed_until("GET", messages).is_none(), "a room is opened");
        assert!(gate.closed_until("PUT", SEND).is_none(), "its own retries wait");
        gate.limited(PRESENCE, Some(Duration::from_secs(30)));
        let another = "/_matrix/client/v3/presence/%40c%3Ab/status";
        assert!(gate.closed_until("GET", another).is_some(), "presence waits");
        assert!(gate.closed_until("GET", messages).is_none());
        assert!(gate.closed_until("POST", SYNC).is_none());
        gate.limited(SYNC, Some(Duration::from_secs(30)));
        assert!(gate.closed_until("POST", SYNC).is_none(), "its own retries wait");
        assert!(limit_exceeded(br#"{"errcode":"M_LIMIT_EXCEEDED","error":"Slow down"}"#));
        assert!(!limit_exceeded(br#"{"errcode":"M_UNKNOWN","error":"Server is unavailable"}"#));
        assert!(!limit_exceeded(b"<html>busy</html>"));
    }

    #[test]
    fn one_gate_per_homeserver_whatever_the_path() {
        let a: http::Uri = "https://Example.org/_matrix/client/v3/sync".parse().unwrap();
        let b: http::Uri = "https://example.org/_matrix/client/v3/rooms/x/send".parse().unwrap();
        let c: http::Uri = "https://example.org:8448/_matrix/client/v3/sync".parse().unwrap();
        assert!(Arc::ptr_eq(&gate_for(&a).unwrap(), &gate_for(&b).unwrap()));
        assert!(!Arc::ptr_eq(&gate_for(&a).unwrap(), &gate_for(&c).unwrap()));
        let url = url::Url::parse("https://example.org:8448/").unwrap();
        gate_for(&c).unwrap().refused(Some(Duration::from_secs(5)));
        assert!(refused_until(&url).is_some());
    }
}
