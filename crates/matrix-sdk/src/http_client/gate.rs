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
//! (`Retry-After` or `retry_after_ms`, up to [`LONGEST_ASKED`]), or, when it
//! named none, a pause that doubles with each refusal in a row from
//! [`FIRST_PAUSE`] up to the longest for the [`Class`] of request: what
//! someone waits for asks sooner than the syncs, and they sooner than the
//! rest. A little random time is added, so that clients refused together do
//! not all come back in the same moment. A request served after the last
//! refusal opens the gate at once for everything that waits, unless the
//! homeserver named a time.
//!
//! `M_LIMIT_EXCEEDED` is the homeserver's own limit, which it keeps for each
//! account and kind of request (Synapse's messages, receipts, presence, ...).
//! It holds only that account's optional requests of the same kind
//! ([`Limits`]): a limited read of someone's presence never holds a message,
//! the syncs or another account. The request refused waits as asked all the
//! same, with its own retries. A refusal of media, which often another server
//! than the homeserver answers, holds only media in the same way, downloads
//! and uploads each on their own: an upload sent too soon is a whole file
//! sent for nothing.
//!
//! Requests wait at the gate rather than fail; each request's own retries
//! wait there too. When it opens, what messages, keys and the syncs depend on
//! goes at once, and everything else a few seconds later, spread out.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use ruma::time::Instant;

use super::HttpClient;

/// The pause after a refusal that named no time, doubled for each further
/// refusal in a row.
const FIRST_PAUSE: Duration = Duration::from_secs(2);

/// How many pauses in a row, some two minutes, it takes for a sync to wait
/// as long as anything else.
const SYNC_STREAK: u32 = 7;

/// The longest pause of everything that a homeserver's own time can impose. A
/// proxy's page for a homeserver that is down may ask for an hour, and only a
/// request finds that it is back: one a minute is no load.
pub(super) const LONGEST_ASKED: Duration = Duration::from_secs(60);

/// The same for a limit on one kind of request ([`Limits`]), and for the
/// retries of the request refused.
pub(crate) const LONGEST_LIMITED: Duration = Duration::from_secs(10 * 60);

/// The most random time added to a pause, as a share of it.
const JITTER_SHARE: f64 = 0.2;

/// How long, at most, a request that does not go first ([`goes_first`]) waits
/// after the gate opens, at random; never longer than it waited there.
const BEHIND_FIRST: Duration = Duration::from_secs(3);

/// How long a request is held after refusals that named no time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// What a message being sent, the keys to read or write one, or someone
    /// who signs in or out waits for.
    Prompt,
    /// A sync, or the question whether the homeserver can be reached that
    /// comes before one: they are what finds that it takes requests again.
    Sync,
    /// Everything else.
    Rest,
}

impl Class {
    fn of(path: &str) -> Self {
        let has = |part: &&str| path.contains(part);
        if path.ends_with("/sync") || path.ends_with("/client/versions") {
            Self::Sync
        } else if ["/send/", "/redact/", "/state/m.room.encryption", "/keys/", "/sendToDevice/"]
            .iter()
            .any(has)
            || ["/login", "/logout"].iter().any(has)
            || is_upload(path)
            || path.ends_with("/refresh")
        {
            Self::Prompt
        } else {
            Self::Rest
        }
    }

    /// The longest pause after refusals that named no time, `streak` in a
    /// row.
    fn longest(self, streak: u32) -> Duration {
        Duration::from_secs(match self {
            Self::Prompt => 5,
            Self::Sync if streak <= SYNC_STREAK => 8,
            Self::Sync | Self::Rest => 30,
        })
    }
}

/// Whether a request to `path` goes as soon as the gate opens, and is never
/// held by a limit on its kind.
fn goes_first(path: &str) -> bool {
    Class::of(path) != Class::Rest || path.contains("/room_keys/")
}

pub(super) fn is_media(path: &str) -> bool {
    path.contains("/media/")
}

/// Whether it is a file on its way to the homeserver: the endpoint itself,
/// not a download from a server, or of a file, whose name says so.
fn is_upload(path: &str) -> bool {
    path.split_once("/_matrix/media/")
        .is_some_and(|(_, versioned)| versioned.split('/').nth(1) == Some("upload"))
}

/// Whether it is a question about devices, a claim of their one-time keys, an
/// upload of our own or a to-device message, which has a kind of its own by
/// its transaction ID. Each is still to be sent after a refusal, and what
/// comes next (a sync's answer, a message, someone who types) sends it.
fn is_made_anew(path: &str) -> bool {
    ["/keys/query", "/keys/claim", "/keys/upload"].iter().any(|end| path.ends_with(end))
        || path.contains("/sendToDevice/")
}

/// The kind of request one to `path` is, as a homeserver limits them: its path
/// without the IDs in it.
fn kind(path: &str) -> String {
    if is_media(path) {
        return if is_upload(path) { "upload" } else { "media" }.to_owned();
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

/// Until when an account sends no optional request, or no file, of a [`kind`].
#[derive(Debug, Default)]
pub(super) struct Limits(Mutex<HashMap<String, Instant>>);

impl Limits {
    /// A request to `path` was refused, asking to wait `asked` if it said.
    fn limited(&self, path: &str, asked: Option<Duration>) {
        let now = Instant::now();
        let wait = asked.unwrap_or(FIRST_PAUSE).min(LONGEST_LIMITED);
        let mut limits = self.0.lock().unwrap();
        limits.retain(|_, until| *until > now);
        // Whoever sends one of those again waits as long as it was asked to.
        let wait = if is_made_anew(path) { wait } else { with_jitter(wait) };
        put_off(limits.entry(kind(path)).or_insert(now), now + wait);
    }

    /// Until when a request with `method` to `path` is held: a read that
    /// does not go first, an upload, or one for the end-to-end encryption that
    /// whoever sends it makes anew after a failure ([`is_made_anew`]). Never
    /// another write (a message, a receipt, account data).
    fn until(&self, method: &str, path: &str) -> Option<Instant> {
        let held = method.eq_ignore_ascii_case("GET") && !goes_first(path)
            || is_upload(path)
            || is_made_anew(path);
        held.then(|| self.0.lock().unwrap().get(&kind(path)).copied()).flatten()
    }
}

#[derive(Debug, Default)]
struct State {
    /// Until when nothing of each [`Class`] is sent.
    until: [Option<Instant>; 3],
    /// Until when the homeserver asked to be left alone.
    asked: Option<Instant>,
    /// When the last refusal came, until a request sent later is served.
    refused_at: Option<Instant>,
    /// Pauses in a row, with no request served in between.
    streak: u32,
}

/// The gate of one homeserver.
#[derive(Debug, Default)]
pub(super) struct Gate {
    state: Mutex<State>,
    /// Told when the gate opens before its time.
    opened: tokio::sync::Notify,
}

static GATES: LazyLock<Mutex<HashMap<String, Arc<Gate>>>> = LazyLock::new(Default::default);

/// The gate of the homeserver `uri` goes to, by its host and port.
pub(super) fn gate_for(uri: &http::Uri) -> Option<Arc<Gate>> {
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
    gate_for_url(homeserver)?.closed_until(Class::Prompt)
}

impl HttpClient {
    /// Changed for Dirac: for a request with `method` to `url` that does not
    /// go over this client's own methods: waits until the homeserver's gate
    /// is open for it. Gives the time it is sent, for [`Self::answered`].
    pub async fn admitted(&self, method: &str, url: &url::Url) -> Instant {
        if let Some(gate) = gate_for_url(url) {
            let _ = gate.pass(&self.limits, method, url.path(), None).await;
        }
        Instant::now()
    }

    /// Changed for Dirac: the homeserver answered a request
    /// [`Self::admitted`] at `sent` to `url` with `status`, a `Retry-After`
    /// header of `retry_after` if it had one, and `body`.
    pub fn answered(
        &self,
        url: &url::Url,
        sent: Instant,
        status: u16,
        retry_after: Option<&[u8]>,
        body: &[u8],
    ) {
        if let Some(gate) = gate_for_url(url) {
            gate.note(&self.limits, url.path(), sent, status, retry_after, body);
        }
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

/// How long a homeserver that refused a request asked to wait: its
/// `Retry-After` header (`retry_after`), else `retry_after_ms` in its answer
/// (`body`).
pub fn asked_wait(retry_after: Option<&[u8]>, body: &[u8]) -> Option<Duration> {
    use ruma::api::error::RetryAfter;

    #[derive(serde::Deserialize)]
    struct Body {
        retry_after_ms: Option<u64>,
    }
    let from_header = retry_after
        .and_then(|value| http::HeaderValue::from_bytes(value).ok())
        .and_then(|value| RetryAfter::try_from(&value).ok())
        .map(|after| match after {
            RetryAfter::Delay(delay) => delay,
            RetryAfter::DateTime(when) => {
                when.duration_since(ruma::time::SystemTime::now()).unwrap_or_default()
            }
        });
    from_header.or_else(|| {
        let body = serde_json::from_slice::<Body>(body).ok()?;
        body.retry_after_ms.map(Duration::from_millis)
    })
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

/// A random share, from the same source of randomness on every target.
fn random_share() -> f64 {
    let random = ruma::TransactionId::new();
    let folded = random.as_str().bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    (folded % 1_000) as f64 / 1_000.0
}

fn with_jitter(wait: Duration) -> Duration {
    wait.mul_f64(1.0 + random_share() * JITTER_SHARE)
}

/// Puts `until` off to `later`, never forward.
fn put_off(until: &mut Instant, later: Instant) {
    *until = (*until).max(later);
}

impl Gate {
    /// Until when nothing of `class` is sent, if that is still to come.
    fn closed_until(&self, class: Class) -> Option<Instant> {
        let state = self.state.lock().unwrap();
        state.until[class as usize].max(state.asked).filter(|until| *until > Instant::now())
    }

    /// The same for one request of the account with `limits`.
    fn holds(&self, limits: &Limits, method: &str, path: &str) -> Option<Instant> {
        let limited = limits.until(method, path).filter(|until| *until > Instant::now());
        self.closed_until(Class::of(path)).max(limited)
    }

    /// How long a request sent now may wait here at the most: the pause
    /// left, and for one that does not go first the random wait after it.
    pub(super) fn longest_wait(
        &self,
        limits: &Limits,
        method: &str,
        path: &str,
    ) -> Option<Duration> {
        let until = self.holds(limits, method, path)?;
        let left = until.saturating_duration_since(Instant::now());
        Some(if goes_first(path) { left } else { left + left.min(BEHIND_FIRST) })
    }

    /// Waits until the gate is open for the request; one that had to wait
    /// and does not go first waits a little longer, at random. Says whether
    /// it had to wait. Once it would wait for longer than until `longest`, it
    /// does not, and fails with the pause left.
    pub(super) async fn pass(
        &self,
        limits: &Limits,
        method: &str,
        path: &str,
        longest: Option<Instant>,
    ) -> Result<bool, Duration> {
        let from = Instant::now();
        let mut waited = false;
        // Whether the random wait after this opening is still to come.
        let mut spread = false;
        loop {
            // Made before the look, so that an opening in between is heard.
            let opened = self.opened.notified();
            if let Some(until) = self.holds(limits, method, path) {
                let left = until.saturating_duration_since(Instant::now());
                if longest.is_some_and(|longest| until > longest) {
                    return Err(left);
                }
                tracing::debug!(?left, "waiting for the homeserver's rate limit");
                tokio::select! {
                    () = matrix_sdk_common::sleep::sleep(left) => {}
                    () = opened => {}
                }
                waited = true;
                spread = !goes_first(path);
            } else if std::mem::take(&mut spread) {
                // It may close again meanwhile.
                let behind = Instant::now().saturating_duration_since(from).min(BEHIND_FIRST);
                matrix_sdk_common::sleep::sleep(behind.mul_f64(random_share())).await;
            } else {
                return Ok(waited);
            }
        }
    }

    /// Takes in the answer to a request to `path` of the account with
    /// `limits`, sent at `sent`.
    pub(super) fn note(
        &self,
        limits: &Limits,
        path: &str,
        sent: Instant,
        status: u16,
        retry_after: Option<&[u8]>,
        body: &[u8],
    ) {
        match status {
            429 | 503 => {
                // To wait for no time at all is no answer to how long.
                let asked = asked_wait(retry_after, body).filter(|asked| !asked.is_zero());
                if status == 429 && limit_exceeded(body) || is_media(path) {
                    limits.limited(path, asked);
                } else {
                    self.refused(asked);
                }
            }
            // The request itself is to wait, whoever sends it next. That a
            // proxy does not get through once says less of all others.
            502 | 504 | 520..=524 if !is_media(path) => {
                if let Some(asked) = asked_wait(retry_after, body) {
                    limits.limited(path, Some(asked.min(LONGEST_ASKED)));
                }
            }
            ..400 => self.served(sent),
            _ => {}
        }
    }

    /// The homeserver refused a request for a while (503, or a 429 that is
    /// not its own limit), asking to wait `asked` if it said.
    fn refused(&self, asked: Option<Duration>) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        state.refused_at = Some(now);
        if let Some(asked) = asked {
            let wait = asked.min(LONGEST_ASKED);
            put_off(state.asked.get_or_insert(now), now + with_jitter(wait));
            tracing::warn!(?wait, "the homeserver limits the rate: pausing requests to it");
            return;
        }
        // Requests refused together, or sent before the pause began, are one
        // refusal: they do not make it longer.
        let over = |until: Option<Instant>| until.is_none_or(|until| until <= now);
        if over(state.until[Class::Rest as usize]) {
            state.streak = state.streak.saturating_add(1);
            tracing::warn!(
                streak = state.streak,
                "the homeserver limits the rate: pausing requests to it"
            );
        }
        let streak = state.streak;
        let wait = with_jitter(FIRST_PAUSE.saturating_mul(1 << (streak - 1).min(16)));
        for class in [Class::Prompt, Class::Sync, Class::Rest] {
            let until = &mut state.until[class as usize];
            if over(*until) {
                *until = Some(now + wait.min(with_jitter(class.longest(streak))));
            }
        }
    }

    /// The homeserver did what a request sent at `sent` asked for. One sent
    /// after the last refusal shows that it takes requests again: what waits
    /// here waits no longer than the homeserver asked.
    fn served(&self, sent: Instant) {
        let mut state = self.state.lock().unwrap();
        if state.refused_at.is_none_or(|refused_at| sent <= refused_at) {
            return;
        }
        *state = State { asked: state.asked, ..Default::default() };
        drop(state);
        self.opened.notify_waiters();
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;

    const SEND: &str = "/_matrix/client/v3/rooms/%21r/send/m.room.message/t";
    const SYNC: &str = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync";
    const PRESENCE: &str = "/_matrix/client/v3/presence/%40a%3Ab/status";
    const MESSAGES: &str = "/_matrix/client/v3/rooms/%21r/messages";
    const MEDIA: &str = "/_matrix/client/v1/media/thumbnail/b/c";
    const LIMIT: &[u8] = br#"{"errcode":"M_LIMIT_EXCEEDED","error":"Slow down"}"#;
    const CLASSES: [Class; 3] = [Class::Prompt, Class::Sync, Class::Rest];

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// How long nothing of `class` is sent, from `now`.
    fn left(gate: &Gate, class: Class, now: Instant) -> Duration {
        gate.closed_until(class).expect("closed").saturating_duration_since(now)
    }

    /// Whether `wait` is `base` with a little random time added.
    fn about(wait: Duration, base: Duration) -> bool {
        wait >= base && wait <= base.mul_f64(1.0 + JITTER_SHARE) + Duration::from_millis(50)
    }

    #[test]
    fn requests_are_told_apart_by_what_waits_for_them() {
        for path in [
            SEND,
            "/_matrix/client/v3/rooms/%21r/redact/%24e/t",
            "/_matrix/client/v3/rooms/%21r/state/m.room.encryption/",
            "/_matrix/client/v3/keys/query",
            "/_matrix/client/v3/room_keys/keys/%21r/s",
            "/_matrix/client/v3/sendToDevice/m.room.encrypted/t",
            "/_matrix/media/v3/upload",
            "/_matrix/client/v3/login",
            "/_matrix/client/v3/logout",
            "/_matrix/client/v3/logout/all",
            "/_matrix/client/v3/refresh",
        ] {
            assert_eq!(Class::of(path), Class::Prompt, "{path}");
        }
        assert_eq!(Class::of(SYNC), Class::Sync);
        assert_eq!(Class::of("/_matrix/client/versions"), Class::Sync);
        for path in [PRESENCE, MESSAGES, MEDIA, "/_matrix/client/v3/room_keys/version"] {
            assert_eq!(Class::of(path), Class::Rest, "{path}");
        }
        assert!(goes_first("/_matrix/client/v3/room_keys/version"));
        assert!(!goes_first(MESSAGES));
    }

    #[test]
    fn a_refusal_closes_the_gate_for_the_time_asked_and_a_little_more() {
        // An hour is too long to find that the homeserver is back, and no
        // time at all is no answer to how long.
        for (asked, base) in [("10", 10), ("3600", 60), ("0", 2)] {
            let gate = Gate::default();
            let now = Instant::now();
            let retry_after = Some(asked.as_bytes());
            gate.note(&Limits::default(), PRESENCE, now, 503, retry_after, b"<html>busy</html>");
            for class in CLASSES {
                assert!(about(left(&gate, class, now), seconds(base)), "{asked} {class:?}");
            }
        }
    }

    #[test]
    fn a_wait_is_read_from_the_header_before_the_body() {
        let body = br#"{"errcode":"M_LIMIT_EXCEEDED","retry_after_ms":1500}"#;
        assert_eq!(asked_wait(Some(b"7"), body), Some(seconds(7)));
        assert_eq!(asked_wait(None, body), Some(Duration::from_millis(1_500)));
        assert_eq!(asked_wait(Some(b"soon"), body), Some(Duration::from_millis(1_500)));
        let past = b"Wed, 21 Oct 2015 07:28:00 GMT";
        assert_eq!(asked_wait(Some(past), b""), Some(Duration::ZERO));
        for body in [&b"<html>"[..], b"", br#"{"retry_after_ms":-5}"#, b"[]"] {
            assert_eq!(asked_wait(None, body), None);
        }
    }

    #[test]
    fn refusals_without_a_time_double_the_pause_until_an_answer() {
        let gate = Gate::default();
        for i in 0..8 {
            // The last pause is over.
            gate.state.lock().unwrap().until = Default::default();
            let now = Instant::now();
            gate.refused(None);
            // Refused together with it.
            gate.refused(None);
            let base = FIRST_PAUSE.saturating_mul(1 << i);
            let sync = if i < SYNC_STREAK { 8 } else { 30 };
            for (class, longest) in [(Class::Prompt, 5), (Class::Sync, sync), (Class::Rest, 30)] {
                let wait = left(&gate, class, now);
                assert!(about(wait, base.min(seconds(longest))), "{i} {class:?}: {wait:?}");
            }
        }
        gate.served(Instant::now());
        for class in CLASSES {
            assert!(gate.closed_until(class).is_none(), "open again at once");
        }
        let now = Instant::now();
        gate.refused(None);
        assert!(about(left(&gate, Class::Rest, now), FIRST_PAUSE), "from the start again");
    }

    #[tokio::test]
    async fn an_answer_to_a_request_sent_after_the_refusal_opens_the_gate_for_all() {
        let gate = Arc::new(Gate::default());
        let limits = Limits::default();
        let before = Instant::now();
        gate.refused(None);
        // A long poll answered only now, and one the homeserver failed on.
        gate.note(&limits, SYNC, before, 200, None, b"{}");
        gate.note(&limits, SYNC, Instant::now(), 502, None, b"");
        assert!(gate.closed_until(Class::Sync).is_some());
        assert_eq!(gate.state.lock().unwrap().streak, 1, "nor is the next pause shorter");
        let waiting = tokio::spawn({
            let gate = gate.clone();
            async move { gate.pass(&Limits::default(), "POST", SYNC, None).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        gate.note(&limits, SYNC, Instant::now(), 200, None, b"{}");
        let waited = tokio::time::timeout(Duration::from_millis(500), waiting).await;
        assert!(waited.unwrap().unwrap().unwrap(), "it says that it waited");
        assert!(before.elapsed() < FIRST_PAUSE);
        let waited = gate.pass(&limits, "POST", SYNC, None).await.unwrap();
        assert!(!waited, "and that the next did not");
        // A time the homeserver named is kept to.
        gate.refused(Some(seconds(30)));
        gate.served(Instant::now());
        assert!(left(&gate, Class::Sync, before) >= seconds(30));
    }

    #[test]
    fn a_shorter_refusal_never_shortens_a_longer_one() {
        let gate = Gate::default();
        gate.refused(Some(seconds(30)));
        let long = gate.closed_until(Class::Prompt).unwrap();
        gate.refused(Some(seconds(1)));
        gate.refused(None);
        assert_eq!(gate.closed_until(Class::Prompt).unwrap(), long);
        assert_eq!(gate.closed_until(Class::Sync).unwrap(), long);
    }

    #[tokio::test]
    async fn a_short_pause_holds_nothing_long() {
        let gate = Gate::default();
        let limits = Limits::default();
        let before = Instant::now();
        gate.refused(Some(Duration::from_millis(200)));
        let longest = gate.longest_wait(&limits, "GET", PRESENCE).unwrap();
        assert!(longest <= Duration::from_millis(480));
        gate.pass(&limits, "GET", PRESENCE, None).await.unwrap();
        assert!(before.elapsed() >= Duration::from_millis(200));
        assert!(before.elapsed() < Duration::from_millis(1_500), "{:?}", before.elapsed());
    }

    #[tokio::test]
    async fn a_longer_wait_than_is_waited_is_given_back() {
        let gate = Arc::new(Gate::default());
        let limits = Limits::default();
        gate.refused(Some(seconds(30)));
        let before = Instant::now();
        let longest = Some(Instant::now() + seconds(10));
        let wait = gate.pass(&limits, "GET", MESSAGES, longest).await.unwrap_err();
        assert!(wait > seconds(29) && before.elapsed() < seconds(1), "{wait:?}");
        // Also one that grows while it is waited for.
        let gate = Arc::new(Gate::default());
        gate.refused(Some(seconds(1)));
        let waiting = tokio::spawn({
            let gate = gate.clone();
            async move { gate.pass(&Limits::default(), "GET", MESSAGES, longest).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        gate.refused(Some(seconds(30)));
        let given_back = tokio::time::timeout(seconds(5), waiting).await.unwrap().unwrap();
        assert!(given_back.unwrap_err() > seconds(20));
    }

    #[tokio::test]
    async fn nothing_goes_when_the_gate_closes_again_while_requests_spread_out() {
        let gate = Arc::new(Gate::default());
        gate.refused(Some(seconds(1)));
        let waiting = Vec::from_iter((0..50).map(|_| {
            let gate = gate.clone();
            tokio::spawn(async move { gate.pass(&Limits::default(), "GET", MESSAGES, None).await })
        }));
        let gone = || waiting.iter().filter(|waiting| waiting.is_finished()).count();
        while gone() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        gate.refused(Some(seconds(30)));
        let before = gone();
        assert!(before < 50, "they spread out");
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert!(gone() <= before + 1, "{} went through a closed gate", gone() - before);
        waiting.iter().for_each(|waiting| waiting.abort());
    }

    #[test]
    fn the_homeservers_own_limit_holds_only_optional_requests_of_its_kind() {
        let gate = Gate::default();
        let limits = Limits::default();
        let refuse = |path| {
            gate.note(&limits, path, Instant::now(), 429, Some(b"30"), LIMIT);
        };
        refuse(SEND);
        assert!(gate.holds(&limits, "GET", MESSAGES).is_none(), "a room is opened");
        assert!(gate.holds(&limits, "PUT", SEND).is_none(), "its own retries wait");
        refuse(PRESENCE);
        let another = "/_matrix/client/v3/presence/%40c%3Ab/status";
        assert!(gate.holds(&limits, "GET", another).is_some(), "presence waits");
        assert!(gate.holds(&limits, "PUT", another).is_none(), "but no write");
        assert!(gate.holds(&limits, "GET", MESSAGES).is_none());
        assert!(gate.holds(&limits, "POST", SYNC).is_none());
        refuse(SYNC);
        assert!(gate.holds(&limits, "POST", SYNC).is_none(), "its own retries wait");
        // What the end-to-end encryption would only send again.
        let packet = "/_matrix/client/v3/sendToDevice/m.room.encrypted/one";
        for (method, path) in [
            ("POST", "/_matrix/client/v3/keys/query"),
            ("POST", "/_matrix/client/v3/keys/claim"),
            ("POST", "/_matrix/client/v3/keys/upload"),
            ("PUT", packet),
        ] {
            assert!(gate.holds(&limits, method, path).is_none(), "{path}");
            refuse(path);
            assert!(gate.holds(&limits, method, path).is_some(), "{path}");
        }
        let another = "/_matrix/client/v3/sendToDevice/m.room.encrypted/two";
        assert!(gate.holds(&limits, "PUT", another).is_none(), "another packet goes");
        // Another account on the same homeserver has limits of its own.
        assert!(gate.holds(&Limits::default(), "GET", another).is_none());
        // What a proxy limits is everyone's.
        let body = br#"{"errcode":"M_UNKNOWN","error":"Server is unavailable"}"#;
        gate.note(&limits, PRESENCE, Instant::now(), 429, None, body);
        assert!(gate.holds(&Limits::default(), "GET", MESSAGES).is_some());
    }

    #[test]
    fn a_proxy_that_does_not_get_through_holds_what_it_refused_for_a_minute_at_most() {
        let gate = Gate::default();
        let limits = Limits::default();
        let claim = "/_matrix/client/v3/keys/claim";
        gate.note(&limits, claim, Instant::now(), 502, None, b"");
        assert!(gate.holds(&limits, "POST", claim).is_none(), "it named no time");
        gate.note(&limits, claim, Instant::now(), 502, Some(b"3600"), b"");
        let until = gate.holds(&limits, "POST", claim).expect("held");
        let left = until.saturating_duration_since(Instant::now());
        assert!(left > seconds(59) && left <= LONGEST_ASKED);
        for class in CLASSES {
            assert!(gate.closed_until(class).is_none(), "{class:?}");
        }
    }

    #[test]
    fn a_refusal_of_media_holds_only_media() {
        let gate = Gate::default();
        let limits = Limits::default();
        gate.note(&limits, MEDIA, Instant::now(), 503, None, b"");
        assert!(gate.holds(&limits, "GET", MEDIA).is_some());
        for class in CLASSES {
            assert!(gate.closed_until(class).is_none(), "{class:?}");
        }
        // Nor does one of a download hold an upload, which is held by its own.
        let upload = "/_matrix/media/v3/upload";
        assert!(gate.holds(&limits, "POST", upload).is_none());
        gate.note(&limits, upload, Instant::now(), 503, Some(b"90"), b"");
        let until = gate.holds(&limits, "POST", upload).expect("not a second time");
        assert!(until.saturating_duration_since(Instant::now()) >= seconds(89));
        assert!(gate.closed_until(Class::Prompt).is_none());
        // What is downloaded says nothing by its name.
        let named = "/_matrix/client/v1/media/download/upload.example.org/uploaded";
        gate.note(&limits, named, Instant::now(), 503, Some(b"200"), b"");
        let until = gate.holds(&limits, "POST", upload).expect("held by its own");
        assert!(until.saturating_duration_since(Instant::now()) < seconds(110));
        let until = gate.holds(&limits, "GET", MEDIA).expect("held as any download");
        assert!(until.saturating_duration_since(Instant::now()) > seconds(190));
        assert!(gate.holds(&limits, "PUT", "/_matrix/media/v3/upload/b.c/id").is_some());
        // A refusal of anything else holds media as well.
        gate.note(&limits, PRESENCE, Instant::now(), 503, None, b"");
        assert!(gate.holds(&Limits::default(), "GET", MEDIA).is_some());
    }

    #[test]
    fn one_gate_per_homeserver_whatever_the_path() {
        let a: http::Uri = "https://Example.org/_matrix/client/v3/sync".parse().unwrap();
        let b: http::Uri = "https://example.org/_matrix/client/v3/rooms/x/send".parse().unwrap();
        let c: http::Uri = "https://example.org:8448/_matrix/client/v3/sync".parse().unwrap();
        assert!(Arc::ptr_eq(&gate_for(&a).unwrap(), &gate_for(&b).unwrap()));
        assert!(!Arc::ptr_eq(&gate_for(&a).unwrap(), &gate_for(&c).unwrap()));
        let url = url::Url::parse("https://example.org:8448/").unwrap();
        gate_for(&c).unwrap().refused(Some(seconds(5)));
        assert!(refused_until(&url).is_some());
    }
}
