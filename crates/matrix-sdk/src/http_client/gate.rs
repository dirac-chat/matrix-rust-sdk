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
//! named none, a pause of [`FIRST_PAUSE`] that grows with the time it has
//! refused ([`pause`]), up to the longest for the [`Class`] of request: what
//! someone waits for asks sooner than the rest. A little random time is added,
//! so that clients refused together do not all come back in the same moment.
//!
//! Where only syncs are refused and the rest is served, the homeserver is
//! overloaded rather than away, and what others are served says nothing of the
//! syncs: their pause doubles then ([`SYNC_PAUSE`]) until one of them is
//! served, up to [`SYNC_PAUSE_MAX`] for the first two minutes, so that it is
//! soon noticed that it is, and one of them asks at a time.
//!
//! After the pause one request goes ([`Turn`]), and all others wait for what
//! comes of it: refused as well, it begins the next pause; served, it opens
//! the gate at once for everything that waits, unless the homeserver named a
//! time. One that ends without either, or takes long, leaves its turn to the
//! next.
//!
//! A browser does not let the page read every refusal: a proxy leaves out the
//! headers that allow it, and the request fails like one that found no
//! connection. Once something is known to answer all the same, that is a
//! refusal too ([`Gate::unreadable`]).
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
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use ruma::time::Instant;

use super::HttpClient;

/// The pause after a refusal that named no time: a homeserver that is busy for
/// some seconds is found back within two.
const FIRST_PAUSE: Duration = Duration::from_millis(1_700);

/// The longest such pause.
const LONGEST_PAUSE: Duration = Duration::from_secs(30);

/// Such a pause is this part of the time the homeserver has refused, where
/// that is longer.
const PAUSE_SHARE: u32 = 15;

/// The pause of the syncs after a refusal that named no time while nothing
/// else is refused, doubled for each further one.
const SYNC_PAUSE: Duration = Duration::from_secs(2);

/// The longest such pause: with the random time added as long as a sync then
/// waits by itself; and once they were refused for [`SYNCS_LONG`].
const SYNC_PAUSE_MAX: Duration = Duration::from_secs(7);
const SYNC_PAUSE_LONG: Duration = Duration::from_secs(15);
const SYNCS_LONG: Duration = Duration::from_secs(2 * 60);

/// How long the answer to the one request that finds out whether the
/// homeserver takes requests again is waited for before the next one goes.
const TURN_LASTS: Duration = Duration::from_secs(3);

/// After how long a request that does not wait for that answer is to look
/// again: it mostly comes at once.
const TURN_LOOK: Duration = Duration::from_millis(500);

/// How long it holds that a homeserver answers what a browser cannot read,
/// before that is asked again: the network may be gone since.
#[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
const UNREADABLE_HOLDS: Duration = Duration::from_secs(10);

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
    /// A sync.
    Sync,
    /// The question for its versions, which costs the homeserver the least:
    /// whether it can be reached, or takes requests again.
    Question,
    /// Everything else.
    Rest,
}

impl Class {
    fn of(path: &str) -> Self {
        let has = |part: &&str| path.contains(part);
        if is_sync(path) {
            Self::Sync
        } else if path.ends_with("/client/versions") {
            Self::Question
        } else if ["/send/", "/redact/", "/state/m.room.encryption", "/keys/", "/sendToDevice/"]
            .iter()
            .any(has)
            || ["/login", "/logout"].iter().any(has)
            || is_upload(path)
            || path.ends_with("/refresh")
            // Of a new room, whether it is encrypted is read from all of it.
            || path.ends_with("/state")
        {
            Self::Prompt
        } else {
            Self::Rest
        }
    }

    /// The longest pause after a refusal that named no time.
    fn longest(self) -> Duration {
        match self {
            Self::Prompt => Duration::from_secs(5),
            Self::Sync | Self::Question | Self::Rest => LONGEST_PAUSE,
        }
    }
}

/// The pause after a refusal that named no time, once the homeserver has
/// refused for `lasted`.
fn pause(lasted: Duration) -> Duration {
    (lasted / PAUSE_SHARE).clamp(FIRST_PAUSE, LONGEST_PAUSE)
}

/// The pause of the syncs while only they are refused, after `refused` in a
/// row for `lasted`.
fn sync_pause(refused: u32, lasted: Duration) -> Duration {
    let longest = if lasted < SYNCS_LONG { SYNC_PAUSE_MAX } else { SYNC_PAUSE_LONG };
    SYNC_PAUSE.saturating_mul(1 << refused.saturating_sub(1).min(16)).min(longest)
}

/// Whether a request to `path` goes as soon as the gate opens, and is never
/// held by a limit on its kind.
fn goes_first(path: &str) -> bool {
    Class::of(path) != Class::Rest || path.contains("/room_keys/")
}

fn is_sync(path: &str) -> bool {
    path.ends_with("/sync")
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
    until: [Option<Instant>; 4],
    /// Until when the homeserver asked to be left alone.
    asked: Option<Instant>,
    /// When the last refusal came, until a request sent later is served.
    refused_at: Option<Instant>,
    /// When the first of them came.
    refused_since: Option<Instant>,
    /// When it last answered anything but media, whatever it said.
    answered_at: Option<Instant>,
    /// The request whose turn it is to find out whether the homeserver takes
    /// requests again, and when it began.
    turn: Option<(u64, Instant)>,
    /// When something last answered what a browser could not read.
    unreadable_at: Option<Instant>,
    /// Whether anything but syncs was refused since `refused_since`.
    others_refused: bool,
    syncs: Syncs,
}

/// The syncs refused since one was served.
#[derive(Clone, Copy, Debug, Default)]
struct Syncs {
    /// How many, each after its pause.
    refused: u32,
    /// When the first of them was, and the last.
    since: Option<Instant>,
    last: Option<Instant>,
    /// The one that went to find out whether they still are, while the others
    /// are served, and when, as [`State::turn`].
    turn: Option<(u64, Instant)>,
}

/// Whether a homeserver refuses requests, as far as is known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Refusing {
    /// It takes them.
    #[default]
    Nothing,
    /// It refused syncs, and nothing else was asked of it since.
    Syncs,
    /// It refused other requests: it takes none.
    Everything,
}

impl Refusing {
    /// Whether it takes requests.
    pub fn is_nothing(self) -> bool {
        self == Self::Nothing
    }
}

impl State {
    /// Ends the turn `ends` tells by its number and when it began. Whether
    /// there was one.
    fn end_turn(&mut self, ends: impl Fn(u64, Instant) -> bool) -> bool {
        let ended = [&mut self.turn, &mut self.syncs.turn]
            .map(|turn| turn.take_if(|(number, since)| ends(*number, *since)).is_some());
        ended.contains(&true)
    }

    /// What is left once the gate opened, of what says nothing of a refusal.
    fn opened(&self) -> Self {
        Self { asked: self.asked, answered_at: self.answered_at, ..Default::default() }
    }

    fn refusing(&self) -> Refusing {
        match self.refused_at {
            None => Refusing::Nothing,
            Some(_) if self.others_refused => Refusing::Everything,
            Some(_) => Refusing::Syncs,
        }
    }
}

/// The gate of one homeserver.
#[derive(Debug, Default)]
pub(super) struct Gate {
    state: Mutex<State>,
    /// Told when what waits is to look again: the gate opened before its
    /// time, or a [`Turn`] ended.
    opened: tokio::sync::Notify,
    /// Counts the turns.
    turns: AtomicU64,
    refusing: tokio::sync::watch::Sender<Refusing>,
}

/// Held by the request that finds out whether a homeserver that refused takes
/// requests again, until it ended: then it is another's turn, unless its answer
/// settled that.
#[derive(Debug)]
pub(super) struct Turn {
    gate: Arc<Gate>,
    number: u64,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock().unwrap();
        if state.end_turn(|number, _| number == self.number) {
            drop(state);
            self.gate.opened.notify_waiters();
        }
    }
}

/// What a request may do that no pause holds.
enum Next {
    /// Go: nothing is known against it.
    Goes,
    /// Go, as the one that finds out.
    Finds(u64),
    /// Wait for another that does, until then at the longest.
    Waits(Instant),
}

/// How a request came through the gate.
#[derive(Debug)]
pub(super) struct Passed {
    /// Whether it had to wait.
    pub(super) waited: bool,
    /// Kept until the request ended.
    pub(super) turn: Option<Turn>,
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

/// Whether the homeserver of `homeserver` (its base URL) refuses requests for
/// now, and every change of that.
pub fn refusing(homeserver: &url::Url) -> Option<tokio::sync::watch::Receiver<Refusing>> {
    Some(gate_for_url(homeserver)?.refusing.subscribe())
}

/// When the homeserver of `homeserver` (its base URL) last answered anything
/// but media, whatever it said.
pub fn answered_at(homeserver: &url::Url) -> Option<Instant> {
    gate_for_url(homeserver)?.state.lock().unwrap().answered_at
}

impl HttpClient {
    /// Changed for Dirac: waits as [`Self::admitted`] does, for a request that
    /// goes over this client's own methods afterwards, and waits there for
    /// what is left.
    pub async fn may_send(&self, method: &str, url: &url::Url) {
        if let Some(gate) = gate_for_url(url) {
            let _ = gate.wait(&self.limits, method, url.path(), None, false).await;
        }
    }

    /// Changed for Dirac: for a request with `method` to `url` that does not
    /// go over this client's own methods: waits until the homeserver's gate
    /// is open for it. Gives the time it is sent, for [`Self::answered`].
    pub async fn admitted(&self, method: &str, url: &url::Url) -> Instant {
        if let Some(gate) = gate_for_url(url) {
            // Its turn, known by when it began, ends with [`Self::answered`] or
            // [`Self::unanswered`], or once that took long.
            let passed = gate.wait(&self.limits, method, url.path(), None, true).await;
            let state = gate.state.lock().unwrap();
            if let Ok((_, Some(own))) = passed
                && let Some((_, since)) =
                    [state.turn, state.syncs.turn].into_iter().flatten().find(|turn| turn.0 == own)
            {
                return since;
            }
        }
        Instant::now()
    }

    /// Changed for Dirac: a request [`Self::admitted`] at `sent` to `url` ended
    /// with no answer, or with one that says nothing of others.
    pub fn unanswered(&self, url: &url::Url, sent: Instant) {
        if let Some(gate) = gate_for_url(url)
            && gate.state.lock().unwrap().end_turn(|_, since| since == sent)
        {
            gate.opened.notify_waiters();
        }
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
        // Whatever it said: another finds out, if this settled nothing.
        self.unanswered(url, sent);
    }
}

/// Forgets every pause of the homeserver of `url`: mock servers of different
/// tests of one process take turns at the same address.
#[cfg(any(test, feature = "testing"))]
pub fn forget_homeserver(url: &str) {
    if let Some(gate) = url::Url::parse(url).ok().as_ref().and_then(gate_for_url) {
        *gate.state.lock().unwrap() = State::default();
        gate.refusing.send_replace(Refusing::Nothing);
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

/// Whether an answer's body is a Matrix error, which only the homeserver
/// itself gives.
fn is_matrix_error(body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Body<'a> {
        #[serde(borrow)]
        errcode: std::borrow::Cow<'a, str>,
    }
    serde_json::from_slice::<Body<'_>>(body).is_ok_and(|body| body.errcode.starts_with("M_"))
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

    /// What a request to `path` may do that no pause holds. With `goes`, one
    /// whose turn it is takes it.
    fn next(&self, path: &str, goes: bool) -> Next {
        // Another server may answer those: it says nothing of this one.
        if is_media(path) {
            return Next::Goes;
        }
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        if state.refused_at.is_none() {
            if is_sync(path) && state.syncs.refused > 0 {
                if let Some((_, since)) = state.syncs.turn
                    && now < since + TURN_LASTS
                {
                    return Next::Waits(since + TURN_LASTS);
                }
                if goes {
                    let number = self.turns.fetch_add(1, Ordering::Relaxed);
                    state.syncs.turn = Some((number, now));
                    return Next::Finds(number);
                }
            }
            return Next::Goes;
        }
        if let Some((_, since)) = state.turn
            && now < since + TURN_LASTS
        {
            return Next::Waits(since + TURN_LASTS);
        }
        if !goes {
            return Next::Goes;
        }
        let number = self.turns.fetch_add(1, Ordering::Relaxed);
        state.turn = Some((number, now));
        Next::Finds(number)
    }

    /// Waits until the request may go: the gate is open for it, or it is its
    /// turn to find out whether it is. One that had to wait and does not go
    /// first waits a little longer once the gate is open, at random. Once it
    /// would wait for longer than until `longest`, it does not, and fails with
    /// the time left.
    pub(super) async fn pass(
        self: &Arc<Self>,
        limits: &Limits,
        method: &str,
        path: &str,
        longest: Option<Instant>,
    ) -> Result<Passed, Duration> {
        let (waited, turn) = self.wait(limits, method, path, longest, true).await?;
        let turn = turn.map(|number| Turn { gate: self.clone(), number });
        Ok(Passed { waited, turn })
    }

    /// [`Self::pass`], which says whether it had to wait, and whose turn it
    /// has if `goes`: it is not to be dropped between that and the request.
    async fn wait(
        &self,
        limits: &Limits,
        method: &str,
        path: &str,
        longest: Option<Instant>,
        goes: bool,
    ) -> Result<(bool, Option<u64>), Duration> {
        let from = Instant::now();
        let mut waited = false;
        // Whether the random wait after this opening is still to come.
        let mut spread = false;
        loop {
            // Made before the look, so that an opening in between is heard.
            let opened = self.opened.notified();
            // Whether that is only for another's answer.
            let mut brief = false;
            let until = match self.holds(limits, method, path) {
                Some(until) => until,
                None => match self.next(path, goes) {
                    Next::Waits(until) => {
                        brief = true;
                        until
                    }
                    Next::Finds(number) => return Ok((waited, Some(number))),
                    Next::Goes if std::mem::take(&mut spread) => {
                        // It may close again meanwhile.
                        let behind =
                            Instant::now().saturating_duration_since(from).min(BEHIND_FIRST);
                        matrix_sdk_common::sleep::sleep(behind.mul_f64(random_share())).await;
                        continue;
                    }
                    Next::Goes => return Ok((waited, None)),
                },
            };
            let left = until.saturating_duration_since(Instant::now());
            if longest.is_some_and(|longest| until > longest) {
                return Err(if brief { left.min(TURN_LOOK) } else { left });
            }
            tracing::debug!(?left, "waiting for the homeserver to take requests again");
            tokio::select! {
                () = matrix_sdk_common::sleep::sleep(left) => {}
                () = opened => {}
            }
            waited = true;
            spread = !goes_first(path);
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
        if !is_media(path) {
            self.state.lock().unwrap().answered_at = Some(Instant::now());
        }
        match status {
            429 | 503 => {
                // To wait for no time at all is no answer to how long.
                let asked = asked_wait(retry_after, body).filter(|asked| !asked.is_zero());
                if status == 429 && limit_exceeded(body) || is_media(path) {
                    limits.limited(path, asked);
                } else {
                    self.refused(asked, path);
                }
            }
            // The request itself is to wait, whoever sends it next. That a
            // proxy does not get through once says less of all others.
            502 | 504 | 520..=524 if !is_media(path) => {
                if let Some(asked) = asked_wait(retry_after, body) {
                    limits.limited(path, Some(asked.min(LONGEST_ASKED)));
                }
                // To one that refused before, it says that it still does.
                if self.state.lock().unwrap().refused_at.is_some() {
                    self.refused(None, path);
                }
            }
            ..400 => self.served(sent, path),
            // Its own word, whatever it says.
            400..500 if is_matrix_error(body) => self.served(sent, path),
            _ => {}
        }
    }

    /// The homeserver refused a request to `path` for a while (503, or a 429
    /// that is not its own limit), asking to wait `asked` if it said.
    pub(super) fn refused(&self, asked: Option<Duration>, path: &str) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        state.refused_at = Some(now);
        let since = *state.refused_since.get_or_insert(now);
        state.turn = None;
        state.others_refused |= !is_sync(path);
        if is_sync(path) {
            state.syncs.turn = None;
            state.syncs.last = Some(now);
        }
        if let Some(asked) = asked {
            let wait = asked.min(LONGEST_ASKED);
            put_off(state.asked.get_or_insert(now), now + with_jitter(wait));
            tracing::warn!(?wait, "the homeserver refuses requests: pausing those to it");
        } else {
            // Requests refused together, or sent before the pause began, are
            // one refusal: they do not make it longer.
            let over = |until: Option<Instant>| until.is_none_or(|until| until <= now);
            let lasted = now.saturating_duration_since(since);
            if over(state.until[Class::Rest as usize]) {
                tracing::warn!(?lasted, "the homeserver refuses requests: pausing those to it");
            }
            let wait = with_jitter(pause(lasted));
            if is_sync(path) && over(state.until[Class::Sync as usize]) {
                state.syncs.refused = state.syncs.refused.saturating_add(1);
                state.syncs.since.get_or_insert(now);
            }
            let syncs_lasted = state.syncs.since.map_or(Duration::ZERO, |since| now - since);
            let only_syncs = (!state.others_refused)
                .then(|| with_jitter(sync_pause(state.syncs.refused, syncs_lasted)));
            for class in [Class::Prompt, Class::Sync, Class::Question, Class::Rest] {
                let until = &mut state.until[class as usize];
                if over(*until) {
                    let wait = match only_syncs {
                        Some(wait) if class == Class::Sync => wait,
                        _ => wait.min(with_jitter(class.longest())),
                    };
                    *until = Some(now + wait);
                }
            }
            // Refused with the others, they wait as long as those, and one of
            // all finds out.
            if only_syncs.is_none() {
                state.until[Class::Sync as usize] = state.until[Class::Question as usize];
            }
        }
        self.tell(state);
        // What waited for the request whose turn it was waits for the pause.
        self.opened.notify_waiters();
    }

    /// Something answers requests that fail in a browser like ones that found
    /// no connection. The first time that may be one request's own trouble:
    /// the next one goes at once, and finds out.
    /// `path`: of the request that failed.
    #[cfg(any(test, target_family = "wasm"))]
    pub(super) fn unreadable(&self, path: &str) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        state.unreadable_at = Some(now);
        if state.refused_at.is_some() {
            drop(state);
            return self.refused(None, path);
        }
        state.refused_at = Some(now);
        state.refused_since = Some(now);
        state.others_refused = !is_sync(path);
        self.tell(state);
    }

    /// Whether a request that found no connection was refused, as far as is
    /// known: another was a moment ago, in a way a browser cannot read.
    #[cfg(any(test, target_family = "wasm"))]
    pub(super) fn refuses_unreadably(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.refused_at.is_some()
            && state.unreadable_at.is_some_and(|at| at.elapsed() < UNREADABLE_HOLDS)
    }

    /// Nothing answers where the homeserver was: it does not refuse, and
    /// nothing waits for it to stop doing so.
    #[cfg(any(test, target_family = "wasm"))]
    pub(super) fn gone(&self) {
        self.open(true);
    }

    /// The homeserver did what a request to `path` sent at `sent` asked for. One
    /// sent after the last refusal shows that it takes requests again: what
    /// waits here waits no longer than the homeserver asked. Another says
    /// nothing of the syncs, though, if only they were refused.
    fn served(&self, sent: Instant, path: &str) {
        let refused_at = self.state.lock().unwrap().refused_at;
        if refused_at.is_some_and(|refused_at| sent > refused_at) {
            self.open(is_sync(path));
        } else if is_sync(path) && refused_at.is_none() {
            // Others opened it before; now the syncs go too.
            let mut state = self.state.lock().unwrap();
            if state.syncs.last.is_some_and(|last| sent > last) {
                *state = state.opened();
                drop(state);
                self.opened.notify_waiters();
            }
        }
    }

    /// Opens the gate, for the syncs too if one of them was served (`syncs`) or
    /// others were refused with them.
    fn open(&self, syncs: bool) {
        let mut state = self.state.lock().unwrap();
        let mut open = state.opened();
        if !syncs {
            open.syncs = state.syncs;
            if !state.others_refused {
                open.until[Class::Sync as usize] = state.until[Class::Sync as usize];
            }
        }
        *state = open;
        self.tell(state);
        self.opened.notify_waiters();
    }

    /// Tells who follows whether the homeserver refuses.
    fn tell(&self, state: std::sync::MutexGuard<'_, State>) {
        let now = state.refusing();
        drop(state);
        self.refusing.send_if_modified(|told| std::mem::replace(told, now) != now);
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;

    const SEND: &str = "/_matrix/client/v3/rooms/%21r/send/m.room.message/t";
    const SYNC: &str = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync";
    const VERSIONS: &str = "/_matrix/client/versions";
    const PRESENCE: &str = "/_matrix/client/v3/presence/%40a%3Ab/status";
    const MESSAGES: &str = "/_matrix/client/v3/rooms/%21r/messages";
    const MEDIA: &str = "/_matrix/client/v1/media/thumbnail/b/c";
    const LIMIT: &[u8] = br#"{"errcode":"M_LIMIT_EXCEEDED","error":"Slow down"}"#;
    const CLASSES: [Class; 4] = [Class::Prompt, Class::Sync, Class::Question, Class::Rest];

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
            "/_matrix/client/v3/rooms/%21r/state",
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
        assert_eq!(Class::of(VERSIONS), Class::Question);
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
        for (asked, base) in [("10", seconds(10)), ("3600", seconds(60)), ("0", FIRST_PAUSE)] {
            let gate = Gate::default();
            let now = Instant::now();
            let retry_after = Some(asked.as_bytes());
            gate.note(&Limits::default(), PRESENCE, now, 503, retry_after, b"<html>busy</html>");
            for class in CLASSES {
                assert!(about(left(&gate, class, now), base), "{asked} {class:?}");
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
    fn refusals_without_a_time_make_a_pause_that_grows_with_how_long_it_refuses() {
        let gate = Gate::default();
        for lasted in [0, 10, 25, 60, 120, 600, 3600].map(seconds) {
            {
                // It refused for so long, and the last pause is over.
                let mut state = gate.state.lock().unwrap();
                state.until = Default::default();
                state.refused_since = Instant::now().checked_sub(lasted);
            }
            let now = Instant::now();
            gate.refused(None, SEND);
            // Refused together with it.
            gate.refused(None, SEND);
            let base = (lasted / 15).max(FIRST_PAUSE);
            for (class, longest) in [(Class::Prompt, 5), (Class::Sync, 30), (Class::Rest, 30)] {
                let wait = left(&gate, class, now);
                assert!(about(wait, base.min(seconds(longest))), "{lasted:?} {class:?}: {wait:?}");
            }
        }
        gate.served(Instant::now(), SEND);
        for class in CLASSES {
            assert!(gate.closed_until(class).is_none(), "open again at once");
        }
        let now = Instant::now();
        gate.refused(None, SEND);
        assert!(about(left(&gate, Class::Rest, now), FIRST_PAUSE), "from the start again");
    }

    #[tokio::test]
    async fn an_answer_to_a_request_sent_after_the_refusal_opens_the_gate_for_all() {
        let gate = Arc::new(Gate::default());
        let limits = Limits::default();
        let before = Instant::now();
        gate.refused(None, SEND);
        let until = gate.closed_until(Class::Sync);
        // A long poll answered only now, and one the homeserver failed on.
        gate.note(&limits, SYNC, before, 200, None, b"{}");
        gate.note(&limits, SYNC, Instant::now(), 502, None, b"");
        assert!(until.is_some());
        assert_eq!(gate.closed_until(Class::Sync), until);
        let waiting = tokio::spawn({
            let gate = gate.clone();
            async move { gate.pass(&Limits::default(), "POST", SYNC, None).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        gate.note(&limits, SYNC, Instant::now(), 200, None, b"{}");
        let waited = tokio::time::timeout(Duration::from_millis(500), waiting).await;
        assert!(waited.unwrap().unwrap().unwrap().waited, "it says that it waited");
        assert!(before.elapsed() < FIRST_PAUSE);
        let passed = gate.pass(&limits, "POST", SYNC, None).await.unwrap();
        assert!(!passed.waited, "and that the next did not");
        assert!(passed.turn.is_none(), "there is nothing to find out");
        // A time the homeserver named is kept to.
        gate.refused(Some(seconds(30)), SEND);
        gate.served(Instant::now(), SEND);
        assert!(left(&gate, Class::Sync, before) >= seconds(30));
    }

    /// A gate whose homeserver refused, with its pause over.
    fn after_a_pause() -> Arc<Gate> {
        let gate = Arc::new(Gate::default());
        gate.refused(None, SEND);
        gate.state.lock().unwrap().until = Default::default();
        gate
    }

    fn waits(gate: &Arc<Gate>, path: &'static str) -> tokio::task::JoinHandle<Passed> {
        let gate = gate.clone();
        tokio::spawn(async move {
            gate.pass(&Limits::default(), "GET", path, None).await.expect("it may go")
        })
    }

    async fn soon<T>(what: impl Future<Output = T>) -> Option<T> {
        tokio::time::timeout(Duration::from_millis(400), what).await.ok()
    }

    #[tokio::test]
    async fn after_a_pause_one_request_finds_out_for_all() {
        let gate = after_a_pause();
        let limits = Limits::default();
        let first = gate.pass(&limits, "POST", SYNC, None).await.unwrap();
        assert!(first.turn.is_some());
        let mut others = [SEND, SYNC, "/_matrix/client/versions"].map(|path| waits(&gate, path));
        for other in &mut others {
            assert!(soon(other).await.is_none(), "it waits");
        }
        // Refused as well: the next pause, for all of them.
        gate.note(&limits, SYNC, Instant::now(), 503, None, b"busy");
        drop(first);
        assert!(gate.closed_until(Class::Prompt).is_some());
        for other in &mut others {
            assert!(soon(other).await.is_none(), "it waits for the pause");
        }
        // Served: everything goes.
        gate.note(&limits, SYNC, Instant::now(), 200, None, b"{}");
        for other in others {
            let passed = soon(other).await.expect("it goes").unwrap();
            assert!(passed.waited && passed.turn.is_none());
        }
    }

    #[tokio::test]
    async fn a_turn_that_settles_nothing_is_the_next_ones() {
        let gate = after_a_pause();
        let limits = Limits::default();
        let first = gate.pass(&limits, "POST", SYNC, None).await.unwrap();
        // Given up, or its connection was lost.
        let mut second = waits(&gate, SEND);
        assert!(soon(&mut second).await.is_none());
        drop(first);
        let second = soon(second).await.expect("its turn").unwrap();
        assert!(second.turn.is_some());
        // One that takes long does not keep it.
        let began = Instant::now();
        let third = waits(&gate, SEND).await.unwrap();
        assert!(third.turn.is_some());
        assert!(began.elapsed() < TURN_LASTS + seconds(1));
        // Nor does it end another's then.
        drop(second);
        assert!(soon(waits(&gate, SYNC)).await.is_none());
    }

    #[tokio::test]
    async fn who_only_looks_whether_it_may_send_takes_no_turn() {
        let url = url::Url::parse("https://looks.example.org/_matrix/client/versions").unwrap();
        let gate = gate_for_url(&url).unwrap();
        gate.refused(None, SEND);
        gate.state.lock().unwrap().until = Default::default();
        let client = HttpClient::new(reqwest::Client::new(), Default::default());
        client.may_send("GET", &url).await;
        let sent = client.admitted("GET", &url).await;
        assert!(soon(client.may_send("GET", &url)).await.is_none(), "it is another's");
        client.unanswered(&url, Instant::now());
        assert!(soon(client.may_send("GET", &url)).await.is_none(), "it still is");
        client.unanswered(&url, sent);
        assert!(soon(client.may_send("GET", &url)).await.is_some());
        // An answer that settles nothing ends it as well.
        let sent = client.admitted("GET", &url).await;
        client.answered(&url, sent, 500, None, b"");
        assert!(!gate.refusing.borrow().is_nothing());
        assert!(soon(client.may_send("GET", &url)).await.is_some());
    }

    #[test]
    fn what_only_the_homeserver_itself_says_opens_the_gate() {
        let gate = after_a_pause();
        let limits = Limits::default();
        for (status, body) in [(404, &b"<html>"[..]), (500, br#"{"errcode":"M_UNKNOWN"}"#)] {
            gate.note(&limits, MESSAGES, Instant::now(), status, None, body);
            assert!(!gate.refusing.borrow().is_nothing(), "{status}");
        }
        gate.note(&limits, MESSAGES, Instant::now(), 502, None, b"");
        assert!(gate.closed_until(Class::Prompt).is_some(), "it still refuses");
        gate.state.lock().unwrap().until = Default::default();
        let body = br#"{"errcode":"M_NOT_FOUND","error":"No backup"}"#;
        gate.note(&limits, MESSAGES, Instant::now(), 404, None, body);
        assert!(gate.refusing.borrow().is_nothing());
    }

    #[test]
    fn a_refusal_a_browser_cannot_read_holds_once_the_next_request_meets_it_too() {
        let gate = Gate::default();
        assert!(!gate.refuses_unreadably());
        gate.unreadable(SEND);
        assert!(gate.refuses_unreadably() && !gate.refusing.borrow().is_nothing());
        assert!(gate.closed_until(Class::Rest).is_none(), "the next one finds out");
        gate.refused(None, SEND);
        assert!(gate.closed_until(Class::Prompt).is_some());
        // Looked at again after a while.
        gate.state.lock().unwrap().unreadable_at = Instant::now().checked_sub(UNREADABLE_HOLDS);
        assert!(!gate.refuses_unreadably());
        gate.unreadable(SEND);
        assert!(gate.refuses_unreadably());
        gate.gone();
        assert!(!gate.refuses_unreadably() && gate.refusing.borrow().is_nothing());
        assert!(gate.closed_until(Class::Rest).is_none());
    }

    #[tokio::test]
    async fn syncs_alone_refused_wait_by_themselves_until_one_is_served() {
        let gate = Arc::new(Gate::default());
        let limits = Limits::default();
        let refuse = |path| gate.note(&limits, path, Instant::now(), 503, None, b"busy");
        for (n, seconds_) in [2, 4, 7, 7, 7, 15, 15].into_iter().enumerate() {
            if n == 5 {
                gate.state.lock().unwrap().syncs.since = Instant::now().checked_sub(SYNCS_LONG);
            }
            let now = Instant::now();
            refuse(SYNC);
            // Refused together with it.
            refuse(SYNC);
            assert_eq!(*gate.refusing.borrow(), Refusing::Syncs);
            assert!(about(left(&gate, Class::Sync, now), seconds(seconds_)), "{seconds_}");
            assert!(about(left(&gate, Class::Question, now), FIRST_PAUSE));
            // The rest is served: that says nothing of the syncs.
            tokio::time::sleep(Duration::from_millis(1)).await;
            gate.served(Instant::now(), VERSIONS);
            assert!(gate.refusing.borrow().is_nothing());
            assert!(gate.closed_until(Class::Rest).is_none());
            assert!(about(left(&gate, Class::Sync, now), seconds(seconds_)), "{seconds_}");
            gate.state.lock().unwrap().until = Default::default();
        }
        gate.served(Instant::now(), SYNC);
        let now = Instant::now();
        refuse(SYNC);
        assert!(about(left(&gate, Class::Sync, now), SYNC_PAUSE), "from the start again");
        // Something else is refused too: the syncs wait for as long as that,
        // and whatever is served then opens it for them as well.
        gate.state.lock().unwrap().until[Class::Question as usize] = None;
        let now = Instant::now();
        refuse(VERSIONS);
        assert_eq!(*gate.refusing.borrow(), Refusing::Everything);
        assert!(about(left(&gate, Class::Question, now), FIRST_PAUSE));
        assert_eq!(gate.closed_until(Class::Sync), gate.closed_until(Class::Question));
        tokio::time::sleep(Duration::from_millis(1)).await;
        gate.served(Instant::now(), VERSIONS);
        assert!(gate.closed_until(Class::Sync).is_none());
    }

    #[tokio::test]
    async fn one_sync_at_a_time_finds_out_while_the_others_are_served() {
        let gate = Arc::new(Gate::default());
        let limits = Limits::default();
        let refuse = || {
            gate.note(&limits, SYNC, Instant::now(), 503, None, b"busy");
            std::thread::sleep(Duration::from_millis(1));
            gate.served(Instant::now(), VERSIONS);
        };
        let before = Instant::now();
        refuse();
        gate.state.lock().unwrap().until = Default::default();
        let first = waits(&gate, SYNC).await.unwrap();
        assert!(!first.waited);
        assert!(!waits(&gate, SEND).await.unwrap().waited, "the others go");
        let mut second = waits(&gate, SYNC);
        assert!(soon(&mut second).await.is_none(), "it waits for the first");
        // Refused: for the pause as well.
        refuse();
        assert!(gate.closed_until(Class::Sync).is_some());
        assert!(soon(&mut second).await.is_none());
        // One sent before that is answered: that says nothing.
        gate.served(before, SYNC);
        assert!(soon(&mut second).await.is_none());
        // One given up, or answered with what settles nothing, keeps no other.
        gate.state.lock().unwrap().until = Default::default();
        gate.opened.notify_waiters();
        let second = soon(second).await.expect("its turn").unwrap();
        let mut third = waits(&gate, SYNC);
        assert!(soon(&mut third).await.is_none());
        drop(second);
        let _third = soon(third).await.expect("its turn").unwrap();
        // Served: at once.
        let mut fourth = waits(&gate, SYNC);
        assert!(soon(&mut fourth).await.is_none());
        gate.served(Instant::now(), SYNC);
        assert!(soon(fourth).await.expect("it goes").unwrap().waited);
        assert!(!waits(&gate, SYNC).await.unwrap().waited);
    }

    #[test]
    fn a_shorter_refusal_never_shortens_a_longer_one() {
        let gate = Gate::default();
        gate.refused(Some(seconds(30)), SEND);
        let long = gate.closed_until(Class::Prompt).unwrap();
        gate.refused(Some(seconds(1)), SEND);
        gate.refused(None, SEND);
        assert_eq!(gate.closed_until(Class::Prompt).unwrap(), long);
        assert_eq!(gate.closed_until(Class::Sync).unwrap(), long);
    }

    #[tokio::test]
    async fn a_short_pause_holds_nothing_long() {
        let gate = Arc::new(Gate::default());
        let limits = Limits::default();
        let before = Instant::now();
        gate.refused(Some(Duration::from_millis(200)), SEND);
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
        gate.refused(Some(seconds(30)), SEND);
        let before = Instant::now();
        let longest = Some(Instant::now() + seconds(10));
        let wait = gate.pass(&limits, "GET", MESSAGES, longest).await.unwrap_err();
        assert!(wait > seconds(29) && before.elapsed() < seconds(1), "{wait:?}");
        // Also one that grows while it is waited for.
        let gate = Arc::new(Gate::default());
        gate.refused(Some(seconds(1)), SEND);
        let waiting = tokio::spawn({
            let gate = gate.clone();
            async move { gate.pass(&Limits::default(), "GET", MESSAGES, longest).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        gate.refused(Some(seconds(30)), SEND);
        let given_back = tokio::time::timeout(seconds(5), waiting).await.unwrap().unwrap();
        assert!(given_back.unwrap_err() > seconds(20));
    }

    #[tokio::test]
    async fn nothing_goes_when_the_gate_closes_again_while_requests_spread_out() {
        let gate = Arc::new(Gate::default());
        gate.refused(Some(seconds(1)), SEND);
        let waiting = Vec::from_iter((0..50).map(|_| {
            let gate = gate.clone();
            tokio::spawn(async move { gate.pass(&Limits::default(), "GET", MESSAGES, None).await })
        }));
        let gone = || waiting.iter().filter(|waiting| waiting.is_finished()).count();
        while gone() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(gone(), 1, "one finds out");
        gate.note(&Limits::default(), MESSAGES, Instant::now(), 200, None, b"{}");
        while gone() == 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        gate.refused(Some(seconds(30)), SEND);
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
        gate_for(&c).unwrap().refused(Some(seconds(5)), SEND);
        assert!(refused_until(&url).is_some());
    }
}
