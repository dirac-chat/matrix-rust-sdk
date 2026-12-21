// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

//! What a sync loop is waiting for, and since when.
//!
//! A long poll that nobody answers looks exactly like one that has nothing to
//! say, until it lasts longer than the homeserver was asked to wait. The loop
//! keeps here when an answer is due at the latest, so that a request that got
//! none is given up at that time, and so that whoever shows the connection's
//! state can tell "nothing new" from "nothing comes".

use std::{sync::Mutex as StdMutex, time::Duration};

use ruma::time::Instant;

use crate::{Error, HttpError};

/// How long an answer may take beyond the long poll it was asked for: the
/// network, and a busy homeserver. One that has been slow of late gets
/// [`LATENCY_MARGIN`] times what it took.
///
/// A browser cannot open a new connection at will, and one answer that is
/// late by a quarter of a minute is no lost connection: it gets more.
pub(super) const ANSWER_MARGIN: Duration =
    Duration::from_secs(if cfg!(target_family = "wasm") { 20 } else { 10 });

/// The same for an answer asked for at once. Not short: a homeserver goes on
/// with a request whose connection was closed, and one given up too soon would
/// run there beside the next. A connection that died is found by its pings, or
/// left when the device's network changes. Once no answer came it grows by
/// half.
pub(super) const PROOF_MARGIN: Duration = Duration::from_secs(30);

/// See [`ANSWER_MARGIN`].
const LATENCY_MARGIN: u32 = 2;

/// The most an answer is waited for beyond its long poll, however slow the
/// homeserver has been.
const ANSWER_MARGIN_MAX: Duration = Duration::from_secs(120);

/// The same once a homeserver has shown how fast it is: a wait much longer
/// than it needs only puts off finding that it can be reached again.
const KNOWN_MARGIN_MAX: Duration = Duration::from_secs(30);

/// The same for a request without a position, whose answer a homeserver may
/// have to put together from everything the account is in.
const FIRST_ANSWER_MARGIN_MAX: Duration = Duration::from_secs(240);

/// How long after a first failure an answer should have come.
const FAILED_MARGIN: Duration = Duration::from_secs(10);

/// How long handling an answer may take before it counts as overdue itself.
const HANDLING_MARGIN: Duration = Duration::from_secs(20);

/// How many requests in a row may get no answer at all before the loop ends
/// with the failure.
const UNANSWERED_MAX: u32 = 3;

/// How many requests in a row may fail otherwise before the loop ends with
/// the failure.
const FAILURES_MAX: u32 = 3;

/// The wait before a request is sent again after its first failure; doubled
/// for the next.
const FAILURE_WAIT: Duration = Duration::from_millis(500);

/// The wait before a request that got no answer is sent again, doubled for the
/// next: the homeserver may still be at work on the one given up.
const UNANSWERED_WAIT: Duration = Duration::from_secs(4);

/// The longest wait after a refusal that named no time: whoever refuses can
/// be reached, and may answer the next one.
const REFUSAL_WAIT_MAX: Duration = Duration::from_secs(8);

/// The same once [`REFUSALS_LONG`] refusals came in a row, which takes some
/// two minutes.
const REFUSAL_WAIT_LONG: Duration = Duration::from_secs(30);

/// The longest wait a refusal can ask for: a mistaken one must not stop the
/// sync for good.
const REFUSAL_ASKED_MAX: Duration = Duration::from_secs(10 * 60);

/// See [`REFUSAL_WAIT_LONG`].
const REFUSALS_LONG: u32 = 18;

/// A request cut off after at least this long was cut as a long poll, by
/// something between here and the homeserver that ends quiet connections.
const CUT_AFTER: Duration = Duration::from_secs(4);

/// The shortest long poll asked for on a connection that cuts them.
const SHORTEST_POLL: Duration = Duration::from_secs(5);

/// What a sync loop does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SyncPhase {
    /// Nothing: it does not run.
    #[default]
    Stopped,
    /// It waits for the homeserver's answer, or to ask again.
    Waiting,
    /// It handles an answer.
    Handling,
}

/// Why a sync request failed, in as much as it may be written down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncFailure {
    /// Nothing came in time.
    NoAnswer,
    /// The connection could not be made, or was closed.
    Connection,
    /// The homeserver, or something before it, answered with this status.
    Status(u16),
    /// Anything else.
    Other,
}

impl SyncFailure {
    /// What `error`, with which a sync request ended, comes down to.
    pub(super) fn of(error: &Error) -> Self {
        let Error::Http(error) = error else { return Self::Other };
        if error.is_unanswered() {
            return Self::NoAnswer;
        }
        if let Some(error) = error.as_client_api_error() {
            return Self::Status(error.status_code.as_u16());
        }
        match &**error {
            HttpError::Reqwest(_) | HttpError::Transport(_) => Self::Connection,
            _ => Self::Other,
        }
    }
}

/// How a sync loop fares ([`super::SlidingSync::health`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct SyncHealth {
    /// What it does.
    pub phase: SyncPhase,
    /// Since when.
    pub since: Option<Instant>,
    /// When the homeserver last answered a request of it.
    pub answered: Option<Instant>,
    /// When it should be done with its phase at the latest. While the
    /// homeserver does not answer this stays at the time the first answer
    /// was due, however often the request is sent again.
    pub due: Option<Instant>,
    /// How many requests failed since the last answer.
    pub failed: u32,
    /// How the last of them failed.
    pub failure: Option<SyncFailure>,
    /// When it was last refused since the last answer: it waits as long as
    /// the refusal asked, or a moment, before it asks again.
    pub refused: Option<Instant>,
}

impl SyncHealth {
    /// For how long its phase has been overdue, if it is.
    pub fn overdue(&self, now: Instant) -> Option<Duration> {
        (self.phase != SyncPhase::Stopped)
            .then_some(self.due)
            .flatten()
            .and_then(|due| now.checked_duration_since(due))
            .filter(|overdue| !overdue.is_zero())
    }
}

/// What to do after a failed request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AfterFailure {
    /// Send it again after this wait.
    Again(Duration),
    /// End the loop with the failure.
    End,
}

#[derive(Debug)]
struct Inner {
    health: SyncHealth,
    /// Requests in a row that got no answer, and that failed otherwise.
    unanswered: u32,
    failures: u32,
    /// When the last request that got no answer was given up.
    given_up: Option<Instant>,
    /// Refusals in a row, with no answer in between.
    refusals: u32,
    /// How long the homeserver lately took for an answer it was asked for at
    /// once.
    latency: Duration,
    /// Whether the next request must be answered at once, which tells soon
    /// whether the connection works.
    prove: bool,
    /// The longest poll that is not cut on the way, once some were.
    longest_poll: Option<Duration>,
    /// Long polls cut on the way since one lasted.
    cuts: u32,
    /// When the request under way was sent, and the poll it asked for.
    sent: Option<Sent>,
}

#[derive(Clone, Copy, Debug)]
struct Sent {
    at: Instant,
    poll: Duration,
    /// Without a position: its answer says nothing about how fast others
    /// come.
    first: bool,
}

impl Inner {
    /// Learns from a request that failed how long a poll may be on the way
    /// to the homeserver before something cuts it.
    fn note_cut(&mut self, sent: Option<Sent>, now: Instant) {
        let Some(Sent { at, poll, .. }) = sent else { return };
        let took = now.saturating_duration_since(at);
        if took >= CUT_AFTER && took < poll {
            self.cuts += 1;
            if self.cuts >= 2 {
                self.longest_poll = Some(took.mul_f32(0.7).max(SHORTEST_POLL));
                self.cuts = 0;
            }
        }
    }
}

/// Whether `status` is a proxy's word that the homeserver did not answer it in
/// time, rather than that it takes no request.
pub(super) fn gave_up_waiting(status: u16) -> bool {
    matches!(status, 504 | 524)
}

/// Keeps a loop's [`SyncHealth`], and plans its requests by it.
#[derive(Debug)]
pub(super) struct Health(StdMutex<Inner>);

impl Health {
    pub(super) fn new() -> Self {
        Self(StdMutex::new(Inner {
            health: SyncHealth::default(),
            unanswered: 0,
            failures: 0,
            given_up: None,
            refusals: 0,
            latency: Duration::ZERO,
            prove: false,
            longest_poll: None,
            cuts: 0,
            sent: None,
        }))
    }

    pub(super) fn get(&self) -> SyncHealth {
        self.0.lock().unwrap().health
    }

    /// The loop ended: what it waited for is not awaited anymore. How the
    /// homeserver fared stays, for when it runs again.
    pub(super) fn stopped(&self) {
        let mut inner = self.0.lock().unwrap();
        inner.health.phase = SyncPhase::Stopped;
        inner.health.since = Some(Instant::now());
        inner.health.due = None;
        inner.prove = true;
    }

    /// How long a loop that starts waits before its first request, when the
    /// one before it ended with a request that got no answer.
    pub(super) fn before_start(&self) -> Duration {
        self.0.lock().unwrap().given_up.map_or(Duration::ZERO, |at| {
            (UNANSWERED_WAIT * UNANSWERED_MAX)
                .saturating_sub(Instant::now().saturating_duration_since(at))
        })
    }

    /// Asks that the next request be answered at once.
    pub(super) fn prove(&self) {
        self.0.lock().unwrap().prove = true;
    }

    /// Whether the request under way asks for an answer at once.
    pub(super) fn proving(&self) -> bool {
        self.0.lock().unwrap().sent.is_some_and(|sent| sent.poll.is_zero())
    }

    /// Whether the request under way is a long poll. One without a position
    /// is none: its answer is long in the making.
    pub(super) fn long_polling(&self) -> bool {
        self.0.lock().unwrap().sent.is_some_and(|sent| !sent.first && !sent.poll.is_zero())
    }

    /// How long the next request may ask the homeserver to wait, when it
    /// would be `poll`.
    pub(super) fn poll(&self, poll: Duration) -> Duration {
        let inner = self.0.lock().unwrap();
        // A request given up for another over and over (a change of what is
        // asked for) would never tell whether the homeserver answers.
        let silent = inner
            .health
            .answered
            .is_some_and(|at| Instant::now().saturating_duration_since(at) >= poll);
        if inner.prove || silent {
            return Duration::ZERO;
        }
        // Not in a browser: its few connections are shared out by the length
        // of the polls (`poll_slot`).
        match inner.longest_poll {
            Some(longest) if cfg!(not(target_family = "wasm")) => poll.min(longest),
            _ => poll,
        }
    }

    /// The request waits for its turn on one of the browser's connections,
    /// not for the homeserver.
    #[cfg(target_family = "wasm")]
    pub(super) fn queued(&self) {
        self.0.lock().unwrap().health.due = None;
    }

    /// A request goes out that asks the homeserver to wait for up to `poll`,
    /// with a `margin` on top; without a position when `first`. Gives how
    /// long its answer is waited for.
    pub(super) fn sent(&self, poll: Duration, margin: Duration, first: bool) -> Duration {
        let mut inner = self.0.lock().unwrap();
        let most = if first {
            FIRST_ANSWER_MARGIN_MAX
        } else if inner.latency.is_zero() {
            ANSWER_MARGIN_MAX
        } else {
            KNOWN_MARGIN_MAX.max(inner.latency.saturating_mul(2 * LATENCY_MARGIN))
        };
        let known = !first && !inner.latency.is_zero();
        // Every third one gets all the time there is: the homeserver may
        // have become slow, and one cut short each time never answers.
        let patient = inner.unanswered % UNANSWERED_MAX == UNANSWERED_MAX - 1;
        let grown = if known { inner.unanswered.min(1) } else { inner.unanswered.min(12) };
        let least = if patient && !first { KNOWN_MARGIN_MAX } else { Duration::ZERO };
        let margin = margin
            .max(inner.latency.saturating_mul(LATENCY_MARGIN))
            .mul_f32(1.5_f32.powi(grown as i32))
            .max(least)
            .min(most.max(margin));
        let wait = poll.saturating_add(margin);
        let now = Instant::now();
        let due = now + wait;
        // While no answer comes, what was due stays due.
        let due = match inner.health.due {
            Some(before) if poll.is_zero() && inner.health.phase == SyncPhase::Waiting => {
                before.min(due)
            }
            _ => due,
        };
        inner.health.due = Some(due);
        if inner.health.phase != SyncPhase::Waiting {
            inner.health.phase = SyncPhase::Waiting;
            inner.health.since = Some(now);
        }
        inner.sent = Some(Sent { at: now, poll, first });
        wait
    }

    /// The homeserver answered; the answer is handled now.
    pub(super) fn answered(&self) {
        let mut inner = self.0.lock().unwrap();
        let now = Instant::now();
        if let Some(Sent { at, poll, first }) = inner.sent.take() {
            let took = now.saturating_duration_since(at);
            // The slowest of late, forgotten bit by bit.
            inner.latency = inner.latency.mul_f32(0.7);
            if poll.is_zero() && !first {
                inner.latency = inner.latency.max(took);
            }
            if took >= CUT_AFTER {
                inner.cuts = 0;
            }
        }
        inner.prove = false;
        inner.unanswered = 0;
        inner.given_up = None;
        inner.failures = 0;
        inner.refusals = 0;
        inner.health = SyncHealth {
            phase: SyncPhase::Handling,
            since: Some(now),
            answered: Some(now),
            due: Some(now + HANDLING_MARGIN),
            failed: 0,
            failure: None,
            refused: None,
        };
    }

    /// The answer is handled. Until the next request goes out there is
    /// nothing to wait for.
    pub(super) fn handled(&self) {
        let mut inner = self.0.lock().unwrap();
        // Not when the loop went on meanwhile, or stopped: it gave the
        // handling up.
        if inner.health.phase == SyncPhase::Handling {
            inner.health.phase = SyncPhase::Waiting;
            inner.health.since = Some(Instant::now());
            inner.health.due = None;
        }
    }

    /// The homeserver, or something before it, refused the request with
    /// `status` ([`crate::http_client::refusal`]), asking to be left alone for
    /// `asked`. The loop goes on however often that happens. Gives how long
    /// to wait before the request is sent again.
    pub(super) fn refused(&self, status: u16, asked: Option<Duration>) -> Duration {
        let mut inner = self.0.lock().unwrap();
        let now = Instant::now();
        inner.health.failed = inner.health.failed.saturating_add(1);
        inner.health.failure = Some(SyncFailure::Status(status));
        inner.health.refused = Some(now);
        inner.prove = true;
        let sent = inner.sent.take();
        inner.note_cut(sent, now);
        // As after any other failure: nothing is known to be wrong yet.
        let soon = now + FAILED_MARGIN;
        inner.health.due = Some(inner.health.due.map_or(soon, |due| due.min(soon)));
        inner.refusals = inner.refusals.saturating_add(1);
        let longest =
            if inner.refusals < REFUSALS_LONG { REFUSAL_WAIT_MAX } else { REFUSAL_WAIT_LONG };
        asked.map(|asked| asked.min(REFUSAL_ASKED_MAX)).unwrap_or_else(|| {
            // The proxy stopped waiting; the homeserver may still be at work on
            // the request.
            if gave_up_waiting(status) {
                return longest;
            }
            FAILURE_WAIT.saturating_mul(1 << (inner.refusals - 1).min(16)).min(longest)
        })
    }

    /// The request ended with `failure`, one worth sending again if `again`.
    pub(super) fn failed(&self, failure: SyncFailure, again: bool) -> AfterFailure {
        let mut inner = self.0.lock().unwrap();
        let now = Instant::now();
        inner.health.failed = inner.health.failed.saturating_add(1);
        inner.health.failure = Some(failure);
        inner.prove = true;
        let sent = inner.sent.take();
        if failure == SyncFailure::NoAnswer {
            // Overdue from now on, until an answer comes.
            inner.health.due = Some(inner.health.due.map_or(now, |due| due.min(now)));
            inner.unanswered = inner.unanswered.saturating_add(1);
            inner.given_up = Some(now);
            // A count that goes on when the loop runs again keeps the wait
            // long, for a homeserver that needs it; it ends the loop at
            // every so many.
            return if inner.unanswered % UNANSWERED_MAX == 0 {
                AfterFailure::End
            } else {
                AfterFailure::Again(UNANSWERED_WAIT * (inner.unanswered % UNANSWERED_MAX))
            };
        }
        if !again {
            return AfterFailure::End;
        }
        // The browser's requests were never sent again by the HTTP client, and
        // whoever runs the loop counts on it: it leaves a position at which the
        // homeserver failed a few loops in a row. A poll cut on the way says
        // nothing about its position.
        let prompt = sent.is_some_and(|sent| now.saturating_duration_since(sent.at) < CUT_AFTER);
        if cfg!(target_family = "wasm") && prompt && matches!(failure, SyncFailure::Status(_)) {
            return AfterFailure::End;
        }
        // An answer is due about now: nothing is known to be wrong yet.
        let soon = now + FAILED_MARGIN;
        inner.health.due = Some(inner.health.due.map_or(soon, |due| due.min(soon)));
        inner.note_cut(sent, now);
        inner.failures = inner.failures.saturating_add(1);
        if inner.failures % FAILURES_MAX == 0 {
            AfterFailure::End
        } else {
            AfterFailure::Again(FAILURE_WAIT * (1 << (inner.failures % FAILURES_MAX - 1)))
        }
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use std::time::Duration;

    use ruma::time::Instant;

    use super::{
        ANSWER_MARGIN, AfterFailure, Health, KNOWN_MARGIN_MAX, PROOF_MARGIN, SHORTEST_POLL, Sent,
        SyncFailure, SyncPhase, UNANSWERED_WAIT,
    };

    const POLL: Duration = Duration::from_secs(30);

    #[test]
    fn a_request_is_waited_for_its_poll_and_a_margin() {
        let health = Health::new();
        assert_eq!(health.poll(POLL), POLL);
        assert_eq!(health.sent(POLL, ANSWER_MARGIN, false), POLL + ANSWER_MARGIN);
        assert_eq!(health.get().phase, SyncPhase::Waiting);
        assert_eq!(health.get().overdue(Instant::now()), None);
        let late = Instant::now() + POLL + ANSWER_MARGIN + Duration::from_secs(1);
        assert!(health.get().overdue(late).is_some());
    }

    #[test]
    fn what_got_no_answer_is_overdue_until_one_comes() {
        let health = Health::new();
        health.sent(POLL, ANSWER_MARGIN, false);
        assert_eq!(
            health.failed(SyncFailure::NoAnswer, true),
            AfterFailure::Again(UNANSWERED_WAIT)
        );
        std::thread::sleep(Duration::from_millis(5));
        assert!(health.get().overdue(Instant::now()).is_some());
        // Sent again, to be answered at once, with more time than before.
        assert_eq!(health.poll(POLL), Duration::ZERO);
        assert_eq!(
            health.sent(Duration::ZERO, PROOF_MARGIN, false),
            PROOF_MARGIN + PROOF_MARGIN / 2
        );
        assert!(health.get().overdue(Instant::now()).is_some());
        assert_eq!(
            health.failed(SyncFailure::NoAnswer, true),
            AfterFailure::Again(UNANSWERED_WAIT * 2)
        );
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        assert_eq!(health.failed(SyncFailure::NoAnswer, true), AfterFailure::End);
        // The answer.
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        health.answered();
        assert_eq!(health.get().overdue(Instant::now()), None);
        assert_eq!(health.get().failed, 0);
        health.handled();
        assert_eq!(health.get().overdue(Instant::now()), None);
        assert_eq!(health.poll(POLL), POLL);
        assert_eq!(health.sent(POLL, ANSWER_MARGIN, false), POLL + ANSWER_MARGIN);
    }

    #[test]
    fn other_failures_are_tried_again_a_few_times() {
        let health = Health::new();
        let mut waits = Vec::new();
        loop {
            health.sent(Duration::ZERO, PROOF_MARGIN, false);
            match health.failed(SyncFailure::Status(502), true) {
                AfterFailure::Again(wait) => waits.push(wait.as_millis()),
                AfterFailure::End => break,
            }
        }
        assert_eq!(waits, [500, 1000]);
        // One that sending again cannot mend ends the loop at once.
        assert_eq!(health.failed(SyncFailure::Status(401), false), AfterFailure::End);
    }

    #[test]
    fn a_refused_request_is_sent_again_for_as_long_as_it_takes() {
        let health = Health::new();
        let mut waits = Vec::new();
        for _ in 0..20 {
            health.sent(Duration::ZERO, PROOF_MARGIN, false);
            waits.push(health.refused(429, None).as_millis());
        }
        assert_eq!(waits[..6], [500, 1_000, 2_000, 4_000, 8_000, 8_000]);
        assert_eq!(waits[17..], [30_000; 3]);
        assert_eq!(health.get().failure, Some(SyncFailure::Status(429)));
        assert!(health.get().refused.is_some());
        // The time asked for is kept to.
        assert_eq!(health.refused(503, Some(Duration::from_secs(90))), Duration::from_secs(90));
        // The next is to be answered at once: no long poll hides that the
        // homeserver takes requests again.
        assert_eq!(health.poll(POLL), Duration::ZERO);
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        health.answered();
        assert_eq!(health.get().refused, None);
        health.sent(POLL, ANSWER_MARGIN, false);
        assert_eq!(health.refused(429, None).as_millis(), 500);
    }

    #[test]
    fn a_slow_homeserver_gets_more_time() {
        let health = Health::new();
        health.0.lock().unwrap().latency = Duration::from_secs(12);
        assert_eq!(health.sent(POLL, ANSWER_MARGIN, false), POLL + Duration::from_secs(24));
        // Not for good, once it is fast again.
        for _ in 0..5 {
            health.answered();
            health.handled();
            health.sent(POLL, ANSWER_MARGIN, false);
        }
        health.answered();
        health.handled();
        assert_eq!(health.sent(POLL, ANSWER_MARGIN, false), POLL + ANSWER_MARGIN);
    }

    #[test]
    fn the_first_answer_says_nothing_about_the_next() {
        let health = Health::new();
        health.sent(Duration::ZERO, PROOF_MARGIN, true);
        health.0.lock().unwrap().sent.as_mut().unwrap().at -= Duration::from_secs(12);
        health.answered();
        health.handled();
        assert_eq!(health.sent(POLL, ANSWER_MARGIN, false), POLL + ANSWER_MARGIN);
    }

    #[test]
    fn a_homeserver_known_to_be_fast_is_not_waited_for_ever_longer() {
        let health = Health::new();
        health.0.lock().unwrap().latency = Duration::from_millis(200);
        let mut waits = Vec::new();
        for _ in 0..6 {
            waits.push(health.sent(Duration::ZERO, PROOF_MARGIN, false).as_secs());
            health.failed(SyncFailure::NoAnswer, true);
        }
        let most = KNOWN_MARGIN_MAX.as_secs();
        assert_eq!(waits, [most; 6]);
    }

    #[test]
    fn only_a_request_that_waits_with_a_position_is_a_long_poll() {
        let health = Health::new();
        assert!(!health.long_polling(), "nothing is under way");
        health.sent(POLL, ANSWER_MARGIN, true);
        assert!(!health.long_polling(), "the first answer takes its time");
        health.answered();
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        assert!(!health.long_polling(), "asked for an answer at once");
        health.answered();
        health.sent(POLL, ANSWER_MARGIN, false);
        assert!(health.long_polling());
    }

    #[test]
    fn a_connection_that_cuts_long_polls_gets_shorter_ones() {
        let health = Health::new();
        for _ in 0..2 {
            health.sent(POLL, ANSWER_MARGIN, false);
            let ago = Instant::now() - Duration::from_secs(20);
            health.0.lock().unwrap().sent = Some(Sent { at: ago, poll: POLL, first: false });
            assert!(matches!(
                health.failed(SyncFailure::Status(504), true),
                AfterFailure::Again(_)
            ));
            // The answer that shows the connection works.
            health.sent(Duration::ZERO, PROOF_MARGIN, false);
            health.answered();
            health.handled();
        }
        let poll = health.poll(POLL);
        assert!(poll >= SHORTEST_POLL && poll < Duration::from_secs(15), "{poll:?}");
    }

    #[test]
    fn a_request_given_up_over_and_over_is_asked_to_be_answered_at_once() {
        let health = Health::new();
        health.sent(POLL, ANSWER_MARGIN, false);
        health.answered();
        health.handled();
        health.0.lock().unwrap().health.answered = Some(Instant::now() - POLL);
        assert_eq!(health.poll(POLL), Duration::ZERO);
    }
}
