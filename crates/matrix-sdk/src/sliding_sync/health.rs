// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.

//! What a sync loop is waiting for, and since when.
//!
//! A long poll that nobody answers looks exactly like one that has nothing to
//! say, until it lasts longer than the homeserver was asked to wait. The loop
//! keeps here when an answer is due at the latest, so that a request that got
//! none is given up at that time, and so that whoever shows the connection's
//! state can tell "nothing new" from "nothing comes".

use std::{
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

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

/// Every so many requests in a row without an answer, one gets more time.
const UNANSWERED_MAX: u32 = 3;

/// How many requests in a row may fail otherwise before the loop ends with
/// the failure.
const FAILURES_MAX: u32 = 3;

/// The wait before a request is sent again after its first failure; doubled
/// for the next.
const FAILURE_WAIT: Duration = Duration::from_millis(500);

/// The waits before a request that got no answer is sent again, for the first
/// ones in a row, and for all after them: the homeserver may still be at work
/// on the one given up.
const UNANSWERED_WAITS: [Duration; 3] =
    [Duration::from_secs(5), Duration::from_secs(15), Duration::from_secs(45)];
const UNANSWERED_WAIT_MAX: Duration = Duration::from_secs(60);

/// How long a continuous loop waits for the answer to a request without a
/// position, which a homeserver may have to put together from everything the
/// account is in, and goes on with when nobody waits for it anymore.
const FIRST_ANSWER_WAIT: Duration = Duration::from_secs(240);

/// When such an answer counts as overdue for whoever shows how the homeserver
/// fares, past the time the homeserver was asked to wait; the request goes on.
const FIRST_ANSWER_DUE: Duration = Duration::from_secs(5);

/// The longest wait after such a request failed: twice the last wait, up to
/// this, and never less than it ran.
const FIRST_HOLD_MAX: Duration = Duration::from_secs(2 * 60);

/// The longest wait after such a request once the device's network changed:
/// its answer cannot come anymore, and nothing else is shown meanwhile. Once
/// until an answer comes: a homeserver does not end the work it began, and one
/// asked anew at each change would do it over and over side by side.
const FIRST_HOLD_MOVED: Duration = Duration::from_secs(15);

/// The longest wait after a refusal that named no time: whoever refuses can
/// be reached, and may answer the next one.
const REFUSAL_WAIT_MAX: Duration = Duration::from_secs(8);

/// The same once [`REFUSALS_LONG`] refusals came in a row, which takes some
/// two minutes.
const REFUSAL_WAIT_LONG: Duration = Duration::from_secs(30);

/// The longest wait a homeserver that limits the rate can ask for, as for any
/// other request. The pause of everything else may end sooner (`gate`).
const LIMIT_ASKED_MAX: Duration = crate::http_client::gate::LONGEST_LIMITED;

/// The same for any other refusal. A proxy in front of a homeserver that is
/// down tends to name a fixed time, an hour for example, that says nothing of
/// when it is back: nothing would arrive for as long.
const REFUSAL_ASKED_MAX: Duration = Duration::from_secs(60);

/// How long a sync that brings no rooms waits after a refusal while the one
/// that brings them is refused as well: that one asks for both, and its answer
/// ends this wait ([`Health::woken`]).
const STAND_BACK_WAIT: Duration = Duration::from_secs(30);

/// See [`REFUSAL_WAIT_LONG`].
const REFUSALS_LONG: u32 = 18;

/// A request without a position that ends sooner than this did not get to
/// the homeserver's work on it: something in between turned it away.
const BEGUN_AFTER: Duration = Duration::from_secs(1);

/// A request cut off after at least this long was cut as a long poll, by
/// something between here and the homeserver that ends quiet connections.
const CUT_AFTER: Duration = Duration::from_secs(4);

/// The shortest long poll asked for on a connection that cuts them.
const SHORTEST_POLL: Duration = Duration::from_secs(5);

/// How soon the answer to a long poll comes that the homeserver did not hold.
const AT_ONCE: Duration = Duration::from_secs(1);

/// How long the loop that brings the rooms pauses once
/// [`REPEATS_BEFORE_PAUSE`] answers in a row came at once without a new
/// position. While Synapse still writes events of one room, it answers a sync
/// for an account invited to another where something newer happened at once,
/// with the same position and the same invitation, over and over.
const REPEAT_PAUSE: Duration = Duration::from_millis(250);

/// See [`REPEAT_PAUSE`]. A single one is no rarity.
const REPEATS_BEFORE_PAUSE: u32 = 2;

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
    /// Whether that request had a position: the position before it was good.
    pub went_on: bool,
    /// When it should be done with its phase at the latest. While the
    /// homeserver does not answer this stays at the time the first answer
    /// was due, however often the request is sent again.
    pub due: Option<Instant>,
    /// How many requests failed since the last answer.
    pub failed: u32,
    /// How many of them in a row the homeserver failed over (500), until now.
    pub server_errors: u32,
    /// How the last of them failed.
    pub failure: Option<SyncFailure>,
    /// When it was last refused since the last answer: it waits as long as
    /// the refusal asked, or a moment, before it asks again.
    pub refused: Option<Instant>,
    /// By when the loop itself gives up what it waits for, or asks again.
    pub acts_by: Option<Instant>,
    /// Whether it sends nothing because it has no position, and may not ask
    /// without one ([`super::SlidingSync::may_start_over`]).
    pub lacks_position: bool,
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

/// Until when the next request waits, for each reason there is, by what ends
/// that sooner ([`Kept`]): none lends another its time or its strictness.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Hold([Option<Instant>; 4]);

impl Hold {
    /// Holds until `until` as well, for a reason `kept` to that strictly.
    fn and(mut self, kept: Kept, until: Instant) -> Self {
        let before = &mut self.0[kept as usize];
        *before = (*before).max(Some(until));
        self
    }

    /// Until when nothing is sent.
    fn until(&self) -> Option<Instant> {
        self.0.into_iter().max().flatten()
    }

    /// How long that is from now on, if it is still to come.
    pub(super) fn left(&self) -> Option<Duration> {
        self.until()?.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())
    }

    /// Whether another sync's answer ends some of it ([`Health::woken`]).
    pub(super) fn ends_with_an_answer(&self) -> bool {
        self.0[Kept::No as usize].is_some_and(|until| until > Instant::now())
    }

    /// What is left of it after `event`; `sooner` if a change of the network
    /// may end the wait for a request without a position before its time.
    fn after(mut self, event: Event, sooner: bool) -> Self {
        self.0[Kept::No as usize] = None;
        if event != Event::NewConnection {
            self.0[Kept::UntilAwaited as usize] = None;
        }
        if event == Event::NetworkChanged && sooner {
            let first = &mut self.0[Kept::PastNetworkChange as usize];
            *first = first.map(|until| until.min(Instant::now() + FIRST_HOLD_MOVED));
        }
        self
    }
}

/// What can end a [`Hold`] sooner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Event {
    /// The connection was left for a new one after a silence.
    NewConnection,
    /// Someone came back to the app.
    Attended,
    /// The device's network changed, or it slept.
    NetworkChanged,
}

/// What is known of the device's network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Network {
    /// How often it changed so far.
    pub(super) changes: u64,
    /// Whether the last change was that it went: nothing reaches the
    /// homeserver until the next one.
    pub(super) lost: bool,
}

/// Whether a change of the network may end the wait for a request without a
/// position sooner, until the next answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Sooner {
    #[default]
    Yes,
    /// It did when the network went. It does again when that is back: only
    /// then can the homeserver be asked, and the two are one change.
    WhenBack,
    No,
}

/// How strictly a [`Hold`] is kept to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kept {
    /// Until anything shows that the homeserver may answer: another sync's
    /// answer ([`Health::woken`]), or a new connection.
    #[default]
    No,
    /// Until the device's network changes, or someone comes back to the app.
    UntilAwaited,
    /// To its end, or for [`FIRST_HOLD_MOVED`] after the first change of the
    /// network.
    PastNetworkChange,
    /// To its end: the homeserver asked for it.
    Always,
}

/// What to do after a failed request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AfterFailure {
    /// Send it again after this wait.
    Again(Hold),
    /// End the loop with the failure.
    End,
}

#[derive(Debug)]
struct Inner {
    health: SyncHealth,
    /// Requests in a row that got no answer, and that failed otherwise.
    unanswered: u32,
    failures: u32,
    /// Whether the loop runs for as long as the app does.
    continuous: bool,
    /// How long no request is to be sent.
    hold: Hold,
    /// The last such wait after a request without a position.
    first_wait: Duration,
    /// Whether a change of the network may end such a wait sooner.
    first_sooner: Sooner,
    /// What the loops know of the network ([`Health::started`]).
    network: Network,
    /// Refusals in a row, with no answer in between.
    refusals: u32,
    /// Whether another sync's answer ended a wait since the last answer
    /// ([`Kept::No`]): it does once, or two loops, one answered and one not,
    /// would ask without a pause.
    woken: bool,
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
    /// How many answers in a row came at once without a new position, and
    /// until when the loop pauses for that ([`REPEAT_PAUSE`]).
    repeats: u32,
    pause: Option<Instant>,
}

#[derive(Clone, Copy, Debug)]
struct Sent {
    at: Instant,
    poll: Duration,
    /// Without a position: its answer says nothing about how fast others
    /// come.
    first: bool,
    /// Whether the homeserver is to hold the answer until there is news.
    held: bool,
}

impl Inner {
    /// Something other than an answer without a new position came: there is
    /// nothing to pause for.
    fn no_repeats(&mut self) {
        self.repeats = 0;
        self.pause = None;
    }

    /// What is left of the hold after `event`.
    fn hold_after(&mut self, event: Event) {
        let first = |hold: &Hold| hold.0[Kept::PastNetworkChange as usize];
        let before = first(&self.hold);
        let sooner = match self.first_sooner {
            Sooner::Yes => true,
            Sooner::WhenBack => !self.network.lost,
            Sooner::No => false,
        };
        self.hold = self.hold.after(event, sooner);
        let ended = first(&self.hold) != before;
        self.first_sooner = match self.first_sooner {
            Sooner::Yes if ended && self.network.lost => Sooner::WhenBack,
            Sooner::Yes if ended => Sooner::No,
            Sooner::WhenBack if !self.network.lost => Sooner::No,
            as_before => as_before,
        };
    }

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

    /// Whether the homeserver may still be at work on the request that ended
    /// with `failure`.
    fn may_go_on(&self, sent: Option<Sent>, failure: SyncFailure, now: Instant) -> bool {
        // A proxy that did not wait any longer for the homeserver.
        if matches!(failure, SyncFailure::NoAnswer | SyncFailure::Status(504 | 524)) {
            return true;
        }
        let Some(sent) = sent else { return false };
        // A failure at once came before the homeserver began.
        let begun = if sent.first { BEGUN_AFTER } else { CUT_AFTER };
        if now.saturating_duration_since(sent.at) < begun {
            return false;
        }
        // A long poll cut on the way was only waiting there. A refusal, or the
        // homeserver's own failure, is its answer: it is done with it.
        (sent.first || sent.poll.is_zero())
            && matches!(failure, SyncFailure::Connection | SyncFailure::Status(502 | 520..=523))
    }

    /// How strictly the wait after a failure that was an answer is kept to.
    fn kept(&self) -> Kept {
        if self.woken { Kept::UntilAwaited } else { Kept::No }
    }

    /// Holds the next request back as long as `sent`, one without a position
    /// that is given up here, has run: the homeserver goes on with it.
    fn give_up(&mut self, sent: Sent, now: Instant) {
        let until = now + now.saturating_duration_since(sent.at).min(FIRST_ANSWER_WAIT);
        self.hold = self.hold.and(Kept::PastNetworkChange, until);
    }

    /// Holds the next request back, for the homeserver may still be at work on
    /// `sent`.
    fn hold(&mut self, sent: Option<Sent>, now: Instant) {
        self.unanswered = self.unanswered.saturating_add(1);
        let (kept, wait) = match sent {
            Some(sent) if sent.first => {
                // The device may have slept since.
                let ran = now.saturating_duration_since(sent.at).min(FIRST_ANSWER_WAIT);
                self.first_wait = self.first_wait.saturating_mul(2).min(FIRST_HOLD_MAX).max(ran);
                (Kept::PastNetworkChange, self.first_wait)
            }
            _ => {
                let wait = UNANSWERED_WAITS
                    .get(self.unanswered as usize - 1)
                    .copied()
                    .unwrap_or(UNANSWERED_WAIT_MAX);
                (Kept::UntilAwaited, wait)
            }
        };
        self.hold = self.hold.and(kept, now + wait);
    }
}

/// Keeps a loop's [`SyncHealth`], and plans its requests by it.
#[derive(Debug)]
pub(super) struct Health {
    inner: StdMutex<Inner>,
    /// Whether the sync that brings the rooms is being refused.
    rooms_refused: Arc<AtomicBool>,
    /// Whether that is this one.
    brings_rooms: bool,
}

impl Health {
    /// `rooms_refused` is shared by the client's syncs.
    pub(super) fn new(rooms_refused: Arc<AtomicBool>, brings_rooms: bool) -> Self {
        let inner = StdMutex::new(Inner {
            health: SyncHealth::default(),
            unanswered: 0,
            failures: 0,
            continuous: false,
            hold: Hold::default(),
            first_wait: Duration::ZERO,
            first_sooner: Sooner::Yes,
            network: Network::default(),
            refusals: 0,
            woken: false,
            latency: Duration::ZERO,
            prove: false,
            longest_poll: None,
            cuts: 0,
            sent: None,
            repeats: 0,
            pause: None,
        });
        Self { inner, rooms_refused, brings_rooms }
    }

    /// Notes whether the sync that brings the rooms is being refused, if it is
    /// this one.
    fn note_rooms(&self, refused: bool) {
        if self.brings_rooms {
            self.rooms_refused.store(refused, Ordering::Relaxed);
        }
    }

    pub(super) fn get(&self) -> SyncHealth {
        self.inner.lock().unwrap().health
    }

    /// The loop ended: what it waited for is not awaited anymore. How the
    /// homeserver fared stays, for when it runs again.
    pub(super) fn stopped(&self) {
        self.note_rooms(false);
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.health.phase = SyncPhase::Stopped;
        inner.health.since = Some(now);
        inner.health.due = None;
        inner.health.acts_by = None;
        inner.health.lacks_position = false;
        // Given up without an answer: the homeserver goes on with it.
        if let Some(sent) = inner.sent.take().filter(|sent| sent.first)
            && inner.continuous
        {
            inner.give_up(sent, now);
        }
        inner.no_repeats();
        inner.prove = true;
    }

    /// A loop starts, one that runs for as long as the app does if
    /// `continuous`. What an earlier loop was asked to wait for, or waited for
    /// because the homeserver may still be at work, is waited for by this one.
    /// `network`: what is known of it now; it may have changed while no loop
    /// ran.
    pub(super) fn started(&self, continuous: bool, network: Network) {
        let mut inner = self.inner.lock().unwrap();
        inner.continuous = continuous;
        let before = std::mem::replace(&mut inner.network, network);
        let same = before.changes == network.changes;
        inner.hold_after(if same { Event::NewConnection } else { Event::NetworkChanged });
    }

    /// The loop leaves its connection for `event`, and gives up the request
    /// under way, if any.
    pub(super) fn left(&self, event: Event, network: Network) {
        let mut inner = self.inner.lock().unwrap();
        // The new connections may be heard of before the change itself.
        let before = std::mem::replace(&mut inner.network, network);
        let same = before.changes == network.changes;
        let event = if same { event } else { Event::NetworkChanged };
        if let Some(sent) = inner.sent.take().filter(|sent| sent.first && inner.continuous) {
            inner.give_up(sent, Instant::now());
        }
        inner.hold_after(event);
    }

    /// How long the next request waits.
    pub(super) fn hold(&self) -> Hold {
        self.inner.lock().unwrap().hold
    }

    /// The request under way never reached the homeserver.
    pub(super) fn never_sent(&self) {
        self.inner.lock().unwrap().sent = None;
    }

    /// Whether the request under way is to be waited for even though another
    /// is to be sent: the homeserver may be long at work on it, and would go
    /// on beside the next. `network_changed` when its connection is likely
    /// gone.
    pub(super) fn must_finish(&self, network_changed: bool) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.continuous
            && !network_changed
            && inner
                .sent
                .is_some_and(|sent| sent.first || sent.poll.is_zero() && inner.unanswered > 0)
    }

    /// Another sync's answer ended the wait before the next request.
    pub(super) fn woken(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.woken = true;
        inner.hold_after(Event::NewConnection);
    }

    /// Asks that the next request be answered at once.
    pub(super) fn prove(&self) {
        self.inner.lock().unwrap().prove = true;
    }

    /// Whether the request under way asks for an answer at once.
    pub(super) fn proving(&self) -> bool {
        self.inner.lock().unwrap().sent.is_some_and(|sent| sent.poll.is_zero())
    }

    /// Whether the loop waits before it asks again.
    pub(super) fn holding(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.sent.is_none() && inner.health.phase == SyncPhase::Waiting && inner.health.failed > 0
    }

    /// Whether the request under way is a long poll. One without a position
    /// is none: its answer is long in the making.
    pub(super) fn long_polling(&self) -> bool {
        self.inner.lock().unwrap().sent.is_some_and(|sent| !sent.first && !sent.poll.is_zero())
    }

    /// How long the next request may ask the homeserver to wait, when it
    /// would be `poll`.
    pub(super) fn poll(&self, poll: Duration) -> Duration {
        let inner = self.inner.lock().unwrap();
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
        self.inner.lock().unwrap().health.due = None;
    }

    /// A request goes out that asks the homeserver to wait for up to `poll`,
    /// with a `margin` on top; without a position when `first`. Gives how
    /// long its answer is waited for.
    pub(super) fn sent(&self, poll: Duration, margin: Duration, first: bool) -> Duration {
        let mut inner = self.inner.lock().unwrap();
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
        let generous = inner.unanswered % UNANSWERED_MAX == UNANSWERED_MAX - 1;
        let grown = if known { inner.unanswered.min(1) } else { inner.unanswered.min(12) };
        let least = if generous && !first { KNOWN_MARGIN_MAX } else { Duration::ZERO };
        let margin = margin
            .max(inner.latency.saturating_mul(LATENCY_MARGIN))
            .mul_f32(1.5_f32.powi(grown as i32))
            .max(least)
            .min(most.max(margin));
        let patient = first && inner.continuous;
        let wait = if patient { FIRST_ANSWER_WAIT } else { poll.saturating_add(margin) };
        let now = Instant::now();
        let due = now + if patient { poll.saturating_add(FIRST_ANSWER_DUE) } else { wait };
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
        inner.sent = Some(Sent { at: now, poll, first, held: !poll.is_zero() });
        inner.health.acts_by = Some(now + wait);
        wait
    }

    /// The request under way asks for an answer at once after all.
    #[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
    pub(super) fn not_held(&self) {
        if let Some(sent) = &mut self.inner.lock().unwrap().sent {
            sent.held = false;
        }
    }

    /// Whether the answer that came, told of before [`Self::answered`], has a
    /// new position (`moved`): another without one that came at once may make
    /// the loop pause ([`REPEAT_PAUSE`]).
    pub(super) fn position(&self, moved: bool) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        let repeated = !moved
            && self.brings_rooms
            && inner.continuous
            && inner.sent.is_some_and(|sent| {
                sent.held && !sent.first && now.saturating_duration_since(sent.at) < AT_ONCE
            });
        if !repeated {
            inner.no_repeats();
            return;
        }
        inner.repeats = inner.repeats.saturating_add(1);
        inner.pause = (inner.repeats >= REPEATS_BEFORE_PAUSE).then_some(now + REPEAT_PAUSE);
    }

    /// How long the loop still pauses before its next request.
    pub(super) fn pause(&self) -> Option<Duration> {
        self.inner.lock().unwrap().pause?.checked_duration_since(Instant::now())
    }

    /// The loop is to send its next request now, for something else.
    pub(super) fn end_pause(&self) {
        self.inner.lock().unwrap().pause = None;
    }

    /// The homeserver answered; the answer is handled now.
    pub(super) fn answered(&self) {
        self.note_rooms(false);
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        let went_on = inner.sent.is_some_and(|sent| !sent.first);
        if let Some(Sent { at, poll, first, .. }) = inner.sent.take() {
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
        inner.hold = Hold::default();
        inner.first_wait = Duration::ZERO;
        inner.first_sooner = Sooner::Yes;
        inner.failures = 0;
        inner.refusals = 0;
        inner.woken = false;
        inner.health = SyncHealth {
            phase: SyncPhase::Handling,
            since: Some(now),
            answered: Some(now),
            went_on,
            due: Some(now + HANDLING_MARGIN),
            failed: 0,
            server_errors: 0,
            failure: None,
            refused: None,
            acts_by: None,
            lacks_position: false,
        };
    }

    /// Whether the loop waits for a position
    /// ([`SyncHealth::lacks_position`]).
    pub(super) fn lacks_position(&self, lacks: bool) {
        self.inner.lock().unwrap().health.lacks_position = lacks;
    }

    /// The answer is handled. Until the next request goes out there is
    /// nothing to wait for.
    pub(super) fn handled(&self) {
        let mut inner = self.inner.lock().unwrap();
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
    pub(super) fn refused(&self, status: u16, asked: Option<Duration>) -> Hold {
        self.note_rooms(true);
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.health.failed = inner.health.failed.saturating_add(1);
        inner.health.failure = Some(SyncFailure::Status(status));
        inner.health.refused = Some(now);
        inner.prove = true;
        inner.no_repeats();
        let sent = inner.sent.take();
        inner.note_cut(sent, now);
        // As after any other failure: nothing is known to be wrong yet.
        let soon = now + FAILED_MARGIN;
        inner.health.due = Some(inner.health.due.map_or(soon, |due| due.min(soon)));
        inner.refusals = inner.refusals.saturating_add(1);
        let longest =
            if inner.refusals < REFUSALS_LONG { REFUSAL_WAIT_MAX } else { REFUSAL_WAIT_LONG };
        let mut wait = FAILURE_WAIT.saturating_mul(1 << (inner.refusals - 1).min(16)).min(longest);
        if !self.brings_rooms && self.rooms_refused.load(Ordering::Relaxed) {
            wait = STAND_BACK_WAIT;
            // Refused since its last answer, the other ends a wait again with
            // its next: they do not ask in turns without a pause.
            inner.woken = false;
        }
        // What was waited for before this request is over.
        inner.hold = Hold::default().and(inner.kept(), now + wait);
        // Never sooner for having been asked to wait a moment, or not at all.
        if let Some(asked) = asked {
            let longest = if status == 429 { LIMIT_ASKED_MAX } else { REFUSAL_ASKED_MAX };
            inner.hold = inner.hold.and(Kept::Always, now + asked.min(longest));
        }
        if inner.may_go_on(sent, SyncFailure::Status(status), now) {
            inner.hold(sent, now);
        }
        inner.health.acts_by = inner.hold.until();
        inner.hold
    }

    /// The request ended with `failure`, one worth sending again if `again`.
    pub(super) fn failed(&self, failure: SyncFailure, again: bool) -> AfterFailure {
        self.note_rooms(false);
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.health.failed = inner.health.failed.saturating_add(1);
        inner.health.server_errors = match failure {
            SyncFailure::Status(500) => inner.health.server_errors.saturating_add(1),
            _ => 0,
        };
        inner.health.failure = Some(failure);
        inner.prove = true;
        inner.no_repeats();
        let sent = inner.sent.take();
        inner.hold = Hold::default();
        if inner.may_go_on(sent, failure, now) {
            inner.hold(sent, now);
        }
        inner.health.acts_by = inner.hold.until();
        if failure == SyncFailure::NoAnswer {
            // Overdue from now on, until an answer comes.
            inner.health.due = Some(inner.health.due.map_or(now, |due| due.min(now)));
            // Somebody waits for the few answers of a short loop, and has
            // other ways to ask.
            return match inner.continuous {
                true => AfterFailure::Again(inner.hold),
                false => AfterFailure::End,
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
            // A loop that starts again keeps to the hold as well.
            return AfterFailure::End;
        }
        let wait = FAILURE_WAIT * (1 << (inner.failures % FAILURES_MAX - 1));
        inner.hold = inner.hold.and(inner.kept(), now + wait);
        inner.health.acts_by = inner.hold.until();
        AfterFailure::Again(inner.hold)
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use std::{sync::Arc, time::Duration};

    use ruma::time::Instant;

    use super::{
        ANSWER_MARGIN, AfterFailure, Event, FIRST_ANSWER_DUE, FIRST_ANSWER_WAIT, Health, Hold,
        KNOWN_MARGIN_MAX, Kept, Network, PROOF_MARGIN, REPEAT_PAUSE, SHORTEST_POLL, Sent,
        SyncFailure, SyncPhase,
    };

    const POLL: Duration = Duration::from_secs(30);

    /// The health of a client's only sync.
    fn alone() -> Health {
        Health::new(Arc::default(), true)
    }

    /// How long `hold` still lasts, to a tenth of a second.
    fn left(hold: Hold) -> u64 {
        let left = hold.left().unwrap_or_default();
        (left.as_millis() as u64 + 50) / 100 * 100
    }

    fn held(after: AfterFailure) -> u64 {
        match after {
            AfterFailure::Again(hold) => left(hold),
            AfterFailure::End => panic!("the loop ends"),
        }
    }

    /// What ends the strictest of `hold`.
    fn kept(hold: Hold) -> Kept {
        [Kept::Always, Kept::PastNetworkChange, Kept::UntilAwaited, Kept::No]
            .into_iter()
            .find(|kept| hold.0[*kept as usize].is_some())
            .expect("it holds")
    }

    /// What is left for the next loop.
    fn restarted(health: &Health, changes: u64) -> u64 {
        health.stopped();
        health.started(true, Network { changes, lost: false });
        left(health.hold())
    }

    /// Whether the loop pauses after an answer that took `took` to a request
    /// with that `poll`, `first` without a position.
    fn pauses(health: &Health, poll: Duration, first: bool, took: u64, moved: bool) -> bool {
        health.sent(poll, ANSWER_MARGIN, first);
        health.inner.lock().unwrap().sent.as_mut().unwrap().at -= Duration::from_millis(took);
        health.position(moved);
        health.answered();
        health.handled();
        health.pause().is_some()
    }

    #[test]
    fn answers_repeated_at_once_make_the_loop_that_brings_the_rooms_pause() {
        let health = alone();
        health.started(true, Network::default());
        let repeat = || pauses(&health, POLL, false, 20, false);
        // One is no rarity; from the second on each is followed by a pause.
        assert_eq!([repeat(), repeat(), repeat()], [false, true, true]);
        assert!(health.pause().unwrap() <= REPEAT_PAUSE);
        // It is no wait after a failure.
        assert!(health.hold().left().is_none());
        assert!(!health.holding());
        // Sent for something else, the next goes out at once; repeated again,
        // it is followed by a pause again.
        health.end_pause();
        assert_eq!(health.pause(), None);
        assert!(repeat());

        // An answer with news, one held until its time was over or for a
        // while, one asked for at once: none is followed by a pause, and the
        // next repeated one is a first one.
        for (poll, first, took, moved) in [
            (POLL, false, 20, true),
            (POLL, false, 30_000, false),
            (POLL, false, 1_500, false),
            (Duration::ZERO, false, 20, false),
            (POLL, true, 20, false),
        ] {
            assert!(!pauses(&health, poll, first, took, moved), "{poll:?} {first} {took} {moved}");
            assert_eq!([repeat(), repeat()], [false, true], "{poll:?} {first} {took} {moved}");
        }
        // However many come of those asked for at once: after a start, or
        // when the app comes back.
        for _ in 0..5 {
            assert!(!pauses(&health, Duration::ZERO, false, 20, false));
        }
        // A browser sends some so that were planned as long polls.
        for _ in 0..5 {
            health.sent(POLL, ANSWER_MARGIN, false);
            health.not_held();
            health.position(false);
            health.answered();
            assert_eq!(health.pause(), None);
        }

        // After a refusal or a failure the wait is that of the refusal, or of
        // the failure.
        for refused in [true, false] {
            assert_eq!([repeat(), repeat()], [false, true]);
            health.sent(POLL, ANSWER_MARGIN, false);
            if refused {
                health.refused(503, None);
            } else {
                health.failed(SyncFailure::Status(502), true);
            }
            assert_eq!(health.pause(), None);
            assert_eq!(left(health.hold()), 500);
            assert!(!repeat());
            assert!(!pauses(&health, POLL, false, 20, true));
        }
        // A loop that starts again does not go on with it.
        assert_eq!([repeat(), repeat()], [false, true]);
        assert_eq!(restarted(&health, 0), 0);
        assert_eq!(health.pause(), None);
    }

    #[test]
    fn only_the_loop_that_brings_the_rooms_pauses() {
        let other = Health::new(Arc::default(), false);
        other.started(true, Network::default());
        // A loop run for a few answers.
        let short = alone();
        short.started(false, Network::default());
        for health in [other, short] {
            for _ in 0..5 {
                assert!(!pauses(&health, POLL, false, 20, false));
            }
        }
    }

    #[test]
    fn a_request_is_waited_for_its_poll_and_a_margin() {
        let health = alone();
        assert_eq!(health.poll(POLL), POLL);
        assert_eq!(health.sent(POLL, ANSWER_MARGIN, false), POLL + ANSWER_MARGIN);
        assert_eq!(health.get().phase, SyncPhase::Waiting);
        assert_eq!(health.get().overdue(Instant::now()), None);
        let late = Instant::now() + POLL + ANSWER_MARGIN + Duration::from_secs(1);
        assert!(health.get().overdue(late).is_some());
    }

    #[test]
    fn what_got_no_answer_is_overdue_until_one_comes() {
        let health = alone();
        health.started(true, Network::default());
        health.sent(POLL, ANSWER_MARGIN, false);
        assert_eq!(held(health.failed(SyncFailure::NoAnswer, true)), 5_000);
        std::thread::sleep(Duration::from_millis(5));
        assert!(health.get().overdue(Instant::now()).is_some());
        // Sent again, to be answered at once, with more time than before.
        assert_eq!(health.poll(POLL), Duration::ZERO);
        assert_eq!(
            health.sent(Duration::ZERO, PROOF_MARGIN, false),
            PROOF_MARGIN + PROOF_MARGIN / 2
        );
        assert!(health.get().overdue(Instant::now()).is_some());
        assert_eq!(held(health.failed(SyncFailure::NoAnswer, true)), 15_000);
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        assert_eq!(held(health.failed(SyncFailure::NoAnswer, true)), 45_000);
        for _ in 0..3 {
            health.sent(Duration::ZERO, PROOF_MARGIN, false);
            assert_eq!(held(health.failed(SyncFailure::NoAnswer, true)), 60_000);
        }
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
        let health = alone();
        let mut waits = Vec::new();
        loop {
            health.sent(Duration::ZERO, PROOF_MARGIN, false);
            match health.failed(SyncFailure::Status(502), true) {
                AfterFailure::Again(hold) => waits.push(left(hold)),
                AfterFailure::End => break,
            }
        }
        assert_eq!(waits, [500, 1000]);
        // One that sending again cannot mend ends the loop at once.
        assert_eq!(health.failed(SyncFailure::Status(401), false), AfterFailure::End);
    }

    #[test]
    fn a_refused_request_is_sent_again_for_as_long_as_it_takes() {
        let health = alone();
        let mut waits = Vec::new();
        for _ in 0..20 {
            health.sent(Duration::ZERO, PROOF_MARGIN, false);
            waits.push(left(health.refused(429, None)));
        }
        assert_eq!(waits[..6], [500, 1_000, 2_000, 4_000, 8_000, 8_000]);
        assert_eq!(waits[17..], [30_000; 3]);
        assert_eq!(health.get().failure, Some(SyncFailure::Status(429)));
        assert!(health.get().refused.is_some());
        // The time asked for is kept to, and never none: up to ten minutes for
        // a limit, up to one for what a proxy says of a homeserver that is down.
        let hour = Some(Duration::from_secs(3_600));
        assert_eq!(left(health.refused(503, Some(Duration::from_secs(45)))), 45_000);
        assert_eq!(left(health.refused(503, hour)), 60_000);
        assert_eq!(left(health.refused(429, hour)), 600_000);
        // Nor sooner than without it.
        for asked in [Duration::ZERO, Duration::from_secs(1)] {
            assert_eq!(left(health.refused(429, Some(asked))), 30_000);
        }
        // The next is to be answered at once: no long poll hides that the
        // homeserver takes requests again.
        assert_eq!(health.poll(POLL), Duration::ZERO);
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        health.answered();
        assert_eq!(health.get().refused, None);
        health.sent(POLL, ANSWER_MARGIN, false);
        assert_eq!(left(health.refused(429, None)), 500);
        health.answered();
        assert_eq!(left(health.refused(429, Some(Duration::ZERO))), 500);
    }

    #[test]
    fn another_syncs_answer_ends_the_wait_once_until_an_answer() {
        let health = alone();
        let refused = || {
            health.sent(Duration::ZERO, PROOF_MARGIN, false);
            kept(health.refused(503, None))
        };
        assert_eq!([refused(), refused()], [Kept::No; 2]);
        health.woken();
        assert_eq!([refused(), refused()], [Kept::UntilAwaited; 2]);
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        let AfterFailure::Again(hold) = health.failed(SyncFailure::Status(500), true) else {
            panic!("the loop ends");
        };
        assert_eq!(kept(hold), Kept::UntilAwaited);
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        health.answered();
        assert_eq!(refused(), Kept::No);
    }

    #[test]
    fn one_sync_asks_for_both_while_both_are_refused() {
        let rooms_refused = Arc::default();
        let rooms = Health::new(Arc::clone(&rooms_refused), true);
        let other = Health::new(rooms_refused, false);
        for health in [&rooms, &other] {
            health.started(true, Network::default());
        }
        let refused = |health: &Health| {
            health.sent(Duration::ZERO, PROOF_MARGIN, false);
            health.refused(503, None)
        };
        // Refused by itself, it asks at the usual pace.
        assert_eq!(left(refused(&other)), 500);
        // The one that brings the rooms does so whatever happens to the other.
        assert_eq!([(); 5].map(|()| left(refused(&rooms))), [500, 1_000, 2_000, 4_000, 8_000]);
        // The other waits for its answer, and asks now and then.
        let hold = refused(&other);
        assert_eq!((left(hold), kept(hold)), (30_000, Kept::No));
        rooms.sent(Duration::ZERO, PROOF_MARGIN, false);
        rooms.answered();
        other.woken();
        assert!(other.hold().left().is_none());
        // Still refused, it asks at its own pace.
        let hold = refused(&other);
        assert_eq!((left(hold), kept(hold)), (2_000, Kept::UntilAwaited));
        // Until the first is refused again: its next answer ends the wait
        // once more.
        refused(&rooms);
        let hold = refused(&other);
        assert_eq!((left(hold), kept(hold)), (30_000, Kept::No));
        rooms.sent(Duration::ZERO, PROOF_MARGIN, false);
        rooms.answered();
        other.woken();
        assert!(other.hold().left().is_none());
        other.sent(Duration::ZERO, PROOF_MARGIN, false);
        other.answered();
        refused(&rooms);
        assert_eq!(left(refused(&other)), 30_000);
        // Nor does it wait for one that does not run, or fails otherwise.
        rooms.stopped();
        assert_eq!(left(refused(&other)), 1_000);
        refused(&rooms);
        rooms.failed(SyncFailure::Connection, true);
        assert_eq!(left(refused(&other)), 2_000);
    }

    #[test]
    fn a_first_request_the_homeserver_answered_is_not_under_way_anymore() {
        let after = |fail: &dyn Fn(&Health) -> u64| {
            let health = alone();
            health.started(true, Network::default());
            health.sent(POLL, PROOF_MARGIN, true);
            health.inner.lock().unwrap().sent.as_mut().unwrap().at -= Duration::from_secs(100);
            fail(&health)
        };
        for status in [429, 503] {
            assert_eq!(after(&|health| left(health.refused(status, None))), 500, "{status}");
        }
        let failed = SyncFailure::Status(500);
        assert_eq!(after(&|health| held(health.failed(failed, true))), 500);
        // Something in between gave up on it: it may be.
        for status in [502, 504, 524] {
            assert_eq!(after(&|health| left(health.refused(status, None))), 100_000, "{status}");
        }
        assert_eq!(after(&|health| held(health.failed(SyncFailure::Connection, true))), 100_000);
        // One that was never connected did not even begin.
        let never_sent = |health: &Health| {
            health.never_sent();
            held(health.failed(SyncFailure::Connection, true))
        };
        assert_eq!(after(&never_sent), 500);
    }

    #[test]
    fn a_first_request_cut_off_after_seconds_may_be_under_way() {
        let after = |ran: Duration, failure: SyncFailure| {
            let health = alone();
            health.started(true, Network::default());
            health.sent(POLL, PROOF_MARGIN, true);
            health.inner.lock().unwrap().sent.as_mut().unwrap().at -= ran;
            held(health.failed(failure, true))
        };
        let seconds = Duration::from_secs;
        for failure in [SyncFailure::Connection, SyncFailure::Status(502)] {
            assert_eq!(after(seconds(3), failure), 3_000, "{failure:?}");
            // A proxy that finds no homeserver says so at once.
            assert_eq!(after(Duration::from_millis(200), failure), 500, "{failure:?}");
        }
        // The device slept in between: no longer than any is waited for.
        assert_eq!(after(seconds(400), SyncFailure::NoAnswer), 240_000);
    }

    #[test]
    fn a_slow_homeserver_gets_more_time() {
        let health = alone();
        health.inner.lock().unwrap().latency = Duration::from_secs(12);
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
        let health = alone();
        health.sent(Duration::ZERO, PROOF_MARGIN, true);
        health.inner.lock().unwrap().sent.as_mut().unwrap().at -= Duration::from_secs(12);
        health.answered();
        health.handled();
        assert_eq!(health.sent(POLL, ANSWER_MARGIN, false), POLL + ANSWER_MARGIN);
    }

    #[test]
    fn a_homeserver_known_to_be_fast_is_not_waited_for_ever_longer() {
        let health = alone();
        health.inner.lock().unwrap().latency = Duration::from_millis(200);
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
        let health = alone();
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
        let health = alone();
        for _ in 0..2 {
            health.sent(POLL, ANSWER_MARGIN, false);
            let ago = Instant::now() - Duration::from_secs(20);
            health.inner.lock().unwrap().sent =
                Some(Sent { at: ago, poll: POLL, first: false, held: true });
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
        let health = alone();
        health.sent(POLL, ANSWER_MARGIN, false);
        health.answered();
        health.handled();
        health.inner.lock().unwrap().health.answered = Some(Instant::now() - POLL);
        assert_eq!(health.poll(POLL), Duration::ZERO);
    }

    #[test]
    fn a_request_without_a_position_is_waited_for_and_then_left_alone_as_long() {
        let health = alone();
        health.started(true, Network::default());
        assert_eq!(health.sent(POLL, PROOF_MARGIN, true), FIRST_ANSWER_WAIT);
        assert!(health.must_finish(false));
        let mut holds = Vec::new();
        for _ in 0..3 {
            health.sent(POLL, PROOF_MARGIN, true);
            health.inner.lock().unwrap().sent.as_mut().unwrap().at -= FIRST_ANSWER_WAIT;
            holds.push(held(health.failed(SyncFailure::NoAnswer, true)));
        }
        assert_eq!(holds, [240_000; 3]);
        // Also by the loop that runs next.
        assert_eq!(restarted(&health, 0), 240_000);
        assert_eq!(kept(health.hold()), Kept::PastNetworkChange);
        health.answered();
        assert_eq!(restarted(&health, 0), 0);
        // One given up because the loop ended is no less under way.
        health.sent(POLL, PROOF_MARGIN, true);
        health.inner.lock().unwrap().sent.as_mut().unwrap().at -= Duration::from_secs(20);
        assert_eq!(restarted(&health, 0), 20_000);
    }

    #[test]
    fn a_first_answer_is_not_overdue_while_the_homeserver_may_wait_with_it() {
        let overdue = |poll: Duration, after: Duration| {
            let health = alone();
            health.started(true, Network::default());
            health.sent(poll, PROOF_MARGIN, true);
            health.get().overdue(Instant::now() + after).is_some()
        };
        let past = FIRST_ANSWER_DUE + Duration::from_secs(1);
        assert!(overdue(Duration::ZERO, past));
        assert!(!overdue(POLL, POLL));
        assert!(overdue(POLL, POLL + past));
    }

    #[test]
    fn a_first_request_that_fails_soon_is_not_put_off_for_long() {
        let health = alone();
        health.started(true, Network::default());
        let mut holds = Vec::new();
        for _ in 0..6 {
            health.sent(POLL, PROOF_MARGIN, true);
            health.inner.lock().unwrap().sent.as_mut().unwrap().at -= Duration::from_secs(10);
            holds.push(left(health.refused(504, None)));
        }
        assert_eq!(holds, [10_000, 20_000, 40_000, 80_000, 120_000, 120_000]);
    }

    #[test]
    fn a_network_that_went_and_came_back_changed_once() {
        let health = alone();
        health.started(true, Network::default());
        // What is waited for once a request that ran for 100 seconds is given
        // up for a change.
        let ran = |changes, lost| {
            health.sent(POLL, PROOF_MARGIN, true);
            health.inner.lock().unwrap().sent.as_mut().unwrap().at -= Duration::from_secs(100);
            health.left(Event::NetworkChanged, Network { changes, lost });
            left(health.hold())
        };
        assert_eq!(ran(1, true), 15_000);
        // The device slept, and is still without a network.
        assert_eq!(ran(2, true), 100_000);
        assert_eq!(ran(3, false), 15_000);
        // That was the one change: the homeserver may be at work on the next.
        assert_eq!(ran(4, true), 100_000);
        assert_eq!(ran(5, false), 100_000);

        // Back before anything was sent again.
        health.answered();
        assert_eq!(ran(6, true), 15_000);
        health.left(Event::NetworkChanged, Network { changes: 7, lost: false });
        assert_eq!(left(health.hold()), 15_000);
        assert_eq!(ran(8, false), 100_000);
    }

    #[test]
    fn a_change_of_the_network_ends_the_wait_for_what_it_cut_off() {
        let after = |health: &Health, event, changes| {
            health.left(event, Network { changes, lost: false });
            left(health.hold())
        };
        // Under way without a position: asked again soon, not at once.
        for (ran, waits) in [(5, 5_000), (100, 15_000)] {
            let health = alone();
            health.started(true, Network::default());
            health.sent(POLL, PROOF_MARGIN, true);
            health.inner.lock().unwrap().sent.as_mut().unwrap().at -= Duration::from_secs(ran);
            assert!(health.must_finish(false));
            assert!(!health.must_finish(true));
            assert_eq!(after(&health, Event::NetworkChanged, 1), waits);
        }
        // Given up before the change.
        let health = alone();
        health.started(true, Network::default());
        health.sent(POLL, PROOF_MARGIN, true);
        health.inner.lock().unwrap().sent.as_mut().unwrap().at -= FIRST_ANSWER_WAIT;
        assert_eq!(held(health.failed(SyncFailure::NoAnswer, true)), 240_000);
        assert_eq!(after(&health, Event::Attended, 0), 240_000);
        assert_eq!(after(&health, Event::NetworkChanged, 1), 15_000);
        // Once: the homeserver may be at work on both, and is not asked a
        // third time at the next change.
        health.sent(POLL, PROOF_MARGIN, true);
        health.inner.lock().unwrap().sent.as_mut().unwrap().at -= Duration::from_secs(100);
        assert_eq!(after(&health, Event::NetworkChanged, 2), 100_000);
        assert_eq!(after(&health, Event::NetworkChanged, 3), 100_000);
        assert_eq!(restarted(&health, 4), 100_000);
        // Until it answered.
        health.sent(POLL, PROOF_MARGIN, true);
        health.answered();
        health.sent(POLL, PROOF_MARGIN, true);
        health.inner.lock().unwrap().sent.as_mut().unwrap().at -= Duration::from_secs(100);
        assert_eq!(after(&health, Event::NetworkChanged, 5), 15_000);
        // With a position: at once.
        for event in [Event::NetworkChanged, Event::Attended] {
            let health = alone();
            health.started(true, Network::default());
            health.sent(Duration::ZERO, PROOF_MARGIN, false);
            assert_eq!(held(health.failed(SyncFailure::NoAnswer, true)), 5_000);
            assert!(health.holding());
            assert_eq!(after(&health, Event::NewConnection, 0), 5_000);
            assert_eq!(after(&health, event, 0), 0);
        }
        // Not what the homeserver asked for.
        health.refused(429, Some(Duration::from_secs(30)));
        assert_eq!(after(&health, Event::NetworkChanged, 2), 30_000);
    }

    #[test]
    fn a_time_asked_for_lasts_beyond_the_loop_and_lends_nothing_its_strictness() {
        let health = alone();
        health.started(true, Network::default());
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        assert_eq!(left(health.refused(429, Some(Duration::from_secs(45)))), 45_000);
        // Another sync failed: both are stopped, and started again.
        assert_eq!(restarted(&health, 0), 45_000);
        assert_eq!(restarted(&health, 1), 45_000);
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        health.answered();
        assert_eq!(restarted(&health, 1), 0);
        // As long as any other request waits, where it is a limit.
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        assert_eq!(left(health.refused(429, Some(Duration::from_secs(300)))), 300_000);
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        assert_eq!(left(health.refused(503, Some(Duration::from_secs(300)))), 60_000);
        health.answered();
        // Asked for less than the back-off: the rest of that ends as ever.
        for _ in 0..4 {
            health.sent(Duration::ZERO, PROOF_MARGIN, false);
            health.refused(503, None);
        }
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        assert_eq!(left(health.refused(503, Some(Duration::from_secs(3)))), 8_000);
        assert!(health.hold().ends_with_an_answer());
        health.woken();
        assert_eq!(left(health.hold()), 3_000);
        assert!(!health.hold().ends_with_an_answer());
    }

    #[test]
    fn a_change_of_the_network_while_no_loop_ran_counts_for_the_next() {
        let health = alone();
        health.started(true, Network::default());
        health.sent(Duration::ZERO, PROOF_MARGIN, false);
        health.failed(SyncFailure::NoAnswer, true);
        assert_eq!(restarted(&health, 0), 5_000);
        assert_eq!(restarted(&health, 1), 0);
    }
}
