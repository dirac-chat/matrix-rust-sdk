// Changed for Dirac: see the history of the `dirac` branch of
// dirac-chat/matrix-rust-sdk.
//! Changed for Dirac: whether an upload gets on.
//!
//! How long a file takes depends on the network, and nobody knows that before.
//! So an upload ends when nothing of it moves for a while, and not after a
//! time in all: over a slow link that would end every file that is large
//! enough, each time anew, and what waits behind it would never go.
//!
//! What moves is what the transport takes of the body. It takes a little more
//! than the network does, as much as the system and the connection hold, so
//! that the last bytes may be under way for a while once the transport has
//! them all. [`ANSWER_WAIT`] covers that too.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use ruma::time::Instant;
use tokio::sync::Notify;

/// How long nothing may be taken of the body. A satellite's link, or a train's,
/// is often gone for a minute and goes on where it was.
pub(super) const STILL: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 120 });

/// How long the homeserver may take to answer once the transport took
/// everything: it stores the file, and may look through it, before it does.
pub(super) const ANSWER_WAIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 5 * 60 });

/// How long nothing may be taken at least once the device's network changed.
/// The connection is mostly gone with the old one, but not always.
const AFTER_CHANGE: Duration =
    if cfg!(test) { Duration::from_millis(300) } else { Duration::from_secs(15) };

/// What is known of one send of an upload.
#[derive(Clone, Debug)]
pub(super) struct Movement(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    state: Mutex<State>,
    network_changed: Notify,
}

#[derive(Debug)]
struct State {
    started: Instant,
    /// When something was last taken of the body.
    last: Instant,
    /// Whether all of it was.
    all: bool,
    /// When the device's network changed, until the upload was seen to go on
    /// all the same.
    network_changed: Option<Instant>,
}

impl State {
    /// When the upload ends, if nothing moves by then.
    fn ends(&self) -> Instant {
        let ends = self.last + if self.all { ANSWER_WAIT } else { STILL };
        let Some(changed) = self.network_changed else { return ends };
        // The connection may go on once the network does. Not waited for
        // longer than it takes to get as far again.
        let so_far = self.last.saturating_duration_since(self.started);
        ends.min(self.last.max(changed) + so_far.clamp(AFTER_CHANGE, STILL))
    }
}

impl Movement {
    pub(super) fn new() -> Self {
        let now = Instant::now();
        let state = State { started: now, last: now, all: false, network_changed: None };
        Self(Arc::new(Inner { state: Mutex::new(state), network_changed: Notify::new() }))
    }

    /// The transport took something of the body, or `all` that was left.
    pub(super) fn taken(&self, all: bool) {
        let mut state = self.0.state.lock().unwrap();
        state.last = Instant::now();
        // What it takes right after the change may only fill what holds it.
        if state.network_changed.is_some_and(|changed| state.last >= changed + AFTER_CHANGE) {
            state.network_changed = None;
        }
        state.all |= all;
    }

    /// The device slept, or its network changed.
    #[cfg_attr(target_family = "wasm", allow(dead_code))]
    pub(super) fn network_changed(&self) {
        self.0.state.lock().unwrap().network_changed = Some(Instant::now());
        self.0.network_changed.notify_one();
    }

    /// Waits until nothing moved for too long.
    pub(super) async fn stopped(&self) {
        loop {
            let ends = self.0.state.lock().unwrap().ends();
            let left = ends.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            tokio::select! {
                () = matrix_sdk_common::sleep::sleep(left) => {}
                () = self.0.network_changed.notified() => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ruma::time::Instant;

    use super::{AFTER_CHANGE, ANSWER_WAIT, STILL, State};

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn test_an_upload_ends_when_nothing_moves() {
        let started = Instant::now();
        // However long it took until then.
        let last = started + 1000 * SECOND;
        let mut state = State { started, last, all: false, network_changed: None };
        assert_eq!(state.ends(), last + STILL);
        state.all = true;
        assert_eq!(state.ends(), last + ANSWER_WAIT);
    }

    #[test]
    fn test_a_changed_network_ends_an_upload_sooner_the_less_of_it_went() {
        let started = Instant::now();
        let ends = |went: Duration, all| {
            let last = started + went;
            let changed = last + AFTER_CHANGE;
            State { started, last, all, network_changed: Some(changed) }.ends() - changed
        };
        assert_eq!(ends(Duration::ZERO, false), AFTER_CHANGE);
        assert_eq!(ends(AFTER_CHANGE * 2, false), AFTER_CHANGE * 2);
        // Never later than without the change.
        assert_eq!(ends(1000 * SECOND, false), STILL - AFTER_CHANGE);
        assert_eq!(ends(1000 * SECOND, true), STILL);
    }
}
