// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//! Added for Dirac: what a room key goes by after this client was away.
//!
//! A member list stays complete while there is no connection, but whoever was
//! removed meanwhile is still on it until the sync tells. [`Client::was_away`]
//! says that such a time is over or has begun; until the sync told of a room
//! since, no key of it is made or used by a list from before. A start needs
//! none of this: no list stored by an earlier run is taken as complete.
//!
//! The same goes for the members' devices while the sync that tells of them
//! fails: a device that signed in meanwhile is not known, and nothing says so.
//! Before a key is made or used, the devices of the room's members are then
//! asked for ([`DeviceNews`]).

use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use matrix_sdk_base::RoomInfo;
use matrix_sdk_common::timeout::timeout;
use ruma::{
    OwnedRoomId, OwnedUserId, RoomId, UInt, api::client::sync::sync_events::msc4186 as http,
    time::Instant,
};
use tokio::sync::watch;

use super::Client;
use crate::Room;

/// How long a message waits for the sync to tell of its room, before the
/// room's member list is asked for instead.
const NEWS_WAIT: Duration = Duration::from_secs(3);

/// Since when the sync has not told of the rooms (see [`RoomInfo`]'s
/// `encryption_moment`), if it has not of all, and of which it has.
#[derive(Debug)]
pub(crate) struct Absence {
    since: Option<u64>,
    told: HashSet<OwnedRoomId>,
    news_wait: Duration,
}

impl Default for Absence {
    fn default() -> Self {
        Self { since: None, told: HashSet::new(), news_wait: NEWS_WAIT }
    }
}

impl Absence {
    /// Since when nothing is known of this room, if so.
    fn of(&self, room_id: &RoomId) -> Option<u64> {
        self.since.filter(|_| !self.told.contains(room_id))
    }
}

/// While the sync that tells of other users' devices fails: how long an answer
/// about a user's devices is gone by, and how long it takes at least from one
/// request about users asked about before to the next, for the whole account.
const ASKED_AGAIN_AFTER: Duration = Duration::from_secs(60);

/// How long a message waits at most for such a request, if it would go without
/// it otherwise.
pub(crate) const UNTOLD_WAIT: Duration = Duration::from_secs(5);

/// How long after the pause for them the failures in a row are forgotten.
const PAUSES_FORGOTTEN_AFTER: Duration = Duration::from_secs(10 * 60);

/// With less of it left, a request that failed is not sent again.
pub(crate) const UNTOLD_TIME: Duration = Duration::from_secs(1);

/// Whether the sync that tells of other users' devices fails since its last
/// answer, and who was asked about since then.
#[derive(Debug, Default)]
pub(crate) struct DeviceNews {
    /// Which failing this is, counted from one.
    failing: u64,
    fails: bool,
    /// When each user was last asked about.
    asked: HashMap<OwnedUserId, Instant>,
    /// The rooms all of whose members were, by the oldest of the answers.
    rooms: HashMap<OwnedRoomId, Instant>,
    /// When users were last asked about again. This and what follows also
    /// stands when the sync answers.
    again: Option<Instant>,
    /// After a message that waited for one in vain: the next goes on without.
    pause: Pause,
    /// After one that failed before there was a message: only what else comes
    /// before a message goes on without.
    pause_ahead: Pause,
    /// The questions the homeserver has neither answered nor failed over yet,
    /// also those nobody waits for any more.
    under_way: Vec<UnderWay>,
}

#[derive(Debug)]
struct UnderWay {
    users: HashSet<OwnedUserId>,
    /// Closed at its end.
    end: watch::Receiver<()>,
    /// Whether a message waited for it in vain: no other does.
    late: bool,
}

impl UnderWay {
    fn is_over(&self) -> bool {
        self.end.has_changed().is_err()
    }
}

/// While no such request is made, longer each time.
#[derive(Debug, Default)]
struct Pause {
    /// How many failed in a row or were not waited for.
    failed: u32,
    until: Option<Instant>,
}

impl Pause {
    fn is_over(&self, now: Instant) -> bool {
        self.until.is_none_or(|until| now >= until)
    }

    fn begin(&mut self, now: Instant) {
        if !self.is_over(now) {
            return;
        }
        if self.until.is_some_and(|until| now - until >= PAUSES_FORGOTTEN_AFTER) {
            self.failed = 0;
        }
        let pause = UNTOLD_WAIT.saturating_mul(1 << self.failed.min(4)).min(ASKED_AGAIN_AFTER);
        self.failed += 1;
        self.until = Some(now + pause);
    }
}

impl DeviceNews {
    fn may_ask(&self, waits: Waits, now: Instant) -> bool {
        self.fails
            && self.pause.is_over(now)
            && (matches!(waits, Waits::Message(_)) || self.pause_ahead.is_over(now))
    }

    fn may_ask_again(&self, waits: Waits, now: Instant) -> bool {
        self.may_ask(waits, now) && self.again.is_none_or(|at| is_old(at, now))
    }
}

/// Who waits for the news of the members' devices.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Waits {
    /// A message, since then.
    Message(Instant),
    /// What is done before there is one.
    Ahead,
}

impl Waits {
    /// Until when at most, for news that is not needed: a message waits no
    /// longer in all, whatever else it waited for.
    pub(crate) fn until(self) -> Instant {
        match self {
            Self::Message(since) => since + UNTOLD_WAIT,
            Self::Ahead => Instant::now() + UNTOLD_WAIT,
        }
    }
}

fn is_old(asked: Instant, now: Instant) -> bool {
    now.saturating_duration_since(asked) >= ASKED_AGAIN_AFTER
}

/// See `Room::members_untold()`.
#[derive(Debug, Default)]
pub(crate) struct Untold {
    failing: u64,
    /// Whether some of them were asked about before.
    pub(crate) again: bool,
    pub(crate) users: HashSet<OwnedUserId>,
}

/// What a sliding sync request asks for, for what its answer tells of.
pub(crate) struct Asked {
    at: u64,
    /// Whether changes of other users' devices.
    devices: bool,
    /// The end of the range of each list that leaves no room out.
    ends: HashMap<String, Option<UInt>>,
    subscribed: Vec<OwnedRoomId>,
}

impl Asked {
    pub(crate) fn new(request: &http::Request) -> Self {
        let ends = request
            .lists
            .iter()
            .filter(|(_, list)| list.filters.as_ref().is_none_or(leaves_none_out))
            .map(|(name, list)| (name.clone(), list.ranges.iter().map(|(_, end)| *end).max()));
        Self {
            at: RoomInfo::encryption_moment(),
            devices: request.extensions.e2ee.enabled,
            ends: ends.collect(),
            subscribed: request.room_subscriptions.keys().cloned().collect(),
        }
    }

    /// Whether every room is in the range of one of the lists: another may be
    /// for a few of them only.
    fn all_rooms(&self, answer: &HashMap<String, UInt>) -> bool {
        self.ends.iter().any(|(name, end)| {
            answer.get(name).is_some_and(|count| {
                *count == UInt::MIN || end.is_some_and(|end| *count <= end + UInt::from(1u32))
            })
        })
    }
}

/// Whether a list with these filters has every room.
fn leaves_none_out(filters: &http::request::ListFilters) -> bool {
    filters.is_dm.is_none()
        && filters.is_encrypted.is_none()
        && filters.is_invite.is_none()
        && filters.room_types.is_empty()
        && filters.not_room_types.is_empty()
}

/// The rooms and the lists' counts of a sliding sync answer.
pub(crate) struct Told {
    counts: HashMap<String, UInt>,
    rooms: Vec<OwnedRoomId>,
}

impl Told {
    pub(crate) fn new(response: &http::Response) -> Self {
        let counts = response.lists.iter().map(|(name, list)| (name.clone(), list.count));
        Self { counts: counts.collect(), rooms: response.rooms.keys().cloned().collect() }
    }
}

impl Client {
    /// Added for Dirac: to be called when this client has lost touch with the
    /// homeserver or slept: until the sync has told of an encrypted room
    /// since, a message there waits a moment for it, and then asks for the
    /// room's member list, before a room key is made or used.
    pub fn was_away(&self) {
        self.inner.absence.send_modify(|absence| {
            absence.since = Some(RoomInfo::encryption_moment());
            absence.told.clear();
        });
    }

    /// How long to wait for the sync to tell of a room after an absence.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_news_wait_for_testing(&self, news_wait: Duration) {
        self.inner.absence.send_modify(|absence| absence.news_wait = news_wait);
    }

    /// A sliding sync that tells of other users' devices failed.
    pub(crate) fn device_news_fail(&self) {
        let mut news = self.inner.device_news.lock().unwrap();
        if !news.fails {
            news.fails = true;
            news.failing += 1;
        }
    }

    /// Added for Dirac, for tests: as if `time` had passed since what was asked
    /// about other users' devices while the sync that tells of them fails.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn age_device_news(&self, time: Duration) {
        let mut news = self.inner.device_news.lock().unwrap();
        let DeviceNews { asked, rooms, again, pause, pause_ahead, .. } = &mut *news;
        let pauses = pause.until.iter_mut().chain(&mut pause_ahead.until);
        let times = asked.values_mut().chain(rooms.values_mut()).chain(again).chain(pauses);
        times.for_each(|at| *at -= time);
    }

    /// A message did not go out over the network. When it is sent again it is
    /// not the next one: it may ask about the devices again.
    pub(crate) fn message_not_out(&self) {
        self.inner.device_news.lock().unwrap().pause.until = None;
    }

    /// The answer to a sliding sync request has been handled.
    pub(crate) fn sync_told(&self, asked: Asked, told: Told) {
        if asked.devices {
            let mut news = self.inner.device_news.lock().unwrap();
            news.fails = false;
            news.asked.clear();
            news.rooms.clear();
        }
        self.inner.absence.send_if_modified(|absence| {
            if absence.since.is_none_or(|since| asked.at < since) {
                return false;
            }
            if asked.all_rooms(&told.counts) {
                absence.since = None;
                absence.told.clear();
            } else {
                absence.told.extend(asked.subscribed.into_iter().chain(told.rooms));
            }
            true
        });
    }
}

impl Room {
    /// Added for Dirac: whether a device that a member signed in with may be
    /// unknown because the sync that tells of it fails, and may be asked for
    /// now.
    pub(crate) fn devices_untold(&self, waits: Waits) -> bool {
        let news = self.client.inner.device_news.lock().unwrap();
        let now = Instant::now();
        match news.rooms.get(self.room_id()) {
            Some(asked) => is_old(*asked, now) && news.may_ask_again(waits, now),
            None => news.may_ask(waits, now),
        }
    }

    /// Added for Dirac: what tells of the end of a question under way about one
    /// of these members, if there is one whose answer is needed: they are not
    /// asked about a second time meanwhile. Not of one that a message waited
    /// for in vain.
    pub(crate) fn members_under_way(&self, members: &[OwnedUserId]) -> Option<watch::Receiver<()>> {
        let mut news = self.client.inner.device_news.lock().unwrap();
        news.under_way.retain(|question| !question.is_over());
        let now = Instant::now();
        let needed = |user: &&OwnedUserId| news.asked.get(*user).is_none_or(|at| is_old(*at, now));
        let needed: Vec<_> = members.iter().filter(needed).collect();
        let about = |question: &&UnderWay| {
            !question.late && needed.iter().any(|user| question.users.contains(*user))
        };
        news.under_way.iter().find(about).map(|question| question.end.clone())
    }

    /// Added for Dirac: whom to ask about before a message of these members'
    /// room, because the sync that tells of their devices fails: those nobody
    /// asked about since, and if one of them was asked about too long ago,
    /// everyone who was, with one request for all rooms.
    pub(crate) fn members_untold(&self, members: &[OwnedUserId], waits: Waits) -> Untold {
        let news = self.client.inner.device_news.lock().unwrap();
        let now = Instant::now();
        if !news.may_ask(waits, now) {
            return Untold::default();
        }
        let old = |user: &OwnedUserId| news.asked.get(user).is_some_and(|at| is_old(*at, now));
        let again = news.may_ask_again(waits, now) && members.iter().any(old);
        let mut users: HashSet<_> =
            members.iter().filter(|user| !news.asked.contains_key(*user)).cloned().collect();
        if again {
            users.extend(news.asked.keys().filter(|user| old(user)).cloned());
        }
        let under_way = news.under_way.iter().filter(|question| !question.is_over());
        let under_way: Vec<_> = under_way.collect();
        users.retain(|user| !under_way.iter().any(|question| question.users.contains(user)));
        Untold { failing: news.failing, again, users }
    }

    /// Added for Dirac: the users of `untold` were asked about, if there are
    /// any, for a message to the members of this room.
    pub(crate) fn members_asked(&self, untold: &Untold, members: &[OwnedUserId]) {
        let mut news = self.client.inner.device_news.lock().unwrap();
        if !untold.users.is_empty() {
            (news.pause, news.pause_ahead) = Default::default();
        }
        if !news.fails || news.failing != untold.failing {
            return;
        }
        let now = Instant::now();
        news.asked.extend(untold.users.iter().map(|user| (user.clone(), now)));
        let asked = members.iter().map(|user| news.asked.get(user).copied());
        if let Some(oldest) = asked.min().flatten() {
            news.rooms.insert(self.room_id().to_owned(), oldest);
        }
    }

    /// Added for Dirac: they could not be asked about in time, by this
    /// question or by the one it waited for.
    pub(crate) fn members_not_asked(&self, waits: Waits) {
        let mut news = self.client.inner.device_news.lock().unwrap();
        let now = Instant::now();
        match waits {
            Waits::Message(_) => {
                news.pause.begin(now);
                news.under_way.iter_mut().for_each(|question| question.late = true);
            }
            Waits::Ahead => news.pause_ahead.begin(now),
        }
    }

    /// Added for Dirac: the question about the users of `untold` goes out, and
    /// is under way until what this returns is dropped.
    pub(crate) fn members_being_asked(&self, untold: &Untold) -> watch::Sender<()> {
        let mut news = self.client.inner.device_news.lock().unwrap();
        if untold.again {
            news.again = Some(Instant::now());
        }
        news.under_way.retain(|question| !question.is_over());
        let (question, end) = watch::channel(());
        news.under_way.push(UnderWay { users: untold.users.clone(), end, late: false });
        question
    }

    /// Since when the members stored may lack who left, if so.
    fn untold_since(&self, absence: &Absence) -> Option<u64> {
        absence.of(self.room_id()).filter(|since| !self.members_list_asked_since(*since))
    }

    /// Added for Dirac: whether the members stored lack nobody's leave that
    /// this client could know of: they can be gone by for something that began
    /// at `since` (`Room::members_usable_since()`), and the sync told of the
    /// room, or the list was asked for, since the last absence.
    pub fn members_known_since(&self, since: u64) -> bool {
        self.members_usable_since(since)
            && self.untold_since(&self.client.inner.absence.borrow()).is_none()
    }

    /// Added for Dirac: waits a moment, after an absence of this client
    /// ([`Client::was_away`]), for the sync to tell of the room. False where
    /// it did not and the members stored cannot be gone by.
    pub async fn told_after_absence(&self) -> bool {
        let mut absence = self.client.inner.absence.subscribe();
        let news_wait = absence.borrow().news_wait;
        let told = absence.wait_for(|absence| self.untold_since(absence).is_none());
        timeout(told, news_wait).await.is_ok()
    }

    /// Added for Dirac: waits until the member list stored can be gone by
    /// after an absence of this client ([`Client::was_away`]): the sync told
    /// of the room since, or else the list was asked for since. Does nothing
    /// where the list is not complete: it is asked for anyway.
    pub(crate) async fn catch_up_after_absence(&self) -> crate::Result<()> {
        if !self.are_members_synced() || self.told_after_absence().await {
            return Ok(());
        }
        tracing::info!(room_id = ?self.room_id(), "The sync does not answer, asking for the members");
        // The second for a first one that went with a request from before.
        for _ in 0..2 {
            let since = self.untold_since(&self.client.inner.absence.borrow());
            let Some(since) = since else { return Ok(()) };
            self.load_members_again(since).await?;
        }
        if self.untold_since(&self.client.inner.absence.borrow()).is_some() {
            return Err(crate::Error::RoomKeyRecipientsUnsettled);
        }
        Ok(())
    }
}
