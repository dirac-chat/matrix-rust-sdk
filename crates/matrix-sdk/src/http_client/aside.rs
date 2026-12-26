// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//! Changed for Dirac: a message that waits does not wait for a connection that
//! died.
//!
//! A connection can die with no word of it: the device changed networks, or
//! something on the way forgot it. What is sent on it waits until a ping on it
//! went unanswered for long enough, some twenty seconds, which is not shorter
//! so that a slow link or a busy homeserver does not lose every request to an
//! answer a few seconds late.
//!
//! While a message is being sent, what it needs ([`needed`]) is not left there
//! for so long. Once nothing at all was heard from the homeserver for
//! [`SILENCE`], or longer where answers usually take long, those requests are sent once more over connections of their
//! own, beside the first ones, and what is served first is taken. A refusal of
//! the second counts only once the first is lost, which may still be served.
//! What the message needs after that goes over the new connections alone.
//!
//! That is done once for a message: a homeserver that is only slow gets each of
//! its requests under way twice at the most, and takes the second for the first
//! (it reads, or has the same transaction ID). What it would not, or what costs
//! it much ([`goes_once`]), goes once more only when the old connection is known
//! to be dead. As soon as something is heard
//! without them the new ones are left; and if that is the answer to what was
//! sent before them, no connection was dead, and for a while a silence is taken
//! for slowness ([`SLOW_FOR`]).
//!
//! The syncs, and everything else, stay where they are.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::Method;
use matrix_sdk_common::timeout::timeout;
use ruma::time::Instant;
use tokio::sync::watch;
use tracing::debug;

use super::{Clients, HttpClient};
use crate::config::RequestConfig;
/// How long nothing may come from the homeserver before what a message needs
/// goes over new connections.
const SILENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 3 });

/// Where answers usually take long, over a far or narrow network, it is this
/// many times that, up to the longest: a second set of requests would only be
/// in the way of the first.
const USUAL_TIMES: u32 = 4;
const SILENCE_AT_MOST: Duration = Duration::from_secs(15);

/// For how long a homeserver that answered after such a silence is taken to be
/// slow.
const SLOW_FOR: Duration = Duration::from_secs(60);

/// How much later than over new connections the answer to a question may come
/// over the old ones before those count as dead ([`HttpClient::is_dead`]).
const LATER: Duration = Duration::from_secs(2);

/// How long an answer over new connections is waited for there.
const ANSWERS_WITHIN: Duration = Duration::from_secs(10);

/// Whether a request is one that a message waits for: whether its room is
/// encrypted (of a new room, all of its state), its members, their devices and the keys of those, the room's key,
/// and the message, reaction or deletion itself.
pub(super) fn needed(method: &Method, path: &str) -> bool {
    match *method {
        Method::GET => {
            path.contains("/state/m.room.encryption")
                || path.ends_with("/state")
                || path.ends_with("/members")
        }
        Method::POST => path.ends_with("/keys/query") || path.ends_with("/keys/claim"),
        Method::PUT => ["/send/", "/redact/", "/sendToDevice/"].iter().any(|p| path.contains(p)),
        _ => false,
    }
}

/// Whether it must not go twice for a mere silence: a claim takes another key of
/// each device each time, a homeserver may write a redaction twice (Continuwuity
/// does not look at its transaction ID), and one that is costly is worked on to
/// its end ([`RequestConfig::costly`]).
fn goes_once(path: &str, config: &RequestConfig) -> bool {
    path.ends_with("/keys/claim") || path.contains("/redact/") || config.costly
}

/// The messages being sent, and the connections of their own.
#[derive(Debug, Default)]
pub(super) struct Aside {
    state: Mutex<State>,
    /// Told when a message begins.
    began: watch::Sender<u64>,
    /// Whether the homeserver speaks HTTP/2, where one connection carries all.
    pub(super) one_connection: AtomicBool,
}

#[derive(Debug, Default)]
struct State {
    /// Those being sent, and whether what they need was sent once more.
    messages: HashMap<u64, bool>,
    others: Option<Others>,
    /// When something was last answered over such connections.
    heard: Option<Instant>,
    /// How many there were.
    made: u64,
    slow_until: Option<Instant>,
    /// How long an answer took lately.
    usual: Duration,
}

/// The connections of their own that what a message needs goes over now.
#[derive(Clone, Debug)]
pub(super) struct Others {
    pub(super) clients: Clients,
    /// Counts them.
    pub(super) number: u64,
    since: Instant,
}

impl Aside {
    /// The connections to use now, if the old ones are silent.
    pub(super) fn others(&self) -> Option<Others> {
        self.state.lock().unwrap().others.clone()
    }

    /// What a message needs goes over `clients` from now on, rather than over
    /// those with the number `silent`; or over those it already does.
    fn begin(&self, clients: Clients, silent: Option<u64>) -> Others {
        let mut state = self.state.lock().unwrap();
        match &state.others {
            Some(others) if Some(others.number) != silent => others.clone(),
            _ => {
                state.made += 1;
                let others = Others { clients, number: state.made, since: Instant::now() };
                state.others.insert(others).clone()
            }
        }
    }

    /// How long nothing may come before that is a silence.
    fn silence(&self) -> Duration {
        let usual = self.state.lock().unwrap().usual;
        (usual * USUAL_TIMES).clamp(SILENCE, SILENCE_AT_MOST)
    }

    /// An answer to a request to `path` took `took`, where it was sent first: not
    /// the silence before a second one. Nor what is held on purpose, takes as
    /// long as a file does, or costs the homeserver much
    /// (`RequestConfig::costly`).
    pub(super) fn took(&self, path: &str, took: Duration) {
        if !path.ends_with("/sync") && !path.contains("/media/") {
            let mut state = self.state.lock().unwrap();
            state.usual = (state.usual + took) / 2;
        }
    }

    /// What was sent at `sent` was answered over the old connections, or over
    /// those that took their place.
    pub(super) fn heard(&self, sent: Instant) {
        let left = self.state.lock().unwrap().others.take();
        if left.is_some_and(|others| sent < others.since) {
            self.slow();
        }
    }

    /// Something was answered over the connections with the number `number`.
    pub(super) fn others_heard(&self, number: u64) {
        let mut state = self.state.lock().unwrap();
        state.heard = Some(Instant::now());
        let left = state.others.take_if(|others| others.number > number);
        drop(state);
        if left.is_some() {
            self.slow();
        }
    }

    /// The old connections were replaced.
    pub(super) fn renewed(&self) {
        let mut state = self.state.lock().unwrap();
        state.others = None;
        state.slow_until = None;
        state.usual = Duration::ZERO;
    }

    /// The homeserver is slow, the old connections are not dead.
    fn slow(&self) {
        self.state.lock().unwrap().slow_until = Some(Instant::now() + SLOW_FOR);
    }

    /// Whether what the messages being sent need may be sent once more, which
    /// is then done for all of them.
    fn may_begin(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.slow_until.is_some_and(|until| until > Instant::now())
            || !state.messages.values().any(|sent_again| !sent_again)
        {
            return false;
        }
        state.messages.values_mut().for_each(|sent_again| *sent_again = true);
        true
    }
}

/// Held while a message is being sent ([`HttpClient::message_waits`]).
#[derive(Debug)]
pub(crate) struct MessageWaits {
    aside: Arc<Aside>,
    number: u64,
}

impl Drop for MessageWaits {
    fn drop(&mut self) {
        self.aside.state.lock().unwrap().messages.remove(&self.number);
    }
}

impl HttpClient {
    /// A message is being sent, for as long as what this gives is held.
    pub(crate) fn message_waits(&self) -> MessageWaits {
        let aside = self.aside.clone();
        let mut number = 0;
        aside.began.send_modify(|began| {
            *began += 1;
            number = *began;
            aside.state.lock().unwrap().messages.insert(number, false);
        });
        MessageWaits { aside, number }
    }

    /// Waits until `request`, sent at `sent` with `client` and needed for a
    /// message, is to be sent once more, and gives the connections it is to go
    /// over. `over`: the number of those it went over, if they are not the old
    /// ones. May never end.
    pub(super) async fn sent_again_over(
        &self,
        request: &http::Request<Bytes>,
        config: &RequestConfig,
        client: &reqwest::Client,
        sent: Instant,
        over: Option<u64>,
    ) -> Others {
        let mut began = self.aside.began.subscribe();
        // Only where what it went over is dead.
        let once = goes_once(request.uri().path(), config);
        loop {
            began.borrow_and_update();
            let mut silent = self.connections.silent_for().min(sent.elapsed());
            if over.is_some() {
                let heard = self.aside.state.lock().unwrap().heard;
                silent = silent.min(heard.map_or(silent, |heard| heard.elapsed()));
            }
            if let Some(left) =
                self.aside.silence().checked_sub(silent).filter(|left| !left.is_zero())
            {
                matrix_sdk_common::sleep::sleep(left).await;
                continue;
            }
            // Where that cannot be told, it is no reason for new ones.
            if once && !self.aside.one_connection.load(Ordering::Relaxed) {
                return std::future::pending().await;
            }
            // Those of another request of the message, or new ones.
            let others = self.aside.others().filter(|others| Some(others.number) != over);
            let clients = match others {
                Some(others) => Some(others.clients),
                None if self.aside.may_begin() => self.connections.made(),
                None => None,
            };
            let Some(clients) = clients else {
                // Until the next message.
                let _ = began.changed().await;
                continue;
            };
            if once && !self.is_dead(request, client, &clients).await {
                debug!("Not known to be lost, waiting for it");
                return std::future::pending().await;
            }
            debug!("Nothing is heard, sending what a message needs over new connections");
            return self.aside.begin(clients, over);
        }
    }

    /// Whether the connection `request` went over is dead, as far as can be
    /// found out: it leaves a question unanswered that is answered over
    /// `clients`. For what the homeserver would not take twice for once. Only
    /// with [`Aside::one_connection`]: otherwise the question would go over
    /// another old connection, or a new one, and say nothing of this one.
    async fn is_dead(
        &self,
        request: &http::Request<Bytes>,
        old: &reqwest::Client,
        clients: &Clients,
    ) -> bool {
        let uri = request.uri();
        let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
            return false;
        };
        // The homeserver may live under a path of its own.
        let base = uri.path().split("/_matrix/").next().unwrap_or_default();
        let url = format!("{scheme}://{authority}{base}/_matrix/client/versions");
        let ask = |client: &reqwest::Client| client.get(&url).timeout(ANSWERS_WITHIN).send();
        let (over_old, over_new) = (ask(old), ask(&clients.inner));
        let (mut over_old, mut over_new) = (std::pin::pin!(over_old), std::pin::pin!(over_new));
        tokio::select! {
            biased;
            answer = &mut over_old => if answer.is_err() {
                return over_new.await.is_ok();
            },
            answer = &mut over_new => match answer {
                Ok(_) => match timeout(over_old, LATER).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => return true,
                },
                Err(_) => return false,
            },
        }
        // It is heard: the homeserver takes long.
        self.aside.slow();
        false
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use matrix_sdk_common::executor::spawn;
    use matrix_sdk_test::async_test;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{
        super::{DispatchGuard, DispatchTicket, MakeClients, check_endpoint_error},
        *,
    };

    const SEND: &str = "/_matrix/client/v3/rooms/!r:b/send/m.room.message/t";
    const SYNC: &str = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync";
    const CLAIM: &str = "/_matrix/client/v3/keys/claim";

    const REDACT: &str = "/_matrix/client/v3/rooms/!r:b/redact/$e/t";
    const MEMBERS: &str = "/_matrix/client/v3/rooms/!r:b/members";

    const SERVED: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    const REFUSED: &str = "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\n{}";

    /// A homeserver that takes `slow` for each answer, and never answers on
    /// its first `dead` connections. Counts the requests and connections.
    struct Server {
        dead: Arc<AtomicUsize>,
        connections: Arc<AtomicUsize>,
        /// Refuses at once on every connection after the first.
        refuses_others: Arc<AtomicBool>,
        client: HttpClient,
        at: std::net::SocketAddr,
        asked: Arc<AtomicUsize>,
    }

    impl Server {
        async fn start(dead: usize, slow: Duration) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let at = listener.local_addr().unwrap();
            let asked = Arc::new(AtomicUsize::new(0));
            let count = asked.clone();
            let dead = Arc::new(AtomicUsize::new(dead));
            let connections = Arc::new(AtomicUsize::new(0));
            let (is_dead, connected) = (dead.clone(), connections.clone());
            let refuses_others = Arc::new(AtomicBool::new(false));
            let refuses = refuses_others.clone();
            spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let number = connected.fetch_add(1, Ordering::SeqCst) + 1;
                    let (count, dead) = (count.clone(), is_dead.clone());
                    let refuses = refuses.clone();
                    spawn(async move {
                        let mut request = [0; 4096];
                        while stream.read(&mut request).await.is_ok_and(|read| read > 0) {
                            count.fetch_add(1, Ordering::SeqCst);
                            if number <= dead.load(Ordering::SeqCst) {
                                std::future::pending::<()>().await;
                            }
                            let refused = number > 1 && refuses.load(Ordering::SeqCst);
                            if !refused {
                                tokio::time::sleep(slow).await;
                            }
                            let answer = if refused { REFUSED } else { SERVED };
                            let _ = stream.write_all(answer.as_bytes()).await;
                        }
                    });
                }
            });
            let make = || Clients { inner: reqwest::Client::new(), bodies: None, uploads: None };
            let client = HttpClient::new(reqwest::Client::new(), RequestConfig::default())
                .renewed_by(Some(MakeClients(Arc::new(move || Some(make())))));
            Self { dead, connections, refuses_others, client, at, asked }
        }

        /// Whether a request is answered within `within`, and after how long.
        async fn asks(&self, method: Method, path: &str, within: Duration) -> Option<Duration> {
            let config = RequestConfig::default().disable_retry();
            self.asks_with(config, method, path, within).await
        }

        async fn asks_with(
            &self,
            config: RequestConfig,
            method: Method,
            path: &str,
            within: Duration,
        ) -> Option<Duration> {
            let request = http::Request::builder()
                .method(method)
                .uri(format!("http://{}{path}", self.at))
                .body(Bytes::new())
                .unwrap();
            let began = Instant::now();
            let answer = timeout(self.client.send_raw(request, Some(config)), within).await;
            answer.ok()?.ok().map(|_| began.elapsed())
        }

        fn asked(&self) -> usize {
            self.asked.swap(0, Ordering::SeqCst)
        }
    }

    const AT_ONCE: Duration = Duration::from_millis(500);
    const LONG: Duration = Duration::from_secs(3);

    #[async_test]
    async fn test_a_message_goes_over_a_new_connection_once_its_own_is_silent() {
        let server = Server::start(1, Duration::ZERO).await;
        let message = server.client.message_waits();
        let took = server.asks(Method::PUT, SEND, LONG).await.expect("answered");
        assert!(took >= SILENCE && took < SILENCE + AT_ONCE, "{took:?}");
        assert_eq!(server.asked(), 2);
        // What it needs next, and the next message, do not wait at all.
        assert!(server.asks(Method::PUT, SEND, AT_ONCE).await.is_some());
        drop(message);
        let _next = server.client.message_waits();
        assert!(server.asks(Method::PUT, SEND, AT_ONCE).await.is_some());
        assert_eq!(server.asked(), 2);
        assert!(server.client.aside.others().is_some());
        // Until the old ones are heard again.
        assert!(server.asks(Method::POST, SYNC, AT_ONCE).await.is_some());
        assert!(server.client.aside.others().is_none());
        // Which says nothing of a slow homeserver: that was another connection.
        assert!(server.client.aside.state.lock().unwrap().slow_until.is_none());
    }

    #[async_test]
    async fn test_a_new_connection_that_dies_as_well_is_left_too() {
        let server = Server::start(1, Duration::ZERO).await;
        let message = server.client.message_waits();
        assert!(server.asks(Method::PUT, SEND, LONG).await.is_some());
        drop(message);
        server.asked();
        // All there are, the new ones included.
        server.dead.store(server.connections.load(Ordering::SeqCst), Ordering::SeqCst);
        let _next = server.client.message_waits();
        let took = server.asks(Method::PUT, SEND, LONG).await.expect("answered");
        assert!(took >= SILENCE && took < SILENCE + AT_ONCE, "{took:?}");
        assert_eq!(server.asked(), 2);
        assert!(server.asks(Method::PUT, SEND, AT_ONCE).await.is_some());
    }

    #[async_test]
    async fn test_a_slow_homeserver_gets_what_a_message_needs_twice_at_the_most() {
        let slow = SILENCE + Duration::from_millis(700);
        let server = Server::start(0, slow).await;
        let message = server.client.message_waits();
        let took = server.asks(Method::PUT, SEND, LONG).await.expect("answered");
        assert!(took < slow + AT_ONCE, "the first answer is taken: {took:?}");
        assert_eq!(server.asked(), 2);
        // Nothing else of it, and nothing of the next for a while.
        assert!(server.asks(Method::PUT, SEND, LONG).await.is_some());
        drop(message);
        let _next = server.client.message_waits();
        assert!(server.asks(Method::PUT, SEND, LONG).await.is_some());
        assert_eq!(server.asked(), 2);
        // On another network it is looked at anew.
        assert!(server.client.renew_connections(true));
        assert!(server.asks(Method::PUT, SEND, LONG).await.is_some());
        assert_eq!(server.asked(), 2);
    }

    #[async_test]
    async fn test_where_answers_take_long_a_silence_is_longer() {
        let slow = Duration::from_millis(800);
        let server = Server::start(0, slow).await;
        for _ in 0..3 {
            assert!(server.asks(Method::GET, MEMBERS, LONG).await.is_some());
        }
        assert!(server.client.aside.silence() > SILENCE * 2);
        // A long poll says nothing of that.
        let before = server.client.aside.silence();
        server.client.aside.took(SYNC, Duration::from_secs(30));
        assert_eq!(server.client.aside.silence(), before);
        // Nor does what was known before hold on another network.
        assert!(server.client.renew_connections(true));
        assert_eq!(server.client.aside.silence(), SILENCE);
    }

    #[async_test]
    async fn test_a_refusal_of_the_second_does_not_undo_the_first() {
        let slow = SILENCE + Duration::from_millis(700);
        let server = Server::start(0, slow).await;
        server.refuses_others.store(true, Ordering::SeqCst);
        let _message = server.client.message_waits();
        let took = server.asks(Method::PUT, SEND, LONG).await.expect("served");
        assert!(took >= slow, "{took:?}");
        assert_eq!(server.asked(), 2);
    }

    #[async_test]
    async fn test_what_was_decided_too_long_ago_to_go_once_more_is_waited_for() {
        let slow = SILENCE + Duration::from_millis(700);
        let server = Server::start(0, slow).await;
        let _message = server.client.message_waits();
        let request = http::Request::put(format!("http://{}{SEND}", server.at));
        let admitted = AtomicBool::new(false);
        let guard: DispatchGuard = Arc::new(move || {
            let first = !admitted.swap(true, Ordering::SeqCst);
            first.then(DispatchTicket::uncounted)
        });
        let sending = server.client.send_http_request_raw(
            request.body(Bytes::new()).unwrap(),
            RequestConfig::default().disable_retry(),
            Default::default(),
            Some(guard),
            check_endpoint_error::<ruma::api::error::Error>,
        );
        assert!(timeout(sending, LONG).await.expect("in time").is_ok());
        assert_eq!(server.asked(), 1, "it is not begun again");
    }

    #[async_test]
    async fn test_nothing_else_is_sent_once_more() {
        let slow = SILENCE + Duration::from_millis(700);
        let server = Server::start(0, slow).await;
        // No message waits.
        assert!(server.asks(Method::PUT, SEND, LONG).await.is_some());
        assert_eq!(server.asked(), 1);
        let _message = server.client.message_waits();
        // As if nothing was known yet of how long its answers take.
        let anew = || server.client.aside.state.lock().unwrap().usual = Duration::ZERO;
        // Nor a sync while one does, nor what would take keys twice, where it
        // cannot be told that the first is lost.
        for path in [SYNC, CLAIM] {
            anew();
            assert!(server.asks(Method::POST, path, LONG).await.is_some());
            assert_eq!(server.asked(), 1, "{path}");
        }
        // Nor a redaction, nor what costs the homeserver much.
        anew();
        assert!(server.asks(Method::PUT, REDACT, LONG).await.is_some());
        assert_eq!(server.asked(), 1);
        anew();
        let costly = RequestConfig::default().disable_retry().costly();
        assert!(server.asks_with(costly, Method::GET, MEMBERS, LONG).await.is_some());
        assert_eq!(server.asked(), 1);
        assert_eq!(server.client.aside.silence(), SILENCE, "that takes long anywhere");
        // None of those took the message's one time.
        assert!(server.asks(Method::PUT, SEND, LONG).await.is_some());
        assert_eq!(server.asked(), 2);
    }

    #[test]
    fn a_message_waits_for_these_and_no_others() {
        for (method, path) in [
            (Method::PUT, SEND),
            (Method::PUT, REDACT),
            (Method::PUT, "/_matrix/client/v3/sendToDevice/m.room.encrypted/t"),
            (Method::GET, "/_matrix/client/v3/rooms/!r:b/state/m.room.encryption/"),
            (Method::GET, "/_matrix/client/v3/rooms/!r:b/state"),
            (Method::GET, MEMBERS),
            (Method::POST, "/_matrix/client/v3/keys/query"),
            (Method::POST, CLAIM),
        ] {
            assert!(needed(&method, path), "{path}");
        }
        for (method, path) in [
            (Method::POST, SYNC),
            (Method::POST, "/_matrix/client/v3/keys/upload"),
            (Method::POST, "/_matrix/media/v3/upload"),
            (Method::GET, "/_matrix/client/v3/rooms/!r:b/messages"),
            (Method::PUT, "/_matrix/client/v3/presence/@a:b/status"),
        ] {
            assert!(!needed(&method, path), "{path}");
        }
    }
}
