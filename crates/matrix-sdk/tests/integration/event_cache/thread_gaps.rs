// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//! A thread knows the gaps its room's syncs left, whether they brought an event
//! of it or not, and fills them in place (`ThreadPagination::fill_gap_before`).

use std::{sync::Arc, time::Duration};

use eyeball_im::{Vector, VectorDiff};
use matrix_sdk::{
    Client, MemoryStore as MemoryStateStore, ThreadingSupport, assert_let_timeout,
    cross_process_lock::CrossProcessLockConfig,
    event_cache::{
        EventCacheError, GapFill, ThreadEventCache, ThreadEventCacheUpdate, TimelineVectorDiffs,
    },
    store::StoreConfig,
    test_utils::mocks::{MatrixMockServer, RoomRelationsResponseTemplate},
};
use matrix_sdk_base::event_cache::{
    Event,
    store::{EventCacheStore as _, MemoryStore},
};
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{
    EventId, OwnedEventId, RoomId, event_id,
    events::{AnySyncMessageLikeEvent, AnySyncTimelineEvent, AnyTimelineEvent},
    room_id,
    serde::Raw,
    user_id,
};
use serde_json::json;
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path_regex, query_param},
};

struct Scene {
    server: MatrixMockServer,
    f: EventFactory,
    state_store: Arc<MemoryStateStore>,
    event_cache_store: MemoryStore,
}

fn room_id() -> &'static RoomId {
    room_id!("!gaps:example.org")
}

fn root() -> &'static EventId {
    event_id!("$root")
}

fn id(id: &str) -> OwnedEventId {
    OwnedEventId::try_from(id).unwrap()
}

impl Scene {
    async fn new() -> Self {
        Self {
            server: MatrixMockServer::new().await,
            f: EventFactory::new().room(room_id()).sender(user_id!("@other:example.org")),
            state_store: Arc::new(MemoryStateStore::new()),
            event_cache_store: MemoryStore::new(),
        }
    }

    /// A client on the stores of the scene: another is the app started again.
    async fn client(&self) -> Client {
        let state_store = self.state_store.clone();
        let event_cache_store = self.event_cache_store.clone();
        self.server
            .client_builder()
            .on_builder(move |builder| {
                builder
                    .with_threading_support(ThreadingSupport::Enabled { with_subscriptions: false })
                    .store_config(
                        StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                            .state_store(state_store)
                            .event_cache_store(event_cache_store),
                    )
            })
            .build()
            .await
    }

    fn reply(&self, event_id: &str) -> Raw<AnySyncTimelineEvent> {
        self.f.text_msg(event_id).in_thread(root(), root()).event_id(&id(event_id)).into_raw_sync()
    }

    fn message(&self, event_id: &str) -> Raw<AnySyncTimelineEvent> {
        self.f.text_msg(event_id).event_id(&id(event_id)).into_raw_sync()
    }

    /// The root, as the homeserver gives it with `count` replies.
    fn root(&self, latest: &str, count: usize) -> Raw<AnyTimelineEvent> {
        let latest: Raw<AnySyncMessageLikeEvent> = self.reply(latest).cast_unchecked();
        self.f
            .text_msg("root")
            .event_id(root())
            .with_bundled_thread_summary(latest, count, false)
            .into_raw_timeline()
    }

    async fn sync(
        &self,
        client: &Client,
        gap: Option<&str>,
        events: Vec<Raw<AnySyncTimelineEvent>>,
    ) {
        let mut room = JoinedRoomBuilder::new(room_id()).add_timeline_bulk(events);
        if let Some(gap) = gap {
            room = room.set_timeline_prev_batch(gap.to_owned()).set_timeline_limited();
        }
        self.sync_room(client, room).await;
    }

    /// Syncs, and waits for the event cache to have taken the answer in: it
    /// tells of the room first, then goes on with the threads.
    async fn sync_room(&self, client: &Client, room: JoinedRoomBuilder) {
        let mut updates = client.event_cache().unwrap().subscribe_to_room_generic_updates();
        self.server.sync_room(client, room).await;
        assert_let_timeout!(Ok(_) = updates.recv());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    fn root_event(&self, latest: &str, count: usize) -> Event {
        Event::from_plaintext(self.root(latest, count).cast_unchecked())
    }

    /// Mocks one answer of `/relations` from `from`, newest first.
    async fn relations(&self, from: &str, events: &[&str], next: Option<&str>) {
        let mut response = RoomRelationsResponseTemplate::default().events(
            events
                .iter()
                .map(|id| self.reply(id).cast_unchecked::<AnyTimelineEvent>())
                .collect::<Vec<_>>(),
        );
        if let Some(next) = next {
            response = response.next_batch(next);
        }
        self.server
            .mock_room_relations()
            .match_target_event(root().to_owned())
            .match_from(from)
            .ok(response)
            .mock_once()
            .mount()
            .await;
    }
}

/// An open thread: held, with what its observer shows.
struct Open {
    thread: ThreadEventCache,
    shown: Vector<Event>,
    updates: matrix_sdk::event_cache::Subscriber<ThreadEventCacheUpdate>,
    _hold: matrix_sdk::event_cache::EventCacheHold,
}

impl Open {
    async fn new(client: &Client) -> Self {
        let event_cache = client.event_cache().unwrap();
        let (thread, _drop_handles) = event_cache.thread(room_id(), root()).await.unwrap();
        let (events, updates) = thread.subscribe().await.unwrap();
        let hold = thread.hold().await.unwrap();
        Self { thread, shown: events.into(), updates, _hold: hold }
    }

    /// What is shown after the updates sent so far, none of which may take
    /// anything away.
    fn shown(&mut self) -> Vec<String> {
        while !self.updates.is_empty() {
            if let Ok(ThreadEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                diffs,
                ..
            })) = self.updates.try_recv()
            {
                for diff in diffs {
                    assert!(
                        matches!(
                            diff,
                            VectorDiff::Append { .. }
                                | VectorDiff::PushBack { .. }
                                | VectorDiff::PushFront { .. }
                                | VectorDiff::Insert { .. }
                        ),
                        "a shown event went: {diff:?}"
                    );
                    diff.apply(&mut self.shown);
                }
            }
        }
        self.shown.iter().map(|event| event.event_id().unwrap().to_string()).collect()
    }

    /// The events after each gap.
    async fn gaps(&self) -> Vec<Vec<String>> {
        self.thread
            .inner_gaps()
            .await
            .unwrap()
            .into_iter()
            .map(|gap| gap.events_after.iter().map(ToString::to_string).collect())
            .collect()
    }

    async fn fill(&self, before: Option<&str>) -> GapFill {
        let before = before.map(id);
        self.thread.pagination().fill_gap_before(before.as_deref(), 20).await.unwrap()
    }
}

async fn summary(client: &Client) -> Option<(u32, Option<String>)> {
    let info = client.event_cache().unwrap().thread_info(room_id(), root()).await.unwrap()?;
    Some((info.number_of_replies, info.latest_event.map(|id| id.to_string())))
}

fn known(count: u32, latest: &str) -> Option<(u32, Option<String>)> {
    Some((count, Some(latest.to_owned())))
}

#[async_test]
async fn test_a_sync_without_a_reply_leaves_a_gap_after_the_newest_one() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    scene.sync(&client, None, vec![scene.reply("$1"), scene.reply("$2")]).await;
    let mut open = Open::new(&client).await;
    assert_eq!(open.shown(), ["$1", "$2"]);

    // Away: the sync skips messages and brings none of the thread.
    scene.sync(&client, Some("gap"), vec![scene.message("$m")]).await;
    assert_eq!(open.shown(), ["$1", "$2"]);
    assert_eq!(open.gaps().await, [Vec::<String>::new()]);

    // The answer reaches the replies held before: the gap is gone, and nothing
    // shown moved.
    scene.relations("gap", &["$4", "$3", "$2", "$1"], Some("more")).await;
    assert_eq!(open.fill(None).await, GapFill::Closed);
    assert_eq!(open.shown(), ["$1", "$2", "$3", "$4"]);
    assert!(open.gaps().await.is_empty());
    assert_eq!(summary(&client).await, known(4, "$4"));
    assert_eq!(open.fill(None).await, GapFill::NoGap);
}

#[async_test]
async fn test_a_gap_before_the_newest_reply_is_filled_page_by_page() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    scene.sync(&client, None, vec![scene.reply("$1"), scene.reply("$2")]).await;
    let mut open = Open::new(&client).await;

    scene.sync(&client, Some("gap"), vec![scene.message("$m"), scene.reply("$8")]).await;
    assert_eq!(open.shown(), ["$1", "$2", "$8"]);
    assert_eq!(open.gaps().await, [vec!["$8".to_owned()]]);
    // The gap is not after the newest.
    assert_eq!(open.fill(None).await, GapFill::NoGap);

    scene.relations("gap", &["$7", "$6"], Some("more")).await;
    assert_eq!(open.fill(Some("$8")).await, GapFill::Narrowed);
    assert_eq!(open.shown(), ["$1", "$2", "$6", "$7", "$8"]);
    assert_eq!(open.gaps().await, [vec!["$6".to_owned(), "$7".to_owned(), "$8".to_owned()]]);

    // An empty page with a token is not the end.
    scene.relations("more", &[], Some("yet more")).await;
    assert_eq!(open.fill(Some("$8")).await, GapFill::Narrowed);
    scene.relations("yet more", &["$5", "$4", "$3"], None).await;
    assert_eq!(open.fill(Some("$8")).await, GapFill::Closed);
    assert_eq!(open.shown(), ["$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8"]);
    assert!(open.gaps().await.is_empty());
    assert_eq!(summary(&client).await, known(8, "$8"));
}

#[async_test]
async fn test_a_failed_fill_keeps_the_gap() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    scene.sync(&client, None, vec![scene.reply("$1")]).await;
    let mut open = Open::new(&client).await;
    scene.sync(&client, Some("gap"), vec![scene.message("$m")]).await;

    // Nothing is mocked: the homeserver answers with an error.
    let failed = open.thread.pagination().fill_gap_before(None, 20).await;
    assert!(matches!(failed, Err(EventCacheError::PaginationError(_))), "{failed:?}");
    assert_eq!(open.shown(), ["$1"]);
    assert_eq!(open.gaps().await.len(), 1);

    // A second absence before it is filled: one gap reaches both.
    scene.sync(&client, Some("later gap"), vec![scene.message("$n")]).await;
    assert_eq!(open.gaps().await.len(), 1);
    scene.relations("later gap", &["$3", "$2", "$1"], None).await;
    assert_eq!(open.fill(None).await, GapFill::Closed);
    assert_eq!(open.shown(), ["$1", "$2", "$3"]);
}

#[async_test]
async fn test_a_sync_that_skipped_nothing_leaves_no_gap() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    scene.sync(&client, None, vec![scene.reply("$1")]).await;
    let mut open = Open::new(&client).await;

    // Homeservers send a token with every answer.
    let room = JoinedRoomBuilder::new(room_id())
        .add_timeline_bulk(vec![scene.reply("$2")])
        .set_timeline_prev_batch("not a gap".to_owned());
    scene.sync_room(&client, room).await;
    assert_eq!(open.shown(), ["$1", "$2"]);
    assert!(open.gaps().await.is_empty());

    // A limited answer that repeats what is held skipped nothing either.
    scene.sync(&client, Some("not a gap"), vec![scene.reply("$2"), scene.message("$m")]).await;
    assert_eq!(open.shown(), ["$1", "$2"]);
    assert!(open.gaps().await.is_empty());
}

#[async_test]
async fn test_a_reply_put_among_older_ones_is_filled_in_too() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    scene.sync(&client, None, vec![scene.reply("$5"), scene.reply("$6")]).await;
    let mut open = Open::new(&client).await;
    scene.sync(&client, Some("gap"), vec![scene.message("$m")]).await;

    // `$late` was sent by a server that was cut off: the homeserver orders it
    // before `$6`, which is held. `$4` was not paged to yet: it is no part of
    // the gap.
    scene.relations("gap", &["$7", "$6", "$late", "$5", "$4"], Some("more")).await;
    assert_eq!(open.fill(None).await, GapFill::Closed);
    assert_eq!(open.shown(), ["$5", "$6", "$late", "$7"]);

    // Paging back brings it.
    scene
        .server
        .mock_room_relations()
        .match_target_event(root().to_owned())
        .ok(RoomRelationsResponseTemplate::default().events(
            ["$7", "$6", "$late", "$5", "$4"]
                .iter()
                .map(|id| scene.reply(id).cast_unchecked::<AnyTimelineEvent>())
                .collect::<Vec<_>>(),
        ))
        .mount()
        .await;
    scene.server.mock_room_event().ok(scene.root_event("$7", 5)).mount().await;
    let outcome = open.thread.pagination().run_backwards_once(20).await.unwrap();
    assert!(outcome.reached_start);
    let (events, _) = open.thread.subscribe().await.unwrap();
    assert!(events.iter().any(|event| event.event_id() == Some(event_id!("$4"))));
    assert_eq!(events[0].event_id(), Some(root()));
    assert_eq!(summary(&client).await, known(5, "$7"));
}

#[async_test]
async fn test_a_thread_takes_in_the_gaps_from_before_it_was_loaded() {
    let scene = Scene::new().await;
    {
        let client = scene.client().await;
        scene
            .sync(&client, None, vec![scene.message("$0"), scene.reply("$1"), scene.reply("$2")])
            .await;
        drop(Open::new(&client).await);
    }
    {
        // Started again: the thread is not opened when the gap comes.
        let client = scene.client().await;
        scene.sync(&client, Some("gap"), vec![scene.message("$m")]).await;
    }

    for _ in 0..2 {
        let client = scene.client().await;
        let mut open = Open::new(&client).await;
        // It shows what it holds, and knows that some is missing.
        assert_eq!(open.shown(), ["$1", "$2"]);
        assert_eq!(open.gaps().await, [Vec::<String>::new()]);
    }

    let client = scene.client().await;
    let mut open = Open::new(&client).await;
    scene.relations("gap", &["$3", "$2"], Some("more")).await;
    assert_eq!(open.fill(None).await, GapFill::Closed);
    assert_eq!(open.shown(), ["$1", "$2", "$3"]);

    // Once filled it stays so.
    drop((open, client));
    let client = scene.client().await;
    let mut open = Open::new(&client).await;
    // The newest chunk first, the one before from the store.
    open.thread.pagination().run_backwards_once(20).await.unwrap();
    assert_eq!(open.shown(), ["$1", "$2", "$3"]);
    assert!(open.gaps().await.is_empty());
}

#[async_test]
async fn test_a_thread_stored_before_gaps_were_kept_is_read_again() {
    let scene = Scene::new().await;
    {
        let client = scene.client().await;
        scene.sync(&client, None, vec![scene.reply("$1"), scene.reply("$9")]).await;
    }
    let mut info =
        scene.event_cache_store.load_thread_info(room_id(), root(), false).await.unwrap().unwrap();
    assert!(info.follows_gaps);
    info.follows_gaps = false;
    scene.event_cache_store.update_thread_info(room_id(), root(), &info).await.unwrap();

    let client = scene.client().await;
    let open = Open::new(&client).await;
    scene
        .server
        .mock_room_relations()
        .match_target_event(root().to_owned())
        .ok(RoomRelationsResponseTemplate::default().events(
            ["$9", "$5", "$1"]
                .iter()
                .map(|id| scene.reply(id).cast_unchecked::<AnyTimelineEvent>())
                .collect::<Vec<_>>(),
        ))
        .mock_once()
        .mount()
        .await;
    scene.server.mock_room_event().ok(scene.root_event("$9", 3)).mount().await;
    let outcome = open.thread.pagination().run_backwards_once(20).await.unwrap();
    assert!(outcome.reached_start);
    let (events, _) = open.thread.subscribe().await.unwrap();
    let ids: Vec<_> = events.iter().map(|event| event.event_id().unwrap().to_string()).collect();
    assert_eq!(ids, ["$root", "$1", "$5", "$9"]);
}

#[async_test]
async fn test_the_count_of_a_thread_stands_until_it_is_read_whole() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    let event_cache = client.event_cache().unwrap();

    // The room's newest messages: two replies of a thread of thirty.
    scene.sync(&client, None, vec![scene.reply("$29"), scene.reply("$30")]).await;
    assert_eq!(summary(&client).await, known(2, "$30"));

    // Its root, loaded later, tells of the others. What is told twice counts
    // once.
    let told = scene.root_event("$30", 30).thread_summary().unwrap();
    for _ in 0..2 {
        event_cache.remember_bundled_thread(room_id(), root(), &told).await.unwrap();
        assert_eq!(summary(&client).await, known(30, "$30"));
    }

    // A new reply, and a deletion of one.
    scene.sync(&client, None, vec![scene.reply("$31")]).await;
    assert_eq!(summary(&client).await, known(31, "$31"));
    let redaction =
        scene.f.redaction(event_id!("$30")).event_id(event_id!("$redaction")).into_raw_sync();
    scene.sync(&client, None, vec![redaction]).await;
    assert_eq!(summary(&client).await, known(30, "$31"));

    // An older copy of the root takes nothing back.
    event_cache.remember_bundled_thread(room_id(), root(), &told).await.unwrap();
    assert_eq!(summary(&client).await, known(30, "$31"));
}

#[async_test]
async fn test_the_summaries_are_asked_for_once_after_a_gap() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    let event_cache = client.event_cache().unwrap();
    let root_message = scene.f.text_msg("root").event_id(root()).into_raw_sync();
    scene.sync(&client, None, vec![root_message, scene.reply("$1")]).await;
    assert_eq!(summary(&client).await, known(1, "$1"));
    // Nothing was skipped: nothing is asked.
    assert!(!event_cache.refresh_thread_summaries(room_id()).await.unwrap());

    scene.sync(&client, Some("gap"), vec![scene.message("$m")]).await;
    // An error leaves it to be asked again.
    event_cache.refresh_thread_summaries(room_id()).await.unwrap_err();

    scene
        .server
        .mock_room_threads()
        .ok(vec![scene.root("$40", 40)], None)
        .mock_once()
        .mount()
        .await;
    assert!(event_cache.refresh_thread_summaries(room_id()).await.unwrap());
    assert_eq!(summary(&client).await, known(40, "$40"));
    assert!(!event_cache.refresh_thread_summaries(room_id()).await.unwrap());

    // The latest reply, gotten with the root, is kept for the summary to show.
    let (room, _drop_handles) = event_cache.room(room_id()).await.unwrap();
    assert!(room.find_event(event_id!("$40")).await.unwrap().is_some());

    // The thread itself still misses what is between, and says so. New replies
    // add to the count.
    scene.sync(&client, None, vec![scene.reply("$41")]).await;
    assert_eq!(summary(&client).await, known(41, "$41"));
    let open = Open::new(&client).await;
    assert_eq!(open.gaps().await, [vec!["$41".to_owned()]]);
}

#[async_test]
async fn test_a_reply_the_homeserver_counted_already_counts_once() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    let event_cache = client.event_cache().unwrap();
    let root_message = scene.f.text_msg("root").event_id(root()).into_raw_sync();
    scene.sync(&client, None, vec![root_message, scene.reply("$1")]).await;
    scene.sync(&client, Some("gap"), vec![scene.message("$m")]).await;
    // Counted just before the sync brought `$9` and `$10`.
    scene.server.mock_room_threads().ok(vec![scene.root("$10", 10)], None).mount().await;
    assert!(event_cache.refresh_thread_summaries(room_id()).await.unwrap());
    scene.sync(&client, None, vec![scene.reply("$9"), scene.reply("$10")]).await;
    assert_eq!(summary(&client).await, known(10, "$10"));
    scene.sync(&client, None, vec![scene.reply("$11")]).await;
    assert_eq!(summary(&client).await, known(11, "$11"));
}

/// The deletions between two points of the room, as the homeserver gives them
/// when only those are asked for.
async fn mock_deletions(
    scene: &Scene,
    from: &str,
    to: Option<&str>,
    deleted: &[&str],
    end: Option<&str>,
) {
    let chunk: Vec<_> = deleted
        .iter()
        .map(|target| {
            scene
                .f
                .redaction(&id(target))
                .event_id(&id(&format!("{target}-redaction")))
                .into_raw_timeline()
        })
        .collect();
    let mut mock = Mock::given(method("GET"))
        .and(path_regex(r"/messages$"))
        .and(query_param("from", from))
        .and(query_param("dir", "b"))
        .and(query_param("filter", r#"{"types":["m.room.redaction"]}"#));
    if let Some(to) = to {
        mock = mock.and(query_param("to", to));
    }
    mock.respond_with(
        ResponseTemplate::new(200)
            .set_body_json(json!({ "start": from, "end": end, "chunk": chunk })),
    )
    .expect(1)
    .mount(scene.server.server())
    .await;
}

async fn mock_context(scene: &Scene, held: &str, end: &str) {
    Mock::given(method("GET"))
        .and(path_regex(format!(r"/context/{}$", held.replace('$', "(%24|\\$)"))))
        // Not every member of the room.
        .and(query_param("filter", r#"{"lazy_load_members":true}"#))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "start": "before", "end": end, "events_before": [], "events_after": [],
            "event": scene.f.text_msg("held").event_id(&id(held)).into_raw_timeline(),
            "state": [],
        })))
        .mount(scene.server.server())
        .await;
}

async fn is_deleted(client: &Client, event_id: &str) -> bool {
    let (thread, _drop_handles) =
        client.event_cache().unwrap().thread(room_id(), root()).await.unwrap();
    let (events, _updates) = thread.subscribe().await.unwrap();
    let event = events
        .iter()
        .find(|event| event.event_id() == Some(&id(event_id)))
        .expect("a deleted reply keeps its place");
    event.raw().json().get().contains("redacted_because")
}

#[async_test]
async fn test_what_a_sync_skipped_the_deletion_of_is_deleted() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    let event_cache = client.event_cache().unwrap();
    scene.sync(&client, None, vec![scene.reply("$1"), scene.reply("$2"), scene.reply("$3")]).await;
    // Nothing was skipped: nothing is asked.
    assert!(!event_cache.read_skipped_deletions(room_id(), &mut None).await.unwrap());

    // Two gaps before anyone asks: what both hold is read, from the newest
    // gap back to what was held before the oldest.
    scene.sync(&client, Some("gap1"), vec![scene.message("$m")]).await;
    scene.sync(&client, Some("gap2"), vec![scene.message("$n")]).await;
    // An error leaves it to be asked again, also by the app started again.
    event_cache.read_skipped_deletions(room_id(), &mut None).await.unwrap_err();
    assert!(!is_deleted(&client, "$1").await);
    drop(client);
    let client = scene.client().await;
    let event_cache = client.event_cache().unwrap();

    mock_context(&scene, "$3", "held").await;
    mock_deletions(&scene, "gap2", Some("held"), &["$2"], Some("more")).await;
    mock_deletions(&scene, "more", Some("held"), &["$1", "$unknown"], None).await;
    assert!(event_cache.read_skipped_deletions(room_id(), &mut None).await.unwrap());
    assert!(is_deleted(&client, "$1").await);
    assert!(is_deleted(&client, "$2").await);
    assert!(!is_deleted(&client, "$3").await);

    // Once.
    assert!(!event_cache.read_skipped_deletions(room_id(), &mut None).await.unwrap());
}

#[async_test]
async fn test_deletions_are_read_up_to_a_held_event_the_homeserver_does_not_give() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    let event_cache = client.event_cache().unwrap();
    // Far later than the older deletions below.
    let held = scene.f.text_msg("held").event_id(event_id!("$held")).server_ts(1_000_000_000);
    scene.sync(&client, None, vec![scene.reply("$1"), held.into_raw_sync()]).await;
    scene.sync(&client, Some("gap"), vec![scene.message("$m")]).await;

    Mock::given(method("GET"))
        .and(path_regex(r"/context/"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "errcode": "M_NOT_FOUND", "error": "Not found",
        })))
        .mount(scene.server.server())
        .await;
    // Deletions from long before the gap: no further page is asked for.
    mock_deletions(&scene, "gap", None, &["$1"], Some("older")).await;
    assert!(event_cache.read_skipped_deletions(room_id(), &mut None).await.unwrap());
    assert!(is_deleted(&client, "$1").await);
    assert!(!event_cache.read_skipped_deletions(room_id(), &mut None).await.unwrap());
}

/// What was deleted long before the newest gap page is not left out, however
/// many pages it takes, and an error costs only the page that failed.
#[async_test]
async fn test_deletions_are_read_to_the_last_page_and_go_on_after_an_error() {
    const PAGES: usize = 130;
    let scene = Scene::new().await;
    let client = scene.client().await;
    let event_cache = client.event_cache().unwrap();
    scene.sync(&client, None, vec![scene.reply("$1"), scene.reply("$2")]).await;
    scene.sync(&client, Some("page0"), vec![scene.message("$m")]).await;
    mock_context(&scene, "$2", "held").await;
    // Each once.
    for page in 0..PAGES {
        let (from, end) = (format!("page{page}"), format!("page{}", page + 1));
        mock_deletions(&scene, &from, Some("held"), &[], Some(&end)).await;
    }

    let mut reached = None;
    event_cache.read_skipped_deletions(room_id(), &mut reached).await.unwrap_err();
    assert!(!is_deleted(&client, "$1").await);
    mock_deletions(&scene, &format!("page{PAGES}"), Some("held"), &["$1"], None).await;
    assert!(event_cache.read_skipped_deletions(room_id(), &mut reached).await.unwrap());
    assert!(is_deleted(&client, "$1").await);
    assert!(!is_deleted(&client, "$2").await);
    assert!(!event_cache.read_skipped_deletions(room_id(), &mut reached).await.unwrap());
}

/// The times of deletions are not their order in the room: where the
/// homeserver says where the events held end, pages are read up to there.
#[async_test]
async fn test_a_page_of_old_deletions_is_not_the_last() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    let event_cache = client.event_cache().unwrap();
    // Far later than the deletions below.
    let held = scene.f.text_msg("held").event_id(event_id!("$held")).server_ts(1_000_000_000);
    scene.sync(&client, None, vec![scene.reply("$1"), held.into_raw_sync()]).await;
    scene.sync(&client, Some("gap"), vec![scene.message("$m")]).await;
    mock_context(&scene, "$held", "held").await;
    mock_deletions(&scene, "gap", Some("held"), &["$unknown"], Some("more")).await;
    // Its end is where they were to be read to.
    mock_deletions(&scene, "more", Some("held"), &["$1"], Some("held")).await;
    assert!(event_cache.read_skipped_deletions(room_id(), &mut None).await.unwrap());
    assert!(is_deleted(&client, "$1").await);
}

/// A homeserver that fails to say where the events held before end is asked
/// again, and only one that goes on failing is done without it.
#[async_test]
async fn test_a_passing_error_does_not_cost_the_end_of_the_deletions() {
    for passes in [true, false] {
        let scene = Scene::new().await;
        let client = scene.client().await;
        let event_cache = client.event_cache().unwrap();
        scene.sync(&client, None, vec![scene.reply("$1"), scene.reply("$2")]).await;
        scene.sync(&client, Some("gap"), vec![scene.message("$m")]).await;
        Mock::given(method("GET"))
            .and(path_regex(r"/context/"))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(if passes { 7 } else { 8 })
            .expect(if passes { 7 } else { 8 })
            .mount(scene.server.server())
            .await;
        let mut reached = None;
        for _ in 0..7 {
            event_cache.read_skipped_deletions(room_id(), &mut reached).await.unwrap_err();
        }
        if passes {
            mock_context(&scene, "$2", "held").await;
        }
        mock_deletions(&scene, "gap", passes.then_some("held"), &["$1"], None).await;
        assert!(event_cache.read_skipped_deletions(room_id(), &mut reached).await.unwrap());
        assert!(is_deleted(&client, "$1").await);
        // Nothing was asked for but with the end, where there was one.
        let asked = scene.server.server().received_requests().await.unwrap();
        let pages: Vec<_> =
            asked.iter().filter(|asked| asked.url.path().ends_with("/messages")).collect();
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].url.query_pairs().any(|(name, _)| name == "to"), passes);
    }
}

/// Pages that lead back to one read before end the reading, once, and the
/// gap stays for the app started again.
#[async_test]
async fn test_pages_of_deletions_in_a_circle_are_not_read_for_ever() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    let event_cache = client.event_cache().unwrap();
    scene.sync(&client, None, vec![scene.reply("$1"), scene.reply("$2")]).await;
    scene.sync(&client, Some("gap"), vec![scene.message("$m")]).await;
    mock_context(&scene, "$2", "held").await;
    // Each once.
    mock_deletions(&scene, "gap", Some("held"), &["$1"], Some("one")).await;
    mock_deletions(&scene, "one", Some("held"), &[], Some("two")).await;
    mock_deletions(&scene, "two", Some("held"), &[], Some("one")).await;
    let mut reached = None;
    let reading = event_cache.read_skipped_deletions(room_id(), &mut reached);
    let read = matrix_sdk::timeout::timeout(reading, std::time::Duration::from_secs(20)).await;
    assert!(read.expect("no end").unwrap());
    assert!(is_deleted(&client, "$1").await);
    assert!(!event_cache.read_skipped_deletions(room_id(), &mut reached).await.unwrap());

    scene.server.server().verify().await;
    scene.server.server().reset().await;
    mock_context(&scene, "$2", "held").await;
    mock_deletions(&scene, "gap", Some("held"), &[], None).await;
    assert!(event_cache.read_skipped_deletions(room_id(), &mut None).await.unwrap());
}

/// A homeserver answers a subscription that asks for more events of a room
/// than the list did with a limited timeline. If it has the newest event held,
/// nothing was skipped: neither the threads nor the deletions are asked for.
#[async_test]
async fn test_a_limited_sync_with_the_newest_event_held_skipped_nothing() {
    let scene = Scene::new().await;
    let client = scene.client().await;
    let event_cache = client.event_cache().unwrap();
    let root_message = scene.f.text_msg("root").event_id(root()).into_raw_sync();
    // The list's answer, the first of the room: there is more before it, but
    // nothing was held that could have missed any of it.
    scene.sync(&client, Some("list"), vec![root_message.clone(), scene.reply("$1")]).await;
    assert!(!event_cache.refresh_thread_summaries(room_id()).await.unwrap());
    let open = Open::new(&client).await;
    let gaps = open.gaps().await;

    // The subscription's answer: those, with an older one and a newer one.
    let events = vec![scene.message("$0"), root_message, scene.reply("$1"), scene.reply("$2")];
    scene.sync(&client, Some("subscription"), events).await;
    assert!(!event_cache.refresh_thread_summaries(room_id()).await.unwrap());
    assert!(!event_cache.read_skipped_deletions(room_id(), &mut None).await.unwrap());
    assert_eq!(open.gaps().await, gaps, "the thread has no other gap");
    assert_eq!(summary(&client).await, known(2, "$2"));

    // Without the newest one, something may have been.
    scene.sync(&client, Some("gap"), vec![scene.message("$9")]).await;
    scene.server.mock_room_threads().ok(vec![], None).mock_once().mount().await;
    assert!(event_cache.refresh_thread_summaries(room_id()).await.unwrap());
}
