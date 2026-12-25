// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//! An event-focused timeline of an event this device already has shows it at
//! once, and what `/context` answers is merged into it in place.

use std::time::Duration;

use eyeball_im::VectorDiff;
use matrix_sdk::{
    Client,
    deserialized_responses::TimelineEvent as Event,
    event_cache::{EventFocusThreadMode, EventFocusedCache, TimelineVectorDiffs},
    test_utils::mocks::{
        MatrixMockServer, RoomContextResponseTemplate, RoomMessagesResponseTemplate,
    },
};
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{
    EventId, RoomId, UserId, event_id,
    events::room::message::{
        RedactedRoomMessageEventContent, RoomMessageEventContentWithoutRelation,
    },
    room_id, user_id,
};
use tokio::{sync::broadcast::Receiver, time::timeout};

/// How long an opening that asks nothing may take.
const PROMPT: Duration = Duration::from_secs(5);
/// How long `/context` takes to answer.
const DELAY: Duration = Duration::from_secs(1);

fn room_id() -> &'static RoomId {
    room_id!("!held:example.org")
}
fn alice() -> &'static UserId {
    user_id!("@alice:example.org")
}
fn bob() -> &'static UserId {
    user_id!("@bob:example.org")
}

fn ids(events: &[Event]) -> Vec<String> {
    events.iter().map(|event| event.event_id().unwrap().to_string()).collect()
}

/// A room whose last sync left a gap, and `$b`, `$c` and `$d` after it.
async fn room() -> (MatrixMockServer, Client, EventFactory) {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let f = EventFactory::new().room(room_id()).sender(alice());
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id())
                .add_timeline_event(f.text_msg("before the gap").event_id(event_id!("$old"))),
        )
        .await;
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id())
                .add_timeline_event(f.text_msg("b").event_id(event_id!("$b")))
                .add_timeline_event(f.text_msg("c").event_id(event_id!("$c")))
                .add_timeline_event(f.text_msg("d").sender(bob()).event_id(event_id!("$d")))
                .set_timeline_limited()
                .set_timeline_prev_batch("gap"),
        )
        .await;
    (server, client, f)
}

/// What the homeserver has around `$c`: `$a`, `$b`, `$c`, `$d` and `$e`.
fn context(f: &EventFactory) -> RoomContextResponseTemplate {
    RoomContextResponseTemplate::new(f.text_msg("c").event_id(event_id!("$c")).into_event())
        .events_before(vec![
            f.text_msg("b").event_id(event_id!("$b")).into_event(),
            f.text_msg("a").event_id(event_id!("$a")).into_event(),
        ])
        .events_after(vec![
            f.text_msg("d").sender(bob()).event_id(event_id!("$d")).into_event(),
            f.text_msg("e").event_id(event_id!("$e")).into_event(),
        ])
        .start("before")
        .end("after")
}

async fn open(client: &Client, event_id: &EventId) -> EventFocusedCache {
    timeout(
        PROMPT,
        client.event_cache().unwrap().event_focused(
            room_id(),
            event_id,
            EventFocusThreadMode::Automatic,
            10,
        ),
    )
    .await
    .expect("opening waited for the homeserver")
    .unwrap()
    .0
}

/// Applies the next update; nothing that was shown may go for it.
async fn take_next(shown: &mut imbl::Vector<Event>, updates: &mut Receiver<TimelineVectorDiffs>) {
    let before: Vec<_> = shown.iter().cloned().collect();
    let update = timeout(PROMPT, updates.recv()).await.expect("no answer came").unwrap();
    for diff in update.diffs {
        assert!(
            !matches!(
                diff,
                VectorDiff::Clear
                    | VectorDiff::Reset { .. }
                    | VectorDiff::Remove { .. }
                    | VectorDiff::Truncate { .. }
            ),
            "{diff:?}"
        );
        diff.apply(shown);
    }
    let now = ids(&shown.iter().cloned().collect::<Vec<_>>());
    assert!(ids(&before).iter().all(|id| now.contains(id)), "{now:?}");
}

async fn asked(server: &MatrixMockServer, path: &str) -> usize {
    let requests = server.server().received_requests().await.unwrap();
    requests.iter().filter(|request| request.url.path().contains(path)).count()
}

#[async_test]
async fn test_a_held_event_shows_at_once_and_fills_in_around_it() {
    let (server, client, f) = room().await;
    server
        .mock_room_event_context()
        .room(room_id())
        .with_delay(DELAY)
        .ok(context(&f))
        .mock_once()
        .mount()
        .await;

    let focused = open(&client, event_id!("$c")).await;
    let (events, mut updates) = focused.subscribe().await.unwrap();
    // As far as the gap, not over it.
    assert_eq!(ids(&events), ["$b", "$c", "$d"]);
    assert!(!focused.hit_timeline_start().await.unwrap());
    assert!(!focused.hit_timeline_end().await.unwrap());

    // Opened again meanwhile, it is the same one, and asks nothing more.
    let again = open(&client, event_id!("$c")).await;
    assert_eq!(ids(&again.events().await.unwrap()), ["$b", "$c", "$d"]);

    let mut shown = imbl::Vector::from(events);
    take_next(&mut shown, &mut updates).await;
    let shown: Vec<_> = shown.into_iter().collect();
    assert_eq!(ids(&shown), ["$a", "$b", "$c", "$d", "$e"]);
    assert_eq!(ids(&focused.events().await.unwrap()), ids(&shown));
    assert!(!focused.hit_timeline_start().await.unwrap());
    assert!(!focused.hit_timeline_end().await.unwrap());
    assert_eq!(asked(&server, "/context/").await, 1);
}

#[async_test]
async fn test_pages_wait_for_the_answer_and_bring_no_event_twice() {
    let (server, client, f) = room().await;
    // The homeserver's answer reaches less far than what this device has.
    server
        .mock_room_event_context()
        .room(room_id())
        .with_delay(DELAY)
        .ok(RoomContextResponseTemplate::new(
            f.text_msg("c").event_id(event_id!("$c")).into_event(),
        )
        .start("before")
        .end("after"))
        .mock_once()
        .mount()
        .await;
    let focused = open(&client, event_id!("$c")).await;

    // The answer is the page of both: nothing else is asked.
    let (back, forward) =
        tokio::join!(focused.paginate_backwards(20), focused.paginate_forwards(20));
    assert!(!back.unwrap().hit_end_of_timeline);
    assert!(!forward.unwrap().hit_end_of_timeline);
    assert_eq!(asked(&server, "/messages").await, 0);
    assert_eq!(asked(&server, "/context/").await, 1);
    assert_eq!(ids(&focused.events().await.unwrap()), ["$b", "$c", "$d"]);

    server
        .mock_room_messages()
        .match_from("before")
        .ok(RoomMessagesResponseTemplate::default().events(vec![
            f.text_msg("b").event_id(event_id!("$b")).into_raw_timeline(),
            f.text_msg("a").event_id(event_id!("$a")).into_raw_timeline(),
        ]))
        .mock_once()
        .mount()
        .await;
    server
        .mock_room_messages()
        .match_from("after")
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![
                f.text_msg("d").sender(bob()).event_id(event_id!("$d")).into_raw_timeline(),
            ])
            .end_token("later"))
        .mock_once()
        .mount()
        .await;
    assert!(focused.paginate_backwards(20).await.unwrap().hit_end_of_timeline);
    assert!(!focused.paginate_forwards(20).await.unwrap().hit_end_of_timeline);
    assert_eq!(ids(&focused.events().await.unwrap()), ["$a", "$b", "$c", "$d"]);
    assert!(focused.hit_timeline_start().await.unwrap());
    assert!(!focused.hit_timeline_end().await.unwrap());
}

#[async_test]
async fn test_a_failed_answer_keeps_the_event_and_the_next_page_asks_again() {
    let (server, client, f) = room().await;
    server
        .mock_room_event_context()
        .room(room_id())
        .respond_with_code_and_json(
            403,
            serde_json::json!({ "errcode": "M_FORBIDDEN", "error": "not now" }),
        )
        .up_to_n_times(2)
        .mount()
        .await;
    let focused = open(&client, event_id!("$c")).await;
    while asked(&server, "/context/").await == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    focused.paginate_backwards(20).await.unwrap_err();
    assert_eq!(ids(&focused.events().await.unwrap()), ["$b", "$c", "$d"]);
    assert!(!focused.hit_timeline_start().await.unwrap());

    server.mock_room_event_context().room(room_id()).ok(context(&f)).mock_once().mount().await;
    focused.paginate_backwards(20).await.unwrap();
    assert_eq!(ids(&focused.events().await.unwrap()), ["$a", "$b", "$c", "$d", "$e"]);
}

#[async_test]
async fn test_the_answer_brings_the_newer_copy_of_a_held_event() {
    let (server, client, f) = room().await;
    let edited = f
        .text_msg("c")
        .event_id(event_id!("$c"))
        .with_bundled_edit(
            f.text_msg("* c, edited")
                .edit(event_id!("$c"), RoomMessageEventContentWithoutRelation::text_plain("edited"))
                .event_id(event_id!("$edit")),
        )
        .into_event();
    server
        .mock_room_event_context()
        .room(room_id())
        .with_delay(DELAY)
        .ok(RoomContextResponseTemplate::new(edited))
        .mock_once()
        .mount()
        .await;
    let focused = open(&client, event_id!("$c")).await;
    let held = |events: Vec<Event>| events[1].raw().json().get().to_owned();
    assert!(!held(focused.events().await.unwrap()).contains("edited"));
    focused.paginate_backwards(20).await.unwrap();
    assert!(held(focused.events().await.unwrap()).contains("edited"));
    // Nothing before and after: both ends are reached.
    assert!(focused.hit_timeline_start().await.unwrap());
    assert!(focused.hit_timeline_end().await.unwrap());
}

#[async_test]
async fn test_a_deleted_event_never_shows_its_text_and_an_ignored_sender_nothing() {
    let (server, client, f) = room().await;
    let cache = client.event_cache().unwrap();
    server
        .mock_room_event_context()
        .room(room_id())
        .with_delay(DELAY)
        .ok(context(&f))
        .mount()
        .await;
    cache.apply_known_redactions(room_id(), &[event_id!("$c").to_owned()]).await.unwrap();
    let focused = open(&client, event_id!("$c")).await;
    let is_deleted = |events: Vec<Event>| {
        let event = events.iter().find(|event| event.event_id() == Some(event_id!("$c")));
        event.unwrap().raw().deserialize().unwrap().is_redacted()
    };
    assert!(is_deleted(focused.events().await.unwrap()));
    focused.paginate_backwards(20).await.unwrap();
    assert!(is_deleted(focused.events().await.unwrap()));

    // Held, the room keeps its events when a user is ignored.
    let (room, _room_handles) = cache.room(room_id()).await.unwrap();
    let _hold = room.hold().await.unwrap();
    server
        .mock_sync()
        .ok_and_run(&client, |builder| {
            builder.add_global_account_data(f.ignored_user_list([bob().to_owned()]));
        })
        .await;
    let focused = open(&client, event_id!("$b")).await;
    assert_eq!(ids(&focused.events().await.unwrap()), ["$b", "$c"]);
}

#[async_test]
async fn test_an_event_this_device_does_not_have_waits_for_the_homeserver() {
    let (server, client, f) = room().await;
    server
        .mock_room_event_context()
        .room(room_id())
        .ok(RoomContextResponseTemplate::new(
            f.text_msg("a").event_id(event_id!("$a")).into_event(),
        )
        .start("before")
        .end("after"))
        .mock_once()
        .mount()
        .await;
    let focused = open(&client, event_id!("$a")).await;
    assert_eq!(ids(&focused.events().await.unwrap()), ["$a"]);
}

fn is_deleted(events: &[Event], id: &EventId) -> bool {
    let event = events.iter().find(|event| event.event_id() == Some(id)).unwrap();
    event.raw().deserialize().unwrap().is_redacted()
}

/// What this device had reaches further than the answer, and a page has one of
/// those events deleted, which this device was never told.
#[async_test]
async fn test_a_deletion_a_page_brings_reaches_a_held_event() {
    let (server, client, f) = room().await;
    let deleted = |id| f.redacted(alice(), RedactedRoomMessageEventContent::new()).event_id(id);
    server
        .mock_room_event_context()
        .room(room_id())
        .ok(RoomContextResponseTemplate::new(
            f.text_msg("c").event_id(event_id!("$c")).into_event(),
        )
        .start("before")
        .end("after"))
        .mock_once()
        .mount()
        .await;
    for (token, event) in [("before", event_id!("$b")), ("after", event_id!("$d"))] {
        server
            .mock_room_messages()
            .match_from(token)
            .ok(RoomMessagesResponseTemplate::default()
                .events(vec![deleted(event).into_raw_timeline()]))
            .mock_once()
            .mount()
            .await;
    }
    let focused = open(&client, event_id!("$c")).await;
    let (events, mut updates) = focused.subscribe().await.unwrap();
    assert!(!is_deleted(&events, event_id!("$b")) && !is_deleted(&events, event_id!("$d")));
    // The first of each is the answer.
    for _ in 0..2 {
        focused.paginate_backwards(20).await.unwrap();
        focused.paginate_forwards(20).await.unwrap();
    }

    let mut shown = imbl::Vector::from(events);
    while !updates.is_empty() {
        take_next(&mut shown, &mut updates).await;
    }
    let shown: Vec<_> = shown.into_iter().collect();
    assert_eq!(ids(&shown), ["$b", "$c", "$d"]);
    for id in [event_id!("$b"), event_id!("$d")] {
        assert!(is_deleted(&shown, id), "{id}");
    }
    assert!(!is_deleted(&shown, event_id!("$c")));
}

/// A reply in a thread, deleted while this device was not told: the answer has
/// it without its place in the thread. What shows stays that thread.
#[async_test]
async fn test_a_deleted_reply_of_a_thread_leaves_the_timeline_a_thread() {
    let (server, client, f) = room().await;
    let (root, reply) = (event_id!("$b"), event_id!("$reply"));
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id())
                .add_timeline_event(f.text_msg("a reply").in_thread(root, root).event_id(reply)),
        )
        .await;
    server
        .mock_room_event_context()
        .room(room_id())
        .with_delay(DELAY)
        .ok(RoomContextResponseTemplate::new(
            f.redacted(alice(), RedactedRoomMessageEventContent::new())
                .event_id(reply)
                .into_event(),
        )
        .events_before(vec![f.text_msg("d").sender(bob()).event_id(event_id!("$d")).into_event()])
        .events_after(vec![
            f.text_msg("more").in_thread(root, reply).event_id(event_id!("$more")).into_event(),
            f.text_msg("e").event_id(event_id!("$e")).into_event(),
        ])
        .start("before")
        .end("after"))
        .mock_once()
        .mount()
        .await;

    let focused = open(&client, reply).await;
    let (events, mut updates) = focused.subscribe().await.unwrap();
    assert!(!is_deleted(&events, reply));
    assert_eq!(focused.thread_root().await.unwrap().as_deref(), Some(root));

    let mut shown = imbl::Vector::from(events);
    take_next(&mut shown, &mut updates).await;
    let shown: Vec<_> = shown.into_iter().collect();
    assert_eq!(ids(&shown), ["$b", "$reply", "$more"]);
    assert!(is_deleted(&shown, reply));
    assert_eq!(focused.thread_root().await.unwrap().as_deref(), Some(root));
}
