// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//! A slow answer to an event-focused timeline's request (`/context`,
//! `/messages`) never keeps the other rooms' caches from opening or reading:
//! every room's caches share one state lock, so no request is made under it.

use std::time::Duration;

use matrix_sdk::{
    event_cache::EventFocusThreadMode,
    test_utils::mocks::{
        MatrixMockServer, RoomContextResponseTemplate, RoomMessagesResponseTemplate,
    },
};
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{event_id, room_id, user_id};
use tokio::time::timeout;

/// Longer than any test waits: the answer never comes in time.
const STALLED: Duration = Duration::from_secs(120);

/// How long opening or reading another room may take.
const PROMPT: Duration = Duration::from_secs(5);

#[async_test]
async fn test_a_stalled_context_request_blocks_no_other_room() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let focused_room = room_id!("!focused:example.org");
    let open_room = room_id!("!open:example.org");
    let other_room = room_id!("!other:example.org");
    let f = EventFactory::new().sender(user_id!("@other:example.org"));

    for room_id in [focused_room, open_room, other_room] {
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_event(f.text_msg("live").room(room_id)),
            )
            .await;
    }
    server
        .mock_room_event_context()
        .room(focused_room)
        .with_delay(STALLED)
        .ok(RoomContextResponseTemplate::new(
            f.text_msg("old").room(focused_room).event_id(event_id!("$old")).into_event(),
        ))
        .mount()
        .await;

    let event_cache = client.event_cache().unwrap();
    let (open, _open_handles) = event_cache.room(open_room).await.unwrap();

    let focusing = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .event_cache()
                .unwrap()
                .event_focused(focused_room, event_id!("$old"), EventFocusThreadMode::Automatic, 10)
                .await
                .map(|_| ())
        })
    };
    // Let the request go out.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!focusing.is_finished());

    // A room never opened before opens, and an open one reads.
    let (other, _other_handles) =
        timeout(PROMPT, event_cache.room(other_room)).await.expect("opening waited").unwrap();
    timeout(PROMPT, other.events()).await.expect("reading a new room waited").unwrap();
    timeout(PROMPT, open.events()).await.expect("reading an open room waited").unwrap();

    // So does a sync of the focused room itself.
    timeout(
        PROMPT,
        server.sync_room(
            &client,
            JoinedRoomBuilder::new(focused_room)
                .add_timeline_event(f.text_msg("newer").room(focused_room)),
        ),
    )
    .await
    .expect("a sync of the focused room waited");

    focusing.abort();
}

#[async_test]
async fn test_a_stalled_pagination_of_a_focused_timeline_blocks_no_other_room() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let focused_room = room_id!("!focused:example.org");
    let other_room = room_id!("!other:example.org");
    let f = EventFactory::new().sender(user_id!("@other:example.org"));

    for room_id in [focused_room, other_room] {
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_event(f.text_msg("live").room(room_id)),
            )
            .await;
    }
    server
        .mock_room_event_context()
        .room(focused_room)
        .ok(RoomContextResponseTemplate::new(
            f.text_msg("old").room(focused_room).event_id(event_id!("$old")).into_event(),
        )
        .start("before")
        .end("after"))
        .mock_once()
        .mount()
        .await;
    server
        .mock_room_messages()
        .with_delay(STALLED)
        .ok(RoomMessagesResponseTemplate::default().end_token("older"))
        .mount()
        .await;

    let event_cache = client.event_cache().unwrap();
    let (focused, _focused_handles) = event_cache
        .event_focused(focused_room, event_id!("$old"), EventFocusThreadMode::Automatic, 10)
        .await
        .unwrap();

    let paginating = {
        let focused = focused.clone();
        tokio::spawn(async move { focused.paginate_backwards(20).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!paginating.is_finished());

    let (other, _other_handles) =
        timeout(PROMPT, event_cache.room(other_room)).await.expect("opening waited").unwrap();
    timeout(PROMPT, other.events()).await.expect("reading a new room waited").unwrap();
    timeout(PROMPT, focused.events()).await.expect("reading the focused timeline waited").unwrap();

    paginating.abort();
}

#[async_test]
async fn test_a_clear_never_asks_a_focused_timeline_again_under_the_lock() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let focused_room = room_id!("!focused:example.org");
    let other_room = room_id!("!other:example.org");
    let f = EventFactory::new().sender(user_id!("@other:example.org"));

    for room_id in [focused_room, other_room] {
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_event(f.text_msg("live").room(room_id)),
            )
            .await;
    }
    let context = || {
        RoomContextResponseTemplate::new(
            f.text_msg("old").room(focused_room).event_id(event_id!("$old")).into_event(),
        )
    };
    server.mock_room_event_context().room(focused_room).ok(context()).mock_once().mount().await;

    let event_cache = client.event_cache().unwrap();
    let (focused, _focused_handles) = event_cache
        .event_focused(focused_room, event_id!("$old"), EventFocusThreadMode::Automatic, 10)
        .await
        .unwrap();
    // Any later `/context` stalls.
    server
        .mock_room_event_context()
        .room(focused_room)
        .with_delay(STALLED)
        .ok(context())
        .mount()
        .await;

    // Clearing the caches, as a change of the ignored users or Clear Cache
    // do, ends at once, and every room reads.
    timeout(PROMPT, event_cache.clear_all_rooms()).await.expect("the clear waited").unwrap();
    let (other, _other_handles) =
        timeout(PROMPT, event_cache.room(other_room)).await.expect("opening waited").unwrap();
    timeout(PROMPT, other.events()).await.expect("reading a room waited").unwrap();
    timeout(PROMPT, focused.events()).await.expect("reading the focused timeline waited").unwrap();
}

fn room_id() -> &'static ruma::RoomId {
    room_id!("!focused:example.org")
}
fn target() -> &'static ruma::EventId {
    event_id!("$target")
}
const DELAY: Duration = Duration::from_secs(2);

async fn setup() -> (MatrixMockServer, matrix_sdk::Client, EventFactory) {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let f = EventFactory::new().room(room_id()).sender(user_id!("@author:example.org"));
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id()).add_timeline_event(f.text_msg("live")),
        )
        .await;
    (server, client, f)
}

fn context(f: &EventFactory) -> RoomContextResponseTemplate {
    RoomContextResponseTemplate::new(f.text_msg("original").event_id(target()).into_event())
        .start("before")
        .end("after")
}

async fn open(
    client: &matrix_sdk::Client,
) -> matrix_sdk::event_cache::Result<matrix_sdk::event_cache::EventFocusedCache> {
    client
        .event_cache()
        .unwrap()
        .event_focused(room_id(), target(), EventFocusThreadMode::Automatic, 10)
        .await
        .map(|pair| pair.0)
}

async fn requested(server: &MatrixMockServer, path: &str) {
    timeout(PROMPT, async {
        while !server
            .server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path().contains(path))
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("request never started");
}

#[async_test]
async fn test_pending_writer() {
    let (server, client, f) = setup().await;
    let other = room_id!("!other:example.org");
    server.sync_joined_room(&client, other).await;
    let cache = client.event_cache().unwrap();
    let _warm = cache.room(other).await.unwrap();
    server
        .mock_room_event_context()
        .room(room_id())
        .with_delay(DELAY)
        .ok(context(&f))
        .mock_once()
        .mount()
        .await;
    tokio::join!(
        async {
            assert!(open(&client).await.is_err(), "published a pre-clear context");
        },
        async {
            requested(&server, "/context/").await;
            // Poll the writer first, then keep driving it while the lookup
            // runs. Even an uncontended clear can yield on a store operation.
            let (cleared, opened) = tokio::join!(
                biased;
                cache.clear_all_rooms(),
                timeout(Duration::from_millis(500), cache.room(other)),
            );
            opened.expect("queued writer blocked another room").unwrap();
            cleared.unwrap();
        }
    );
    server.mock_room_event_context().room(room_id()).ok(context(&f)).mock_once().mount().await;
    open(&client).await.unwrap();
}

#[async_test]
async fn test_duplicate_and_aborted() {
    let (server, client, f) = setup().await;
    server
        .mock_room_event_context()
        .room(room_id())
        .with_delay(STALLED)
        .ok(context(&f))
        .mock_once()
        .mount()
        .await;
    {
        let first = open(&client);
        tokio::pin!(first);
        tokio::select! {
            _ = &mut first => panic!("context did not stall"),
            _ = requested(&server, "/context/") => {}
        }
        assert!(timeout(Duration::from_millis(100), open(&client)).await.is_err());
    }
    // Both waiters went away. A failed retry must also leave no occupied state.
    server
        .mock_room_event_context()
        .room(room_id())
        .respond_with_code_and_json(
            404,
            serde_json::json!({"errcode":"M_NOT_FOUND","error":"missing"}),
        )
        .mock_once()
        .mount()
        .await;
    assert!(timeout(PROMPT, open(&client)).await.unwrap().is_err());
    server
        .mock_room_event_context()
        .room(room_id())
        .with_delay(Duration::from_millis(100))
        .ok(context(&f))
        .mock_once()
        .mount()
        .await;
    let (a, b) =
        timeout(PROMPT, async { tokio::join!(open(&client), open(&client)) }).await.unwrap();
    assert_eq!(a.unwrap().events().await.unwrap().len(), 1);
    assert_eq!(b.unwrap().events().await.unwrap().len(), 1);
}

#[async_test]
async fn test_live_redaction() {
    let (server, client, f) = setup().await;
    let (room, _handles) = client.event_cache().unwrap().room(room_id()).await.unwrap();
    server
        .mock_room_event_context()
        .room(room_id())
        .with_delay(DELAY)
        .ok(context(&f))
        .mock_once()
        .mount()
        .await;
    let (focused, ()) = tokio::join!(open(&client), async {
        requested(&server, "/context/").await;
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id())
                    .add_timeline_event(f.redaction(target()).event_id(event_id!("$delete"))),
            )
            .await;
        assert!(
            room.events().await.unwrap().iter().any(|e| e.event_id() == Some(event_id!("$delete")))
        );
    });
    assert!(focused.unwrap().events().await.unwrap()[0].raw().deserialize().unwrap().is_redacted());
}

#[async_test]
async fn test_known_deletions() {
    let (server, client, f) = setup().await;
    let cache = client.event_cache().unwrap();
    server
        .mock_room_event_context()
        .room(room_id())
        .with_delay(DELAY)
        .ok(context(&f))
        .mock_once()
        .mount()
        .await;
    let (focused, ()) = tokio::join!(open(&client), async {
        requested(&server, "/context/").await;
        cache.apply_known_redactions(room_id(), &[target().to_owned()]).await.unwrap();
    });
    let focused = focused.unwrap();
    let older = event_id!("$older");
    server
        .mock_room_messages()
        .with_delay(DELAY)
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![f.text_msg("deleted").event_id(older).into_raw_timeline()]))
        .mock_once()
        .mount()
        .await;
    let (snapshot, mut updates) = focused.subscribe().await.unwrap();
    let mut shown = imbl::Vector::from(snapshot);
    let (page, ()) = tokio::join!(focused.paginate_backwards(10), async {
        requested(&server, "/messages").await;
        cache.apply_known_redactions(room_id(), &[older.to_owned()]).await.unwrap();
    });
    assert!(page.unwrap().events[0].raw().deserialize().unwrap().is_redacted());
    for diff in timeout(PROMPT, updates.recv()).await.unwrap().unwrap().diffs {
        diff.apply(&mut shown);
        assert!(shown.iter().all(|e| e.raw().deserialize().unwrap().is_redacted()));
    }
    assert_eq!(shown.len(), 2);
    let events = focused.events().await.unwrap();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| e.raw().deserialize().unwrap().is_redacted()));
    cache.clear_all_rooms().await.unwrap();
    server
        .mock_room_event_context()
        .room(room_id())
        .ok(context(&f).events_before(vec![f.text_msg("deleted").event_id(older).into_event()]))
        .mock_once()
        .mount()
        .await;
    assert!(
        open(&client).await.unwrap().events().await.unwrap().iter().all(|e| e
            .raw()
            .deserialize()
            .unwrap()
            .is_redacted())
    );
}

#[async_test]
async fn test_ignore_stale() {
    let (server, client, f) = setup().await;
    let cache = client.event_cache().unwrap();
    let (room, _handles) = cache.room(room_id()).await.unwrap();
    let (_, mut changes) = room.subscribe().await.unwrap();
    let ignored = user_id!("@ignored:example.org");
    let response =
        || context(&f).events_before(vec![f.text_msg("ignored").sender(ignored).into_event()]);
    server.mock_room_event_context().room(room_id()).ok(response()).mock_once().mount().await;
    let focused = open(&client).await.unwrap();
    assert_eq!(focused.events().await.unwrap().len(), 2);
    server
        .mock_sync()
        .ok_and_run(&client, |sync| {
            sync.add_global_account_data(f.ignored_user_list([ignored.to_owned()]));
        })
        .await;
    timeout(PROMPT, changes.recv()).await.unwrap().unwrap();
    assert!(room.events().await.unwrap().is_empty());
    server.mock_room_event_context().room(room_id()).ok(response()).mock_once().mount().await;
    let reopened = open(&client).await.unwrap();
    for view in [focused, reopened] {
        let events = view.events().await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_id(), Some(target()));
    }
}

#[async_test]
async fn test_thread_page_checks_deletions_and_never_blocks_a_clear() {
    use matrix_sdk::test_utils::mocks::RoomRelationsResponseTemplate;

    let (server, client, f) = setup().await;
    let cache = client.event_cache().unwrap();
    let root = event_id!("$root");
    let older = event_id!("$earlier");
    let newer = event_id!("$later");
    server
        .mock_room_event_context()
        .room(room_id())
        .ok(RoomContextResponseTemplate::new(
            f.text_msg("target").event_id(target()).in_thread(root, older).into_event(),
        )
        .start("before")
        .end("after"))
        .mock_once()
        .mount()
        .await;
    let focused = open(&client).await.unwrap();
    for (from, id) in [("before", older), ("after", newer)] {
        server
            .mock_room_relations()
            .match_from(from)
            .with_delay(DELAY)
            .ok(RoomRelationsResponseTemplate::default()
                .events(vec![
                    f.text_msg("stale").event_id(id).in_thread(root, root).into_raw_timeline(),
                ])
                .next_batch("more"))
            .mock_once()
            .mount()
            .await;
    }
    let (page, ()) = tokio::join!(focused.paginate_backwards(10), async {
        requested(&server, "/relations/").await;
        timeout(
            Duration::from_millis(500),
            cache.apply_known_redactions(room_id(), &[older.to_owned()]),
        )
        .await
        .unwrap()
        .unwrap();
    });
    assert!(page.unwrap().events[0].raw().deserialize().unwrap().is_redacted());
    let (page, ()) = tokio::join!(focused.paginate_forwards(10), async {
        timeout(PROMPT, async {
            while server
                .server()
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.url.path().contains("/relations/"))
                .count()
                < 2
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        timeout(Duration::from_millis(500), cache.clear_all_rooms()).await.unwrap().unwrap();
    });
    assert!(page.is_err());
    let events = focused.events().await.unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].event_id(), Some(target()));
}
