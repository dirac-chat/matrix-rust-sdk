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
