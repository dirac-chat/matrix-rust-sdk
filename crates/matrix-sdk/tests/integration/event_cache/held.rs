// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//! A held room (`RoomEventCache::hold`) keeps its loaded events over a sync
//! with a gap, and fills the gap in place.

use std::{sync::Arc, time::Duration};

use assert_matches::assert_matches;
use eyeball_im::VectorDiff;
use matrix_sdk::{
    MemoryStore as MemoryStateStore, ThreadingSupport, assert_let_timeout,
    cross_process_lock::CrossProcessLockConfig,
    event_cache::{
        EventFocusThreadMode, GapFill, InnerGap, RoomEventCacheGapFilled, RoomEventCacheUpdate,
        ThreadEventCacheUpdate, TimelineVectorDiffs,
    },
    store::StoreConfig,
    test_utils::mocks::{
        MatrixMockServer, RoomContextResponseTemplate, RoomMessagesResponseTemplate,
    },
};
use matrix_sdk_base::event_cache::{Event, store::MemoryStore};
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{OwnedEventId, OwnedUserId, event_id, room_id, user_id};
use tokio::sync::broadcast;

/// The next timeline diffs of the room, skipping its other updates.
async fn next_diffs(
    stream: &mut broadcast::Receiver<RoomEventCacheUpdate>,
) -> Vec<VectorDiff<Event>> {
    loop {
        assert_let_timeout!(Ok(update) = stream.recv());
        if let RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) =
            update
        {
            return diffs;
        }
    }
}

fn ids(events: &[Event]) -> Vec<String> {
    events.iter().map(|event| event.event_id().unwrap().to_string()).collect()
}

fn owned(ids: &[&str]) -> Vec<OwnedEventId> {
    ids.iter().map(|id| OwnedEventId::try_from(*id).unwrap()).collect()
}

#[async_test]
async fn test_a_held_room_keeps_its_events_over_a_gap_and_fills_it_in_place() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!held:example.org");
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));

    let event_cache = client.event_cache().unwrap();

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("1").event_id(event_id!("$1")))
                .add_timeline_event(f.text_msg("2").event_id(event_id!("$2")))
                .set_timeline_prev_batch("front".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let (room_event_cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    let (events, mut stream) = room_event_cache.subscribe().await.unwrap();
    if events.is_empty() {
        next_diffs(&mut stream).await;
    }
    assert_eq!(ids(&room_event_cache.events().await.unwrap()), ["$1", "$2"]);

    let hold = room_event_cache.hold().await.unwrap();

    // Away for longer than the sync's limit: the sync has a gap.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("5").event_id(event_id!("$5")))
                .add_timeline_event(f.text_msg("6").event_id(event_id!("$6")))
                .set_timeline_prev_batch("gap".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let diffs = next_diffs(&mut stream).await;
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert_matches!(&diffs[0], VectorDiff::Append { values } => {
        assert_eq!(ids(&values.iter().cloned().collect::<Vec<_>>()), ["$5", "$6"]);
    });
    assert_eq!(ids(&room_event_cache.events().await.unwrap()), ["$1", "$2", "$5", "$6"]);
    assert_eq!(
        room_event_cache.inner_gaps().await.unwrap(),
        [InnerGap { token: "gap".to_owned(), events_after: owned(&["$5", "$6"]) }]
    );

    // The first part of the gap comes in before the events after it.
    server
        .mock_room_messages()
        .match_from("gap")
        .ok(RoomMessagesResponseTemplate::default()
            .end_token("gap2")
            .events(vec![f.text_msg("4").event_id(event_id!("$4"))]))
        .mock_once()
        .mount()
        .await;
    let filled = room_event_cache.pagination().fill_gap_before(event_id!("$6"), 20).await.unwrap();
    assert_eq!(filled, GapFill::Narrowed);
    let diffs = next_diffs(&mut stream).await;
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert_matches!(&diffs[0], VectorDiff::Insert { index: 2, value } => {
        assert_eq!(value.event_id(), Some(event_id!("$4")));
    });
    assert_eq!(
        room_event_cache.inner_gaps().await.unwrap(),
        [InnerGap { token: "gap2".to_owned(), events_after: owned(&["$4", "$5", "$6"]) }]
    );

    // The rest reaches the events loaded before the gap: the batch is cut
    // there, none of them moves, and the gap is gone.
    server
        .mock_room_messages()
        .match_from("gap2")
        .ok(RoomMessagesResponseTemplate::default().end_token("gap3").events(vec![
            f.text_msg("3").event_id(event_id!("$3")),
            f.text_msg("2").event_id(event_id!("$2")),
            f.text_msg("1").event_id(event_id!("$1")),
        ]))
        .mock_once()
        .mount()
        .await;
    let filled = room_event_cache.pagination().fill_gap_before(event_id!("$4"), 20).await.unwrap();
    assert_eq!(filled, GapFill::Closed);
    let diffs = next_diffs(&mut stream).await;
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert_matches!(&diffs[0], VectorDiff::Insert { index: 2, value } => {
        assert_eq!(value.event_id(), Some(event_id!("$3")));
    });
    assert_eq!(
        ids(&room_event_cache.events().await.unwrap()),
        ["$1", "$2", "$3", "$4", "$5", "$6"]
    );
    assert!(room_event_cache.inner_gaps().await.unwrap().is_empty());
    assert_eq!(
        room_event_cache.pagination().fill_gap_before(event_id!("$4"), 20).await.unwrap(),
        GapFill::NoGap
    );

    // A back-pagination goes on from the oldest loaded event.
    server
        .mock_room_messages()
        .match_from("front")
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![f.text_msg("0").event_id(event_id!("$0"))]))
        .mock_once()
        .mount()
        .await;
    let outcome = room_event_cache.pagination().run_backwards_once(20).await.unwrap();
    assert!(outcome.reached_start);
    let diffs = next_diffs(&mut stream).await;
    assert_matches!(&diffs[0], VectorDiff::Insert { index: 0, value } => {
        assert_eq!(value.event_id(), Some(event_id!("$0")));
    });

    // Let go, the room shrinks again on the next gap.
    drop(hold);
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("9").event_id(event_id!("$9")))
                .set_timeline_prev_batch("gap4".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let diffs = next_diffs(&mut stream).await;
    assert_matches!(&diffs[0], VectorDiff::Clear, "{diffs:?}");
}

#[async_test]
async fn test_a_held_room_fills_the_gap_its_back_pagination_does_not_take() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!held:example.org");
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));

    let event_cache = client.event_cache().unwrap();

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("1").event_id(event_id!("$1")))
                .set_timeline_prev_batch("front".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let (room_event_cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    let (events, mut stream) = room_event_cache.subscribe().await.unwrap();
    if events.is_empty() {
        next_diffs(&mut stream).await;
    }
    let _hold = room_event_cache.hold().await.unwrap();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("5").event_id(event_id!("$5")))
                .set_timeline_prev_batch("gap".to_owned())
                .set_timeline_limited(),
        )
        .await;
    next_diffs(&mut stream).await;

    // The homeserver says the room starts before `$1`: the start is reached,
    // though the gap between `$1` and `$5` is still there.
    server
        .mock_room_messages()
        .match_from("front")
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![f.text_msg("0").event_id(event_id!("$0"))]))
        .mock_once()
        .mount()
        .await;
    let outcome = room_event_cache.pagination().run_backwards_once(20).await.unwrap();
    assert!(outcome.reached_start);
    assert_eq!(ids(&room_event_cache.events().await.unwrap()), ["$0", "$1", "$5"]);
    assert_eq!(
        room_event_cache.inner_gaps().await.unwrap(),
        [InnerGap { token: "gap".to_owned(), events_after: owned(&["$5"]) }]
    );
}

#[async_test]
async fn test_a_limited_sync_from_a_loaded_event_has_no_gap() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!restart:example.org");
    let own = client.user_id().unwrap().to_owned();
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));

    let event_cache = client.event_cache().unwrap();

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("1").event_id(event_id!("$1")))
                .add_timeline_event(f.text_msg("2").event_id(event_id!("$2")))
                .set_timeline_prev_batch("front".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let (room_event_cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    let (events, mut stream) = room_event_cache.subscribe().await.unwrap();
    if events.is_empty() {
        next_diffs(&mut stream).await;
    }

    // A sync started again repeats the newest events, limited: it starts at
    // `$2`, which is loaded, so nothing is missing before it, held or not.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("2").event_id(event_id!("$2")))
                .add_timeline_event(f.text_msg("3").event_id(event_id!("$3")))
                .set_timeline_prev_batch("again".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let diffs = next_diffs(&mut stream).await;
    assert!(diffs.iter().all(|diff| !matches!(diff, VectorDiff::Clear)), "{diffs:?}");
    assert_eq!(ids(&room_event_cache.events().await.unwrap()), ["$1", "$2", "$3"]);
    assert!(room_event_cache.inner_gaps().await.unwrap().is_empty());

    // An own event may have come from the send queue ahead of events still
    // unknown: starting from it proves nothing, the gap stays.
    let _hold = room_event_cache.hold().await.unwrap();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("mine").sender(&own).event_id(event_id!("$mine"))),
        )
        .await;
    next_diffs(&mut stream).await;
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("mine").sender(&own).event_id(event_id!("$mine")))
                .add_timeline_event(f.text_msg("4").event_id(event_id!("$4")))
                .set_timeline_prev_batch("again2".to_owned())
                .set_timeline_limited(),
        )
        .await;
    next_diffs(&mut stream).await;
    assert_eq!(
        room_event_cache.inner_gaps().await.unwrap(),
        [InnerGap { token: "again2".to_owned(), events_after: owned(&["$mine", "$4"]) }]
    );
}

#[async_test]
async fn test_ignoring_a_user_removes_their_events_from_a_held_room_in_place() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!held:example.org");
    let other_room_id = room_id!("!other:example.org");
    let dexter = user_id!("@dexter:example.org");
    let ivan = user_id!("@ivan:example.org");
    let f = EventFactory::new().room(room_id);

    let event_cache = client.event_cache().unwrap();

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("1").sender(ivan).event_id(event_id!("$1")))
                .add_timeline_event(f.text_msg("2").sender(dexter).event_id(event_id!("$2")))
                .add_timeline_event(f.text_msg("3").sender(ivan).event_id(event_id!("$3"))),
        )
        .await;
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(other_room_id).add_timeline_event(
                f.text_msg("4").sender(ivan).room(other_room_id).event_id(event_id!("$4")),
            ),
        )
        .await;

    let (room_event_cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    let (events, mut stream) = room_event_cache.subscribe().await.unwrap();
    if events.is_empty() {
        next_diffs(&mut stream).await;
    }
    assert_eq!(ids(&room_event_cache.events().await.unwrap()), ["$1", "$2", "$3"]);
    let hold = room_event_cache.hold().await.unwrap();

    server
        .mock_sync()
        .ok_and_run(&client, |sync_builder| {
            sync_builder.add_global_account_data(f.ignored_user_list([dexter.to_owned()]));
        })
        .await;

    // Only dexter's event goes, in place: no clear, the others stay.
    let diffs = next_diffs(&mut stream).await;
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert_matches!(&diffs[0], VectorDiff::Remove { index: 1 });
    assert_eq!(ids(&room_event_cache.events().await.unwrap()), ["$1", "$3"]);

    // A room that is not held is cleared, as upstream does.
    let (other_cache, _other_drop_handles) = event_cache.room(other_room_id).await.unwrap();
    assert!(other_cache.events().await.unwrap().is_empty());

    // Dexter is no longer ignored: their events were never received, so the
    // held room shows what it shows until it is let go, and then forgets.
    server
        .mock_sync()
        .ok_and_run(&client, |sync_builder| {
            sync_builder.add_global_account_data(f.ignored_user_list(Vec::<OwnedUserId>::new()));
        })
        .await;
    assert_eq!(ids(&room_event_cache.events().await.unwrap()), ["$1", "$3"]);
    drop(hold);
    let diffs = next_diffs(&mut stream).await;
    assert_matches!(&diffs[0], VectorDiff::Clear);
    assert!(room_event_cache.events().await.unwrap().is_empty());
}

#[async_test]
async fn test_ignoring_a_user_removes_their_events_from_an_event_focused_timeline_in_place() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!held:example.org");
    let dexter = user_id!("@dexter:example.org");
    let ivan = user_id!("@ivan:example.org");
    let f = EventFactory::new().room(room_id);

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("live").sender(ivan).event_id(event_id!("$live"))),
        )
        .await;
    server
        .mock_room_event_context()
        .room(room_id)
        .match_event_id()
        .ok(RoomContextResponseTemplate::new(
            f.text_msg("c").sender(ivan).event_id(event_id!("$c")).into_event(),
        )
        .events_before(vec![
            f.text_msg("b").sender(dexter).event_id(event_id!("$b")).into_event(),
            f.text_msg("a").sender(ivan).event_id(event_id!("$a")).into_event(),
        ])
        .events_after(vec![f.text_msg("d").sender(dexter).event_id(event_id!("$d")).into_event()])
        .start("before")
        .end("after"))
        .mock_once()
        .mount()
        .await;

    let event_cache = client.event_cache().unwrap();
    let (room_event_cache, _room_drop_handles) = event_cache.room(room_id).await.unwrap();
    let (focused, _drop_handles) = event_cache
        .event_focused(room_id, event_id!("$c"), EventFocusThreadMode::Automatic, 10)
        .await
        .unwrap();
    let (events, mut stream) = focused.subscribe().await.unwrap();
    assert_eq!(ids(&events), ["$a", "$b", "$c", "$d"]);
    let _hold = room_event_cache.hold().await.unwrap();

    server
        .mock_sync()
        .ok_and_run(&client, |sync_builder| {
            sync_builder.add_global_account_data(f.ignored_user_list([dexter.to_owned()]));
        })
        .await;

    // Dexter's events go, in place: no clear and no new `/context` (mocked
    // once), the others stay.
    assert_let_timeout!(Ok(TimelineVectorDiffs { diffs, .. }) = stream.recv());
    assert!(diffs.iter().all(|diff| matches!(diff, VectorDiff::Remove { .. })), "{diffs:?}");
    assert_eq!(ids(&focused.events().await.unwrap()), ["$a", "$c"]);
}

/// The next timeline diffs of the thread, skipping its other updates.
async fn next_thread_diffs(
    stream: &mut matrix_sdk::event_cache::Subscriber<ThreadEventCacheUpdate>,
) -> Vec<VectorDiff<Event>> {
    loop {
        assert_let_timeout!(Ok(update) = stream.recv());
        if let ThreadEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs { diffs, .. }) =
            update
        {
            return diffs;
        }
    }
}

#[async_test]
async fn test_a_held_thread_keeps_its_replies_over_a_gap_and_loses_ignored_ones_in_place() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .on_builder(|builder| {
            builder.with_threading_support(ThreadingSupport::Enabled { with_subscriptions: false })
        })
        .build()
        .await;
    let room_id = room_id!("!held:example.org");
    let root = event_id!("$root");
    let ivan = user_id!("@ivan:example.org");
    let dexter = user_id!("@dexter:example.org");
    let f = EventFactory::new().room(room_id);
    let reply = |text: &str, id: &str, sender: &ruma::UserId| {
        f.text_msg(text)
            .sender(sender)
            .in_thread(root, root)
            .event_id(&OwnedEventId::try_from(id).unwrap())
            .into_raw_sync()
    };

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_bulk(vec![reply("1", "$1", ivan), reply("2", "$2", dexter)]),
        )
        .await;
    let event_cache = client.event_cache().unwrap();
    let (room_event_cache, _room_drop_handles) = event_cache.room(room_id).await.unwrap();
    let (thread, _drop_handles) = event_cache.thread(room_id, root).await.unwrap();
    let (events, mut stream) = thread.subscribe().await.unwrap();
    if events.is_empty() {
        next_thread_diffs(&mut stream).await;
    }
    let _room_hold = room_event_cache.hold().await.unwrap();
    let _hold = thread.hold().await.unwrap();

    // Away for longer than the sync's limit: the replies before stay.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_bulk(vec![reply("5", "$5", ivan), reply("6", "$6", ivan)])
                .set_timeline_prev_batch("gap".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let diffs = next_thread_diffs(&mut stream).await;
    assert!(diffs.iter().all(|diff| !matches!(diff, VectorDiff::Clear)), "{diffs:?}");
    let (events, _) = thread.subscribe().await.unwrap();
    assert_eq!(ids(&events), ["$1", "$2", "$5", "$6"]);

    // Ignoring dexter takes their reply out, in place.
    server
        .mock_sync()
        .ok_and_run(&client, |sync_builder| {
            sync_builder.add_global_account_data(f.ignored_user_list([dexter.to_owned()]));
        })
        .await;
    let diffs = next_thread_diffs(&mut stream).await;
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert_matches!(&diffs[0], VectorDiff::Remove { index: 1 });
    let (events, _) = thread.subscribe().await.unwrap();
    assert_eq!(ids(&events), ["$1", "$5", "$6"]);
}

#[async_test]
async fn test_a_thread_loaded_from_the_store_never_shows_an_ignored_user() {
    let state_store = Arc::new(MemoryStateStore::new());
    let event_cache_store = MemoryStore::new();
    let server = MatrixMockServer::new().await;
    let client_on_the_stores = || {
        let state_store = state_store.clone();
        let event_cache_store = event_cache_store.clone();
        server
            .client_builder()
            .on_builder(move |builder| {
                builder
                    .with_threading_support(ThreadingSupport::Enabled { with_subscriptions: false })
                    .store_config(
                        StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                            holder_name: "one".to_owned(),
                        })
                        .state_store(state_store)
                        .event_cache_store(event_cache_store),
                    )
            })
            .build()
    };
    let room_id = room_id!("!held:example.org");
    let root = event_id!("$root");
    let ivan = user_id!("@ivan:example.org");
    let dexter = user_id!("@dexter:example.org");
    let f = EventFactory::new().room(room_id);
    let reply = |text: &str, id: &str, sender: &ruma::UserId| {
        f.text_msg(text)
            .sender(sender)
            .in_thread(root, root)
            .event_id(&OwnedEventId::try_from(id).unwrap())
            .into_raw_sync()
    };

    // A run that stores the thread.
    {
        let client = client_on_the_stores().await;
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_bulk(vec![reply("1", "$1", ivan), reply("2", "$2", dexter)]),
            )
            .await;
        let (thread, _drop_handles) =
            client.event_cache().unwrap().thread(room_id, root).await.unwrap();
        let (events, mut stream) = thread.subscribe().await.unwrap();
        if events.len() < 2 {
            next_thread_diffs(&mut stream).await;
        }
        assert_eq!(ids(&thread.subscribe().await.unwrap().0), ["$1", "$2"]);
    }

    // The next run holds the room, and dexter is ignored before the thread is
    // opened: its events are only in the store.
    let client = client_on_the_stores().await;
    let event_cache = client.event_cache().unwrap();
    let (room_event_cache, _room_drop_handles) = event_cache.room(room_id).await.unwrap();
    let _hold = room_event_cache.hold().await.unwrap();
    server
        .mock_sync()
        .ok_and_run(&client, |sync_builder| {
            sync_builder.add_global_account_data(f.ignored_user_list([dexter.to_owned()]));
        })
        .await;

    let (thread, _drop_handles) = event_cache.thread(room_id, root).await.unwrap();
    let (events, _stream) = thread.subscribe().await.unwrap();
    assert_eq!(ids(&events), ["$1"]);
    // Nor does paging back bring it.
    let _ = thread.pagination().run_backwards_once(20).await;
    assert_eq!(ids(&thread.subscribe().await.unwrap().0), ["$1"]);
}

/// The room list's first answer brings a room's newest event alone, with a
/// gap before it; the timeline's limited answer then brings the events
/// before it too, with a gap of its own. The two gaps stand for the same
/// missing events: only the newer stays, and paging back leaves no gap
/// between events that follow each other.
#[async_test]
async fn test_two_gaps_in_a_row_are_one() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!two:example.org");
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));
    let event_cache = client.event_cache().unwrap();

    // The room holds an event already (its join, say).
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("x").event_id(event_id!("$x"))),
        )
        .await;
    let (room_event_cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    let (events, mut stream) = room_event_cache.subscribe().await.unwrap();
    if events.is_empty() {
        next_diffs(&mut stream).await;
    }
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("3").event_id(event_id!("$3")))
                .set_timeline_prev_batch("single".to_owned())
                .set_timeline_limited(),
        )
        .await;
    next_diffs(&mut stream).await;
    let _hold = room_event_cache.hold().await.unwrap();

    // A back-pagination is under way from the first gap (the view opened)
    // when the timeline's limited answer comes.
    server
        .mock_room_messages()
        .match_from("single")
        .with_delay(Duration::from_millis(300))
        .ok(RoomMessagesResponseTemplate::default().events(vec![
            f.text_msg("2").event_id(event_id!("$2")),
            f.text_msg("1").event_id(event_id!("$1")),
            f.text_msg("0").event_id(event_id!("$0")),
        ]))
        .mount()
        .await;
    server
        .mock_room_messages()
        .match_from("batch")
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![f.text_msg("0").event_id(event_id!("$0"))]))
        .mount()
        .await;
    let pagination = room_event_cache.pagination();
    let paging = tokio::spawn(async move { pagination.run_backwards_once(20).await });
    tokio::time::sleep(Duration::from_millis(100)).await;

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("1").event_id(event_id!("$1")))
                .add_timeline_event(f.text_msg("2").event_id(event_id!("$2")))
                .add_timeline_event(f.text_msg("3").event_id(event_id!("$3")))
                .set_timeline_prev_batch("batch".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let _ = paging.await.unwrap();
    let _ = room_event_cache.pagination().run_backwards_once(20).await;
    let _ = room_event_cache.pagination().run_backwards_once(20).await;
    assert_eq!(room_event_cache.inner_gaps().await.unwrap(), []);
    let events = ids(&room_event_cache.events().await.unwrap());
    assert_eq!(&events[events.len() - 4..], ["$0", "$1", "$2", "$3"]);
}

/// A back-pagination of a room that holds nothing asks from the end of the
/// room once no sync has brought a token in time (a busy homeserver). A sync
/// with a gap that comes before the answer brings newer events: the answer
/// never goes in front of them, and paging back reaches every event in order.
#[async_test]
async fn test_a_page_asked_from_the_end_never_goes_after_a_gap_that_came_meanwhile() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!late:example.org");
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));
    let event_cache = client.event_cache().unwrap();

    // The room is known, with nothing in its timeline yet.
    server.sync_room(&client, JoinedRoomBuilder::new(room_id)).await;
    let (room_event_cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    assert!(room_event_cache.events().await.unwrap().is_empty());

    // The gap's pages, the newest first.
    server
        .mock_room_messages()
        .match_from("gap")
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![
                f.text_msg("4").event_id(event_id!("$4")),
                f.text_msg("3").event_id(event_id!("$3")),
            ])
            .end_token("more"))
        .mount()
        .await;
    server
        .mock_room_messages()
        .match_from("more")
        .ok(RoomMessagesResponseTemplate::default().events(vec![
            f.text_msg("2").event_id(event_id!("$2")),
            f.text_msg("1").event_id(event_id!("$1")),
            f.text_msg("0").event_id(event_id!("$0")),
        ]))
        .mount()
        .await;
    // Asked from the end, when the newest event was the third: the answer
    // comes late.
    server
        .mock_room_messages()
        .with_delay(Duration::from_millis(1_000))
        .ok(RoomMessagesResponseTemplate::default().events(vec![
            f.text_msg("2").event_id(event_id!("$2")),
            f.text_msg("1").event_id(event_id!("$1")),
            f.text_msg("0").event_id(event_id!("$0")),
        ]))
        // Only for a request from no token.
        .with_priority(10)
        .mount()
        .await;

    // The pagination waits for a token from a sync, in vain, then asks from
    // the end of the room.
    let pagination = room_event_cache.pagination();
    let paging = tokio::spawn(async move { pagination.run_backwards_once(20).await });
    tokio::time::sleep(Duration::from_millis(3_400)).await;

    // The sync comes meanwhile, after more events than its limit.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("5").event_id(event_id!("$5")))
                .set_timeline_prev_batch("gap".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let _ = paging.await.unwrap().unwrap();
    let _ = room_event_cache.pagination().run_backwards_once(20).await.unwrap();

    assert_eq!(
        ids(&room_event_cache.events().await.unwrap()),
        ["$0", "$1", "$2", "$3", "$4", "$5"]
    );
}

#[async_test]
async fn test_a_timeline_from_a_loaded_event_closes_the_gaps_after_it() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!held:example.org");
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));
    let event_cache = client.event_cache().unwrap();

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("1").event_id(event_id!("$1")))
                .add_timeline_event(f.text_msg("2").event_id(event_id!("$2"))),
        )
        .await;
    let (room_event_cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    let (events, mut stream) = room_event_cache.subscribe().await.unwrap();
    if events.is_empty() {
        next_diffs(&mut stream).await;
    }
    let _hold = room_event_cache.hold().await.unwrap();

    // A sync started again: the room list's answer carries the newest event
    // alone, with a gap before it,
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("4").event_id(event_id!("$4")))
                .set_timeline_prev_batch("list".to_owned())
                .set_timeline_limited(),
        )
        .await;
    next_diffs(&mut stream).await;
    assert_eq!(room_event_cache.inner_gaps().await.unwrap().len(), 1);

    // and the room's own answer goes back to an event already loaded: nothing
    // is missing any more.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("2").event_id(event_id!("$2")))
                .add_timeline_event(f.text_msg("3").event_id(event_id!("$3")))
                .add_timeline_event(f.text_msg("4").event_id(event_id!("$4")))
                .set_timeline_prev_batch("room".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let diffs = next_diffs(&mut stream).await;
    assert!(diffs.iter().all(|diff| !matches!(diff, VectorDiff::Clear)), "{diffs:?}");
    assert_eq!(room_event_cache.inner_gaps().await.unwrap(), []);
    assert_eq!(ids(&room_event_cache.events().await.unwrap()), ["$1", "$2", "$3", "$4"]);
}

/// The events of the next filled gap told of.
async fn next_filled(stream: &mut broadcast::Receiver<RoomEventCacheGapFilled>) -> Vec<String> {
    assert_let_timeout!(Ok(filled) = stream.recv());
    ids(&filled.events)
}

#[async_test]
async fn test_the_events_a_sync_left_out_are_told_of_and_older_history_is_not() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let event_cache = client.event_cache().unwrap();
    let mut filled = event_cache.subscribe_to_filled_gaps();

    // One room is held, the other is not and unloads its older events.
    for (room_id, held) in
        [(room_id!("!held:example.org"), true), (room_id!("!other:example.org"), false)]
    {
        let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_event(f.text_msg("1").event_id(event_id!("$1")))
                    .set_timeline_prev_batch(format!("front {held}"))
                    .set_timeline_limited(),
            )
            .await;
        let (cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
        let hold = if held { Some(cache.hold().await.unwrap()) } else { None };

        // The room's history, from before the first event known.
        server
            .mock_room_messages()
            .match_from(&format!("front {held}"))
            .ok(RoomMessagesResponseTemplate::default()
                .end_token(format!("older {held}"))
                .events(vec![f.text_msg("0").event_id(event_id!("$0"))]))
            .mock_once()
            .mount()
            .await;
        cache.pagination().run_backwards_once(20).await.unwrap();

        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_event(f.text_msg("4").event_id(event_id!("$4")))
                    .set_timeline_prev_batch(format!("gap {held}"))
                    .set_timeline_limited(),
            )
            .await;
        server
            .mock_room_messages()
            .match_from(&format!("gap {held}"))
            .ok(RoomMessagesResponseTemplate::default().end_token(format!("end {held}")).events(
                vec![
                    f.text_msg("3").event_id(event_id!("$3")),
                    f.text_msg("2").event_id(event_id!("$2")),
                    f.text_msg("1").event_id(event_id!("$1")),
                ],
            ))
            .mock_once()
            .mount()
            .await;
        if held {
            cache.pagination().fill_gap_before(event_id!("$4"), 20).await.unwrap();
        } else {
            cache.pagination().run_backwards_once(20).await.unwrap();
        }

        // The first told of: not `$0`, nor `$1` that came again.
        assert_eq!(next_filled(&mut filled).await, ["$2", "$3"], "held: {held}");
        assert!(filled.is_empty());
        drop(hold);
    }
}

/// In a room that is not held, which keeps only its last chunk loaded, a
/// back-pagination (the one of the read receipts, say) whose page does not
/// reach back to the stored events tells of what the sync left out all the
/// same: events are stored before the gap. The room's history is not told of.
#[async_test]
async fn test_what_a_sync_left_out_is_told_of_when_the_page_does_not_reach_stored_events() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!unloaded:example.org");
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));
    let event_cache = client.event_cache().unwrap();
    let mut filled = event_cache.subscribe_to_filled_gaps();

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("1").event_id(event_id!("$1")))
                .add_timeline_event(f.text_msg("2").event_id(event_id!("$2")))
                .set_timeline_prev_batch("history".to_owned())
                .set_timeline_limited(),
        )
        .await;
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("6").event_id(event_id!("$6")))
                .set_timeline_prev_batch("gap".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let (cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    assert_eq!(ids(&cache.events().await.unwrap()), ["$6"], "unloaded to its last chunk");

    server
        .mock_room_messages()
        .match_from("gap")
        .ok(RoomMessagesResponseTemplate::default().end_token("gap2").events(vec![
            f.text_msg("5").event_id(event_id!("$5")),
            f.text_msg("4").event_id(event_id!("$4")),
        ]))
        .mock_once()
        .mount()
        .await;
    cache.pagination().run_backwards_once(20).await.unwrap();
    assert_eq!(next_filled(&mut filled).await, ["$4", "$5"]);

    // Narrowed: what is left of the gap still has events stored before it.
    server
        .mock_room_messages()
        .match_from("gap2")
        .ok(RoomMessagesResponseTemplate::default()
            .end_token("gap3")
            .events(vec![f.text_msg("3").event_id(event_id!("$3"))]))
        .mock_once()
        .mount()
        .await;
    cache.pagination().run_backwards_once(20).await.unwrap();
    assert_eq!(next_filled(&mut filled).await, ["$3"]);
    assert!(filled.is_empty());

    // Further back, the stored events and then the room's history, which is
    // not told of.
    server
        .mock_room_messages()
        .match_from("gap3")
        .ok(RoomMessagesResponseTemplate::default())
        .mock_once()
        .mount()
        .await;
    server
        .mock_room_messages()
        .match_from("history")
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![f.text_msg("0").event_id(event_id!("$0"))]))
        .mock_once()
        .mount()
        .await;
    for _ in 0..4 {
        if cache.pagination().run_backwards_once(20).await.unwrap().reached_start {
            break;
        }
    }
    assert!(ids(&cache.events().await.unwrap()).starts_with(&["$0".to_owned()]));
    assert!(filled.is_empty(), "the room's history was told of");
}

/// A sync may tell that it skipped events without bringing any: the homeserver
/// leaves out what an ignored user wrote last. The gap is then after every
/// loaded event, and no diff tells of it: the holder is told all the same, and
/// fills it.
#[async_test]
async fn test_a_gap_after_the_newest_event_is_told_and_filled() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!tail:example.org");
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));
    let event_cache = client.event_cache().unwrap();

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("1").event_id(event_id!("$1"))),
        )
        .await;
    let (room_event_cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    let (events, mut stream) = room_event_cache.subscribe().await.unwrap();
    if events.is_empty() {
        next_diffs(&mut stream).await;
    }
    let _hold = room_event_cache.hold().await.unwrap();

    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .set_timeline_prev_batch("tail".to_owned())
                .set_timeline_limited(),
        )
        .await;
    assert!(next_diffs(&mut stream).await.is_empty());
    assert_eq!(
        room_event_cache.inner_gaps().await.unwrap(),
        [InnerGap { token: "tail".to_owned(), events_after: vec![] }]
    );

    server
        .mock_room_messages()
        .match_from("tail")
        .ok(RoomMessagesResponseTemplate::default()
            .end_token("tail2")
            .events(vec![f.text_msg("3").event_id(event_id!("$3"))]))
        .mock_once()
        .mount()
        .await;
    assert_eq!(
        room_event_cache.pagination().fill_gap("tail", 20).await.unwrap(),
        GapFill::Narrowed
    );
    assert_eq!(ids(&room_event_cache.events().await.unwrap()), ["$1", "$3"]);
    assert_eq!(
        room_event_cache.inner_gaps().await.unwrap(),
        [InnerGap { token: "tail2".to_owned(), events_after: owned(&["$3"]) }]
    );

    server
        .mock_room_messages()
        .match_from("tail2")
        .ok(RoomMessagesResponseTemplate::default().end_token("older").events(vec![
            f.text_msg("2").event_id(event_id!("$2")),
            f.text_msg("1").event_id(event_id!("$1")),
        ]))
        .mock_once()
        .mount()
        .await;
    assert_eq!(room_event_cache.pagination().fill_gap("tail2", 20).await.unwrap(), GapFill::Closed);
    assert_eq!(ids(&room_event_cache.events().await.unwrap()), ["$1", "$2", "$3"]);
    assert_eq!(room_event_cache.inner_gaps().await.unwrap(), []);
}

/// What a sync left out of a room that is not held, as the room list's sync
/// leaves it (its newest event and a gap), is filled in place with one
/// request: the page is cut at the newest event stored before the gap, which
/// is not loaded, so nothing moves, and only those events are told of. A gap
/// that is filled, held, of the room's history, too far back or older than
/// asked for is not asked for at all.
#[async_test]
async fn test_what_a_sync_left_out_of_a_room_not_held_is_filled_in_place() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .on_builder(|builder| {
            builder.with_threading_support(ThreadingSupport::Enabled { with_subscriptions: false })
        })
        .build()
        .await;
    let room_id = room_id!("!quiet:example.org");
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));
    let event_cache = client.event_cache().unwrap();
    let mut filled = event_cache.subscribe_to_filled_gaps();

    // The room's first sync: its history is a gap with nothing before it.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("1").event_id(event_id!("$1")).server_ts(1_000))
                .add_timeline_event(f.text_msg("2").event_id(event_id!("$2")).server_ts(2_000))
                .set_timeline_prev_batch("history".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let (cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    assert_eq!(cache.pagination().fill_left_out(20, 100, None, false).await.unwrap(), None);

    // Then a sync brings only the newest of three.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("5").event_id(event_id!("$5")).server_ts(5_000))
                .set_timeline_prev_batch("gap".to_owned())
                .set_timeline_limited(),
        )
        .await;
    assert_eq!(ids(&cache.events().await.unwrap()), ["$5"], "unloaded to its last chunk");
    // Too far back, or older than asked for: nothing is asked.
    assert_eq!(cache.pagination().fill_left_out(20, 0, None, false).await.unwrap(), None);
    let later = ruma::MilliSecondsSinceUnixEpoch(ruma::UInt::new(6_000).unwrap());
    assert_eq!(cache.pagination().fill_left_out(20, 100, Some(later), false).await.unwrap(), None);

    // A page smaller than what is missing narrows the gap; the next closes it.
    server
        .mock_room_messages()
        .match_from("gap")
        .ok(RoomMessagesResponseTemplate::default()
            .end_token("gap2")
            .events(vec![f.text_msg("4").event_id(event_id!("$4")).server_ts(4_000)]))
        .mock_once()
        .mount()
        .await;
    let since = ruma::MilliSecondsSinceUnixEpoch(ruma::UInt::new(3_000).unwrap());
    assert_eq!(
        cache.pagination().fill_left_out(1, 100, Some(since), false).await.unwrap(),
        Some(GapFill::Narrowed)
    );
    assert_eq!(next_filled(&mut filled).await, ["$4"]);
    // Narrowed, it is no longer the gap the last sync left: only asked for
    // when the caller knows it goes on.
    assert_eq!(cache.pagination().fill_left_out(20, 100, None, false).await.unwrap(), None);
    server
        .mock_room_messages()
        .match_from("gap2")
        .ok(RoomMessagesResponseTemplate::default().end_token("older").events(vec![
            f.text_msg("3").event_id(event_id!("$3")).server_ts(3_000),
            f.text_msg("2").event_id(event_id!("$2")).server_ts(2_000),
            f.text_msg("1").event_id(event_id!("$1")).server_ts(1_000),
        ]))
        .mock_once()
        .mount()
        .await;
    assert_eq!(
        cache.pagination().fill_left_out(20, 100, None, true).await.unwrap(),
        Some(GapFill::Closed)
    );
    assert_eq!(next_filled(&mut filled).await, ["$3"]);
    assert!(filled.is_empty());
    assert_eq!(ids(&cache.events().await.unwrap()), ["$3", "$4", "$5"]);

    // Filled: nothing is asked again (a request would find no mock). Looking
    // for a gap loads what the store holds before: the events before the gap,
    // where they were, and the history before them, the gap it was, which is
    // not asked for either.
    assert_eq!(cache.pagination().fill_left_out(20, 100, None, true).await.unwrap(), None);
    assert_eq!(ids(&cache.events().await.unwrap()), ["$1", "$2", "$3", "$4", "$5"]);
    assert!(filled.is_empty());

    // A held room's gaps are its holder's to fill.
    let held_id = room_id!("!held-quiet:example.org");
    let g = EventFactory::new().room(held_id).sender(user_id!("@other:example.org"));
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(held_id)
                .add_timeline_event(g.text_msg("a").event_id(event_id!("$a"))),
        )
        .await;
    let (held, _drop_handles) = event_cache.room(held_id).await.unwrap();
    let _hold = held.hold().await.unwrap();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(held_id)
                .add_timeline_event(g.text_msg("c").event_id(event_id!("$c")))
                .set_timeline_prev_batch("held gap".to_owned())
                .set_timeline_limited(),
        )
        .await;
    assert_eq!(held.inner_gaps().await.unwrap().len(), 1);
    assert_eq!(held.pagination().fill_left_out(20, 100, None, true).await.unwrap(), None);
}

/// A read of what a sync left out is one request, also for a client that
/// tries again by itself: a wait the homeserver asks for is its caller's.
#[async_test]
async fn test_a_read_of_what_a_sync_left_out_is_not_tried_again_by_itself() {
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .on_builder(|builder| {
            builder
                .request_config(matrix_sdk::config::RequestConfig::new())
                .with_threading_support(ThreadingSupport::Enabled { with_subscriptions: false })
        })
        .build()
        .await;
    let room_id = room_id!("!busy:example.org");
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));
    let event_cache = client.event_cache().unwrap();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("1").event_id(event_id!("$1"))),
        )
        .await;
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("3").event_id(event_id!("$3")))
                .set_timeline_prev_batch("gap".to_owned())
                .set_timeline_limited(),
        )
        .await;
    let (cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
    server.mock_room_messages().error_rate_limited().expect(1).mount().await;
    let started = std::time::Instant::now();
    assert!(cache.pagination().fill_left_out(20, 100, None, false).await.is_err());
    assert!(started.elapsed() < Duration::from_secs(2), "it waited: {:?}", started.elapsed());
    server.server().verify().await;
}

/// The room list's sync stores a room's newest event alone, with a gap before
/// it, and the next run loads only that event. The timeline's limited answer
/// brings it again with the events before it and a gap of its own: the gap
/// only in the store stands for the same missing events and goes too, so
/// that once paging back reaches the start of the room it never comes back
/// to bring the newest events again before the oldest.
#[async_test]
async fn test_a_gap_only_in_the_store_before_a_sync_gap_goes_with_it() {
    let state_store = Arc::new(MemoryStateStore::new());
    let event_cache_store = MemoryStore::new();
    let server = MatrixMockServer::new().await;
    let client_on_the_stores = || {
        let state_store = state_store.clone();
        let event_cache_store = event_cache_store.clone();
        server
            .client_builder()
            .on_builder(move |builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                        holder_name: "one".to_owned(),
                    })
                    .state_store(state_store)
                    .event_cache_store(event_cache_store),
                )
            })
            .build()
    };
    let room_id = room_id!("!stored:example.org");
    let f = EventFactory::new().room(room_id).sender(user_id!("@other:example.org"));

    // A run in which the room list's sync stores the newest event alone.
    {
        let client = client_on_the_stores().await;
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_event(f.text_msg("5").event_id(event_id!("$5")))
                    .set_timeline_prev_batch("list".to_owned())
                    .set_timeline_limited(),
            )
            .await;
        let (cache, _drop_handles) = client.event_cache().unwrap().room(room_id).await.unwrap();
        assert_eq!(ids(&cache.events().await.unwrap()), ["$5"]);
    }

    // The next run loads only that event, and the room is shown when the
    // timeline's limited answer comes.
    let client = client_on_the_stores().await;
    let (cache, _drop_handles) = client.event_cache().unwrap().room(room_id).await.unwrap();
    let _hold = cache.hold().await.unwrap();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("3").event_id(event_id!("$3")))
                .add_timeline_event(f.text_msg("4").event_id(event_id!("$4")))
                .add_timeline_event(f.text_msg("5").event_id(event_id!("$5")))
                .set_timeline_prev_batch("sub".to_owned())
                .set_timeline_limited(),
        )
        .await;

    server
        .mock_room_messages()
        .match_from("sub")
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![
                f.text_msg("2").event_id(event_id!("$2")),
                f.text_msg("1").event_id(event_id!("$1")),
                f.text_msg("0").event_id(event_id!("$0")),
            ])
            .end_token("start"))
        .mount()
        .await;
    server
        .mock_room_messages()
        .match_from("start")
        .ok(RoomMessagesResponseTemplate::default())
        .mount()
        .await;
    // What paging back from the room list's gap brings: the events right
    // before the newest, which are loaded already.
    server
        .mock_room_messages()
        .match_from("list")
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![
                f.text_msg("4").event_id(event_id!("$4")),
                f.text_msg("3").event_id(event_id!("$3")),
            ])
            .end_token("older"))
        .expect(0)
        .mount()
        .await;

    for _ in 0..4 {
        let _ = cache.pagination().run_backwards_once(20).await.unwrap();
    }
    assert_eq!(ids(&cache.events().await.unwrap()), ["$0", "$1", "$2", "$3", "$4", "$5"]);
    assert_eq!(cache.inner_gaps().await.unwrap(), []);
}
