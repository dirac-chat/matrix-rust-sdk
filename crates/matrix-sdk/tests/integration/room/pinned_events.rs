// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
use std::{ops::Not as _, sync::Arc};

use matrix_sdk::{
    Room,
    linked_chunk::{ChunkIdentifier, LinkedChunkId, Position, Update},
    room::IncludeRelations,
    store::StoreConfig,
    test_utils::mocks::{MatrixMockServer, RoomRelationsResponseTemplate},
    timeout::timeout,
};
use matrix_sdk_base::event_cache::store::{EventCacheStore, MemoryStore};
use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
use matrix_sdk_test::{JoinedRoomBuilder, TestRoom, User, async_test, event_factory::EventFactory};
use ruma::{OwnedEventId, event_id, events::StateEventType, owned_event_id};
use tokio::time::Duration;

struct PinningTestSetup {
    event_id: OwnedEventId,
    room: Room,
    client: matrix_sdk::Client,
    server: MatrixMockServer,
}

impl PinningTestSetup {
    async fn new() -> Self {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        let room = server.sync_default_joined_room(&client).await;

        server.mock_room_state_encryption().plain().mount().await;

        // This is necessary to get an empty list of pinned events when there
        // are no pinned events state event in the required state.
        server
            .mock_get_room_state_event(&StateEventType::RoomPinnedEvents, "")
            .error_not_found()
            .mount()
            .await;

        let event_id = owned_event_id!("$a");
        Self { event_id, client, server, room }
    }

    async fn mock_sync(&mut self, include_pinned_state_event: bool) {
        let f = EventFactory::new().default_room().sender(User::Alice);

        let mut joined_room_builder = JoinedRoomBuilder::default()
            .add_timeline_event(f.text_msg("A").event_id(&self.event_id).into_raw_sync());

        if include_pinned_state_event {
            let pinned_events =
                f.room_pinned_events(vec![self.event_id.clone(), owned_event_id!("$b")]);
            joined_room_builder = joined_room_builder.add_state_event(pinned_events);
        }

        self.server.sync_room(&self.client, joined_room_builder).await;
    }
}

#[async_test]
async fn test_pin_event_is_sent_successfully() {
    let mut setup = PinningTestSetup::new().await;

    setup.mock_sync(false).await;

    // Pinning a remote event succeeds.
    setup.server.mock_set_room_pinned_events().ok(owned_event_id!("$42")).mock_once().mount().await;

    assert!(setup.room.pin_event(&setup.event_id).await.unwrap());
}

#[async_test]
async fn test_pin_event_is_returning_false_because_is_already_pinned() {
    let mut setup = PinningTestSetup::new().await;

    setup.mock_sync(true).await;

    assert!(setup.room.pin_event(&setup.event_id).await.unwrap().not());
}

#[async_test]
async fn test_pin_event_is_returning_an_error() {
    let mut setup = PinningTestSetup::new().await;

    setup.mock_sync(false).await;

    // Pinning a remote event fails.
    setup.server.mock_set_room_pinned_events().unauthorized().mock_once().mount().await;

    assert!(setup.room.pin_event(&setup.event_id).await.is_err());
}

#[async_test]
async fn test_unpin_event_is_sent_successfully() {
    let mut setup = PinningTestSetup::new().await;

    setup.mock_sync(true).await;

    // Unpinning a remote event succeeds.
    setup.server.mock_set_room_pinned_events().ok(owned_event_id!("$42")).mock_once().mount().await;

    assert!(setup.room.unpin_event(&setup.event_id).await.unwrap());
}

#[async_test]
async fn test_unpin_event_is_returning_false_because_is_not_pinned() {
    let mut setup = PinningTestSetup::new().await;

    setup.mock_sync(false).await;

    assert!(setup.room.unpin_event(&setup.event_id).await.unwrap().not());
}

#[async_test]
async fn test_unpin_event_is_returning_an_error() {
    let mut setup = PinningTestSetup::new().await;

    setup.mock_sync(true).await;

    // Unpinning a remote event fails.
    setup.server.mock_set_room_pinned_events().unauthorized().mock_once().mount().await;

    assert!(setup.room.unpin_event(&setup.event_id).await.is_err());
}

#[async_test]
async fn test_pinned_events_are_loaded_from_network_then_are_reloaded_from_storage() {
    let room_id = TestRoom::Default;
    let pinned_event_id = event_id!("$pinned_event");

    let f = EventFactory::new().default_room().sender(User::Alice);

    // Create the pinned event.
    let pinned_event = f.text_msg("I'm pinned!").event_id(pinned_event_id).into_event();

    // Create an empty event cache store, that we'll populate automatically by
    // fetching the pinned event.
    let event_cache_store = Arc::new(MemoryStore::new());
    let state_store = Arc::new(matrix_sdk::store::MemoryStore::new());

    // Create a first client.
    let server = MatrixMockServer::new().await;

    {
        server
            .mock_room_event()
            .match_event_id()
            .ok(pinned_event.clone())
            .mock_once()
            .mount()
            .await;

        let client = server
            .client_builder()
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::multi_process("test_store"))
                        .event_cache_store(event_cache_store.clone())
                        .state_store(state_store.clone()),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        // Sync the room with the pinned event ID in the room state.
        //
        // This is important: the pinned events list must include our event ID,
        // otherwise the initial reload from network will clear the
        // storage-loaded events.
        let pinned_events_state = f.room_pinned_events(vec![pinned_event_id.to_owned()]);

        let _room = server
            .sync_room(
                &client,
                JoinedRoomBuilder::default().add_state_bulk(vec![pinned_events_state.into()]),
            )
            .await;

        // Get the pinned events cache and subscribe to it.
        let (pinned_events_cache, _drop_handles) =
            event_cache.pinned_events(room_id.into()).await.unwrap();

        // Getting the pinned events cache triggers `PinnedEventsCache::new()`
        // which spawns a task that calls `reload_from_storage()` first.
        let (events, mut subscriber) = pinned_events_cache.subscribe().await.unwrap();
        let mut events = events.into();

        // Wait for the background task to reload the events.
        while let Ok(Ok(up)) = timeout(subscriber.recv(), Duration::from_millis(300)).await {
            for diff in up.diffs {
                diff.apply(&mut events);
            }
            if !events.is_empty() {
                break;
            }
        }

        // Verify the pinned event was loaded from the network.
        assert_eq!(events.len(), 1, "Expected pinned events to be loaded from network");
        assert_eq!(
            events[0].event_id().unwrap(),
            pinned_event_id,
            "The pinned event should have been loaded from network"
        );
    }

    // Now, create a client reusing the same stores, and observe it reloading
    // the event without performing any network request.
    let client = server
        .client_builder()
        .on_builder(|builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::multi_process("test_store"))
                    .event_cache_store(event_cache_store)
                    .state_store(state_store),
            )
        })
        .build()
        .await;

    let event_cache = client.event_cache().unwrap();

    // Get the pinned events cache and subscribe to it.
    let (pinned_events_cache, _drop_handles) =
        event_cache.pinned_events(room_id.into()).await.unwrap();

    // Getting the pinned events cache triggers `PinnedEventsCache::new()` which
    // spawns a task that calls `reload_from_storage()` first.
    let (events, mut subscriber) = pinned_events_cache.subscribe().await.unwrap();
    let mut events = events.into();

    // Wait for the background task to reload the events from storage.
    while let Ok(Ok(up)) = timeout(subscriber.recv(), Duration::from_millis(300)).await {
        for diff in up.diffs {
            diff.apply(&mut events);
        }
        if !events.is_empty() {
            break;
        }
    }

    // Verify the pinned event was loaded from the network.
    assert_eq!(events.len(), 1, "Expected pinned events to be reloaded from storage");
    assert_eq!(
        events[0].event_id().unwrap(),
        pinned_event_id,
        "The pinned event should have been reloaded from storage"
    );
}

#[async_test]
async fn test_pinned_events_are_reloaded_from_storage_from_many_chunks() {
    let room_id = TestRoom::Default;
    let pinned_event_id_0 = event_id!("$pinned_event_0");
    let pinned_event_id_1 = event_id!("$pinned_event_1");

    let f = EventFactory::new().default_room().sender(User::Alice);

    // Create the pinned events.
    let pinned_event_0 = f.text_msg("I'm pinned!").event_id(pinned_event_id_0).into_event();
    let pinned_event_1 = f.text_msg("I'm pinned too!").event_id(pinned_event_id_1).into_event();

    // Create a non empty Event Cache store containing two chunks.
    let event_cache_store = MemoryStore::new();
    event_cache_store
        .handle_linked_chunk_updates(
            LinkedChunkId::PinnedEvents(room_id.into()),
            vec![
                Update::NewItemsChunk { previous: None, new: ChunkIdentifier::new(0), next: None },
                Update::PushItems {
                    at: Position::new(ChunkIdentifier::new(0), 0),
                    items: vec![pinned_event_0.clone()],
                },
                Update::NewItemsChunk {
                    previous: Some(ChunkIdentifier::new(0)),
                    new: ChunkIdentifier::new(1),
                    next: None,
                },
                Update::PushItems {
                    at: Position::new(ChunkIdentifier::new(1), 0),
                    items: vec![pinned_event_1.clone()],
                },
            ],
        )
        .await
        .unwrap();

    // Create a client.
    let server = MatrixMockServer::new().await;
    let client = server
        .client_builder()
        .on_builder(move |builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                    holder_name: "foo".to_owned(),
                })
                .event_cache_store(event_cache_store),
            )
        })
        .build()
        .await;

    let event_cache = client.event_cache().unwrap();

    let _room = server.sync_default_joined_room(&client).await;

    // Get the pinned events cache and subscribe to it.
    let (pinned_events_cache, _drop_handles) =
        event_cache.pinned_events(room_id.into()).await.unwrap();

    // Getting the pinned events cache triggers `PinnedEventsCache::new()` which
    // spawns a task that calls `reload_from_storage()` first.
    let (events, mut subscriber) = pinned_events_cache.subscribe().await.unwrap();
    let mut events = events.into();

    // Wait for the background task to reload the events.
    while let Ok(Ok(up)) = timeout(subscriber.recv(), Duration::from_millis(500)).await {
        for diff in up.diffs {
            diff.apply(&mut events);
        }

        if !events.is_empty() {
            break;
        }
    }

    // Verify the pinned event was loaded from the storage and the network.
    assert_eq!(events.len(), 2, "Expected pinned events to be loaded from the network");
    assert_eq!(events[0].event_id(), Some(pinned_event_id_0));
    assert_eq!(events[1].event_id(), Some(pinned_event_id_1));
}

#[async_test]
async fn test_pinned_events_dont_include_thread_responses() {
    let room_id = TestRoom::Default;
    let pinned_event_id = event_id!("$pinned_event");

    let f = EventFactory::new().default_room().sender(User::Alice);

    // Create the pinned event, that's a thread root.
    let pinned_event = f.text_msg("I'm pinned!").event_id(pinned_event_id).into_event();

    let thread_response = f
        .text_msg("I'm a thread response!")
        .in_thread(pinned_event_id, pinned_event_id)
        .into_event();

    // Create a first client.
    let server = MatrixMockServer::new().await;

    server.mock_room_event().match_event_id().ok(pinned_event.clone()).mock_once().mount().await;

    // Serve a thread relation over network; it should NOT be included in the
    // pinned event cache for that room.
    server
        .mock_room_relations()
        .match_subrequest(IncludeRelations::AllRelations)
        .match_target_event(pinned_event_id.to_owned())
        .ok(RoomRelationsResponseTemplate::default()
            .events(vec![thread_response.raw().clone().cast_unchecked()]))
        .mock_once()
        .mount()
        .await;

    let client = server.client_builder().build().await;
    let event_cache = client.event_cache().unwrap();

    // Sync the room with the pinned event ID in the room state.
    //
    // This is important: the pinned events list must include our event ID,
    // otherwise the initial reload from network will clear the storage-loaded
    // events.
    let pinned_events_state = f.room_pinned_events(vec![pinned_event_id.to_owned()]);

    let _room = server
        .sync_room(
            &client,
            JoinedRoomBuilder::default().add_state_bulk(vec![pinned_events_state.into()]),
        )
        .await;

    // Get the room event cache and subscribe to pinned events.
    let (pinned_events_cache, _drop_handles) =
        event_cache.pinned_events(room_id.into()).await.unwrap();

    // Getting the pinned events cache triggers `PinnedEventsCache::new()` which
    // spawns a task that calls `reload_from_storage()` first.
    let (events, mut subscriber) = pinned_events_cache.subscribe().await.unwrap();
    let mut events = events.into();

    // Wait for the background task to reload the events.
    while let Ok(Ok(up)) = timeout(subscriber.recv(), Duration::from_millis(300)).await {
        for diff in up.diffs {
            diff.apply(&mut events);
        }
        if !events.is_empty() {
            break;
        }
    }

    // Verify the pinned event was loaded from the network, and that there
    // wasn't any other event loaded (in particular, the thread response
    // shouldn't be included in the pinned events).
    assert_eq!(events.len(), 1, "Expected pinned events to be loaded from network");
    assert_eq!(
        events[0].event_id().unwrap(),
        pinned_event_id,
        "The pinned event should have been loaded from network"
    );
}

/// Changed for Dirac: a change of the pinned events goes in place: the rows
/// that stay pinned are never cleared or reset.
#[async_test]
async fn test_a_change_of_the_pinned_events_goes_in_place() {
    use eyeball_im::VectorDiff;

    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let f = EventFactory::new().default_room().sender(User::Alice);
    for (id, ms) in [("$a", 10), ("$b", 20), ("$c", 30), ("$z", 5)] {
        server
            .mock_room_event()
            .match_event_id()
            .ok(f
                .text_msg(id)
                .event_id(&OwnedEventId::try_from(id).unwrap())
                .server_ts(ms)
                .into_event())
            .mount()
            .await;
    }
    let pin = |ids: &[&str]| {
        f.room_pinned_events(ids.iter().map(|id| OwnedEventId::try_from(*id).unwrap()).collect())
    };
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::default().add_state_bulk(vec![pin(&["$a", "$b"]).into()]),
        )
        .await;

    let (pinned, _drop_handles) =
        client.event_cache().unwrap().pinned_events(TestRoom::Default.into()).await.unwrap();
    let (events, mut subscriber) = pinned.subscribe().await.unwrap();
    let mut events: imbl::Vector<_> = events.into();
    let ids = |events: &imbl::Vector<matrix_sdk_base::event_cache::Event>| {
        events.iter().map(|event| event.event_id().unwrap().to_string()).collect::<Vec<_>>()
    };
    let mut wait_for = async |want: &[&str], events: &mut imbl::Vector<_>| {
        let mut resets = 0;
        while ids(events) != want {
            let up = timeout(subscriber.recv(), Duration::from_secs(5))
                .await
                .expect("the pinned events changed")
                .unwrap();
            for diff in up.diffs {
                if matches!(diff, VectorDiff::Clear | VectorDiff::Reset { .. }) {
                    resets += 1;
                }
                diff.apply(events);
            }
        }
        resets
    };
    wait_for(&["$a", "$b"], &mut events).await;

    // One unpinned and one pinned: the one that stays is not reset.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::default().add_state_bulk(vec![pin(&["$a", "$c"]).into()]),
        )
        .await;
    assert_eq!(wait_for(&["$a", "$c"], &mut events).await, 0);

    // An older one pinned goes before them.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::default().add_state_bulk(vec![pin(&["$a", "$c", "$z"]).into()]),
        )
        .await;
    assert_eq!(wait_for(&["$z", "$a", "$c"], &mut events).await, 0);
}

/// Changed for Dirac: an ignored user's pinned message is not shown, in place,
/// and comes back in place once they are no longer ignored; the pin stays.
#[async_test]
async fn test_an_ignored_users_pinned_event_is_hidden_in_place() {
    use eyeball_im::VectorDiff;

    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let dexter = ruma::user_id!("@dexter:example.org");
    let f = EventFactory::new().default_room().sender(User::Alice);
    for (id, ms, sender) in [("$a", 10, None), ("$d", 20, Some(dexter)), ("$c", 30, None)] {
        let event = f.text_msg(id).event_id(&OwnedEventId::try_from(id).unwrap()).server_ts(ms);
        let event = match sender {
            Some(sender) => event.sender(sender),
            None => event,
        };
        server.mock_room_event().match_event_id().ok(event.into_event()).mount().await;
    }
    let pinned_ids: Vec<OwnedEventId> =
        ["$a", "$d", "$c"].iter().map(|id| OwnedEventId::try_from(*id).unwrap()).collect();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::default()
                .add_state_bulk(vec![f.room_pinned_events(pinned_ids).into()]),
        )
        .await;

    let event_cache = client.event_cache().unwrap();
    let (room_event_cache, _room_drop_handles) =
        event_cache.room(TestRoom::Default.into()).await.unwrap();
    let _hold = room_event_cache.hold().await.unwrap();
    let (pinned, _drop_handles) =
        event_cache.pinned_events(TestRoom::Default.into()).await.unwrap();
    let (events, mut subscriber) = pinned.subscribe().await.unwrap();
    let mut events: imbl::Vector<_> = events.into();
    let ids = |events: &imbl::Vector<matrix_sdk_base::event_cache::Event>| {
        events.iter().map(|event| event.event_id().unwrap().to_string()).collect::<Vec<_>>()
    };
    let mut wait_for = async |want: &[&str], events: &mut imbl::Vector<_>| {
        let mut resets = 0;
        while ids(events) != want {
            let up = timeout(subscriber.recv(), Duration::from_secs(5))
                .await
                .expect("the pinned events changed")
                .unwrap();
            for diff in up.diffs {
                if matches!(diff, VectorDiff::Clear | VectorDiff::Reset { .. }) {
                    resets += 1;
                }
                diff.apply(events);
            }
        }
        resets
    };
    assert_eq!(wait_for(&["$a", "$d", "$c"], &mut events).await, 0);

    server
        .mock_sync()
        .ok_and_run(&client, |sync_builder| {
            sync_builder.add_global_account_data(f.ignored_user_list([dexter.to_owned()]));
        })
        .await;
    assert_eq!(wait_for(&["$a", "$c"], &mut events).await, 0);

    server
        .mock_sync()
        .ok_and_run(&client, |sync_builder| {
            sync_builder
                .add_global_account_data(f.ignored_user_list(Vec::<ruma::OwnedUserId>::new()));
        })
        .await;
    assert_eq!(wait_for(&["$a", "$d", "$c"], &mut events).await, 0);
}
