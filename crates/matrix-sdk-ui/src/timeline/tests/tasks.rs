// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2026 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Regression tests for the long-lived timeline tasks.

use std::time::Duration;

use futures_util::StreamExt as _;
use matrix_sdk::{ThreadingSupport, test_utils::mocks::MatrixMockServer};
use matrix_sdk_base::{
    event_cache::store::{ControlledMemoryStore, EventCacheStore},
    store::StoreConfig,
};
use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{
    TransactionId, event_id,
    events::{
        relation::Thread,
        room::message::{Relation, RoomMessageEventContent},
    },
    room_id, user_id,
};
use tokio::time::timeout;

use crate::timeline::{
    EventSendState, TimelineController, TimelineFocus,
    controller::TimelineSettings,
    subscriber::TimelineSubscriber,
    tasks::{room_event_cache_updates_task, thread_updates_task},
};

async fn event_count(controller: &TimelineController) -> usize {
    controller.items().await.iter().filter(|item| item.as_event().is_some()).count()
}

/// Waits until the timeline contains at least `expected` events, using
/// `subscriber` to be notified of timeline updates, and returns the event
/// count. Panics if this doesn't happen in a reasonable amount of time.
async fn wait_for_event_count(
    controller: &TimelineController,
    subscriber: &mut TimelineSubscriber,
    expected: usize,
) -> usize {
    let wait = async {
        loop {
            let count = event_count(controller).await;
            if count >= expected {
                return count;
            }
            subscriber.next().await.expect("the timeline subscriber must not be closed");
        }
    };

    match timeout(Duration::from_secs(5), wait).await {
        Ok(count) => count,
        Err(_) => panic!(
            "timed out waiting for {expected} events, the timeline has {}",
            event_count(controller).await
        ),
    }
}

/// After a subscriber has lagged, the update task resets the timeline with the
/// events currently in the cache. It must also start listening again from that
/// point, otherwise the buffered updates are applied a second time and events
/// appear twice in the timeline.
#[async_test]
async fn test_lagged_room_cache_subscriber_does_not_replay_updates() {
    const MESSAGE_COUNT: usize = 40;

    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!lagged:example.org");
    let room = server.sync_joined_room(&client, room_id).await;

    let event_cache = client.event_cache().expect("the event cache must be enabled");
    let (room_event_cache, _drop_handle) = event_cache.room(room_id).await.unwrap();
    let (initial_events, lagged_subscriber) = room_event_cache.subscribe().await.unwrap();
    assert!(initial_events.is_empty());

    let focus = TimelineFocus::Live { hide_threaded_events: false };
    let controller = TimelineController::new(
        room,
        &focus,
        event_cache,
        None,
        None,
        false,
        TimelineSettings::default(),
    )
    .await
    .unwrap();
    controller.init_focus(initial_events).await.unwrap();

    // The room update channel holds 32 updates. Don't consume the subscriber
    // while pushing more updates than that, so its first `recv()` returns
    // `RecvError::Lagged`.
    let factory = EventFactory::new().room(room_id).sender(user_id!("@alice:example.org"));
    for i in 0..MESSAGE_COUNT {
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_event(factory.text_msg(format!("message {i}")).into_raw_sync()),
            )
            .await;
    }

    // Subscribe before spawning the task so no timeline update can be missed.
    let (_, mut subscriber) = controller.subscribe().await;

    let task = matrix_sdk_common::executor::spawn(room_event_cache_updates_task(
        room_event_cache,
        controller.clone(),
        lagged_subscriber,
        focus,
    ));

    // The lagged task must reload all cached events, without duplicating any.
    let count = wait_for_event_count(&controller, &mut subscriber, MESSAGE_COUNT).await;
    assert_eq!(
        count, MESSAGE_COUNT,
        "the reset timeline must contain each cached event exactly once"
    );

    // Updates sent after the resubscription must be applied exactly once too.
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(factory.text_msg("after the lag").into_raw_sync()),
        )
        .await;

    let expected_count = MESSAGE_COUNT + 1;
    let count = wait_for_event_count(&controller, &mut subscriber, expected_count).await;
    assert_eq!(count, expected_count, "an update after the reset must not be replayed");

    task.abort();
}

#[async_test]
async fn test_lagged_thread_cache_subscriber_recovers_a_reply_deletion() {
    thread_recovers_a_reply_deletion(true, false).await;
}

#[async_test]
async fn test_lagged_thread_cache_subscriber_retries_a_failed_deletion_lookup() {
    thread_recovers_a_reply_deletion(true, true).await;
}

#[async_test]
async fn test_thread_send_confirmation_retries_a_failed_deletion_lookup() {
    thread_recovers_a_reply_deletion(false, true).await;
}

async fn thread_recovers_a_reply_deletion(lagged: bool, fail_lookup: bool) {
    let server = MatrixMockServer::new().await;
    let store = ControlledMemoryStore::new();
    let client = server
        .client_builder()
        .on_builder(|builder| {
            builder
                .with_threading_support(ThreadingSupport::Enabled { with_subscriptions: false })
                .store_config(
                    StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                        .event_cache_store(store.clone()),
                )
        })
        .build()
        .await;
    let room_id = room_id!("!room:example.org");
    let root = event_id!("$root");
    let reply = event_id!("$reply");
    let room = server.sync_joined_room(&client, room_id).await;
    let event_cache = client.event_cache().unwrap();
    let (thread_cache, _drop_handle) = event_cache.thread(room_id, root).await.unwrap();
    let (_, mut cache_subscriber) = thread_cache.subscribe().await.unwrap();
    let focus = TimelineFocus::Thread { thread_id: root.to_owned() };
    let controller = TimelineController::new(
        room,
        &focus,
        event_cache,
        None,
        None,
        false,
        TimelineSettings::default(),
    )
    .await
    .unwrap();

    let txn_id = TransactionId::new();
    let mut message = RoomMessageEventContent::text_plain("A sent reply");
    message.relates_to = Some(Relation::Thread(Thread::plain(root.to_owned(), root.to_owned())));
    controller.handle_local_event(txn_id.clone(), message.into(), None, None).await;
    if lagged {
        controller
            .update_event_send_state(&txn_id, EventSendState::Sent { event_id: reply.to_owned() })
            .await;
    }

    let factory = EventFactory::new().room(room_id).sender(user_id!("@writer:example.org"));
    if fail_lookup {
        // Keep the room's copy outside the linked chunk. Only the store
        // can tell that the copy is deleted.
        store
            .save_event(room_id, factory.text_msg("A sent reply").event_id(reply).into_event())
            .await
            .unwrap();
    }
    event_cache.apply_known_redactions(room_id, &[reply.to_owned()]).await.unwrap();

    if lagged {
        // Let enough updates accumulate to drop the deletion notice from the
        // thread subscriber's buffer.
        for i in 0..40 {
            server
                .sync_room(
                    &client,
                    JoinedRoomBuilder::new(room_id).add_timeline_event(
                        factory.text_msg(format!("Reply {i}")).in_thread(root, root),
                    ),
                )
                .await;
        }
    } else {
        // The notice came before the timeline had the ID of the local echo.
        cache_subscriber = thread_cache.subscribe().await.unwrap().1;
    }
    if fail_lookup {
        store.fail_next_event_lookup_for(reply.to_owned());
    }
    if !lagged {
        controller
            .update_event_send_state(&txn_id, EventSendState::Sent { event_id: reply.to_owned() })
            .await;
    }

    let (_, mut subscriber) = controller.subscribe().await;
    let task = matrix_sdk_common::executor::spawn(thread_updates_task(
        cache_subscriber,
        thread_cache,
        controller.clone(),
    ));
    let wait = async {
        loop {
            if controller.items().await.iter().any(|item| {
                item.as_event().is_some_and(|event| {
                    event.event_id() == Some(reply) && event.content().is_redacted()
                })
            }) {
                break;
            }
            subscriber.next().await.expect("the timeline subscriber must stay open");
        }
    };
    timeout(Duration::from_secs(5), wait).await.expect("the thread must show the reply as deleted");
    if fail_lookup {
        assert_eq!(store.calls_to("failed_find_event"), 1);
    }
    task.abort();
}
