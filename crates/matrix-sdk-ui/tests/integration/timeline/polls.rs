// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
use std::{sync::Arc, time::Duration};

use matrix_sdk::{
    room::IncludeRelations,
    test_utils::mocks::{MatrixMockServer, RoomRelationsResponseTemplate},
};
use matrix_sdk_test::{JoinedRoomBuilder, User, async_test, event_factory::EventFactory};
use matrix_sdk_ui::timeline::{PollReferences, RoomExt, Timeline};
use ruma::{EventId, event_id, events::relation::RelationType, room_id};
use tokio::time::{sleep, timeout};

async fn poll_state(timeline: &Timeline) -> matrix_sdk_ui::timeline::PollState {
    timeline
        .items()
        .await
        .iter()
        .find_map(|item| item.as_event()?.content().as_poll().cloned())
        .expect("the poll has an item")
}

fn references<'a>(
    server: &'a MatrixMockServer,
    poll_id: &EventId,
) -> matrix_sdk::test_utils::mocks::MockEndpoint<
    'a,
    matrix_sdk::test_utils::mocks::RoomRelationsEndpoint,
> {
    server
        .mock_room_relations()
        .match_target_event(poll_id.to_owned())
        .match_subrequest(IncludeRelations::RelationsOfType(RelationType::Reference))
}

#[async_test]
async fn test_poll_references_count_page_by_page_and_a_failed_page_is_asked_again() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!polls:example.org");
    let room = server.sync_joined_room(&client, room_id).await;
    server.mock_room_state_encryption().plain().mount().await;
    let timeline = room.timeline().await.unwrap();

    let f = EventFactory::new().room(room_id);
    let poll_id = event_id!("$poll");
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_timeline_event(
                f.poll_start("Up or down?", "Up or down?", vec!["Up", "Down"])
                    .sender(User::Alice)
                    .event_id(poll_id),
            ),
        )
        .await;
    assert_eq!(poll_state(&timeline).await.references(), PollReferences::NotLoaded);

    // The second page fails once, then comes; the first one comes at once.
    references(&server, poll_id).match_from("page2").error500().up_to_n_times(1).mount().await;
    references(&server, poll_id)
        .match_from("page2")
        .ok(RoomRelationsResponseTemplate::default().events(vec![
            f.poll_response(vec!["1"], poll_id).sender(User::Carol).event_id(event_id!("$old")),
        ]))
        .mount()
        .await;
    references(&server, poll_id)
        .ok(RoomRelationsResponseTemplate::default()
            .events(vec![
                f.poll_response(vec!["0"], poll_id).sender(User::Bob).event_id(event_id!("$new")),
            ])
            .next_batch("page2"))
        .mount()
        .await;

    timeline.load_poll_references(poll_id, false).await;

    let state = poll_state(&timeline).await;
    assert_eq!(state.references(), PollReferences::Complete);
    let results = state.results();
    assert_eq!(results.votes["0"], &[User::Bob]);
    assert_eq!(results.votes["1"], &[User::Carol]);

    // Loaded, they aren't loaded again unless asked.
    timeline.load_poll_references(poll_id, false).await;
    assert_eq!(poll_state(&timeline).await.results().votes["0"], &[User::Bob]);
}

#[async_test]
async fn test_poll_references_that_keep_failing_leave_what_was_loaded_and_say_so() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!polls:example.org");
    let room = server.sync_joined_room(&client, room_id).await;
    server.mock_room_state_encryption().plain().mount().await;
    let timeline = room.timeline().await.unwrap();

    let f = EventFactory::new().room(room_id);
    let poll_id = event_id!("$poll");
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_timeline_event(
                f.poll_start("Up or down?", "Up or down?", vec!["Up", "Down"])
                    .sender(User::Alice)
                    .event_id(poll_id),
            ),
        )
        .await;

    references(&server, poll_id).match_from("page2").error500().mount().await;
    references(&server, poll_id)
        .ok(RoomRelationsResponseTemplate::default()
            .events(vec![
                f.poll_response(vec!["0"], poll_id).sender(User::Bob).event_id(event_id!("$new")),
            ])
            .next_batch("page2"))
        .mount()
        .await;

    timeline.load_poll_references(poll_id, false).await;

    // The first page counts; the poll says that not all of them did.
    let state = poll_state(&timeline).await;
    assert_eq!(state.references(), PollReferences::Incomplete);
    assert_eq!(state.results().votes["0"], &[User::Bob]);
}

#[async_test]
async fn test_a_vote_whose_key_arrives_while_the_references_load_is_counted() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room_id = room_id!("!polls:example.org");
    let room = server.sync_joined_room(&client, room_id).await;
    server.mock_room_state_encryption().plain().mount().await;
    let timeline = Arc::new(room.timeline().await.unwrap());

    let f = EventFactory::new().room(room_id);
    let poll_id = event_id!("$poll");
    let vote_id = event_id!("$vote");
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_timeline_event(
                f.poll_start("Up or down?", "Up or down?", vec!["Up", "Down"])
                    .sender(User::Alice)
                    .event_id(poll_id),
            ),
        )
        .await;

    // The first page has a vote that can't be decrypted yet; the second one
    // takes a while. Read once more, the vote is readable.
    references(&server, poll_id)
        .ok(RoomRelationsResponseTemplate::default()
            .events(vec![
                f.encrypted("ciphertext", "sender_key", "DEVICE", "session")
                    .sender(User::Bob)
                    .event_id(vote_id),
            ])
            .next_batch("page2"))
        .up_to_n_times(1)
        .mount()
        .await;
    references(&server, poll_id)
        .match_from("page2")
        .with_delay(Duration::from_millis(500))
        .ok(RoomRelationsResponseTemplate::default())
        .mount()
        .await;
    references(&server, poll_id)
        .ok(RoomRelationsResponseTemplate::default().events(vec![
            f.poll_response(vec!["0"], poll_id).sender(User::Bob).event_id(vote_id),
        ]))
        .mount()
        .await;

    let load = {
        let timeline = timeline.clone();
        tokio::spawn(async move { timeline.load_poll_references(poll_id, false).await })
    };
    // The key arrives while the second page loads.
    timeout(Duration::from_secs(5), async {
        while poll_state(&timeline).await.unreadable_count() == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first page is counted");
    assert_eq!(poll_state(&timeline).await.references(), PollReferences::Loading);
    timeline.load_poll_references(poll_id, true).await;
    load.await.unwrap();

    let state = poll_state(&timeline).await;
    assert_eq!(state.references(), PollReferences::Complete);
    assert_eq!(state.unreadable_count(), 0);
    assert_eq!(state.results().votes["0"], &[User::Bob]);
}
