// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
use std::sync::Arc;

use eyeball_im::VectorDiff;
use fakes::poll_a2;
use imbl::{Vector, vector};
use matrix_sdk::deserialized_responses::TimelineEvent;
use matrix_sdk_test::{User, async_test, sync_timeline_event};
use ruma::{
    EventId, MilliSecondsSinceUnixEpoch, OwnedEventId, event_id,
    events::{
        AnyMessageLikeEventContent,
        poll::{
            unstable_end::UnstablePollEndEventContent,
            unstable_start::{
                NewUnstablePollStartEventContent, ReplacementUnstablePollStartEventContent,
                UnstablePollStartContentBlock, UnstablePollStartEventContent,
            },
        },
    },
    server_name, uint,
};
use strass::assert_let;

use crate::timeline::{
    EventSendState, EventTimelineItem, MsgLikeContent, MsgLikeKind, PollEnding, PollReferences,
    TimelineItem,
    event_item::{PollState, RemoteEventOrigin},
    tests::TestTimeline,
};

#[async_test]
async fn test_poll_is_displayed() {
    let timeline = TestTimeline::new().await;

    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_state = timeline.poll_state().await;

    assert_poll_start_eq(&poll_state.poll_start, &fakes::poll_a());
    assert!(poll_state.response_data.is_empty());
}

#[async_test]
async fn test_edited_poll_is_displayed() {
    let timeline = TestTimeline::new().await;

    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let event = timeline.poll_event().await;
    let event_id = event.event_id().unwrap();
    timeline.send_poll_edit(User::Alice, event_id, fakes::poll_b()).await;
    let poll_state = event.content().as_poll().unwrap();
    let edited_poll_state = timeline.poll_state().await;

    assert_poll_start_eq(&poll_state.poll_start, &fakes::poll_a());
    assert_poll_start_eq(&edited_poll_state.poll_start, &fakes::poll_b());
    assert!(!poll_state.has_been_edited);
    assert!(edited_poll_state.has_been_edited);
}

#[async_test]
async fn test_voting_adds_the_vote_to_the_results() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    // Alice votes
    timeline.send_poll_response(User::Alice, vec!["id_up"], &poll_id).await;
    let results = timeline.poll_state().await.results();

    assert_eq!(results.votes["id_up"], &[User::Alice]);
    assert!(results.end_time.is_none());
}

#[async_test]
async fn test_ending_a_poll_sets_end_time_to_results() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    // Poll finishes
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;
    let results = timeline.poll_state().await.results();

    assert!(results.end_time.is_some());
}

#[async_test]
async fn test_only_the_last_vote_from_a_user_is_counted() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    // Alice votes
    timeline.send_poll_response(User::Alice, vec!["id_up"], &poll_id).await;
    let results = timeline.poll_state().await.results();
    assert_eq!(results.votes["id_up"], &[User::Alice]);

    // Alice changes her mind and votes again
    timeline.send_poll_response(User::Alice, vec!["id_down"], &poll_id).await;
    let results = timeline.poll_state().await.results();
    assert_eq!(results.votes["id_down"], &[User::Alice]);
}

#[async_test]
async fn test_votes_after_end_are_discarded() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    // Poll finishes
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;

    // Alice votes but it's too late, her vote won't count
    timeline.send_poll_response(User::Alice, vec!["id_up"], &poll_id).await;
    let results = timeline.poll_state().await.results();
    for votes in results.votes.values() {
        assert!(votes.is_empty());
    }
}

#[async_test]
async fn test_multiple_end_events_are_discarded() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    // Poll finishes
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;
    let results = timeline.poll_state().await.results();
    assert!(results.end_time.is_some());

    let first_end_time = results.end_time.unwrap();

    // Another poll end event arrives, but it should be discarded and therefore
    // the poll's end time should not change
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;
    let results = timeline.poll_state().await.results();
    assert_eq!(results.end_time.unwrap(), first_end_time);
}

#[async_test]
async fn test_a_somewhat_complex_voting_session_yields_the_expected_outcome() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    // Alice votes
    timeline.send_poll_response(User::Alice, vec!["id_up"], &poll_id).await;
    let results = timeline.poll_state().await.results();
    assert_eq!(results.votes["id_up"], &[User::Alice]);

    // Now Bob also votes
    timeline.send_poll_response(User::Bob, vec!["id_up"], &poll_id).await;
    let results = timeline.poll_state().await.results();
    assert_eq!(results.votes["id_up"], &[User::Alice, User::Bob]);

    // Alice changes her mind and votes again
    timeline.send_poll_response(User::Alice, vec!["id_down"], &poll_id).await;
    let results = timeline.poll_state().await.results();
    assert_eq!(results.votes["id_up"], &[User::Bob]);
    assert_eq!(results.votes["id_down"], &[User::Alice]);

    // Poll finishes
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;

    // Now Bob also changes his mind but it's too late, his vote won't count
    timeline.send_poll_response(User::Bob, vec!["id_down"], &poll_id).await;
    let results = timeline.poll_state().await.results();
    assert_eq!(results.votes["id_up"], &[User::Bob]);
    assert_eq!(results.votes["id_down"], &[User::Alice]);
}

#[async_test]
async fn test_events_received_before_start_are_not_lost() {
    let timeline = TestTimeline::new().await;
    let poll_id: OwnedEventId = EventId::new_v1(server_name!("dummy.server"));

    // Alice votes
    timeline.send_poll_response(User::Alice, vec!["0"], &poll_id).await;

    // Now Bob also votes
    timeline.send_poll_response(User::Bob, vec!["0"], &poll_id).await;

    // Alice changes her mind and votes again
    timeline.send_poll_response(User::Alice, vec!["1"], &poll_id).await;

    // Poll finishes
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;

    // Now the start event arrives
    let start_ev = poll_a2(&timeline.factory).sender(User::Alice).event_id(&poll_id);
    timeline.handle_live_event(start_ev).await;

    // Now Bob votes again but his vote won't count
    timeline.send_poll_response(User::Bob, vec!["1"], &poll_id).await;

    let results = timeline.poll_state().await.results();
    assert_eq!(results.votes["0"], &[User::Bob]);
    assert_eq!(results.votes["1"], &[User::Alice]);
}

#[async_test]
async fn test_a_poll_end_has_an_item_of_its_own() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;

    let items = timeline.event_items().await;
    assert_eq!(items.len(), 2);
    assert!(items[0].content().as_poll().is_some());
    assert_eq!(items[1].sender(), User::Alice);
    assert_let!(
        Some(MsgLikeContent { kind: MsgLikeKind::Other(other), .. }) =
            items[1].content().as_msglike()
    );
    assert_eq!(other.event_type().to_string(), "org.matrix.msc3381.poll.end");
    assert!(timeline.poll_state().await.results().end_time.is_some());
}

#[async_test]
async fn test_only_the_ends_the_caller_accepts_count() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    let may_end = |ending: &PollEnding| User::Alice == &*ending.sender;

    // Bob may not end Alice's poll: it stays open for the caller, and his
    // vote after his end counts.
    timeline.send_poll_end(User::Bob, "ENDED", &poll_id).await;
    timeline.send_poll_response(User::Bob, vec!["id_up"], &poll_id).await;
    let state = timeline.poll_state().await;
    assert_eq!(state.ending_by(may_end), None);
    assert_eq!(state.results_until(None).votes["id_up"], &[User::Bob]);

    // Alice ends it: votes after her end don't count.
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;
    timeline.send_poll_response(User::Alice, vec!["id_up"], &poll_id).await;
    let state = timeline.poll_state().await;
    assert_let!(Some(ending) = state.ending_by(may_end));
    assert_eq!(ending.sender, User::Alice);
    let results = state.results_until(Some(ending.timestamp));
    assert_eq!(results.end_time, Some(ending.timestamp));
    assert_eq!(results.votes["id_up"], &[User::Bob]);

    // A later end of Alice's changes nothing.
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;
    assert_eq!(timeline.poll_state().await.ending_by(may_end), Some(ending));
}

#[async_test]
async fn test_the_end_that_counts_is_told_apart_by_its_event_id() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    let at = MilliSecondsSinceUnixEpoch(uint!(1_000_000));

    // Two ends sent at the same time: the one with the lowest event ID
    // counts, in whichever order they are received.
    for end_id in [event_id!("$z_end"), event_id!("$a_end")] {
        timeline
            .handle_live_event(
                timeline
                    .factory
                    .poll_end("ENDED", &poll_id)
                    .sender(User::Alice)
                    .event_id(end_id)
                    .server_ts(at),
            )
            .await;
    }
    let state = timeline.poll_state().await;
    let ids: Vec<_> = state.endings().map(|ending| ending.event_id.clone()).collect();
    assert_eq!(ids, [Some(event_id!("$z_end").to_owned()), Some(event_id!("$a_end").to_owned())]);
    assert_let!(Some(ending) = state.ending_by(|_| true));
    assert_eq!(ending.event_id.as_deref(), Some(event_id!("$a_end")));
}

#[async_test]
async fn test_an_ended_poll_shows_the_edit_sent_before_its_end() {
    let timeline = TestTimeline::new().await;
    let poll_id = event_id!("$poll");
    let at = |ms: u32| MilliSecondsSinceUnixEpoch(ms.into());
    let edit = |question: &str, ms: u32| {
        timeline
            .factory
            .poll_edit(poll_id, question, vec!["Up", "Down"])
            .sender(User::Alice)
            .server_ts(at(ms))
    };

    // An end and an edit sent before it, both received before the poll: the
    // edit applies.
    timeline
        .handle_live_event(
            timeline.factory.poll_end("ENDED", poll_id).sender(User::Alice).server_ts(at(20)),
        )
        .await;
    timeline.handle_live_event(edit("Before the end?", 10)).await;
    timeline
        .handle_live_event(
            poll_a2(&timeline.factory).sender(User::Alice).event_id(poll_id).server_ts(at(1)),
        )
        .await;
    assert_eq!(timeline.poll_state().await.results().question, "Before the end?");

    // An edit sent after the end doesn't show on the ended poll.
    timeline.handle_live_event(edit("After the end?", 30)).await;
    assert_eq!(timeline.poll_state().await.results().question, "Before the end?");
}

#[async_test]
async fn test_an_end_by_someone_else_does_not_block_an_edit() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    // Bob may not have the right to end Alice's poll: only the caller can
    // tell, so his end leaves her edits alone.
    timeline.send_poll_end(User::Bob, "ENDED", &poll_id).await;
    timeline.send_poll_edit(User::Alice, &poll_id, fakes::poll_b()).await;
    assert_poll_start_eq(&timeline.poll_state().await.poll_start, &fakes::poll_b());
}

#[async_test]
async fn test_a_poll_end_decrypted_late_in_a_focused_timeline_shows_its_item() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    let end_id = event_id!("$end");
    timeline
        .handle_live_event(
            timeline
                .factory
                .encrypted("ciphertext", "sender_key", "DEVICE", "session")
                .sender(User::Alice)
                .event_id(end_id)
                .into_utd_sync_timeline_event(),
        )
        .await;
    assert!(timeline.event_items().await[1].content().is_unable_to_decrypt());

    // The event cache of a focused timeline replaces the event once it is
    // decrypted: a poll end brings its item besides ending the poll.
    let decrypted: TimelineEvent =
        timeline.factory.poll_end("ENDED", &poll_id).sender(User::Alice).event_id(end_id).into();
    timeline
        .controller
        .handle_remote_aggregations(
            vec![VectorDiff::Set { index: 1, value: decrypted }],
            RemoteEventOrigin::Sync,
        )
        .await;
    let items = timeline.event_items().await;
    assert_eq!(items.len(), 2);
    assert_let!(
        Some(MsgLikeContent { kind: MsgLikeKind::Other(other), .. }) =
            items[1].content().as_msglike()
    );
    assert_eq!(other.event_type().to_string(), "org.matrix.msc3381.poll.end");
    assert!(timeline.poll_state().await.ending_by(|_| true).is_some());
}

#[async_test]
async fn test_redacting_a_poll_end_redacts_its_item() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;
    let end_id = timeline.event_items().await[1].event_id().unwrap().to_owned();

    timeline.handle_live_event(timeline.factory.redaction(&end_id).sender(User::Alice)).await;

    let items = timeline.event_items().await;
    assert_eq!(items.len(), 2);
    assert!(items[1].content().is_redacted());
    // The poll is open again, as it is for a timeline built after the
    // redaction, where the end has no relation left.
    let state = timeline.poll_state().await;
    assert!(state.results().end_time.is_none());
    assert_eq!(state.ending_by(|_| true), None);
}

#[async_test]
async fn test_our_redaction_of_a_poll_end_opens_the_poll_again() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;
    let end_id = timeline.event_items().await[1].event_id().unwrap().to_owned();

    // We redact the end: first our local echo, then the homeserver's.
    let txn_id = timeline.handle_local_redaction(end_id.clone(), None).await;
    let redaction_id = event_id!("$redaction");
    timeline
        .controller
        .update_event_send_state(
            &txn_id,
            EventSendState::Sent { event_id: redaction_id.to_owned() },
        )
        .await;
    timeline
        .handle_live_event(
            timeline
                .factory
                .redaction(&end_id)
                .sender(User::Alice)
                .event_id(redaction_id)
                .unsigned_transaction_id(&txn_id),
        )
        .await;

    assert!(timeline.event_items().await[1].content().is_redacted());
    assert_eq!(timeline.poll_state().await.ending_by(|_| true), None);
}

#[async_test]
async fn test_a_poll_end_the_event_cache_redacts_in_place_opens_the_poll_again() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;
    let end = timeline.event_items().await[1].clone();
    let end_id = end.event_id().unwrap().to_owned();

    // The event cache replaces the end with its redacted copy; the redaction
    // itself may come later, or not at all.
    let redacted = TimelineEvent::from_plaintext(sync_timeline_event!({
        "content": {},
        "event_id": end_id.clone(),
        "origin_server_ts": end.timestamp(),
        "sender": end.sender(),
        "type": "org.matrix.msc3381.poll.end",
        "unsigned": {
            "redacted_because": {
                "content": {},
                "event_id": "$redaction",
                "origin_server_ts": 1,
                "redacts": end_id.clone(),
                "sender": end.sender(),
                "type": "m.room.redaction",
            },
        },
    }));
    timeline
        .controller
        .handle_remote_events_with_diffs(
            vec![VectorDiff::Set { index: 1, value: redacted }],
            RemoteEventOrigin::Sync,
        )
        .await;
    assert!(timeline.event_items().await[1].content().is_redacted());
    assert_eq!(timeline.poll_state().await.ending_by(|_| true), None);

    timeline
        .handle_live_event(
            timeline
                .factory
                .redaction(&end_id)
                .sender(User::Alice)
                .event_id(event_id!("$redaction")),
        )
        .await;

    assert!(timeline.event_items().await[1].content().is_redacted());
    assert_eq!(timeline.poll_state().await.ending_by(|_| true), None);
}

#[async_test]
async fn test_redacting_one_of_two_ends_keeps_the_poll_ended_by_the_other() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;
    let first_id = timeline.event_items().await[1].event_id().unwrap().to_owned();
    timeline.send_poll_end(User::Alice, "ENDED", &poll_id).await;
    let second = timeline.event_items().await[2].clone();

    timeline.handle_live_event(timeline.factory.redaction(&first_id).sender(User::Alice)).await;

    let state = timeline.poll_state().await;
    assert_let!(Some(ending) = state.ending_by(|_| true));
    assert_eq!(ending.timestamp, second.timestamp());
    assert_eq!(state.results().end_time, Some(second.timestamp()));
}

#[async_test]
async fn test_our_poll_end_is_timed_by_the_homeserver_once_it_echoes() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    let txn_id = timeline
        .handle_local_event(AnyMessageLikeEventContent::UnstablePollEnd(
            UnstablePollEndEventContent::new("ENDED", poll_id.clone()),
        ))
        .await;
    assert_let!(Some(local) = timeline.poll_state().await.ending_by(|_| true));

    // This device's clock is behind the homeserver's.
    let server_ts = MilliSecondsSinceUnixEpoch(local.timestamp.0 + uint!(60_000));
    timeline
        .handle_live_event(
            timeline
                .factory
                .poll_end("ENDED", &*poll_id)
                .sender(User::Alice)
                .server_ts(server_ts)
                .unsigned_transaction_id(&txn_id),
        )
        .await;

    let state = timeline.poll_state().await;
    assert_let!(Some(ending) = state.ending_by(|_| true));
    assert_eq!(ending.timestamp, server_ts);
    assert_eq!(state.results().end_time, Some(server_ts));
}

#[async_test]
async fn test_our_poll_end_rebuilt_while_sent_is_still_replaced_by_its_echo() {
    let timeline = TestTimeline::new().await;
    let f = &timeline.factory;
    let start = f
        .event(UnstablePollStartEventContent::from(NewUnstablePollStartEventContent::new(
            fakes::poll_a(),
        )))
        .sender(User::Alice)
        .into_event();
    let poll_id = start.event_id().unwrap().to_owned();
    timeline
        .controller
        .handle_remote_events_with_diffs(
            vec![VectorDiff::Append { values: vector![start.clone()] }],
            RemoteEventOrigin::Sync,
        )
        .await;

    let txn_id = timeline
        .handle_local_event(AnyMessageLikeEventContent::UnstablePollEnd(
            UnstablePollEndEventContent::new("ENDED", poll_id.clone()),
        ))
        .await;
    let end_id = event_id!("$our_end");
    timeline
        .controller
        .update_event_send_state(&txn_id, EventSendState::Sent { event_id: end_id.to_owned() })
        .await;
    assert_let!(Some(local) = timeline.poll_state().await.ending_by(|_| true));

    // The event cache moves the poll before our end comes back: its item is
    // built again, with our end as it stands.
    timeline
        .controller
        .handle_remote_events_with_diffs(
            vec![VectorDiff::Remove { index: 0 }, VectorDiff::Insert { index: 0, value: start }],
            RemoteEventOrigin::Sync,
        )
        .await;

    let server_ts = MilliSecondsSinceUnixEpoch(local.timestamp.0 + uint!(60_000));
    timeline
        .handle_live_event(
            f.poll_end("ENDED", &*poll_id)
                .sender(User::Alice)
                .event_id(end_id)
                .server_ts(server_ts)
                .unsigned_transaction_id(&txn_id),
        )
        .await;
    assert_let!(Some(ending) = timeline.poll_state().await.ending_by(|_| true));
    assert_eq!(ending.timestamp, server_ts);

    // Redacting it leaves nothing that ends the poll.
    timeline.handle_live_event(f.redaction(end_id).sender(User::Alice)).await;
    assert_eq!(timeline.poll_state().await.ending_by(|_| true), None);
}

#[async_test]
async fn test_discarding_our_unsent_poll_end_opens_the_poll_again() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    let txn_id = timeline
        .handle_local_event(AnyMessageLikeEventContent::UnstablePollEnd(
            UnstablePollEndEventContent::new("ENDED", poll_id),
        ))
        .await;
    assert!(timeline.poll_state().await.ending_by(|_| true).is_some());

    assert!(timeline.controller.discard_local_echo(&txn_id).await);

    let state = timeline.poll_state().await;
    assert_eq!(state.ending_by(|_| true), None);
    assert!(state.results().end_time.is_none());
}

#[async_test]
async fn test_our_failed_poll_end_shows_on_its_item_and_can_be_discarded() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();

    // Our end has an item of its own while it is sent, as its echo will.
    let txn_id = timeline
        .handle_local_event(AnyMessageLikeEventContent::UnstablePollEnd(
            UnstablePollEndEventContent::new("ENDED", poll_id),
        ))
        .await;
    let items = timeline.event_items().await;
    assert_eq!(items.len(), 2);
    assert_eq!(items[1].transaction_id(), Some(&*txn_id));
    assert_let!(
        Some(MsgLikeContent { kind: MsgLikeKind::Other(other), .. }) =
            items[1].content().as_msglike()
    );
    assert_eq!(other.event_type().to_string(), "org.matrix.msc3381.poll.end");
    assert!(timeline.poll_state().await.ending_by(|_| true).is_some());

    // It fails to send: its item says so.
    let failed = EventSendState::SendingFailed {
        error: Arc::new(matrix_sdk::Error::SendQueueWedgeError(Box::new(
            matrix_sdk::store::QueueWedgeError::GenericApiError { msg: "nope".to_owned() },
        ))),
        is_recoverable: false,
    };
    timeline.controller.update_event_send_state(&txn_id, failed).await;
    assert_let!(Some(send_state) = timeline.event_items().await[1].send_state().cloned());
    assert_let!(EventSendState::SendingFailed { .. } = send_state);

    // Discarding it removes its item and opens the poll again.
    assert!(timeline.controller.discard_local_echo(&txn_id).await);
    assert_eq!(timeline.event_items().await.len(), 1);
    let state = timeline.poll_state().await;
    assert_eq!(state.ending_by(|_| true), None);
    assert!(state.results().end_time.is_none());
}

#[async_test]
async fn test_our_poll_end_item_is_replaced_by_its_echo() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    let txn_id = timeline
        .handle_local_event(AnyMessageLikeEventContent::UnstablePollEnd(
            UnstablePollEndEventContent::new("ENDED", poll_id.clone()),
        ))
        .await;
    let end_id = event_id!("$end");
    timeline
        .controller
        .update_event_send_state(&txn_id, EventSendState::Sent { event_id: end_id.to_owned() })
        .await;
    timeline
        .handle_live_event(
            timeline
                .factory
                .poll_end("ENDED", &*poll_id)
                .sender(User::Alice)
                .event_id(end_id)
                .unsigned_transaction_id(&txn_id),
        )
        .await;

    let items = timeline.event_items().await;
    assert_eq!(items.len(), 2);
    assert_eq!(items[1].event_id(), Some(end_id));
    assert!(items[1].send_state().is_none());
    assert_let!(Some(ending) = timeline.poll_state().await.ending_by(|_| true));
    assert_eq!(ending.event_id.as_deref(), Some(end_id));
    assert!(!ending.local);
}

#[async_test]
async fn test_references_loaded_from_the_homeserver_count_once() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    let f = &timeline.factory;
    let known_vote = || {
        f.poll_response(vec!["id_up"], &*poll_id).sender(User::Bob).event_id(event_id!("$known"))
    };
    timeline.handle_live_event(known_vote()).await;

    // The homeserver has the vote the timeline has, another one, and an end.
    let loaded = || -> Vec<TimelineEvent> {
        vec![
            known_vote().into(),
            f.poll_response(vec!["id_down"], &*poll_id)
                .sender(User::Carol)
                .event_id(event_id!("$unknown"))
                .into(),
            f.poll_end("ENDED", &*poll_id).sender(User::Alice).event_id(event_id!("$end")).into(),
        ]
    };
    timeline.controller.handle_loaded_relations(&poll_id, loaded()).await;
    let state = timeline.poll_state().await;
    assert_eq!(state.response_data.len(), 2);
    assert_let!(Some(ending) = state.ending_by(|_| true));
    assert_eq!(ending.event_id.as_deref(), Some(event_id!("$end")));
    let results = state.results_until(Some(ending.timestamp));
    assert_eq!(results.votes["id_up"], &[User::Bob]);
    assert_eq!(results.votes["id_down"], &[User::Carol]);
    // Only the poll has an item: what was loaded only updates it.
    assert_eq!(timeline.event_items().await.len(), 1);

    // Loading them again changes nothing.
    timeline.controller.handle_loaded_relations(&poll_id, loaded()).await;
    assert_eq!(timeline.poll_state().await.response_data.len(), 2);
}

#[async_test]
async fn test_a_poll_with_the_stable_event_types_is_shown() {
    let timeline = TestTimeline::new().await;
    let event = |json: serde_json::Value| {
        TimelineEvent::from_plaintext(serde_json::from_value(json).unwrap())
    };
    let text = |body: &str| serde_json::json!([{ "body": body }]);
    timeline
        .handle_live_event(event(serde_json::json!({
            "type": "m.poll.start",
            "event_id": "$stable",
            "sender": "@alice:server.name",
            "origin_server_ts": 1,
            "content": {
                "m.text": text("Up or down?"),
                "m.poll": {
                    "kind": "m.disclosed",
                    "max_selections": 1,
                    "question": { "m.text": text("Up or down?") },
                    "answers": [
                        { "m.id": "up", "m.text": text("Up") },
                        { "m.id": "down", "m.text": text("Down") },
                    ],
                },
            },
        })))
        .await;
    let relates_to = serde_json::json!({ "rel_type": "m.reference", "event_id": "$stable" });
    timeline
        .handle_live_event(event(serde_json::json!({
            "type": "m.poll.response",
            "event_id": "$vote",
            "sender": "@bob:other.server",
            "origin_server_ts": 2,
            "content": { "m.selections": ["down"], "m.relates_to": relates_to },
        })))
        .await;
    timeline
        .handle_live_event(event(serde_json::json!({
            "type": "m.poll.end",
            "event_id": "$end",
            "sender": "@alice:server.name",
            "origin_server_ts": 3,
            "content": { "m.text": text("Ended"), "m.relates_to": relates_to },
        })))
        .await;

    let state = timeline.poll_state().await;
    assert_eq!(state.poll_start.question.text, "Up or down?");
    assert_eq!(state.poll_start.answers.len(), 2);
    assert_let!(Some(ending) = state.ending_by(|_| true));
    assert_eq!(ending.event_id.as_deref(), Some(event_id!("$end")));
    let results = state.results_until(Some(ending.timestamp));
    assert_eq!(results.votes["down"], &[User::Bob]);
    // The end has its item, as one with the unstable type does.
    let items = timeline.event_items().await;
    assert_eq!(items.len(), 2);
    assert_let!(
        Some(MsgLikeContent { kind: MsgLikeKind::Other(other), .. }) =
            items[1].content().as_msglike()
    );
    assert_eq!(other.event_type().to_string(), "m.poll.end");
}

#[async_test]
async fn test_a_poll_end_moved_by_the_event_cache_keeps_its_item() {
    let timeline = TestTimeline::new().await;
    let f = &timeline.factory;
    let start = f
        .event(UnstablePollStartEventContent::from(NewUnstablePollStartEventContent::new(
            fakes::poll_a(),
        )))
        .sender(User::Alice)
        .into_event();
    let poll_id = start.event_id().unwrap().to_owned();
    let end = f.poll_end("ENDED", &poll_id).sender(User::Alice).into_event();
    let end_id = end.event_id().unwrap().to_owned();
    timeline
        .controller
        .handle_remote_events_with_diffs(
            vec![VectorDiff::Append { values: vector![start, end.clone()] }],
            RemoteEventOrigin::Sync,
        )
        .await;
    let end_item_id = |items: Vector<Arc<TimelineItem>>| {
        items
            .iter()
            .find(|item| item.as_event().and_then(|event| event.event_id()) == Some(&*end_id))
            .map(|item| item.unique_id().clone())
    };
    let before = end_item_id(timeline.controller.items().await).unwrap();

    // The event cache removes the end and inserts it again, as it does when
    // it deduplicates events: the end keeps its item.
    timeline
        .controller
        .handle_remote_events_with_diffs(
            vec![VectorDiff::Remove { index: 1 }, VectorDiff::Insert { index: 1, value: end }],
            RemoteEventOrigin::Sync,
        )
        .await;

    assert_eq!(end_item_id(timeline.controller.items().await), Some(before));
    assert!(timeline.poll_state().await.results().end_time.is_some());
}

#[async_test]
async fn test_adding_response_doesnt_clear_latest_json_edit() {
    let timeline = TestTimeline::new().await;

    // Alice sends the poll.
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;

    // Alice edits the poll.
    let poll_item = timeline.poll_event().await;
    let poll_id = poll_item.event_id().unwrap();
    timeline.send_poll_edit(User::Alice, poll_id, fakes::poll_b()).await;
    // Sanity check: the poll has a latest edit JSON.
    assert!(timeline.event_items().await[0].latest_edit_json().is_some());

    // Now Bob also votes
    timeline.send_poll_response(User::Bob, vec!["0"], poll_id).await;

    // The poll still has a latest edit JSON.
    assert!(timeline.event_items().await[0].latest_edit_json().is_some());
}

#[async_test]
async fn test_ending_poll_doesnt_clear_latest_json_edit() {
    let timeline = TestTimeline::new().await;

    // Alice sends the poll.
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;

    let poll_item = timeline.poll_event().await;
    let poll_id = poll_item.event_id().unwrap();

    // Alice edits the poll.
    timeline.send_poll_edit(User::Alice, poll_id, fakes::poll_b()).await;
    // Sanity check: the poll has a latest edit JSON.
    assert!(timeline.event_items().await[0].latest_edit_json().is_some());

    // Now the poll is ended.
    timeline.send_poll_end(User::Alice, "ended", poll_id).await;

    // The poll still has a latest edit JSON.
    assert!(timeline.event_items().await[0].latest_edit_json().is_some());
}

#[async_test]
async fn test_poll_contains_relations() {
    let timeline = TestTimeline::new().await;

    let thread_root_id = event_id!("$thread_root");
    let in_reply_to_id = event_id!("$in_reply_to");

    let poll_start = poll_a2(&timeline.factory)
        .in_thread(thread_root_id, in_reply_to_id)
        .sender(User::Alice)
        .event_id(event_id!("$poll"));

    timeline.handle_live_event(poll_start).await;

    let poll = timeline.event_items().await[0].clone();

    assert_eq!(poll.content().thread_root(), Some(thread_root_id.to_owned()));

    assert_let!(Some(details) = poll.content().in_reply_to());
    assert_eq!(details.event_id, in_reply_to_id);
}

impl TestTimeline {
    async fn event_items(&self) -> Vec<EventTimelineItem> {
        self.controller.items().await.iter().filter_map(|item| item.as_event().cloned()).collect()
    }

    async fn poll_event(&self) -> EventTimelineItem {
        self.event_items()
            .await
            .into_iter()
            .find(|item| item.content().as_poll().is_some())
            .unwrap()
    }

    async fn poll_state(&self) -> PollState {
        self.poll_event().await.content().as_poll().unwrap().clone()
    }

    async fn send_poll_start(&self, sender: User, content: UnstablePollStartContentBlock) {
        let event_content =
            UnstablePollStartEventContent::from(NewUnstablePollStartEventContent::new(content));
        self.handle_live_event(self.factory.event(event_content).sender(sender)).await;
    }

    async fn send_poll_response(&self, sender: User, answers: Vec<&str>, poll_id: &EventId) {
        self.handle_live_event(self.factory.poll_response(answers, poll_id).sender(sender)).await
    }

    async fn send_poll_end(&self, sender: User, text: &str, poll_id: &EventId) {
        self.handle_live_event(self.factory.poll_end(text, poll_id).sender(sender)).await
    }

    async fn send_poll_edit(
        &self,
        sender: User,
        original_id: &EventId,
        content: UnstablePollStartContentBlock,
    ) {
        let event_content = UnstablePollStartEventContent::from(
            ReplacementUnstablePollStartEventContent::new(content, original_id.to_owned()),
        );
        self.handle_live_event(self.factory.event(event_content).sender(sender)).await
    }
}

#[async_test]
async fn test_a_vote_loaded_then_synced_counts_once_and_its_redaction_takes_it_back() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    let f = &timeline.factory;
    let vote_id = event_id!("$vote");
    let vote = || f.poll_response(vec!["id_up"], &*poll_id).sender(User::Bob).event_id(vote_id);

    // Loaded from the homeserver first, then received by sync or pagination.
    timeline.controller.handle_loaded_relations(&poll_id, vec![vote().into()]).await;
    timeline.handle_live_event(vote()).await;
    assert_eq!(timeline.poll_state().await.response_data.len(), 1);

    timeline.handle_live_event(f.redaction(vote_id).sender(User::Bob)).await;
    let state = timeline.poll_state().await;
    assert!(state.response_data.is_empty());
    assert!(state.results().votes["id_up"].is_empty());
}

#[async_test]
async fn test_two_votes_sent_at_the_same_time_are_told_apart() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    let f = &timeline.factory;
    let at = MilliSecondsSinceUnixEpoch(uint!(5));
    timeline
        .handle_live_event(
            f.poll_response(vec!["id_up"], &*poll_id)
                .sender(User::Bob)
                .event_id(event_id!("$first"))
                .server_ts(at),
        )
        .await;
    timeline
        .handle_live_event(
            f.poll_response(vec!["id_down"], &*poll_id)
                .sender(User::Bob)
                .event_id(event_id!("$second"))
                .server_ts(at),
        )
        .await;

    // Taking back the first leaves the second.
    timeline.handle_live_event(f.redaction(event_id!("$first")).sender(User::Bob)).await;
    let state = timeline.poll_state().await;
    assert_eq!(state.response_data.len(), 1);
    assert_eq!(state.response_data[0].answers, vec!["id_down".to_owned()]);
}

#[async_test]
async fn test_a_vote_the_event_cache_redacts_in_place_no_longer_counts() {
    let timeline = TestTimeline::new().await;
    let f = &timeline.factory;
    let poll_id = event_id!("$poll");
    let vote_id = event_id!("$vote");
    let start: TimelineEvent = poll_a2(f).sender(User::Alice).event_id(poll_id).into();
    let vote: TimelineEvent =
        f.poll_response(vec!["0"], poll_id).sender(User::Bob).event_id(vote_id).into();
    timeline
        .controller
        .handle_remote_events_with_diffs(
            vec![VectorDiff::Append { values: vector![start, vote] }],
            RemoteEventOrigin::Sync,
        )
        .await;
    assert_eq!(timeline.poll_state().await.response_data.len(), 1);

    // A vote has no item: its redacted copy still takes it back.
    let redacted = TimelineEvent::from_plaintext(sync_timeline_event!({
        "content": {},
        "event_id": vote_id,
        "origin_server_ts": 2,
        "sender": User::Bob,
        "type": "org.matrix.msc3381.poll.response",
        "unsigned": {
            "redacted_because": {
                "content": {},
                "event_id": "$redaction",
                "origin_server_ts": 3,
                "redacts": vote_id,
                "sender": User::Bob,
                "type": "m.room.redaction",
            },
        },
    }));
    timeline
        .controller
        .handle_remote_events_with_diffs(
            vec![VectorDiff::Set { index: 1, value: redacted }],
            RemoteEventOrigin::Sync,
        )
        .await;
    assert!(timeline.poll_state().await.response_data.is_empty());
}

#[async_test]
async fn test_references_are_loaded_again_once_the_timeline_is_cleared() {
    let timeline = TestTimeline::new().await;
    let f = &timeline.factory;
    let poll_id = event_id!("$poll");
    let start = || -> TimelineEvent { poll_a2(f).sender(User::Alice).event_id(poll_id).into() };
    timeline
        .controller
        .handle_remote_events_with_diffs(
            vec![VectorDiff::Append { values: vector![start()] }],
            RemoteEventOrigin::Sync,
        )
        .await;

    let generation = timeline.controller.begin_loading_references(poll_id, false).await.unwrap();
    assert_eq!(timeline.poll_state().await.references(), PollReferences::Loading);
    // Only one load at a time.
    assert_eq!(timeline.controller.begin_loading_references(poll_id, true).await, None);
    timeline.controller.end_loading_references(poll_id, generation, true).await;
    assert_eq!(timeline.poll_state().await.references(), PollReferences::Complete);

    // The event cache moves the poll: its item keeps what was loaded.
    timeline
        .controller
        .handle_remote_events_with_diffs(
            vec![VectorDiff::Remove { index: 0 }, VectorDiff::Insert { index: 0, value: start() }],
            RemoteEventOrigin::Sync,
        )
        .await;
    assert_eq!(timeline.poll_state().await.references(), PollReferences::Complete);

    // A clear forgets what was loaded: a load begun before it doesn't
    // complete the poll's new item.
    let generation = timeline.controller.begin_loading_references(poll_id, true).await.unwrap();
    timeline.controller.clear().await;
    timeline
        .controller
        .handle_remote_events_with_diffs(
            vec![VectorDiff::Append { values: vector![start()] }],
            RemoteEventOrigin::Sync,
        )
        .await;
    timeline.controller.end_loading_references(poll_id, generation, true).await;
    assert_eq!(timeline.poll_state().await.references(), PollReferences::NotLoaded);
}

#[async_test]
async fn test_a_reference_that_cannot_be_decrypted_is_counted_until_it_can() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    let f = &timeline.factory;
    let vote_id = event_id!("$vote");

    let utd = f
        .encrypted("ciphertext", "sender_key", "DEVICE", "session")
        .sender(User::Bob)
        .event_id(vote_id)
        .into_utd_sync_timeline_event();
    timeline.controller.handle_loaded_relations(&poll_id, vec![utd]).await;
    let state = timeline.poll_state().await;
    assert_eq!(state.unreadable_count(), 1);
    assert!(state.response_data.is_empty());

    // Loaded again once its key arrived.
    let vote: TimelineEvent =
        f.poll_response(vec!["id_up"], &*poll_id).sender(User::Bob).event_id(vote_id).into();
    timeline.controller.handle_loaded_relations(&poll_id, vec![vote]).await;
    let state = timeline.poll_state().await;
    assert_eq!(state.unreadable_count(), 0);
    assert_eq!(state.results().votes["id_up"], &[User::Bob]);
}

#[async_test]
async fn test_an_ended_poll_shows_its_latest_edit_sent_before_the_end_that_counts() {
    let at = |ms: u32| MilliSecondsSinceUnixEpoch(ms.into());
    let poll_id = event_id!("$poll");
    let moderator_end = event_id!("$moderator_end");
    let creator_end = event_id!("$creator_end");

    // In either order the edit, the moderator's end and the creator's end
    // are received.
    for edit_first in [true, false] {
        let timeline = TestTimeline::new().await;
        let f = &timeline.factory;
        let edit = || {
            f.poll_edit(poll_id, "After the moderator's end?", vec!["Up", "Down"])
                .sender(User::Alice)
                .server_ts(at(20))
        };
        let ends = [
            f.poll_end("ENDED", poll_id)
                .sender(User::Bob)
                .event_id(moderator_end)
                .server_ts(at(10)),
            f.poll_end("ENDED", poll_id)
                .sender(User::Alice)
                .event_id(creator_end)
                .server_ts(at(30)),
        ];
        timeline
            .handle_live_event(poll_a2(f).sender(User::Alice).event_id(poll_id).server_ts(at(1)))
            .await;
        if edit_first {
            timeline.handle_live_event(edit()).await;
        }
        for end in ends {
            timeline.handle_live_event(end).await;
        }
        if !edit_first {
            timeline.handle_live_event(edit()).await;
        }

        let state = timeline.poll_state().await;
        // Bob may end Alice's poll: it ended before the edit.
        let by_bob = state.ending_by(|_| true).unwrap();
        assert_eq!(by_bob.event_id.as_deref(), Some(moderator_end));
        let results = state.results_until(Some(by_bob.timestamp));
        assert_eq!(results.question, "Up or down?");
        assert!(!results.has_been_edited);

        // Bob may not: it ended with Alice's end, after the edit.
        let by_alice = state.ending_by(|ending| ending.sender == User::Alice).unwrap();
        let results = state.results_until(Some(by_alice.timestamp));
        assert_eq!(results.question, "After the moderator's end?");
        assert!(results.has_been_edited);
    }
}

#[async_test]
async fn test_a_poll_edited_with_the_stable_event_type_is_edited_not_shown_twice() {
    let timeline = TestTimeline::new().await;
    let poll_id = event_id!("$stable_poll");
    let poll = |question: &str| {
        serde_json::json!({
            "question": { "m.text": [{ "body": question }] },
            "kind": "m.disclosed",
            "max_selections": 1,
            "answers": [
                { "m.id": "a", "m.text": [{ "body": "A" }] },
                { "m.id": "b", "m.text": [{ "body": "B" }] },
            ],
        })
    };
    timeline
        .handle_live_event(TimelineEvent::from_plaintext(sync_timeline_event!({
            "content": { "m.text": [{ "body": "Which?" }], "m.poll": poll("Which?") },
            "event_id": poll_id,
            "origin_server_ts": 1,
            "sender": User::Alice,
            "type": "m.poll.start",
        })))
        .await;
    timeline
        .handle_live_event(TimelineEvent::from_plaintext(sync_timeline_event!({
            "content": {
                "m.text": [{ "body": "* Which one?" }],
                "m.poll": poll("Which?"),
                "m.new_content": { "m.text": [{ "body": "Which one?" }], "m.poll": poll("Which one?") },
                "m.relates_to": { "rel_type": "m.replace", "event_id": poll_id },
            },
            "event_id": "$stable_edit",
            "origin_server_ts": 2,
            "sender": User::Alice,
            "type": "m.poll.start",
        })))
        .await;

    let polls: Vec<_> = timeline
        .event_items()
        .await
        .into_iter()
        .filter(|item| item.content().as_poll().is_some())
        .collect();
    assert_eq!(polls.len(), 1);
    let state = polls[0].content().as_poll().unwrap();
    assert_eq!(state.results().question, "Which one?");
    assert!(state.is_edit());
}

#[async_test]
async fn test_a_poll_end_shows_in_the_thread_of_its_poll() {
    let timeline = TestTimeline::new().await;
    let f = &timeline.factory;
    let root_id = event_id!("$root");
    let poll_id = event_id!("$poll");
    timeline.handle_live_event(f.text_msg("Let's vote").sender(User::Bob).event_id(root_id)).await;
    timeline
        .handle_live_event(TimelineEvent::from_plaintext(sync_timeline_event!({
            "content": {
                "org.matrix.msc3381.poll.start": {
                    "question": { "org.matrix.msc1767.text": "Up or down?" },
                    "kind": "org.matrix.msc3381.poll.disclosed",
                    "max_selections": 1,
                    "answers": [
                        { "id": "0", "org.matrix.msc1767.text": "Up" },
                        { "id": "1", "org.matrix.msc1767.text": "Down" },
                    ],
                },
                "org.matrix.msc1767.text": "Up or down?",
                "m.relates_to": {
                    "rel_type": "m.thread",
                    "event_id": root_id,
                    "is_falling_back": true,
                    "m.in_reply_to": { "event_id": root_id },
                },
            },
            "event_id": poll_id,
            "origin_server_ts": 2,
            "sender": User::Alice,
            "type": "org.matrix.msc3381.poll.start",
        })))
        .await;

    // Its end refers to the poll only, yet shows in the poll's thread.
    timeline.handle_live_event(f.poll_end("ENDED", poll_id).sender(User::Alice)).await;
    let items = timeline.event_items().await;
    assert_eq!(items[2].content().thread_root().as_deref(), Some(root_id));

    // So does our own, while it is sent.
    timeline
        .handle_local_event(AnyMessageLikeEventContent::UnstablePollEnd(
            UnstablePollEndEventContent::new("ENDED", poll_id.to_owned()),
        ))
        .await;
    let items = timeline.event_items().await;
    assert_eq!(items.last().unwrap().content().thread_root().as_deref(), Some(root_id));
}

#[async_test]
async fn test_a_late_decrypted_end_is_found_by_its_id_when_the_cache_index_names_another_item() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    let end_id = event_id!("$end");
    timeline
        .handle_live_event(
            timeline
                .factory
                .encrypted("ciphertext", "sender_key", "DEVICE", "session")
                .sender(User::Alice)
                .event_id(end_id)
                .into_utd_sync_timeline_event(),
        )
        .await;

    // The event cache's index 0 is the poll, not the end.
    let decrypted: TimelineEvent =
        timeline.factory.poll_end("ENDED", &poll_id).sender(User::Alice).event_id(end_id).into();
    timeline
        .controller
        .handle_remote_aggregations(
            vec![VectorDiff::Set { index: 0, value: decrypted }],
            RemoteEventOrigin::Sync,
        )
        .await;
    let items = timeline.event_items().await;
    assert!(items[0].content().as_poll().is_some());
    assert!(!items[1].content().is_unable_to_decrypt());
    assert!(timeline.poll_state().await.ending_by(|_| true).is_some());
}

#[async_test]
async fn test_our_poll_end_echoed_before_it_was_acknowledged_is_taken_back_by_its_redaction() {
    let timeline = TestTimeline::new().await;
    timeline.send_poll_start(User::Alice, fakes::poll_a()).await;
    let poll_id = timeline.poll_event().await.event_id().unwrap().to_owned();
    let f = &timeline.factory;

    let txn_id = timeline
        .handle_local_event(AnyMessageLikeEventContent::UnstablePollEnd(
            UnstablePollEndEventContent::new("ENDED", poll_id.clone()),
        ))
        .await;
    let end_id = event_id!("$our_end");
    // The homeserver's echo comes before the answer to the send.
    timeline
        .handle_live_event(
            f.poll_end("ENDED", &*poll_id)
                .sender(User::Alice)
                .event_id(end_id)
                .unsigned_transaction_id(&txn_id),
        )
        .await;
    timeline
        .controller
        .update_event_send_state(&txn_id, EventSendState::Sent { event_id: end_id.to_owned() })
        .await;
    assert_eq!(timeline.poll_state().await.endings().count(), 1);

    timeline.handle_live_event(f.redaction(end_id).sender(User::Alice)).await;
    assert_eq!(timeline.poll_state().await.ending_by(|_| true), None);
}

fn assert_poll_start_eq(a: &UnstablePollStartContentBlock, b: &UnstablePollStartContentBlock) {
    assert_eq!(a.question.text, b.question.text);
    assert_eq!(a.kind, b.kind);
    assert_eq!(a.max_selections, b.max_selections);
    assert_eq!(a.answers.len(), a.answers.len());
    a.answers.iter().zip(b.answers.iter()).all(|(a, b)| {
        assert_eq!(a.id, b.id);
        assert_eq!(a.text, b.text);
        true
    });
}

mod fakes {
    use matrix_sdk_test::event_factory::{EventBuilder, EventFactory};
    use ruma::events::poll::{
        start::PollKind,
        unstable_start::{
            UnstablePollAnswer, UnstablePollAnswers, UnstablePollStartContentBlock,
            UnstablePollStartEventContent,
        },
    };

    pub fn poll_a2(f: &EventFactory) -> EventBuilder<UnstablePollStartEventContent> {
        f.poll_start("Up or down?", "Up or down?", vec!["Up", "Down"])
    }

    pub fn poll_a() -> UnstablePollStartContentBlock {
        let mut content = UnstablePollStartContentBlock::new(
            "Up or down?",
            UnstablePollAnswers::try_from(vec![
                UnstablePollAnswer::new("id_up", "Up"),
                UnstablePollAnswer::new("id_down", "Down"),
            ])
            .unwrap(),
        );
        content.kind = PollKind::Disclosed;
        content
    }

    pub fn poll_b() -> UnstablePollStartContentBlock {
        let mut content = UnstablePollStartContentBlock::new(
            "Left or right?",
            UnstablePollAnswers::try_from(vec![
                UnstablePollAnswer::new("id_left", "Left"),
                UnstablePollAnswer::new("id_right", "Right"),
            ])
            .unwrap(),
        );
        content.kind = PollKind::Disclosed;
        content
    }
}
