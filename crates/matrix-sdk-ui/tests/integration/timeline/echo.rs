// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2023 The Matrix.org Foundation C.I.C.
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

use std::{path::Path, sync::Arc, time::Duration};

use assert_matches::assert_matches;
use eyeball_im::VectorDiff;
use futures_util::StreamExt;
use matrix_sdk::{
    Client, assert_let_timeout,
    attachment::AttachmentConfig,
    executor::spawn,
    send_queue::{LocalEchoContent, SendHandle},
    test_utils::mocks::MatrixMockServer,
};
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use matrix_sdk_ui::timeline::{EventSendState, RoomExt, Timeline, TimelineFocus};
use ruma::{
    EventId, OwnedTransactionId, event_id,
    events::{
        AnyMessageLikeEventContent,
        relation::Thread,
        room::message::{FileMessageEventContent, MessageType, Relation, RoomMessageEventContent},
    },
    mxc_uri, room_id, user_id,
};
use serde_json::json;
use strass::assert_let;
use stream_assert::{assert_next_matches, assert_pending};
use tokio::{task::yield_now, time::sleep};
use wiremock::ResponseTemplate;

#[async_test]
async fn test_echo() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    let room_id = room_id!("!a98sd12bjh:example.org");
    let room = server.sync_joined_room(&client, room_id).await;

    server.mock_room_state_encryption().plain().mount().await;

    let timeline = Arc::new(
        room.timeline_builder()
            .with_internal_id_prefix("le_prefix".to_owned())
            .build()
            .await
            .unwrap(),
    );
    let (_, mut timeline_stream) = timeline.subscribe().await;

    let event_id = event_id!("$ev");

    server.mock_room_send().ok(event_id).mock_once().mount().await;

    // Don't move the original timeline, it must live until the end of the test
    let timeline = timeline.clone();
    #[allow(unknown_lints, clippy::redundant_async_block)] // false positive
    let send_hdl = spawn(async move {
        timeline.send(RoomMessageEventContent::text_plain("Hello, World!").into()).await
    });

    assert_let_timeout!(Some(timeline_updates) = timeline_stream.next());
    assert_eq!(timeline_updates.len(), 2);

    assert_let!(VectorDiff::PushBack { value: local_echo } = &timeline_updates[0]);
    let item = local_echo.as_event().unwrap();
    assert_matches!(item.send_state(), Some(EventSendState::NotSentYet { progress: None }));
    assert_let!(Some(msg) = item.content().as_message());
    assert_let!(MessageType::Text(text) = msg.msgtype());
    assert_eq!(text.body, "Hello, World!");
    assert!(item.event_id().is_none());
    let txn_id = item.transaction_id().unwrap();

    assert_let!(VectorDiff::PushFront { value: date_divider } = &timeline_updates[1]);
    assert!(date_divider.is_date_divider());

    // Wait for the sending to finish and assert everything was successful
    send_hdl.await.unwrap().unwrap();

    assert_let_timeout!(Some(timeline_updates) = timeline_stream.next());
    assert_eq!(timeline_updates.len(), 1);

    // The `EventSendState` has been updated.
    assert_let!(VectorDiff::Set { index: 1, value: sent_confirmation } = &timeline_updates[0]);
    let item = sent_confirmation.as_event().unwrap();
    assert_matches!(item.send_state(), Some(EventSendState::Sent { .. }));
    assert_eq!(item.event_id(), Some(event_id));

    assert_pending!(timeline_stream);

    let another_event_id = event_id!("$ev1");
    let f = EventFactory::new();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(
                    f.text_msg("Hello, World!")
                        .sender(user_id!("@example:localhost"))
                        .event_id(event_id)
                        .server_ts(152038280)
                        .unsigned_transaction_id(txn_id),
                )
                .add_timeline_event(
                    f.text_msg("Raclette")
                        .sender(user_id!("@example:localhost"))
                        .event_id(another_event_id)
                        .server_ts(152038281),
                ),
        )
        .await;

    // The Event Cache deduplicates the first event, but we receive a second
    // one.
    assert_let_timeout!(Some(timeline_updates) = timeline_stream.next());
    assert_eq!(timeline_updates.len(), 5);

    assert_matches!(&timeline_updates[0], VectorDiff::Remove { index: 1 });

    assert_let!(VectorDiff::PushFront { value: first_event } = &timeline_updates[1]);
    assert_eq!(first_event.as_event().unwrap().event_id(), Some(event_id));

    assert_let!(VectorDiff::Insert { index: 1, value: second_event } = &timeline_updates[2]);
    assert_eq!(second_event.as_event().unwrap().event_id(), Some(another_event_id));

    assert_let!(VectorDiff::PushFront { value: date_divider } = &timeline_updates[3]);
    assert!(date_divider.is_date_divider());

    assert_matches!(&timeline_updates[4], VectorDiff::Remove { index: 3 });

    assert_pending!(timeline_stream);
}

#[async_test]
async fn test_retry_failed() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    let room_id = room_id!("!a98sd12bjh:example.org");
    let room = server.sync_joined_room(&client, room_id).await;

    client.send_queue().set_enabled(true).await;

    server.mock_room_state_encryption().plain().mount().await;

    let timeline = Arc::new(room.timeline().await.unwrap());
    let (_, mut timeline_stream) =
        timeline.subscribe_filter_map(|item| item.as_event().cloned()).await;

    // When trying to send an event, return with a 500 error, which is
    // interpreted as a transient error.
    // Changed for Dirac: a message in plaintext goes once; the queue decides again.
    let scoped_faulty_send = server.mock_room_send().error500().expect(1).mount_as_scoped().await;

    timeline.send(RoomMessageEventContent::text_plain("Hello, World!").into()).await.unwrap();

    // Let the send queue handle the event.
    yield_now().await;

    // First, local echo is added.
    assert_next_matches!(timeline_stream, VectorDiff::PushBack { value } => {
        assert_matches!(value.send_state(), Some(EventSendState::NotSentYet { progress: None }));
    });

    // Sending fails, because the error is a transient one that's recoverable,
    // indicating something's wrong on the client side. The send queue uses
    // `short_retry()` (3 retries) with 500ms minimum exponential backoff, so
    // this can take up to ~1.5s before the failure is surfaced.
    assert_let_timeout!(
        Duration::from_secs(5),
        Some(VectorDiff::Set { index: 0, value: item }) = timeline_stream.next()
    );
    assert_matches!(
        item.send_state(),
        Some(EventSendState::SendingFailed { is_recoverable: true, .. })
    );

    // This doesn't disable the send queue at the global level…
    assert!(client.send_queue().is_enabled());
    // …but does so at the local level.
    assert!(!room.send_queue().is_enabled());

    // Have the endpoint return a success result, and re-enable the queue.
    drop(scoped_faulty_send);
    server.mock_room_send().ok(event_id!("$wWgymRfo7ri1uQx0NXO40vLJ")).mount().await;

    room.send_queue().set_enabled(true);

    // Let the send queue handle the event.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // After mocking the endpoint and retrying, it succeeds.
    assert_let_timeout!(Some(VectorDiff::Set { index: 0, value }) = timeline_stream.next());
    assert_matches!(value.send_state(), Some(EventSendState::Sent { .. }));
}

#[async_test]
async fn test_dedup_by_event_id_late() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    let room_id = room_id!("!a98sd12bjh:example.org");
    let room = server.sync_joined_room(&client, room_id).await;

    server.mock_room_state_encryption().plain().mount().await;

    let timeline = Arc::new(room.timeline().await.unwrap());
    let (_, mut timeline_stream) = timeline.subscribe().await;

    let event_id = event_id!("$wWgymRfo7ri1uQx0NXO40vLJ");

    server
        .mock_room_send()
        // Not great to use a timer for this, but it's what wiremock gives us
        // right now. Ideally we'd wait on a channel to produce a value or sth.
        // like that, but wiremock doesn't allow to handle multiple queries at
        // the same time.
        .with_delay(Duration::from_millis(500))
        .ok(event_id)
        .mount()
        .await;

    timeline.send(RoomMessageEventContent::text_plain("Hello, World!").into()).await.unwrap();

    assert_let_timeout!(Some(timeline_updates) = timeline_stream.next());
    assert_eq!(timeline_updates.len(), 2);

    // Timeline: [local echo]
    assert_let!(VectorDiff::PushBack { value: local_echo } = &timeline_updates[0]);
    let item = local_echo.as_event().unwrap();
    assert_matches!(item.send_state(), Some(EventSendState::NotSentYet { progress: None }));

    // Timeline: [date-divider, local echo]
    assert_let!(VectorDiff::PushFront { value: date_divider } = &timeline_updates[1]);
    assert!(date_divider.is_date_divider());

    let f = EventFactory::new();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id).add_timeline_event(
                // Note: no transaction id.
                f.text_msg("Hello, World!")
                    .sender(client.user_id().unwrap())
                    .event_id(event_id)
                    .server_ts(123456),
            ),
        )
        .await;

    assert_let_timeout!(Some(timeline_updates) = timeline_stream.next());
    assert_eq!(timeline_updates.len(), 2);

    // Timeline: [remote-echo, date-divider, local echo]
    assert_let!(VectorDiff::PushFront { value: remote_echo } = &timeline_updates[0]);
    let item = remote_echo.as_event().unwrap();
    assert_eq!(item.event_id(), Some(event_id));

    // Timeline: [date-divider, remote-echo, date-divider, local echo]
    assert_let!(VectorDiff::PushFront { value: date_divider } = &timeline_updates[1]);
    assert!(date_divider.is_date_divider());

    // The mock server has a 500ms delay, so we need more than 100ms here.
    assert_let_timeout!(Duration::from_secs(2), Some(timeline_updates) = timeline_stream.next());
    assert_eq!(timeline_updates.len(), 2);

    // Local echo and its date divider are removed. The remote echo received
    // from sync stays in place. Timeline: [date-divider, remote-echo,
    // date-divider]
    assert_let!(VectorDiff::Remove { index: 3 } = &timeline_updates[0]);

    // Timeline: [date-divider, remote-echo]
    assert_let!(VectorDiff::Remove { index: 2 } = &timeline_updates[1]);

    assert_pending!(timeline_stream);
}

#[async_test]
async fn test_cancel_failed() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;

    let room_id = room_id!("!a98sd12bjh:example.org");
    let room = server.sync_joined_room(&client, room_id).await;

    server.mock_room_state_encryption().plain().mount().await;

    let timeline = Arc::new(room.timeline().await.unwrap());
    let (_, mut timeline_stream) =
        timeline.subscribe_filter_map(|item| item.as_event().cloned()).await;

    let handle =
        timeline.send(RoomMessageEventContent::text_plain("Hello, World!").into()).await.unwrap();

    // Let the send queue handle the event.
    yield_now().await;

    // Local echo is added (immediately)
    assert_next_matches!(timeline_stream, VectorDiff::PushBack { value } => {
        assert_matches!(value.send_state(), Some(EventSendState::NotSentYet { progress: None }));
    });

    // Sending fails, the mock server has no matching route
    assert_let_timeout!(Some(VectorDiff::Set { index: 0, value }) = timeline_stream.next());
    assert_matches!(value.send_state(), Some(EventSendState::SendingFailed { .. }));

    // Discard, assert the local echo is found
    assert!(handle.abort().await.unwrap());

    // Observable local echo being removed
    assert_matches!(timeline_stream.next().await, Some(VectorDiff::Remove { index: 0 }));
}

/// Added for Dirac: our messages in a timeline: their text, reactions, and
/// whether they stand as sent.
async fn our_messages(timeline: &Timeline) -> Vec<(String, Vec<String>, bool)> {
    let items = timeline.items().await;
    let ours = items.iter().filter_map(|item| item.as_event()).filter(|event| event.is_own());
    ours.filter_map(|event| {
        let text = event.content().as_message()?.body().to_owned();
        let reactions = event.reactions().iter().map(|(key, _)| key.clone()).collect();
        Some((text, reactions, event.event_id().is_some() && !event.is_local_echo()))
    })
    .collect()
}

/// Added for Dirac: the only thing in the room's queue.
async fn queued(client: &Client) -> (OwnedTransactionId, SendHandle) {
    let room = client.get_room(room_id!("!a98sd12bjh:example.org")).unwrap();
    let (mut echoes, _) = room.send_queue().subscribe().await.unwrap();
    assert_eq!(echoes.len(), 1);
    let echo = echoes.remove(0);
    assert_let!(LocalEchoContent::Event { send_handle, .. } = echo.content);
    (echo.transaction_id, send_handle)
}

/// Added for Dirac: the answer to a send, after a second.
fn late_answer(event_id: &EventId) -> ResponseTemplate {
    let answer = ResponseTemplate::new(200).set_body_json(json!({ "event_id": event_id }));
    answer.set_delay(Duration::from_secs(1))
}

/// Added for Dirac: a timeline that is built after a sync brought our message
/// and before its sending is answered shows it once: in the room, in its
/// thread, and with a file.
#[async_test]
async fn test_a_timeline_built_before_the_answer_shows_our_message_once() {
    let room_id = room_id!("!a98sd12bjh:example.org");
    let root = event_id!("$root");
    for (in_thread, file) in [(false, false), (true, false), (false, true)] {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let f = EventFactory::new().room(room_id);
        let first = f.text_msg("root").sender(user_id!("@ada:example.org")).event_id(root);
        let room = server
            .sync_room(&client, JoinedRoomBuilder::new(room_id).add_timeline_event(first))
            .await;
        server.mock_room_state_encryption().plain().mount().await;
        server.mock_authenticated_media_config().ok_default().mount().await;
        server.mock_upload().ok(mxc_uri!("mxc://example.org/file")).mount().await;
        server.mock_room_send().respond_with(late_answer(event_id!("$mine"))).mount().await;
        server.mock_room_relations().ok(Default::default()).mount().await;

        let mut content = RoomMessageEventContent::text_plain("mine");
        if in_thread {
            content.relates_to =
                Some(Relation::Thread(Thread::plain(root.to_owned(), root.to_owned())));
        }
        if file {
            let queue = room.send_queue();
            let config = AttachmentConfig::new();
            queue
                .send_attachment("mine", mime::TEXT_PLAIN, b"mine".to_vec(), config)
                .await
                .unwrap();
        } else {
            room.send_queue().send(content.clone().into()).await.unwrap();
        }
        let (txn_id, _) = queued(&client).await;
        sleep(Duration::from_millis(300)).await;

        if file {
            let source = mxc_uri!("mxc://example.org/file").to_owned();
            let file = FileMessageEventContent::plain("mine".to_owned(), source);
            content = RoomMessageEventContent::new(MessageType::File(file));
        }
        let ours = f.event(content).sender(client.user_id().unwrap()).event_id(event_id!("$mine"));
        let ours = ours.unsigned_transaction_id(&txn_id);
        let update = JoinedRoomBuilder::new(room_id).add_timeline_event(ours);
        server.sync_room(&client, update).await;

        let focus = if in_thread {
            TimelineFocus::Thread { thread_id: root.to_owned() }
        } else {
            TimelineFocus::Live { hide_threaded_events: true }
        };
        let timeline = room.timeline_builder().with_focus(focus).build().await.unwrap();
        let what = format!("in a thread: {in_thread}, a file: {file}");
        let once = vec![("mine".to_owned(), vec![], true)];
        sleep(Duration::from_millis(200)).await;
        assert_eq!(room.send_queue().subscribe().await.unwrap().0.len(), 1, "{what}: unanswered");
        assert_eq!(our_messages(&timeline).await, once, "{what}");

        sleep(Duration::from_millis(1200)).await;
        assert!(room.send_queue().subscribe().await.unwrap().0.is_empty(), "{what}");
        assert_eq!(our_messages(&timeline).await, once, "{what}: answered");
    }
}

/// Added for Dirac: what was done to a message while its answer was out is seen
/// on the homeserver's own event as well, and goes out after the answer.
#[async_test]
async fn test_an_edit_and_a_reaction_from_before_the_answer_stay_with_the_message() {
    let room_id = room_id!("!a98sd12bjh:example.org");
    for built_late in [true, false] {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let f = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
        let room = server.sync_joined_room(&client, room_id).await;
        server.mock_room_state_encryption().plain().mount().await;
        server.mock_room_send().respond_with(late_answer(event_id!("$mine"))).mount().await;
        let early = if built_late { None } else { Some(room.timeline().await.unwrap()) };

        room.send_queue().send(RoomMessageEventContent::text_plain("mine").into()).await.unwrap();
        let (txn_id, handle) = queued(&client).await;
        sleep(Duration::from_millis(200)).await;
        if built_late {
            let edited = RoomMessageEventContent::text_plain("edited");
            assert!(handle.edit(AnyMessageLikeEventContent::RoomMessage(edited)).await.unwrap());
        }
        handle.react("+1".to_owned()).await.unwrap().unwrap();

        let ours = || {
            let ours = f.text_msg("mine").event_id(event_id!("$mine"));
            ours.unsigned_transaction_id(&txn_id)
        };
        server.mock_room_event().ok(ours().into_event()).mount().await;
        server.sync_room(&client, JoinedRoomBuilder::new(room_id).add_timeline_event(ours())).await;
        let timeline = match early {
            Some(timeline) => timeline,
            None => room.timeline().await.unwrap(),
        };
        sleep(Duration::from_millis(200)).await;
        let text = if built_late { "edited" } else { "mine" };
        let once = vec![(text.to_owned(), vec!["+1".to_owned()], true)];
        assert_eq!(our_messages(&timeline).await, once, "built late: {built_late}");

        sleep(Duration::from_millis(3500)).await;
        assert_eq!(our_messages(&timeline).await, once, "built late: {built_late}: answered");
        assert!(room.send_queue().subscribe().await.unwrap().0.is_empty());
        let requests = server.server().received_requests().await.unwrap();
        let sent = |what: &str| {
            let sent = requests.iter().filter(|request| request.url.path().contains("/send/"));
            sent.filter(|request| String::from_utf8_lossy(&request.body).contains(what)).count()
        };
        assert_eq!(sent("m.annotation"), 1, "built late: {built_late}");
        assert_eq!(sent("m.replace"), usize::from(built_late));
    }
}

/// Added for Dirac: a message that a sync brought and whose answer was lost, as
/// the client finds it when it starts again. Its queue does not go on yet.
async fn restarted_unanswered(server: &MatrixMockServer, store: &Path) -> (Client, Timeline) {
    let room_id = room_id!("!a98sd12bjh:example.org");
    let start = async || {
        let builder = server.client_builder();
        builder.on_builder(|builder| builder.sqlite_store(store, None)).build().await
    };
    let client = start().await;
    let room = server.sync_joined_room(&client, room_id).await;
    server.mock_room_state_encryption().plain().mount().await;
    let lost =
        server.mock_room_send().respond_with(ResponseTemplate::new(500)).mount_as_scoped().await;
    room.send_queue().send(RoomMessageEventContent::text_plain("mine").into()).await.unwrap();
    let (txn_id, _) = queued(&client).await;
    sleep(Duration::from_millis(500)).await;
    let f = EventFactory::new().room(room_id).sender(client.user_id().unwrap());
    let ours = f.text_msg("mine").event_id(event_id!("$mine")).unsigned_transaction_id(&txn_id);
    server.sync_room(&client, JoinedRoomBuilder::new(room_id).add_timeline_event(ours)).await;
    sleep(Duration::from_millis(300)).await;
    drop((lost, room, client));
    sleep(Duration::from_millis(300)).await;

    let client = start().await;
    client.send_queue().set_enabled(false).await;
    let timeline = client.get_room(room_id).unwrap().timeline().await.unwrap();
    sleep(Duration::from_millis(300)).await;
    assert_eq!(our_messages(&timeline).await, [("mine".to_owned(), vec![], true)]);
    (client, timeline)
}

/// Added for Dirac: the homeserver has the message and refuses it when it is
/// sent again: it stands there once, as sent, and nothing is left in the queue.
#[async_test]
async fn test_a_message_that_arrived_before_a_restart_is_sent_though_refused() {
    let server = MatrixMockServer::new().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, timeline) = restarted_unanswered(&server, dir.path()).await;
    let refusal = json!({ "errcode": "M_FORBIDDEN", "error": "Not here" });
    server
        .mock_room_send()
        .respond_with(ResponseTemplate::new(403).set_body_json(refusal))
        .mount()
        .await;

    client.send_queue().set_enabled(true).await;
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(our_messages(&timeline).await, [("mine".to_owned(), vec![], true)]);
    assert!(timeline.room().send_queue().subscribe().await.unwrap().0.is_empty());
}

/// Added for Dirac: the same message taken back before it is sent again: the
/// homeserver's is deleted, once, and it is not sent a second time.
#[async_test]
async fn test_a_message_that_arrived_before_a_restart_can_be_taken_back() {
    let server = MatrixMockServer::new().await;
    let dir = tempfile::tempdir().unwrap();
    let (client, timeline) = restarted_unanswered(&server, dir.path()).await;
    server.mock_room_send().ok(event_id!("$mine")).expect(0).named("again").mount().await;
    server.mock_room_redact().ok(event_id!("$gone")).expect(1).named("redaction").mount().await;

    let (_, handle) = queued(&client).await;
    assert!(handle.abort().await.unwrap());
    client.send_queue().set_enabled(true).await;
    sleep(Duration::from_millis(1500)).await;
    // As the homeserver tells of its deletion.
    let gone = EventFactory::new().redaction(event_id!("$mine")).event_id(event_id!("$gone"));
    let gone = gone.sender(client.user_id().unwrap());
    let update = JoinedRoomBuilder::new(timeline.room().room_id()).add_timeline_event(gone);
    server.sync_room(&client, update).await;
    sleep(Duration::from_millis(300)).await;
    assert!(our_messages(&timeline).await.is_empty());
    assert!(timeline.room().send_queue().subscribe().await.unwrap().0.is_empty());
}
