// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2026 Marduk Institute, LLC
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

//! Every fetch of a room's events writes down the redaction targets its
//! response carries before it returns: an explicit redaction's target, an
//! event that comes redacted, and the same in what comes bundled with an
//! event (its latest edit, its thread's latest event).

use std::collections::BTreeSet;

use js_int::uint;
use matrix_sdk::{
    Client,
    room::{ListThreadsOptions, MessagesOptions, RelationsOptions},
    test_utils::mocks::{
        MatrixMockServer, RoomContextResponseTemplate, RoomMessagesResponseTemplate,
        RoomRelationsResponseTemplate,
    },
};
use matrix_sdk_base::store::redaction_targets::{
    FetchReplay, RedactionTargetKind, RedactionTargetsRequest,
};
use matrix_sdk_test::{JoinedRoomBuilder, TestRoom, async_test, event_factory::EventFactory};
use ruma::{
    OwnedEventId, event_id, events::room::message::RedactedRoomMessageEventContent, owned_event_id,
};

/// The events the client's store holds as redaction targets.
async fn targets(client: &Client) -> BTreeSet<OwnedEventId> {
    client
        .redaction_targets()
        .read(1_000)
        .await
        .expect("the targets can be read")
        .into_iter()
        .map(|target| match target.kind {
            RedactionTargetKind::Event(event_id) => event_id,
            other => panic!("only events were to be written down, not {other:?}"),
        })
        .collect()
}

fn ids(list: &[&str]) -> BTreeSet<OwnedEventId> {
    list.iter().map(|id| OwnedEventId::try_from(*id).unwrap()).collect()
}

#[async_test]
async fn test_every_fetch_writes_down_the_redactions_it_brings() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let user_id = client.user_id().unwrap().to_owned();
    let f = EventFactory::new().default_room().sender(&user_id);
    let room = server.sync_room(&client, JoinedRoomBuilder::default()).await;
    client.redaction_targets().load().await.unwrap();
    assert!(targets(&client).await.is_empty());

    // A page of history: a redaction in it, and the whole page again, every
    // event in it a duplicate of what the first brought.
    server
        .mock_room_messages()
        .ok(RoomMessagesResponseTemplate::default().events(vec![
            f.text_msg("kept").event_id(event_id!("$kept")).into_raw_timeline(),
            f.redaction(event_id!("$paged")).event_id(event_id!("$r1")).into_raw_timeline(),
        ]))
        .expect(2)
        .mount()
        .await;
    room.messages(MessagesOptions::backward()).await.unwrap();
    assert_eq!(targets(&client).await, ids(&["$paged"]));
    room.messages(MessagesOptions::backward()).await.unwrap();
    assert_eq!(targets(&client).await, ids(&["$paged"]), "a duplicate page adds nothing");

    // One event, which comes redacted.
    server
        .mock_room_event()
        .room(TestRoom::Default)
        .match_event_id()
        .ok(f
            .redacted(&user_id, RedactedRoomMessageEventContent::new())
            .event_id(event_id!("$single"))
            .into_event())
        .mount()
        .await;
    room.event(event_id!("$single"), None).await.unwrap();
    assert_eq!(targets(&client).await, ids(&["$paged", "$single"]));

    // An event in context: the event itself, redacted since it was found;
    // before it, one whose bundled latest edit was redacted; after it, a
    // redaction.
    let redacted_edit = f
        .redacted(&user_id, RedactedRoomMessageEventContent::new())
        .event_id(event_id!("$edit"))
        .into_raw_sync();
    server
        .mock_room_event_context()
        .room(TestRoom::Default)
        .match_event_id()
        .ok(RoomContextResponseTemplate::new(
            f.redacted(&user_id, RedactedRoomMessageEventContent::new())
                .event_id(event_id!("$center"))
                .into_event(),
        )
        .events_before(vec![
            f.text_msg("edited")
                .event_id(event_id!("$edited"))
                .with_bundled_edit(redacted_edit)
                .into_event(),
        ])
        .events_after(vec![
            f.redaction(event_id!("$after")).event_id(event_id!("$r2")).into_event(),
        ]))
        .mount()
        .await;
    room.event_with_context(event_id!("$center"), false, uint!(2), None).await.unwrap();
    assert_eq!(targets(&client).await, ids(&["$paged", "$single", "$center", "$edit", "$after"]));

    // The relations of an event: a redaction of one of them.
    server
        .mock_room_relations()
        .ok(RoomRelationsResponseTemplate::default().events(vec![
            f.redaction(event_id!("$related")).event_id(event_id!("$r3")).into_raw_timeline(),
        ]))
        .mount()
        .await;
    room.relations(owned_event_id!("$kept"), RelationsOptions::default()).await.unwrap();
    assert!(targets(&client).await.contains(event_id!("$related")));

    // The room's threads: a root whose latest event was redacted.
    let latest = f
        .redacted(&user_id, RedactedRoomMessageEventContent::new())
        .event_id(event_id!("$latest"))
        .into_raw();
    server
        .mock_room_threads()
        .ok(
            vec![
                f.text_msg("root")
                    .event_id(event_id!("$root"))
                    .with_bundled_thread_summary(latest, 1, false)
                    .into_raw_timeline(),
            ],
            None,
        )
        .mount()
        .await;
    room.list_threads(ListThreadsOptions::default()).await.unwrap();
    assert!(targets(&client).await.contains(event_id!("$latest")));

    // Each fetch replaced its intent with what it brought: as a later run
    // reads the store, none is left to invalidate the room (`targets`
    // fails on anything but an event).
    client
        .state_store()
        .redaction_targets(RedactionTargetsRequest::Load { incarnation: "a later run".to_owned() })
        .await
        .unwrap();
    assert_eq!(targets(&client).await.len(), 7);
}

/// Every fetch of a room's events, stopped while its answer is on the way
/// (the app stops: the fetch is dropped), leaves its intent and nothing
/// else: no event of the answer reaches the event cache, and no target is
/// written. The answer may have been read, and been all that told of a
/// deletion: a later run holds the room, and lists each fetch as lost, with
/// its request, until its consumer asked for it again. Fetched again, each
/// writes down the redactions it brings.
#[async_test]
async fn test_a_fetch_stopped_before_its_answer_keeps_nothing_and_is_asked_for_again() {
    use std::time::Duration;

    use matrix_sdk_base::store::redaction_targets::RedactionTargetsAnswer;

    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let user_id = client.user_id().unwrap().to_owned();
    let f = EventFactory::new().default_room().sender(&user_id);
    let room = server
        .sync_room(
            &client,
            JoinedRoomBuilder::default()
                .add_timeline_event(f.text_msg("live").event_id(event_id!("$live")))
                .set_timeline_prev_batch("prev_batch".to_owned())
                .set_timeline_limited(),
        )
        .await;
    client.redaction_targets().load().await.unwrap();
    let (cache, _drop_handles) = client.event_cache().unwrap().room(room.room_id()).await.unwrap();

    let slow = Duration::from_secs(30);
    let stop = Duration::from_millis(300);
    let page = || {
        RoomMessagesResponseTemplate::default().events(vec![
            f.text_msg("paged").event_id(event_id!("$paged")).into_raw_timeline(),
            f.redaction(event_id!("$live")).event_id(event_id!("$r1")).into_raw_timeline(),
        ])
    };
    let single = || {
        f.redacted(&user_id, RedactedRoomMessageEventContent::new())
            .event_id(event_id!("$single"))
            .into_event()
    };
    let context = || {
        RoomContextResponseTemplate::new(
            f.text_msg("center").event_id(event_id!("$center")).into_event(),
        )
        .events_after(vec![
            f.redaction(event_id!("$before")).event_id(event_id!("$r2")).into_event(),
        ])
    };
    let related = || {
        RoomRelationsResponseTemplate::default().events(vec![
            f.redaction(event_id!("$related")).event_id(event_id!("$r3")).into_raw_timeline(),
        ])
    };
    let roots = || {
        let latest = f
            .redacted(&user_id, RedactedRoomMessageEventContent::new())
            .event_id(event_id!("$latest"))
            .into_raw();
        vec![
            f.text_msg("root")
                .event_id(event_id!("$root"))
                .with_bundled_thread_summary(latest, 1, false)
                .into_raw_timeline(),
        ]
    };

    // Each answer comes too late: the fetch is stopped while it is on the way.
    server.mock_room_messages().with_delay(slow).ok(page()).mock_once().mount().await;
    server
        .mock_room_event()
        .room(TestRoom::Default)
        .match_event_id()
        .with_delay(slow)
        .ok(single())
        .mock_once()
        .mount()
        .await;
    server
        .mock_room_event_context()
        .room(TestRoom::Default)
        .match_event_id()
        .with_delay(slow)
        .ok(context())
        .mock_once()
        .mount()
        .await;
    server.mock_room_relations().with_delay(slow).ok(related()).mock_once().mount().await;
    server.mock_room_threads().with_delay(slow).ok(roots(), None).mock_once().mount().await;

    assert!(
        tokio::time::timeout(stop, cache.pagination().run_backwards_once(20)).await.is_err(),
        "the page came in time"
    );
    assert!(tokio::time::timeout(stop, room.event(event_id!("$single"), None)).await.is_err());
    assert!(
        tokio::time::timeout(
            stop,
            room.event_with_context(event_id!("$center"), false, uint!(2), None)
        )
        .await
        .is_err()
    );
    assert!(
        tokio::time::timeout(
            stop,
            room.relations(owned_event_id!("$kept"), RelationsOptions::default())
        )
        .await
        .is_err()
    );
    assert!(
        tokio::time::timeout(stop, room.list_threads(ListThreadsOptions::default())).await.is_err()
    );

    // Nothing of any answer was kept: the cache has only what the sync
    // brought, and no target is written.
    let cached: Vec<_> = cache
        .events()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|event| event.event_id().map(ToOwned::to_owned))
        .collect();
    assert_eq!(cached, vec![owned_event_id!("$live")]);
    assert!(targets(&client).await.is_empty());

    // A later run holds the room for the five intents, each lost with its
    // request.
    let loaded = client
        .state_store()
        .redaction_targets(RedactionTargetsRequest::Load { incarnation: "a later run".to_owned() })
        .await
        .unwrap();
    let RedactionTargetsAnswer::Held(held) = loaded else { panic!("{loaded:?}") };
    assert_eq!(held.rooms, BTreeSet::from([room.room_id().to_owned()]), "{held:?}");
    assert!(targets(&client).await.is_empty());
    let lost = client
        .state_store()
        .redaction_targets(RedactionTargetsRequest::Lost)
        .await
        .unwrap();
    let RedactionTargetsAnswer::Lost(lost) = lost else { panic!("{lost:?}") };
    let mut asked: Vec<(String, String)> = lost
        .into_iter()
        .map(|lost| {
            assert_eq!(lost.room_id, room.room_id());
            let replay: FetchReplay = serde_json::from_str(&lost.replay).unwrap();
            assert!(replay.at > 0);
            // The IDs as they read, without their escapes.
            let path = ["%21", "%3A", "%24", "%3a"].into_iter().zip(["!", ":", "$", ":"]).fold(
                replay.path,
                |path, (escaped, plain)| path.replace(escaped, plain),
            );
            (lost.operation, path)
        })
        .collect();
    asked.sort();
    let room_path = format!("/_matrix/client/v3/rooms/{}", room.room_id());
    let v1_path = format!("/_matrix/client/v1/rooms/{}", room.room_id());
    let named = |(operation, path): &(String, String), wanted: &str, part: &str| {
        operation == wanted && path.contains(part)
    };
    assert_eq!(asked.len(), 5, "{asked:?}");
    assert!(named(&asked[0], "context", &format!("{room_path}/context/$center")), "{asked:?}");
    assert!(named(&asked[1], "event", &format!("{room_path}/event/$single")), "{asked:?}");
    assert!(named(&asked[2], "messages", &format!("{room_path}/messages?")), "{asked:?}");
    assert!(asked[2].1.contains("from=prev_batch"), "{asked:?}");
    assert!(named(&asked[3], "relations", &format!("{v1_path}/relations/$kept")), "{asked:?}");
    assert!(named(&asked[4], "threads", &format!("{v1_path}/threads")), "{asked:?}");

    // Fetched again, the answers come, and their redactions are written
    // down before anything of them is returned.
    server.mock_room_messages().ok(page()).mount().await;
    server.mock_room_event().room(TestRoom::Default).match_event_id().ok(single()).mount().await;
    server
        .mock_room_event_context()
        .room(TestRoom::Default)
        .match_event_id()
        .ok(context())
        .mount()
        .await;
    server.mock_room_relations().ok(related()).mount().await;
    server.mock_room_threads().ok(roots(), None).mount().await;
    cache.pagination().run_backwards_once(20).await.unwrap();
    room.event(event_id!("$single"), None).await.unwrap();
    room.event_with_context(event_id!("$center"), false, uint!(2), None).await.unwrap();
    room.relations(owned_event_id!("$kept"), RelationsOptions::default()).await.unwrap();
    room.list_threads(ListThreadsOptions::default()).await.unwrap();
    assert_eq!(
        targets(&client).await,
        ids(&["$live", "$single", "$before", "$related", "$latest"])
    );
}
