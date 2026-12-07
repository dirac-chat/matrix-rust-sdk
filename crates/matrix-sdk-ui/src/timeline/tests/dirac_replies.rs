// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//! Dirac: what a reply shows of the event it answers, as the timeline loads
//! that event.

use assert_matches::assert_matches;
use matrix_sdk_test::{User, async_test};
use ruma::event_id;

use super::TestTimeline;
use crate::timeline::TimelineDetails;

/// A reply that the timeline still lists as answering an event, after its
/// relation came to name another one (as when its decrypted content names
/// another event than its encrypted envelope did), never shows that event.
#[async_test]
async fn test_a_stale_reply_mapping_never_shows_another_event() {
    let timeline = TestTimeline::new().await;
    let f = &timeline.factory;
    let named = event_id!("$named");
    let other = event_id!("$other");
    let reply = event_id!("$reply");

    timeline
        .handle_live_event(
            f.text_msg("an answer").sender(User::Alice).reply_to(named).event_id(reply),
        )
        .await;
    timeline
        .controller
        .with_replies(|replies| {
            replies.entry(other.to_owned()).or_default().insert(reply.to_owned());
        })
        .await;

    timeline
        .handle_live_event(f.text_msg("not what it answers").sender(User::Bob).event_id(other))
        .await;

    let item = timeline.controller.items().await;
    let answer = item
        .iter()
        .filter_map(|item| item.as_event())
        .find(|item| item.event_id() == Some(reply))
        .unwrap();
    let in_reply_to = answer.content().in_reply_to().unwrap();
    assert_eq!(in_reply_to.event_id, named);
    assert_matches!(in_reply_to.event, TimelineDetails::Unavailable);
    assert!(
        timeline
            .controller
            .with_replies(|replies| replies.get(other).is_none_or(|r| !r.contains(reply)))
            .await
    );
}

/// A preview holds neither what its event replies to nor its thread: a
/// chain of replies does not copy each earlier one into the next.
#[async_test]
async fn test_a_preview_holds_no_nested_reply() {
    let timeline = TestTimeline::new().await;
    let f = &timeline.factory;
    let first = event_id!("$first");
    let second = event_id!("$second");
    let third = event_id!("$third");

    timeline.handle_live_event(f.text_msg("one").sender(User::Alice).event_id(first)).await;
    timeline
        .handle_live_event(f.text_msg("two").sender(User::Bob).reply_to(first).event_id(second))
        .await;
    timeline
        .handle_live_event(f.text_msg("three").sender(User::Alice).reply_to(second).event_id(third))
        .await;

    let items = timeline.controller.items().await;
    let last = items
        .iter()
        .filter_map(|item| item.as_event())
        .find(|item| item.event_id() == Some(third))
        .unwrap();
    let in_reply_to = last.content().in_reply_to().unwrap();
    let TimelineDetails::Ready(preview) = &in_reply_to.event else {
        panic!("the reply shows what it answers");
    };
    assert_eq!(preview.content.as_message().unwrap().body(), "two");
    assert!(preview.content.in_reply_to().is_none());
}
