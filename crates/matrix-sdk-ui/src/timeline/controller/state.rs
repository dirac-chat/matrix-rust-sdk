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

use std::sync::Arc;

use eyeball_im::VectorDiff;
use matrix_sdk::{
    deserialized_responses::{ThreadSummary, TimelineEvent},
    event_cache::EventCache,
    send_queue::SendHandle,
};
use ruma::{
    MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedTransactionId, OwnedUserId,
    events::{
        AnyMessageLikeEventContent, MessageLikeEventContent,
        receipt::ReceiptEventContent,
        room::message::{MessageType, RoomMessageEventContent},
    },
    room_version_rules::RoomVersionRules,
};
use tracing::{debug, instrument, trace};

use super::{
    super::{
        EventTimelineItem, MsgLikeContent, MsgLikeKind, OtherMessageLike, Profile,
        TimelineEventItemId, TimelineItem, TimelineItemContent,
        algorithms::rfind_event_by_item_id,
        date_dividers::DateDividerAdjuster,
        event_handler::{
            Flow, HandleAggregationKind, TimelineAction, TimelineEventContext, TimelineEventHandler,
        },
        event_item::{RemoteEventOrigin, RemoteEventTimelineItem},
        traits::RoomDataProvider,
    },
    ActiveCallInfo, DateDividerMode, TimelineMetadata, TimelineSettings, TimelineStateTransaction,
    observable_items::ObservableItems,
};
use crate::{timeline::controller::TimelineFocusKind, unable_to_decrypt_hook::UtdHookManager};

#[derive(Debug)]
pub(in crate::timeline) struct TimelineState<P: RoomDataProvider> {
    pub items: ObservableItems,
    pub meta: TimelineMetadata,

    /// The kind of focus of this timeline.
    pub(super) focus: Arc<TimelineFocusKind>,

    /// Phantom data for the room data provider.
    _phantom: std::marker::PhantomData<P>,
}

impl<P: RoomDataProvider> TimelineState<P> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        event_cache: EventCache,
        focus: Arc<TimelineFocusKind>,
        own_user_id: OwnedUserId,
        room_version_rules: RoomVersionRules,
        internal_id_prefix: Option<String>,
        unable_to_decrypt_hook: Option<Arc<UtdHookManager>>,
        is_room_encrypted: bool,
        active_call: Option<ActiveCallInfo>,
    ) -> Self {
        Self {
            items: ObservableItems::new(),
            meta: TimelineMetadata::new(
                event_cache,
                own_user_id,
                room_version_rules,
                internal_id_prefix,
                unable_to_decrypt_hook,
                is_room_encrypted,
            )
            .with_active_call_info(active_call),
            focus,
            _phantom: std::marker::PhantomData,
        }
    }

    /// Handle updates on events as [`VectorDiff`]s.
    pub(super) async fn handle_remote_events_with_diffs(
        &mut self,
        diffs: Vec<VectorDiff<TimelineEvent>>,
        origin: RemoteEventOrigin,
        room_data: &P,
        settings: &TimelineSettings,
    ) {
        if diffs.is_empty() {
            return;
        }

        let mut transaction = self.transaction();
        transaction.handle_remote_events_with_diffs(diffs, origin, room_data, settings).await;
        transaction.commit();
    }

    /// Handle remote aggregations on events as [`VectorDiff`]s.
    pub(super) async fn handle_remote_aggregations(
        &mut self,
        diffs: Vec<VectorDiff<TimelineEvent>>,
        origin: RemoteEventOrigin,
        room_data: &P,
        settings: &TimelineSettings,
    ) {
        if diffs.is_empty() {
            return;
        }

        let mut transaction = self.transaction();
        transaction.handle_remote_aggregations(diffs, origin, room_data, settings).await;
        transaction.commit();
    }

    /// Handle an update of the thread summary of a single event that is a
    /// thread root.
    pub(super) async fn handle_thread_summary(
        &mut self,
        thread_root: OwnedEventId,
        thread_summary: ThreadSummary,
        room_data: &P,
    ) {
        let mut transaction = self.transaction();
        transaction.handle_thread_summary(thread_root, thread_summary, room_data).await;
        transaction.commit();
    }

    /// Marks the given event as fully read, using the read marker received from
    /// sync.
    pub(super) fn handle_fully_read_marker(&mut self, fully_read_event_id: OwnedEventId) {
        let mut txn = self.transaction();
        txn.set_fully_read_event(fully_read_event_id);
        txn.commit();
    }

    #[instrument(skip_all)]
    pub(super) async fn handle_read_receipt(
        &mut self,
        event: ReceiptEventContent,
        room_data_provider: &P,
    ) {
        if event.is_empty() {
            return;
        }

        trace!("Handling ephemeral room events");

        let mut txn = self.transaction();
        txn.handle_explicit_read_receipts(event, room_data_provider.own_user_id());
        txn.commit();
    }

    /// Adds a local echo (for an event) to the timeline.
    ///
    /// Changed for Dirac: not if the homeserver's own is there already, by the
    /// transaction ID that it gives back to the device that sent the event: a
    /// timeline can be built, or get to the local echo, after a sync brought
    /// the event and before its sending was answered. Its event ID is returned
    /// then.
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip_all)]
    pub(super) async fn handle_local_event(
        &mut self,
        own_user_id: OwnedUserId,
        own_profile: Option<Profile>,
        date_divider_mode: DateDividerMode,
        txn_id: OwnedTransactionId,
        send_handle: Option<SendHandle>,
        content: AnyMessageLikeEventContent,
        reaction_shortcode: Option<String>,
    ) -> Option<OwnedEventId> {
        let mut txn = self.transaction();

        let sent_id = TimelineEventItemId::TransactionId(txn_id.clone());
        if let Some((idx, item)) = rfind_event_by_item_id(&txn.items, &sent_id)
            && let Some(remote) = item.as_remote()
            && remote.is_own
        {
            let event_id = remote.event_id.clone();
            debug!(%txn_id, %event_id, "the homeserver's event is there, no local echo needed");
            if let Some(edited) = waiting_edit(&item, remote, content) {
                let edited = TimelineItem::new(edited, item.internal_id.to_owned());
                txn.items.replace(idx, edited);
                txn.commit();
            }
            return Some(event_id);
        }

        let mut date_divider_adjuster = DateDividerAdjuster::new(date_divider_mode);

        let is_thread_focus = txn.focus.is_thread();
        let (in_reply_to, thread_root) =
            txn.meta.process_content_relations(&content, None, &txn.items, is_thread_focus);
        // A poll's end shows where its poll is: in the poll's thread.
        let poll_id = match &content {
            AnyMessageLikeEventContent::UnstablePollEnd(c) => Some(&c.relates_to.event_id),
            AnyMessageLikeEventContent::PollEnd(c) => Some(&c.relates_to.event_id),
            _ => None,
        };
        let end_thread_root = poll_id.and_then(|poll_id| {
            txn.items.all_remote_events().get_by_event_id(poll_id)?.thread_root_id.clone()
        });
        let thread_root = thread_root.or(end_thread_root);

        // TODO merge with other should_add, one way or another?
        let should_add_new_items = match &txn.focus {
            TimelineFocusKind::Live { hide_threaded_events, .. } => {
                thread_root.is_none() || !hide_threaded_events
            }
            TimelineFocusKind::Thread { thread_id, .. } => {
                thread_root.as_ref().is_some_and(|r| r == thread_id)
            }
            TimelineFocusKind::Event { .. } | TimelineFocusKind::PinnedEvents { .. } => {
                // Don't add new items to these timelines; aggregations are
                // added independently of the `should_add_new_items` value.
                false
            }
        };

        let ctx = TimelineEventContext {
            sender: own_user_id,
            sender_profile: own_profile,
            forwarder: None,
            forwarder_profile: None,
            timestamp: MilliSecondsSinceUnixEpoch::now(),
            read_receipts: Default::default(),
            // An event sent by ourselves is never matched against push rules.
            is_highlighted: false,
            flow: Flow::Local { txn_id, send_handle },
            should_add_new_items,
        };

        // Our poll end also has an item of its own, as the homeserver's echo
        // does: it shows where the poll was ended, and whether the end failed
        // to send.
        let end_item = poll_id.is_some().then(|| {
            TimelineAction::add_item(TimelineItemContent::MsgLike(MsgLikeContent {
                kind: MsgLikeKind::Other(OtherMessageLike { event_type: content.event_type() }),
                thread_root: thread_root.clone(),
                in_reply_to: in_reply_to.clone(),
                thread_summary: None,
            }))
        });
        let mut timeline_action =
            TimelineAction::from_content(content, in_reply_to, thread_root, None);
        if let TimelineAction::HandleAggregation {
            kind: HandleAggregationKind::Reaction { shortcode, .. },
            ..
        } = &mut timeline_action
        {
            *shortcode = reaction_shortcode;
        }
        for action in std::iter::once(timeline_action).chain(end_item) {
            TimelineEventHandler::new(&mut txn, &ctx)
                .handle_event(&mut date_divider_adjuster, action, None)
                .await;
        }
        txn.adjust_date_dividers(date_divider_adjuster);

        txn.commit();
        None
    }

    #[cfg(test)]
    pub(super) fn handle_read_receipts(
        &mut self,
        receipt_event_content: ReceiptEventContent,
        own_user_id: &ruma::UserId,
    ) {
        let mut txn = self.transaction();
        txn.handle_explicit_read_receipts(receipt_event_content, own_user_id);
        txn.commit();
    }

    pub(super) fn clear(&mut self) {
        let mut txn = self.transaction();
        txn.clear();
        txn.commit();
    }

    /// Replaces the existing events in the timeline with the given remote ones.
    ///
    /// Note: when the `position` is [`TimelineEnd::Front`], prepended events
    /// should be ordered in _reverse_ topological order, that is, `events[0]`
    /// is the most recent.
    pub(super) async fn replace_with_remote_events<Events>(
        &mut self,
        events: Events,
        origin: RemoteEventOrigin,
        room_data_provider: &P,
        settings: &TimelineSettings,
    ) where
        Events: IntoIterator,
        Events::Item: Into<TimelineEvent>,
    {
        let mut txn = self.transaction();
        txn.clear();
        txn.handle_remote_events_with_diffs(
            vec![VectorDiff::Append { values: events.into_iter().map(Into::into).collect() }],
            origin,
            room_data_provider,
            settings,
        )
        .await;
        txn.commit();
    }

    pub(super) fn mark_all_events_as_encrypted(&mut self) {
        // When this transaction finishes, all items in the timeline will be
        // emitted again with the updated encryption value.
        let mut txn = self.transaction();
        txn.mark_all_events_as_encrypted();
        txn.commit();
    }

    pub(super) fn transaction(&mut self) -> TimelineStateTransaction<'_, P> {
        TimelineStateTransaction::new(&mut self.items, &mut self.meta, &self.focus)
    }
}

/// Added for Dirac: our event as the homeserver has it, with the edit that waits
/// in the send queue until its sending is answered. The queue's `content` for
/// the event has that edit; without one it says what the homeserver's says.
fn waiting_edit(
    item: &EventTimelineItem,
    remote: &RemoteEventTimelineItem,
    content: AnyMessageLikeEventContent,
) -> Option<EventTimelineItem> {
    let AnyMessageLikeEventContent::RoomMessage(queued) = content else { return None };
    item.content().as_message()?;
    let sent = remote.original_json.as_ref()?;
    let sent = sent.get_field::<RoomMessageEventContent>("content").ok()??;

    let json = |msgtype: &MessageType| serde_json::to_value(msgtype).ok();
    let (sent, edited) = (json(&sent.msgtype)?, json(&queued.msgtype)?);
    // A file that is known by the name it had before its upload is not an edit.
    let same_files =
        ["url", "file", "itemtypes"].iter().all(|key| sent.get(key) == edited.get(key));
    if sent == edited || !same_files {
        return None;
    }

    Some(item.with_content(TimelineItemContent::message(
        queued.msgtype,
        queued.mentions,
        item.content().thread_root(),
        item.content().in_reply_to(),
        item.content().thread_summary(),
    )))
}
