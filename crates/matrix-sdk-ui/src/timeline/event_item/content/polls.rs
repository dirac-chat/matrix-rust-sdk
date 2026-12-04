// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2024 The Matrix.org Foundation C.I.C.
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

//! This module handles rendering of MSC3381 polls in the timeline.

use std::collections::{BTreeMap, HashMap};

use ruma::{
    MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedUserId, UserId,
    events::poll::{
        PollResponseData, compile_unstable_poll_results,
        start::PollKind,
        unstable_start::{
            NewUnstablePollStartEventContent, NewUnstablePollStartEventContentWithoutRelation,
            UnstablePollStartContentBlock,
        },
    },
};

use crate::timeline::TimelineEventItemId;

/// Holds the state of a poll.
///
/// This struct should be created for each poll start event handled and then
/// updated whenever handling any poll response or poll end event that relates
/// to the same poll start event.
#[derive(Clone, Debug)]
pub struct PollState {
    /// Text representation of the message, for clients that don't support
    /// polls.
    pub(in crate::timeline) fallback_text: Option<String>,
    /// The poll content of the message: its latest edit.
    pub(in crate::timeline) poll_start: UnstablePollStartContentBlock,
    /// The responses, one for each response event: a response received again
    /// replaces the one with the same ID.
    pub(in crate::timeline) response_data: Vec<ResponseData>,
    /// Every end the poll received and that was not taken back, by the ID of
    /// its event.
    pub(in crate::timeline) endings: Vec<(TimelineEventItemId, PollEnding)>,
    pub(in crate::timeline) has_been_edited: bool,
    /// The poll as it was sent, and every edit it received: an ended poll
    /// shows the latest edit sent before the end that counts.
    pub(in crate::timeline) revisions: PollRevisions,
    /// How far the poll's references were loaded from the homeserver.
    pub(in crate::timeline) references: PollReferences,
    /// Events referring to the poll that could not be decrypted, and the
    /// session that would decrypt each.
    pub(in crate::timeline) unreadable: BTreeMap<OwnedEventId, Option<String>>,
}

/// The poll as it was sent, and the edits it received.
#[derive(Clone, Debug, Default)]
pub(in crate::timeline) struct PollRevisions {
    pub original: Option<Box<(UnstablePollStartContentBlock, Option<String>)>>,
    /// The edits, with the time each was sent; `None` for our own edit the
    /// homeserver hasn't echoed.
    pub edits:
        Vec<(Option<MilliSecondsSinceUnixEpoch>, UnstablePollStartContentBlock, Option<String>)>,
}

/// How far a poll's references (its votes and ends) were loaded from the
/// homeserver, beyond those the timeline has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PollReferences {
    /// Not loaded yet, or to be loaded again.
    #[default]
    NotLoaded,
    /// Being loaded.
    Loading,
    /// All of them were loaded.
    Complete,
    /// Loading them failed: those received so far count.
    Incomplete,
}

/// An end a poll received: which event, who sent it, and when.
///
/// A poll may only be ended by its creator or by someone allowed to redact
/// it, which the timeline cannot tell: see [`PollState::ending_by`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollEnding {
    /// The sender of the end event.
    pub sender: OwnedUserId,
    /// The timestamp of the end event.
    pub timestamp: MilliSecondsSinceUnixEpoch,
    /// The end event's ID; `None` for our own end the homeserver hasn't
    /// acknowledged yet.
    pub event_id: Option<OwnedEventId>,
    /// The end is our own local echo, timed by this device's clock until the
    /// homeserver's echo replaces it.
    pub local: bool,
}

#[derive(Clone, Debug)]
pub(in crate::timeline) struct ResponseData {
    pub id: TimelineEventItemId,
    pub sender: OwnedUserId,
    pub timestamp: MilliSecondsSinceUnixEpoch,
    pub answers: Vec<String>,
}

impl PollState {
    pub(crate) fn new(
        poll_start: UnstablePollStartContentBlock,
        fallback_text: Option<String>,
    ) -> Self {
        Self {
            revisions: PollRevisions {
                original: Some(Box::new((poll_start.clone(), fallback_text.clone()))),
                edits: vec![],
            },
            fallback_text,
            poll_start,
            response_data: vec![],
            endings: vec![],
            has_been_edited: false,
            references: PollReferences::NotLoaded,
            unreadable: BTreeMap::new(),
        }
    }

    /// Applies an edit to a poll, the latest one; `edits` are all the edits
    /// the poll received, with the time each was sent.
    ///
    /// Whether an edit counts depends on the end that counts, which only the
    /// caller can tell (see [`Self::ending_by`]): every edit is kept, and
    /// [`Self::results_until`] shows the latest one sent before the end.
    pub(crate) fn edit(
        &self,
        replacement: NewUnstablePollStartEventContentWithoutRelation,
        edits: Vec<(
            Option<MilliSecondsSinceUnixEpoch>,
            UnstablePollStartContentBlock,
            Option<String>,
        )>,
    ) -> Self {
        let mut clone = self.clone();
        clone.poll_start = replacement.poll_start;
        clone.fallback_text = replacement.text;
        clone.has_been_edited = true;
        clone.revisions.edits = edits;
        clone
    }

    /// Reverts an edit applied with [`Self::edit`], by restoring the fields it
    /// replaced from `unedited`.
    ///
    /// Responses are left alone: they're part of the state an edit carries
    /// over, so the ones received since the edit was applied are kept.
    pub(crate) fn unedit(&self, unedited: &Self) -> Self {
        let mut clone = self.clone();
        clone.poll_start = unedited.poll_start.clone();
        clone.fallback_text = unedited.fallback_text.clone();
        clone.has_been_edited = unedited.has_been_edited;
        clone.revisions = unedited.revisions.clone();
        clone
    }

    /// Adds the response with this ID to a poll, replacing the one with the
    /// same ID if it had it already.
    pub(crate) fn add_response(
        &mut self,
        id: TimelineEventItemId,
        sender: OwnedUserId,
        timestamp: MilliSecondsSinceUnixEpoch,
        answers: Vec<String>,
    ) {
        self.response_data.retain(|response| response.id != id);
        self.response_data.push(ResponseData { id, sender, timestamp, answers });
    }

    /// Removes the response with this ID from the poll.
    pub(crate) fn remove_response(&mut self, id: &TimelineEventItemId) {
        self.response_data.retain(|response| response.id != *id);
    }

    /// Marks the poll as ended by the end with this ID, sent by `sender`.
    ///
    /// Every end is kept for [`Self::ending_by`]; an end received again
    /// replaces the one with the same ID: the homeserver's echo of our own
    /// end replaces its local echo, timed by this device's clock. Returns
    /// false if nothing changed.
    pub(crate) fn end(
        &mut self,
        id: TimelineEventItemId,
        sender: &UserId,
        timestamp: MilliSecondsSinceUnixEpoch,
        local: bool,
    ) -> bool {
        let event_id = match &id {
            TimelineEventItemId::EventId(event_id) => Some(event_id.clone()),
            TimelineEventItemId::TransactionId(_) => None,
        };
        let ending = PollEnding { sender: sender.to_owned(), timestamp, event_id, local };
        if self.endings.iter().any(|(known, known_ending)| *known == id && *known_ending == ending)
        {
            return false;
        }
        self.endings.retain(|(known, _)| *known != id);
        self.endings.push((id, ending));
        true
    }

    /// Takes back the end with this ID, because it was redacted or its local
    /// echo was dropped. The poll is open again once no end is left.
    pub(crate) fn unend(&mut self, id: &TimelineEventItemId) {
        self.endings.retain(|(known, _)| known != id);
    }

    /// Our own vote or end, known by its transaction ID, was sent and is known
    /// by its event ID from now on.
    pub(crate) fn mark_as_sent(&mut self, from: &TimelineEventItemId, to: &TimelineEventItemId) {
        for response in &mut self.response_data {
            if response.id == *from {
                response.id = to.clone();
            }
        }
        for (id, ending) in &mut self.endings {
            if id == from {
                *id = to.clone();
                if let TimelineEventItemId::EventId(event_id) = to {
                    ending.event_id = Some(event_id.clone());
                }
            }
        }
    }

    /// The end that counts among those `may_end` accepts: the earliest one,
    /// and of ends sent at the same time the one with the lowest event ID.
    ///
    /// MSC3381 lets the poll's creator end it, and anyone allowed to redact
    /// it; only the caller knows the room's power levels.
    pub fn ending_by(&self, may_end: impl Fn(&PollEnding) -> bool) -> Option<PollEnding> {
        self.endings
            .iter()
            .map(|(_, ending)| ending)
            .filter(|ending| may_end(ending))
            .min_by(|a, b| (a.timestamp, &a.event_id).cmp(&(b.timestamp, &b.event_id)))
            .cloned()
    }

    /// Every end the poll received and that was not taken back.
    pub fn endings(&self) -> impl Iterator<Item = &PollEnding> {
        self.endings.iter().map(|(_, ending)| ending)
    }

    /// How far the poll's references were loaded from the homeserver.
    pub fn references(&self) -> PollReferences {
        self.references
    }

    /// How many events referring to the poll, votes perhaps, could not be
    /// decrypted.
    pub fn unreadable_count(&self) -> usize {
        self.unreadable.len()
    }

    /// Whether anyone responded to the poll, an empty response included.
    pub fn has_responses(&self) -> bool {
        !self.response_data.is_empty()
    }

    /// Get the text representation of the poll, for clients that don't support
    /// them.
    pub fn fallback_text(&self) -> Option<String> {
        self.fallback_text.clone()
    }

    /// Compute the current results of the poll, ended by any end.
    pub fn results(&self) -> PollResult {
        self.results_until(self.ending_by(|_| true).map(|ending| ending.timestamp))
    }

    /// Compute the results of the poll as ended at `end` (see
    /// [`Self::ending_by`]), or as still open without one. An ended poll
    /// shows its latest edit sent before the end.
    pub fn results_until(&self, end: Option<MilliSecondsSinceUnixEpoch>) -> PollResult {
        let (poll_start, has_been_edited) = match end {
            None => (&self.poll_start, self.has_been_edited),
            Some(end) => {
                let edit = self
                    .revisions
                    .edits
                    .iter()
                    .filter(|(sent_at, _, _)| sent_at.is_some_and(|sent_at| sent_at < end))
                    .max_by_key(|(sent_at, _, _)| *sent_at);
                match (edit, &self.revisions.original) {
                    (Some((_, block, _)), _) => (block, true),
                    (None, Some(original)) => (&original.0, false),
                    (None, None) => (&self.poll_start, self.has_been_edited),
                }
            }
        };
        let results = compile_unstable_poll_results(
            poll_start,
            self.response_data.iter().map(|response_data| PollResponseData {
                sender: &response_data.sender,
                origin_server_ts: response_data.timestamp,
                selections: &response_data.answers,
            }),
            end,
        );

        PollResult {
            question: poll_start.question.text.clone(),
            kind: poll_start.kind.clone(),
            max_selections: poll_start.max_selections.into(),
            answers: poll_start
                .answers
                .iter()
                .map(|i| PollResultAnswer { id: i.id.clone(), text: i.text.clone() })
                .collect(),
            votes: results
                .into_iter()
                .map(|(id, users)| {
                    (id.to_owned(), users.into_iter().map(ToOwned::to_owned).collect())
                })
                .collect(),
            end_time: end,
            has_been_edited,
        }
    }

    /// Returns true whether this poll has been edited.
    pub fn is_edit(&self) -> bool {
        self.has_been_edited
    }
}

impl From<PollState> for NewUnstablePollStartEventContent {
    fn from(value: PollState) -> Self {
        let content = UnstablePollStartContentBlock::new(
            value.poll_start.question.text.clone(),
            value.poll_start.answers.clone(),
        );
        if let Some(text) = value.fallback_text() {
            NewUnstablePollStartEventContent::plain_text(text, content)
        } else {
            NewUnstablePollStartEventContent::new(content)
        }
    }
}

/// The results of a poll.
#[derive(Debug)]
pub struct PollResult {
    /// The question of the poll.
    pub question: String,
    /// The kind of the poll.
    pub kind: PollKind,
    /// The maximum number of responses a user is able to select.
    pub max_selections: u64,
    /// The possible answers to the poll.
    pub answers: Vec<PollResultAnswer>,
    /// The current votes of the poll.
    ///
    /// This is a map from answer ID to the list of user IDs that voted for that
    /// answer.
    pub votes: HashMap<String, Vec<OwnedUserId>>,
    /// The time when the poll ended.
    ///
    /// If this is set the poll has ended, otherwise the poll is still ongoing.
    pub end_time: Option<MilliSecondsSinceUnixEpoch>,
    /// Whether the poll was edited.
    pub has_been_edited: bool,
}

/// A possible answer of a poll.
#[derive(Debug)]
pub struct PollResultAnswer {
    /// The ID of the answer.
    ///
    /// This is the string used to identify an answer when voting.
    pub id: String,
    /// The text representation of the answer.
    ///
    /// This is the string to present to the user in the UI.
    pub text: String,
}
